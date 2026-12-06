"""Run one task for one client on its Managed Agent.

    python factory/run_task.py --client demo-dev --task "Review the backup policy" --file docs/backup.md

What happens:
1. Signs in with the client's own `ant` profile (bound to that client's
   Anthropic workspace). No API key is read from code, files or settings.
2. Uploads the files you name into that workspace and mounts them read-only.
3. Starts a session with a hard dollar budget (task_budget_usd in the client file).
4. Streams the agent's work. When a tool call needs approval, it asks YOU in
   this terminal. With no terminal attached, it denies.
5. Downloads what the agent wrote (report, proposals.md) to runs/<client>/<session>/.

Nothing here changes a client's real systems: the agent only reads the copies
you upload and writes proposals.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
AGENT_FILE = "agents/operations-agent.md"
ENVIRONMENT_FILE = "environments/sandbox.yaml"
MANAGED_AGENTS_BETA = "managed-agents-2026-04-01"


@dataclass
class ClientConfig:
    name: str
    profile: str
    task_budget_usd: float
    workspace_id: str = ""

    @classmethod
    def load(cls, name: str, root: Path = ROOT) -> "ClientConfig":
        path = root / "clients" / f"{name}.yaml"
        if not path.exists():
            raise SystemExit(f"No client file {path}. Create one with scripts/new-client.ps1.")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if data.get("name") != name:
            raise SystemExit(f"{path}: 'name' must be {name!r}.")
        budget = float(data.get("task_budget_usd", 0))
        if budget <= 0:
            raise SystemExit(f"{path}: task_budget_usd must be more than 0.")
        return cls(name=name, profile=data["profile"], task_budget_usd=budget, workspace_id=data.get("workspace_id", "") or "")


def budget_param(usd: float) -> dict:
    """Session budget: amount in US cents as an integer string, as the API requires."""
    cents = round(usd * 100)
    if cents <= 0:
        raise ValueError("budget must be at least one cent")
    return {"type": "limit", "max_list_cost": {"amount": str(cents), "currency": "USD"}}


def resource_ids(client_name: str, root: Path = ROOT) -> tuple[str, str]:
    """Agent and environment ids that `ant apply` recorded for this client's workspace."""
    lock = root / "clients" / f"{client_name}.claude-lock.json"
    if not lock.exists():
        raise SystemExit(f"No {lock.name} yet. Run: .\\scripts\\apply-client.ps1 -Client {client_name}")
    import json

    resources = json.loads(lock.read_text(encoding="utf-8")).get("resources", {})

    def find(rel: str) -> str:
        for key, value in resources.items():
            if key.replace("\\", "/").lstrip("./").endswith(rel):
                return value["id"]
        raise SystemExit(f"{lock.name} has no entry for {rel}. Run scripts/apply-client.ps1 again.")

    return find(AGENT_FILE), find(ENVIRONMENT_FILE)


def approval(event, ask=input, interactive: bool | None = None) -> dict:
    """Answer a tool call that paused for approval. A person decides; unattended means deny."""
    if interactive is None:
        interactive = sys.stdin.isatty()
    name = getattr(event, "name", "tool")
    if not interactive:
        return {"type": "user.tool_confirmation", "tool_use_id": event.id, "result": "deny",
                "deny_message": "No reviewer was available to approve this call."}
    print(f"\n[approval needed] {name}: {getattr(event, 'input', {})}")
    answer = ask("Allow this call? [y/N] ").strip().lower()
    if answer in ("y", "yes"):
        return {"type": "user.tool_confirmation", "tool_use_id": event.id, "result": "allow"}
    reason = ask("Reason to tell the agent (optional): ").strip() or "The reviewer denied this call."
    return {"type": "user.tool_confirmation", "tool_use_id": event.id, "result": "deny", "deny_message": reason}


def make_client(cfg: ClientConfig):
    from anthropic import Anthropic

    # A key or token in the environment would override the profile and could
    # send this client's work to another workspace.
    for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        if os.environ.get(var):
            raise SystemExit(f"{var} is set in this shell. Remove it (Remove-Item Env:{var}) so the "
                             f"client's profile '{cfg.profile}' is used.")
    return Anthropic(profile=cfg.profile)


def run(cfg: ClientConfig, task: str, files: list[Path]) -> None:
    client = make_client(cfg)
    agent_id, environment_id = resource_ids(cfg.name)

    resources = []
    uploaded_ids: set[str] = set()
    for path in files:
        with path.open("rb") as fh:
            uploaded = client.files.upload(file=(path.name, fh))
        uploaded_ids.add(uploaded.id)
        resources.append({"type": "file", "file_id": uploaded.id, "mount_path": f"/{path.name}"})
        print(f"Uploaded {path.name}")

    session = client.beta.sessions.create(
        agent=agent_id,
        environment_id=environment_id,
        title=f"{cfg.name}: {task[:60]}",
        budget=budget_param(cfg.task_budget_usd),
        resources=resources,
        metadata={"client": cfg.name},
    )
    workspace = cfg.workspace_id or "<your-workspace-id>"
    print(f"Session {session.id}")
    print(f"Watch it: https://platform.claude.com/workspaces/{workspace}/sessions/{session.id}")

    message = {"type": "user.message", "content": [{"type": "text", "text": f"Client: {cfg.name}\n\n{task}"}]}
    try:
        with client.beta.sessions.events.stream(session_id=session.id) as stream:
            client.beta.sessions.events.send(session_id=session.id, events=[message])
            for event in stream:
                if event.type == "agent.message":
                    for block in event.content:
                        if block.type == "text":
                            print(block.text, end="", flush=True)
                elif event.type in ("agent.tool_use", "agent.mcp_tool_use") and getattr(event, "evaluated_permission", None) == "ask":
                    client.beta.sessions.events.send(session_id=session.id, events=[approval(event)])
                elif event.type == "session.status_idle":
                    reason = event.stop_reason.type
                    if reason == "requires_action":
                        continue
                    if reason == "budget_reached":
                        print(f"\nStopped at the ${cfg.task_budget_usd:g} budget. The session is paused, not lost.")
                    break
                elif event.type == "session.status_terminated":
                    print("\nSession ended.")
                    break
                elif event.type == "session.error":
                    print(f"\nError: {getattr(getattr(event, 'error', None), 'message', event)}")
    except KeyboardInterrupt:
        print(f"\nDetached. The session keeps going. Reattach with: ant --profile {cfg.profile} beta:sessions connect {session.id}")
        return

    download_outputs(client, cfg, session.id, uploaded_ids)


def agent_outputs(files, uploaded_ids: set[str]) -> list:
    """Files the agent wrote: the session's file list also includes the inputs we uploaded."""
    return [f for f in files if f.id not in uploaded_ids]


def download_outputs(client, cfg: ClientConfig, session_id: str, uploaded_ids: set[str]) -> None:
    out_dir = ROOT / "runs" / cfg.name / session_id
    for attempt in range(3):  # outputs are indexed a few seconds after the session goes idle
        files = agent_outputs(client.beta.files.list(scope_id=session_id, betas=[MANAGED_AGENTS_BETA]), uploaded_ids)
        if files:
            break
        time.sleep(3)
    if not files:
        print("\nThe agent saved no files.")
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    for f in files:
        target = out_dir / Path(f.filename).name
        client.files.download(f.id).write_to_file(target)
        print(f"\nSaved {target.relative_to(ROOT)}")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--client", required=True, help="client file name in clients/, e.g. demo-dev")
    parser.add_argument("--task", required=True, help="what the agent should do")
    parser.add_argument("--file", action="append", default=[], type=Path, help="a file to give the agent (repeatable)")
    args = parser.parse_args(argv)
    for path in args.file:
        if not path.is_file():
            raise SystemExit(f"No such file: {path}")
    run(ClientConfig.load(args.client), args.task, args.file)


if __name__ == "__main__":
    main()
