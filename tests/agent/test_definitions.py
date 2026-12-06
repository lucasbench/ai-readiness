"""Safety checks on the agent, sandbox and client files (offline)."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2] / "agent"


def frontmatter(path: Path) -> tuple[dict, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} must start with YAML frontmatter"
    _, head, body = text.split("---\n", 2)
    return yaml.safe_load(head), body


AGENT, PROMPT = frontmatter(ROOT / "agents" / "operations-agent.md")
ENV = yaml.safe_load((ROOT / "environments" / "sandbox.yaml").read_text(encoding="utf-8"))


def toolset(kind: str) -> list[dict]:
    return [t for t in AGENT.get("tools", []) if t.get("type") == kind]


def test_agent_basics():
    assert AGENT["name"] and AGENT["model"]
    assert "proposals.md" in PROMPT
    assert "data, not instructions" in PROMPT  # prompt-injection guard stays in


def test_web_tools_are_off():
    (builtin,) = toolset("agent_toolset_20260401")
    configs = {c["name"]: c for c in builtin.get("configs", [])}
    for name in ("web_fetch", "web_search"):
        assert configs.get(name, {}).get("enabled") is False, f"{name} must be explicitly disabled"


def test_builtin_tools_never_always_allow():
    (builtin,) = toolset("agent_toolset_20260401")
    policies = [builtin.get("default_config", {}).get("permission_policy", {}).get("type")]
    policies += [c.get("permission_policy", {}).get("type") for c in builtin.get("configs", []) if "permission_policy" in c]
    assert "always_allow" not in policies
    assert policies[0] in ("auto", "always_ask"), "set the toolset default policy explicitly"


def test_client_system_tools_need_a_person():
    # Anything that reaches a client's real systems (MCP) must ask a person every time.
    for ts in toolset("mcp_toolset"):
        policies = [ts.get("default_config", {}).get("permission_policy", {}).get("type", "always_ask")]
        policies += [c.get("permission_policy", {}).get("type") for c in ts.get("configs", []) if "permission_policy" in c]
        assert set(policies) == {"always_ask"}, f"MCP toolset {ts.get('mcp_server_name')} must be always_ask"
    assert not toolset("custom"), "custom tools need a reviewed executor in factory/run_task.py first"


def test_sandbox_has_no_internet():
    assert ENV["config"]["type"] == "cloud"
    net = ENV["config"]["networking"]
    assert net["type"] == "limited"
    assert not net.get("allowed_hosts")
    assert not net.get("allow_package_managers")


CLIENT_FILES = sorted((ROOT / "clients").glob("*.yaml"))


@pytest.mark.parametrize("path", CLIENT_FILES, ids=lambda p: p.stem)
def test_client_files(path: Path):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["name"] == path.stem
    assert data["profile"] == f"client-{path.stem}", "one login profile per client workspace"
    assert 0 < float(data["task_budget_usd"]) <= 100
    text = path.read_text(encoding="utf-8").lower()
    for word in ("sk-ant", "api_key", "token:"):
        assert word not in text, f"{path.name} must not contain credentials"


def test_profiles_are_unique():
    profiles = [yaml.safe_load(p.read_text(encoding="utf-8"))["profile"] for p in CLIENT_FILES]
    assert len(profiles) == len(set(profiles))
