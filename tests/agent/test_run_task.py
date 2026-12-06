"""Offline tests for agent/factory/run_task.py (no network, no credentials)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "agent" / "factory"))

import run_task  # noqa: E402


def test_budget_is_whole_cents_as_string():
    assert run_task.budget_param(5) == {"type": "limit", "max_list_cost": {"amount": "500", "currency": "USD"}}
    assert run_task.budget_param(0.5)["max_list_cost"]["amount"] == "50"
    with pytest.raises(ValueError):
        run_task.budget_param(0)


EVENT = SimpleNamespace(id="sevt_1", name="bash", input={"command": "ls"})


def test_unattended_calls_are_denied():
    answer = run_task.approval(EVENT, ask=lambda _: "y", interactive=False)
    assert answer["result"] == "deny" and answer["tool_use_id"] == "sevt_1"


def test_person_can_allow():
    assert run_task.approval(EVENT, ask=lambda _: "y", interactive=True)["result"] == "allow"


def test_anything_but_yes_denies_with_reason():
    replies = iter(["", "use the backup file instead"])
    answer = run_task.approval(EVENT, ask=lambda _: next(replies), interactive=True)
    assert answer == {"type": "user.tool_confirmation", "tool_use_id": "sevt_1", "result": "deny",
                      "deny_message": "use the backup file instead"}


def test_ids_come_from_the_client_lock_file(tmp_path):
    (tmp_path / "clients").mkdir()
    (tmp_path / "clients" / "acme.claude-lock.json").write_text(json.dumps({"resources": {
        "./agents/operations-agent.md": {"id": "agent_1"},
        "./environments/sandbox.yaml": {"id": "env_1"},
    }}))
    assert run_task.resource_ids("acme", root=tmp_path) == ("agent_1", "env_1")
    with pytest.raises(SystemExit):
        run_task.resource_ids("other", root=tmp_path)


def test_key_in_environment_is_refused(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-a-real-key")
    cfg = run_task.ClientConfig(name="demo-dev", profile="client-demo-dev", task_budget_usd=5)
    with pytest.raises(SystemExit, match="ANTHROPIC_API_KEY"):
        run_task.make_client(cfg)


def test_client_config_loads():
    cfg = run_task.ClientConfig.load("demo-dev")
    assert cfg.profile == "client-demo-dev" and cfg.task_budget_usd > 0


def test_only_agent_outputs_are_downloaded():
    files = [SimpleNamespace(id="file_in", filename="backup-policy.md"),
             SimpleNamespace(id="file_out", filename="proposals.md")]
    assert [f.id for f in run_task.agent_outputs(files, {"file_in"})] == ["file_out"]
