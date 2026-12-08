"""Fix pack: commands written for each finding, built from the made-up Azure subscriptions in the other tests."""
import json
import re

import test_azure as p1
import test_azure_phase2 as p2
import test_azure_phase3 as p3
from aiready import cli, fixpack
from aiready.azure_rules import azure_findings
from aiready.rules import Finding

NOW = p1.NOW


def pack(az, extra=()):
    findings = azure_findings(az, NOW) + list(extra)
    return findings, fixpack.render_fixpack({"collected_at": NOW.isoformat(), "azure": az,
                                             "tenant": {"name": "Made-up Ltd"}}, findings, NOW)


def section(text, fid):
    """The part of the pack for one finding."""
    m = re.search(rf"^## .*\({re.escape(fid)}\)$(.*?)(?=^## |\Z)", text, re.S | re.M)
    assert m, f"{fid} missing from the fix pack"
    return m.group(1)


def test_phase1_commands_name_the_exact_resource():
    az, _ = p1.scan()
    findings, text = pack(az)
    st = section(text, "AZ-ST-01")
    assert f"az storage account update -g files-rg -n legacystore --subscription {p1.SUB} " \
           "--allow-shared-key-access false" in st
    assert "--allow-shared-key-access true" in st                    # the undo
    assert "goodstore" not in text                                   # only what the finding names
    kv = section(text, "AZ-KV-02")
    assert "Can't be undone" in kv and "Undo:" not in kv
    df = section(text, "AZ-DF-01")
    assert "Costs money" in df and "--tier standard" in df and "--tier free" in df
    assert p1.SECRET_VALUE not in text


def test_secrets_get_expiry_or_disable_commands():
    az, _ = p1.scan()
    _, text = pack(az)
    assert "az keyvault secret set-attributes --vault-name" in section(text, "AZ-KV-06")
    assert "--expires 2027-12-07T00:00:00Z" in section(text, "AZ-KV-06")       # a year after the scan
    assert "--enabled false" in section(text, "AZ-KV-05")


def test_phase2_nsg_rule_and_sql():
    _, text = pack(p2.scan())
    nw = section(text, "AZ-NW-01")
    assert "az network nsg rule update -g net-rg --nsg-name open-nsg" in nw
    assert "<your office IP>/32" in nw
    assert "office-nsg" not in nw
    assert "--minimal-tls-version 1.2" in section(text, "AZ-SQL-05")
    assert "az sql server ad-only-auth enable" in section(text, "AZ-SQL-03")


def test_phase3_app_platform_commands():
    _, text = pack(p3.scan())
    for fid, cmd in (("AZ-APP-01", "--https-only true"), ("AZ-APP-05", "basicPublishingCredentialsPolicies"),
                     ("AZ-ACR-01", "--admin-enabled false")):
        assert cmd in section(text, fid)


def test_findings_without_a_command_get_manual_steps():
    entra = Finding("ID-08", "medium", "Identity", "Admins aren't required to use phishing-resistant MFA",
                    "why", ["Give each admin a passkey.", "Create a Conditional Access policy."])
    info = Finding("AZ-DF-00", "info", "Defender for Cloud", "Secure score", "why", ["x"])
    _, text = pack({"subscriptions": []}, [entra, info])
    s = section(text, "ID-08")
    assert "No safe one-line command" in s and "1. Give each admin a passkey." in s
    assert "Secure score" not in text                                  # info notes aren't fixes


def test_every_fix_is_a_change_never_a_delete_or_a_run():
    texts = [pack(p1.scan()[0])[1], pack(p2.scan())[1], pack(p3.scan())[1]]
    for text in texts:
        fixes = re.findall(r"^Fix:\n```powershell\n(.*?)```", text, re.S | re.M)
        assert fixes
        for block in fixes:
            for line in block.strip().splitlines():
                assert line.startswith("az ") and " delete" not in line


def test_cli_writes_it_next_to_the_snapshot(tmp_path, capsys):
    az, _ = p1.scan()
    snap = tmp_path / "2026-12-07.json"
    snap.write_text(json.dumps({"schema": 1, "collected_at": NOW.isoformat(), "azure": az}), encoding="utf-8")
    cli.main(["fixpack", str(snap)])
    out = tmp_path / "2026-12-07-fixpack.md"
    assert out.is_file() and "az storage account update" in out.read_text(encoding="utf-8")
    assert "nothing has been changed" in capsys.readouterr().out
