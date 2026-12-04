"""Check-MyPC (device/Check-MyPC.ps1) and the Devices part of the report."""
import json
import re
from pathlib import Path

from aiready import rules
from aiready.cli import main
from aiready.devices import device_findings, load_device, load_devices
from aiready.diff import compare
from aiready.report import render

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
SCRIPT = ROOT / "device" / "Check-MyPC.ps1"
TEXT = SCRIPT.read_text(encoding="utf-8")
# Strip comments so the help text can describe what the script does not do.
CODE = re.sub(r"<#.*?#>", "", TEXT, flags=re.S)
CODE = "\n".join(line.split(" #")[0] for line in CODE.splitlines() if not line.lstrip().startswith("#"))

CHANGING_VERBS = (r"Set|New|Remove|Enable|Disable|Stop|Start|Restart|Suspend|Resume|Install|Uninstall|"
                  r"Register|Unregister|Add|Clear|Rename|Move|Copy|Grant|Revoke|Block|Unblock|Update|Write|"
                  r"Out|Export|Import|Send|Invoke|Push|Publish|Save|Reset|Mount|Dismount|Format|Initialize|"
                  r"Lock|Unlock|Protect|Unprotect|Backup|Restore|Repair|Resize|Submit|Use|Connect|Disconnect|Test")


# --- the script stays read-only and offline ---

def test_script_uses_no_cmdlet_that_changes_the_system():
    used = set(re.findall(rf"\b(?:{CHANGING_VERBS})-[A-Za-z]+\b", CODE))
    assert used <= {"New-Object", "Add-Row", "Write-Host"}, sorted(used)


def test_script_makes_no_network_calls():
    for pattern in (r"WebClient", r"HttpClient", r"Net\.Sockets", r"curl", r"wget", r"Invoke-",
                    r"Test-NetConnection", r"Start-Process", r"DownloadString"):
        assert not re.search(pattern, CODE, re.I), pattern


def test_script_writes_only_its_report_and_json():
    assert re.findall(r"\[IO\.File\]::\w+", CODE) == ["[IO.File]::WriteAllLines"] * 2
    assert "WriteAllLines($Out," in CODE and "WriteAllLines($jsonPath," in CODE


def test_script_never_reads_a_stored_password_or_recall_snapshots():
    for line in CODE.splitlines():
        if "DefaultPassword" in line:
            assert "GetValueNames()" in line
    assert "Get-ChildItem" not in CODE and "Get-Content" not in CODE   # never lists or opens files


def test_script_hides_names_by_default():
    assert re.search(r"\[switch\]\$ShowNames", TEXT) and "THIS-PC" in CODE
    assert "'PC-'" in CODE      # JSON label is a hash of the install id, not the computer name


# --- loading device files (they come from customer PCs: untrusted) ---

def test_loader_rejects_files_that_are_not_check_mypc(tmp_path):
    (tmp_path / "other.json").write_text(json.dumps({"tool": "something", "rows": []}))
    (tmp_path / "broken.json").write_text("{not json")
    devices, skipped = load_devices([str(tmp_path / "*.json")])
    assert devices == [] and len(skipped) == 2


def test_loader_keeps_newest_file_per_pc_and_drops_bad_rows(tmp_path):
    old = json.loads((EXAMPLES / "devices_previous" / "front-desk.json").read_text())
    new = json.loads((EXAMPLES / "devices" / "front-desk.json").read_text())
    new["rows"].append({"area": "X", "check": "Y", "found": "Z", "status": "BOGUS"})
    (tmp_path / "a.json").write_text(json.dumps(old), encoding="utf-8")
    (tmp_path / "b.json").write_text("﻿" + json.dumps(new), encoding="utf-8")   # PowerShell may add a BOM
    devices, _ = load_devices([str(tmp_path / "*.json")])
    assert len(devices) == 1 and devices[0]["collected_at"].startswith("2026-11")
    assert all(r["status"] != "BOGUS" for r in devices[0]["rows"])


# --- findings ---

def example_devices(folder="devices"):
    return load_devices([str(EXAMPLES / folder / "*.json")])[0]


def test_device_findings_from_example_pcs():
    found = {f.id: f for f in device_findings(example_devices())}
    assert {"AI-01", "DEV-01", "DEV-04", "DEV-05", "DEV-07", "DEV-08", "DEV-12", "AI-02", "DEV-00"} <= set(found)
    assert found["AI-01"].severity == "high" and found["AI-01"].items == ["Front desk: Windows Recall"]
    assert found["DEV-12"].title.endswith("(1 of 3 PCs)")
    assert sorted(found["AI-02"].items) == ["Front desk: ChatGPT", "Partner laptop: Claude", "Partner laptop: Otter"]


def test_unknown_check_falls_back_to_other():
    d = {"device": "PC-1", "rows": [{"area": "New area", "check": "Thing", "found": "bad", "status": "CHECK", "why": ""}]}
    assert [f.id for f in device_findings([d])] == ["DEV-99"]


def test_devices_only_snapshot_skips_microsoft_365_checks():
    findings = rules.evaluate({"devices": example_devices()})
    assert findings and all(f.area in ("Devices", "AI apps") for f in findings)
    assert rules.evaluate({"devices": []}) == []


def test_monthly_diff_tracks_each_pc_setting():
    old = rules.evaluate({"devices": example_devices("devices_previous")})
    new = rules.evaluate({"devices": example_devices()})
    ch = compare(old, new)
    assert "PC setting: Front desk: Windows Recall" in ch["new"]
    assert "PC setting: Front desk: Guest" in ch["resolved"]
    assert "PC setting: Partner laptop: Disk encryption (BitLocker)" not in ch["new"]   # unchanged


def test_report_escapes_device_text():
    d = {"device": "<script>x</script>", "collected_at": "2026-11-18", "ran_as_admin": False,
         "rows": [{"area": "Disk", "check": "Disk encryption (BitLocker)", "found": "<img src=x>",
                   "status": "CHECK", "why": ""}]}
    snap = {"devices": [d]}
    html = render(snap, rules.evaluate(snap))
    assert "<script>x" not in html and "<img src=x>" not in html
    assert "1 Windows PCs" in html and "PCs in this report" in html


def test_devices_command_and_demo(tmp_path):
    out = tmp_path / "pcs.html"
    main(["devices", str(EXAMPLES / "devices" / "*.json"), "--out", str(out), "--save", str(tmp_path / "s.json")])
    html = out.read_text(encoding="utf-8")
    assert "Windows Recall is saving screenshots" in html
    assert len(json.loads((tmp_path / "s.json").read_text())["devices"]) == 3
    main(["demo", "--out", str(tmp_path)])
    demo = (tmp_path / "demo-report.html").read_text(encoding="utf-8")
    assert "MFA is not required" in demo and "PCs in this report" in demo


# --- dashboard tiles ---

def test_dashboard_tiles_in_demo_report(tmp_path):
    main(["demo", "--out", str(tmp_path)])
    html = (tmp_path / "demo-report.html").read_text(encoding="utf-8")
    for title in ("Readiness score", "Problems found", "Since the last scan", "Problems by area",
                  "Items to review per PC (3 PCs)"):
        assert title in html, title
    assert "since 2026-10-18 (was" in html            # score change against last month
    assert "<script" not in html                      # charts are plain SVG: work in the PDF too
    assert html.count("<title>") > 10                 # every mark has a hover tooltip


def test_dashboard_for_a_clean_pc():
    from aiready.dashboard import render_dashboard
    d = {"device": "PC-1", "collected_at": "2026-12-04", "rows": []}
    html = render_dashboard([], 100, "A", [d])
    assert "nothing to fix" in html and "Problems by area" not in html and "items to review" in html


def test_score_delta_sign():
    from aiready.dashboard import score_tile
    assert "<b class='up'>+12</b>" in score_tile(70, "C", 58, "2026-11-01")
    assert "<b class='down'>-3</b>" in score_tile(55, "C", 58)
