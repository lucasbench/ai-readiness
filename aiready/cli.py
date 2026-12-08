"""
AI Readiness Scan: read-only check of a Microsoft 365 tenant before AI assistants.

    python -m aiready scan   --tenant contoso.onmicrosoft.com --client-id <app id>
    python -m aiready report snapshots\\2026-11-18.json
    python -m aiready run                                (this PC + tenant if set -> reports/latest.html)
    python -m aiready demo
    python -m aiready devices pc-check-*.json            (PCs only, no tenant)
    python -m aiready report snapshots\2026-11-18.json --devices pc-check-*.json
"""

import argparse
import json
import sys
from pathlib import Path

from . import rules
from .devices import load_devices
from .diff import compare
from .fixpack import write_fixpack
from .report import render

HERE = Path(__file__).resolve().parents[1]
DEMO = HERE / "examples" / "demo_snapshot.json"
DEMO_PREVIOUS = HERE / "examples" / "demo_snapshot_previous.json"
DEMO_DEVICES = HERE / "examples" / "devices"


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def build_report(snapshot, out_path, previous=None):
    findings = rules.evaluate(snapshot)
    changes = None
    if previous is not None:
        old = rules.evaluate(previous)
        changes = compare(old, findings, (previous.get("collected_at") or "")[:10])
        changes["previous_score"] = rules.score(old)[0]
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    Path(out_path).write_text(render(snapshot, findings, changes), encoding="utf-8")
    points, grade = rules.score(findings)
    return findings, points, grade


def _device_flow(app, scopes):
    flow = app.initiate_device_flow(scopes=scopes)
    if "user_code" not in flow:
        raise SystemExit(f"Sign-in could not start: {flow.get('error_description', flow)}")
    print(flow["message"], flush=True)
    result = app.acquire_token_by_device_flow(flow)
    if "access_token" not in result:
        raise SystemExit(f"Sign-in failed: {result.get('error_description', result)}")
    return result["access_token"]          # kept in memory only, never written


def device_code_tokens(tenant, client_id, scopes, azure=False):
    """One device-code sign-in for Graph; Azure reuses it when the app has consent, else asks again.
    Returns (graph_token, azure_token_or_error)."""
    import msal
    from .azure import ARM_SCOPE
    app = msal.PublicClientApplication(client_id,
                                       authority=f"https://login.microsoftonline.com/{tenant}")
    graph = _device_flow(app, [f"https://graph.microsoft.com/{s}" for s in scopes])
    if not azure:
        return graph, None
    accounts = app.get_accounts()
    result = app.acquire_token_silent([ARM_SCOPE], account=accounts[0]) if accounts else None
    if result and "access_token" in result:
        return graph, result["access_token"]
    print("Azure needs its own sign-in (the app may need the Azure Service Management permission):", flush=True)
    try:
        return graph, _device_flow(app, [ARM_SCOPE])
    except SystemExit as error:            # the Microsoft 365 scan still runs
        return graph, {"error": f"Azure sign-in failed: {error}"}


def device_code_token(tenant, client_id, scopes):
    return device_code_tokens(tenant, client_id, scopes)[0]


def scan_tenant(tenant, client_id, azure=False, **limits):
    """Microsoft 365 scan, plus the Azure scan when asked. Read-only."""
    from .collect import SCOPES, collect
    from .graph import Graph
    graph, arm = device_code_tokens(tenant, client_id, SCOPES, azure)
    snapshot = collect(Graph(graph), self_app=client_id, **limits)
    if azure:
        from .azure import Arm, collect_azure
        snapshot["azure"] = ({"subscriptions": arm} if isinstance(arm, dict) else collect_azure(Arm(arm)))
    return snapshot


def cmd_scan(args):
    snapshot = scan_tenant(args.tenant, args.client_id, azure=args.azure,
                           max_sites=args.max_sites, max_items=args.max_items)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = snapshot["collected_at"][:10]
    previous = sorted(out.glob("*.json"))
    snap_path = out / f"{stem}.json"
    snap_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    prev = load(previous[-1]) if previous and previous[-1] != snap_path else None
    findings, points, grade = build_report(snapshot, out / f"{stem}-report.html", prev)
    fixes = write_fixpack(snapshot, findings, out / f"{stem}-fixpack.md")
    print(f"Snapshot: {snap_path}\nReport:   {out / (stem + '-report.html')}\nFix pack: {fixes}\n"
          f"Score {points}/100 ({grade})")


def add_devices(snapshot, patterns):
    """Put Check-MyPC results into a snapshot (kept in the saved snapshot, so the diff sees them)."""
    if not patterns:
        return snapshot
    devices, skipped = load_devices(patterns)
    for s in skipped:
        print(f"Skipped (not a Check-MyPC JSON file): {s}")
    if not devices:
        raise SystemExit("No Check-MyPC JSON files found. Run Check-MyPC.ps1 with -Json on each PC first.")
    snapshot["devices"] = devices
    return snapshot


def cmd_report(args):
    snapshot = add_devices(load(args.snapshot), args.devices)
    previous = load(args.previous) if args.previous else None
    out = args.out or str(Path(args.snapshot).with_suffix("")) + "-report.html"
    _, points, grade = build_report(snapshot, out, previous)
    print(f"Report: {out}\nScore {points}/100 ({grade})")


def cmd_fixpack(args):
    """Commands to fix what a saved snapshot found. Writes text only; runs nothing."""
    snapshot = load(args.snapshot)
    out = args.out or str(Path(args.snapshot).with_suffix("")) + "-fixpack.md"
    write_fixpack(snapshot, rules.evaluate(snapshot), out)
    print(f"Fix pack: {out}\nReview each fix before running it; nothing has been changed.")


def cmd_devices(args):
    """A report from PC checks alone: the free tier, no tenant needed."""
    from datetime import datetime, timezone
    snapshot = add_devices({"schema": 1, "collected_at": datetime.now(timezone.utc).isoformat()}, args.files)
    if args.name:
        snapshot["tenant"] = {"name": args.name}
    previous = load(args.previous) if args.previous else None
    out = Path(args.out)
    if args.save:
        Path(args.save).parent.mkdir(parents=True, exist_ok=True)
        Path(args.save).write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    findings, points, grade = build_report(snapshot, out, previous)
    print(f"Report: {out}\n{len(snapshot['devices'])} PCs, score {points}/100 ({grade}), {len(findings)} findings")


def cmd_run(args):
    from .run import load_config, run_all
    cfg = load_config()
    run_all(tenant=args.tenant or cfg.get("tenant"), client_id=args.client_id or cfg.get("client_id"),
            label=args.label or cfg.get("label"), check_pc=not args.no_pc_check,
            max_age_days=args.max_age_days, azure=args.azure or cfg.get("azure", False))


def cmd_demo(args):
    out = Path(args.out) / "demo-report.html"
    snapshot = add_devices(load(DEMO), [str(DEMO_DEVICES / "*.json")])
    previous = add_devices(load(DEMO_PREVIOUS), [str(HERE / "examples" / "devices_previous" / "*.json")])
    findings, points, grade = build_report(snapshot, out, previous)
    print(f"Demo report: {out}\nScore {points}/100 ({grade}), {len(findings)} findings")


BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"]


def html_to_pdf(html_path, pdf_path):
    """Print an HTML file to PDF with headless Edge/Chrome (already on most Windows PCs)."""
    import subprocess
    browser = next((b for b in BROWSERS if Path(b).exists()), None)
    if not browser:
        raise SystemExit("No Edge or Chrome found; open the HTML and use Print > Save as PDF.")
    import shutil
    import tempfile
    pdf_path = Path(pdf_path).resolve()
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="aiready-pdf-")   # own profile: don't hand off to an open browser
    try:
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        "--no-first-run", f"--user-data-dir={profile}",
                        f"--print-to-pdf={pdf_path}", Path(html_path).resolve().as_uri()],
                       check=True, capture_output=True, timeout=120)
        # The launcher can exit before its child process finishes writing: wait for
        # the file to appear and stop growing.
        import time
        last = -1
        for _ in range(60):
            size = pdf_path.stat().st_size if pdf_path.exists() else -1
            if size > 0 and size == last:
                break
            last = size
            time.sleep(0.5)
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    if not pdf_path.exists():
        raise SystemExit("PDF was not created.")
    return pdf_path


def cmd_pdf(args):
    if args.snapshot:
        snapshot = add_devices(load(args.snapshot), args.devices)
        previous = load(args.previous) if args.previous else None
    else:                  # the demo, with its made-up PCs
        snapshot = add_devices(load(DEMO), [str(DEMO_DEVICES / "*.json")])
        previous = add_devices(load(DEMO_PREVIOUS), [str(HERE / "examples" / "devices_previous" / "*.json")])
    findings = rules.evaluate(snapshot)
    changes = None
    if previous:
        old = rules.evaluate(previous)
        changes = compare(old, findings, (previous.get("collected_at") or "")[:10])
        changes["previous_score"] = rules.score(old)[0]
    out = Path(args.out)
    html_path = out.with_suffix(".print.html")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(render(snapshot, findings, changes, printable=True), encoding="utf-8")
    pdf = html_to_pdf(html_path, out)
    html_path.unlink()
    print(f"PDF: {pdf}")


def cmd_mock(args):
    """Run the real scanner end to end against a fake company (no tenant, no network)."""
    from .collect import collect
    from .graph import Graph
    from .mock import NOW, MockSession, MockTenant
    tenant = MockTenant(seed=args.seed, users=args.users, sites=args.sites)
    snapshot = collect(Graph("mock-token", session=MockSession(tenant)), now=NOW)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "mock-snapshot.json").write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    findings, points, grade = build_report(snapshot, out / "mock-report.html")
    print(f"Mock report: {out / 'mock-report.html'}\nScore {points}/100 ({grade}), "
          f"{len(findings)} findings, {len(tenant.calls)} Graph calls")


def main(argv=None):
    p = argparse.ArgumentParser(prog="aiready", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a tenant (read-only) and write snapshot + report")
    s.add_argument("--tenant", required=True, help="tenant domain or id")
    s.add_argument("--client-id", required=True, help="app registration id (public client)")
    s.add_argument("--out", default="snapshots")
    s.add_argument("--max-sites", type=int, default=200)
    s.add_argument("--max-items", type=int, default=5000, help="per document library")
    s.add_argument("--azure", action="store_true", help="also scan Azure (needs the Reader role)")
    s.set_defaults(func=cmd_scan)
    r = sub.add_parser("report", help="re-render a report from a saved snapshot")
    r.add_argument("snapshot")
    r.add_argument("--previous", help="older snapshot, to show what changed")
    r.add_argument("--out")
    r.add_argument("--devices", nargs="+", help="Check-MyPC JSON files to include (globs allowed)")
    r.set_defaults(func=cmd_report)
    fx = sub.add_parser("fixpack", help="write the commands to fix a snapshot's findings (runs nothing)")
    fx.add_argument("snapshot")
    fx.add_argument("--out", help="default: next to the snapshot, <date>-fixpack.md")
    fx.set_defaults(func=cmd_fixpack)
    v = sub.add_parser("devices", help="report on Windows PCs from Check-MyPC JSON files (no tenant)")
    v.add_argument("files", nargs="+", help="Check-MyPC JSON files (globs allowed)")
    v.add_argument("--name", help="company name for the report title")
    v.add_argument("--previous", help="snapshot saved last time with --save, to show what changed")
    v.add_argument("--save", help="also save the combined snapshot JSON here, for next month's diff")
    v.add_argument("--out", default="reports/devices-report.html")
    v.set_defaults(func=cmd_devices)
    a = sub.add_parser("run", help="check this PC, scan the tenant if set, build reports/latest.html")
    a.add_argument("--tenant", help="tenant domain (or set it in aiready.local.json)")
    a.add_argument("--client-id", help="app registration id (or set it in aiready.local.json)")
    a.add_argument("--label", help="name for this PC in the report, e.g. 'Front desk'")
    a.add_argument("--no-pc-check", action="store_true", help="only rebuild the report from pcs/")
    a.add_argument("--max-age-days", type=int, default=60, help="leave out PC results older than this")
    a.add_argument("--azure", action="store_true", help="also scan Azure (or set \"azure\": true in aiready.local.json)")
    a.set_defaults(func=cmd_run)
    d = sub.add_parser("demo", help="render a sample report from made-up data")
    d.add_argument("--out", default="reports")
    d.set_defaults(func=cmd_demo)
    pd = sub.add_parser("pdf", help="write a PDF report (default: the demo data)")
    pd.add_argument("snapshot", nargs="?", help="snapshot JSON; omit for the demo")
    pd.add_argument("--previous", help="older snapshot, to show what changed")
    pd.add_argument("--devices", nargs="+", help="Check-MyPC JSON files to include (globs allowed)")
    pd.add_argument("--out", default="reports/report.pdf")
    pd.set_defaults(func=cmd_pdf)
    m = sub.add_parser("mock", help="scan a fake company end to end (no tenant needed)")
    m.add_argument("--out", default="reports")
    m.add_argument("--seed", type=int, default=7)
    m.add_argument("--users", type=int, default=40)
    m.add_argument("--sites", type=int, default=10)
    m.set_defaults(func=cmd_mock)
    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
