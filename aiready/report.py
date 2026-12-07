"""Render findings as a self-contained HTML report a business owner can read."""

from collections import Counter
from html import escape

from .dashboard import CSS as DASH_CSS, VARS_DARK, VARS_LIGHT, render_dashboard
from .rules import score

MAX_EVIDENCE = 12
LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Note"}

CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d1d1b;--muted:#6b6b66;--line:#e4e3de;
--high:#b42318;--medium:#b54708;--low:#475467;--info:#475467;--ok:#067647;""" + VARS_LIGHT + """}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--card:#20201e;--ink:#ecebe6;
--muted:#a3a29b;--line:#34332f;--high:#f97066;--medium:#fdb022;--low:#98a2b3;--info:#98a2b3;--ok:#47cd89;""" + VARS_DARK + """}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.muted{color:var(--muted)}.top{display:flex;gap:24px;align-items:center;flex-wrap:wrap;
background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-top:20px}
.grade{font-size:56px;font-weight:700;line-height:1;width:96px;text-align:center}
.counts{display:flex;gap:16px;flex-wrap:wrap}.counts div{min-width:80px}
.counts b{display:block;font-size:22px}
.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--low);
border-radius:10px;padding:16px 18px;margin:12px 0}
.f.high{border-left-color:var(--high)}.f.medium{border-left-color:var(--medium)}
.tag{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.high .tag{color:var(--high)}.medium .tag{color:var(--medium)}.low .tag,.info .tag{color:var(--low)}
.f h3{margin:4px 0 6px;font-size:16px}.f ol{margin:6px 0 0;padding-left:20px}
details{margin-top:8px}summary{cursor:pointer;color:var(--muted)}
details li{word-break:break-word}.ok{color:var(--ok);font-weight:600}
footer{margin-top:40px;font-size:13px;color:var(--muted)}
.ev{margin:8px 0 0;font-size:13px;color:var(--muted)}
.pcs{border-collapse:collapse;font-size:14px}.pcs td,.pcs th{border-bottom:1px solid var(--line);
padding:4px 16px 4px 0;text-align:left}
@media print{:root{--bg:#fff;--card:#fff;--ink:#111;--muted:#555;--line:#ddd;
--high:#b42318;--medium:#b54708;--low:#475467;--ok:#067647;--good-text:#006c10}
main{max-width:none;padding:0}.f{break-inside:avoid}.tile{break-inside:avoid}h2{break-after:avoid}
@page{margin:16mm 14mm}}
"""


def _finding_html(f, printable=False):
    ev = ""
    if f.evidence:
        limit = 6 if printable else MAX_EVIDENCE
        shown = "".join(f"<li>{escape(str(e))}</li>" for e in f.evidence[:limit])
        more = len(f.evidence) - limit
        extra = f"<li class='muted'>+{more} more in the snapshot file</li>" if more > 0 else ""
        if printable:      # a PDF can't expand <details>, so show the list directly
            ev = f"<div class='ev'><b>Details ({len(f.evidence)})</b><ul>{shown}{extra}</ul></div>"
        else:
            ev = f"<details><summary>Details ({len(f.evidence)})</summary><ul>{shown}{extra}</ul></details>"
    steps = "".join(f"<li>{escape(s)}</li>" for s in f.fix)
    return (f"<section class='f {f.severity}'><span class='tag'>{LABEL[f.severity]} &middot; "
            f"{escape(f.area)}</span><h3>{escape(f.title)}</h3><p>{escape(f.why)}</p>"
            f"<b>How to fix</b><ol>{steps}</ol>{ev}</section>")


def render(snapshot, findings, changes=None, printable=False):
    points, grade = score(findings)
    counts = Counter(f.severity for f in findings)
    tenant = snapshot.get("tenant") or {}
    devices = snapshot.get("devices") or []
    has_m365 = any(k in snapshot for k in ("identity", "sharing", "labels", "apps"))
    name = tenant.get("name") or ("Microsoft 365 tenant" if has_m365 else f"{len(devices)} Windows PC" + ("" if len(devices) == 1 else "s"))
    when = (snapshot.get("collected_at") or max((d["collected_at"] for d in devices), default=""))[:10]
    problems = [f for f in findings if f.severity != "info"]
    notes = [f for f in findings if f.severity == "info"]

    intro = ("Before turning on AI assistants such as Microsoft 365 Copilot, check that people can only "
             "open what they should. These assistants answer using everything a user has access to, so "
             "existing oversharing becomes easy to find." if has_m365 else
             "AI assistants and AI apps work with whatever is on a person's PC. A PC that is easy to "
             "break into, or that saves everything on screen, puts all of it at risk.")
    checked = ""
    if has_m365:
        checked += ("<li>Sign-in security: MFA, legacy sign-in, SMS and voice codes, phishing-resistant MFA "
                    "for admins, admin accounts and PIM, risk-based policies, guests</li>"
                    "<li>File sharing: Anyone links, company-wide links, items shared with Everyone groups</li>"
                    "<li>Data protection: sensitivity labels</li>"
                    "<li>Third-party and AI apps with access to company data, including apps that act "
                    "without a user, and long-lived app secrets</li>")
    if "azure" in snapshot:
        checked += ("<li>Azure (read-only): storage accounts (account keys, anonymous access, network, TLS), "
                    "Key Vault (soft delete, purge protection, access model, network, expiry dates), "
                    "Azure AI services (API keys, network, Prompt Shields), network security groups, virtual machines "
                    "(remote access, public IPs, Trusted launch, encryption at host), Azure SQL (firewall, "
                    "sign-in, auditing, TLS, TDE), governance (owners, PIM, Azure Policy, delete locks), backup vaults, "
                    "App Service, container registries, AKS, security logging (Microsoft Sentinel, retention, "
                    "where sign-in and activity logs go) and Defender for Cloud plans</li>")
    device_html = ""
    if devices:
        checked += ("<li>Windows PCs (Check-MyPC): updates, antivirus, firewall, exposed services, "
                    "remote access, file sharing, accounts, disk encryption, Windows Recall and "
                    "AI desktop apps</li>")
        rows = "".join(f"<tr><td>{escape(d['device'])}</td><td>{escape(d['collected_at'][:10])}</td>"
                       f"<td>{'yes' if d.get('ran_as_admin') else 'no'}</td></tr>" for d in devices)
        device_html = ("<h2>PCs in this report</h2><table class='pcs'><tr><th>PC</th><th>Checked</th>"
                       f"<th>As administrator</th></tr>{rows}</table>")

    change_html = ""
    if changes:
        new = "".join(f"<li>{escape(t)}</li>" for t in changes["new"]) or "<li class='muted'>None</li>"
        fixed = "".join(f"<li>{escape(t)}</li>" for t in changes["resolved"]) or "<li class='muted'>None</li>"
        change_html = (f"<h2>Since the last scan ({escape(changes['previous_date'])})</h2>"
                       f"<p><b>New problems</b></p><ul>{new}</ul><p><b>Fixed</b></p><ul>{fixed}</ul>")

    body = "".join(_finding_html(f, printable) for f in problems) or \
        "<p class='ok'>No problems found in the areas checked.</p>"
    note_html = ("<h2>Notes on this scan</h2>"
                 + "".join(_finding_html(f, printable) for f in notes)) if notes else ""

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Readiness Report</title><style>{CSS}{DASH_CSS}</style></head><body><main>
<h1>AI Readiness Report</h1>
<div class="muted">{escape(name)} &middot; scanned {escape(when)}</div>
{render_dashboard(findings, points, grade, devices, changes)}
<p>{escape(intro)} Fix the High items first.</p>
{change_html}
<h2>What to fix</h2>{body}{note_html}
<h2>What this scan checked</h2>
<ul>{checked}</ul>{device_html}
<footer>Read-only scan; nothing in the tenant or on the PCs was changed. This report lowers risk; it is
not a security certification or a compliance audit. Results reflect the scan date only.</footer>
</main></body></html>"""
