"""
The tile grid at the top of the report: score, findings by severity, by area,
per PC, and what changed. Plain inline SVG (no script), so it works in the HTML
report, in dark mode and in the printed PDF. Every mark has a <title> tooltip,
and the finding list below the tiles is the table view of the same numbers.
"""

from collections import Counter, defaultdict
from html import escape

SEVERITIES = ("high", "medium", "low")
SEV_LABEL = {"high": "High", "medium": "Medium", "low": "Low"}
# Severity is a state, so it wears the status palette (critical / serious / warning),
# always next to its word, never colour alone.
CSS = """
.dash{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:12px;margin-top:20px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px 16px;min-width:0}
.dash.charts{grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}
.tile h2{font-size:13px;font-weight:600;color:var(--muted);margin:0 0 10px}
.hero{display:flex;align-items:baseline;gap:10px}.hero b{font-size:48px;line-height:1;font-weight:650}
.hero span{font-size:15px;color:var(--muted)}
.delta{font-size:13px;margin-top:6px;color:var(--muted)}.delta b.up{color:var(--good-text)}
.delta b.down{color:var(--high)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:13px;color:var(--muted);margin-top:10px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.pair{display:flex;gap:28px}.pair b{display:block;font-size:30px;font-weight:650;line-height:1.1}
.pair div{font-size:13px;color:var(--muted)}.pair b{color:var(--ink)}
svg.viz{display:block;width:100%;height:auto;overflow:visible}
svg.viz text{font:12px system-ui,-apple-system,Segoe UI,sans-serif;fill:var(--muted)}
svg.viz text.v{fill:var(--ink);font-weight:600}
svg.viz .track{fill:var(--line)}
.s-high{fill:var(--st-critical);background:var(--st-critical)}
.s-medium{fill:var(--st-serious);background:var(--st-serious)}
.s-low{fill:var(--st-warning);background:var(--st-warning)}
.s-good{fill:var(--st-good)}
"""
VARS_LIGHT = "--st-critical:#dc3c3d;--st-serious:#f18a59;--st-warning:#fbb315;--st-good:#0aac23;--good-text:#006c10"
VARS_DARK = "--good-text:#53c556"


def _seg_bar(parts, total, width, y, h, label_inside=False):
    """Bar split into parts with 2px surface gaps; the last part gets the rounded end."""
    out, x = [], 0.0
    shown = [(k, v, tip) for k, v, tip in parts if v > 0]
    for i, (key, value, tip) in enumerate(shown):
        w = width * value / total
        gap = 2 if i < len(shown) - 1 else 0
        r = 4 if i == len(shown) - 1 else 0
        wv = max(w - gap, 1)
        if r and wv > 4:      # square at the baseline, rounded at the data end
            out.append(f"<path class='s-{key}' d='M{x:.1f},{y} h{wv - r:.1f} a{r},{r} 0 0 1 {r},{r} "
                       f"v{h - 2 * r} a{r},{r} 0 0 1 -{r},{r} h-{wv - r:.1f} z'><title>{escape(tip)}</title></path>")
        else:
            out.append(f"<rect class='s-{key}' x='{x:.1f}' y='{y}' width='{wv:.1f}' height='{h}'>"
                       f"<title>{escape(tip)}</title></rect>")
        if label_inside and wv >= 26:
            ink = "#0b0b0b" if key == "low" else "#ffffff"
            out.append(f"<text x='{x + 8:.1f}' y='{y + h / 2 + 4:.1f}' style='fill:{ink};font-weight:600'>{value}</text>")
        x += w
    return "".join(out)


def _legend(keys):
    return "<div class='legend'>" + "".join(
        f"<span><i class='s-{k}'></i>{SEV_LABEL[k]}</span>" for k in keys) + "</div>"


def score_tile(points, grade, previous_points=None, previous_date=""):
    state = "good" if points >= 75 else "low" if points >= 55 else "medium" if points >= 35 else "high"
    meter = (f"<svg class='viz' viewBox='0 0 300 10' role='img' aria-label='Score {points} of 100'>"
             f"<rect class='track' x='0' y='1' width='300' height='8' rx='4'/>"
             f"<rect class='s-{state}' x='0' y='1' width='{max(3 * points, 8)}' height='8' rx='4'>"
             f"<title>Score {points} of 100, grade {grade}</title></rect></svg>")
    delta = ""
    if previous_points is not None:
        d = points - previous_points
        cls = "up" if d > 0 else "down" if d < 0 else ""
        sign = "+" if d > 0 else ""
        delta = (f"<div class='delta'><b class='{cls}'>{sign}{d}</b> since {escape(previous_date or 'last scan')} "
                 f"(was {previous_points})</div>")
    return (f"<section class='tile'><h2>Readiness score</h2><div class='hero'><b>{points}</b>"
            f"<span>/ 100 &middot; grade {grade}</span></div><div style='margin-top:10px'>{meter}</div>{delta}</section>")


def severity_tile(findings):
    c = Counter(f.severity for f in findings if f.severity in SEVERITIES)
    total = sum(c.values())
    if not total:
        return ("<section class='tile'><h2>Problems found</h2><div class='hero'><b>0</b>"
                "<span>nothing to fix in the areas checked</span></div></section>")
    parts = [(k, c[k], f"{SEV_LABEL[k]}: {c[k]} of {total}") for k in SEVERITIES]
    bar = (f"<svg class='viz' viewBox='0 0 300 28' role='img' aria-label='"
           + escape(", ".join(f"{c[k]} {k}" for k in SEVERITIES)) + "'>"
           + _seg_bar(parts, total, 300, 0, 28, label_inside=True) + "</svg>")
    return (f"<section class='tile'><h2>Problems found</h2><div class='hero'><b>{total}</b>"
            f"<span>{c['high']} high priority</span></div><div style='margin-top:10px'>{bar}</div>"
            f"{_legend(SEVERITIES)}</section>")


def _hbars(title, rows, note=""):
    """rows: [(label, Counter by severity)] -> one stacked horizontal bar per row."""
    if not rows:
        return ""
    peak = max(sum(c.values()) for _, c in rows) or 1
    label_w, bar_w, row_h, bar_h = 112, 248, 30, 18
    svg = [f"<svg class='viz' viewBox='0 0 {label_w + bar_w + 40} {row_h * len(rows)}' role='img' "
           f"aria-label='{escape(title)}'>"]
    for i, (label, c) in enumerate(rows):
        y = i * row_h + (row_h - bar_h) / 2
        n = sum(c.values())
        short = label if len(label) <= 16 else label[:15] + "…"
        svg.append(f"<text x='0' y='{y + bar_h / 2 + 4:.1f}'>{escape(short)}<title>{escape(label)}</title></text>")
        svg.append(f"<g transform='translate({label_w},0)'>")
        parts = [(k, c[k], f"{label}: {c[k]} {k}") for k in SEVERITIES]
        svg.append(_seg_bar(parts, peak, bar_w, y, bar_h))
        svg.append(f"</g><text class='v' x='{label_w + bar_w * n / peak + 6:.1f}' y='{y + bar_h / 2 + 4:.1f}'>{n}</text>")
    svg.append("</svg>")
    note_html = f"<div class='delta'>{escape(note)}</div>" if note else ""
    return (f"<section class='tile'><h2>{escape(title)}</h2>{''.join(svg)}"
            f"{_legend(SEVERITIES)}{note_html}</section>")


def area_tile(findings):
    by_area = defaultdict(Counter)
    for f in findings:
        if f.severity in SEVERITIES:
            by_area[f.area][f.severity] += 1
    rows = sorted(by_area.items(), key=lambda kv: (-kv[1]["high"], -sum(kv[1].values()), kv[0]))
    return _hbars("Problems by area", rows)


def pc_tile(findings, devices):
    """Count each PC's flagged settings and AI apps by the severity of the finding they sit under."""
    names = [d["device"] for d in devices]
    if not names:
        return ""
    per_pc = {n: Counter() for n in names}
    for f in findings:
        if f.severity not in SEVERITIES:
            continue
        for item in f.items:
            pc = next((n for n in names if item.startswith(n + ": ")), None)
            if pc:
                per_pc[pc][f.severity] += 1
    rows = sorted(per_pc.items(), key=lambda kv: (-kv[1]["high"], -sum(kv[1].values()), kv[0]))
    clean = [n for n, c in rows if not sum(c.values())]
    rows = [(n, c) for n, c in rows if sum(c.values())]
    note = f"Nothing to fix on: {', '.join(clean)}" if clean else ""
    if not rows:
        return (f"<section class='tile'><h2>PCs ({len(names)})</h2><div class='hero'><b>0</b>"
                f"<span>items to review</span></div><div class='delta'>{escape(note)}</div></section>")
    return _hbars(f"Items to review per PC ({len(names)} PCs)", rows, note=note)


def change_tile(changes):
    if not changes:
        return ""
    new, fixed = len(changes["new"]), len(changes["resolved"])
    return (f"<section class='tile'><h2>Since the last scan ({escape(changes['previous_date'])})</h2>"
            f"<div class='pair'><div><b>{fixed}</b>fixed</div><div><b>{new}</b>new</div></div>"
            f"<div class='delta'>Each item is listed under \"Since the last scan\" below.</div></section>")


def render_dashboard(findings, points, grade, devices=None, changes=None):
    prev = (changes or {}).get("previous_score")
    top = [score_tile(points, grade, prev, (changes or {}).get("previous_date", "")),
           severity_tile(findings), change_tile(changes)]
    charts = [area_tile(findings), pc_tile(findings, devices or [])]
    return ("<div class='dash'>" + "".join(t for t in top if t) + "</div>"
            "<div class='dash charts'>" + "".join(t for t in charts if t) + "</div>")
