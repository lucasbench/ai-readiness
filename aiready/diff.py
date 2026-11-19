"""Compare two scans: which problems are new and which were fixed."""


def _keys(findings):
    """One key per finding + evidence line, so '3 Anyone links' -> '4' shows the new one."""
    out = {}
    for f in findings:
        if f.severity == "info":
            continue
        if f.evidence:
            for e in f.evidence:
                out[(f.id, str(e))] = f"{f.title}: {e}"
        else:
            out[(f.id, "")] = f.title
    return out


def compare(old_findings, new_findings, previous_date=""):
    old, new = _keys(old_findings), _keys(new_findings)
    return {
        "previous_date": previous_date,
        "new": [new[k] for k in sorted(new.keys() - old.keys())],
        "resolved": [old[k] for k in sorted(old.keys() - new.keys())],
    }
