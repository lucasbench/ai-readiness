"""Compare two scans: which problems are new and which were fixed."""


def _keys(findings):
    """
    Findings that list things (users, apps, files) are tracked per thing by its
    stable name, so 'Otter.ai went from 2 to 3 users' is not reported as a new
    problem. Other findings are tracked as a whole by their id.
    """
    out = {}
    for f in findings:
        if f.severity == "info":
            continue
        if f.items:
            for item in f.items:
                out[(f.id, item)] = f"{f.item_label}: {item}"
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
