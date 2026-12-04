"""
Turn Check-MyPC results (one JSON file per Windows PC) into report findings.

The PowerShell script only collects; the advice lives here, next to the
Microsoft 365 rules. Each finding lists the PCs it applies to, so the monthly
diff can say "PC-1a2b3c: Remote Desktop" was fixed. Pure functions; no network.
Device files come from customer PCs: treat them as untrusted input.
"""

import glob
import json
import re
from pathlib import Path

from .rules import Finding

AREA = "Devices"
MAX_FILE_BYTES = 2_000_000
STATUSES = {"OK", "CHECK", "UNKNOWN", "INFO"}

# (finding id, area pattern, check pattern, severity, title, why, fix)
# Matched in order against rows whose status is CHECK.
RULES = [
    ("DEV-01", "Updates", r"^Last update", "high", "Windows updates are more than 45 days behind",
     "Unpatched PCs are the usual way in. Once inside, an attacker can use the person's "
     "AI assistant to find and summarise everything they can open.",
     ["Open Settings > Windows Update and install everything, then restart.",
      "Turn on automatic updates; for several PCs use Intune or Windows Update for Business."]),
    ("DEV-02", "Antivirus", r".", "high", "Antivirus is missing or out of date",
     "Malware on a PC can read the same files and chats the user can, including AI answers.",
     ["Turn on Microsoft Defender (Windows Security > Virus & threat protection), or "
      "make sure the installed antivirus is active and updating."]),
    ("DEV-03", "Firewall", r".", "high", "A firewall profile is off or allows inbound by default",
     "Other devices on the same network can reach services on the PC directly.",
     ["Windows Security > Firewall & network protection: turn every profile on.",
      "Keep the default inbound action on Block."]),
    ("DEV-04", "Exposure", r".", "medium", "Commonly attacked services are reachable from the network",
     "Remote access, file sharing and database ports are what attackers scan for first.",
     ["Turn off services you don't use.",
      "Limit the firewall rule to the addresses that need it, never 'Any' on a Public network."]),
    ("DEV-05", "Remote access", r".", "medium", "Remote access is turned on",
     "Remote Desktop, WinRM and SSH let someone sign in from elsewhere; with a weak or "
     "reused password that is a full takeover.",
     ["Turn it off where it isn't needed (Settings > System > Remote Desktop).",
      "Where it is needed, require Network Level Authentication and reach it only over a VPN."]),
    ("DEV-06", "File sharing", r"SMB version 1", "high", "SMB version 1 is on",
     "SMB1 is obsolete and was used to spread WannaCry.",
     ["Turn it off: Windows Features > SMB 1.0/CIFS File Sharing Support > untick."]),
    ("DEV-07", "File sharing", r"^Share", "high", "A shared folder is open to Everyone or Guest",
     "Anyone on the network can read it, and files copied from it end up in AI chats and tools.",
     ["Remove Everyone and Guest from the share's permissions; grant named people or a group."]),
    ("DEV-08", "Accounts", r"Automatic sign-in", "high", "Automatic sign-in or a stored password",
     "Anyone who turns the PC on is signed in, with that person's email, files and AI assistant.",
     ["Turn off automatic sign-in (netplwiz: tick 'Users must enter a user name and password').",
      "Change the password that was stored, since programs could read it."]),
    ("DEV-09", "Accounts", r"User Account Control", "high", "User Account Control is off",
     "Every program runs with full admin rights, so one bad download controls the PC.",
     ["Control Panel > User Accounts > Change User Account Control settings: set it to the default."]),
    ("DEV-10", "Accounts", r"Built-in|Guest", "medium", "A built-in Administrator or Guest account is on",
     "These well-known accounts are guessed first.",
     ["Disable them in Computer Management > Local Users and Groups."]),
    ("DEV-11", "Accounts", r"Administrators", "low", "More than two administrator accounts",
     "Every admin account is a way to take over the PC.",
     ["Use a standard account for daily work; keep one or two admin accounts."]),
    ("DEV-12", "Disk", r"BitLocker", "high", "Disk encryption is off",
     "A lost or stolen laptop gives up every file on it, including synced OneDrive files, "
     "downloaded reports and saved AI chats.",
     ["Turn on BitLocker (or Device encryption on Windows Home) and save the recovery key "
      "to the company account."]),
    ("DEV-13", "Disk", r"Secure Boot", "low", "Secure Boot is off",
     "Secure Boot stops tampered start-up software.",
     ["Turn it on in the PC's firmware (UEFI) settings."]),
    ("AI-01", "AI on this PC", r"Recall", "high", "Windows Recall is saving screenshots",
     "Recall stores searchable screenshots of almost everything on screen: confidential "
     "files, client data and AI chats. Anyone signed in as that user can search them.",
     ["Decide whether Recall is allowed. If not, set the policy 'Turn off saving snapshots "
      "for use with Recall' (Group Policy or Intune).",
      "Where it stays on, set filters for sensitive apps and websites."]),
]
OTHER = ("DEV-99", "medium", "Other PC settings worth a look",
         "These settings were flagged by the PC check.", ["Review each item with whoever looks after the PC."])


def _clean(v, limit=300):
    return re.sub(r"[\x00-\x1f]+", " ", str(v))[:limit] if v is not None else ""


def load_device(path):
    """Read one Check-MyPC JSON file; returns None if it isn't one."""
    p = Path(path)
    if p.stat().st_size > MAX_FILE_BYTES:
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8-sig"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict) or doc.get("tool") != "Check-MyPC" or not isinstance(doc.get("rows"), list):
        return None
    rows = [{k: _clean(r.get(k)) for k in ("area", "check", "found", "status", "why")}
            for r in doc["rows"] if isinstance(r, dict) and r.get("status") in STATUSES]
    return {"device": _clean(doc.get("device") or p.stem, 60), "collected_at": _clean(doc.get("collected_at"), 40),
            "version": _clean(doc.get("version"), 20), "ran_as_admin": bool(doc.get("ran_as_admin")), "rows": rows}


def load_devices(patterns):
    """Expand globs (PowerShell passes them through unexpanded), keep the newest file per PC."""
    latest, skipped = {}, []
    for pat in patterns:
        for path in sorted(glob.glob(pat)) or [pat]:
            if not Path(path).is_file():
                skipped.append(path)
                continue
            d = load_device(path)
            if d is None:
                skipped.append(path)
            elif d["device"] not in latest or d["collected_at"] > latest[d["device"]]["collected_at"]:
                latest[d["device"]] = d
    return [latest[k] for k in sorted(latest)], skipped


def _rule_for(row):
    for rule in RULES:
        if row["area"] == rule[1] and re.search(rule[2], row["check"]):
            return rule
    return None


def device_findings(devices):
    if not devices:
        return []
    groups = {}            # id -> (meta, items, evidence)
    unknown, ai_apps = [], []
    for d in devices:
        name = d["device"]
        for r in d["rows"]:
            where = f"{name}: {r['check']}"
            if r["status"] == "CHECK":
                rule = _rule_for(r)
                if rule:
                    fid, area, _, sev, title, why, fix = rule
                    meta = (fid, sev, AREA, title, why, fix)
                else:
                    fid, sev, title, why, fix = OTHER
                    meta = (fid, sev, AREA, title, why, fix)
                g = groups.setdefault(fid, (meta, [], []))
                g[1].append(where)
                g[2].append(f"{where}: {r['found']}")
            elif r["status"] == "UNKNOWN":
                unknown.append(f"{where}: {r['found']}")
            elif r["status"] == "INFO" and r["check"].startswith("AI app: "):
                ai_apps.append(f"{name}: {r['check'][len('AI app: '):]}")

    out = []
    for fid, (meta, items, evidence) in groups.items():
        fid, sev, area, title, why, fix = meta
        pcs = len({i.split(': ')[0] for i in items})
        out.append(Finding(fid, sev, area, f"{title} ({pcs} of {len(devices)} PCs)", why, fix,
                           evidence, items, "PC setting"))
    if ai_apps:
        out.append(Finding(
            "AI-02", "low", "AI apps", f"{len(ai_apps)} AI desktop apps installed on PCs",
            "Desktop AI apps can read what people paste or open in them. The Microsoft 365 scan "
            "doesn't see these, because they don't need a company sign-in.",
            ["Compare this list with the approved AI tools in your AI use policy.",
             "Uninstall unapproved apps, or sign them in with a business account that "
             "doesn't train on your data."],
            ai_apps, ai_apps, "AI app on a PC"))
    if unknown:
        out.append(Finding(
            "DEV-00", "info", AREA, "Couldn't check some PC settings",
            "Some checks need an administrator PowerShell (disk encryption, Secure Boot, Recall).",
            ["Run Check-MyPC.ps1 again from an administrator PowerShell."], unknown))
    return out
