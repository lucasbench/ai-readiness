# Check-MyPC: the device part of the AI Readiness Scan

`Check-MyPC.ps1` is a read-only check of one Windows PC. It covers the
device side: how easy the PC is to break into, and what AI on the PC can
see. The Microsoft 365 scan covers the company side, and AI Guard covers
what people paste into AI chats.

## What it checks

| Area | Checks |
|---|---|
| Updates | When the last Windows update was installed |
| Antivirus | Which antivirus is active; Defender status if it is the one in use |
| Firewall | Each profile on, inbound blocked by default; network type |
| Exposure | Ports listening on the network; firewall rules that open commonly attacked ports to anyone |
| Remote access | Remote Desktop and Network Level Authentication; WinRM and SSH |
| File sharing | SMB version 1; shared folders open to Everyone or Guest |
| Accounts | Number of admins; built-in Administrator and Guest; UAC; automatic sign-in and a stored password (checks it exists, never reads it) |
| Disk | BitLocker and Secure Boot (need an administrator PowerShell) |
| **AI on this PC** | Windows Recall (saved snapshots, policy, installed); Copilot in Windows policy; AI desktop apps installed (ChatGPT, Claude, Copilot, Perplexity, Gemini, Ollama, LM Studio, Cursor, Otter and others) |

## Promises (enforced by `tests/test_devices.py`)

- **Read-only.** It only reads settings. It changes, installs and starts nothing.
  For Recall, it checks that the snapshot folder exists, never opens it.
- **Offline.** It never connects to the internet or scans other computers.
- **Writes only its report**, plus the JSON with `-Json`.
- **Hides names by default.** The computer name, user, account and share
  names become `THIS-PC`, `user`, `account-1`, `share-1`. In the JSON the PC
  is `PC-` plus a short code made from its Windows install id, so it keeps
  the same code next month. Use `-Label "Front desk"` to choose a name, or
  `-ShowNames` to keep the real ones.

## Run it on each PC

```powershell
powershell -ExecutionPolicy Bypass -File .\Check-MyPC.ps1 -Json -Label "Front desk"
```

It writes `pc-check-<date>.md` (to read) and `pc-check-<date>.json` (for the
report). Run it from an administrator PowerShell to include BitLocker,
Secure Boot and whether Recall is installed. It takes about 30 seconds.

## Make the report

Collect the JSON files from each PC, then:

```powershell
# PCs only (the free check): no Microsoft 365 tenant needed
.venv\Scripts\python.exe -m aiready devices pcs\*.json --name "Example Ltd" --save pcs\2026-12.json --out reports\pcs.html

# Next month: show what changed
.venv\Scripts\python.exe -m aiready devices pcs-jan\*.json --previous pcs\2026-12.json --out reports\pcs.html

# Together with a tenant scan, in one report
.venv\Scripts\python.exe -m aiready report snapshots\2026-11-18.json --devices pcs\*.json
```

The PC findings join the same score, the same "what to fix" list and the
same monthly "what changed" comparison as the Microsoft 365 findings.

## Limits

- Windows only. It doesn't see the router, phones, Macs or other devices.
- AI apps are found by name in the installed-programs list, so apps that are
  only websites, or portable apps that aren't installed, aren't seen.
  AI Guard covers the browser side.
- Recall is checked for the user who runs the script. Run it as each person
  who uses the PC, or as an administrator to see whether it is installed.
- Tested on one Windows 11 Home PC so far.
