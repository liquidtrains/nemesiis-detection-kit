# Were we already compromised? — retrospective hunt for CVE-2026-142748 (NemesIIS)

The rest of this kit catches exploitation **going forward**. This runbook answers the other
question: **was this host exploited *before* we patched or deployed detection?** NemesIIS was
reported to Microsoft on **2026-12-02**, a public PoC and in-the-wild exploitation were
reported on **2026-12-09**, and scanning often precedes disclosure — so assume your exposure
window opened before you were watching, and hunt the artifacts that *persist* after the event.

Run this on every IIS host, **and on Exchange and SharePoint servers** (they share the
vulnerable code path). Everything here is read-only.

## The first check: your own historical web logs

Any NemesIIS **marker hit against an unpatched host is a possible compromise** and warrants
host forensics. Do **not** use the HTTP status to decide success: the injected code runs with
access to `HttpContext.Current.Response` and can return any status it likes (published PoCs
return 200 only because they call `Response.End`), so a **2xx does not confirm success and a
404/500 does not clear the host**. Treat 2xx as a reason to raise priority, nothing more.

```sh
# Scan ALL retained IIS logs, not just recent ones:
python3 -I tools/iis_log_scan.py scan "C:\inetpub\logs\LogFiles\W3SVC*\*.log" > hits.jsonl
python3 -I tools/iis_log_scan.py summarize hits.jsonl
```

The summary flags hits that returned 2xx (`status_2xx`) to help you triage, with that caveat.
The status-independent confirmation of a *successful* exploit is on the host, not in the
access log: `w3wp.exe` spawning `vbc.exe` (the VB compiler) around the request time, and new
assemblies written to the ASP.NET compile cache — see Step 2. Note: if logs were
rotated/trimmed inside the exposure window, absence of hits is **not** absence of compromise.

## Step 1 — historical log review (network/edge)

- **IIS logs:** the scan above. Widen the date range to cover **2026-11-25 onward** at least.
- **SIEM:** run the web-marker queries with a long lookback — change `ago(7d)` to
  `ago(45d)` in `detections/siem-edr/sentinel-nemesiis-web.kql`, and the Splunk equivalent to
  `earliest=-45d` — and sort by `sc_status`/`scStatus` to surface 2xx responses first.
- **WAF / reverse-proxy / CDN logs:** search the same markers upstream of IIS; they often
  retain longer and may capture requests IIS logging dropped.

## Step 2 — host forensics (on each IIS/Exchange/SharePoint box)

```powershell
powershell -ExecutionPolicy Bypass -File tools\nemesiis_host_triage.ps1 -Days 45 -JsonOut triage.json
```

It hunts the artifacts that outlive the request:

| Artifact | Why it persists | Confidence |
|---|---|---|
| Injected generated source in **Temporary ASP.NET Files** (`...\v4.0.30319\Temporary ASP.NET Files\`) containing curly quotes / U+2028 or a `#ExternalSource` line pointing at `WinSxS\...aspnet_webadmin\default.aspx` | ASP.NET caches the compiled page source on disk | **High** — this is the smoking gun of a NemesIIS compile |
| **Web shells** in site roots (`.aspx/.ashx/.asmx/.asax` written in the window with execution primitives) | Attacker drops persistence after RCE | High |
| `.NET` error **"Cannot use a leading .. to exit above the top directory"** in the Application log | Raised by the traversal gadget | Medium (attempts, successful or not) |
| **`C:\Windows\TEMP\o_[a-z0-9]{6}.txt`** files — the two-request loader's redirected command output | Huntress: the loader reads the file back over HTTP and does not always delete it | **High** — contents name the commands that ran |
| **`w3wp.exe → cmd/powershell/…`** in the Sysmon operational log | Post-exploitation command execution | High (only if Sysmon was running then) |

## Step 3 — persistence & lateral-movement check (manual)

If any Step 1/2 lead fires, assume execution as the app-pool identity and look for what an
operator does next (none of these are NemesIIS-specific — they are standard post-RCE):

- New or modified **scheduled tasks**, **services**, **Run/RunOnce** keys, **WMI event
  subscriptions**, **IIS modules/handlers**, and **new local/domain accounts** created in the
  window.
- Unexpected outbound connections from `w3wp.exe` (C2, tool download) in EDR/firewall logs.
- Credential access: LSASS access, `ntds.dit`/registry hive dumps, on Exchange the mailbox
  export / `MSExchange` management traces.
- Review EDR process-tree history for `w3wp.exe` children back to the start of the window.

## Step 4 — triage & escalate

- **Confirmed-execution evidence** — `w3wp.exe → vbc.exe` or `w3wp.exe → shell/LOLBin`,
  injected source in the compile cache, new assemblies written at exploit time, or a web
  shell → treat the host as compromised: isolate it, preserve the IIS logs / Temporary
  ASP.NET Files / event logs, and run full IR. Patching a box that was already popped does
  not evict the attacker.
- **Marker hits in the logs but no host artifact** → do **not** downgrade this on the basis
  of a 404/500 status alone (the payload chooses the status). It means at minimum you were
  targeted; on an unpatched host treat it as possible compromise, do the Step 2 host sweep
  with admin rights, patch, keep detections live, and re-scan after a few days.
- **Nothing found** → not a clean bill of health if logs were short, the host sweep ran
  without admin rights, or ASP.NET debug was off (generated source is not retained). Patch,
  deploy the WAF/IDS + EDR rules, and keep `iis_log_scan.py` in your log pipeline.

## Preserve before you remediate

If you find a lead, capture (don't delete): the IIS logs for the site, the `Temporary
ASP.NET Files` tree, the Application + Security + Sysmon event logs, and a memory/triage
image if your process calls for it. Then remediate.
