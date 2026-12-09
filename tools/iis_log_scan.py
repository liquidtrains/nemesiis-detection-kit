#!/usr/bin/env python3
"""
nemesiis-detection-kit - IIS log scanner for CVE-2026-142748 (NemesIIS).

Scans IIS W3C extended logs (or any text with URL-looking tokens) for the request-path
artifacts of the NemesIIS ASP.NET RCE, and emits one JSON line per hit, tagged with the
markers matched and a severity. Standard-library only; read-only; no network.

Run it against YOUR OWN server logs for incident triage after the Dec 2026 patch:

    python3 -I iis_log_scan.py scan C:\\inetpub\\logs\\LogFiles\\W3SVC1\\*.log
    python3 -I iis_log_scan.py scan /var/log/iis/u_ex*.log > hits.jsonl
    python3 -I iis_log_scan.py summarize hits.jsonl

Markers and provenance: ../detections/CVE-2026-142748-IOCs.md.
"""

from __future__ import annotations

import glob
import json
import re
import sys
from collections import Counter
from urllib.parse import unquote

# Breakout characters (the VB.NET codegen injection): curly quotes + line separator.
RAW_BREAKOUT_CHARS = "\u201c\u201d\u2028\uff02"
ENCODED_BREAKOUT_RE = re.compile(r"%E2%80%(?:9C|9D|A8)|%u(?:201C|201D|2028)|%uFF02", re.I)
TARGET_RE = re.compile(r"winsxs|aspnet_webadmin", re.I)
THREEDOT_RE = re.compile(r"/\.{3,}(?:/|%|\\|$)")
COOKIELESS_SMUGGLE_RE = re.compile(
    r"/\((?:X|S|F|A|C|D)\([^)]*\)\)/(?::|\.{3}|[^ ?]*(?:\.\.\?|\\\.\.))", re.I)
BACKSLASH_TRAVERSAL_RE = re.compile(r"\.\.\?\\|\\\.\.\\")
COOKIELESS_TOKEN_RE = re.compile(r"/\((?:X|S|F|A|C|D)\([^)]*\)\)/", re.I)

# Huntress SOC additions (2026-12-09). ASP.NET writes the request path into the
# generated page, so the injected VB source is itself logged in the URL, and every
# observed request shares a ":",1)" path prefix. The WinSxS target sits behind a
# run of 7-8 dot segments, and the two-request loader reads its output file back.
PATH_PREFIX_RE = re.compile(r"^/(?:\([XSACDF]\([^)]*\)\)/)?:[\u201c\u201d\u201e\uff02]?,1\)")
VB_CODEGEN_RE = re.compile(
    r"(?:Shared\s+Sub\s+New.*HttpContext\.Current\.Response"
    r"|Sub\s+R\(__ctrl\)\s*#Const\s+P=1)")
VB_CODEGEN_PLUS_RE = re.compile(
    r"(?:Shared\+Sub\+New.*HttpContext\.Current\.Response"
    r"|Sub\+R\(__ctrl\)\+#Const\+P=1)")
WINSXS_DOTRUN_RE = re.compile(
    r"(?:/\.\.\.){6,9}/[^?]*aspnet_webadmin[^/?]*/default\.aspx", re.I)
# Requires a digit in the token so ordinary names such as "o_report.txt" do not
# match; a random 6-char [a-z0-9] token contains one ~87% of the time.
LOADER_OUTPUT_RE = re.compile(
    r"/o_(?=[a-z0-9]{6}\.txt)(?=[a-z0-9]*[0-9])[a-z0-9]{6}\.txt", re.I)

# Huntress hunt signals (supporting, not proof on their own):
#   - a literal "?" inside the path (the path/query-confusion gadget) and a
#     "?\\" pair left behind by it;
#   - a padding-only path of one character repeated, 250-298 chars long;
#   - an exploit request with no User-Agent at all.
QUESTION_IN_PATH_RE = re.compile(r"\?(?:%5c|\\)", re.I)
PADDING_PATH_RE = re.compile(r"/(.)\1{199,}")
PADDING_RANGE = (250, 298)

# Huntress: several requests within a second carrying the same payload but different
# WinSxS component folder names, typically 404 then 200. The folder that resolves
# depends on the OS build, so one 404 proves nothing - the *enumeration* is the signal.
WINSXS_FOLDER_RE = re.compile(r"/winsxs/([^/?#]+)", re.I)
ENUMERATION_WINDOW_HITS = 2

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def is_2xx(status: str) -> bool:
    """True if the HTTP status is 2xx. A 2xx response does NOT confirm the exploit succeeded:
    injected code controls HttpContext.Current.Response and can return any status, and a
    non-2xx response does NOT clear the host. 2xx only RAISES triage priority. See
    ../hunting/COMPROMISE-ASSESSMENT.md."""
    return bool(re.match(r"2\d\d$", (status or "").strip()))


def decode(uri: str) -> str:
    """URL-decode %uXXXX escapes then standard %XX (UTF-8). Best-effort, never raises."""
    def _u(m: "re.Match[str]") -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    text = re.sub(r"%u([0-9A-Fa-f]{4})", _u, uri)
    try:
        return unquote(text, errors="replace")
    except Exception:
        return text


def classify(uri: str, stem: str | None = None, user_agent: str | None = None) -> tuple[list[str], str]:
    """Return (markers, severity) for a request URI (raw, as logged).

    ``stem`` is the logged path field when the caller has it (W3C splits path from
    query, so a question mark inside the stem is itself the gadget); ``user_agent``
    is passed only when the caller has the field.
    """
    raw = uri
    dec = decode(uri)
    both = raw + "\n" + dec
    markers: list[str] = []

    breakout = bool(ENCODED_BREAKOUT_RE.search(raw)) or any(c in dec for c in RAW_BREAKOUT_CHARS)
    if breakout:
        markers.append("unicode_quote_breakout")
    if TARGET_RE.search(both):
        markers.append("winsxs_aspnet_webadmin")
    threedot = bool(THREEDOT_RE.search(dec)) or "/..." in dec
    if threedot:
        markers.append("three_dot_traversal")
    cookieless = bool(COOKIELESS_SMUGGLE_RE.search(dec))
    if cookieless:
        markers.append("cookieless_smuggle")
    backslash = bool(BACKSLASH_TRAVERSAL_RE.search(dec))
    if backslash:
        markers.append("backslash_traversal")

    prefix = bool(PATH_PREFIX_RE.search(dec))
    if prefix:
        markers.append("path_prefix_marker")
    codegen = bool(VB_CODEGEN_RE.search(dec) or VB_CODEGEN_PLUS_RE.search(raw))
    if codegen:
        markers.append("vb_codegen_inject")
    winsxs_target = bool(WINSXS_DOTRUN_RE.search(dec))
    if winsxs_target:
        markers.append("winsxs_default_aspx")
    if LOADER_OUTPUT_RE.search(both):
        markers.append("loader_output_readback")

    path_field = stem if stem is not None else uri.split("?", 1)[0]
    if QUESTION_IN_PATH_RE.search(dec):
        markers.append("question_in_path")
    if PADDING_PATH_RE.search(path_field) and PADDING_RANGE[0] <= len(uri) <= PADDING_RANGE[1]:
        markers.append("padding_only_path")
    if user_agent is not None and user_agent.strip() in ("", "-"):
        markers.append("no_user_agent")

    longpath = len(raw) > 259 and (
        threedot or backslash or prefix or codegen or bool(COOKIELESS_TOKEN_RE.search(dec)))
    if longpath:
        markers.append("long_path_bypass")

    if not markers:
        severity = "info"
    elif (
        breakout
        or prefix
        or codegen
        or winsxs_target
        or "winsxs_aspnet_webadmin" in markers
        or (cookieless and threedot)
    ):
        severity = "critical"
    elif threedot or cookieless or backslash or "loader_output_readback" in markers:
        severity = "high"
    else:
        severity = "medium"
    return markers, severity


class W3CParser:
    """Incremental IIS W3C extended-log parser; tracks the current #Fields header."""

    def __init__(self) -> None:
        self.fields: list[str] = []

    def parse(self, line: str) -> dict | None:
        line = line.rstrip("\r\n")
        if not line:
            return None
        if line.startswith("#"):
            if line[1:].lower().startswith("fields:"):
                self.fields = line.split(":", 1)[1].split()
            return None
        parts = line.split(" ")
        row: dict = {}
        if self.fields and len(parts) >= len(self.fields):
            row = dict(zip(self.fields, parts))
        # Build the request URI from W3C fields when present, else recover a token.
        stem = row.get("cs-uri-stem", "")
        query = row.get("cs-uri-query", "")
        if stem:
            uri = stem if query in ("", "-") else f"{stem}?{query}"
        else:
            m = re.search(r"\s(/\S*)", line)
            uri = m.group(1) if m else ""
        if not uri:
            return None
        return {
            "date": row.get("date", ""),
            "time": row.get("time", ""),
            "c_ip": row.get("c-ip", row.get("c-ip(x-forwarded-for)", "")),
            "method": row.get("cs-method", ""),
            "status": row.get("sc-status", ""),
            "user_agent": row.get("cs(User-Agent)", ""),
            "uri": uri,
            "stem": stem or uri,
        }


def winsxs_folder(uri: str) -> str | None:
    """The WinSxS component folder a request names, lower-cased, or None."""
    m = WINSXS_FOLDER_RE.search(uri or "")
    return m.group(1).lower() if m else None


def find_folder_enumeration(events: list[dict]) -> list[tuple]:
    """Group hits by (source, date, second) and return those naming 2+ distinct
    WinSxS component folders. A build-specific folder is guessed, so a run of
    folder names inside one second is the enumeration signal, not any single 404."""
    seen: dict[tuple, set] = {}
    for e in events:
        folder = winsxs_folder(e.get("uri", ""))
        if folder:
            seen.setdefault((e.get("c_ip", ""), e.get("date", ""), e.get("time", "")), set()).add(folder)
    return sorted((k, v) for k, v in seen.items() if len(v) >= ENUMERATION_WINDOW_HITS)


def clip(s: str, n: int = 2048) -> str:
    return s if len(s) <= n else s[:n] + "...[truncated]"


def scan(paths: list[str]) -> int:
    files: list[str] = []
    for p in paths:
        files.extend(glob.glob(p)) if any(c in p for c in "*?[") else files.append(p)
    hits = 0
    for path in files:
        parser = W3CParser()
        stream = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
        try:
            for n, line in enumerate(stream, 1):
                row = parser.parse(line)
                if row is None:
                    continue
                markers, severity = classify(row["uri"], row.get("stem"), row.get("user_agent"))
                if not markers:
                    continue
                hits += 1
                event = {
                    "source_file": path,
                    "line": n,
                    "date": row["date"],
                    "time": row["time"],
                    "c_ip": row["c_ip"],
                    "method": row["method"],
                    "status": row["status"],
                    "user_agent": clip(row["user_agent"], 256),
                    "uri": clip(row["uri"]),
                    "markers": markers,
                    "severity": severity,
                    "status_2xx": is_2xx(row["status"]),
                }
                print(json.dumps(event, ensure_ascii=False, separators=(",", ":")))
        finally:
            if stream is not sys.stdin:
                stream.close()
    print(f"# scanned {len(files)} file(s), {hits} hit(s)", file=sys.stderr)
    return 0


def summarize(path: str) -> int:
    with open(path, encoding="utf-8") as fh:
        events = [json.loads(ln) for ln in fh if ln.strip() and not ln.startswith("#")]
    if not events:
        print("no events")
        return 0
    sev = Counter(e["severity"] for e in events)
    markers = Counter(m for e in events for m in e["markers"])
    srcs = Counter(e["c_ip"] for e in events)
    s2xx = [e for e in events if e.get("status_2xx")]
    print(f"events: {len(events)}")
    if s2xx:
        print(f"*** {len(s2xx)} hit(s) returned HTTP 2xx - raise triage priority. NOTE: 2xx does NOT confirm success (payload controls the status) and non-2xx does NOT clear a host ***")
    print("by severity: " + ", ".join(f"{k}={sev[k]}" for k in sorted(sev, key=SEVERITY_RANK.get, reverse=True)))
    print("by marker:")
    for marker, n in markers.most_common():
        print(f"  {marker:26} {n}")
    print("top source IPs:")
    for ip, n in srcs.most_common(10):
        print(f"  {ip or '(unknown)':20} {n}")
    enum = find_folder_enumeration(events)
    if enum:
        print(f"*** WinSxS component-folder enumeration: {len(enum)} source/second combination(s) "
              f"named {ENUMERATION_WINDOW_HITS}+ different folders - a build guess, not a patch check ***")
        for (ip, date, time), folders in enum:
            print(f"    {date} {time} {ip or '(unknown)'}  {len(folders)} folders")
    worst = [e for e in events if e["severity"] in ("critical", "high")]
    if worst:
        print("critical/high hits:")
        for e in worst[-25:]:
            print(f"  {e['date']} {e['time']}  {e['severity']:8} {e['c_ip']:15} {','.join(e['markers'])}")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in ("scan", "summarize"):
        sys.stderr.write(__doc__ or "")
        return 2
    if argv[1] == "scan":
        if len(argv) < 3:
            sys.stderr.write("usage: iis_log_scan.py scan <logfile|glob|-> ...\n")
            return 2
        return scan(argv[2:])
    return summarize(argv[2])


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
