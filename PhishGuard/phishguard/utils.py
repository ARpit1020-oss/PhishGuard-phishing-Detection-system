from __future__ import annotations

from datetime import datetime, timezone


def parse_iso(s):
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def fmt_dt(s, with_tz=True, ms=False):
    """UTC ISO string -> server-local time, e.g. '2026-12-10 14:32:05 IST'."""
    dt = parse_iso(s)
    if not dt:
        return "-"
    loc = dt.astimezone()
    out = loc.strftime("%Y-%m-%d %H:%M:%S") + (f".{loc.microsecond // 1000:03d}" if ms else "")
    return out + (" " + (loc.strftime("%Z") or "") if with_tz else "")


def fmt_date(s):
    dt = parse_iso(s)
    return dt.astimezone().strftime("%Y-%m-%d") if dt else "-"


def fmt_time(s):
    dt = parse_iso(s)
    return dt.astimezone().strftime("%H:%M:%S %Z").strip() if dt else "-"


def fmt_duration(ms):
    if ms is None:
        return "-"
    return f"{ms} ms" if ms < 1000 else f"{ms / 1000:.1f} s"


STATUS_META = {
    "SAFE": {"label": "SAFE", "cls": "success", "hex": "#22c55e", "text": "Legitimate website"},
    "DANGER": {"label": "DANGER", "cls": "danger", "hex": "#ef4444", "text": "Phishing / malicious website"},
    "SUSPICIOUS": {"label": "SUSPICIOUS", "cls": "warning", "hex": "#f59e0b", "text": "Potentially suspicious website"},
    "UNKNOWN": {"label": "UNKNOWN", "cls": "secondary", "hex": "#94a3b8", "text": "Insufficient information to verify"},
}
