import re

DEFAULT_UPDATE = {
    "enabled": False,
    "versionCode": 2,
    "versionName": "",
    "title": "UPDATE AVAILABLE",
    "message": "",
    "buttonText": "UPDATE NOW",
    "url": "",
    "force": False,
}

DEFAULT_MAINTENANCE = {
    "enabled": False,
    "title": "MAINTENANCE",
    "message": "We are performing scheduled maintenance. Please try again shortly.",
    "endsAt": "",
}


def _flag(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def _text(value, limit, fallback=""):
    if value is None:
        return fallback
    s = str(value).replace("\r\n", "\n").replace("\r", "\n").strip()
    if not s:
        return fallback
    return s[:limit]


def _safe_url(value):
    url = _text(value, 500)
    if url and not re.match(r"^(https?://|tg://)", url, re.I):
        return ""
    return url


def update_section(value):
    """Return a clean, stable update settings object (never mutates input)."""
    d = value if isinstance(value, dict) else {}
    try:
        code = int(d.get("versionCode", DEFAULT_UPDATE["versionCode"]))
    except (TypeError, ValueError):
        code = DEFAULT_UPDATE["versionCode"]
    code = max(0, min(999999999, code))
    return {
        "enabled": _flag(d.get("enabled", False)),
        "versionCode": code,
        "versionName": _text(d.get("versionName"), 40),
        "title": _text(d.get("title"), 80, DEFAULT_UPDATE["title"]),
        "message": _text(d.get("message"), 2000, DEFAULT_UPDATE["message"]),
        "buttonText": _text(d.get("buttonText"), 40, DEFAULT_UPDATE["buttonText"]),
        "url": _safe_url(d.get("url")),
        "force": _flag(d.get("force", False)),
    }


def maintenance_section(value):
    """Return a clean, stable maintenance settings object (never mutates input)."""
    d = value if isinstance(value, dict) else {}
    return {
        "enabled": _flag(d.get("enabled", False)),
        "title": _text(d.get("title"), 80, DEFAULT_MAINTENANCE["title"]),
        "message": _text(d.get("message"), 2000, DEFAULT_MAINTENANCE["message"]),
        "endsAt": _text(d.get("endsAt"), 80),
    }
