"""Optional permission-to-API context for compact behavior graphs."""

from functools import lru_cache
import json
import os
from pathlib import Path
import re


def permission_api_key(value):
    """Normalize mapping entries and Android method symbols to one key."""
    text = str(value or "").strip().lower()
    if "::" in text:
        text = text.split("::", 1)[1]
    text = text.replace("landroid/", "android/")
    text = text.replace("lcom/", "com/")
    text = text.replace(";->", ".").replace("/", ".")
    text = text.replace("->", ".").strip(";.")
    return re.sub(r"[^a-z0-9_$.]", "", text)


@lru_cache(maxsize=1)
def load_permission_api(path=None):
    """Load permission API mappings without using NativeSpecter cache files."""
    configured = path or os.environ.get("NATIVESPECTER_PERMISSION_API")
    candidates = [Path(configured)] if configured else []
    candidates.extend([
        Path("/home/rabby/Permission Mapper/bak/permission_api.json"),
        Path(__file__).with_name("data") / "permission_api.json",
    ])
    source = next((candidate for candidate in candidates if candidate.is_file()), None)
    if source is None:
        return {}
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    result = {}
    for permission, entries in raw.items() if isinstance(raw, dict) else ():
        for entry in entries if isinstance(entries, list) else ():
            key = permission_api_key(entry)
            if key:
                result.setdefault(key, set()).add(str(permission))
    return {key: tuple(sorted(values)) for key, values in result.items()}
