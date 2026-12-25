"""Reader for the handful of postgresql.conf settings pgvet cares about."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

SETTING_LINE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)\s*=?\s*(.*?)\s*$")

SIZE_UNITS = {
    "kb": 1024,
    "mb": 1024 ** 2,
    "gb": 1024 ** 3,
    "tb": 1024 ** 4,
}


@dataclass
class Setting:
    name: str
    value: str
    line: int


def _strip_comment(line: str) -> str:
    quoted = False
    out: List[str] = []
    for char in line:
        if char == "'":
            quoted = not quoted
        elif char == "#" and not quoted:
            break
        out.append(char)
    return "".join(out)


def _clean_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value.strip()


def parse_conf(text: str) -> List[Setting]:
    settings: List[Setting] = []
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = _strip_comment(raw).strip()
        if not stripped:
            continue
        match = SETTING_LINE.match(stripped)
        if not match:
            continue
        name, value = match.group(1), _clean_value(match.group(2))
        if not value:
            continue
        settings.append(Setting(name=name.lower(), value=value, line=number))
    return settings


def last_values(settings: List[Setting]) -> Dict[str, Setting]:
    """Postgres applies settings in order, so the last one wins."""
    values: Dict[str, Setting] = {}
    for setting in settings:
        values[setting.name] = setting
    return values


def parse_bool(value: str) -> Optional[bool]:
    text = value.strip().lower()
    if text in ("on", "true", "yes", "1"):
        return True
    if text in ("off", "false", "no", "0"):
        return False
    return None


def parse_size(value: str) -> Optional[int]:
    text = value.strip().lower().replace(" ", "")
    match = re.match(r"^(\d+(?:\.\d+)?)([a-z]*)$", text)
    if not match:
        return None
    number = float(match.group(1))
    unit = match.group(2) or "b"
    if unit in ("b", "byte", "bytes"):
        return int(number)
    if unit in SIZE_UNITS:
        return int(number * SIZE_UNITS[unit])
    if unit == "tb":
        return int(number * SIZE_UNITS["tb"])
    return None


def parse_int(value: str) -> Optional[int]:
    text = value.strip().lower().replace("_", "")
    match = re.match(r"^(-?\d+)", text)
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def parse_list(value: str) -> List[str]:
    text = value.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    return [part.strip().strip("'\"") for part in text.split(",") if part.strip()]


def parse_kv_options(options: List[str]) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    for option in options:
        if "=" in option:
            key, _, value = option.partition("=")
            pairs.append((key.strip().lower(), value.strip().strip("'\"")))
        else:
            pairs.append((option.strip().lower(), ""))
    return pairs
