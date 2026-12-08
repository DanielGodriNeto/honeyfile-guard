"""Pure XML parser for Windows Security Event ID 4663."""

from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass

READ_DATA_MASK = 0x1


@dataclass(frozen=True, slots=True)
class AccessEvent:
    """Parsed Security Event 4663 object access record."""

    process_id: int
    process_name: str
    object_name: str
    access_mask: int
    time_created: str = ""


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_int(value: str | None) -> int | None:
    if not value:
        return None
    text = value.strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    except ValueError:
        return None


def normalize_path(path: str) -> str:
    """Normalize a Windows path for case-insensitive comparison."""
    return os.path.normcase(os.path.normpath(path.strip()))


def parse_event_4663(xml_str: str) -> AccessEvent | None:
    """Parse a Windows Event Log XML string and return AccessEvent if EventID == 4663."""
    if not xml_str or not xml_str.strip():
        return None
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    event_id: int | None = None
    time_created = ""
    fields: dict[str, str] = {}

    for elem in root.iter():
        tag = _local_name(elem.tag)
        if tag == "EventID" and elem.text:
            event_id = _parse_int(elem.text)
        elif tag == "TimeCreated":
            time_created = elem.attrib.get("SystemTime", "")
        elif tag == "Data":
            name = elem.attrib.get("Name")
            if name:
                fields[name] = (elem.text or "").strip()

    if event_id != 4663:
        return None

    pid = _parse_int(fields.get("ProcessId"))
    access_mask = _parse_int(fields.get("AccessMask"))
    object_name = fields.get("ObjectName", "")
    process_name = fields.get("ProcessName", "")

    if pid is None or access_mask is None or not object_name:
        return None

    return AccessEvent(
        process_id=pid,
        process_name=process_name,
        object_name=object_name,
        access_mask=access_mask,
        time_created=time_created,
    )


def should_trigger(event: AccessEvent, honeyfiles_set: set[str]) -> bool:
    """Return True if the event represents a ReadData access on a monitored honeyfile."""
    if (event.access_mask & READ_DATA_MASK) == 0:
        return False
    return normalize_path(event.object_name) in honeyfiles_set
