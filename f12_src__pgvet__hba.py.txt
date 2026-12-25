"""Parser for PostgreSQL pg_hba.conf."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

HOST_TYPES = {"host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"}
LOCAL_TYPES = {"local"}
KNOWN_METHODS = {
    "trust",
    "reject",
    "scram-sha-256",
    "md5",
    "password",
    "gss",
    "sspi",
    "ident",
    "peer",
    "pam",
    "ldap",
    "radius",
    "cert",
    "krb5",
    "bsd",
}


class HbaError(ValueError):
    """A pg_hba.conf line could not be parsed."""


@dataclass
class HbaEntry:
    line: int
    kind: str
    databases: List[str]
    users: List[str]
    address: str = ""
    netmask: str = ""
    method: str = ""
    options: List[str] = field(default_factory=list)

    @property
    def is_host(self) -> bool:
        return self.kind in HOST_TYPES

    def subject(self) -> str:
        who = f"{'/'.join(self.databases)} {'/'.join(self.users)}"
        if not self.is_host:
            return f"{who} (local)"
        where = self.address if not self.netmask else f"{self.address} {self.netmask}"
        return f"{who} from {where}"


def _split_fields(line: str) -> List[str]:
    fields: List[str] = []
    buffer: List[str] = []
    quoted = False
    index = 0
    while index < len(line):
        char = line[index]
        if quoted:
            if char == '"':
                quoted = False
            elif char == "\\" and index + 1 < len(line):
                index += 1
                buffer.append(line[index])
            else:
                buffer.append(char)
        elif char == '"':
            quoted = True
        elif char == "#":
            break
        elif char in " \t\r":
            if buffer:
                fields.append("".join(buffer))
                buffer = []
        else:
            buffer.append(char)
        index += 1
    if quoted:
        raise HbaError("unterminated quote")
    if buffer:
        fields.append("".join(buffer))
    return fields


def _split_list(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _is_netmask(text: str) -> bool:
    parts = text.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def parse_hba(text: str) -> List[HbaEntry]:
    entries: List[HbaEntry] = []
    for number, raw in enumerate(text.splitlines(), 1):
        try:
            fields = _split_fields(raw)
        except HbaError as exc:
            raise HbaError(f"line {number}: {exc}") from None
        if not fields:
            continue
        kind = fields[0].lower()
        if kind in LOCAL_TYPES:
            if len(fields) < 4:
                raise HbaError(f"line {number}: local entry needs type, database, user and method")
            entries.append(
                HbaEntry(
                    line=number,
                    kind=kind,
                    databases=_split_list(fields[1]),
                    users=_split_list(fields[2]),
                    method=fields[3].lower(),
                    options=fields[4:],
                )
            )
        elif kind in HOST_TYPES:
            if len(fields) < 5:
                raise HbaError(f"line {number}: host entry needs type, database, user, address and method")
            rest = fields[3:]
            address = rest[0]
            netmask = ""
            if len(rest) >= 3 and _is_netmask(rest[1]):
                netmask = rest[1]
                method = rest[2].lower()
                options = rest[3:]
            else:
                method = rest[1].lower()
                options = rest[2:]
            entries.append(
                HbaEntry(
                    line=number,
                    kind=kind,
                    databases=_split_list(fields[1]),
                    users=_split_list(fields[2]),
                    address=address,
                    netmask=netmask,
                    method=method,
                    options=options,
                )
            )
        else:
            raise HbaError(f"line {number}: unknown connection type {fields[0]!r}")
    return entries


def netmask_prefix(mask: str) -> Optional[int]:
    parts = mask.split(".")
    if len(parts) != 4:
        return None
    try:
        numbers = [int(part) for part in parts]
    except ValueError:
        return None
    if any(number < 0 or number > 255 for number in numbers):
        return None
    bits = "".join(format(number, "08b") for number in numbers)
    if "01" in bits:
        return None
    return bits.count("1")


def address_prefix(entry: HbaEntry) -> Optional[int]:
    """Prefix length of the network the entry matches, or None when unknown."""
    if not entry.is_host:
        return None
    address = entry.address.lower()
    if address == "all":
        return 0
    if address in ("samehost", "samenet", "localhost"):
        return None
    if "/" in address:
        _, _, suffix = address.partition("/")
        try:
            return int(suffix)
        except ValueError:
            return None
    if entry.netmask:
        return netmask_prefix(entry.netmask)
    return 128 if ":" in address else 32


def is_loopback(entry: HbaEntry) -> bool:
    if not entry.is_host:
        return False
    address = entry.address.lower()
    if address in ("localhost",):
        return True
    host = address.split("/", 1)[0]
    if host == "::1":
        return True
    if host.startswith("127."):
        prefix = address_prefix(entry)
        return prefix is not None and prefix >= 8
    return False
