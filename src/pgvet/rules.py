"""Rules for pgvet: pg_hba.conf access rules and postgresql.conf security settings."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .hba import HbaEntry, address_prefix, is_loopback, parse_hba
from .pgconf import (
    Setting,
    last_values,
    parse_bool,
    parse_kv_options,
    parse_list,
    parse_conf,
)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "trust-remote": "high",
    "trust-local": "medium",
    "password-cleartext": "high",
    "md5-auth": "medium",
    "catch-all-user-db": "medium",
    "replication-broad": "high",
    "hostnossl-all": "medium",
    "ldap-no-tls": "medium",
    "cert-clientcert-unverified": "medium",
    "duplicate-rule": "low",
    "listen-all": "medium",
    "ssl-disabled": "high",
    "ssl-min-protocol-old": "medium",
    "password-encryption-md5": "medium",
    "log-connections-off": "low",
    "log-statement-none": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

HBA_RULES = {
    "trust-remote",
    "trust-local",
    "password-cleartext",
    "md5-auth",
    "catch-all-user-db",
    "replication-broad",
    "hostnossl-all",
    "ldap-no-tls",
    "cert-clientcert-unverified",
    "duplicate-rule",
}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, line: int, message: str, subject: str = "", source: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
        source=source,
    )


def _option_map(options: List[str]) -> Dict[str, str]:
    return {key: value for key, value in parse_kv_options(options)}


def _key(entry: HbaEntry) -> Tuple[str, Tuple[str, ...], Tuple[str, ...], str, str, str]:
    return (
        entry.kind,
        tuple(sorted(entry.databases)),
        tuple(sorted(entry.users)),
        entry.address.lower(),
        entry.netmask,
        entry.method,
    )


def analyse_hba(text: str) -> List[Finding]:
    findings: List[Finding] = []
    seen: Dict[Tuple, int] = {}

    for entry in parse_hba(text):
        subject = entry.subject()
        options = _option_map(entry.options)
        loopback = is_loopback(entry)
        prefix = address_prefix(entry)

        if entry.is_host and entry.method == "trust" and not loopback:
            findings.append(
                _finding(
                    "trust-remote",
                    entry.line,
                    "trust lets anyone from this address connect as the listed users without a password",
                    subject,
                )
            )
        if entry.kind == "local" and entry.method == "trust":
            findings.append(
                _finding(
                    "trust-local",
                    entry.line,
                    "local trust skips authentication for any local process that can reach the socket",
                    subject,
                )
            )
        if entry.method == "password" and entry.kind in ("host", "hostnossl"):
            findings.append(
                _finding(
                    "password-cleartext",
                    entry.line,
                    "the password method sends the password without channel encryption; use scram-sha-256 or hostssl",
                    subject,
                )
            )
        if entry.method == "md5":
            findings.append(
                _finding(
                    "md5-auth",
                    entry.line,
                    "md5 authentication is deprecated; scram-sha-256 is the supported password method",
                    subject,
                )
            )
        wide = entry.address.lower() == "all" or (prefix is not None and prefix <= 8)
        if entry.is_host and "all" in entry.databases and "all" in entry.users and wide and not loopback:
            findings.append(
                _finding(
                    "catch-all-user-db",
                    entry.line,
                    "one rule opens every database to every user from a non-loopback address",
                    subject,
                )
            )
        if entry.is_host and "replication" in entry.databases and "all" in entry.users and not loopback:
            findings.append(
                _finding(
                    "replication-broad",
                    entry.line,
                    "replication is open to every user from a non-loopback address",
                    subject,
                )
            )
        if (
            entry.kind == "hostnossl"
            and "all" in entry.databases
            and "all" in entry.users
            and not loopback
        ):
            findings.append(
                _finding(
                    "hostnossl-all",
                    entry.line,
                    "hostnossl refuses TLS for this connection; the session is always in clear text",
                    subject,
                )
            )
        if entry.method == "ldap" and options.get("ldaptls", "0") != "1":
            findings.append(
                _finding(
                    "ldap-no-tls",
                    entry.line,
                    "ldap authentication without ldaptls=1 sends the bind password to the directory in clear text",
                    subject,
                )
            )
        if entry.method == "cert" and options.get("clientcert") != "verify-full":
            findings.append(
                _finding(
                    "cert-clientcert-unverified",
                    entry.line,
                    "cert authentication without clientcert=verify-full does not check the user name in the certificate",
                    subject,
                )
            )

        key = _key(entry)
        if key in seen:
            findings.append(
                _finding(
                    "duplicate-rule",
                    entry.line,
                    f"same rule already appears on line {seen[key]}; pg_hba.conf uses the first match, so this line is dead",
                    subject,
                )
            )
        else:
            seen[key] = entry.line

    return findings


def analyse_conf(text: str) -> List[Finding]:
    settings = parse_conf(text)
    values = last_values(settings)
    findings: List[Finding] = []

    def add(rule: str, setting: Optional[Setting], message: str, default_line: int = 0) -> None:
        line = setting.line if setting else default_line
        findings.append(_finding(rule, line, message))

    listen = values.get("listen_addresses")
    if listen:
        hosts = parse_list(listen.value)
        if "*" in hosts or "0.0.0.0" in hosts or "::" in hosts:
            add("listen-all", listen, f"listen_addresses = {listen.value} listens on every interface")
    ssl = values.get("ssl")
    if ssl is None or parse_bool(ssl.value) is False:
        add(
            "ssl-disabled",
            ssl,
            "ssl is off, so no client connection is encrypted" if ssl else "ssl is not enabled (default off); no client connection is encrypted",
        )
    min_proto = values.get("ssl_min_protocol_version")
    if min_proto and min_proto.value.strip().lower() in ("tlsv1", "tlsv1.1"):
        add("ssl-min-protocol-old", min_proto, f"ssl_min_protocol_version = {min_proto.value} allows obsolete TLS")
    enc = values.get("password_encryption")
    if enc and enc.value.strip().lower() == "md5":
        add("password-encryption-md5", enc, "password_encryption = md5 stores new passwords as md5 hashes")
    log_conn = values.get("log_connections")
    if log_conn is None or parse_bool(log_conn.value) is False:
        add("log-connections-off", log_conn, "log_connections is off, so successful logins leave no record")
    log_stmt = values.get("log_statement")
    if log_stmt is None or log_stmt.value.strip().lower() == "none":
        add("log-statement-none", log_stmt, "log_statement is none, so statements sent by clients are not logged")

    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.line, f.rule),
    )
