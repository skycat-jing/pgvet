# pgvet

Static review of PostgreSQL `pg_hba.conf` and `postgresql.conf`. It reads the
files without connecting to a server and points at the access rules and settings
that leave a database open: `trust` from a network, cleartext `password` over a
plain host line, `all` databases for `all` users from `0.0.0.0/0`, replication
open to everyone, LDAP without TLS, `ssl = off`, md5 password hashing, and a
few more.

Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `trust-remote` | high | `trust` for a non-loopback address. |
| `password-cleartext` | high | `password` on a `host` or `hostnossl` line sends the password in clear text. |
| `replication-broad` | high | Replication is open to every user from a non-loopback address. |
| `trust-local` | medium | `local ... trust` skips authentication for any local process. |
| `md5-auth` | medium | `md5` is deprecated; use `scram-sha-256`. |
| `catch-all-user-db` | medium | `all` databases and `all` users from a wide network (`/8` or broader, or `all`). |
| `hostnossl-all` | medium | `hostnossl` for all users and databases: the session never uses TLS. |
| `ldap-no-tls` | medium | `ldap` without `ldaptls=1`. |
| `cert-clientcert-unverified` | medium | `cert` without `clientcert=verify-full`. |
| `listen-all` | medium | `listen_addresses` includes `*`, `0.0.0.0` or `::`. |
| `ssl-disabled` | high | `ssl` is off, or never set (the default is off). |
| `ssl-min-protocol-old` | medium | `ssl_min_protocol_version` is `TLSv1` or `TLSv1.1`. |
| `password-encryption-md5` | medium | `password_encryption = md5`. |
| `duplicate-rule` | low | The same rule appears twice; the later one is dead because the first match wins. |
| `log-connections-off` | low | `log_connections` is off or unset. |
| `log-statement-none` | low | `log_statement` is `none` or unset. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m pgvet --help
```

## Usage

```console
$ pgvet /etc/postgresql/16/main/pg_hba.conf /etc/postgresql/16/main/postgresql.conf
$ pgvet examples/
$ pgvet pg_hba.conf --format json
$ pgvet pg_hba.conf --fail-on medium
```

Files are classified by name: anything with `pg_hba` in the name or ending in
`.hba` is read as `pg_hba.conf`; `postgresql.conf`, `postgresql.auto.conf` and
other `.conf` files are read as `postgresql.conf`. A directory is scanned for
those names.

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file or a `pg_hba.conf` line that could not be parsed.

## Example

`examples/pg_hba.conf`:

```pg_hba
# pg_hba.conf example with the usual problems
# TYPE  DATABASE  USER  ADDRESS  METHOD

local   all             postgres                                peer
local   all             all                                     trust

host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             0.0.0.0/0               md5
host    all             all             ::/0                    password
host    all             all             10.0.0.0/8              trust
host    replication     all             0.0.0.0/0               scram-sha-256
hostnossl all           all             192.168.1.0/24          scram-sha-256
host    all             all             10.0.0.0/8              trust
host    all             all             10.1.0.0/16             ldap ldapserver=ldap.example.com
hostssl all             all             0.0.0.0/0               cert
host    all             all             172.16.0.0/12           scram-sha-256 clientcert=verify-full
```

`examples/postgresql.conf`:

```ini
# postgresql.conf example with the usual problems
listen_addresses = '*'
port = 5432
ssl = off
password_encryption = md5
log_statement = 'none'
```

```console
$ PYTHONPATH=src python3 -m pgvet examples/pg_hba.conf examples/postgresql.conf --fail-on never
```

```
HIGH pg_hba.conf:9                password-cleartext
       the password method sends the password without channel encryption; use scram-sha-256 or hostssl
       subject: all all from ::/0
HIGH pg_hba.conf:10               trust-remote
       trust lets anyone from this address connect as the listed users without a password
       subject: all all from 10.0.0.0/8
HIGH pg_hba.conf:11               replication-broad
       replication is open to every user from a non-loopback address
       subject: replication all from 0.0.0.0/0
HIGH pg_hba.conf:13               trust-remote
       trust lets anyone from this address connect as the listed users without a password
       subject: all all from 10.0.0.0/8
HIGH postgresql.conf:4            ssl-disabled
       ssl is off, so no client connection is encrypted
MED  pg_hba.conf:5                trust-local
       local trust skips authentication for any local process that can reach the socket
       subject: all all (local)
MED  pg_hba.conf:8                catch-all-user-db
       one rule opens every database to every user from a non-loopback address
       subject: all all from 0.0.0.0/0
MED  pg_hba.conf:8                md5-auth
       md5 authentication is deprecated; scram-sha-256 is the supported password method
       subject: all all from 0.0.0.0/0
MED  pg_hba.conf:9                catch-all-user-db
       one rule opens every database to every user from a non-loopback address
       subject: all all from ::/0
MED  pg_hba.conf:10               catch-all-user-db
       one rule opens every database to every user from a non-loopback address
       subject: all all from 10.0.0.0/8
MED  pg_hba.conf:12               hostnossl-all
       hostnossl refuses TLS for this connection; the session is always in clear text
       subject: all all from 192.168.1.0/24
MED  pg_hba.conf:13               catch-all-user-db
       one rule opens every database to every user from a non-loopback address
       subject: all all from 10.0.0.0/8
MED  pg_hba.conf:14               ldap-no-tls
       ldap authentication without ldaptls=1 sends the bind password to the directory in clear text
       subject: all all from 10.1.0.0/16
MED  pg_hba.conf:15               catch-all-user-db
       one rule opens every database to every user from a non-loopback address
       subject: all all from 0.0.0.0/0
MED  pg_hba.conf:15               cert-clientcert-unverified
       cert authentication without clientcert=verify-full does not check the user name in the certificate
       subject: all all from 0.0.0.0/0
MED  postgresql.conf:2            listen-all
       listen_addresses = * listens on every interface
MED  postgresql.conf:5            password-encryption-md5
       password_encryption = md5 stores new passwords as md5 hashes
LOW  pg_hba.conf:13               duplicate-rule
       same rule already appears on line 10; pg_hba.conf uses the first match, so this line is dead
       subject: all all from 10.0.0.0/8
LOW  postgresql.conf              log-connections-off
       log_connections is off, so successful logins leave no record
LOW  postgresql.conf:6            log-statement-none
       log_statement is none, so statements sent by clients are not logged

summary: 5 high, 12 medium, 3 low in 2 file(s)
```

The clean examples produce:

```console
$ PYTHONPATH=src python3 -m pgvet examples/clean_pg_hba.conf examples/clean_postgresql.conf
pgvet: no findings in 2 file(s)
```

## Notes

- `pg_hba.conf` is matched first to last, so only the first matching line for a
  connection matters. `duplicate-rule` reports a later line with the same type,
  databases, users, address and method.
- The `trust-remote` rule treats loopback (`127.0.0.0/8`, `::1`, `localhost`)
  as local and does not report it.
- `catch-all-user-db` only fires for a network that is `/8` or wider (or the
  keyword `all`), so a `10.20.0.0/16` rule with `all`/`all` is left alone.
- No connection is opened and no password is ever read; only the text of the
  configuration files is inspected.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
