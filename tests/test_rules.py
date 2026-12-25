import unittest

from pgvet.hba import HbaError, address_prefix, is_loopback, parse_hba
from pgvet.pgconf import last_values, parse_bool, parse_conf, parse_list, parse_size
from pgvet.rules import analyse_conf, analyse_hba


class HbaParserTests(unittest.TestCase):
    def test_local_entry(self):
        entries = parse_hba("local all postgres peer\n")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].kind, "local")
        self.assertEqual(entries[0].databases, ["all"])
        self.assertEqual(entries[0].users, ["postgres"])
        self.assertEqual(entries[0].method, "peer")

    def test_host_entry_with_cidr(self):
        entries = parse_hba("host all all 10.0.0.0/8 scram-sha-256\n")
        self.assertEqual(entries[0].address, "10.0.0.0/8")
        self.assertEqual(entries[0].method, "scram-sha-256")
        self.assertEqual(address_prefix(entries[0]), 8)

    def test_host_entry_with_netmask(self):
        entries = parse_hba("host all all 10.0.0.0 255.0.0.0 scram-sha-256\n")
        self.assertEqual(entries[0].netmask, "255.0.0.0")
        self.assertEqual(entries[0].method, "scram-sha-256")
        self.assertEqual(address_prefix(entries[0]), 8)

    def test_comments_and_blank_lines(self):
        entries = parse_hba("# comment\n\nhost all all 127.0.0.1/32 trust # trailing\n")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].line, 3)

    def test_comma_lists(self):
        entries = parse_hba("host db1,db2 alice,bob 10.0.0.0/8 md5\n")
        self.assertEqual(entries[0].databases, ["db1", "db2"])
        self.assertEqual(entries[0].users, ["alice", "bob"])

    def test_quoted_user(self):
        entries = parse_hba('host all "weird user" 10.0.0.0/8 md5\n')
        self.assertEqual(entries[0].users, ["weird user"])

    def test_options_are_kept(self):
        entries = parse_hba("host all all 10.0.0.0/8 ldap ldapserver=ldap.example.com ldaptls=1\n")
        self.assertEqual(entries[0].options, ["ldapserver=ldap.example.com", "ldaptls=1"])

    def test_unknown_type(self):
        with self.assertRaises(HbaError):
            parse_hba("bogus all all 10.0.0.0/8 md5\n")

    def test_short_host_line(self):
        with self.assertRaises(HbaError):
            parse_hba("host all all 10.0.0.0/8\n")

    def test_unterminated_quote(self):
        with self.assertRaises(HbaError):
            parse_hba('host all "alice 10.0.0.0/8 md5\n')

    def test_loopback_detection(self):
        entries = parse_hba("host all all 127.0.0.1/32 md5\nhost all all 10.0.0.0/8 md5\nhost all all ::1/128 md5\n")
        self.assertTrue(is_loopback(entries[0]))
        self.assertFalse(is_loopback(entries[1]))
        self.assertTrue(is_loopback(entries[2]))


class HbaRuleTests(unittest.TestCase):
    def rules(self, text):
        return [(f.rule, f.line) for f in analyse_hba(text)]

    def test_trust_remote(self):
        self.assertIn(("trust-remote", 1), self.rules("host all all 10.0.0.0/8 trust\n"))

    def test_trust_loopback_is_not_remote(self):
        self.assertNotIn("trust-remote", [r for r, _ in self.rules("host all all 127.0.0.1/32 trust\n")])

    def test_trust_local(self):
        self.assertIn(("trust-local", 1), self.rules("local all all trust\n"))

    def test_password_cleartext(self):
        self.assertIn(("password-cleartext", 1), self.rules("host all all 10.0.0.0/8 password\n"))

    def test_password_over_ssl_is_not_cleartext(self):
        self.assertNotIn("password-cleartext", [r for r, _ in self.rules("hostssl all all 10.0.0.0/8 password\n")])

    def test_md5(self):
        self.assertIn(("md5-auth", 1), self.rules("host all all 10.0.0.0/8 md5\n"))

    def test_catch_all(self):
        self.assertIn(("catch-all-user-db", 1), self.rules("host all all 0.0.0.0/0 scram-sha-256\n"))

    def test_narrow_all_is_not_catch_all(self):
        self.assertNotIn("catch-all-user-db", [r for r, _ in self.rules("host all all 10.20.0.0/16 scram-sha-256\n")])

    def test_replication_broad(self):
        self.assertIn(("replication-broad", 1), self.rules("host replication all 0.0.0.0/0 scram-sha-256\n"))

    def test_hostnossl_all(self):
        self.assertIn(("hostnossl-all", 1), self.rules("hostnossl all all 10.0.0.0/8 scram-sha-256\n"))

    def test_ldap_without_tls(self):
        self.assertIn(("ldap-no-tls", 1), self.rules("host all all 10.0.0.0/8 ldap ldapserver=ldap.example.com\n"))

    def test_ldap_with_tls_is_clean(self):
        text = "host all all 10.0.0.0/8 ldap ldapserver=ldap.example.com ldaptls=1\n"
        self.assertNotIn("ldap-no-tls", [r for r, _ in self.rules(text)])

    def test_cert_without_verify_full(self):
        self.assertIn(("cert-clientcert-unverified", 1), self.rules("hostssl all all 10.0.0.0/8 cert\n"))

    def test_cert_with_verify_full(self):
        text = "hostssl all all 10.0.0.0/8 cert clientcert=verify-full\n"
        self.assertNotIn("cert-clientcert-unverified", [r for r, _ in self.rules(text)])

    def test_duplicate_rule_points_at_first_line(self):
        text = "host all all 10.0.0.0/8 trust\nhost all all 10.0.0.0/8 trust\n"
        findings = [f for f in analyse_hba(text) if f.rule == "duplicate-rule"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)
        self.assertIn("line 1", findings[0].message)

    def test_clean_file_has_no_findings(self):
        text = (
            "local all postgres peer\n"
            "hostssl all app 10.20.0.0/16 scram-sha-256\n"
            "hostssl all all 127.0.0.1/32 scram-sha-256\n"
        )
        self.assertEqual(analyse_hba(text), [])


class ConfTests(unittest.TestCase):
    def test_last_value_wins(self):
        settings = parse_conf("ssl = off\nssl = on\n")
        self.assertEqual(last_values(settings)["ssl"].value, "on")

    def test_comment_handling(self):
        settings = parse_conf("# ssl = off\nlisten_addresses = 'localhost' # bind local\n")
        self.assertEqual(len(settings), 1)
        self.assertEqual(settings[0].value, "localhost")

    def test_parse_bool(self):
        self.assertTrue(parse_bool("on"))
        self.assertFalse(parse_bool("off"))
        self.assertIsNone(parse_bool("maybe"))

    def test_parse_list(self):
        self.assertEqual(parse_list("'localhost, 10.0.0.1'"), ["localhost", "10.0.0.1"])
        self.assertEqual(parse_list("{localhost}"), ["localhost"])

    def test_parse_size(self):
        self.assertEqual(parse_size("8MB"), 8 * 1024 * 1024)
        self.assertEqual(parse_size("1GB"), 1024 ** 3)

    def test_ssl_disabled(self):
        self.assertIn("ssl-disabled", [f.rule for f in analyse_conf("ssl = off\n")])

    def test_ssl_default_off_is_reported(self):
        self.assertIn("ssl-disabled", [f.rule for f in analyse_conf("port = 5432\n")])

    def test_listen_all(self):
        self.assertIn("listen-all", [f.rule for f in analyse_conf("listen_addresses = '*'\n")])
        self.assertNotIn("listen-all", [f.rule for f in analyse_conf("listen_addresses = 'localhost'\n")])

    def test_old_tls(self):
        self.assertIn("ssl-min-protocol-old", [f.rule for f in analyse_conf("ssl = on\nssl_min_protocol_version = 'TLSv1.1'\n")])

    def test_password_encryption_md5(self):
        self.assertIn("password-encryption-md5", [f.rule for f in analyse_conf("password_encryption = md5\n")])

    def test_logging_defaults(self):
        rules = [f.rule for f in analyse_conf("port = 5432\n")]
        self.assertIn("log-connections-off", rules)
        self.assertIn("log-statement-none", rules)

    def test_clean_conf(self):
        text = (
            "listen_addresses = 'localhost'\nssl = on\nssl_min_protocol_version = 'TLSv1.3'\n"
            "password_encryption = 'scram-sha-256'\nlog_connections = on\nlog_statement = 'ddl'\n"
        )
        self.assertEqual(analyse_conf(text), [])


if __name__ == "__main__":
    unittest.main()
