import json
import os
import unittest

from ssh_audit.parse import attach_ciphers, kind_of


FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "session.json")


def load_events():
    with open(FIXTURE) as fh:
        rows = json.load(fh)
    for row in rows:
        row["kind"] = kind_of(row["msg"])
        row["ktype"] = None
    return rows


class ParseTests(unittest.TestCase):
    def test_join_cipher_kex_and_key_by_pid(self):
        events = attach_ciphers(load_events())
        login = next(e for e in events if e["msg"].startswith("Accepted publickey for alice"))
        self.assertEqual(login["cipher"], "aes128-gcm")
        self.assertEqual(login["kex"], "ecdh-sha2-nistp256")
        self.assertEqual(login["ktype"], "ED25519")
        self.assertFalse(login["kexline"])

    def test_disconnect_from_sibling_pid_uses_address_port(self):
        events = attach_ciphers(load_events())
        disc = next(e for e in events if e["msg"].startswith("Disconnected from user alice"))
        self.assertEqual(disc["pid"], "4199")
        self.assertEqual(disc["cipher"], "aes128-gcm")
        self.assertEqual(disc["kex"], "ecdh-sha2-nistp256")
        self.assertEqual(disc["ktype"], "ED25519")
        self.assertEqual(disc["kind"], "disconnect")

    def test_kex_lines_are_marked_and_hidden_from_feed(self):
        events = attach_ciphers(load_events())
        kex = [e for e in events if e["kexline"]]
        self.assertGreaterEqual(len(kex), 3)
        feed = [e for e in events if not e["kexline"]]
        self.assertTrue(all("kex.c:" not in e["msg"] for e in feed))

    def test_older_login_without_kex_keeps_key_type(self):
        events = attach_ciphers(load_events())
        older = next(e for e in events if "for bob " in e["msg"])
        self.assertIsNone(older["cipher"])
        self.assertIsNone(older["kex"])
        self.assertEqual(older["ktype"], "RSA")

    def test_collector_login_algorithms(self):
        events = attach_ciphers(load_events())
        login = next(e for e in events if "for sshaudit " in e["msg"])
        self.assertEqual(login["cipher"], "chacha20-poly1305")
        self.assertEqual(login["kex"], "mlkem768x25519-sha256")
        self.assertEqual(login["ktype"], "RSA")

    def test_kind_of_auth_fail(self):
        self.assertEqual(kind_of("Failed publickey for alice from 192.0.2.50 port 1 ssh2"), "auth-fail")
        self.assertEqual(kind_of("Invalid user admin from 192.0.2.50 port 1"), "auth-fail")
