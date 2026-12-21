import os
import tempfile
import unittest

from ssh_audit.config import key_label, load_config, path, signature


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(ROOT, "config.example.toml")
FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "config.toml")


class ConfigTests(unittest.TestCase):
    def test_example_config_loads(self):
        cfg = load_config(EXAMPLE)
        self.assertEqual(cfg["central"]["home"], "/var/lib/ssh-audit")
        self.assertIn("web01", cfg["sources"])
        self.assertEqual(cfg["sources"]["web01"]["host"], "192.0.2.10")
        self.assertEqual(cfg["sources"]["collector"]["mode"], "local")

    def test_missing_sections_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.toml")
            with open(cfg_path, "w") as fh:
                fh.write("[central]\nhome = \"%s\"\n" % tmp)
            cfg = load_config(cfg_path)
            self.assertEqual(cfg["sources"], {})
            self.assertEqual(cfg["keys"], {})
            self.assertEqual(path(cfg, "archive"), os.path.join(tmp, "archive"))

    def test_home_defaults_to_config_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.toml")
            with open(cfg_path, "w") as fh:
                fh.write("[sources.collector]\nmode = \"local\"\n")
            cfg = load_config(cfg_path)
            self.assertEqual(cfg["central"]["home"], tmp)

    def test_key_label_and_rsa_signature(self):
        cfg = load_config(FIXTURE)
        fp = "SHA256:fixturefingerprint000000000000000000000000000"
        self.assertEqual(key_label(cfg, fp), "NEW fixture laptop")
        self.assertTrue(key_label(cfg, "SHA256:unknown").startswith("UNLABELED "))
        self.assertEqual(signature(cfg, "web01", "ED25519"), "ed25519")
        self.assertEqual(signature(cfg, "web01", "RSA"), "unverified")
        cfg["sources"]["web01"]["rsa_sha2_only"] = True
        self.assertEqual(signature(cfg, "web01", "RSA"), "rsa-sha2")
