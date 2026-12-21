import gzip
import json
import os
import tempfile
import unittest

from ssh_audit.archive import make_batch, sha256, store_batch, verify_batch
from ssh_audit.config import load_config


def records():
    return [
        {
            "ts": "2026-01-15T12:00:00.000000Z",
            "host": "web01",
            "ident": "sshd-session",
            "pid": "4101",
            "prio": "6",
            "msg": "Accepted publickey for alice from 192.0.2.50 port 54321 ssh2: ED25519 SHA256:fixturefingerprint000000000000000000000000000",
            "cursor": "s=fixture;i=1",
        },
        {
            "ts": "2026-01-15T12:00:01.000000Z",
            "host": "web01",
            "ident": "sshd-session",
            "pid": "4101",
            "prio": "6",
            "msg": "session opened for user alice",
            "cursor": "s=fixture;i=2",
        },
    ]


class ArchiveTests(unittest.TestCase):
    def test_make_and_verify_round_trip(self):
        data, meta = make_batch("web01", records())
        verify_batch(data, meta)
        self.assertEqual(meta["events"], 2)
        self.assertEqual(meta["bytes"], len(data))
        self.assertEqual(meta["sha256"], sha256(data))
        self.assertTrue(meta["file"].startswith("web01-20260115T120000-"))
        lines = gzip.decompress(data).splitlines()
        first = json.loads(lines[0])
        self.assertNotIn("cursor", first)
        self.assertEqual(first["msg"].split()[0], "Accepted")

    def test_verify_rejects_size_mismatch(self):
        data, meta = make_batch("web01", records())
        meta = dict(meta, bytes=meta["bytes"] + 1)
        with self.assertRaises(ValueError) as ctx:
            verify_batch(data, meta)
        self.assertIn("bytes", str(ctx.exception))

    def test_verify_rejects_sha256_mismatch(self):
        data, meta = make_batch("web01", records())
        meta = dict(meta, sha256="0" * 64)
        with self.assertRaises(ValueError) as ctx:
            verify_batch(data, meta)
        self.assertIn("sha256", str(ctx.exception))

    def test_verify_rejects_event_count_mismatch(self):
        data, meta = make_batch("web01", records())
        meta = dict(meta, events=99)
        with self.assertRaises(ValueError) as ctx:
            verify_batch(data, meta)
        self.assertIn("events", str(ctx.exception))

    def test_verify_rejects_invalid_json_line(self):
        body = b"not-json\n"
        data = gzip.compress(body, mtime=0)
        meta = {"file": "web01-20260115T120000-aaaaaaaaaa.jsonl.gz",
                "bytes": len(data), "sha256": sha256(data), "events": 1}
        with self.assertRaises(json.JSONDecodeError):
            verify_batch(data, meta)

    def test_store_batch_writes_manifest(self):
        data, meta = make_batch("web01", records())
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {"central": {"home": tmp}}
            store_batch(cfg, "web01", data, meta)
            batch = os.path.join(tmp, "archive", "web01", "2026-01-15", meta["file"])
            self.assertTrue(os.path.isfile(batch))
            with open(batch + ".manifest.json") as fh:
                manifest = json.load(fh)
            self.assertEqual(manifest["sha256"], meta["sha256"])
            self.assertEqual(manifest["source"], "web01")
            self.assertIn("collector", manifest)

    def test_batch_name_depends_on_first_cursor(self):
        first, _ = make_batch("web01", records())
        again, meta = make_batch("web01", records())
        self.assertEqual(first, again)
        other = records()
        other[0] = dict(other[0], cursor="s=fixture;i=9")
        _, changed = make_batch("web01", other)
        self.assertNotEqual(meta["file"], changed["file"])


class ConfigLoadForArchive(unittest.TestCase):
    def test_fixture_config_points_off_live_archive(self):
        fixture = os.path.join(os.path.dirname(__file__), "fixtures", "config.toml")
        cfg = load_config(fixture)
        self.assertTrue(cfg["central"]["home"].startswith("/tmp/"))
