# SPDX-License-Identifier: GPL-3.0-or-later
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from server import publish


class PublishTest(unittest.TestCase):
    def test_exact_exclusion_does_not_remove_children(self):
        old = {"exclude": ["example.org", "*.deny.example.org", "hidden.net"]}
        new = {"proxy": ["example.org"], "exact": ["hidden.net", "foo.net"],
               "suffix": ["example.org", "child.deny.example.org"], "publishUdp": True}
        changed, policy = publish.compile_policy(old, new)
        self.assertTrue(changed)
        self.assertEqual(old["suffix"], ["example.org"])
        self.assertEqual(old["exact"], ["foo.net"])
        rules = policy([])
        self.assertEqual(rules[-1], {"match": "true", "outbound": "reject"})
        allow, deny = rules[0]["match"].split(" && !")
        self.assertIn('suffix("example.org")', allow)
        self.assertIn('domain("example.org")', deny)
        self.assertIn('suffix("deny.example.org")', deny)
        new["publishUdp"] = False
        changed, policy = publish.compile_policy(old, new)
        self.assertFalse(changed)
        self.assertEqual(policy(rules), [rules[-1]])

    def test_both_checks_precede_any_activation_and_both_files_roll_back(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            for name in ("chown", "fchmod", "fchown"):
                stack.enter_context(patch.object(publish.os, name, create=True))
            first, second = [Path(tmp) / s for s in ("smart", "udp")]
            first.write_bytes(b"old1")
            second.write_bytes(b"old2")
            events = []

            def fail_once():
                if "restart" not in events:
                    events.append("restart")
                    raise RuntimeError("down")
                events.append("recover")

            with self.assertRaisesRegex(RuntimeError, "down"):
                publish.commit([(first, {}, lambda _: events.append("check1"), lambda: events.append("reload")),
                                (second, {}, lambda _: events.append("check2"), fail_once)])
            self.assertEqual(events, ["check1", "check2", "reload", "restart", "recover", "reload"])
            self.assertEqual(first.read_bytes(), b"old1")
            self.assertEqual(second.read_bytes(), b"old2")

    def test_receipt_requires_same_attempt_active_units_and_matching_files(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(publish, "run") as run:
            smart, relay = [Path(tmp) / s for s in ("smart", "udp")]
            smart.write_bytes(b"smart")
            relay.write_bytes(b"udp")
            state = {"operation": "current", "version": 5, "smartdns": True, "hysteria": True,
                     "smartConfig": publish.config_digest(smart), "relayConfig": publish.config_digest(relay),
                     "policySha256": "hash"}
            self.assertFalse(publish.confirmed_receipt(state, "old", smart, relay))
            self.assertEqual(publish.confirmed_receipt(state, "current", smart, relay)["version"], 5)
            self.assertEqual(run.call_count, 2)
            run.side_effect = RuntimeError("service inactive")
            with self.assertRaises(RuntimeError):
                publish.confirmed_receipt(state, "current", smart, relay)
            run.side_effect = None
            relay.write_bytes(b"operator")
            self.assertFalse(publish.confirmed_receipt(state, "current", smart, relay))

    def test_receipt_failure_also_rolls_back(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            for name in ("chown", "fchmod", "fchown"):
                stack.enter_context(patch.object(publish.os, name, create=True))
            path = Path(tmp) / "rules"
            path.write_bytes(b"original")
            def fail():
                raise RuntimeError("no space")
            with self.assertRaisesRegex(RuntimeError, "no space"):
                publish.commit([(path, {}, lambda _: None, lambda: None)], fail)
            self.assertEqual(path.read_bytes(), b"original")

    def test_retention_ignores_operator_backups_and_other_configs(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "routes.json"
            prefix = "routes.json.backup-"
            unrelated = [Path(tmp) / name for name in (
                prefix + "0000-manual", prefix + "20261214-120000-000000.keep",
                "config.json.backup-20261214-120000-000000")]
            copies = [Path(tmp) / (prefix + "20261215-120000-%06d" % i) for i in range(7)]
            for file in unrelated + copies:
                file.write_bytes(b"saved")
            publish.prune_backups(rules)
            self.assertEqual(set(Path(tmp).iterdir()), set(unrelated + copies[-5:]))
