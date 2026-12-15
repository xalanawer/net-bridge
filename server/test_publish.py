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
