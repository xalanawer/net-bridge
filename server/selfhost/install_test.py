# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import install


class SelfHostManagementTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root, self.bin, self.units = (base / name for name in ("etc", "opt", "systemd"))
        for directory in (self.root, self.bin, self.units):
            directory.mkdir()
        if os.name == "posix":
            self.root.chmod(0o700)
        patch = mock.patch.multiple(install, ROOT=self.root, BIN=self.bin, SYSTEMD=self.units,
                                    SYSCTL_CONF=base / "test-sysctl.conf",
                                    JOURNALD_CONF=base / "journald.conf.d" / "99-netbridge-limit.conf")
        patch.start()
        self.addCleanup(patch.stop)
        self.accounts = {"owner": "original-owner-password", "friend": "first-guest-password"}
        certificate = b"fixture-certificate\n"
        self.request = {
            "ip": "24.48.64.5", "port": 9443, "certificateSha256": hashlib.sha256(certificate).hexdigest(),
        }
        config = install.make_config(self.request["ip"], 9443, [], self.accounts)
        (self.root / "config.json").write_text(json.dumps(config))
        (self.root / "public-ip").write_text(self.request["ip"])
        (self.root / "server.key").write_text("fixture private key")
        (self.root / "server.crt").write_bytes(certificate)
        if os.name == "posix":
            for name in ("config.json", "public-ip", "server.key", "server.crt"):
                (self.root / name).chmod(0o600)
        for name in (install.SERVICE, install.DNS_SERVICE, "netbridge-hysteria.service"):
            (self.units / name).touch()
        (self.root / "operator-note").touch()
        for name in ("hysteria", "dnsproxy"):
            (self.bin / name).touch()

    @mock.patch.object(install, "certificate_not_after", return_value="")
    @mock.patch.object(install, "wait_ready")
    @mock.patch.object(install, "command")
    def test_guest_rotation_keeps_owner(self, command, ready, _not_after):
        result = install.revoke_friend(self.request)
        self.assertEqual(result["owner"]["password"], "owner:" + self.accounts["owner"])
        self.assertNotEqual(result["friend"]["password"], "friend:" + self.accounts["friend"])
        saved = json.loads((self.root / "config.json").read_text())
        self.assertEqual("friend:" + saved["auth"]["userpass"]["friend"], result["friend"]["password"])
        command.assert_called_once_with("systemctl", "restart", install.SERVICE)

    @mock.patch.object(install, "command", side_effect=[RuntimeError("restart failed"), mock.DEFAULT])
    def test_rotation_rolls_back_on_failed_restart(self, command):
        with self.assertRaises(RuntimeError):
            install.revoke_friend(self.request)
        saved = json.loads((self.root / "config.json").read_text())
        self.assertEqual(saved["auth"]["userpass"], self.accounts)
        self.assertEqual(command.call_count, 2)

    @mock.patch.object(install, "wait_ready", side_effect=RuntimeError("listener slow"))
    @mock.patch.object(install, "command")
    def test_rotation_does_not_restore_revoked_guest_on_slow_ready(self, command, ready):
        with self.assertRaises(RuntimeError):
            install.revoke_friend(self.request)
        saved = json.loads((self.root / "config.json").read_text())
        self.assertNotEqual(saved["auth"]["userpass"]["friend"], self.accounts["friend"])
        self.assertEqual(saved["auth"]["userpass"]["owner"], self.accounts["owner"])
        self.assertEqual(command.call_count, 1)

    @mock.patch.object(install, "owns_firewall_rule", return_value=False)
    @mock.patch.object(install, "command")
    def test_removal_preserves_other_services_and_borrowed_firewall(self, command, firewall):
        self.assertEqual(install.remove_selfhost(self.request), {"removed": True})
        self.assertEqual(install.remove_selfhost(self.request), {"removed": True})
        self.assertFalse((self.root / "server.key").exists())
        self.assertFalse((self.units / install.SERVICE).exists())
        self.assertTrue((self.units / "netbridge-hysteria.service").exists())
        self.assertTrue((self.root / "operator-note").exists())
        self.assertNotIn("ufw", [call.args[0] for call in command.call_args_list])

    @mock.patch.object(install, "command")
    def test_removal_refuses_wrong_server(self, command):
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            install.remove_selfhost({**self.request, "certificateSha256": "0" * 64})
        self.assertTrue((self.root / "config.json").is_file())
        command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
