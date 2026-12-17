# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import hashlib
import gzip
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import install


class ExistingInstallationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        base = Path(directory.name)
        self.root, self.bin, self.systemd = (base / name for name in ("config", "bin", "systemd"))
        with_paths = patch.multiple(install, ROOT=self.root, BIN=self.bin, SYSTEMD=self.systemd,
                                    SYSCTL_CONF=base / "test-sysctl.conf",
                                    JOURNALD_CONF=base / "journald.conf.d" / "99-netbridge-limit.conf")
        with_paths.start()
        self.addCleanup(with_paths.stop)
        self.systemd.mkdir()
        self.address, self.port = "8.8.4.4", 9443
        self.accounts = {"owner": "o" * 27, "friend": "f" * 27}
        self.request = {
            "ip": self.address, "port": self.port,
            "units": {name: "new unit" for name in (install.SERVICE, install.DNS_SERVICE)},
        }

    def create_installed(self):
        self.root.mkdir()
        self.bin.mkdir()
        if os.name == "posix":
            self.root.chmod(0o700)
        certificate = b"fixture-certificate"
        self.request["certificateSha256"] = hashlib.sha256(certificate).hexdigest()
        original = install.make_config(self.address, self.port, (), self.accounts)
        original["udpIdleTimeout"] = "120s"
        (self.root / "public-ip").write_text(self.address)
        (self.root / "config.json").write_text(json.dumps(original))
        (self.root / "server.crt").write_bytes(certificate)
        (self.root / "server.key").write_bytes(b"fixture-key")
        if os.name == "posix":
            for name in ("public-ip", "config.json", "server.crt", "server.key"):
                (self.root / name).chmod(0o600)
        for path in (self.bin / "hysteria", self.bin / "dnsproxy",
                     self.systemd / install.SERVICE, self.systemd / install.DNS_SERVICE):
            path.write_bytes(b"original")

    def snapshot(self):
        return {p: p.read_bytes() for folder in (self.root, self.bin, self.systemd) for p in folder.iterdir()}

    def sni_request(self):
        data = b"\x7fELF-test"
        return {**self.request, "openFirewall": True, "sniPayload": base64.b64encode(gzip.compress(data)),
                "sniHash": hashlib.sha256(data).hexdigest(),
                "units": {install.SNI_SERVICE: "ExecStart=/opt/netbridge-selfhost/sni\n"}}

    def test_optional_sni_owns_only_its_tcp_rule_and_service(self):
        self.create_installed()
        original = self.snapshot()
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            out = "Status: active" if args == ("ufw", "status") else ""
            if args == ("ufw", "show", "added"):
                out = "ufw allow 9443/udp comment 'NetBridge Self-Hosted 9443'\n"
                if any(c[0:2] == ("ufw", "allow") for c in calls):
                    out += "ufw allow 9443/tcp comment 'NetBridge SNI 9443'\n"
            return SimpleNamespace(returncode=int(args[:2] == ("systemctl", "cat")), stdout=out)

        with (patch.object(install, "command", side_effect=run),
              patch.object(install, "find_tool", return_value=True),
              patch.object(install, "confirm_port"), patch.object(install, "wait_sni"),
              patch.object(install, "apply_selinux_context")):
            install.install_sni(self.sni_request())
            install.install_sni(self.sni_request())
            self.assertEqual(len([c for c in calls if c[:2] == ("ufw", "allow")]), 1)
            install.remove_sni(self.port)
        self.assertIn(("ufw", "--force", "delete", *install.ufw_port_spec(self.port, "tcp")), calls)
        self.assertFalse(any(install.SERVICE in c for c in calls))
        self.assertEqual(self.snapshot(), original)

    def test_sni_failed_preflight_removes_addon_only(self):
        self.create_installed()
        original = self.snapshot()
        with (patch.object(install, "command", return_value=SimpleNamespace(returncode=1, stdout="")),
              patch.object(install, "confirm_port"), patch.object(install, "apply_selinux_context"),
              patch.object(install, "wait_sni", side_effect=RuntimeError("readiness"))):
            with self.assertRaisesRegex(RuntimeError, "readiness"):
                install.install_sni(self.sni_request())
        self.assertEqual(self.snapshot(), original)

    def test_discovery_and_attach_leave_an_existing_installation_alone(self):
        self.create_installed()
        original = self.snapshot()
        discovered = install.discover({**self.request, "port": 443})
        self.assertEqual(discovered["kind"], "managed")
        self.assertEqual(discovered["port"], self.port)
        self.assertEqual(discovered["certificateSha256"], self.request["certificateSha256"])
        self.assertNotIn("owner", discovered)
        with patch.object(install, "wait_ready") as ready:
            response = install.attach(self.request)
        ready.assert_called_once_with(self.port)
        self.assertEqual(response["friend"]["password"], "friend:" + self.accounts["friend"])
        self.assertEqual(original, self.snapshot())

    def test_reinstall_updates_files_but_keeps_existing_invites(self):
        self.create_installed()
        original = self.snapshot()
        request = {**self.request, "confirm": "ПЕРЕУСТАНОВИТЬ"}
        with (patch.object(install, "downloaded", return_value=b"new binary"),
              patch.object(install, "dnsproxy_binary", return_value=b"new dnsproxy"),
              patch.object(install, "check_policy"),
              patch.object(install, "check_systemd_version", return_value=255),
              patch.object(install, "apply_selinux_context"),
              patch.object(install, "local_ipv4_addresses", return_value=set()),
              patch.object(install, "command", return_value=SimpleNamespace(returncode=0, stdout="")),
              patch.object(install, "wait_ready")):
            response = install.reinstall(request)
        self.assertEqual((self.bin / "hysteria").read_bytes(), b"new binary")
        self.assertEqual((self.systemd / install.SERVICE).read_text(), "new unit")
        self.assertEqual((self.root / "server.key").read_bytes(), original[self.root / "server.key"])
        self.assertEqual(response["owner"]["password"], "owner:" + self.accounts["owner"])
        self.assertEqual(response["friend"]["password"], "friend:" + self.accounts["friend"])
        self.assertEqual(response["friend"]["port"], self.port)

    def test_reinstall_failure_restores_previous_files_and_running_services(self):
        self.create_installed()
        original = self.snapshot()
        request = {**self.request, "confirm": "ПЕРЕУСТАНОВИТЬ"}
        commands = []

        def systemctl(*args, **_):
            commands.append(args)
            if args == ("systemctl", "start", install.SERVICE):
                raise RuntimeError("new service failed to start")
            return SimpleNamespace(returncode=0, stdout="")

        with (patch.object(install, "downloaded", return_value=b"new binary"),
              patch.object(install, "dnsproxy_binary", return_value=b"new dnsproxy"),
              patch.object(install, "check_policy"),
              patch.object(install, "check_systemd_version", return_value=255),
              patch.object(install, "apply_selinux_context"),
              patch.object(install, "local_ipv4_addresses", return_value=set()),
              patch.object(install, "command", side_effect=systemctl)):
            with self.assertRaisesRegex(RuntimeError, "new service failed"):
                install.reinstall(request)
        self.assertFalse(install.SYSCTL_CONF.exists())
        self.assertFalse(install.JOURNALD_CONF.exists())
        self.assertEqual(original, self.snapshot())
        self.assertEqual(commands[-1], ("systemctl", "start", install.DNS_SERVICE, install.SERVICE))

    def test_reinstall_requires_confirmation_and_matching_certificate(self):
        self.create_installed()
        original = self.snapshot()
        with (patch.object(install, "certificate_not_after", return_value=""),
              patch.object(install, "command") as command):
            with self.assertRaisesRegex(RuntimeError, "confirmation"):
                install.reinstall(self.request)
            with self.assertRaisesRegex(RuntimeError, "installation changed"):
                install.reinstall({**self.request, "confirm": "ПЕРЕУСТАНОВИТЬ", "certificateSha256": "0" * 64})
        command.assert_not_called()
        self.assertEqual(original, self.snapshot())

    def test_reinstall_accepts_english_confirmation(self):
        self.create_installed()
        request = {**self.request, "confirm": "REINSTALL"}
        with (patch.object(install, "downloaded", return_value=b"new binary"),
              patch.object(install, "dnsproxy_binary", return_value=b"new dnsproxy"),
              patch.object(install, "check_policy"),
              patch.object(install, "check_systemd_version", return_value=255),
              patch.object(install, "apply_selinux_context"),
              patch.object(install, "local_ipv4_addresses", return_value=set()),
              patch.object(install, "command", return_value=SimpleNamespace(returncode=0, stdout="")),
              patch.object(install, "wait_ready")):
            response = install.reinstall(request)
        self.assertEqual(response["owner"]["password"], "owner:" + self.accounts["owner"])

    def test_systemd_version_gate(self):
        with patch.object(install, "command", return_value=SimpleNamespace(stdout="systemd 249 (249.11-0ubuntu3.12)\n")):
            self.assertEqual(install.check_systemd_version(), 249)
        with patch.object(install, "command", return_value=SimpleNamespace(stdout="systemd 245 (245.4-4ubuntu3)\n")):
            with self.assertRaisesRegex(RuntimeError, "too old"):
                install.check_systemd_version()

    def test_removal_cleans_owned_firewalld_port(self):
        self.create_installed()
        (self.root / "firewalld-port").write_text(str(self.port))
        if os.name == "posix":
            (self.root / "firewalld-port").chmod(0o600)
        with (patch.object(install, "owns_firewall_rule", return_value=False),
              patch.object(install, "firewalld_running", return_value=True),
              patch.object(install, "remove_managed_sysctl"),
              patch.object(install, "command", return_value=SimpleNamespace(returncode=0)) as cmd):
            self.assertEqual(install.remove_selfhost(self.request), {"removed": True})
        called = [c.args for c in cmd.call_args_list]
        self.assertIn(("firewall-cmd", "--permanent", f"--remove-port={self.port}/udp"), called)
        self.assertIn(("firewall-cmd", f"--remove-port={self.port}/udp"), called)

    def test_firewalld_rollback_preserves_borrowed_scope(self):
        port = f"{self.port}/udp"
        added = []

        def firewall(*args, check=True):
            if args == ("firewall-cmd", f"--add-port={port}"):
                raise RuntimeError("runtime update failed")
            return SimpleNamespace(returncode=1 if args[-1] == f"--query-port={port}" else 0)

        with patch.object(install, "command", side_effect=firewall) as cmd:
            with self.assertRaisesRegex(RuntimeError, "runtime update failed"):
                install.open_firewalld_port(self.port, added)
            self.assertEqual(added, ["permanent"])
            cmd.side_effect = None
            cmd.return_value = SimpleNamespace(returncode=0)
            install.remove_firewalld_port(self.port, added, check=False)
        called = [c.args for c in cmd.call_args_list]
        self.assertIn(("firewall-cmd", "--permanent", f"--remove-port={port}"), called)
        self.assertNotIn(("firewall-cmd", f"--remove-port={port}"), called)

    def test_firewalld_records_only_new_rules(self):
        port = f"{self.port}/udp"
        added = []
        with patch.object(install, "command", side_effect=[
                SimpleNamespace(returncode=0), SimpleNamespace(returncode=1), SimpleNamespace(returncode=0),
        ]) as cmd:
            install.open_firewalld_port(self.port, added)
        self.assertEqual(added, ["runtime"])
        self.assertNotIn(("firewall-cmd", "--permanent", f"--add-port={port}"),
                         [c.args for c in cmd.call_args_list])

    def test_systemd_unit_templates_hardened_and_compatible(self):
        here = Path(__file__).parent
        relay_unit = (here / "netbridge-selfhost.service").read_text(encoding="utf-8")
        dns_unit = (here / "netbridge-selfhost-dns.service").read_text(encoding="utf-8")
        self.assertNotIn("%d/", relay_unit)
        self.assertIn("/run/credentials/netbridge-selfhost.service/config.json", relay_unit)
        self.assertIn("HYSTERIA_DISABLE_UPDATE_CHECK=1", relay_unit)
        self.assertIn("HYSTERIA_LOG_LEVEL=error", relay_unit)
        self.assertIn("SystemCallFilter=", relay_unit)
        self.assertIn("CapabilityBoundingSet=", dns_unit)
        self.assertIn("UMask=0077", dns_unit)
        self.assertIn("StandardOutput=null", dns_unit)
        self.assertIn("StandardError=null", dns_unit)
        self.assertIn("LimitNOFILE=4096", dns_unit)
        self.assertIn("--fallback=https://9.9.9.10/dns-query", dns_unit)
        self.assertNotIn("--upstream-mode=parallel", dns_unit)
        self.assertIn("--http3", dns_unit)
        self.assertIn("--ipv6-disabled", dns_unit)
        self.assertNotIn("--cache-min-ttl=60", dns_unit)

    def test_prepare_unit_strips_cap_net_bind_service_for_high_ports(self):
        here = Path(__file__).parent
        relay_unit = (here / "netbridge-selfhost.service").read_text(encoding="utf-8")
        high = install.prepare_unit(install.SERVICE, relay_unit, 9443)
        self.assertNotIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", high)
        self.assertIn("CapabilityBoundingSet=\n", high)
        low = install.prepare_unit(install.SERVICE, relay_unit, 443)
        self.assertIn("AmbientCapabilities=CAP_NET_BIND_SERVICE", low)

    def test_make_config_includes_masquerade_and_smtp_block(self):
        cfg = install.make_config(self.address, self.port, (), self.accounts)
        self.assertEqual(cfg["masquerade"]["type"], "string")
        self.assertEqual(cfg["masquerade"]["string"]["statusCode"], 404)
        matches = [rule["match"] for rule in cfg["acl"]["rules"]]
        self.assertTrue(any("dst.port == 25" in m and "587" in m for m in matches))
        self.assertFalse(
            any('cidr("::ffff:0:0/96")' in m for m in matches),
            "::ffff:0:0/96 matches all IPv4 addresses in Go net.IPNet / Hysteria 2 ACL",
        )

    def test_port_and_ip_validation_rejects_bool_and_reserved(self):
        self.assertFalse(install.is_valid_port(True))
        self.assertFalse(install.is_valid_port(False))
        self.assertTrue(install.is_valid_port(443))
        for bad in ("0.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.1", "198.18.0.1"):
            with self.assertRaises(RuntimeError):
                install.parse_public_ipv4(bad)

    def test_removal_uses_firewall_offline_cmd_when_firewalld_stopped(self):
        self.create_installed()
        (self.root / "firewalld-port").write_text(json.dumps({"port": self.port, "scopes": ["permanent", "runtime"], "zone": "public"}))
        if os.name == "posix":
            (self.root / "firewalld-port").chmod(0o600)
        with (patch.object(install, "owns_firewall_rule", return_value=False),
              patch.object(install, "firewalld_running", return_value=False),
              patch.object(install, "find_tool", side_effect=lambda name: "/usr/bin/firewall-offline-cmd" if name == "firewall-offline-cmd" else None),
              patch.object(install, "remove_managed_sysctl"),
              patch.object(install, "command", return_value=SimpleNamespace(returncode=0)) as cmd):
            self.assertEqual(install.remove_selfhost(self.request), {"removed": True})
        called = [c.args for c in cmd.call_args_list]
        self.assertIn(("firewall-offline-cmd", "--zone=public", f"--remove-port={self.port}/udp"), called)

    def test_rotate_cert_replaces_cert_and_key(self):
        self.create_installed()

        def fake_gen(ip, cert_path, key_path):
            cert_path.write_bytes(b"rotated-cert")
            key_path.write_bytes(b"rotated-key")

        with (patch.object(install, "generate_certificate", side_effect=fake_gen),
              patch.object(install, "check_policy"),
              patch.object(install, "command", return_value=SimpleNamespace(returncode=0)),
              patch.object(install, "wait_ready"),
              patch.object(install, "certificate_not_after", return_value="2031-12-10")):
            res = install.rotate_cert(self.request)
        self.assertEqual((self.root / "server.crt").read_bytes(), b"rotated-cert")
        self.assertEqual((self.root / "server.key").read_bytes(), b"rotated-key")
        self.assertEqual(res["owner"]["certificate"], "rotated-cert")
        self.assertEqual(res["certificateNotAfter"], "2031-12-10")

    def test_partial_removal_requires_endpoint_proof(self):
        self.create_installed()
        (self.root / "server.crt").unlink()
        before = self.snapshot()
        with (patch.object(install, "command") as command, patch.object(install, "owns_firewall_rule", return_value=False)):
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                install.remove_selfhost(self.request)
        command.assert_not_called()
        self.assertEqual(before, self.snapshot())

    def test_removal_retries_failed_stop(self):
        self.create_installed()

        def fake_stop(*args, check=True):
            if args == ("systemctl", "disable", "--now", install.DNS_SERVICE):
                if check:
                    raise RuntimeError("stop failed")
                return SimpleNamespace(returncode=1)
            return SimpleNamespace(returncode=0)

        with (patch.object(install, "command", side_effect=fake_stop) as command,
              patch.object(install, "owns_firewall_rule", return_value=False)):
            with self.assertRaisesRegex(RuntimeError, "stop failed"):
                install.remove_selfhost(self.request)
            self.assertTrue((self.root / "removal.json").exists())
            self.assertTrue((self.root / "config.json").exists())
            command.side_effect = None
            self.assertEqual(install.remove_selfhost(self.request), {"removed": True})

    def test_preserve_operator_edits_to_sysctl(self):
        install.SYSCTL_CONF.write_text(f"{install.SYSCTL_MARKER}\nnet.core.rmem_max = 9000000\n")
        install.remove_managed_sysctl()
        self.assertTrue(install.SYSCTL_CONF.exists())
        install.SYSCTL_CONF.write_text(
            f"{install.SYSCTL_MARKER}\nnet.core.rmem_max = {install.UDP_BUFFER_BYTES}\n"
            f"net.core.rmem_default = {install.UDP_DEFAULT_BYTES}\n"
            "net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n"
        )
        install.remove_managed_sysctl()
        self.assertFalse(install.SYSCTL_CONF.exists())

    def test_journald_limits_create_and_preserve_operator_edits(self):
        with patch.object(install, "command") as run:
            install.JOURNALD_CONF.parent.mkdir(parents=True, exist_ok=True)
            install.JOURNALD_CONF.write_text(install.JOURNALD_CONTENT)
            self.assertTrue(install.JOURNALD_CONF.is_file())
            self.assertIn("SystemMaxUse=200M", install.JOURNALD_CONF.read_text(encoding="utf-8"))
            install.remove_managed_journald()
            self.assertFalse(install.JOURNALD_CONF.exists())
            install.JOURNALD_CONF.parent.mkdir(parents=True, exist_ok=True)
            install.JOURNALD_CONF.write_text("[Journal]\nSystemMaxUse=500M\n", encoding="utf-8")
            install.remove_managed_journald()
            self.assertTrue(install.JOURNALD_CONF.exists())
            run.assert_not_called()

    def test_interrupted_rotation_retries_only_with_same_identity(self):
        self.create_installed()
        before = self.snapshot()
        endpoint = install.managed_endpoint(self.request)
        install.begin_change(endpoint, "rotate-cert", [install.SERVICE])
        (self.root / "server.key").write_bytes(b"partial")
        self.assertEqual(install.discover(self.request)["kind"], "pending")
        with patch.object(install, "command") as run:
            with self.assertRaises(RuntimeError):
                install.recover({**self.request, "port": self.port + 1})
            run.assert_not_called()
            run.side_effect = OSError("service unavailable")
            with self.assertRaises(OSError):
                install.recover(self.request)
            self.assertTrue(install.pending_change())
            run.side_effect = None
            self.assertEqual(install.recover(self.request)["kind"], "managed")
        self.assertIsNone(install.pending_change())
        self.assertEqual(self.snapshot(), before)

    def test_recovery_rejects_corrupted_backup_before_stopping(self):
        self.create_installed()
        install.begin_change(install.managed_endpoint(self.request), "rotate-cert", [])
        (install.recovery_dir() / "1").write_bytes(b"corrupted")
        with patch.object(install, "command") as run, self.assertRaises(RuntimeError):
            install.rollback_change()
        run.assert_not_called()
        self.assertTrue(install.pending_change())

    def test_recovery_never_deletes_operator_changes(self):
        self.create_installed()
        state = install.begin_change(install.managed_endpoint(self.request), "install", [])
        cert = self.root / "server.crt"
        state["created"][str(cert)] = [cert.stat().st_ino, hashlib.sha256(cert.read_bytes()).hexdigest()]
        install.save_change(state)
        cert.write_bytes(b"operator")
        with self.assertRaises(RuntimeError):
            install.rollback_change()
        self.assertEqual(cert.read_bytes(), b"operator")

    def timed_guest(self):
        return install.revoke_friend({
            **self.request, "action": "issue", "guest": "visitor", "expiresDays": 10,
            "expiryWorker": base64.b64encode(Path(install.__file__).read_bytes()).decode(),
        })

    def test_expiry_runs_without_remote_admin_and_does_not_restart_twice(self):
        self.create_installed()
        with patch.object(install, "command") as run, patch.object(install, "wait_ready"):
            run.return_value.returncode = 0
            self.assertIn("expiresAt", self.timed_guest())
            worker, unit, timer = install.expiry_files()
            self.assertIn("__NETBRIDGE_REQUEST__", worker.read_text())
            self.assertIn("--expire-guests", unit.read_text())
            self.assertIn("OnCalendar=minutely", timer.read_text())
            run.assert_any_call("systemctl", "enable", "--now", install.EXPIRY_TIMER)
            run.reset_mock()
            install.expire_local_guests()
            run.assert_not_called()
            meta = install.load_guests_meta()
            meta["guest-visitor"]["expiresAt"] = "2001-01-01T00:00:00Z"
            install.replace_private_json(self.root / "guests.json", meta)
            install.expire_local_guests()
            self.assertEqual(json.loads((self.root / "config.json").read_text())["auth"]["userpass"], self.accounts)
            run.assert_any_call("systemctl", "restart", install.SERVICE)
            run.reset_mock()
            install.expire_local_guests()
            run.assert_not_called()
            install.remove_guest_expiry()
            self.assertFalse(any(f.exists() for f in install.expiry_files()))

    def test_expiry_rejects_unmanaged_timer_and_corrupted_metadata(self):
        self.create_installed()
        timer = install.expiry_files()[2]
        timer.write_text("operator")
        with self.assertRaises(RuntimeError):
            self.timed_guest()
        self.assertEqual(timer.read_text(), "operator")
        self.assertFalse((self.root / "guests.json").exists())
        install.replace_private_json(self.root / "guests.json", {"guest-visitor": {"expiresAt": "bad date"}})
        with self.assertRaises(RuntimeError):
            install.load_guests_meta()

    def test_interrupted_account_transaction_restores_missing_metadata(self):
        self.create_installed()
        path = self.root / "guests.json"
        install.replace_private_json(path, {"guest-x": {}})
        install.begin_change(install.managed_endpoint(self.request), "accounts", [])
        path.unlink()
        install.rollback_change()
        self.assertEqual(install.load_guests_meta(), {"guest-x": {}})

    def test_independent_guest_credentials(self):
        self.create_installed()
        def accounts():
            return json.loads((self.root / "config.json").read_text())["auth"]["userpass"]
        def guest(action, name):
            return install.revoke_friend({**self.request, "action": action, "guest": name, "expiresDays": 0})
        with patch.object(install, "command"), patch.object(install, "wait_ready"):
            result = guest("issue", "fred")
            self.assertEqual(result["friend"]["password"], "guest-fred:" + accounts()["guest-fred"])
            guest("issue", "mary")
            with self.assertRaises(RuntimeError):
                guest("issue", "fred")
            with self.assertRaises(RuntimeError):
                guest("drop", "bad:id")
            mary = accounts()["guest-mary"]
            guest("drop", "fred")
            self.assertEqual(accounts(), {**self.accounts, "guest-mary": mary})
            install.revoke_friend(self.request)
            self.assertEqual(accounts()["guest-mary"], mary)

    def test_make_config_includes_high_throughput_quic_windows(self):
        cfg = install.make_config(self.address, self.port, (), self.accounts)
        self.assertEqual(cfg["quic"]["initStreamReceiveWindow"], 16777216)
        self.assertEqual(cfg["quic"]["initConnReceiveWindow"], 33554432)
        self.assertFalse(cfg["quic"]["disablePathMTUDiscovery"])
        self.assertNotIn("fastOpen", cfg["outbounds"][0]["direct"])

    def test_ufw_avoids_partial_matches(self):
        rules = ["ufw allow 9443/udp", "ufw allow proto udp from any to any port 4433",
                 "ufw allow 8443/tcp comment '443/udp'"]
        with patch.object(install, "ufw_added_lines", return_value=rules):
            self.assertFalse(install.ufw_has_port_rule(443))
            self.assertTrue(install.ufw_has_port_rule(9443))
            self.assertTrue(install.ufw_has_port_rule(4433))

    def test_ufw_refuses_unrecognized_spec(self):
        with patch.object(install, "command") as command:
            with self.assertRaises(RuntimeError):
                install.delete_owned_ufw_rule(443, ["allow", "8443/udp"])
            command.assert_not_called()

    def test_reject_symlinked_credentials(self):
        self.create_installed()
        original = Path.is_symlink
        key = self.root / "server.key"
        with patch.object(Path, "is_symlink", lambda path: path == key or original(path)):
            with self.assertRaisesRegex(RuntimeError, "symlink"):
                install.managed_endpoint(self.request)

    def test_reserved_dns_port_rejected_before_changes(self):
        with self.assertRaisesRegex(RuntimeError, "reserved"):
            install.install({**self.request, "port": install.DNS_PORT})
        self.assertFalse(self.root.exists())

    def test_download_digest_and_size(self):
        data = b"staged binary"
        spec = ("https://example.invalid/stage", hashlib.sha256(data).hexdigest())
        with patch.object(install.urllib.request, "build_opener") as build:
            opener = build.return_value
            opener.open.side_effect = [io.BytesIO(data), io.BytesIO(data[:-1]), io.BytesIO(data)]
            self.assertEqual(install.downloaded(spec, "fixture"), data)
            with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                install.downloaded(spec, "fixture")
            with patch.object(install, "MAX_DOWNLOAD", len(data) - 1):
                with self.assertRaisesRegex(RuntimeError, "SHA-256"):
                    install.downloaded(spec, "fixture")

    def test_dnsproxy_archive_pins_extracted_binary(self):
        data = b"fixture"
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            member = tarfile.TarInfo("linux-amd64/dnsproxy")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        with self.assertRaisesRegex(RuntimeError, "SHA-256"):
            install.dnsproxy_binary(stream.getvalue())
        with patch.object(install, "DNSPROXY_BINARY_SHA256", hashlib.sha256(data).hexdigest()):
            self.assertEqual(install.dnsproxy_binary(stream.getvalue()), data)

    def test_acl_error_does_not_expose_config(self):
        result = SimpleNamespace(returncode=1, stderr="sensitive config")
        with patch.object(install.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(RuntimeError, "configuration check failed") as raised:
                install.command(str(self.bin / "hysteria"), "acl", "test")
            self.assertNotIn(result.stderr, str(raised.exception))

    def test_install_failure_retry_and_clean_reinstall(self):
        def fake_cert(ip, cert, key):
            cert.write_bytes(b"fixture")
            key.write_bytes(b"fixture-key")

        def fake_command(*args, **kwargs):
            if args[0] != "systemctl":
                raise AssertionError(f"Unexpected command: {args[0]}")
            return SimpleNamespace(returncode=0)

        request = {**self.request, "units": {
            unit: (Path(__file__).parent / unit).read_text(encoding="utf-8")
            for unit in (install.SERVICE, install.DNS_SERVICE)
        }}
        with (patch.object(install, "require_root"),
              patch.object(install.platform, "machine", return_value="x86_64"),
              patch.object(install, "find_tool", side_effect=lambda name: name if name in {"systemctl", "ip", "ss", "openssl"} else None),
              patch.object(install, "check_systemd_version", return_value=255),
              patch.object(install, "confirm_port"),
              patch.object(install, "downloaded", return_value=b"fixture"),
              patch.object(install, "dnsproxy_binary", return_value=b"fixture"),
              patch.object(install, "generate_certificate", side_effect=fake_cert),
              patch.object(install, "certificate_not_after", return_value=""),
              patch.object(install, "check_policy"),
              patch.object(install, "apply_selinux_context"),
              patch.object(install, "local_ipv4_addresses", return_value=set()),
              patch.object(install, "wait_ready", side_effect=[RuntimeError("slow DNS"), None, None]),
              patch.object(install, "command", side_effect=fake_command)):
            with self.assertRaisesRegex(RuntimeError, "slow DNS"):
                install.install(request)
            self.assertFalse(install.any_managed_artifact())
            for _ in range(2):
                profiles = install.install(request)
                self.assertTrue(profiles["manualFirewall"])
                self.assertTrue(profiles["owner"]["password"].startswith("owner:"))
                endpoint = install.discover(request)
                self.assertEqual(endpoint["kind"], "managed")
                with self.assertRaisesRegex(RuntimeError, "already exists"):
                    install.install(request)
                self.assertEqual(install.remove_selfhost(endpoint), {"removed": True})
                self.assertFalse(install.any_managed_artifact())

    def test_ufw_has_port_rule_ignores_deny_reject_scoped_and_malformed(self):
        rules = [
            "ufw deny 443/udp",
            "ufw reject 443/udp",
            "ufw allow from 198.51.100.1 to any port 443 proto udp",
            "ufw allow out 443/udp",
            "ufw allow in on eth0 to any port 443 proto udp",
            "ufw allow 443/udp 'unclosed-quote",
        ]
        with patch.object(install, "ufw_added_lines", return_value=rules):
            self.assertFalse(install.ufw_has_port_rule(443))
        with patch.object(install, "ufw_added_lines", return_value=["ufw allow proto udp from any to 0.0.0.0/0 port 443"]):
            self.assertTrue(install.ufw_has_port_rule(443))

    def test_install_ufw_rollback_failure_retains_recovery_state(self):
        def fake_cert(ip, cert, key):
            cert.write_bytes(b"fixture")
            key.write_bytes(b"fixture-key")

        def fake_command(*args, check=True):
            if args == ("ufw", "status"):
                return SimpleNamespace(returncode=0, stdout="Status: active\n")
            if args[:2] == ("ufw", "show"):
                return SimpleNamespace(returncode=0, stdout="")
            if args[:2] == ("ufw", "allow"):
                return SimpleNamespace(returncode=0, stdout="Rule added\n")
            if args[:3] == ("ufw", "--force", "delete"):
                raise RuntimeError("ufw rollback failure")
            if args == ("systemctl", "enable", "--now", install.SERVICE):
                raise RuntimeError("start failed")
            return SimpleNamespace(returncode=0, stdout="")

        request = {**self.request, "openFirewall": True, "units": {
            unit: (Path(__file__).parent / unit).read_text(encoding="utf-8")
            for unit in (install.SERVICE, install.DNS_SERVICE)
        }}
        with (patch.object(install, "require_root"),
              patch.object(install.platform, "machine", return_value="x86_64"),
              patch.object(install, "find_tool", side_effect=lambda name: name if name in {"systemctl", "ip", "ss", "openssl", "ufw"} else None),
              patch.object(install, "check_systemd_version", return_value=255),
              patch.object(install, "confirm_port"),
              patch.object(install, "downloaded", return_value=b"fixture"),
              patch.object(install, "dnsproxy_binary", return_value=b"fixture"),
              patch.object(install, "generate_certificate", side_effect=fake_cert),
              patch.object(install, "check_policy"),
              patch.object(install, "apply_selinux_context"),
              patch.object(install, "local_ipv4_addresses", return_value=set()),
              patch.object(install, "command", side_effect=fake_command)):
            with patch.object(install,"owns_firewall_rule",return_value=True), self.assertRaisesRegex(RuntimeError,"ufw rollback failure"):
                install.install(request)
        self.assertFalse(install.SYSCTL_CONF.exists())
        self.assertEqual(install.discover(request)["kind"],"pending")

    def test_check_managed_paths_rejects_world_readable_private_files(self):
        self.create_installed()
        fake_euid = 0

        def fake_stat(path_obj, *args, **kwargs):
            if path_obj == self.root:
                mode = 0o040700
            elif path_obj == self.bin:
                mode = 0o040755
            elif path_obj == self.root / "server.key":
                mode = 0o100644
            else:
                mode = 0o100600
            return SimpleNamespace(st_uid=fake_euid, st_mode=mode)

        with (patch.object(install.os, "name", "posix"),
              patch.object(install.os, "geteuid", return_value=fake_euid, create=True),
              patch.object(Path, "stat", fake_stat)):
            with self.assertRaisesRegex(RuntimeError, "Unsafe owner or permissions"):
                install.check_managed_paths()

    def test_prepare_unit_normalizes_crlf_and_config_uses_5s_timeout(self):
        unit = "[Unit]\r\nDescription=Test\r\n[Service]\r\nAmbientCapabilities=CAP_NET_BIND_SERVICE\r\n"
        self.assertNotIn("\r", install.prepare_unit(install.SERVICE, unit, 443))
        self.assertNotIn("\r", install.prepare_unit(install.DNS_SERVICE, unit, 443))
        cfg = install.make_config(self.address, self.port, (), self.accounts)
        self.assertEqual(cfg["resolver"]["udp"]["timeout"], "5s")

    def test_certificate_not_after_parses_openssl_enddate(self):
        self.create_installed()
        cert = self.root / "server.crt"
        with (patch.object(install, "find_tool", return_value="/usr/bin/openssl"),
              patch.object(install, "command", return_value=SimpleNamespace(returncode=0, stdout="notAfter=Dec 12 18:48:37 2031 GMT\n"))):
            self.assertEqual(install.certificate_not_after(cert), "2031-12-12")


if __name__ == "__main__":
    unittest.main()
