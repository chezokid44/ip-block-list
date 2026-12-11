"""Tests for firewall/ipblocklist_firewall.py. Run: python3 -m unittest discover -s tests"""

import contextlib
import io
import ipaddress
import os
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "firewall"))
import ipblocklist_firewall as fw  # noqa: E402

os.environ["IP_BLOCKLIST_FW_NO_ROOT"] = "1"

LIST = """\
# IP blocklist: IPs with 3 or more failed logins or 404 errors
# Entries: 5
2.57.121.112 # SSH failed login
45.194.92.12 # HTTP 404
78.128.112.74 # SSH failed login, SSH watched user (root)
2a01:4f8:1::5
10.0.0.1 # private, never blocked
not-an-ip
"""


def net(t):
    return ipaddress.ip_network(t)


class FakeBackend:
    name = "nftables"

    def __init__(self):
        self.applied = []

    def apply(self, nets, maxelem=None):
        self.applied.append(set(nets))

    def remove(self):
        pass

    def count(self):
        return len(self.applied[-1]) if self.applied else None


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.list = os.path.join(self.dir, "list.txt")
        self.allow = os.path.join(self.dir, "allow.txt")
        self.write(self.list, LIST)
        self.write(self.allow, "")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, text):
        with open(path, "w") as f:
            f.write(text)

    def config(self, extra=""):
        path = os.path.join(self.dir, "config.ini")
        self.write(path, textwrap.dedent(f"""\
            [source]
            url = {self.list}
            [state]
            directory = {self.dir}/state
            [firewall]
            allowlist = {self.allow}
            """) + textwrap.dedent(extra))
        return path

    def run_main(self, *argv, backend=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(fw, "pick_backend", return_value=backend or FakeBackend()):
            code = fw.main(list(argv))
        return code, out.getvalue(), err.getvalue()


class TestParsing(Base):
    def test_parse_strips_reasons_and_counts_bad_lines(self):
        nets, bad = fw.parse_blocklist(LIST)
        self.assertIn(net("2.57.121.112/32"), nets)
        self.assertIn(net("2a01:4f8:1::5/128"), nets)
        self.assertEqual(bad, 1)
        self.assertEqual(len(nets), 5)

    def test_duplicates_collapse(self):
        nets, _ = fw.parse_blocklist("1.2.3.4\n1.2.3.4 # again\n::ffff:1.2.3.4\n")
        self.assertEqual(nets, {net("1.2.3.4/32")})

    def test_never_block(self):
        for t in ("10.0.0.1/32", "127.0.0.1/32", "192.168.1.0/24", "fe80::1/128",
                  "0.0.0.0/0", "2.0.0.0/7", "::/0"):
            self.assertTrue(fw.never_block(net(t)), t)
        self.assertFalse(fw.never_block(net("45.194.92.12/32")))
        self.assertFalse(fw.never_block(net("45.194.92.0/24")))

    def test_filter_allowlist_and_private(self):
        nets, _ = fw.parse_blocklist(LIST)
        kept, skipped = fw.filter_networks(nets, [net("45.194.92.0/24")])
        self.assertNotIn(net("45.194.92.12/32"), kept)
        self.assertNotIn(net("10.0.0.1/32"), kept)
        self.assertEqual(skipped, 2)
        self.assertEqual(len(kept), 3)

    def test_read_allowlist_skips_missing_and_comments(self):
        self.write(self.allow, "# me\n203.0.113.7 # home\n198.51.100.0/24\nbogus\n")
        with contextlib.redirect_stderr(io.StringIO()):
            nets = fw.read_allowlist([self.allow, "/nonexistent/allow.txt"])
        self.assertEqual(nets, [net("203.0.113.7/32"), net("198.51.100.0/24")])


class TestConfig(Base):
    def cfg(self, extra):
        return fw.Config(self.config(extra))

    def test_default_blocks_all_ports(self):
        self.assertIsNone(self.cfg("").ports)

    def test_block_modes(self):
        self.assertEqual(self.cfg("block = ssh\n").ports, [22])
        self.assertEqual(self.cfg("block = web\n").ports, [80, 443])
        self.assertEqual(self.cfg("block = both\n").ports, [22, 80, 443])
        self.assertEqual(self.cfg("block = ssh, web\n").ports, [22, 80, 443])

    def test_custom_ports(self):
        c = self.cfg("block = both\nssh_ports = 2222\nweb_ports = 443, 8443 443\n")
        self.assertEqual(c.ports, [443, 2222, 8443])

    def test_bad_values(self):
        for extra in ("block = mail\n", "ssh_ports = 70000\n", "ssh_ports = ssh\n",
                      "backend = pf\n", "action = maybe\n"):
            with self.assertRaises(fw.Error, msg=extra):
                self.cfg(extra)

    def test_bad_config_reported_cleanly(self):
        self.config("block = mail\n")
        code, _, err = self.run_main("-c", os.path.join(self.dir, "config.ini"), "status")
        self.assertEqual(code, 1)
        self.assertIn("block must be", err)


class TestBackends(unittest.TestCase):
    nets = {net("2.57.121.112/32"), net("2a01:4f8:1::5/128"), net("45.194.92.0/24")}

    def test_nft_all_ports(self):
        s = fw.Nftables("drop").script(self.nets)
        self.assertIn("delete table inet ip_blocklist", s)
        self.assertIn("2.57.121.112, 45.194.92.0/24,", s)
        self.assertIn("ip saddr @v4 drop", s)
        self.assertIn("ip6 saddr @v6 drop", s)
        self.assertIn("chain forward", s)

    def test_nft_ports(self):
        s = fw.Nftables("reject", [22, 443]).script(self.nets)
        self.assertIn("ip saddr @v4 tcp dport { 22, 443 } reject", s)
        self.assertIn("ip6 saddr @v6 tcp dport { 22, 443 } reject", s)
        self.assertNotIn("chain forward", s)

    def test_nft_empty_sets(self):
        s = fw.Nftables("drop").script(set())
        self.assertNotIn("elements", s)

    def test_ipset_text_swaps(self):
        t = fw.Ipset("drop").restore_text(self.nets, 65536)
        self.assertIn("add ip-blocklist4-new 2.57.121.112 -exist", t)
        self.assertIn("add ip-blocklist6-new 2a01:4f8:1::5 -exist", t)
        self.assertIn("swap ip-blocklist4-new ip-blocklist4", t)
        self.assertLess(t.index("add ip-blocklist4-new"), t.index("swap ip-blocklist4-new"))

    def test_ipset_rule_ports(self):
        b = fw.Ipset("drop", [22])
        self.assertEqual(b.rule("iptables", "ip-blocklist4"),
                         ["-p", "tcp", "-m", "tcp", "--dport", "22", "-m", "set",
                          "--match-set", "ip-blocklist4", "src", "-j", "DROP"])
        b = fw.Ipset("reject", [80, 443])
        self.assertIn("80,443", b.rule("ip6tables", "ip-blocklist6"))
        self.assertIn("icmp6-port-unreachable", b.rule("ip6tables", "ip-blocklist6"))

    def test_iptables_text(self):
        t = fw.Iptables("drop").restore_text(self.nets, 4)
        self.assertIn("-A IP-BLOCKLIST -s 2.57.121.112/32 -j DROP", t)
        self.assertNotIn("2a01", t)
        self.assertTrue(t.rstrip().endswith("COMMIT"))

    def test_sync_jump_rules_keeps_existing_and_drops_stale(self):
        calls = []
        listing = ("-P INPUT ACCEPT\n"
                   "-A INPUT -j IP-BLOCKLIST\n"
                   "-A INPUT -p tcp -m tcp --dport 22 -j IP-BLOCKLIST\n"
                   "-A INPUT -s 1.1.1.1/32 -j ACCEPT\n")

        def fake_run(cmd, input_text=None, check=True):
            calls.append(cmd)
            return fw.subprocess.CompletedProcess(cmd, 0, listing if "-S" in cmd else "", "")

        with mock.patch.object(fw, "run", fake_run):
            fw.sync_jump_rules("iptables", "INPUT", ["-j", "IP-BLOCKLIST"],
                               lambda r: "IP-BLOCKLIST" in r)
        changes = [c for c in calls if "-S" not in c]
        self.assertEqual(changes, [["iptables", "-w", "-D", "INPUT", "-p", "tcp", "-m", "tcp",
                                    "--dport", "22", "-j", "IP-BLOCKLIST"]])


class TestCommands(Base):
    def test_sync_applies_filtered_list_and_restore_reuses_it(self):
        self.write(self.allow, "45.194.92.12\n")
        cfg = self.config()
        b = FakeBackend()
        code, out, err = self.run_main("-c", cfg, "sync", backend=b)
        self.assertEqual(code, 0, err)
        self.assertEqual(b.applied[-1], {net("2.57.121.112/32"), net("78.128.112.74/32"),
                                         net("2a01:4f8:1::5/128")})
        self.assertIn("3 IPs blocked on all ports", out)
        self.assertIn("+3 -0", out)

        os.unlink(self.list)  # restore must not download
        b2 = FakeBackend()
        code, out, _ = self.run_main("-c", cfg, "restore", backend=b2)
        self.assertEqual(code, 0)
        self.assertEqual(b2.applied[-1], b.applied[-1])

    def test_sync_reports_added_and_removed(self):
        cfg = self.config("block = ssh\n")
        self.run_main("-c", cfg, "sync")
        self.write(self.list, LIST.replace("45.194.92.12 # HTTP 404\n", "")
                   + "31.14.254.32\n31.14.254.33\n")
        code, out, _ = self.run_main("-c", cfg, "sync")
        self.assertIn("+2 -1", out)
        self.assertIn("TCP port 22", out)

    def test_failed_download_keeps_last_list(self):
        cfg = self.config()
        self.run_main("-c", cfg, "sync")
        os.unlink(self.list)
        with mock.patch.object(fw, "download", side_effect=fw.Error("Download failed: boom")):
            b = FakeBackend()
            code, out, err = self.run_main("-c", cfg, "sync", backend=b)
        self.assertEqual(code, 0)
        self.assertIn("Keeping the last good list", err)
        self.assertEqual(len(b.applied[-1]), 4)

    def test_first_download_failure_is_an_error(self):
        os.unlink(self.list)
        code, _, err = self.run_main("-c", self.config(), "sync")
        self.assertEqual(code, 1)

    def test_shrunken_or_garbage_download_not_applied(self):
        cfg = self.config()
        self.run_main("-c", cfg, "sync")
        self.write(self.list, "<html>rate limited</html>\n")
        b = FakeBackend()
        code, _, err = self.run_main("-c", cfg, "sync", backend=b)
        self.assertEqual(code, 0)
        self.assertIn("no IPs", err)
        self.assertEqual(len(b.applied[-1]), 4)

        self.write(self.list, "2.57.121.112\n")
        b = FakeBackend()
        _, _, err = self.run_main("-c", cfg, "sync", backend=b)
        self.assertIn("far fewer", err)
        self.assertEqual(len(b.applied[-1]), 4)

        b = FakeBackend()
        self.run_main("-c", cfg, "sync", "--force", backend=b)
        self.assertEqual(b.applied[-1], {net("2.57.121.112/32")})

    def test_max_entries(self):
        code, _, err = self.run_main("-c", self.config("max_entries = 2\n"), "sync")
        self.assertEqual(code, 1)
        self.assertIn("max_entries", err)

    def test_check(self):
        self.write(self.allow, "45.194.92.12\n")
        cfg = self.config()
        self.run_main("-c", cfg, "sync")
        self.assertIn("is blocked", self.run_main("-c", cfg, "check", "2.57.121.112")[1])
        self.assertIn("allowed", self.run_main("-c", cfg, "check", "45.194.92.12")[1])
        self.assertIn("private", self.run_main("-c", cfg, "check", "10.0.0.1")[1])
        code, out, _ = self.run_main("-c", cfg, "check", "8.8.8.8")
        self.assertEqual(code, 1)
        self.assertIn("not on the list", out)

    def test_status(self):
        cfg = self.config("block = both\n")
        self.run_main("-c", cfg, "sync")
        _, out, _ = self.run_main("-c", cfg, "status")
        self.assertIn("TCP ports 22, 80, 443", out)
        self.assertIn("Blocked in list:  4", out)


if __name__ == "__main__":
    unittest.main()
