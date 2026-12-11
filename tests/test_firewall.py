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

    def dropped(self):
        return 42 if self.applied else None


class Base(unittest.TestCase):
    kernel_lines = []

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.list = os.path.join(self.dir, "list.txt")
        self.allow = os.path.join(self.dir, "allow.txt")
        self.write(self.list, LIST)
        self.write(self.allow, "")
        # Never touch the real systemd of the machine running the tests.
        patcher = mock.patch.object(fw, "watcher_state", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)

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
            [log]
            file = {self.dir}/activity.log
            [usernames]
            usernames_url = {self.dir}/usernames.txt
            usernames_allowlist = {self.dir}/usernames-allow.txt
            [firewall]
            allowlist = {self.allow}
            """) + textwrap.dedent(extra))
        return path

    def read_log(self):
        with open(os.path.join(self.dir, "activity.log")) as f:
            return f.read()

    def run_main(self, *argv, backend=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(fw, "pick_backend", return_value=backend or FakeBackend()), \
                mock.patch.object(fw, "read_kernel_drops",
                                  side_effect=lambda n: self.kernel_lines[-n:]):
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
        self.assertIn("ip saddr @v4 counter drop", s)
        self.assertIn("ip6 saddr @v6 counter drop", s)
        self.assertIn("chain forward", s)
        self.assertNotIn(" log ", s)
        self.assertNotIn("auto-merge", s)

    def test_nft_ports_and_logging(self):
        s = fw.Nftables("reject", [22, 443], 10).script(self.nets)
        self.assertIn("ip saddr @v4 tcp dport { 22, 443 } counter reject", s)
        self.assertIn("ip6 saddr @v6 tcp dport { 22, 443 } counter reject", s)
        self.assertIn('ip saddr @v4 tcp dport { 22, 443 } limit rate 10/minute '
                      'log prefix "ip-blocklist drop: " level info', s)
        self.assertLess(s.index("log prefix"), s.index("counter reject"))
        self.assertIn('comment "reject|[22, 443]|10"', s)
        self.assertNotIn("chain forward", s)

    def test_nft_empty_sets(self):
        s = fw.Nftables("drop").script(set())
        self.assertNotIn("elements", s)

    def nft_fake(self, table_json, calls, fail_first_f=False):
        def fake_run(cmd, input_text=None, check=True):
            calls.append((cmd, input_text))
            if cmd[:2] == ["nft", "-j"]:
                if table_json is None:
                    return fw.subprocess.CompletedProcess(cmd, 1, "", "No such file")
                return fw.subprocess.CompletedProcess(cmd, 0, table_json, "")
            return fw.subprocess.CompletedProcess(cmd, 0, "", "")
        return fake_run

    def table_json(self, comment, elems):
        import json
        return json.dumps({"nftables": [
            {"table": {"family": "inet", "name": "ip_blocklist", "comment": comment}},
            {"set": {"family": "inet", "name": "v4", "table": "ip_blocklist", "elem": elems}},
            {"rule": {"chain": "input", "expr": [{"counter": {"packets": 7, "bytes": 420}},
                                                 {"drop": None}]}},
            {"rule": {"chain": "forward", "expr": [{"counter": {"packets": 2, "bytes": 80}}]}},
        ]})

    def test_nft_updates_only_changed_ips(self):
        b = fw.Nftables("drop", None, 10)
        calls = []
        js = self.table_json(b.signature(), ["2.57.121.112", "1.2.3.4",
                                             {"prefix": {"addr": "45.194.92.0", "len": 24}}])
        with mock.patch.object(fw, "run", self.nft_fake(js, calls)):
            b.apply({net("2.57.121.112/32"), net("45.194.92.0/24"), net("5.6.7.8/32")})
            self.assertEqual(b.dropped(), 9)
            self.assertEqual(b.count(), 3)
        script = [c[1] for c in calls if c[0] == ["nft", "-f", "-"]]
        self.assertEqual(script, ["delete element inet ip_blocklist v4 { 1.2.3.4 }\n"
                                  "add element inet ip_blocklist v4 { 5.6.7.8 }\n"])

    def test_nft_unchanged_does_nothing(self):
        b = fw.Nftables("drop")
        calls = []
        js = self.table_json(b.signature(), ["2.57.121.112"])
        with mock.patch.object(fw, "run", self.nft_fake(js, calls)):
            b.apply({net("2.57.121.112/32")})
        self.assertFalse([c for c in calls if c[0] == ["nft", "-f", "-"]])

    def test_nft_rebuilds_when_settings_change_or_table_missing(self):
        for js in (self.table_json("drop|[22]|10", ["2.57.121.112"]), None,
                   self.table_json("drop|None|0", [{"range": ["1.2.3.4", "1.2.3.5"]}])):
            b = fw.Nftables("drop")
            calls = []
            with mock.patch.object(fw, "run", self.nft_fake(js, calls)):
                b.apply({net("2.57.121.112/32")})
            scripts = [c[1] for c in calls if c[0] == ["nft", "-f", "-"]]
            self.assertEqual(len(scripts), 1)
            self.assertIn("delete table inet ip_blocklist", scripts[0])

    def test_ipset_text_swaps(self):
        t = fw.Ipset("drop").restore_text(self.nets, 65536)
        self.assertIn("add ip-blocklist4-new 2.57.121.112 -exist", t)
        self.assertIn("add ip-blocklist6-new 2a01:4f8:1::5 -exist", t)
        self.assertIn("swap ip-blocklist4-new ip-blocklist4", t)
        self.assertLess(t.index("add ip-blocklist4-new"), t.index("swap ip-blocklist4-new"))

    def test_ipset_rules(self):
        b = fw.Ipset("drop", [22])
        self.assertEqual(b.rules("iptables", "ip-blocklist4", [22]),
                         [["-p", "tcp", "-m", "tcp", "--dport", "22", "-m", "set",
                           "--match-set", "ip-blocklist4", "src", "-j", "DROP"]])
        b = fw.Ipset("reject", [80, 443], 5)
        log, reject = b.rules("ip6tables", "ip-blocklist6", [80, 443])
        self.assertIn("80,443", reject)
        self.assertIn("icmp6-port-unreachable", reject)
        self.assertEqual(log[-6:], ["-j", "LOG", "--log-prefix", "ip-blocklist drop: ",
                                    "--log-level", "6"])
        self.assertIn("5/min", log)

    def test_iptables_text(self):
        t = fw.Iptables("drop").restore_text(self.nets, 4)
        self.assertIn("-A IP-BLOCKLIST -s 2.57.121.112/32 -j IP-BLOCKLIST-DROP", t)
        self.assertNotIn("2a01", t)
        self.assertTrue(t.rstrip().endswith("COMMIT"))
        self.assertEqual(fw.Iptables("drop", None, 3).drop_rules("iptables")[-1], ["-j", "DROP"])

    def run_listing(self, listing, func):
        calls = []

        def fake_run(cmd, input_text=None, check=True):
            calls.append(cmd)
            return fw.subprocess.CompletedProcess(cmd, 0, listing if "-S" in cmd else "", "")

        with mock.patch.object(fw, "run", fake_run):
            result = func()
        return result, [c for c in calls if "-S" not in c]

    def test_sync_rules_leaves_correct_rules_alone(self):
        listing = ("-P INPUT ACCEPT\n-A INPUT -j IP-BLOCKLIST\n"
                   "-A INPUT -s 1.1.1.1/32 -j ACCEPT\n")
        _, changes = self.run_listing(listing, lambda: fw.sync_rules(
            "iptables", "INPUT", [["-j", "IP-BLOCKLIST"]], lambda r: "IP-BLOCKLIST" in r))
        self.assertEqual(changes, [])

    def test_sync_rules_replaces_stale(self):
        listing = ("-P INPUT ACCEPT\n"
                   "-A INPUT -p tcp -m tcp --dport 22 -j IP-BLOCKLIST\n"
                   "-A INPUT -s 1.1.1.1/32 -j ACCEPT\n")
        _, changes = self.run_listing(listing, lambda: fw.sync_rules(
            "iptables", "INPUT", [["-j", "IP-BLOCKLIST"]], lambda r: "IP-BLOCKLIST" in r))
        # The new rule goes in first. (The fake listing doesn't change after
        # the insert, so the delete-by-position step finds nothing below it.)
        self.assertEqual(changes[0], ["iptables", "-w", "-I", "INPUT", "1", "-j", "IP-BLOCKLIST"])
        self.assertEqual(changes[1:], [])

    def test_iptables_counters(self):
        listing = ("-P INPUT ACCEPT\n"
                   "-A INPUT -m set --match-set ip-blocklist4 src -m limit --limit 10/min "
                   '-c 4 240 -j LOG --log-prefix "ip-blocklist drop: " --log-level 6\n'
                   "-A INPUT -m set --match-set ip-blocklist4 src -c 12 720 -j DROP\n"
                   "-A INPUT -s 1.1.1.1/32 -c 99 0 -j ACCEPT\n")
        n, _ = self.run_listing(listing, lambda: fw.iptables_counters(
            "iptables", "INPUT", lambda r: "ip-blocklist4" in r and "LOG" not in r))
        self.assertEqual(n, 12)


class TestActivityLog(unittest.TestCase):
    def test_change_lines_with_reasons(self):
        reasons = fw.parse_reasons("1.2.3.4 # SSH failed login\n5.6.7.8\n")
        lines = fw.change_lines({"1.2.3.4", "5.6.7.8", "9.9.9.9"}, {"9.9.9.9", "8.8.4.4"}, reasons)
        self.assertEqual(lines, ["blocked 1.2.3.4 (SSH failed login)", "blocked 5.6.7.8",
                                 "unblocked 8.8.4.4"])

    def test_change_lines_capped(self):
        new = {f"5.6.{i // 256}.{i % 256}" for i in range(fw.MAX_IPS_LOGGED + 5)}
        lines = fw.change_lines(new, set(), {})
        self.assertEqual(len(lines), fw.MAX_IPS_LOGGED + 1)
        self.assertEqual(lines[-1], "... and 5 more blocked")

    def test_format_drop(self):
        line = ("2026-12-11T19:00:01+0000 web kernel: ip-blocklist drop: IN=eth0 OUT= "
                "MAC=00:11 SRC=45.194.92.12 DST=203.0.113.1 LEN=60 TOS=0x00 PROTO=TCP "
                "SPT=51234 DPT=22 WINDOW=64240 SYN")
        self.assertEqual(fw.format_drop(line, {"45.194.92.12": "HTTP 404"}),
                         "2026-12-11T19:00:01+0000  45.194.92.12" + " " * 27
                         + " -> TCP port 22  (HTTP 404)")
        self.assertEqual(fw.format_drop("no fields here", {}), "no fields here")

    def test_health(self):
        now = fw.now_text()
        ok = {"checked_at": now, "blocked": ["1.2.3.4", "5.6.7.8"]}
        self.assertTrue(fw.health(ok, 2, 5).startswith("OK"))
        self.assertIn("dropped 5 packets", fw.health(ok, 2, 5))
        self.assertIn("not in the firewall", fw.health(ok, None, None))
        self.assertIn("holds 1 IPs", fw.health(ok, 1, 0))
        self.assertIn("no sync has run", fw.health({}, None, None))
        self.assertIn("no sync for", fw.health(dict(ok, checked_at="2020-01-01 00:00:00 UTC"), 2, 0))
        self.assertIn("failed: boom", fw.health(dict(ok, last_error="boom"), 2, 0))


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

    def test_sync_writes_activity_log(self):
        cfg = self.config()
        self.run_main("-c", cfg, "sync")
        log = self.read_log()
        self.assertIn("UTC blocked 2.57.121.112 (SSH failed login)\n", log)
        self.assertIn("UTC blocked 2a01:4f8:1::5\n", log)
        self.assertIn("sync: 4 IPs blocked on all ports with nftables (+4 -0)", log)
        self.assertIn("42 packets dropped so far", log)

        self.write(self.list, LIST.replace("45.194.92.12 # HTTP 404\n", ""))
        self.run_main("-c", cfg, "sync")
        log = self.read_log()
        self.assertIn("UTC unblocked 45.194.92.12\n", log)
        self.assertIn("(+0 -1)", log)

        code, out, _ = self.run_main("-c", cfg, "log", "-n", "2")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn("sync: 3 IPs", lines[1])
        self.assertIn("log --drops", lines[3])

    def test_errors_logged_and_shown_in_status(self):
        os.unlink(self.list)
        cfg = self.config()
        self.assertEqual(self.run_main("-c", cfg, "sync")[0], 1)
        self.assertIn("ERROR sync: Cannot read", self.read_log())
        _, out, _ = self.run_main("-c", cfg, "status")
        self.assertIn("PROBLEM: the last run failed", out)

        self.write(self.list, LIST)
        b = FakeBackend()
        self.run_main("-c", cfg, "sync", backend=b)
        _, out, _ = self.run_main("-c", cfg, "status", backend=b)
        self.assertTrue(out.startswith("OK: the firewall is blocking every IP"), out)
        self.assertIn("Packets dropped:  42", out)

    def test_download_warning_logged(self):
        cfg = self.config()
        self.run_main("-c", cfg, "sync")
        with mock.patch.object(fw, "download", side_effect=fw.Error("Download failed: boom")):
            self.run_main("-c", cfg, "sync")
        self.assertIn("WARNING Download failed: boom. Keeping the last good list.", self.read_log())

    def test_log_file_off(self):
        cfg = self.config()
        text = open(cfg).read().replace(f"file = {self.dir}/activity.log", "file =")
        self.write(cfg, text)
        self.run_main("-c", cfg, "sync")
        self.assertFalse(os.path.exists(os.path.join(self.dir, "activity.log")))
        self.assertEqual(self.run_main("-c", cfg, "log")[0], 1)

    def test_log_drops(self):
        cfg = self.config()
        self.run_main("-c", cfg, "sync")
        line = ("2026-12-11T19:00:01+0000 web kernel: ip-blocklist drop: IN=eth0 OUT= "
                "SRC=2.57.121.112 DST=203.0.113.1 PROTO=TCP SPT=1 DPT=22")
        self.kernel_lines = [line]
        _, out, _ = self.run_main("-c", cfg, "log", "--drops")
        self.assertIn("2.57.121.112", out)
        self.assertIn("TCP port 22  (SSH failed login)", out)

    def test_status_shows_latest_blocked_connections(self):
        cfg = self.config()
        b = FakeBackend()
        self.run_main("-c", cfg, "sync", backend=b)
        self.kernel_lines = [
            "2026-12-11T19:00:01+0000 web kernel: ip-blocklist drop: IN=eth0 OUT= "
            "SRC=2.57.121.112 DST=203.0.113.1 PROTO=TCP SPT=1 DPT=22"]
        with mock.patch.object(fw.os, "geteuid", return_value=0):
            _, out, _ = self.run_main("-c", cfg, "status", backend=b)
        self.assertIn("Latest blocked connections", out)
        self.assertIn("2.57.121.112", out)
        self.assertIn("(SSH failed login)", out)

    def test_log_drops_explains_empty(self):
        cfg = self.config()
        b = FakeBackend()
        self.run_main("-c", cfg, "sync", backend=b)
        with mock.patch.object(fw.os, "geteuid", return_value=1000):
            _, out, _ = self.run_main("-c", cfg, "log", "--drops", backend=b)
        self.assertIn("Run it with sudo", out)
        with mock.patch.object(fw.os, "geteuid", return_value=0), \
                mock.patch.object(fw, "rules_have_logging", return_value=True), \
                mock.patch.object(fw, "in_container", return_value=True):
            _, out, _ = self.run_main("-c", cfg, "log", "--drops", backend=b)
        self.assertIn("dropped 42 packets, but none of them are in the kernel log", out)
        self.assertIn("nf_log_all_netns=1", out)
        with mock.patch.object(fw.os, "geteuid", return_value=0), \
                mock.patch.object(fw, "rules_have_logging", return_value=False):
            _, out, _ = self.run_main("-c", cfg, "log", "--drops", backend=b)
        self.assertIn("rules don't log", out)

    def test_read_kernel_drops_falls_back_without_grep(self):
        line = "2026-12-11T19:00:01+0000 web kernel: ip-blocklist drop: SRC=1.2.3.4 DPT=22"
        calls = []

        def fake_run(cmd, input_text=None, check=True):
            calls.append(cmd)
            if "-g" in cmd:
                return fw.subprocess.CompletedProcess(cmd, 1, "", "no pattern support")
            return fw.subprocess.CompletedProcess(cmd, 0, "other line\n" + line + "\n", "")

        with mock.patch.object(fw, "run", fake_run), \
                mock.patch.object(fw, "have", return_value=True):
            self.assertEqual(fw.read_kernel_drops(5), [line])
        self.assertEqual(len(calls), 2)

    def test_contained_entries_dropped(self):
        kept, _ = fw.filter_networks({net("45.194.92.0/24"), net("45.194.92.12/32"),
                                      net("5.6.7.8/32")}, [])
        self.assertEqual(kept, {net("45.194.92.0/24"), net("5.6.7.8/32")})

    def test_status(self):
        cfg = self.config("block = both\n")
        self.run_main("-c", cfg, "sync")
        _, out, _ = self.run_main("-c", cfg, "status")
        self.assertIn("TCP ports 22, 80, 443", out)
        self.assertIn("Blocked in list:  4", out)


class TestIniEditing(unittest.TestCase):
    TEXT = textwrap.dedent("""\
        # top comment
        [source]
        # The list to follow.
        url = https://example.com/list.txt

        [firewall]
        # all, ssh, web or both
        block = all
        allowlist = /a.txt
            /b.txt
        # max
        max_entries = 10

        [log]
        file = /x.log
        """)

    def test_replace_keeps_comments(self):
        out = fw.set_ini_value(self.TEXT, "firewall", "block", "ssh")
        self.assertIn("# all, ssh, web or both\nblock = ssh\n", out)
        self.assertEqual(out.replace("block = ssh", "block = all"), self.TEXT)

    def test_replace_multiline_value(self):
        out = fw.set_ini_value(self.TEXT, "firewall", "allowlist", "/c.txt")
        self.assertIn("allowlist = /c.txt\n# max\n", out)
        self.assertNotIn("/b.txt", out)

    def test_insert_into_existing_section(self):
        out = fw.set_ini_value(self.TEXT, "source", "interval", "30min")
        self.assertIn("url = https://example.com/list.txt\ninterval = 30min\n\n[firewall]", out)

    def test_insert_new_section(self):
        out = fw.set_ini_value(self.TEXT, "state", "directory", "/s")
        self.assertTrue(out.endswith("file = /x.log\n\n[state]\ndirectory = /s\n"))
        self.assertEqual(fw.set_ini_value("", "log", "file", ""), "[log]\nfile = \n")

    def test_remove(self):
        out = fw.set_ini_value(self.TEXT, "firewall", "max_entries", None)
        self.assertNotIn("max_entries", out)
        self.assertEqual(fw.set_ini_value(self.TEXT, "firewall", "action", None), self.TEXT)

    def test_same_key_other_section_untouched(self):
        text = "[log]\nfile = /x\n[other]\nfile = /y\n"
        self.assertEqual(fw.set_ini_value(text, "log", "file", "/z"),
                         "[log]\nfile = /z\n[other]\nfile = /y\n")

    def test_resolve_setting(self):
        self.assertEqual(fw.resolve_setting("block"), ("firewall", "block"))
        self.assertEqual(fw.resolve_setting("firewall.block"), ("firewall", "block"))
        self.assertEqual(fw.resolve_setting("drops-per-minute"), ("log", "drops_per_minute"))
        for bad in ("nonsense", "log.block"):
            with self.assertRaises(fw.Error):
                fw.resolve_setting(bad)

    def test_parse_interval(self):
        self.assertEqual(fw.parse_interval("hourly"), 3600)
        self.assertEqual(fw.parse_interval("daily"), 86400)
        self.assertEqual(fw.parse_interval("30min"), 1800)
        self.assertEqual(fw.parse_interval("15m"), 900)
        self.assertEqual(fw.parse_interval("2h"), 7200)
        self.assertEqual(fw.parse_interval("2 hours"), 7200)
        for bad in ("1min", "30s", "8d", "often"):
            with self.assertRaises(fw.Error, msg=bad):
                fw.parse_interval(bad)

    def test_packaged_example_round_trips(self):
        example = os.path.join(os.path.dirname(__file__), "..", "firewall", "config.example.ini")
        with open(example) as f:
            text = f.read()
        out = fw.set_ini_value(text, "firewall", "block", "web")
        self.assertEqual(len(out.splitlines()), len(text.splitlines()))
        self.assertIn("\nblock = web\n", out)


class TestConfigCommands(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(fw, "apply_timer_interval")
        self.timer = p.start()
        self.addCleanup(p.stop)

    def text(self, path):
        with open(path) as f:
            return f.read()

    def test_set_validates_and_applies(self):
        cfg = self.config()
        b = FakeBackend()
        self.run_main("-c", cfg, "sync", backend=b)
        code, out, err = self.run_main("-c", cfg, "config", "set", "block", "ssh", backend=b)
        self.assertEqual(code, 0, err)
        self.assertIn("block: all -> ssh", out)
        self.assertIn("on TCP port 22", out)
        self.assertEqual(fw.Config(cfg).ports, [22])
        self.assertIn("config: block changed from 'all' to 'ssh'", self.read_log())

        before = self.text(cfg)
        code, _, err = self.run_main("-c", cfg, "config", "set", "block", "mail")
        self.assertEqual(code, 1)
        self.assertIn("block must be", err)
        self.assertEqual(self.text(cfg), before)

    def test_set_ports_list_and_get(self):
        cfg = self.config()
        self.run_main("-c", cfg, "config", "set", "ssh_ports", "22,", "2222")
        self.assertEqual(self.run_main("-c", cfg, "config", "get", "ssh_ports")[1], "22 2222\n")
        self.assertEqual(self.run_main("-c", cfg, "config", "get", "web_ports")[1], "80 443\n")

    def test_reset(self):
        cfg = self.config("action = reject\n")
        self.run_main("-c", cfg, "config", "reset", "action")
        self.assertNotIn("action", self.text(cfg))
        _, out, _ = self.run_main("-c", cfg, "config", "reset", "action")
        self.assertIn("already drop", out)

    def test_non_firewall_settings_wait_for_next_sync(self):
        cfg = self.config()
        b = FakeBackend()
        _, out, _ = self.run_main("-c", cfg, "config", "set", "timeout", "30", backend=b)
        self.assertIn("next sync", out)
        self.assertEqual(b.applied, [])

    def test_interval_updates_timer(self):
        cfg = self.config()
        self.run_main("-c", cfg, "config", "set", "interval", "30min")
        self.timer.assert_called_once_with(1800)
        self.assertEqual(fw.Config(cfg).interval, 1800)
        self.run_main("-c", cfg, "config", "reset", "interval")
        self.timer.assert_called_with(3600)
        self.assertEqual(self.run_main("-c", cfg, "config", "set", "interval", "1min")[0], 1)

    def test_url_change_downloads(self):
        cfg = self.config()
        other = os.path.join(self.dir, "other.txt")
        self.write(other, "5.6.7.8\n")
        b = FakeBackend()
        self.run_main("-c", cfg, "config", "set", "url", other, backend=b)
        self.assertEqual(b.applied[-1], {net("5.6.7.8/32")})

    def test_show(self):
        cfg = self.config("block = web\n")
        _, out, _ = self.run_main("-c", cfg, "config", "show")
        self.assertRegex(out, r"\* block +?= web ")
        self.assertRegex(out, r"   action +?= drop ")
        self.assertIn("[log]", out)

    def test_set_fixes_broken_config(self):
        cfg = self.config("block = mail\n")
        code, _, err = self.run_main("-c", cfg, "config", "set", "block", "both")
        self.assertEqual(code, 0, err)
        self.assertEqual(fw.Config(cfg).block, "both")

    def test_block_shortcut(self):
        cfg = self.config()
        b = FakeBackend()
        self.run_main("-c", cfg, "sync", backend=b)
        _, out, _ = self.run_main("-c", cfg, "block", "both", "--ssh-ports", "2222", backend=b)
        c = fw.Config(cfg)
        self.assertEqual((c.block, c.ports), ("both", [80, 443, 2222]))
        self.assertEqual(out.count("Now "), 1)   # applied once, at the end
        _, out, _ = self.run_main("-c", cfg, "block")
        self.assertIn("TCP ports 80, 443, 2222", out)
        self.run_main("-c", cfg, "block", "--web-ports", "443")
        self.assertEqual(fw.Config(cfg).ports, [443, 2222])

    def test_allow_add_remove_list(self):
        cfg = self.config()
        b = FakeBackend()
        self.run_main("-c", cfg, "sync", backend=b)
        self.assertIn(net("45.194.92.12/32"), b.applied[-1])

        code, out, _ = self.run_main("-c", cfg, "allow", "add", "45.194.92.12", "-m", "my  office",
                                     backend=b)
        self.assertEqual(code, 0)
        self.assertIn("(+0 -1)", out)
        self.assertNotIn(net("45.194.92.12/32"), b.applied[-1])
        self.assertEqual(self.text(self.allow), "45.194.92.12  # my office\n")
        self.assertIn("unblocked 45.194.92.12", self.read_log())

        _, out, _ = self.run_main("-c", cfg, "allow", "add", "45.194.92.12")
        self.assertIn("already allowed", out)
        _, out, _ = self.run_main("-c", cfg, "allow", "list")
        self.assertIn("45.194.92.12  # my office", out)

        code, out, _ = self.run_main("-c", cfg, "allow", "remove", "45.194.92.12", backend=b)
        self.assertEqual(code, 0)
        self.assertIn("(+1 -0)", out)
        self.assertEqual(self.text(self.allow), "")
        code, _, err = self.run_main("-c", cfg, "allow", "remove", "45.194.92.12")
        self.assertEqual(code, 1)
        self.assertEqual(self.run_main("-c", cfg, "allow", "add", "nope")[0], 1)

    def test_health_uses_interval(self):
        state = {"checked_at": "2020-01-01 00:00:00 UTC", "blocked": []}
        recent = (fw.datetime.datetime.now(fw.datetime.timezone.utc)
                  - fw.datetime.timedelta(hours=20)).strftime("%Y-%m-%d %H:%M:%S UTC")
        state["checked_at"] = recent
        self.assertIn("no sync for", fw.health(state, 0, 0, 3600))
        self.assertTrue(fw.health(state, 0, 0, 86400).startswith("OK"))


USERNAMES = """\
# SSH usernames tried in failed logins (from 2 or more different IPs)
# Entries: 3
admin
oracle
mike
"""


class TestUsernames(Base):
    def setUp(self):
        super().setUp()
        self.write(os.path.join(self.dir, "usernames.txt"), USERNAMES)
        patcher = mock.patch.object(fw, "local_login_users", return_value={"mike"})
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(fw, "watcher_state", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def synced(self, extra=""):
        cfg = self.config(extra)
        self.backend = FakeBackend()
        code, out, err = self.run_main("-c", cfg, "sync", backend=self.backend)
        self.assertEqual(code, 0, err)
        return cfg, fw.Config(cfg)

    def test_parse(self):
        self.assertEqual(fw.parse_ssh_username(
            "Failed password for invalid user admin from 45.1.1.1 port 22 ssh2"),
            ("admin", net("45.1.1.1/32")))
        self.assertEqual(fw.parse_ssh_username(
            "Connection closed by authenticating user root ::ffff:45.1.1.2 port 22 [preauth]"),
            ("root", net("45.1.1.2/32")))
        self.assertEqual(fw.parse_ssh_username(
            "message repeated 2 times: [ Invalid user pi from 2a01:4f8::9 port 9]"),
            ("pi", net("2a01:4f8::9/128")))
        self.assertIsNone(fw.parse_ssh_username("Accepted password for mike from 45.1.1.1 port 1 ssh2"))
        self.assertEqual(fw.parse_usernames(USERNAMES + "bad name\n<html>\n"),
                         ({"admin", "oracle", "mike"}, 2))

    def test_sync_downloads_usernames_list(self):
        cfg, c = self.synced()
        self.assertEqual(fw.parse_usernames(fw.read_text(c.usernames_cache))[0],
                         {"admin", "oracle", "mike"})
        self.assertIn("usernames list: 3 usernames (+3 -0)", self.read_log())
        # An error page doesn't replace it.
        self.write(os.path.join(self.dir, "usernames.txt"), "<html> oops </html>\n")
        self.run_main("-c", cfg, "sync")
        self.assertEqual(len(fw.parse_usernames(fw.read_text(c.usernames_cache))[0]), 3)
        self.assertIn("no usernames in it", self.read_log())

    def test_guard(self):
        self.write(os.path.join(self.dir, "usernames-allow.txt"), "orac*\n")
        self.write(self.allow, "45.9.9.9\n")
        cfg, c = self.synced()
        g = fw.UsernameGuard(c)
        msg = "Invalid user {} from {} port 22"
        self.assertEqual(g.check(msg.format("admin", "45.1.1.1")), ("45.1.1.1", "admin"))
        self.assertIsNone(g.check(msg.format("root", "45.1.1.1")))      # not listed
        self.assertIsNone(g.check(msg.format("oracle", "45.1.1.1")))    # allowlisted pattern
        self.assertIsNone(g.check(msg.format("mike", "45.1.1.1")))      # local account
        self.assertIsNone(g.check(msg.format("admin", "192.168.1.9")))  # private
        self.assertIsNone(g.check(msg.format("admin", "45.9.9.9")))     # allowlisted IP
        self.assertIsNone(g.check(msg.format("admin", "2.57.121.112")))  # already listed

    def test_block_check_unblock(self):
        cfg, c = self.synced()
        with mock.patch.object(fw, "pick_backend", return_value=self.backend):
            self.assertTrue(fw.block_for_username(c, "45.1.1.1", "admin"))
            self.assertFalse(fw.block_for_username(c, "45.1.1.1", "admin"))
        self.assertIn(net("45.1.1.1/32"), self.backend.applied[-1])
        self.assertIn("blocked 45.1.1.1 (tried SSH username admin)", self.read_log())
        code, out, _ = self.run_main("-c", cfg, "check", "45.1.1.1")
        self.assertIn("because it tried SSH username admin", out)
        code, out, _ = self.run_main("-c", cfg, "usernames", "blocked")
        self.assertIn("45.1.1.1", out)
        # A later sync keeps it.
        self.run_main("-c", cfg, "sync", backend=self.backend)
        self.assertIn(net("45.1.1.1/32"), self.backend.applied[-1])
        code, out, err = self.run_main("-c", cfg, "usernames", "unblock", "45.1.1.1",
                                       backend=self.backend)
        self.assertEqual(code, 0, err)
        self.assertNotIn(net("45.1.1.1/32"), self.backend.applied[-1])
        code, _, err = self.run_main("-c", cfg, "usernames", "unblock", "45.1.1.1")
        self.assertEqual(code, 1)

    def test_turning_off_unblocks(self):
        cfg, c = self.synced()
        with mock.patch.object(fw, "pick_backend", return_value=self.backend):
            fw.block_for_username(c, "45.1.1.1", "admin")
        code, out, err = self.run_main("-c", cfg, "config", "set", "block_usernames", "no",
                                       backend=self.backend)
        self.assertEqual(code, 0, err)
        self.assertNotIn(net("45.1.1.1/32"), self.backend.applied[-1])
        code, out, _ = self.run_main("-c", cfg, "usernames")
        self.assertIn("off (block_usernames = no)", out)

    def test_allow_add_unblocks_and_list(self):
        cfg, c = self.synced()
        with mock.patch.object(fw, "pick_backend", return_value=self.backend):
            fw.block_for_username(c, "45.1.1.1", "admin")
            fw.block_for_username(c, "45.1.1.2", "oracle")
        code, out, err = self.run_main("-c", cfg, "usernames", "allow", "add", "admin",
                                       backend=self.backend)
        self.assertEqual(code, 0, err)
        self.assertIn("Unblocked 1 IP", out)
        self.assertEqual(set(fw.read_username_blocks(c)), {"45.1.1.2"})
        self.assertNotIn(net("45.1.1.1/32"), self.backend.applied[-1])
        code, out, _ = self.run_main("-c", cfg, "usernames", "allow", "list")
        self.assertIn("admin", out)
        code, out, _ = self.run_main("-c", cfg, "usernames", "list")
        self.assertIn("admin (allowlisted: never blocked)", out)
        self.assertIn("mike (login account here: never blocked)", out)
        code, out, err = self.run_main("-c", cfg, "usernames", "allow", "remove", "admin")
        self.assertEqual(code, 0, err)
        code, out, err = self.run_main("-c", cfg, "usernames", "allow", "remove", "admin")
        self.assertEqual(code, 1)
        code, out, err = self.run_main("-c", cfg, "usernames", "allow", "add", "bad name")
        self.assertEqual(code, 1)

    def test_watch(self):
        cfg, c = self.synced()
        lines = [("Invalid user admin from 45.1.1.1 port 22", "10"),
                 ("Failed password for invalid user admin from 45.1.1.1 port 22 ssh2", "10"),
                 ("Invalid user root from 45.1.1.3 port 22", "11"),
                 ("Disconnected from invalid user oracle 45.1.1.4 port 22 [preauth]", "12")]
        with mock.patch.object(fw, "follow_ssh_log", return_value=iter(lines)):
            code, out, err = self.run_main("-c", cfg, "watch", backend=self.backend)
        self.assertIn("Watching for 3 listed SSH usernames", out)
        self.assertEqual(set(fw.read_username_blocks(c)), {"45.1.1.1", "45.1.1.4"})
        self.assertEqual(out.count("Blocked "), 2)
        self.assertIn(net("45.1.1.4/32"), self.backend.applied[-1])

    def test_watch_refuses_web_only_and_status_says_so(self):
        cfg, _ = self.synced("block = web\n")
        code, out, _ = self.run_main("-c", cfg, "watch")
        self.assertEqual(code, 0)
        self.assertIn("Not watching", out)
        code, out, _ = self.run_main("-c", cfg, "status")
        self.assertIn("NOT ACTIVE: block = web", out)

    def test_sync_starts_stopped_watcher(self):
        states = iter(["inactive", "active"])
        cfg = self.config()
        with mock.patch.object(fw, "watcher_state", side_effect=lambda: next(states)), \
                mock.patch.object(fw.os, "geteuid", return_value=0), \
                mock.patch.object(fw, "run", return_value=fw.subprocess.CompletedProcess(
                    [], 0, "", "")) as run:
            code, out, err = self.run_main("-c", cfg, "sync")
        self.assertEqual(code, 0, err)
        run.assert_called_once_with(["systemctl", "enable", "--now", fw.WATCH_SERVICE],
                                    check=False)
        self.assertIn("was inactive; started it", self.read_log())

    def test_watcher_left_alone_when_not_needed(self):
        for extra, on in (("block = web\n", True), ("", False)):
            c = fw.Config(self.config(extra))
            c.block_usernames = on
            with mock.patch.object(fw, "watcher_state", return_value="inactive"), \
                    mock.patch.object(fw, "run") as run:
                self.assertIsNone(fw.ensure_watcher(c))
                self.assertNotIn("PROBLEM", fw.usernames_summary(c))
            run.assert_not_called()
        c = fw.Config(self.config())
        with mock.patch.object(fw, "watcher_state", return_value="inactive"):
            self.assertIn("sudo systemctl enable --now", fw.usernames_summary(c))

    def test_follow_file_across_rotation(self):
        path = os.path.join(self.dir, "auth.log")
        self.write(path, "old line\n")
        steps = [lambda: self.append(path, "new 1\n"),
                 lambda: (os.rename(path, path + ".1"), self.write(path, "rotated 1\n"))]

        def fake_sleep(_):
            steps.pop(0)()

        g = fw.follow_file(path, poll=0)
        with mock.patch.object(fw.time, "sleep", side_effect=fake_sleep):
            got = [next(g), next(g)]
        g.close()
        self.assertEqual(got, ["new 1\n", "rotated 1\n"])

    def append(self, path, text):
        with open(path, "a") as f:
            f.write(text)


if __name__ == "__main__":
    unittest.main()
