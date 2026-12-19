"""Tests for ipblocklist.py. Run: python3 -m unittest discover -s tests"""

import contextlib
import io
import ipaddress
import os
import sqlite3
import stat
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ipblocklist as ib  # noqa: E402

# Tests run as whatever user they run as; never switch to the service user.
os.environ["IP_BLOCKLIST_STAY_ROOT"] = "1"

AUTH_LOG = """\
Dec  8 10:00:01 web sshd[1001]: Failed password for root from 45.10.0.1 port 51234 ssh2
Dec  8 10:00:02 web sshd[1001]: Failed password for root from 45.10.0.1 port 51234 ssh2
Dec  8 10:00:03 web sshd[1002]: Invalid user admin from 45.10.0.2 port 40000
Dec  8 10:00:04 web sshd[1002]: Failed password for invalid user admin from 45.10.0.2 port 40000 ssh2
Dec  8 10:00:05 web sshd[1003]: Accepted publickey for mike from 45.10.0.9 port 2222 ssh2
Dec  8 10:00:06 web sshd[1004]: Connection closed by 45.10.0.3 port 1111 [preauth]
Dec  8 10:00:07 web CRON[1005]: Failed password for root from 45.10.0.4 port 1 ssh2
2026-12-08T10:00:08.000000+00:00 web sshd-session[1006]: Failed publickey for mike from 2a01:4f8::1 port 5555 ssh2
Dec  8 10:00:09 web sshd[1007]: message repeated 2 times: [ Failed password for root from 45.10.0.1 port 51234 ssh2]
"""

HTTP_LOG = """\
45.20.0.1 - - [08/Dec/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 196 "-" "bot"
45.20.0.1 - - [08/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 196 "-" "bot"
45.20.0.2 - - [08/Dec/2026:10:00:02 +0000] "GET / HTTP/1.1" 200 1024 "-" "Mozilla"
45.20.0.3 - - [08/Dec/2026:10:00:03 +0000] "GET /favicon.ico HTTP/1.1" 404 0 "-" "Mozilla"
example.com:443 45.20.0.4 - - [08/Dec/2026:10:00:04 +0000] "GET /x?a=1 HTTP/1.1" 404 10 "-" "curl"
2a01:4f8::2 - - [08/Dec/2026:10:00:05 +0000] "GET /a\\"b HTTP/1.1" 404 10 "-" "x"
45.20.0.5 - - [08/Dec/2026:10:00:06 +0000] "GET /secret HTTP/1.1" 401 10 "-" "x"
"""


class ParserTests(unittest.TestCase):
    def ssh(self, line):
        r = ib.parse_auth_log_line(line)
        return (str(r[0]), r[1]) if r else None

    def test_ssh_lines(self):
        lines = AUTH_LOG.splitlines()
        self.assertEqual(self.ssh(lines[0]), ("45.10.0.1", 1))
        self.assertEqual(self.ssh(lines[2]), ("45.10.0.2", 1))
        # Not double counted: the "Invalid user" line above already counts it.
        self.assertIsNone(self.ssh(lines[3]))
        self.assertIsNone(self.ssh(lines[4]))  # success
        self.assertIsNone(self.ssh(lines[5]))  # not a login failure
        self.assertIsNone(self.ssh(lines[6]))  # not sshd
        self.assertEqual(self.ssh(lines[7]), ("2a01:4f8::1", 1))  # Debian 13, ISO time
        self.assertEqual(self.ssh(lines[8]), ("45.10.0.1", 2))  # repeated message

    def test_ssh_journal_message(self):
        r = ib.parse_ssh_message("Failed password for root from ::ffff:45.10.0.7 port 22 ssh2")
        self.assertEqual(str(r[0]), "45.10.0.7")  # IPv4-mapped becomes IPv4

    def http(self, line, statuses=(404,)):
        r = ib.parse_http_line(line, set(statuses), ["/favicon.ico", "/robots.txt"])
        return str(r[0]) if r else None

    def test_http_lines(self):
        lines = HTTP_LOG.splitlines()
        self.assertEqual(self.http(lines[0]), "45.20.0.1")
        self.assertIsNone(self.http(lines[2]))  # 200
        self.assertIsNone(self.http(lines[3]))  # ignored path
        self.assertEqual(self.http(lines[4]), "45.20.0.4")  # vhost_combined
        self.assertEqual(self.http(lines[5]), "2a01:4f8::2")  # escaped quote
        self.assertIsNone(self.http(lines[6]))  # 401 off by default
        self.assertEqual(self.http(lines[6], (401, 404)), "45.20.0.5")

    def test_garbage(self):
        self.assertIsNone(self.http("not a log line"))
        self.assertIsNone(self.http('999.1.1.1 - - [x] "GET / HTTP/1.1" 404 1'))
        self.assertIsNone(self.ssh("Dec 8 sshd[1]: Failed password for root from bogus port 1"))


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.auth = os.path.join(self.d, "auth.log")
        self.access = os.path.join(self.d, "access.log")
        self.allow = os.path.join(self.d, "allow.txt")
        self.db = os.path.join(self.d, "db.sqlite")
        self.conf = os.path.join(self.d, "config.ini")
        self.write_config()

    def tearDown(self):
        self.tmp.cleanup()

    def write_config(self, **extra):
        settings = {"ignore_private": "no", "ssh_source": "file", "statuses": "404"}
        settings.update(extra)
        with open(self.conf, "w") as f:
            f.write(textwrap.dedent(f"""\
                [general]
                database = {self.db}
                threshold = 3
                allowlist = {self.allow}
                ignore_private = {settings['ignore_private']}
                [ssh]
                source = {settings['ssh_source']}
                log_files = {self.auth}
                watch_users_file = {self.d}/watch-users.txt
                [http]
                log_files = {self.d}/*access.log
                statuses = {settings['statuses']}
                [usernames]
                allowlist = {self.d}/usernames-allow.txt
                """))

    def append(self, path, text):
        with open(path, "a") as f:
            f.write(text)

    def scan(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ib.main(["-c", self.conf, "scan"])
        return out.getvalue()

    def listed(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ib.main(["-c", self.conf, "list"])
        return out.getvalue().split()

    def counts(self, ip):
        conn = sqlite3.connect(self.db)
        row = conn.execute("SELECT ssh_failures, http_failures FROM ips WHERE ip=?", (ip,)).fetchone()
        conn.close()
        return row

    def ssh_fail(self, ip, n=1):
        return "".join(f"Dec  8 10:00:00 web sshd[1]: Failed password for root from {ip} port 1 ssh2\n"
                       for _ in range(n))

    def http_404(self, ip, n=1, path="/nope"):
        return "".join(f'{ip} - - [08/Dec/2026:10:00:00 +0000] "GET {path} HTTP/1.1" 404 1 "-" "x"\n'
                       for _ in range(n))

    def test_sample_logs(self):
        self.append(self.auth, AUTH_LOG)
        self.append(self.access, HTTP_LOG)
        self.scan()
        # 45.10.0.1: 2 single + 1 line repeated twice = 4 -> listed.
        self.assertEqual(self.counts("45.10.0.1"), (4, 0))
        self.assertEqual(self.listed(), ["45.10.0.1"])

    def test_threshold_and_mixed_sources(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 2))
        self.append(self.access, self.http_404("45.1.1.2", 2))
        self.scan()
        self.assertEqual(self.listed(), [])
        # Third failure, from the other source, tips both over.
        self.append(self.access, self.http_404("45.1.1.1"))
        self.append(self.auth, self.ssh_fail("45.1.1.2"))
        self.scan()
        self.assertEqual(self.listed(), ["45.1.1.1", "45.1.1.2"])

    def test_rerun_does_not_double_count(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 2))
        self.scan()
        self.scan()
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (2, 0))
        self.assertEqual(self.listed(), [])
        self.append(self.auth, self.ssh_fail("45.1.1.1"))
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (3, 0))

    def test_partial_line_waits(self):
        line = self.ssh_fail("45.1.1.1")
        self.append(self.auth, line[:30])
        self.scan()
        self.assertIsNone(self.counts("45.1.1.1"))
        self.append(self.auth, line[30:])
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (1, 0))

    def test_rotation_reads_rest_of_old_file(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1"))
        self.scan()
        self.append(self.auth, self.ssh_fail("45.1.1.1"))  # written before rotation
        os.rename(self.auth, self.auth + ".1")
        self.append(self.auth, self.ssh_fail("45.1.1.1"))  # new file
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (3, 0))
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (3, 0))

    def test_truncation(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 2))
        self.scan()
        open(self.auth, "w").close()
        self.append(self.auth, self.ssh_fail("45.1.1.1"))
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (3, 0))

    def test_allowlist(self):
        with open(self.allow, "w") as f:
            f.write("# test machines\n45.9.9.9\n45.8.0.0/16  # office\nnot-an-ip\n")
        self.append(self.auth, self.ssh_fail("45.9.9.9", 5) + self.ssh_fail("45.8.1.2", 5))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.scan()
        self.assertIn("not an IP or CIDR", err.getvalue())
        self.assertIsNone(self.counts("45.9.9.9"))
        self.assertIsNone(self.counts("45.8.1.2"))
        self.assertEqual(self.listed(), [])

    def test_allowlist_added_later_removes_ip(self):
        self.append(self.auth, self.ssh_fail("45.9.9.9", 3))
        self.scan()
        self.assertEqual(self.listed(), ["45.9.9.9"])
        with open(self.allow, "w") as f:
            f.write("45.9.9.9\n")
        self.assertEqual(self.listed(), [])
        self.scan()
        self.assertIsNone(self.counts("45.9.9.9"))

    def test_private_ignored_by_default(self):
        self.write_config(ignore_private="yes")
        self.append(self.auth, self.ssh_fail("192.168.1.5", 3) + self.ssh_fail("127.0.0.1", 3)
                    + self.ssh_fail("8.8.4.4", 3))
        self.scan()
        self.assertEqual(self.listed(), ["8.8.4.4"])

    def test_no_duplicates(self):
        # Same addresses written different ways are one row.
        self.append(self.auth, self.ssh_fail("45.1.1.1") + self.ssh_fail("::ffff:45.1.1.1"))
        self.append(self.access, self.http_404("45.1.1.1"))
        self.append(self.auth, self.ssh_fail("2A01:4F8:0::1") + self.ssh_fail("2a01:4f8::1", 2))
        self.scan()
        self.append(self.auth, self.ssh_fail("45.1.1.1", 4))
        self.scan()
        conn = sqlite3.connect(self.db)
        rows = conn.execute("SELECT ip FROM ips").fetchall()
        conn.close()
        self.assertEqual(sorted(r[0] for r in rows), ["2a01:4f8::1", "45.1.1.1"])
        listed = self.listed()
        self.assertEqual(listed, ["45.1.1.1", "2a01:4f8::1"])
        self.assertEqual(len(listed), len(set(listed)))

    def test_listed_never_expires(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.scan()
        conn = sqlite3.connect(self.db)
        first = conn.execute("SELECT listed_at FROM ips").fetchone()[0]
        conn.close()
        self.append(self.auth, self.ssh_fail("45.1.1.1"))
        self.scan()
        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT listed_at FROM ips").fetchone()[0], first)
        conn.close()

    def test_journald_with_cursor(self):
        """A fake journalctl stands in for the real one."""
        self.write_config(ssh_source="journald")
        bindir = os.path.join(self.d, "bin")
        os.mkdir(bindir)
        argslog = os.path.join(self.d, "jargs")
        fake = os.path.join(bindir, "journalctl")
        with open(fake, "w") as f:
            f.write(textwrap.dedent(f"""\
                #!/bin/sh
                echo "$@" >> {argslog}
                case "$*" in *after-cursor*) exit 0;; esac
                for i in 1 2 3; do
                  echo '{{"__CURSOR":"c'$i'","MESSAGE":"Failed password for root from 45.7.7.7 port 22 ssh2"}}'
                done
                echo '{{"__CURSOR":"c4","MESSAGE":[73,110,118,97,108,105,100,32,117,115,101,114,32,120,32,102,114,111,109,32,52,53,46,55,46,55,46,56]}}'
                """))
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = bindir + os.pathsep + old_path
        try:
            self.scan()
            self.scan()
        finally:
            os.environ["PATH"] = old_path
        self.assertEqual(self.counts("45.7.7.7"), (3, 0))
        self.assertEqual(self.counts("45.7.7.8"), (1, 0))  # byte-array MESSAGE
        with open(argslog) as f:
            calls = f.read().splitlines()
        self.assertNotIn("--after-cursor", calls[0])
        self.assertIn("--after-cursor=c4", calls[1])
        self.assertIn("SYSLOG_IDENTIFIER=sshd-session", calls[0])

    def test_auto_falls_back_to_journald(self):
        self.write_config(ssh_source="auto")
        cfg = ib.load_config(self.conf)
        self.assertEqual(ib.expand(cfg.get("ssh", "log_files")), [])  # no auth.log

    def test_unreadable_log_is_a_warning(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.append(self.access, self.http_404("45.1.1.2", 3))
        real = ib.read_log_file
        def fake(conn, path, on_line):
            if path == self.auth:
                raise PermissionError(13, "Permission denied")
            return real(conn, path, on_line)
        ib.read_log_file = fake
        try:
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = ib.main(["-c", self.conf, "scan"])
        finally:
            ib.read_log_file = real
        self.assertEqual(rc, 1)
        self.assertIn("adm group", err.getvalue())
        self.assertEqual(self.listed(), ["45.1.1.2"])  # other logs still read
        self.scan()  # readable again: nothing was skipped for good
        self.assertEqual(self.listed(), ["45.1.1.1", "45.1.1.2"])

    def test_lock_waits_then_gives_up(self):
        import fcntl, threading
        self.scan()  # creates the database
        with open(self.db + ".lock", "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with ib.scan_lock(self.db, wait=1) as got:
                self.assertFalse(got)
            threading.Timer(0.5, held.close).start()
            with ib.scan_lock(self.db, wait=10) as got:
                self.assertTrue(got)

    def test_unopenable_database_is_a_clear_error(self):
        blocker = os.path.join(self.d, "not-a-dir")
        open(blocker, "w").close()
        self.write_config()
        with open(self.conf) as f:
            text = f.read().replace(f"database = {self.db}", f"database = {blocker}/x.db")
        with open(self.conf, "w") as f:
            f.write(text)
        with self.assertRaises(SystemExit) as cm:
            ib.main(["-c", self.conf, "stats"])
        self.assertIn("cannot open the database", str(cm.exception))

    def test_drop_to_service_user(self):
        from unittest import mock
        fake = mock.Mock(pw_uid=1234, pw_gid=1235, pw_dir="/var/lib/ip-blocklist")
        env = {k: v for k, v in os.environ.items() if k != "IP_BLOCKLIST_STAY_ROOT"}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("os.geteuid", return_value=0), \
             mock.patch("pwd.getpwnam", return_value=fake), \
             mock.patch("os.initgroups") as initgroups, \
             mock.patch("os.setgid") as setgid, mock.patch("os.setuid") as setuid:
            ib.drop_to_service_user()
            self.assertEqual(os.environ["HOME"], "/var/lib/ip-blocklist")
        initgroups.assert_called_once_with("ip-blocklist", 1235)
        setgid.assert_called_once_with(1235)
        setuid.assert_called_once_with(1234)
        # Not root, or no such user: nothing happens.
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("os.geteuid", return_value=1000), mock.patch("os.setuid") as setuid:
            ib.drop_to_service_user()
        setuid.assert_not_called()
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch("os.geteuid", return_value=0), \
             mock.patch("pwd.getpwnam", side_effect=KeyError), mock.patch("os.setuid") as setuid:
            ib.drop_to_service_user()
        setuid.assert_not_called()

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ib.main(["-c", self.conf, *args])
        return rc, out.getvalue() + err.getvalue()

    def test_list_all(self):
        self.append(self.auth, self.ssh_fail("45.1.1.10", 3) + self.ssh_fail("45.1.1.9"))
        self.append(self.access, self.http_404("45.1.1.9") + self.http_404("2a01:4f8::1"))
        self.scan()
        rc, out = self.run_cli("list", "--all")
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("IP"))
        self.assertEqual([l.split()[0] for l in lines[1:4]], ["45.1.1.9", "45.1.1.10", "2a01:4f8::1"])
        self.assertEqual(lines[1].split()[1:5], ["1", "1", "2", "no"])
        self.assertEqual(lines[2].split()[1:4], ["3", "0", "3"])
        self.assertNotEqual(lines[2].split()[4], "no")
        self.assertIn("3 IPs seen, 1 listed.", out)

    def test_allow_add_remove_list(self):
        with open(self.allow, "w") as f:
            f.write("# my notes\n10.0.0.0/8  # lan")  # no trailing newline
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3) + self.ssh_fail("45.1.1.2", 3))
        self.scan()
        rc, out = self.run_cli("allow", "add", "::ffff:45.1.1.1", "-m", "test\nbox")
        self.assertEqual(rc, 0)
        self.assertIn("Added 45.1.1.1", out)
        self.assertIn("Removed 1 IP(s) from the database", out)
        self.assertEqual(self.listed(), ["45.1.1.2"])
        with open(self.allow) as f:
            self.assertEqual(f.read(), "# my notes\n10.0.0.0/8  # lan\n45.1.1.1  # test box\n")
        rc, out = self.run_cli("allow", "add", "10.9.9.9")
        self.assertIn("already allowed by 10.0.0.0/8", out)
        rc, out = self.run_cli("allow", "add", "2a01:4f8::/32")
        self.assertIn("Added 2a01:4f8::/32", out)
        rc, out = self.run_cli("allow", "add", "nope")
        self.assertEqual(rc, 1)
        self.assertIn("not an IP address", out)
        rc, out = self.run_cli("allow", "list")
        self.assertEqual(out.splitlines(), ["10.0.0.0/8  # lan", "45.1.1.1  # test box", "2a01:4f8::/32"])
        rc, out = self.run_cli("allow", "remove", "45.1.1.1")
        self.assertEqual(rc, 0)
        rc, out = self.run_cli("allow", "remove", "45.1.1.1")
        self.assertEqual(rc, 1)
        with open(self.allow) as f:
            self.assertEqual(f.read(), "# my notes\n10.0.0.0/8  # lan\n2a01:4f8::/32\n")

    def test_allow_creates_missing_file(self):
        self.assertFalse(os.path.exists(self.allow))
        rc, out = self.run_cli("allow", "list")
        self.assertIn("is empty", out)
        self.run_cli("allow", "add", "45.1.1.1")
        with open(self.allow) as f:
            self.assertEqual(f.read(), "45.1.1.1\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.allow).st_mode), 0o644)

    def closed(self, user, ip, pid, how="Connection closed by"):
        return (f"Dec  9 10:00:00 web sshd[{pid}]: {how} authenticating user {user} "
                f"{ip} port 4242 [preauth]\n")

    def test_watched_users_count_without_failed_lines(self):
        self.run_cli("users", "add", "root", "admin")
        # Key-only server: bots trying root leave only a "closed" line.
        self.append(self.auth, self.closed("root", "45.1.1.1", 101)
                    + self.closed("root", "45.1.1.1", 102, "Disconnected from")
                    + self.closed("admin", "45.1.1.1", 103, "Connection reset by")
                    + self.closed("mike", "45.1.1.2", 104) * 5)  # not watched
        out = self.scan()
        self.assertIn("3 of them on watched SSH usernames", out)
        self.assertEqual(self.counts("45.1.1.1"), (3, 0))
        self.assertIsNone(self.counts("45.1.1.2"))
        self.assertEqual(self.listed(), ["45.1.1.1"])

    def test_watched_user_not_double_counted(self):
        self.run_cli("users", "add", "root")
        # Password auth on: one connection logs both lines; count it once.
        self.append(self.auth,
                    "Dec  9 10:00:00 web sshd[200]: Failed password for root from 45.1.1.1 port 4242 ssh2\n"
                    + self.closed("root", "45.1.1.1", 200)
                    + self.closed("root", "45.1.1.1", 201))
        self.scan()
        self.assertEqual(self.counts("45.1.1.1"), (2, 0))

    def test_no_watch_list_changes_nothing(self):
        self.append(self.auth, self.closed("root", "45.1.1.1", 101) * 3)
        self.scan()
        self.assertIsNone(self.counts("45.1.1.1"))

    def test_users_command(self):
        rc, out = self.run_cli("users", "list")
        self.assertIn("No SSH usernames are watched", out)
        rc, out = self.run_cli("users", "add", "root", "admin", "root")
        self.assertIn("Watching SSH username root.", out)
        self.assertIn("root is already watched.", out)
        rc, out = self.run_cli("users", "add", "bad name")
        self.assertEqual(rc, 1)
        rc, out = self.run_cli("users", "list")
        self.assertEqual(out.split(), ["root", "admin"])
        rc, out = self.run_cli("users", "remove", "admin", "nobody")
        self.assertEqual(rc, 1)
        self.assertIn("Stopped watching admin.", out)
        self.assertIn("nobody is not on the watch list.", out)
        with open(os.path.join(self.d, "watch-users.txt")) as f:
            self.assertEqual(f.read(), "root\n")

    def test_watched_users_from_journald(self):
        self.write_config(ssh_source="journald")
        self.run_cli("users", "add", "root")
        bindir = os.path.join(self.d, "bin")
        os.mkdir(bindir)
        fake = os.path.join(bindir, "journalctl")
        lines = [
            ("c1", "300", "Failed password for root from 45.7.7.7 port 22 ssh2"),
            ("c2", "300", "Connection closed by authenticating user root 45.7.7.7 port 22 [preauth]"),
            ("c3", "301", "Connection closed by authenticating user root 45.7.7.7 port 23 [preauth]"),
        ]
        with open(fake, "w") as f:
            f.write("#!/bin/sh\n")
            for c, pid, msg in lines:
                f.write(f"echo '{{\"__CURSOR\":\"{c}\",\"_PID\":\"{pid}\",\"MESSAGE\":\"{msg}\"}}'\n")
        os.chmod(fake, 0o755)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = bindir + os.pathsep + old_path
        try:
            self.scan()
        finally:
            os.environ["PATH"] = old_path
        self.assertEqual(self.counts("45.7.7.7"), (2, 0))

    def test_upgrade_old_database(self):
        """A 1.2 database (no reason columns) is upgraded in place."""
        conn = sqlite3.connect(self.db)
        conn.executescript("""
            CREATE TABLE ips (ip TEXT PRIMARY KEY, ssh_failures INTEGER NOT NULL DEFAULT 0,
              http_failures INTEGER NOT NULL DEFAULT 0, first_seen TEXT NOT NULL,
              last_seen TEXT NOT NULL, listed_at TEXT) WITHOUT ROWID;
            INSERT INTO ips VALUES ('45.1.1.1', 2, 1, 'a', 'b', 'c');
            INSERT INTO ips VALUES ('45.1.1.2', 0, 1, 'a', 'b', NULL);
        """)
        conn.commit()
        conn.close()
        self.append(self.auth, self.ssh_fail("45.1.1.2", 2))
        self.scan()
        rc, out = self.run_cli("list", "--all")
        lines = out.splitlines()
        self.assertTrue(lines[1].startswith("45.1.1.1"))
        self.assertTrue(lines[1].endswith("SSH failed login, HTTP 404"))
        self.assertTrue(lines[2].endswith("SSH failed login, HTTP 404"))
        self.assertEqual(self.counts("45.1.1.2"), (2, 1))
        self.assertEqual(self.listed(), ["45.1.1.1", "45.1.1.2"])

    def test_show_and_stats(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.scan()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ib.main(["-c", self.conf, "show", "::ffff:45.1.1.1"])
            ib.main(["-c", self.conf, "stats"])
        self.assertIn("45.1.1.1: ssh=3 http=0", out.getvalue())
        self.assertIn("Listed: 1", out.getvalue())


    # ---- behind a proxy

    def proxied_404(self, peer, n=1, **fields):
        extra = "".join(f' {k}="{v}"' for k, v in fields.items())
        return "".join(f'{peer} - - [08/Dec/2026:10:00:00 +0000] "GET /nope HTTP/1.1" 404 1 '
                       f'"-" "x"{extra}\n' for _ in range(n))

    def proxy_config(self, trusted="", cloudflare="no"):
        self.write_config()
        with open(self.conf, "a") as f:
            f.write(f"[proxy]\ntrusted_proxies = {trusted}\ncloudflare = {cloudflare}\n"
                    f"cloudflare_ranges_file = {self.d}/cf.txt\n")

    def test_log_fields_cannot_be_faked_in_user_agent(self):
        line = ('104.16.0.1 - - [x] "GET / HTTP/1.1" 404 1 "-" '
                '"evil \\" x_forwarded_for=\\"9.9.9.9\\"" x_real_ip="45.3.3.3"')
        r = ib.parse_http_line(line, {404})
        self.assertEqual(r[3], {"x_real_ip": "45.3.3.3"})
        # Apache and nginx spellings; other fields ignored.
        r = ib.parse_http_line('1.2.3.4 - - [x] "GET / HTTP/1.1" 404 1 "-" "x" '
                               'X-Forwarded-For="45.1.1.1, 1.2.3.4" foo="bar"', {404})
        self.assertEqual(r[3], {"x_forwarded_for": "45.1.1.1, 1.2.3.4"})

    def test_real_client_ip(self):
        proxies = ib.Allowlist()
        proxies.networks = [ipaddress.ip_network("10.0.0.0/8"),
                            ipaddress.ip_network("104.16.0.0/13")]
        ip = ib.normalize_ip
        def real(peer, cf=False, **fields):
            r = ib.real_client_ip(ip(peer), fields, proxies, cf)
            return str(r) if r else None
        self.assertEqual(real("45.1.1.1", x_forwarded_for="9.9.9.9"), "45.1.1.1")  # not a proxy
        self.assertEqual(real("10.0.0.1", x_forwarded_for="45.1.1.1"), "45.1.1.1")
        # Right-most untrusted entry wins: the client can fake what is to its left.
        self.assertEqual(real("10.0.0.1", x_forwarded_for="9.9.9.9, 45.1.1.1, 104.16.0.5"),
                         "45.1.1.1")
        self.assertEqual(real("10.0.0.1", x_forwarded_for="45.1.1.1:5555"), "45.1.1.1")
        self.assertEqual(real("10.0.0.1", x_forwarded_for="[2a01:4f8::1]:80"), "2a01:4f8::1")
        self.assertEqual(real("10.0.0.1", x_forwarded_for="-", x_real_ip="45.1.1.2"), "45.1.1.2")
        self.assertIsNone(real("10.0.0.1", x_forwarded_for="-", x_real_ip="-"))
        self.assertIsNone(real("10.0.0.1"))
        self.assertIsNone(real("10.0.0.1", x_forwarded_for="10.0.0.2, 104.16.0.5"))
        # CF-Connecting-IP only counts with cloudflare = yes.
        self.assertIsNone(real("104.16.0.1", cf_connecting_ip="45.1.1.3"))
        self.assertEqual(real("104.16.0.1", True, cf_connecting_ip="45.1.1.3"), "45.1.1.3")

    def test_proxy_ips_never_counted_or_listed(self):
        # Before: the proxy's own IP got listed for its clients' 404s.
        self.append(self.access, self.http_404("45.7.7.7", 3))
        self.scan()
        self.assertEqual(self.listed(), ["45.7.7.7"])
        self.proxy_config("45.7.7.7")
        self.append(self.access, self.proxied_404("45.7.7.7", 3, x_forwarded_for="45.1.1.1")
                    + self.proxied_404("45.7.7.7", 5)  # no header logged
)
        self.append(self.auth, self.ssh_fail("45.7.7.7", 3))
        out = self.scan()
        self.assertEqual(self.listed(), ["45.1.1.1"])
        self.assertIsNone(self.counts("45.7.7.7"))
        self.assertIn("3 counted against the client behind a trusted proxy", out)
        self.assertIn("Not counted: 5 from a trusted proxy", out)

    def test_cloudflare_tunnel(self):
        # cloudflared on the same machine: requests come from 127.0.0.1.
        self.proxy_config("127.0.0.1 ::1", cloudflare="yes")
        self.append(self.access,
                    self.proxied_404("127.0.0.1", 3, cf_connecting_ip="45.2.2.2",
                                     x_forwarded_for="45.2.2.2"))
        self.append(self.access, self.proxied_404("162.158.1.1", 3, cf_connecting_ip="45.2.2.3"))
        self.scan()
        self.assertEqual(self.listed(), ["45.2.2.2", "45.2.2.3"])

    def test_cloudflare_ranges_file_and_proxy_command(self):
        self.proxy_config("10.1.0.0/16", cloudflare="yes")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ib.main(["-c", self.conf, "proxy", "list"])
        self.assertIn("10.1.0.0/16", out.getvalue())
        self.assertIn("173.245.48.0/20", out.getvalue())
        self.assertIn("built-in list", out.getvalue())
        with open(os.path.join(self.d, "cf.txt"), "w") as f:
            f.write("# downloaded\n198.51.100.0/24\n")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ib.main(["-c", self.conf, "proxy", "list"])
        self.assertIn("198.51.100.0/24", out.getvalue())
        self.assertNotIn("173.245.48.0/20", out.getvalue())

    def test_update_cloudflare(self):
        import urllib.request
        from unittest import mock
        pages = {ib.CLOUDFLARE_URLS[0]: b"198.51.100.0/24\n203.0.113.0/24\n",
                 ib.CLOUDFLARE_URLS[1]: b"2001:db8::/32\n"}
        def fake(req, timeout):
            return contextlib.nullcontext(io.BytesIO(pages[req.full_url]))
        self.proxy_config(cloudflare="yes")
        with mock.patch.object(urllib.request, "urlopen", fake), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = ib.main(["-c", self.conf, "proxy", "update-cloudflare"])
        self.assertEqual(rc, 0)
        self.assertIn("Saved 3 Cloudflare ranges", out.getvalue())
        self.assertEqual([str(n) for n in ib.read_ranges(os.path.join(self.d, "cf.txt"))],
                         ["198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"])
        # A failed download keeps the old file and does not stop the run.
        pages[ib.CLOUDFLARE_URLS[1]] = b""
        with mock.patch.object(urllib.request, "urlopen", fake), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            ib.refresh_cloudflare_ranges(ib.load_config(self.conf), max_age=0)
        self.assertIn("could not refresh", err.getvalue())
        self.assertEqual(len(ib.read_ranges(os.path.join(self.d, "cf.txt"))), 3)

    def test_no_proxies_headers_ignored(self):
        # Without trusted proxies a client could frame any IP with a fake header.
        self.append(self.access, self.proxied_404("45.4.4.4", 3, x_forwarded_for="8.8.8.8",
                                                  cf_connecting_ip="8.8.4.4"))
        self.scan()
        self.assertEqual(self.listed(), ["45.4.4.4"])

    def test_export_skips_proxies(self):
        self.append(self.auth, self.ssh_fail("104.16.0.9", 3) + self.ssh_fail("45.1.1.1", 3))
        self.scan()
        self.proxy_config(cloudflare="yes")
        self.assertEqual(self.listed(), ["45.1.1.1"])


class ExportTests(ScanTests):
    """Reuses ScanTests' setup and helpers; only runs the tests below."""

    def setUp(self):
        super().setUp()
        self.out = os.path.join(self.d, "repo", "blocklist.txt")

    def export(self, *extra):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ib.main(["-c", self.conf, "export", "-o", self.out, *extra])
        return out.getvalue()

    def read(self):
        with open(self.out) as f:
            return f.read()

    def ip_lines(self):
        return ib.ips_in_text(self.read())

    def test_export_sorted_unique_with_header(self):
        self.append(self.auth, self.ssh_fail("45.1.1.10", 3) + self.ssh_fail("2a01:4f8::1", 3)
                    + self.ssh_fail("45.1.1.9", 3) + self.ssh_fail("::ffff:45.1.1.9", 2)
                    + self.ssh_fail("45.1.1.11", 2))  # below threshold
        self.append(self.access, self.http_404("45.1.1.10", 3))
        self.scan()
        self.assertIn("Wrote", self.export())
        text = self.read()
        self.assertTrue(text.startswith("# "))
        self.assertIn("# Entries: 3", text)
        self.assertTrue(text.endswith("\n"))
        # Numeric order (45.1.1.9 before 45.1.1.10), IPv4 before IPv6.
        self.assertEqual(self.ip_lines(), ["45.1.1.9", "45.1.1.10", "2a01:4f8::1"])

    def test_export_unchanged_is_not_rewritten(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.scan()
        self.export()
        before = self.read()
        os.utime(self.out, (1, 1))
        self.append(self.auth, self.ssh_fail("45.1.1.1"))  # already listed
        self.scan()
        self.assertIn("Unchanged", self.export())
        self.assertEqual(self.read(), before)
        self.assertEqual(os.stat(self.out).st_mtime, 1)
        self.append(self.auth, self.ssh_fail("45.1.1.2", 3))
        self.scan()
        self.assertIn("Wrote", self.export())
        self.assertEqual(self.ip_lines(), ["45.1.1.1", "45.1.1.2"])

    def test_export_no_header(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.scan()
        self.export()
        self.export("--no-header")  # header change alone triggers a rewrite
        self.assertEqual(self.read(), "45.1.1.1 # SSH failed login\n")
        self.export("--no-header", "--no-reasons")
        self.assertEqual(self.read(), "45.1.1.1\n")

    def test_export_reasons(self):
        with open(os.path.join(self.d, "watch-users.txt"), "w") as f:
            f.write("root\n")
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3)
                    + "Dec  9 10:00:00 web sshd[77]: Connection closed by authenticating "
                      "user root 45.1.1.2 port 1 [preauth]\n")
        self.append(self.access, self.http_404("45.1.1.2", 2))
        self.scan()
        self.export()
        body = [l for l in self.read().splitlines() if not l.startswith("#")]
        self.assertEqual(body, ["45.1.1.1 # SSH failed login",
                                "45.1.1.2 # SSH watched user (root), HTTP 404"])
        self.assertIn("# Format: IP # reason", self.read())
        # More of the same kind of failure: reason, and file, unchanged.
        self.append(self.auth, self.ssh_fail("45.1.1.1"))
        self.scan()
        self.assertIn("Unchanged", self.export())
        # A new kind of failure changes the reason and the file.
        self.append(self.access, self.http_404("45.1.1.1"))
        self.scan()
        self.assertIn("Wrote", self.export())
        self.assertIn("45.1.1.1 # SSH failed login, HTTP 404", self.read())

    def test_export_empty(self):
        self.scan()
        self.export("--no-header")
        self.assertEqual(self.read(), "\n")

    def test_export_drops_allowlisted(self):
        self.append(self.auth, self.ssh_fail("45.9.9.9", 3) + self.ssh_fail("45.1.1.1", 3))
        self.scan()
        self.export()
        with open(self.allow, "w") as f:
            f.write("45.9.9.0/24\n")
        self.export()  # before the next scan too
        self.assertEqual(self.ip_lines(), ["45.1.1.1"])

    def test_export_cleans_up_on_failure(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.scan()
        os.makedirs(self.out)  # a directory where the file should go
        with self.assertRaises(OSError):
            self.export()
        self.assertEqual([f for f in os.listdir(os.path.dirname(self.out))
                          if f.startswith(".blocklist-")], [])


# ExportTests inherits ScanTests' test methods; don't run those twice.
for _name in [n for n in vars(ScanTests) if n.startswith("test_")]:
    setattr(ExportTests, _name, None)


def run_git(*args, cwd=None):
    import subprocess
    return subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@t",
                           "-c", "init.defaultBranch=main", *args],
                          cwd=cwd, check=True, capture_output=True, text=True).stdout


class PublishTests(ScanTests):
    """publish against a local bare repo standing in for GitHub."""

    def setUp(self):
        super().setUp()
        self.remote = os.path.join(self.d, "remote.git")
        self.clone = os.path.join(self.d, "repo")
        run_git("init", "--bare", "-b", "main", self.remote)
        run_git("clone", "-q", self.remote, self.clone)  # empty, like the real one
        # Its own folder in the repo, like the real layout.
        self.out = os.path.join(self.clone, "blocklist", "blocklist.txt")
        with open(self.conf, "a") as f:
            f.write(f"[export]\noutput = {self.out}\n")

    def publish(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = ib.main(["-c", self.conf, "publish", *extra])
        return rc, out.getvalue() + err.getvalue()

    def remote_log(self):
        return run_git("--git-dir", self.remote, "log", "--format=%s", "main").splitlines()

    def remote_file(self):
        text = run_git("--git-dir", self.remote, "show", "main:blocklist/blocklist.txt")
        return ib.ips_in_text(text)

    def test_first_publish_into_empty_repo(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        rc, out = self.publish()  # scans first
        self.assertEqual(rc, 0, out)
        self.assertIn("Pushed new", out)
        self.assertEqual(self.remote_log(), ["Update blocklist: 1 IPs (+1 -0)"])
        self.assertEqual(self.remote_file(), ["45.1.1.1"])

    def test_no_change_no_commit(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish()
        rc, out = self.publish()
        self.assertIn("nothing to push", out)
        self.assertEqual(len(self.remote_log()), 1)
        self.append(self.auth, self.ssh_fail("45.1.1.2", 3) + self.ssh_fail("45.1.1.3", 3))
        self.publish()
        self.assertEqual(self.remote_log()[0], "Update blocklist: 3 IPs (+2 -0), 1 usernames (+1 -0)")
        self.assertEqual(self.remote_file(), ["45.1.1.1", "45.1.1.2", "45.1.1.3"])

    def test_no_scan_flag(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish("--no-scan")
        self.assertEqual(self.remote_file(), [])

    def test_keeps_other_changes_on_github(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish()
        # Someone adds a README on GitHub.
        other = os.path.join(self.d, "other")
        run_git("clone", "-q", self.remote, other)
        with open(os.path.join(other, "README.md"), "w") as f:
            f.write("hi\n")
        run_git("add", "README.md", cwd=other)
        run_git("commit", "-qm", "Add README", cwd=other)
        run_git("push", "-q", cwd=other)
        self.append(self.auth, self.ssh_fail("45.1.1.2", 3))
        rc, out = self.publish()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.remote_log()[:2],
                         ["Update blocklist: 2 IPs (+1 -0), 1 usernames (+1 -0)", "Add README"])
        self.assertTrue(os.path.exists(os.path.join(self.clone, "README.md")))

    def test_failed_push_is_retried_next_run(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish()
        moved = self.remote + ".away"
        os.rename(self.remote, moved)  # GitHub unreachable
        self.append(self.auth, self.ssh_fail("45.1.1.2", 3))
        rc, out = self.publish()
        self.assertEqual(rc, 1)
        self.assertIn("error:", out)
        os.rename(moved, self.remote)
        rc, out = self.publish()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.remote_file(), ["45.1.1.1", "45.1.1.2"])

    def test_allowlist_removal_is_published(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3) + self.ssh_fail("45.9.9.9", 3))
        self.publish()
        with open(self.allow, "w") as f:
            f.write("45.9.9.9\n")
        self.publish()
        # The username stays: names already published are only taken out by
        # the usernames allowlist.
        self.assertEqual(self.remote_log()[0], "Update blocklist: 1 IPs (+0 -1)")
        self.assertEqual(self.remote_file(), ["45.1.1.1"])

    def other_server_pushes(self, lines, names=None):
        """Another server uploads its own list to the same repo."""
        other = os.path.join(self.d, "other-server")
        if not os.path.exists(other):
            run_git("clone", "-q", self.remote, other)
        if run_git("--git-dir", self.remote, "branch", "--list", "main").strip():
            run_git("pull", "-q", "origin", "main", cwd=other)
        os.makedirs(os.path.join(other, "blocklist"), exist_ok=True)
        with open(os.path.join(other, "blocklist", "blocklist.txt"), "w") as f:
            f.write("# Entries: %d\n" % len(lines) + "".join(l + "\n" for l in lines))
        files = ["blocklist/blocklist.txt"]
        if names is not None:
            with open(os.path.join(other, "blocklist", "usernames.txt"), "w") as f:
                f.write("# Entries\n" + "".join(n + "\n" for n in names))
            files.append("blocklist/usernames.txt")
        run_git("add", *files, cwd=other)
        run_git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "other", cwd=other)
        run_git("push", "-q", cwd=other)

    def remote_text(self, name):
        return run_git("--git-dir", self.remote, "show", f"main:blocklist/{name}")

    def test_merges_with_list_another_server_uploaded(self):
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3) + self.ssh_fail("45.1.1.2", 3))
        self.publish()
        # A second server replaces the list with its own two IPs (the bug).
        self.other_server_pushes(["2.25.97.143 # SSH failed login",
                                  "45.1.1.2 # HTTP 404"], ["admin", "oracle"])
        rc, out = self.publish("--no-scan")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.remote_file(), ["2.25.97.143", "45.1.1.1", "45.1.1.2"])
        text = self.remote_text("blocklist.txt")
        self.assertIn("# Entries: 3", text)
        self.assertIn("2.25.97.143 # SSH failed login", text)   # its reason kept
        self.assertIn("45.1.1.2 # SSH failed login", text)      # ours wins
        self.assertEqual(ib.ips_in_text(self.remote_text("usernames.txt")),
                         ["admin", "oracle", "root"])
        self.assertEqual(self.remote_log()[0],
                         "Update blocklist: 3 IPs (+1 -0), 3 usernames (+1 -0)")

    def test_merge_never_removes_and_reruns_are_stable(self):
        self.other_server_pushes(["9.9.9.9"])
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish()
        self.assertEqual(self.remote_file(), ["9.9.9.9", "45.1.1.1"])
        rc, out = self.publish()
        self.assertIn("nothing to push", out)

    def test_merge_still_drops_allowlisted(self):
        self.other_server_pushes(["9.9.9.9", "8.8.8.8"], ["admin", "mike"])
        with open(self.allow, "w") as f:
            f.write("8.8.8.8\n")
        with open(os.path.join(self.d, "usernames-allow.txt"), "w") as f:
            f.write("mike\n")
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish()
        self.assertEqual(self.remote_file(), ["9.9.9.9", "45.1.1.1"])
        self.assertEqual(ib.ips_in_text(self.remote_text("usernames.txt")), ["admin"])

    def test_replace_flag_and_merge_off(self):
        self.other_server_pushes(["9.9.9.9"])
        self.append(self.auth, self.ssh_fail("45.1.1.1", 3))
        self.publish("--replace")
        self.assertEqual(self.remote_file(), ["45.1.1.1"])
        self.other_server_pushes(["9.9.9.9"])
        with open(self.conf) as f:
            text = f.read()
        with open(self.conf, "w") as f:
            f.write(text.replace("[export]\n", "[export]\nmerge = no\n"))
        self.publish()
        self.assertEqual(self.remote_file(), ["45.1.1.1"])

    def test_not_a_git_clone(self):
        self.write_config()
        with open(self.conf, "a") as f:
            f.write(f"[export]\noutput = {self.d}/plain/blocklist.txt\n")
        os.mkdir(os.path.join(self.d, "plain"))
        rc, out = self.publish()
        self.assertEqual(rc, 1)
        self.assertIn("not inside a git clone", out)

    def test_wrong_branch(self):
        run_git("checkout", "-q", "-b", "other", cwd=self.clone)
        rc, out = self.publish()
        self.assertEqual(rc, 1)
        self.assertIn("expected 'main'", out)


for _name in [n for n in vars(ScanTests) if n.startswith("test_")]:
    setattr(PublishTests, _name, None)


class UsernameTests(ScanTests):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = ib.main(["-c", self.conf, *argv])
        return rc, out.getvalue()

    def fail(self, user, ip, pid, invalid=False):
        if invalid:
            return (f"Dec  8 10:00:00 web sshd[{pid}]: Invalid user {user} from {ip} port 1\n"
                    f"Dec  8 10:00:00 web sshd[{pid}]: Failed password for invalid user "
                    f"{user} from {ip} port 1 ssh2\n")
        return f"Dec  8 10:00:00 web sshd[{pid}]: Failed password for {user} from {ip} port 1 ssh2\n"

    def published(self):
        return self.run_cli("usernames", "list")[1].split()

    def test_parse_ssh_username(self):
        p = lambda m: (lambda r: (r[0], str(r[1])) if r else None)(ib.parse_ssh_username(m))
        self.assertEqual(p("Failed password for root from 45.1.1.1 port 22 ssh2"), ("root", "45.1.1.1"))
        self.assertEqual(p("Failed password for invalid user admin from 45.1.1.1 port 22 ssh2"),
                         ("admin", "45.1.1.1"))
        self.assertEqual(p("Invalid user oracle from 45.1.1.1 port 22"), ("oracle", "45.1.1.1"))
        self.assertEqual(p("Invalid user oracle from 45.1.1.1"), ("oracle", "45.1.1.1"))
        self.assertEqual(p("Connection closed by authenticating user git 45.1.1.1 port 22 [preauth]"),
                         ("git", "45.1.1.1"))
        self.assertEqual(p("Disconnected from invalid user pi 45.1.1.1 port 22 [preauth]"),
                         ("pi", "45.1.1.1"))
        self.assertEqual(p("message repeated 3 times: [ Failed password for root from 45.1.1.1 port 22 ssh2]"),
                         ("root", "45.1.1.1"))
        self.assertEqual(p("Invalid user a b from 45.1.1.1 port 22"), ("a b", "45.1.1.1"))
        self.assertIsNone(p("Invalid user  from 45.1.1.1 port 22"))
        self.assertIsNone(p("Accepted publickey for mike from 45.1.1.1 port 22 ssh2"))
        self.assertIsNone(p("Connection closed by 45.1.1.1 port 22 [preauth]"))

    def test_published_from_min_ips(self):
        self.append(self.auth, self.fail("admin", "45.1.1.1", 1, True)
                    + self.fail("admin", "45.1.1.2", 2, True)
                    + self.fail("root", "45.1.1.1", 3) + self.fail("root", "45.1.1.1", 4))
        self.scan()
        self.assertEqual(self.published(), ["admin"])  # root: one IP only
        rc, out = self.run_cli("usernames", "list", "--all")
        self.assertIn("no (tried from 1 IP)", out)
        lines = {l.split()[0]: l.split() for l in out.splitlines()[1:-1]}
        self.assertEqual(lines["admin"][1:3], ["2", "2"])  # once per connection
        self.assertEqual(lines["root"][1:3], ["2", "1"])

    def test_private_and_allowlisted_ips_not_recorded(self):
        with open(self.allow, "w") as f:
            f.write("45.9.9.9\n")
        self.write_config(ignore_private="yes")
        self.append(self.auth, self.fail("mike", "45.9.9.9", 1) + self.fail("mike", "192.168.1.5", 2))
        self.scan()
        self.assertNotIn("mike", self.run_cli("usernames", "list", "--all")[1])

    def test_allowlist_patterns_local_users_and_odd_names(self):
        text = ""
        for i, name in enumerate(["admin", "mike", "mike2", "bob", "a@b.com", "x y"]):
            text += self.fail(name, "45.1.1.1", 10 + i, True) + self.fail(name, "45.1.1.2", 20 + i, True)
        self.append(self.auth, text)
        self.scan()
        rc, out = self.run_cli("usernames", "allow", "add", "mike*")
        self.assertEqual(rc, 0, out)
        orig = ib.local_login_users
        ib.local_login_users = lambda: {"bob"}
        try:
            self.assertEqual(self.published(), ["admin"])
            out = self.run_cli("usernames", "list", "--all")[1]
        finally:
            ib.local_login_users = orig
        self.assertIn("no (allowlisted)", out)
        self.assertIn("no (local account)", out)
        self.assertIn("no (odd characters)", out)
        self.assertEqual(self.run_cli("usernames", "allow", "list")[1].split(), ["mike*"])
        rc, out = self.run_cli("usernames", "allow", "remove", "mike*")
        self.assertEqual(rc, 0, out)
        rc, out = self.run_cli("usernames", "allow", "remove", "nobody-here")
        self.assertEqual(rc, 1)

    def test_export_writes_usernames_file(self):
        out_path = os.path.join(self.d, "out", "blocklist.txt")
        with open(self.conf, "a") as f:
            f.write(f"[export]\noutput = {out_path}\n")
        self.append(self.auth, self.fail("admin", "45.1.1.1", 1, True)
                    + self.fail("admin", "45.1.1.2", 2, True))
        self.scan()
        rc, out = self.run_cli("export")
        self.assertIn("(1 usernames)", out)
        upath = os.path.join(self.d, "out", "usernames.txt")
        with open(upath) as f:
            text = f.read()
        self.assertTrue(text.startswith("# SSH usernames tried in failed logins (from 2 or more"))
        self.assertEqual(ib.ips_in_text(text), ["admin"])
        mtime = os.stat(upath).st_mtime_ns
        rc, out = self.run_cli("export")
        self.assertIn("Unchanged:", out.splitlines()[1])
        self.assertEqual(os.stat(upath).st_mtime_ns, mtime)

    def test_disabled(self):
        with open(self.conf, "a") as f:
            f.write("enabled = no\n")  # appended to [usernames]
        self.append(self.auth, self.fail("admin", "45.1.1.1", 1, True)
                    + self.fail("admin", "45.1.1.2", 2, True))
        self.scan()
        self.assertIn("not recorded", self.run_cli("usernames", "list")[1])


for _name in [n for n in vars(ScanTests) if n.startswith("test_")]:
    setattr(UsernameTests, _name, None)


if __name__ == "__main__":
    unittest.main()
