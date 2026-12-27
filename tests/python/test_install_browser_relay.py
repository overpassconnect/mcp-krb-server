"""install-browser-relay.sh: the half of the browser relay's set-up that happens
where the ticket is.

setup.ps1 calls it inside WSL, as the person who holds the ticket, and reads
what it prints. These run the real script and the real bridge against a
throwaway HOME, with the real openssl command and a fake systemctl that records
what it was asked and answers from a few files. The port is one the test itself
listens on, because the script counts the relay as up only when its port
answers.

What the relay then does with a browser is test_browser_relay.py's subject.
"""
import json
import os
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "client" / "install-browser-relay.sh"
BRIDGE = ROOT / "client" / "bridge" / "mcp-krb-bridge.py"
SH = shutil.which("sh")
OPENSSL = shutil.which("openssl")
UNIT = "mcp-krb-browser-relay.service"

# Every call is written down. The unit is active while the file `active` exists,
# and a start or restart makes it so unless the file `broken` is there.
FAKE_SYSTEMCTL = """#!/bin/sh
echo "$*" >> "$FAKE_STATE/calls"
[ "$1" = --user ] && shift
case "$1" in
    show-environment) [ ! -f "$FAKE_STATE/no-manager" ] ;;
    is-active) [ -f "$FAKE_STATE/active" ] ;;
    start|restart) [ -f "$FAKE_STATE/broken" ] || : > "$FAKE_STATE/active" ;;
    disable) rm -f "$FAKE_STATE/active" ;;
    show) cat "$FAKE_STATE/pid" 2>/dev/null || echo 4242 ;;
    *) exit 0 ;;
esac
"""
FAKE_JOURNALCTL = """#!/bin/sh
echo "OSError: [Errno 98] Address already in use"
"""


def self_signed(directory, name, days=30):
    crt, key = os.path.join(directory, name + ".crt"), os.path.join(directory, name + ".key")
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", crt,
                    "-days", str(days), "-subj", "/CN=mcp-krb browser relay client test",
                    "-addext", "extendedKeyUsage=clientAuth"],
                   check=True, capture_output=True)
    return crt, key


@unittest.skipIf(SH is None or OPENSSL is None or os.name == "nt",
                 "needs sh and openssl; Windows runs this script inside WSL")
@unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                 "install-browser-relay.sh refuses to run as root")
class TheRelayIsSetUpWhereTheTicketIs(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.td, ignore_errors=True)
        # The script serves with the bridge beside it, as it is installed.
        self.app = self.td / "app"
        self.app.mkdir()
        shutil.copy(SCRIPT, self.app / SCRIPT.name)
        shutil.copy(BRIDGE, self.app / BRIDGE.name)
        self.home = self.td / "home"
        self.home.mkdir()
        self.state = self.td / "state"
        self.state.mkdir()
        bindir = self.td / "bin"
        bindir.mkdir()
        for name, body in (("systemctl", FAKE_SYSTEMCTL), ("journalctl", FAKE_JOURNALCTL)):
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        # MCP_KRB_RELAY_WAIT: how long the script waits for a relay that never
        # comes up, which three of these tests are about.
        self.env = dict(os.environ, HOME=str(self.home), FAKE_STATE=str(self.state),
                        MCP_KRB_NOAUTH="1", XDG_RUNTIME_DIR=str(self.td),
                        MCP_KRB_RELAY_WAIT="2",
                        PATH=str(bindir) + os.pathsep + os.environ["PATH"])
        self.client_crt, _key = self_signed(str(self.td), "client")
        # Stands in for the relay's port: the fake systemctl starts nothing.
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.unit = self.home / ".config" / "systemd" / "user" / UNIT
        self.dir = self.home / ".config" / "mcp-krb" / "browser-relay"

    def run_script(self, *args, stdin=None):
        return subprocess.run([SH, str(self.app / SCRIPT.name)] + [str(a) for a in args],
                              env=self.env, input=stdin, capture_output=True, text=True,
                              timeout=180)

    def set_up(self, port=None, domain="example.internal", client=None):
        return self.run_script("--port", port or self.port, "--domain", domain,
                               "--client-cert", client or self.client_crt)

    def calls(self):
        try:
            return (self.state / "calls").read_text().splitlines()
        except FileNotFoundError:
            return []

    def told(self, done):
        line = [ln for ln in done.stdout.splitlines() if ln.startswith("INIT=")]
        self.assertEqual(1, len(line), done.stdout + done.stderr)
        return json.loads(line[0][5:])

    # -- set-up ------------------------------------------------------------------

    def test_it_makes_the_certificates_writes_the_unit_and_starts_it(self):
        done = self.set_up()
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        told = self.told(done)
        self.assertEqual(("example.internal", True), (told["realm"], told["made"]))
        self.assertEqual("UNIT=active", done.stdout.splitlines()[-1])

        # What a caller is handed to trust is the certificate itself, whole.
        der = ssl.PEM_cert_to_DER_cert(told["root_pem"].strip())
        self.assertEqual(told["root_pem"], (self.dir / "root.crt").read_text())
        self.assertGreater(len(der), 200)

        unit = self.unit.read_text()
        start = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=")]
        self.assertEqual(1, len(start))
        self.assertIn('"%s" --browser-listen %d --allow-host-suffix .example.internal'
                      % (self.app / BRIDGE.name, self.port), start[0])
        self.assertTrue(start[0].startswith('ExecStart="/'), "the interpreter by absolute path")
        for line in ("Restart=on-failure", "NoNewPrivileges=yes", "UMask=0077",
                     "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK",
                     "WantedBy=default.target"):
            self.assertIn(line, unit.splitlines())

        calls = self.calls()
        for wanted in ("--user daemon-reload", "--user enable " + UNIT, "--user restart " + UNIT):
            self.assertIn(wanted, calls)
        self.assertLess(calls.index("--user daemon-reload"), calls.index("--user restart " + UNIT),
                        "systemd reads the unit before it is asked to start it")

    def test_the_key_that_signs_is_closed_to_every_other_account(self):
        self.assertEqual(0, self.set_up().returncode)
        self.assertEqual(0o600, stat.S_IMODE((self.dir / "ca.key").stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.dir.stat().st_mode))

    def test_the_browsers_certificate_is_the_one_served(self):
        done = self.set_up()
        self.assertEqual(0, done.returncode, done.stderr)
        want = ssl.PEM_cert_to_DER_cert(Path(self.client_crt).read_text())
        self.assertEqual(want, ssl.PEM_cert_to_DER_cert((self.dir / "client.crt").read_text()))
        self.assertIsNotNone(self.told(done)["client_sha256"])

    def test_the_browsers_certificate_can_come_on_standard_input(self):
        # setup.ps1 hands it over this way, with Windows line endings.
        pem = Path(self.client_crt).read_text().replace("\n", "\r\n")
        done = self.run_script("--port", self.port, "--domain", "example.internal",
                               "--client-cert", "-", stdin=pem)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        want = ssl.PEM_cert_to_DER_cert(Path(self.client_crt).read_text())
        self.assertEqual(want, ssl.PEM_cert_to_DER_cert((self.dir / "client.crt").read_text()))

    def test_a_second_run_keeps_the_certificates_and_moves_the_port(self):
        first = self.told(self.set_up())
        other = socket.socket()
        self.addCleanup(other.close)
        other.bind(("127.0.0.1", 0))
        other.listen(8)
        again = self.set_up(port=other.getsockname()[1])
        self.assertEqual(0, again.returncode, again.stdout + again.stderr)
        second = self.told(again)
        self.assertFalse(second["made"], "certificates that are still good are kept")
        self.assertEqual(first["root_sha256"], second["root_sha256"])
        self.assertIn("--browser-listen %d " % other.getsockname()[1], self.unit.read_text())
        self.assertEqual(2, self.calls().count("--user restart " + UNIT),
                         "a running relay holds the port it was started with")

    def test_a_domain_is_taken_in_any_case_and_served_in_lower_case(self):
        done = self.set_up(domain="Example.INTERNAL")
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("example.internal", self.told(done)["realm"])
        self.assertIn("--allow-host-suffix .example.internal", self.unit.read_text())

    def test_a_domain_with_a_long_name_is_set_up_like_any_other(self):
        # No certificate carries the domain in its own name, which could hold 64
        # characters and no more. The second domain is the longest DNS allows.
        for domain in ("network.example.internal",
                       ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))):
            with self.subTest(characters=len(domain)):
                done = self.set_up(domain=domain)
                self.assertEqual(0, done.returncode, done.stdout + done.stderr)
                told = self.told(done)
                self.assertEqual((domain, True), (told["realm"], told["made"]))
                self.assertEqual("UNIT=active", done.stdout.splitlines()[-1])
                self.assertIn("--allow-host-suffix .%s\n" % domain, self.unit.read_text())

    # -- when it does not come up ------------------------------------------------

    def test_a_relay_that_does_not_stay_up_is_reported_and_not_called_running(self):
        (self.state / "broken").write_text("")
        done = self.set_up()
        self.assertEqual(4, done.returncode, done.stdout + done.stderr)
        self.assertEqual("UNIT=down", done.stdout.splitlines()[-1])
        self.assertIn("Address already in use", done.stderr, "its own last lines say why")

    def test_a_port_that_does_not_answer_is_not_called_running(self):
        self.listener.close()
        done = self.set_up()
        self.assertEqual(4, done.returncode, done.stdout + done.stderr)
        self.assertIn("UNIT=down", done.stdout.splitlines())

    def test_without_a_user_manager_it_says_what_to_switch_on(self):
        (self.state / "no-manager").write_text("")
        done = self.set_up()
        self.assertEqual(3, done.returncode, done.stdout + done.stderr)
        self.assertIn("systemd=true", done.stderr)
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.dir.exists(), "and nothing was made on the way")

    # -- what it refuses ---------------------------------------------------------

    def test_values_that_are_not_what_they_claim_change_nothing(self):
        for args, said in ((["--port", "80", "--domain", "example.internal"], "between 1024"),
                           (["--port", "70000", "--domain", "example.internal"], "between 1024"),
                           (["--port", "2x", "--domain", "example.internal"], "must be a number"),
                           (["--port", "20001", "--domain", "example.internal;id"], "DNS domain"),
                           (["--port", "20001", "--domain", "internal"], "DNS domain"),
                           (["--port", "20001", "--domain", "-x.internal"], "DNS domain")):
            with self.subTest(args=args):
                done = self.run_script(*(args + ["--client-cert", self.client_crt]))
                self.assertEqual(2, done.returncode, done.stdout + done.stderr)
                self.assertIn(said, done.stderr)
                self.assertFalse(self.unit.exists())
                self.assertEqual([], self.calls())

    def test_it_serves_nobody_without_a_browser_certificate(self):
        done = self.run_script("--port", self.port, "--domain", "example.internal")
        self.assertEqual(2, done.returncode)
        self.assertIn("--client-cert is required", done.stderr)
        self.assertFalse(self.unit.exists())

    def test_what_is_not_a_certificate_is_not_taken_for_one(self):
        junk = self.td / "junk.crt"
        junk.write_text("not a certificate\n")
        done = self.set_up(client=str(junk))
        self.assertEqual(3, done.returncode, done.stdout + done.stderr)
        self.assertFalse(self.unit.exists(), "no unit for a relay that could serve nobody")
        self.assertFalse((self.dir / "client.crt").exists())

    # -- on every ticket ---------------------------------------------------------

    def test_start_does_nothing_where_no_relay_was_set_up(self):
        done = self.run_script("--start")
        self.assertEqual((0, "", ""), (done.returncode, done.stdout, done.stderr))
        self.assertEqual([], self.calls())

    def test_start_brings_back_a_relay_that_has_stopped_and_is_silent_about_it(self):
        self.assertEqual(0, self.set_up().returncode)
        (self.state / "active").unlink()
        (self.state / "calls").unlink()
        done = self.run_script("--start")
        self.assertEqual((0, "", ""), (done.returncode, done.stdout, done.stderr))
        self.assertIn("--user start " + UNIT, self.calls())
        self.assertIn("--user reset-failed " + UNIT, self.calls(),
                      "a unit that gave up after repeated failures is let try again")

    def test_start_leaves_a_running_relay_alone(self):
        self.assertEqual(0, self.set_up().returncode)
        (self.state / "calls").unlink()
        done = self.run_script("--start")
        self.assertEqual((0, "", ""), (done.returncode, done.stdout, done.stderr))
        self.assertEqual(["--user is-active --quiet " + UNIT], self.calls())

    def test_start_says_when_the_certificates_are_near_their_end(self):
        self.assertEqual(0, self.set_up().returncode)
        short, _key = self_signed(str(self.td), "short", days=5)
        shutil.copy(short, self.dir / "ca.crt")
        done = self.run_script("--start")
        self.assertEqual(0, done.returncode, "a kinit wrapper returns this status")
        self.assertIn("end within 30 days", done.stderr)
        self.assertIn("installer again", done.stderr)

    # -- what a caller is told before it changes anything -----------------------

    def test_status_says_there_is_no_relay_where_none_was_set_up(self):
        done = self.run_script("--status")
        self.assertEqual((0, "UNIT=absent\n", ""), (done.returncode, done.stdout, done.stderr))
        self.assertEqual([], self.calls())

    def test_status_gives_the_port_the_relay_was_started_with(self):
        # setup.ps1 keeps that port on a re-run, so the browsers' setting stands.
        self.assertEqual(0, self.set_up().returncode)
        done = self.run_script("--status")
        self.assertEqual(["PORT=%d" % self.port, "UNIT=active"], done.stdout.splitlines())
        (self.state / "active").unlink()
        self.assertEqual(["PORT=%d" % self.port, "UNIT=inactive"],
                         self.run_script("--status").stdout.splitlines())

    # -- out of service ----------------------------------------------------------

    def test_stop_closes_the_port_for_good_and_keeps_the_certificates(self):
        self.assertEqual(0, self.set_up().returncode)
        kept = sorted(p.name for p in self.dir.iterdir())
        done = self.run_script("--stop")
        self.assertEqual((0, "", ""), (done.returncode, done.stdout, done.stderr))
        self.assertIn("--user disable --now " + UNIT, self.calls())
        self.assertFalse(self.unit.exists())
        self.assertEqual(kept, sorted(p.name for p in self.dir.iterdir()))
        # Nothing brings it back until it is set up again: not the next ticket.
        (self.state / "calls").unlink()
        self.assertEqual(0, self.run_script("--start").returncode)
        self.assertEqual([], self.calls())
        self.assertEqual("UNIT=absent\n", self.run_script("--status").stdout)

    def test_a_set_up_after_a_stop_starts_from_the_certificates_that_were_kept(self):
        first = self.told(self.set_up())
        self.assertEqual(0, self.run_script("--stop").returncode)
        again = self.set_up()
        self.assertEqual(0, again.returncode, again.stdout + again.stderr)
        self.assertFalse(self.told(again)["made"])
        self.assertEqual(first["root_sha256"], self.told(again)["root_sha256"])

    # -- removal -----------------------------------------------------------------

    def test_uninstall_takes_away_what_set_up_put_there_and_nothing_else(self):
        self.assertEqual(0, self.set_up().returncode)
        theirs = self.dir / "notes.txt"
        theirs.write_text("somebody's own file\n")
        done = self.run_script("--uninstall")
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("--user disable --now " + UNIT, self.calls())
        self.assertFalse(self.unit.exists())
        self.assertEqual(["notes.txt"], sorted(p.name for p in self.dir.iterdir()),
                         "the key that signs is gone, and a file that is not the relay's stays")
        self.assertIn("left in place", done.stderr)

    def test_uninstall_leaves_no_directory_behind_when_all_of_it_was_the_relays(self):
        self.assertEqual(0, self.set_up().returncode)
        self.assertEqual(0, self.run_script("--uninstall").returncode)
        self.assertFalse(self.dir.exists())
        self.assertFalse((self.home / ".config" / "mcp-krb").exists())

    def test_uninstall_on_a_machine_without_a_relay_is_harmless(self):
        done = self.run_script("--uninstall")
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertEqual("", done.stderr)


if __name__ == "__main__":
    unittest.main()
