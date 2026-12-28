"""The browser relay is set up by four files that have to say the same things.

client/setup.ps1 makes the Windows half, client/uninstall.ps1 takes it away,
client/install-browser-relay.sh makes the WSL half and the bridge is the relay
itself. Each side knows the others by names and by the lines they print, and
nothing but these tests holds them together:

  - uninstall.ps1 finds the relay's pieces by the names setup.ps1 gave them,
    with functions that are copies of setup.ps1's. A copy that drifts removes
    less than was installed, or more;
  - setup.ps1 puts the relay's top certificate before Windows only when it has
    exactly the shape it expects, down to the bytes of its name limit, so the
    bridge has to keep making it in exactly that shape;
  - setup.ps1 reads what the WSL script prints, line by line.

No PowerShell runs here. The PowerShell side has its own tests in
tests/powershell, and the certificate tests there and here are held to the same
bytes. These tests read the files, and the last class asks the bridge for real
certificates.
"""
import base64
import datetime
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

from test_browser_relay import LONGEST, NEEDS_OPENSSL, OPENSSL, ROOT_NAME, der_of, load_bridge

ROOT = pathlib.Path(__file__).resolve().parents[2]
SETUP = (ROOT / "client" / "setup.ps1").read_text(encoding="utf-8")
UNINSTALL = (ROOT / "client" / "uninstall.ps1").read_text(encoding="utf-8")
BRIDGE = (ROOT / "client" / "bridge" / "mcp-krb-bridge.py").read_text(encoding="utf-8")
RELAY_SH = (ROOT / "client" / "install-browser-relay.sh").read_text(encoding="utf-8")
INSTALL_BRIDGE = (ROOT / "client" / "install-bridge.sh").read_text(encoding="utf-8")
PESTER = (ROOT / "tests" / "powershell" / "BrowserRelay.Tests.ps1").read_text(encoding="utf-8")

# The name limit of the relay's top certificate for example.internal, as the
# bytes of the extension's value: names under the domain permitted, every IPv4
# and IPv6 address excluded. BrowserRelay.Tests.ps1 holds setup.ps1 to the same
# bytes, and a test below holds that file to these.
NAME_LIMIT = bytes.fromhex(
    "3048A014301282106578616D706C652E696E7465726E616C"
    "A130300A87080000000000000000"
    "302287200000000000000000000000000000000000000000000000000000000000000000")
# The same limit for the longest domain a DNS name can be, as the SHA-256 of
# those bytes: 318 of them, with every length inside written in a longer form
# than above. BrowserRelay.Tests.ps1 holds setup.ps1 to the same hash.
LONGEST_NAME_LIMIT_SHA256 = "97252aedd04bdd3faf4c5d29429e42aca9b7a41bea01f11732ae54855722447e"


def name_limit_of(der):
    """The value of a certificate's name limit, which has to be there once and
    marked critical: the bytes inside the extension's octet string."""
    head = bytes.fromhex("0603551D1E0101FF04")
    if der.count(head) != 1:
        raise AssertionError("the certificate has no critical name limit, or more than one")
    at = der.index(head) + len(head)
    length = der[at]
    at += 1
    if length & 0x80:
        octets = length & 0x7F
        length = int.from_bytes(der[at:at + octets], "big")
        at += octets
    return der[at:at + length]


def functions(text):
    """Each `function Name {` that opens a line of a PowerShell script, as its
    text down to the first line that is a closing brace alone."""
    found = {}
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        m = re.match(r"function ([A-Za-z][A-Za-z0-9-]*) \{$", lines[i])
        if m:
            end = lines.index("}", i)
            found[m.group(1)] = "\n".join(lines[i:end + 1])
            i = end
        i += 1
    return found


SETUP_FN = functions(SETUP)
UNINSTALL_FN = functions(UNINSTALL)
# What uninstall.ps1 carries a copy of: every relay function both scripts have.
SHARED = sorted(n for n in UNINSTALL_FN if "Relay" in n and n in SETUP_FN)


def names():
    """The names the relay goes by on Windows, read out of setup.ps1."""
    return dict(re.findall(r"^\s+(\w+)\s+= '([^']*)'$", SETUP_FN["Get-RelayNames"], re.M))


class TestUninstallCarriesCopiesOfSetupsFunctions(unittest.TestCase):

    def test_the_copies_are_there(self):
        # A parser that found nothing would make the next test vacuous.
        for name in ("Get-RelayNames", "Read-RelayKey", "Get-RelayPacPrefix", "Remove-RelayEmptyKey",
                     "Remove-RelayBrowserPolicies", "Get-RelayClientCertificate", "Remove-RelayCertificate",
                     "Get-RelayRoots", "Get-RelayTaskName", "Get-RelayKeepAlive", "Unregister-RelayKeepAlive"):
            self.assertIn(name, SHARED)

    def test_each_copy_is_the_original_to_the_letter(self):
        for name in SHARED:
            with self.subTest(function=name):
                self.assertEqual(SETUP_FN[name], UNINSTALL_FN[name],
                                 "%s differs between setup.ps1 and uninstall.ps1, so uninstall no "
                                 "longer looks for what setup made" % name)

    def test_uninstall_calls_no_relay_function_it_does_not_carry(self):
        # uninstall.ps1 is run on its own, far from setup.ps1. A call to a
        # function it has no copy of fails on the workstation, half-way through.
        defined = set(re.findall(r"^function ([A-Za-z][A-Za-z0-9-]*)[ (]", UNINSTALL, re.M))
        called = set(re.findall(r"\b((?:Get|Test|Read|Remove|Unregister|Register|Set|New|Add|Install|ConvertTo|ConvertFrom)"
                                r"-[A-Za-z]*Relay[A-Za-z]*)\b", UNINSTALL))
        self.assertGreaterEqual(len(called), 10)
        self.assertEqual(set(), called - defined)

    def test_uninstall_never_makes_or_trusts_anything(self):
        # It carries the functions that find and remove, and none that create.
        for name in ("New-RelayClientCertificate", "Add-RelayRootToStore", "Set-RelayBrowserPolicies",
                     "Register-RelayKeepAlive", "Install-BrowserRelay"):
            self.assertIn(name, SETUP_FN)
            self.assertNotIn(name, UNINSTALL)


class TestTheFilesUseTheSameNames(unittest.TestCase):

    def test_the_names_are_read(self):
        n = names()
        self.assertEqual("/* mcp-krb browser relay */", n["PacMark"])
        self.assertEqual("mcp-krb browser relay client", n["ClientCn"])
        self.assertEqual("mcp-krb browser relay root", n["RootCn"])
        self.assertEqual("mcp-krb browser relay", n["Task"])

    def test_the_mark_is_a_whole_number_of_base64_groups(self):
        # That is what lets a value be known as the kit's by how it starts: the
        # mark's base64 form does not depend on what follows it.
        mark = names()["PacMark"].encode("ascii")
        self.assertEqual(0, len(mark) % 3)
        whole = base64.b64encode(mark + b" function FindProxyForURL(url, host) {}")
        self.assertTrue(whole.startswith(base64.b64encode(mark)))

    def test_the_bridge_names_its_top_certificate_as_setup_looks_for_it(self):
        self.assertIn("'%s %%s' %% tag" % names()["RootCn"], BRIDGE)
        self.assertIn("tag = os.urandom(4).hex()", BRIDGE)
        # The name ends with the eight characters: no domain follows them, which
        # a name has no room for. Both functions that go by the name agree.
        for function in ("Test-RelayRoot", "Get-RelayRoots"):
            with self.subTest(function=function):
                self.assertIn("[regex]::Escape((Get-RelayNames).RootCn) + ' [0-9a-f]{8}$'", SETUP_FN[function])

    def test_the_bridge_tells_a_browser_which_certificate_to_pick_by_the_name_setup_gives_it(self):
        self.assertIn('"%s"' % names()["ClientCn"], BRIDGE)
        self.assertIn("(Get-RelayNames).ClientCn + ' '", SETUP_FN["New-RelayClientCertificate"])

    def test_setup_knows_the_relay_by_the_server_line_the_bridge_sends(self):
        m = re.search(r"^_SERVER = '([a-z-]+)'$", BRIDGE, re.M)
        self.assertTrue(m)
        self.assertIn("'^Server:\\s*%s\\s*$'" % m.group(1), SETUP_FN["Test-BrowserRelay"])

    def test_setup_reads_the_fields_the_bridge_reports(self):
        driver = SETUP_FN["Install-BrowserRelay"]
        for field in ("client_sha256", "root_pem"):
            self.assertIn("$init.%s" % field, driver)
            self.assertIn("'%s':" % field, BRIDGE)

    def test_setup_reads_the_lines_the_wsl_script_prints(self):
        driver = SETUP_FN["Install-BrowserRelay"]
        for printed, read in (("printf 'INIT=%s\\n' \"$INIT\"", "-like 'INIT=*'"),
                              ('echo "UNIT=active"', "-contains 'UNIT=active'"),
                              ('echo "UNIT=down"', "-contains 'UNIT=down'"),
                              ('echo "PORT=$_p"', "'^PORT=\\d{4,5}$'")):
            with self.subTest(line=printed):
                self.assertIn(printed, RELAY_SH)
                self.assertIn(read, driver)
        # The two answers --status has besides: neither is "active", which is
        # all the driver asks of them.
        self.assertIn('echo "UNIT=absent"', RELAY_SH)
        self.assertIn('echo "UNIT=inactive"', RELAY_SH)

    def test_every_flag_the_powershell_side_passes_is_one_the_wsl_script_takes(self):
        passed = set(re.findall(r"install-browser-relay\.sh (--[a-z-]+)", SETUP + UNINSTALL))
        passed |= set(re.findall(r"\$kit (--[a-z-]+)", SETUP_FN["Install-BrowserRelay"]))
        passed |= set(re.findall(r"\$Kit (--port) \$Port (--domain) '[^']*' (--client-cert) -",
                                 SETUP_FN["Get-RelaySetupScript"])[0])
        self.assertEqual({"--status", "--stop", "--start", "--uninstall", "--port", "--domain", "--client-cert"}, passed)
        for flag in passed:
            with self.subTest(flag=flag):
                self.assertRegex(RELAY_SH, r"(?m)^\s+%s\)" % re.escape(flag))

    def test_both_scripts_call_the_wsl_script_where_install_bridge_puts_it(self):
        self.assertIn('RELAY="install-browser-relay.sh"', INSTALL_BRIDGE)
        self.assertIn("$kit = '/opt/mcp-krb/install-browser-relay.sh'", SETUP_FN["Install-BrowserRelay"])
        self.assertIn("/opt/mcp-krb/install-browser-relay.sh --uninstall", UNINSTALL)

    def test_uninstall_reads_the_task_as_setup_registers_it(self):
        # The task's arguments name the distro the relay is in, and uninstall
        # reads it back from them when no manifest says.
        self.assertIn('-Argument "-d $Distro -- sleep infinity"', SETUP_FN["Register-RelayKeepAlive"])
        self.assertIn("-match '^-d ([A-Za-z0-9._-]+) -- sleep infinity$'", UNINSTALL)
        # ... and a distro name is the same set of characters on both sides.
        self.assertIn("$Distro -notmatch '^[A-Za-z0-9._-]+$'", SETUP_FN["Install-BrowserRelay"])
        self.assertIn("$Distro -match '^[A-Za-z0-9._-]+$'", UNINSTALL)

    def test_the_powershell_tests_hold_setup_to_the_same_name_limit(self):
        m = re.search(r"\$der \| Should -Be \(((?:\s*'[0-9A-F]+'\s*\+?)+)\)", PESTER)
        self.assertTrue(m, "the name limit is no longer asserted in BrowserRelay.Tests.ps1")
        self.assertEqual(NAME_LIMIT, bytes.fromhex("".join(re.findall(r"'([0-9A-F]+)'", m.group(1)))))
        # ... and for the longest domain, written there as it is built here.
        self.assertEqual(LONGEST, ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61)))
        self.assertIn("$longest = ('a' * 63), ('b' * 63), ('c' * 63), ('d' * 61) -join '.'", PESTER)
        self.assertIn("Get-RelaySha256 (Get-RelayNameLimitDer $longest) | Should -Be '%s'"
                      % LONGEST_NAME_LIMIT_SHA256, PESTER)


@NEEDS_OPENSSL
class TestTheBridgeMakesTheCertificateSetupAccepts(unittest.TestCase):
    """Test-RelayRoot in setup.ps1 refuses a top certificate that differs from
    this in anything, so each thing it checks is held here against a
    certificate the bridge really made."""

    @classmethod
    def setUpClass(cls):
        cls.mod = load_bridge()
        cls.tmp = tempfile.mkdtemp()
        cls.real_log = cls.mod.log
        cls.mod.log = lambda *a: None
        try:
            cls.told = cls.mod.browser_init(os.path.join(cls.tmp, "relay"), ".example.internal")
        finally:
            cls.mod.log = cls.real_log
        cls.root = der_of(cls.told["root"])
        cls.signing = der_of(os.path.join(cls.tmp, "relay", "ca.crt"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_name_limit_is_these_bytes_and_critical(self):
        # OID 2.5.29.30, critical, and the value in an octet string.
        extension = bytes.fromhex("0603551D1E0101FF04%02X" % len(NAME_LIMIT)) + NAME_LIMIT
        self.assertEqual(1, self.root.count(extension))
        self.assertEqual(1, self.root.count(bytes.fromhex("0603551D1E")))
        self.assertEqual(1, self.signing.count(extension), "the certificate below it has to carry the same limit")
        self.assertEqual(NAME_LIMIT, name_limit_of(self.root))

    def test_the_name_limit_of_the_longest_domain_is_the_one_setup_builds(self):
        # setup.ps1 writes the lengths inside the limit itself, and a long
        # domain takes it through forms of them that a short one never reaches.
        where = os.path.join(self.tmp, "longest")
        self.mod.log = lambda *a: None
        try:
            told = self.mod.browser_init(where, "." + LONGEST)
        finally:
            self.mod.log = self.real_log
        for crt in (told["root"], os.path.join(where, "ca.crt")):
            with self.subTest(certificate=os.path.basename(crt)):
                limit = name_limit_of(der_of(crt))
                self.assertEqual(1, limit.count(LONGEST.encode("ascii")))
                self.assertEqual(LONGEST_NAME_LIMIT_SHA256, hashlib.sha256(limit).hexdigest())

    def test_it_is_an_authority_with_one_authority_below_it(self):
        # OID 2.5.29.19, critical, CA TRUE, path length 1. The one below has 0.
        self.assertIn(bytes.fromhex("0603551D130101FF040830060101FF020101"), self.root)
        self.assertIn(bytes.fromhex("0603551D130101FF040830060101FF020100"), self.signing)

    def test_its_key_signs_certificates_and_nothing_else(self):
        # OID 2.5.29.15, critical, the one bit keyCertSign.
        self.assertIn(bytes.fromhex("0603551D0F0101FF040403020204"), self.root)

    def test_it_is_good_for_server_certificates_and_nothing_else(self):
        # OID 2.5.29.37 with the one purpose 1.3.6.1.5.5.7.3.1.
        self.assertIn(bytes.fromhex("0603551D25040C300A06082B06010505070301"), self.root)

    def test_it_carries_no_extension_setup_does_not_know(self):
        # Basic constraints, key usage, extended key usage, name constraints,
        # and the two key identifiers.
        known = {"0603551D13", "0603551D0F", "0603551D25", "0603551D1E", "0603551D0E", "0603551D23"}
        found = {m.hex().upper() for m in re.findall(rb"\x06\x03\x55\x1d[\x00-\xff]", self.root)}
        self.assertTrue(found)
        self.assertEqual(set(), found - known)

    def test_its_key_is_on_p256_and_it_is_signed_with_sha256(self):
        # The key: an elliptic-curve one (1.2.840.10045.2.1) on the curve
        # P-256 (1.2.840.10045.3.1.7). setup.ps1 compares the curve as bytes.
        self.assertEqual(1, self.root.count(bytes.fromhex("301306072A8648CE3D020106082A8648CE3D030107")))
        self.assertIn("'06-08-2A-86-48-CE-3D-03-01-07'", SETUP_FN["Test-RelayRoot"])
        # The signature: ECDSA with SHA-256 (1.2.840.10045.4.3.2), named once
        # inside what is signed and once beside the signature.
        self.assertEqual(2, self.root.count(bytes.fromhex("300A06082A8648CE3D040302")))
        self.assertIn("'1.2.840.10045.4.3.2'", SETUP_FN["Test-RelayRoot"])
        self.assertEqual(2, self.signing.count(bytes.fromhex("300A06082A8648CE3D040302")))

    def test_it_is_named_as_setup_looks_for_it(self):
        # The name whole, by its length. Subject and issuer are the same name,
        # so it is in the certificate twice.
        self.assertTrue(ROOT_NAME.endswith(names()["RootCn"].encode("ascii") + b" [0-9a-f]{8}"))
        self.assertEqual(2, len(re.findall(ROOT_NAME, self.root)))

    def test_it_is_valid_for_two_years_at_most(self):
        said = subprocess.run([OPENSSL, "x509", "-in", self.told["root"], "-noout", "-startdate", "-enddate"],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(0, said.returncode, said.stderr)
        dates = dict(line.split("=", 1) for line in said.stdout.strip().splitlines())
        fmt = "%b %d %H:%M:%S %Y %Z"
        lasts = (datetime.datetime.strptime(dates["notAfter"], fmt) -
                 datetime.datetime.strptime(dates["notBefore"], fmt))
        self.assertLessEqual(lasts.days, 732)
        self.assertGreaterEqual(lasts.days, 700)

    def test_what_it_reports_is_what_setup_reads(self):
        self.assertEqual(der_of(self.told["root"]),
                         base64.b64decode("".join(self.told["root_pem"].strip().splitlines()[1:-1])))
        self.assertRegex(self.told["root_sha1"], r"\A[0-9a-f]{40}\Z")
        self.assertIsNone(self.told["client_sha256"])


if __name__ == "__main__":
    unittest.main()
