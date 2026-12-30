#!/usr/bin/env python3
"""Tests for the fixed administrator helper in PrivilegedHelper.swift.

Runs on macOS or Linux with python3 and bash; no Xcode needed:

    python3 Tests/test_admin_helper.py

It pulls the helper program and the hosts-line rule out of the Swift source,
so the tests always check the code that ships. Nothing here needs root: the
hosts tests point the helper at a scratch file.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWIFT = os.path.join(ROOT, "ZoomFixer", "Helpers", "PrivilegedHelper.swift")
SOURCE = open(SWIFT, encoding="utf-8").read()

HELPER = SOURCE.split('static let helperScript = #"""\n', 1)[1].split('\n"""#', 1)[0]
SWIFT_HOSTS_RE = re.search(
    r'isZoomBlockingHostsLine\(_ value: String\).*?of: #"(.*?)"#', SOURCE, re.S
).group(1)
APPLESCRIPT = re.findall(r'^        "(.*)",?$', SOURCE.split("appleScriptLines: [String] = [", 1)[1].split("]", 1)[0], re.M)


def applescript_quoted_form(value):
    """AppleScript's `quoted form of`: single quotes, with ' written as '\\''."""
    return "'" + value.replace("'", "'\\''") + "'"


class HelperRun:
    def __init__(self, hosts_path, stage_dir):
        self.script = HELPER.replace("HOSTS=/etc/hosts", "HOSTS=" + hosts_path)
        assert self.script != HELPER, "could not redirect HOSTS for the test"
        redirected = self.script.replace("/private/var/root/zoomfixer-install", stage_dir + "/zoomfixer-install")
        assert redirected != self.script, "could not redirect the install staging folder for the test"
        self.script = redirected

    def __call__(self, *args):
        return subprocess.run(
            ["/bin/bash", "-c", self.script, "zoomfixer-admin", *args],
            capture_output=True, text=True,
        )


class AdminHelperTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.hosts = os.path.join(self.dir, "hosts")
        self.canary = os.path.join(self.dir, "pwned")
        self.run_helper = HelperRun(self.hosts, self.dir)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write_hosts(self, text):
        with open(self.hosts, "w") as f:
            f.write(text)

    def read_hosts(self):
        with open(self.hosts) as f:
            return f.read()

    # hosts-remove-lines -------------------------------------------------

    def test_removes_only_the_given_zoom_block_lines_and_keeps_a_backup(self):
        original = (
            "127.0.0.1 localhost\n"
            "0.0.0.0 zoom.us\n"
            "127.0.0.1\tus04web.zoom.us\n"
            "# 0.0.0.0 zoom.us\n"
            "10.0.0.5 intranet\n"
        )
        self.write_hosts(original)
        res = self.run_helper("hosts-remove-lines", "0.0.0.0 zoom.us", "127.0.0.1\tus04web.zoom.us")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.read_hosts(), "127.0.0.1 localhost\n# 0.0.0.0 zoom.us\n10.0.0.5 intranet\n")
        with open(self.hosts + ".zoomfixer.bak") as f:
            self.assertEqual(f.read(), original)

    def test_refuses_a_line_that_is_not_a_zoom_block(self):
        self.write_hosts("127.0.0.1 localhost\n0.0.0.0 zoom.us\n")
        res = self.run_helper("hosts-remove-lines", "0.0.0.0 zoom.us", "127.0.0.1 localhost")
        self.assertEqual(res.returncode, 64)
        self.assertEqual(self.read_hosts(), "127.0.0.1 localhost\n0.0.0.0 zoom.us\n")

    def test_refuses_look_alike_domains(self):
        self.write_hosts("0.0.0.0 notzoom.us\n")
        res = self.run_helper("hosts-remove-lines", "0.0.0.0 notzoom.us")
        self.assertEqual(res.returncode, 64)

    def test_shell_metacharacters_in_hosts_lines_are_data(self):
        evil = '0.0.0.0 zoom.us $(touch %s) `touch %s` ";touch %s;"' % ((self.canary,) * 3)
        self.write_hosts("127.0.0.1 localhost\n" + evil + "\n")
        res = self.run_helper("hosts-remove-lines", evil)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(os.path.exists(self.canary), "a hosts line was executed")
        self.assertEqual(self.read_hosts(), "127.0.0.1 localhost\n")

    def test_refuses_line_breaks(self):
        self.write_hosts("127.0.0.1 localhost\n0.0.0.0 zoom.us\n")
        res = self.run_helper("hosts-remove-lines", "0.0.0.0 zoom.us\n127.0.0.1 localhost")
        self.assertEqual(res.returncode, 64)
        self.assertEqual(self.read_hosts(), "127.0.0.1 localhost\n0.0.0.0 zoom.us\n")

    def test_removes_crlf_lines(self):
        with open(self.hosts, "wb") as f:
            f.write(b"127.0.0.1 localhost\r\n0.0.0.0 zoom.us\r\n")
        res = self.run_helper("hosts-remove-lines", "0.0.0.0 zoom.us")
        self.assertEqual(res.returncode, 0, res.stderr)
        with open(self.hosts, "rb") as f:
            self.assertEqual(f.read(), b"127.0.0.1 localhost\r\n")

    def test_line_not_present_leaves_file_unchanged(self):
        self.write_hosts("127.0.0.1 localhost\n")
        res = self.run_helper("hosts-remove-lines", "0.0.0.0 zoom.us")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.read_hosts(), "127.0.0.1 localhost\n")

    # validation of the other subcommands ---------------------------------

    def test_refuses_bad_interface_names(self):
        for bad in ["en0; touch %s" % self.canary, "../en0", "en0\n", "EN0", "", "en"]:
            res = self.run_helper("dhcp-renew", bad)
            self.assertEqual(res.returncode, 64, bad)
        self.assertFalse(os.path.exists(self.canary))

    def test_refuses_app_paths_outside_applications(self):
        bad_paths = [
            "/tmp/Zoom.app",
            "/Applications/../tmp/Zoom.app",
            "/Applications/./Zoom.app",
            "/Applications//Zoom.app",
            "/Applications/Zoom.app\n/tmp/x.app",
            "Applications/Zoom.app",
            "/Applications/Zoom",
        ]
        for bad in bad_paths:
            self.assertEqual(self.run_helper("firewall-allow", bad).returncode, 64, bad)
            pkg = os.path.join(self.dir, "Zoom.pkg")
            open(pkg, "w").close()
            self.assertEqual(self.run_helper("install-zoom", pkg, bad).returncode, 64, bad)

    def test_firewall_allow_accepts_valid_paths(self):
        # The app is not installed here, so the helper validates and skips it.
        res = self.run_helper("firewall-allow", "/Applications/Zoom Workplace.app", "/Applications/zoom it's $(x).app")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_refuses_non_zoom_bundles(self):
        for bad in ["/Applications/Safari.app", "/Applications/Utilities/Terminal.app", "/Applications/Zoom/Other.app"]:
            self.assertEqual(self.run_helper("firewall-allow", bad).returncode, 64, bad)

    def test_install_with_no_apps_to_remove_reaches_the_signature_check(self):
        # With no bundles to remove, "$@" is empty after the shift. The helper
        # must get past that and stop at the signature check (pkgutil is not
        # on Linux, so it fails closed there), never at an unbound variable.
        pkg = os.path.join(self.dir, "Zoom.pkg")
        with open(pkg, "w") as f:
            f.write("not a real package")
        res = self.run_helper("install-zoom", pkg)
        self.assertEqual(res.returncode, 64, res.stderr)
        self.assertIn("not signed", res.stderr)
        self.assertNotIn("unbound", res.stderr)
        leftover = [n for n in os.listdir(self.dir) if n.startswith("zoomfixer-install")]
        self.assertEqual(leftover, [], "the root-only staging folder was not cleaned up")

    def test_install_checks_the_signature_before_removing_anything(self):
        pkg = os.path.join(self.dir, "Zoom.pkg")
        open(pkg, "w").close()
        res = self.run_helper("install-zoom", pkg, "/Applications/Zoom.app")
        self.assertEqual(res.returncode, 64)
        self.assertIn("not signed", res.stderr)

    def test_install_requires_zoom_signer(self):
        self.assertIn("Developer ID Installer: Zoom Video Communications, Inc. (BJ4HAAB9B3)", HELPER)
        self.assertIn('installer -pkg "$stage/Zoom.pkg"', HELPER, "must install the checked copy")

    def test_refuses_bad_package_paths(self):
        for bad in ["relative.pkg", "/tmp/../etc/x.pkg", "/tmp/zoom.dmg", "/does/not/exist.pkg"]:
            self.assertEqual(self.run_helper("install-zoom", bad).returncode, 64, bad)

    def test_unknown_subcommand(self):
        self.assertEqual(self.run_helper("rm-rf", "/").returncode, 64)
        self.assertEqual(self.run_helper().returncode, 64)

    # the AppleScript + quoting chain ---------------------------------------

    def test_applescript_is_fixed_and_uses_quoted_form(self):
        self.assertEqual(APPLESCRIPT[0], "on run argv")
        self.assertIn("quoted form of", " ".join(APPLESCRIPT))
        self.assertIn("with administrator privileges", " ".join(APPLESCRIPT))
        self.assertNotIn("\\(", " ".join(APPLESCRIPT), "AppleScript must not interpolate values")

    def test_quoted_argv_round_trips_through_sh(self):
        """Mimics `do shell script`: argv joined with quoted form, run by /bin/sh -c."""
        evil = "0.0.0.0 zoom.us '; touch %s; ' $(touch %s)" % (self.canary, self.canary)
        self.write_hosts("127.0.0.1 localhost\n" + evil + "\n")
        argv = ["/bin/bash", "-c", self.run_helper.script, "zoomfixer-admin", "hosts-remove-lines", evil]
        cmd = "".join(applescript_quoted_form(a) + " " for a in argv)
        res = subprocess.run(["/bin/sh", "-c", cmd], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(os.path.exists(self.canary))
        self.assertEqual(self.read_hosts(), "127.0.0.1 localhost\n")


class HostsRuleTests(unittest.TestCase):
    """The Swift rule (preview and repair) and the bash rule (helper) must agree."""

    CASES = {
        "0.0.0.0 zoom.us": True,
        "127.0.0.1 zoom.us": True,
        "127.0.0.1\tus04web.zoom.us": True,
        "  0.0.0.0   localhost   us02ws.zoom.us  ": True,
        "0.0.0.0 zoom.us # blocked": True,
        "0.0.0.0 zoom.us#x": True,
        "0.0.0.0 notzoom.us": False,
        "0.0.0.0 zoom.us.evil.com": False,
        "10.0.0.1 zoom.us": False,
        "# 0.0.0.0 zoom.us": False,
        "0.0.0.0 example.com # zoom.us": False,
        "": False,
    }

    def bash_matches(self, line):
        script = HELPER.split("\ndie()", 1)[0] + '\n[[ "$1" =~ $HOSTS_RE ]]'
        return subprocess.run(["/bin/bash", "-c", script, "t", line]).returncode == 0

    def test_rules_agree(self):
        swift_re = re.compile(SWIFT_HOSTS_RE.replace(r"\t", "\t"))
        for line, expected in self.CASES.items():
            self.assertEqual(bool(swift_re.search(line)), expected, "swift: %r" % line)
            self.assertEqual(self.bash_matches(line), expected, "bash: %r" % line)


if __name__ == "__main__":
    unittest.main(verbosity=2)
