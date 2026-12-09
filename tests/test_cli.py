"""Tests for cc-deny. Run with `python -m unittest discover tests` or pytest."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cc_deny import cli, manifest  # noqa: E402

def setUpModule():
    """Never touch the real change log: every test gets its own state dir."""
    global _STATE
    _STATE = tempfile.TemporaryDirectory()
    os.environ["CC_DENY_STATE"] = _STATE.name


def tearDownModule():
    _STATE.cleanup()
    os.environ.pop("CC_DENY_STATE", None)


class PatternTests(unittest.TestCase):
    def test_home_paths_use_tilde(self):
        self.assertEqual(cli.to_pattern(cli.HOME / "secrets"), "~/secrets")

    def test_other_paths_use_double_slash(self):
        self.assertEqual(cli.to_pattern(Path("/etc/myapp")), "//etc/myapp")

    def test_round_trip(self):
        for path in (Path("/tmp/x"), Path("/etc/myapp"), cli.HOME / "secrets"):
            self.assertEqual(cli.from_pattern(cli.to_pattern(path)), path)

    def test_windows_pattern_keeps_its_drive(self):
        # Must not become /C:/... on the way back.
        self.assertEqual(str(cli.from_pattern("//C:/Users/me/x")), "C:/Users/me/x")

    def test_rule_target_ignores_foreign_rules(self):
        self.assertIsNone(cli.rule_target("Bash(rm:*)"))
        self.assertIsNone(cli.rule_target("not a rule"))

    def test_rule_target_strips_the_glob_suffix(self):
        self.assertEqual(cli.rule_target("Read(//tmp/x/**)"), Path("/tmp/x"))


class RulesForTests(unittest.TestCase):
    def test_directory_gets_both_rules(self):
        with tempfile.TemporaryDirectory() as d:
            rules = cli.rules_for(Path(d), ["Read"])
            self.assertEqual(len(rules), 2)
            self.assertTrue(rules[1].endswith("/**)"))

    def test_existing_file_gets_only_the_exact_rule(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "id_rsa"
            f.touch()
            self.assertEqual(cli.rules_for(f, ["Read"]), [f"Read(//{f.as_posix().lstrip('/')})"])

    def test_missing_path_gets_both_rules(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(len(cli.rules_for(Path(d) / "nope", ["Read"])), 2)

    def test_one_rule_pair_per_tool(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(len(cli.rules_for(Path(d), ["Read", "Edit"])), 4)

    def test_bash_gets_a_rule_pair_of_its_own(self):
        with tempfile.TemporaryDirectory() as d:
            rules = cli.rules_for(Path(d), ["Bash"])
            self.assertEqual(len(rules), 2)
            self.assertTrue(all(r.startswith("Bash(") for r in rules))


class ParseToolsTests(unittest.TestCase):
    def test_the_tools_are_the_two_path_rules_plus_bash(self):
        self.assertEqual(cli.PATH_TOOLS, ["Read", "Edit"])
        self.assertEqual(cli.TOOLS, ["Read", "Edit", "Bash"])

    def test_both_tools_in_order(self):
        self.assertEqual(cli.parse_tools("Read,Edit"), ["Read", "Edit"])
        self.assertEqual(cli.parse_tools("Edit,Read"), ["Edit", "Read"])

    def test_duplicates_collapse(self):
        self.assertEqual(cli.parse_tools("Read,Read"), ["Read"])

    def test_whitespace_and_blanks_are_ignored(self):
        self.assertEqual(cli.parse_tools(" Read , ,Edit "), ["Read", "Edit"])

    def test_tools_never_matched_against_a_path_are_rejected(self):
        for name in cli.NEVER_MATCHED:
            with self.assertRaises(ValueError):
                cli.parse_tools(name)

    def test_bash_is_accepted(self):
        self.assertEqual(cli.parse_tools("Read,Edit,Bash"), ["Read", "Edit", "Bash"])
        self.assertEqual(cli.parse_tools("Bash"), ["Bash"])

    def test_a_tool_cc_deny_does_not_manage_is_rejected(self):
        for name in ("WebFetch", "Reed", "read", "bash"):
            with self.assertRaises(ValueError):
                cli.parse_tools(name)

    def test_a_path_argument_is_told_from_a_command_pattern(self):
        self.assertTrue(cli.is_path("~/x"))
        self.assertTrue(cli.is_path("//tmp/x"))
        self.assertTrue(cli.is_path("/tmp/x"))
        self.assertFalse(cli.is_path("rm:*"))
        self.assertFalse(cli.is_path("*"))


class ManagedSettingsTests(unittest.TestCase):
    def test_managed_paths_are_recognised(self):
        for path in (
            "/etc/claude-code/managed-settings.json",
            "/Library/Application Support/ClaudeCode/managed-settings.json",
        ):
            self.assertTrue(cli.is_managed(Path(path)), path)

    def test_an_ordinary_settings_file_is_not_managed(self):
        self.assertFalse(cli.is_managed(cli.HOME / ".claude" / "settings.json"))

    def test_managed_path_is_recognised_as_managed(self):
        self.assertTrue(cli.is_managed(cli.managed_path()))

    def test_cli_needs_the_flag_to_touch_the_managed_file(self):
        # Writing machine-wide policy is allowed, but only on purpose.
        for argv in (["/tmp/x"], ["--remove", "/tmp/x"]):
            with self.assertRaises(SystemExit) as caught:
                with contextlib.redirect_stdout(io.StringIO()):
                    cli.main(
                        ["--settings", "/etc/claude-code/managed-settings.json", *argv]
                    )
            self.assertEqual(caught.exception.code, 2)

    def test_the_flag_selects_the_managed_file(self):
        # --dry-run so the test never needs root and writes nothing.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["--managed", "--dry-run", "/tmp/x"])
        self.assertIn("Read(//tmp/x)", out.getvalue())

    def test_unwritable_settings_file_exits_cleanly(self):
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(["--settings", "/proc/cc-deny-nope.json", "/tmp/x"])
        self.assertNotEqual(caught.exception.code, 0)


class SettingsFileTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.settings = Path(self.dir.name) / "settings.json"

    def tearDown(self):
        self.dir.cleanup()

    def run_cli(self, *argv):
        """Run the CLI, swallowing its output so test runs stay readable."""
        with contextlib.redirect_stdout(io.StringIO()):
            return cli.main(["--settings", str(self.settings), *argv])

    def deny(self):
        return json.loads(self.settings.read_text())["permissions"]["deny"]

    def test_add_then_remove_round_trip(self):
        self.run_cli("/tmp/blocked", "--tools", "Read")
        self.assertEqual(self.deny(), ["Read(//tmp/blocked)", "Read(//tmp/blocked/**)"])
        self.run_cli("--remove", "/tmp/blocked")
        # Nothing of ours left behind, not even an empty permissions object.
        self.assertNotIn("permissions", json.loads(self.settings.read_text()))

    def test_adding_twice_does_not_duplicate(self):
        self.run_cli("/tmp/blocked", "--tools", "Read")
        self.run_cli("/tmp/blocked", "--tools", "Read")
        self.assertEqual(len(self.deny()), 2)

    def test_other_settings_keys_survive(self):
        self.settings.write_text(json.dumps({"model": "opus", "theme": "dark"}))
        self.run_cli("/tmp/blocked", "--tools", "Read")
        data = json.loads(self.settings.read_text())
        self.assertEqual(data["model"], "opus")
        self.assertEqual(data["theme"], "dark")

    def test_dry_run_writes_nothing(self):
        self.run_cli("--dry-run", "/tmp/blocked", "--tools", "Read")
        self.assertFalse(self.settings.exists())

    def test_backup_is_kept(self):
        self.run_cli("/tmp/one", "--tools", "Read")
        self.run_cli("/tmp/two", "--tools", "Read")
        self.assertTrue(Path(str(self.settings) + ".bak").exists())

    def test_invalid_json_is_refused(self):
        self.settings.write_text('{ "a": 1\n "b": 2 }')
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("/tmp/blocked")
        self.assertNotEqual(caught.exception.code, 0)

    def test_refuses_home_and_root(self):
        for path in (str(cli.HOME), "/"):
            with self.assertRaises(SystemExit) as caught:
                self.run_cli(path)
            self.assertEqual(caught.exception.code, 2)

    def test_default_writes_only_read_and_edit_rules(self):
        self.run_cli("/tmp/blocked")
        self.assertEqual(
            self.deny(),
            [
                "Read(//tmp/blocked)",
                "Read(//tmp/blocked/**)",
                "Edit(//tmp/blocked)",
                "Edit(//tmp/blocked/**)",
            ],
        )

    def test_remove_strips_rules_an_older_version_wrote(self):
        self.settings.write_text(
            json.dumps(
                {
                    "permissions": {
                        "deny": [
                            "Glob(//tmp/blocked/**)",
                            "Grep(//tmp/blocked)",
                            "Bash(rm:*)",
                        ]
                    }
                }
            )
        )
        self.run_cli("--remove", "/tmp/blocked")
        self.assertEqual(self.deny(), ["Bash(rm:*)"])

    def test_list_flags_inert_rules_and_leaves_others_alone(self):
        self.settings.write_text(
            json.dumps(
                {
                    "permissions": {
                        "deny": [
                            "Read(//tmp/blocked)",
                            "Glob(//tmp/blocked/**)",
                            "Bash(rm:*)",
                            "Glob",
                        ]
                    }
                }
            )
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.main(["--settings", str(self.settings), "--list"])
        text = out.getvalue()
        self.assertIn("Glob(//tmp/blocked/**)  <- never matched", text)
        # A bare tool name does match every call, and a Bash rule is not ours.
        self.assertNotIn("Bash(rm:*)  <-", text)
        self.assertNotIn("  Glob  <-", text)
        self.assertIn("1 rule(s) marked above", text)

    def test_unknown_tool_exits_with_usage(self):
        for name in ("WebFetch", "Grep"):
            with self.assertRaises(SystemExit) as caught:
                self.run_cli("/tmp/blocked", "--tools", name)
            self.assertEqual(caught.exception.code, 2)

    def test_empty_tools_is_an_error(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("/tmp/blocked", "--tools", "")
        self.assertEqual(caught.exception.code, 2)

    def test_requires_a_path(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli()
        self.assertEqual(caught.exception.code, 2)


class ManifestTests(unittest.TestCase):
    """The change log, and undoing settings from it."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.state = tempfile.TemporaryDirectory()
        os.environ["CC_DENY_STATE"] = self.state.name
        self.a = Path(self.dir.name) / "a.json"
        self.b = Path(self.dir.name) / "b.json"

    def tearDown(self):
        os.environ["CC_DENY_STATE"] = _STATE.name
        self.state.cleanup()
        self.dir.cleanup()

    def run_cli(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(list(argv))
        return out.getvalue()

    def test_a_write_is_recorded(self):
        self.run_cli("--settings", str(self.a), "/tmp/blocked")
        entries, skipped = manifest.entries()
        self.assertEqual(skipped, 0)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["settings"], self.a.resolve().as_posix())
        self.assertIn("Read(//tmp/blocked)", entries[0]["added"])
        self.assertIn("--hook", entries[0]["hook_added"])

    def test_the_footprint_spans_every_file_written(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        self.run_cli("--settings", str(self.b), "/tmp/two")
        self.assertEqual(len(manifest.footprint()), 2)

    def test_a_rule_removed_again_is_no_longer_ours_to_undo(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        self.run_cli("--settings", str(self.a), "--remove", "/tmp/one")
        self.assertEqual(manifest.footprint(), {})

    def test_revert_clears_every_file_but_keeps_what_we_did_not_write(self):
        self.b.write_text(json.dumps({"permissions": {"deny": ["Bash(rm:*)"]}, "model": "opus"}))
        self.run_cli("--settings", str(self.a), "/tmp/one")
        self.run_cli("--settings", str(self.b), "/tmp/two")
        self.run_cli("--revert")
        self.assertNotIn("permissions", json.loads(self.a.read_text()))
        after = json.loads(self.b.read_text())
        self.assertEqual(after["permissions"]["deny"], ["Bash(rm:*)"])
        self.assertEqual(after["model"], "opus")
        self.assertNotIn("hooks", after)

    def test_revert_is_recorded_so_it_does_not_run_twice(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        self.run_cli("--revert")
        self.assertEqual(manifest.footprint(), {})
        self.assertIn("no recorded settings changes", self.run_cli("--revert"))

    def test_revert_dry_run_writes_nothing(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        before = self.a.read_text()
        self.run_cli("--revert", "--dry-run")
        self.assertEqual(self.a.read_text(), before)
        self.assertEqual(len(manifest.footprint()), 1)

    def test_a_file_deleted_behind_our_back_is_reported_not_fatal(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        self.a.unlink()
        self.assertIn("gone already", self.run_cli("--revert"))

    def test_an_unparsable_file_is_skipped_not_fatal(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        self.run_cli("--settings", str(self.b), "/tmp/two")
        self.a.write_text("{ broken")
        out = self.run_cli("--revert")
        self.assertIn("skipped: cannot read it", out)
        self.assertNotIn("permissions", json.loads(self.b.read_text()))

    def test_a_corrupt_log_line_is_counted_not_fatal(self):
        self.run_cli("--settings", str(self.a), "/tmp/one")
        with manifest.path().open("a") as fh:
            fh.write("not json\n")
        entries, skipped = manifest.entries()
        self.assertEqual((len(entries), skipped), (1, 1))

    def test_changes_prints_the_log(self):
        self.run_cli("--settings", str(self.a), "/tmp/blocked")
        out = self.run_cli("--changes")
        self.assertIn("+ Read(//tmp/blocked)", out)
        self.assertIn(str(manifest.path()), out)

    def test_changes_on_an_empty_log(self):
        self.assertIn("no changes recorded", self.run_cli("--changes"))

    def test_revert_refuses_to_be_pointed_at_one_file(self):
        for argv in (["--revert", "--settings", str(self.a)], ["--revert", "/tmp/x"]):
            with self.assertRaises(SystemExit) as caught:
                with contextlib.redirect_stderr(io.StringIO()):
                    self.run_cli(*argv)
            self.assertEqual(caught.exception.code, 2)

    def test_uninstall_dry_run_removes_nothing(self):
        out = self.run_cli("--uninstall", "--dry-run")
        self.assertIn("nothing was removed", out)

    def test_uninstall_says_the_rules_are_staying(self):
        self.run_cli("--settings", str(self.a), "/tmp/blocked")
        out = self.run_cli("--uninstall", "--dry-run")
        self.assertIn("Nothing is unblocked by this", out)
        self.assertIn("--uninstall-all", out)


class LauncherTests(unittest.TestCase):
    def test_only_a_launcher_from_this_checkout_is_ours(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            mine = root / "cc-deny"
            mine.write_text(f"#!/bin/sh\n# cc-deny-checkout: {root}\n")
            theirs = root / "other"
            theirs.write_text("#!/bin/sh\n# someone else's\n")
            self.assertTrue(cli.owns_launcher(mine, root))
            self.assertFalse(cli.owns_launcher(theirs, root))

    def test_a_symlink_into_the_checkout_is_ours(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".venv").mkdir()
            target = root / ".venv" / "cc-deny"
            target.touch()
            link = root / "link"
            link.symlink_to(target)
            self.assertTrue(cli.owns_launcher(link, root))
            self.assertFalse(cli.owns_launcher(link, Path("/somewhere/else")))

    def test_a_path_listed_twice_yields_one_launcher(self):
        with tempfile.TemporaryDirectory() as d:
            launcher = Path(d) / "cc-deny"
            launcher.write_text("#!/bin/sh\n")
            old = os.environ.get("PATH", "")
            os.environ["PATH"] = os.pathsep.join([d, d])
            try:
                found = cli.launchers()
            finally:
                os.environ["PATH"] = old
            self.assertEqual(len(found), 1)

    def test_a_missing_launcher_is_not_ours(self):
        self.assertFalse(cli.owns_launcher(Path("/nonexistent/cc-deny"), Path("/x")))


if __name__ == "__main__":
    unittest.main()
