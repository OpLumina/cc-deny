"""Tests for cc-deny. Run with `python -m unittest discover tests` or pytest."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cc_deny import cli  # noqa: E402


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
            self.assertEqual(len(cli.rules_for(Path(d), ["Read", "Edit", "Grep"])), 6)


class ResolveToolsTests(unittest.TestCase):
    def test_default_is_the_two_path_matched_tools(self):
        self.assertEqual(cli.TOOLS, ["Read", "Edit"])

    def test_write_family_becomes_edit(self):
        for name in ("Write", "MultiEdit", "NotebookEdit"):
            tools, notes = cli.resolve_tools([name])
            self.assertEqual(tools, ["Edit"])
            self.assertEqual(len(notes), 1)

    def test_search_tools_become_read(self):
        for name in ("Glob", "Grep"):
            tools, notes = cli.resolve_tools([name])
            self.assertEqual(tools, ["Read"])
            self.assertEqual(len(notes), 1)

    def test_read_and_edit_pass_through_without_a_note(self):
        tools, notes = cli.resolve_tools(["Read", "Edit"])
        self.assertEqual(tools, ["Read", "Edit"])
        self.assertEqual(notes, [])

    def test_aliases_collapse_without_duplicating(self):
        tools, _ = cli.resolve_tools(["Read", "Grep", "Glob", "Write", "Edit"])
        self.assertEqual(tools, ["Read", "Edit"])

    def test_a_tool_that_is_not_a_file_tool_is_rejected(self):
        for name in ("Bash", "WebFetch", "Reed"):
            with self.assertRaises(ValueError):
                cli.resolve_tools([name])

    def test_blank_entries_are_dropped(self):
        tools, _ = cli.resolve_tools(["Read", " ", ""])
        self.assertEqual(tools, ["Read"])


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
        self.assertEqual(json.loads(self.settings.read_text())["permissions"], {})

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

    def test_legacy_tool_names_write_matching_rules(self):
        self.run_cli("/tmp/blocked", "--tools", "Glob,Grep")
        self.assertEqual(self.deny(), ["Read(//tmp/blocked)", "Read(//tmp/blocked/**)"])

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
        self.assertIn("Glob(//tmp/blocked/**)  <- never matched, use Read", text)
        # A bare tool name does match every call, and a Bash rule is not ours.
        self.assertNotIn("Bash(rm:*)  <-", text)
        self.assertNotIn("  Glob  <-", text)
        self.assertIn("1 rule(s) marked above", text)

    def test_unknown_tool_exits_with_usage(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("/tmp/blocked", "--tools", "Bash")
        self.assertEqual(caught.exception.code, 2)

    def test_empty_tools_is_an_error(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("/tmp/blocked", "--tools", "")
        self.assertEqual(caught.exception.code, 2)

    def test_requires_a_path(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli()
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
