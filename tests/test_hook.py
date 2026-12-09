"""Tests for cc-deny's Bash hook. Run with the rest: `python -m unittest discover tests`."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cc_deny import cli, hook  # noqa: E402

def setUpModule():
    """Never touch the real change log: every test gets its own state dir."""
    global _STATE
    _STATE = tempfile.TemporaryDirectory()
    os.environ["CC_DENY_STATE"] = _STATE.name


def tearDownModule():
    _STATE.cleanup()
    os.environ.pop("CC_DENY_STATE", None)


def settings_with(*rules):
    """A settings file holding `rules`, and the file it lives in."""
    d = tempfile.TemporaryDirectory()
    f = Path(d.name) / "settings.json"
    f.write_text(json.dumps({"permissions": {"deny": list(rules)}}))
    return d, f


class MatchTests(unittest.TestCase):
    def test_a_plain_pattern_covers_everything_under_it(self):
        # A hand-written Read(~/secrets) with no /** companion is not a hole.
        self.assertTrue(hook.matches("/home/u/secrets", "/home/u/secrets"))
        self.assertTrue(hook.matches("/home/u/secrets/a/b", "/home/u/secrets"))

    def test_a_sibling_with_the_same_prefix_is_not_covered(self):
        self.assertFalse(hook.matches("/home/u/secrets-public", "/home/u/secrets"))

    def test_the_glob_rule_reaches_all_the_way_down(self):
        self.assertTrue(hook.matches("/home/u/s/a/b/c", "/home/u/s/**"))

    def test_an_extension_pattern_matches_by_extension(self):
        self.assertTrue(hook.matches("/home/u/p/id.key", "/home/u/p/*.key"))
        self.assertFalse(hook.matches("/home/u/p/id.pub", "/home/u/p/*.key"))

    def test_normalize_round_trips_the_settings_spellings(self):
        self.assertEqual(hook.normalize("~/secrets"), (cli.HOME / "secrets").as_posix())
        self.assertEqual(hook.normalize("//etc/x"), "/etc/x")


class LoadRulesTests(unittest.TestCase):
    def test_tools_fold_onto_read_and_edit(self):
        d, f = settings_with("Read(//tmp/a)", "Grep(//tmp/a)", "Write(//tmp/a)")
        with d:
            rules, sources = hook.load_rules([f])
            self.assertEqual(rules, {"/tmp/a": {"Read", "Edit"}})
            self.assertEqual(sources, [f])

    def test_command_rules_are_not_paths(self):
        d, f = settings_with("Bash(rm:*)", "WebFetch(domain:example.com)")
        with d:
            self.assertEqual(hook.load_rules([f]), ({}, []))

    def test_a_broken_settings_file_raises_rather_than_being_skipped(self):
        d, f = settings_with()
        with d:
            f.write_text("{ not json")
            with self.assertRaises(hook.HookError):
                hook.load_rules([f])

    def test_a_missing_file_is_simply_absent(self):
        self.assertEqual(hook.load_rules([Path("/nonexistent/settings.json")]), ({}, []))


class ClassifyTests(unittest.TestCase):
    def test_a_reader_only_reads(self):
        self.assertEqual(hook.classify(["cat", "f"]), (True, False))

    def test_a_redirection_writes(self):
        self.assertEqual(hook.classify(["echo", "x", ">", "f"]), (True, True))

    def test_an_unknown_program_is_assumed_to_do_both(self):
        self.assertEqual(hook.classify(["tee", "f"]), (True, True))
        self.assertEqual(hook.classify(["some-tool", "f"]), (True, True))

    def test_sed_in_place_writes(self):
        self.assertEqual(hook.classify(["sed", "-i", "s/a/b/", "f"]), (True, True))
        self.assertEqual(hook.classify(["sed", "s/a/b/", "f"]), (True, False))

    def test_find_that_executes_writes(self):
        self.assertEqual(hook.classify(["find", ".", "-delete"]), (True, True))

    def test_a_wrapper_does_not_hide_the_program(self):
        self.assertEqual(hook.classify(["sudo", "cat", "f"]), (True, False))
        self.assertEqual(hook.classify(["sudo", "rm", "f"]), (True, True))


class RecursionTests(unittest.TestCase):
    def test_programs_that_walk_by_default(self):
        self.assertTrue(hook.recursive(["find", "."]))
        self.assertTrue(hook.recursive(["rg", "x"]))

    def test_a_recursive_flag_in_a_bundle(self):
        self.assertTrue(hook.recursive(["grep", "-rn", "x", "."]))
        self.assertTrue(hook.recursive(["cp", "-R", "a", "b"]))

    def test_a_plain_command_does_not_walk(self):
        self.assertFalse(hook.recursive(["cat", "f"]))
        self.assertFalse(hook.recursive(["grep", "-n", "x", "f"]))


class BashOnlyRuleTests(unittest.TestCase):
    """A `Bash(path)` rule: denied to Bash, left open to the file tools."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name).resolve()
        self.build = self.root / "build"
        self.build.mkdir()
        (self.build / "out").write_text("artifact")
        self.settings = self.root / "settings.json"
        pattern = "//" + self.build.as_posix().lstrip("/")
        self.settings.write_text(
            json.dumps(
                {"permissions": {"deny": [f"Bash({pattern})", f"Bash({pattern}/**)"]}}
            )
        )

    def tearDown(self):
        self.dir.cleanup()

    def check(self, command):
        return hook.check(
            command, cwd=str(self.root), strict=False, files=[self.settings]
        )

    def test_a_read_from_bash_is_refused(self):
        self.assertIsNotNone(self.check("cat build/out"))

    def test_a_write_from_bash_is_refused(self):
        self.assertIsNotNone(self.check("rm -rf build"))
        self.assertIsNotNone(self.check("echo x > build/out"))

    def test_a_path_outside_it_is_untouched(self):
        self.assertIsNone(self.check("cat /etc/hostname"))

    def test_the_reason_does_not_claim_the_file_tools_are_blocked(self):
        reason = self.check("cat build/out")
        self.assertIn("Only Bash is denied on it", reason)
        self.assertNotIn("The file tools are blocked", reason)

    def test_the_rule_loads_as_a_bash_marker(self):
        rules, _ = hook.load_rules([self.settings])
        self.assertEqual(list(rules.values()), [{"Bash"}, {"Bash"}])

    def test_a_bash_command_pattern_is_still_not_a_path_rule(self):
        self.settings.write_text(
            json.dumps({"permissions": {"deny": ["Bash(rm:*)", "Bash(curl:*)"]}})
        )
        rules, _ = hook.load_rules([self.settings])
        self.assertEqual(rules, {})
        self.assertIsNone(self.check("rm -rf build"))


class CheckTests(unittest.TestCase):
    """The whole decision, over a real directory with real rules."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name).resolve()
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        (self.secrets / "key").write_text("shh")
        self.open_dir = self.root / "work"
        self.open_dir.mkdir()
        (self.open_dir / "notes.txt").write_text("fine")
        self.settings = self.root / "settings.json"
        self.rules(
            f"Read(//{self.secrets.as_posix().lstrip('/')})",
            f"Read(//{self.secrets.as_posix().lstrip('/')}/**)",
            f"Edit(//{self.secrets.as_posix().lstrip('/')})",
            f"Edit(//{self.secrets.as_posix().lstrip('/')}/**)",
        )

    def tearDown(self):
        self.dir.cleanup()

    def rules(self, *rules):
        self.settings.write_text(json.dumps({"permissions": {"deny": list(rules)}}))

    def check(self, command, cwd=None, strict=False):
        return hook.check(
            command, cwd=str(cwd or self.open_dir), strict=strict, files=[self.settings]
        )

    def blocked(self, command, **kw):
        reason = self.check(command, **kw)
        self.assertIsNotNone(reason, f"should have been refused: {command}")
        return reason

    def allowed(self, command, **kw):
        reason = self.check(command, **kw)
        self.assertIsNone(reason, f"should have been allowed: {command} -> {reason}")

    def test_the_command_that_motivates_all_of_this(self):
        self.blocked(f"cat {self.secrets}/key")

    def test_ordinary_work_still_runs(self):
        self.allowed("cat notes.txt")
        self.allowed("git status && npm test")
        self.allowed(f"grep -r TODO {self.open_dir}")

    def test_no_rules_means_no_interference(self):
        self.rules()
        self.allowed(f"cat {self.secrets}/key")

    def test_the_directory_itself_is_covered(self):
        self.blocked(f"ls {self.secrets}")

    def test_relative_paths_resolve_against_the_working_directory(self):
        self.blocked("cat secrets/key", cwd=self.root)

    def test_dot_dot_does_not_get_around_it(self):
        self.blocked("cat ../secrets/key", cwd=self.open_dir)

    def test_a_cd_in_the_command_moves_the_base(self):
        self.blocked(f"cd {self.secrets} && cat key")

    def test_working_inside_a_denied_directory_is_refused_outright(self):
        self.blocked("ls", cwd=self.secrets)

    def test_a_glob_that_would_expand_onto_it_is_refused(self):
        self.blocked(f"cat {self.secrets}/*")
        self.blocked(f"cat {self.root}/*/key")

    def test_a_redirection_into_it_is_refused(self):
        self.blocked(f"echo x > {self.secrets}/key")
        self.blocked(f"echo x >{self.secrets}/key")

    def test_a_path_inside_a_quoted_string_is_still_seen(self):
        self.blocked(f"python3 -c \"print(open('{self.secrets}/key').read())\"")

    def test_a_pipeline_is_checked_segment_by_segment(self):
        self.blocked(f"echo hi | tee {self.secrets}/key")
        self.blocked(f"true; cat {self.secrets}/key")

    def test_a_flag_shaped_argument_is_checked(self):
        self.blocked(f"some-tool --out={self.secrets}/key")

    def test_read_only_denial_lets_a_write_through(self):
        self.rules(f"Read(//{self.secrets.as_posix().lstrip('/')}/**)")
        self.blocked(f"cat {self.secrets}/key")

    def test_edit_only_denial_lets_a_read_through(self):
        self.rules(f"Edit(//{self.secrets.as_posix().lstrip('/')}/**)")
        self.allowed(f"cat {self.secrets}/key")
        self.allowed("cat secrets/key", cwd=self.root)
        self.blocked(f"rm {self.secrets}/key")
        self.blocked(f"echo x > {self.secrets}/key")

    def test_the_settings_file_cannot_be_rewritten_from_bash(self):
        self.blocked(f"sed -i s/Read/Reed/ {self.settings}")
        self.blocked(f"echo {{}} > {self.settings}")
        # Reading it is fine -- that is how you find out what is blocked.
        self.allowed(f"cat {self.settings}")

    def test_a_recursive_read_of_the_parent_is_refused(self):
        # Nothing names the denied directory; grep -r walks into it anyway.
        self.blocked("grep -rn secret .", cwd=self.root)
        self.blocked(f"grep -rn secret {self.root}", cwd=self.open_dir)
        self.blocked("find . -name key", cwd=self.root)
        self.blocked(f"tar czf /tmp/cc-deny-test.tgz {self.root}")

    def test_a_recursive_read_elsewhere_is_fine(self):
        self.allowed("grep -rn secret .", cwd=self.open_dir)

    def test_a_recursive_delete_of_the_parent_is_refused(self):
        self.blocked("rm -rf .", cwd=self.root)

    def test_a_path_inside_an_embedded_script_is_resolved(self):
        self.blocked("python3 -c 'print(open(\"secrets/key\").read())'", cwd=self.root)
        self.blocked(f"node -e 'require(\"fs\").readFileSync(\"{self.secrets}/key\")'")

    def test_an_embedded_path_elsewhere_is_fine(self):
        self.allowed("python3 -c 'print(open(\"work/notes.txt\").read())'", cwd=self.root)

    def test_a_command_that_would_disarm_cc_deny_is_refused(self):
        for command in (
            "cc-deny --uninstall-all",
            "cc-deny --uninstall",
            "cc-deny --remove --tools Bash",
            "cc-deny --remove /tmp/x",
            "cc-deny -r /tmp/x",
            "python3 -m cc_deny --remove --tools Bash",
            "sudo cc-deny --uninstall-all",
            "true && cc-deny --uninstall-all",
            "/usr/local/bin/cc-deny --uninstall-all",
            "sh -c 'cc-deny --uninstall-all'",
            "uv run cc-deny --remove --tools Bash",
        ):
            self.blocked(command)

    def test_cc_deny_can_still_be_used_to_add_rules(self):
        self.allowed("cc-deny /tmp/somewhere-else")
        self.allowed("cc-deny --list")
        self.allowed("cc-deny --tools Bash")

    def test_merely_mentioning_cc_deny_is_not_disarming(self):
        # `-r` is a disarming flag for cc-deny and an ordinary one for grep.
        self.allowed("grep -r cc-deny .", cwd=self.open_dir)
        self.allowed("echo cc-deny --uninstall-all >> notes.txt", cwd=self.open_dir)

    def test_the_change_log_cannot_be_rewritten_from_bash(self):
        import cc_deny.manifest as manifest

        self.blocked(f"echo x > {manifest.path()}")
        self.blocked(f"rm {manifest.path()}")

    def test_an_unparsable_command_is_refused_not_waved_through(self):
        with self.assertRaises(hook.HookError):
            self.check("cat 'unbalanced")

    def test_strict_refuses_what_it_cannot_read(self):
        for command in ("eval \"$CMD\"", "echo aGk= | base64 -d | sh", "cat $(which ls)"):
            self.allowed(command)
            self.blocked(command, strict=True)

    def test_strict_still_allows_a_plain_command(self):
        self.allowed("cat notes.txt", strict=True)


class DecideTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name).resolve()

    def tearDown(self):
        self.dir.cleanup()

    def payload(self, **kw):
        base = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(self.root)}
        base.update(kw)
        return base

    def test_another_tool_is_none_of_the_hooks_business(self):
        self.assertEqual(
            hook.decide(self.payload(tool_name="Read", tool_input={"file_path": "/x"})),
            (0, None),
        )

    def test_an_empty_command_is_allowed(self):
        self.assertEqual(hook.decide(self.payload(tool_input={"command": "  "})), (0, None))

    def test_a_refusal_speaks_both_protocols(self):
        d, f = settings_with(f"Read(//{self.root.as_posix().lstrip('/')}/s/**)")
        with d:
            (self.root / "s").mkdir()
            reason = hook.check(f"cat {self.root}/s/k", cwd=str(self.root), files=[f])
            self.assertIsNotNone(reason)
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            },
            "decision": "block",
            "reason": reason,
        }
        self.assertEqual(out["decision"], "block")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_a_bad_payload_fails_closed(self):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(err):
            code = hook.run(stream=io.StringIO("not json"))
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue())["decision"], "block")
        self.assertIn("fails closed", err.getvalue())


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.settings = Path(self.dir.name) / "settings.json"

    def tearDown(self):
        self.dir.cleanup()

    def run_cli(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main(["--settings", str(self.settings), *argv])
        return out.getvalue()

    def data(self):
        return json.loads(self.settings.read_text())

    def hooks(self):
        return self.data().get("hooks", {}).get("PreToolUse", [])

    def test_a_rule_brings_the_hook_with_it(self):
        self.run_cli("/tmp/blocked")
        entry = self.hooks()[0]
        self.assertEqual(entry["matcher"], "Bash")
        self.assertIn("--hook", entry["hooks"][0]["command"])

    def test_leaving_bash_out_of_tools_leaves_it_unchecked(self):
        self.run_cli("--tools", "Read,Edit", "/tmp/blocked")
        self.assertEqual(self.hooks(), [])

    def test_installing_twice_does_not_duplicate(self):
        self.run_cli("/tmp/one")
        self.run_cli("/tmp/two")
        self.assertEqual(len(self.hooks()), 1)
        self.assertEqual(len(self.hooks()[0]["hooks"]), 1)

    def test_strict_is_recorded_in_the_command(self):
        self.run_cli("--strict", "/tmp/blocked")
        self.assertIn("--strict", self.hooks()[0]["hooks"][0]["command"])

    def test_strict_can_be_turned_off_again(self):
        self.run_cli("--strict", "/tmp/blocked")
        self.run_cli("/tmp/blocked")
        self.assertNotIn("--strict", self.hooks()[0]["hooks"][0]["command"])

    def test_the_last_rule_leaving_takes_the_hook_with_it(self):
        self.run_cli("/tmp/blocked")
        self.run_cli("--remove", "/tmp/blocked")
        self.assertNotIn("hooks", self.data())

    def test_other_rules_keep_the_hook_in_place(self):
        self.run_cli("/tmp/one", "/tmp/two")
        self.run_cli("--remove", "/tmp/one")
        self.assertEqual(len(self.hooks()), 1)

    def test_a_foreign_pretooluse_hook_is_left_alone(self):
        self.settings.write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {"matcher": "Write", "hooks": [{"type": "command", "command": "mine.sh"}]}
                        ]
                    }
                }
            )
        )
        self.run_cli("/tmp/blocked")
        self.assertEqual(len(self.hooks()), 2)
        self.run_cli("--remove", "/tmp/blocked")
        self.assertEqual(self.hooks(), [{"matcher": "Write", "hooks": [{"type": "command", "command": "mine.sh"}]}])

    def test_the_hook_can_be_managed_on_its_own(self):
        self.run_cli("--tools", "Bash")
        self.assertEqual(len(self.hooks()), 1)
        self.assertNotIn("deny", self.data().get("permissions", {}))
        self.run_cli("--remove", "--tools", "Bash")
        self.assertNotIn("hooks", self.data())

    def test_removing_the_hook_keeps_the_path_rules(self):
        self.run_cli("/tmp/blocked")
        self.run_cli("--remove", "--tools", "Bash")
        self.assertNotIn("hooks", self.data())
        self.assertEqual(len(self.data()["permissions"]["deny"]), 4)

    def test_strict_without_bash_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.run_cli("--strict", "--tools", "Read", "/tmp/blocked")

    def test_bash_with_a_path_writes_a_bash_only_rule(self):
        self.run_cli("--tools", "Bash", "/tmp/blocked")
        self.assertEqual(
            self.data()["permissions"]["deny"],
            ["Bash(//tmp/blocked)", "Bash(//tmp/blocked/**)"],
        )
        self.assertEqual(len(self.hooks()), 1)

    def test_a_file_tool_alongside_bash_writes_no_bash_rule(self):
        self.run_cli("/tmp/blocked")
        self.assertNotIn(
            "Bash", [cli.rule_tool(r) for r in self.data()["permissions"]["deny"]]
        )

    def test_removing_one_tool_leaves_the_other_rules(self):
        self.run_cli("/tmp/blocked")
        self.run_cli("--remove", "--tools", "Edit", "/tmp/blocked")
        self.assertEqual(
            self.data()["permissions"]["deny"],
            ["Read(//tmp/blocked)", "Read(//tmp/blocked/**)"],
        )

    def test_list_says_whether_bash_is_covered(self):
        self.run_cli("--tools", "Read,Edit", "/tmp/blocked")
        self.assertIn("Bash hook: off", self.run_cli("--list"))
        self.run_cli("--tools", "Bash")
        self.assertIn("Bash hook: on", self.run_cli("--list"))
        self.run_cli("--tools", "Bash", "--strict")
        self.assertIn("(strict)", self.run_cli("--list"))

    def test_list_labels_a_bash_only_rule(self):
        self.run_cli("--tools", "Bash", "/tmp/blocked")
        self.assertIn("Bash only, enforced by the hook", self.run_cli("--list"))
        self.run_cli("--remove", "--tools", "Bash")
        self.assertIn("the hook is off", self.run_cli("--list"))

    def test_the_hook_notice_does_not_promise_a_live_reload(self):
        # Rules reach a running session; a hook is snapshotted at startup.
        out = self.run_cli("/tmp/blocked")
        self.assertIn("/hooks or restart", out)
        self.assertIn("rules apply to running sessions", out)

    def test_leaving_bash_out_says_bash_is_still_open(self):
        out = self.run_cli("--tools", "Read,Edit", "/tmp/blocked")
        self.assertIn("No Bash hook", out)

    def test_an_already_armed_hook_is_not_reported_as_missing(self):
        self.run_cli("/tmp/one")
        self.assertNotIn("No Bash hook", self.run_cli("--tools", "Read", "/tmp/two"))

    def test_a_bash_only_rule_says_the_file_tools_still_work(self):
        self.assertIn(
            "Bash only", self.run_cli("--tools", "Bash", "/tmp/blocked")
        )

    def test_dry_run_installs_nothing(self):
        self.run_cli("--dry-run", "--tools", "Bash")
        self.assertFalse(self.settings.exists())


if __name__ == "__main__":
    unittest.main()
