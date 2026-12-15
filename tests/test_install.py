import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lootlib import __version__
from tests import FIXTURES, ROOT

COMMANDS = ("loot-init", "loot-import", "loot-find", "loot-chat", "loot-note")


class Install(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.project = self.home / "my project"
        self.project.mkdir()
        self.skills = self.project / ".agents/skills"
        self.shared = self.project / ".claude/skills/loot"

    def install(self, target="--codex", *, globally=False, conflict=None):
        scope = ["--global"] if globally else ["--project", str(self.project)]
        result = subprocess.run([ROOT / "install.sh", target, *scope], cwd=self.home,
                                env={**os.environ, "HOME": str(self.home)}, text=True, capture_output=True)
        if conflict is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(str(conflict), result.stderr)
        return result.stdout

    def test_both_scopes_expose_one_copy_and_five_explicit_skills(self):
        for root in (self.home, self.project):
            with self.subTest(root=root):
                self.assertIn("$loot-init demo", self.install(globally=root == self.home))
                skills = root / ".agents/skills"
                shared = root / ".claude/skills/loot"
                self.assertTrue((skills / "loot").is_symlink())
                self.assertTrue((skills / "loot").samefile(shared))
                self.assertTrue((skills / "loot/SKILL.md").is_file())
                self.assertFalse((shared / "agents/openai.yaml").exists())
                for name in COMMANDS:
                    command = skills / name
                    text = (command / "SKILL.md").read_text()
                    self.assertIn(f"name: {name}\n", text)
                    self.assertIn(f"${name}", text)
                    self.assertNotIn("$ARGUMENTS", text)
                    self.assertNotIn("{{LOOT}}", text)
                    self.assertIn("allow_implicit_invocation: false", (command / "agents/openai.yaml").read_text())
                    calls = re.findall(r"`(uv run [^`]+)`", text)
                    self.assertTrue(calls, name)
                    for call in calls:
                        argv = shlex.split(call)
                        self.assertEqual(Path(argv[argv.index("--script") + 1]), shared / "scripts/loot.py")
                result = subprocess.check_output([sys.executable, skills / "loot/scripts/loot.py", "-V"],
                                                 cwd=self.project, text=True)
                self.assertEqual(result.strip(), f"Trove {__version__}")

    def test_generated_commands_work_without_access_to_the_uv_cache(self):
        self.install()
        blocked = self.home / "blocked"
        blocked.touch()
        env = {**os.environ, "UV_CACHE_DIR": str(blocked), "UV_OFFLINE": "1"}
        env.pop("UV_NO_CACHE", None)
        env.pop("LOOT_ENGAGEMENT", None)

        def run(name, verb, *args):
            text = (self.skills / name / "SKILL.md").read_text()
            prefix = re.search(r"`(uv run [^`]+? " + verb + r")\b", text)
            self.assertIsNotNone(prefix, name)
            result = subprocess.run([*shlex.split(prefix[1]), *args], cwd=self.project, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        run("loot-init", "init", "demo")
        report = run("loot-import", "import", FIXTURES / "freeform/engagement-note.md", "--no-ai")
        self.assertIn("Pending AI extraction (1)", report)
        run("loot-note", "note", "check the notes", "--tag", "review")
        self.assertIn("check the notes", run("loot-find", "find", "--where", "tags=review"))
        self.assertIn("note:", run("loot-chat", "find", "--type", "note"))

    def test_existing_absolute_link_and_all_three_installs_survive_updates(self):
        self.install("--claude")
        self.skills.mkdir(parents=True)
        link = self.skills / "loot"
        link.symlink_to(self.shared)
        self.install()
        self.install("--opencode")
        self.install("--claude")
        self.install()
        self.assertEqual(link.readlink(), self.shared)
        for name in COMMANDS:
            self.assertIn("$ARGUMENTS", (self.project / f".opencode/commands/{name}.md").read_text())
            self.assertIn("$ARGUMENTS", (self.shared.parent / name / "SKILL.md").read_text())
            self.assertNotIn("$ARGUMENTS", (self.skills / name / "SKILL.md").read_text())

    def test_conflicting_shortcut_leaves_previous_install_untouched(self):
        self.install("--opencode")
        saved = self.shared / "SKILL.md"
        saved.write_text(saved.read_text() + "\nlocal change\n")
        taken = self.skills / "loot-note"
        taken.mkdir(parents=True)
        (taken / "SKILL.md").write_text("another skill")
        self.install(conflict=taken)
        self.assertIn("local change", saved.read_text())
        self.assertEqual((taken / "SKILL.md").read_text(), "another skill")
        self.assertFalse((self.skills / "loot").is_symlink())
        self.assertFalse((self.skills / "loot-chat").exists())

    def test_refuses_foreign_directory_or_dangling_link_at_skill_name(self):
        self.skills.mkdir(parents=True)
        taken = self.skills / "loot"
        taken.mkdir()
        self.install(conflict=taken)
        taken.rmdir()
        taken.symlink_to("missing")
        self.install(conflict=taken)
        self.assertEqual(taken.readlink(), Path("missing"))
        self.assertFalse(self.shared.exists())

    def test_does_not_write_through_a_shortcut_link(self):
        self.skills.mkdir(parents=True)
        taken = self.skills / "loot-find"
        taken.symlink_to(self.home)
        self.install(conflict=taken)
        self.assertFalse((self.home / "SKILL.md").exists())

    def test_refuses_redirected_skills_directory_before_installing(self):
        self.skills.parent.mkdir()
        self.skills.symlink_to(self.home)
        self.install(conflict=self.skills)
        self.assertFalse(self.shared.exists())

    def test_project_install_cannot_update_a_global_copy_through_a_link(self):
        self.install("--claude", globally=True)
        (self.project / ".claude").symlink_to(self.home / ".claude")
        self.install(conflict=self.project / ".claude")
        self.assertFalse(self.skills.exists())

    def test_reinstall_checks_policy_path_before_replacing_the_shared_skill(self):
        self.install()
        saved = self.shared / "SKILL.md"
        saved.write_text(saved.read_text() + "\nlocal change\n")
        policy = self.skills / "loot-note/agents/openai.yaml"
        policy.unlink()
        policy.mkdir()
        self.install(conflict=policy)
        self.assertIn("local change", saved.read_text())

    def test_unrelated_shared_skill_is_preserved(self):
        self.shared.mkdir(parents=True)
        original = self.shared / "SKILL.md"
        original.write_text("---\nname: loot\n---\nAn unrelated skill.\n")
        self.install(conflict=self.shared)
        self.assertIn("unrelated", original.read_text())
