"""Regression checks for OpenCode permission rule ordering."""
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
AGENT_DIR = ROOT / ".opencode" / "agents"
AGENTS = (
    "ctf-commander.md", "ctf-web.md", "ctf-crypto.md",
    "ctf-pwn.md", "ctf-reverse.md", "ctf-misc.md", "ctf-verifier.md",
)


class AgentPolicyTests(unittest.TestCase):
    def test_global_hard_denies_follow_broad_allows(self):
        config = json.loads((ROOT / "opencode.json").read_text(encoding="utf-8"))
        rules = config["permissions"]

        def last_index(action, resource, effect):
            matches = [i for i, rule in enumerate(rules)
                       if rule["action"] == action
                       and rule["resource"] == resource
                       and rule["effect"] == effect]
            return matches[-1] if matches else -1

        self.assertLess(last_index("shell", "*", "allow"),
                        last_index("shell", "rm *", "deny"))
        self.assertLess(last_index("read", "*", "allow"),
                        last_index("read", "**/.cf_token.json", "deny"))
        self.assertLess(last_index("edit", "*", "allow"),
                        last_index("edit", "**/.opencode/**", "deny"))

    def test_every_agent_has_final_hard_denies(self):
        for filename in AGENTS:
            with self.subTest(agent=filename):
                source = (AGENT_DIR / filename).read_text(encoding="utf-8")
                frontmatter = source.split("---", 2)[1]
                self.assertIn('resource: "rm *"\n    effect: deny', frontmatter)
                self.assertIn('action: websearch\n    resource: "*"\n    effect: deny', frontmatter)
                self.assertIn('action: webfetch\n    resource: "*"\n    effect: deny', frontmatter)
                self.assertIn('action: external_directory\n    resource: "*"\n    effect: deny', frontmatter)
                self.assertGreater(frontmatter.rfind('effect: deny'),
                                   frontmatter.rfind('effect: allow'))


if __name__ == "__main__":
    unittest.main()
