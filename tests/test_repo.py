import glob
import os
import re
import unittest

from tests.common import load_yaml, path, read


class Repo(unittest.TestCase):
    def test_every_adr_is_linked_from_the_readme(self):
        readme = read("README.md")
        adrs = sorted(os.path.basename(f) for f in glob.glob(path("docs", "decisions", "*.md")))
        self.assertEqual(len(adrs), 3)
        for adr in adrs:
            self.assertIn("docs/decisions/" + adr, readme)

    def test_readme_links_resolve(self):
        for target in re.findall(r"\]\(((?!http|#)[^)]+)\)", read("README.md")):
            self.assertTrue(os.path.exists(path(target)), target)

    def test_readme_rules_are_not_stale(self):
        readme = read("README.md")
        self.assertIn("SCAN_CUTOFF", readme)
        self.assertIn("SCAN_CUTOFF", read(".github", "workflows", "supply-chain.yml"))
        self.assertIn("scripts/verify.sh", read("docs", "verify.md"))

    def test_dependabot_covers_actions_and_the_base_image(self):
        updates = load_yaml(".github", "dependabot.yml")["updates"]
        self.assertEqual(sorted(u["package-ecosystem"] for u in updates), ["docker", "github-actions"])
        self.assertTrue(all(u["directory"] in ("/", "/app") for u in updates))

    def test_scan_exceptions_start_empty(self):
        self.assertEqual(load_yaml(".grype.yaml"), {"ignore": []})

    def test_image_takes_published_os_fixes_and_leaves_no_apt_cache(self):
        dockerfile = read("app", "Dockerfile")
        self.assertRegex(dockerfile, r"apt-get update\s*\\\s*&& apt-get upgrade -y")
        self.assertIn("rm -rf /var/lib/apt/lists/*", dockerfile)

    def test_dockerfile_does_not_run_as_root_or_float_on_latest(self):
        dockerfile = read("app", "Dockerfile")
        self.assertRegex(dockerfile, r"(?m)^USER 10001$")
        self.assertNotIn(":latest", dockerfile)


if __name__ == "__main__":
    unittest.main()
