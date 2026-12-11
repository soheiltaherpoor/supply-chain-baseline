import json
import os
import tempfile
import unittest

from tools import sbomcheck


def bom(*components, **extra):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}
    doc.update(extra)
    return doc


def lib(name="requests", **extra):
    c = {"type": "library", "name": name, "version": "1.0", "purl": "pkg:pypi/%s@1.0" % name}
    c.update(extra)
    return c


class Check(unittest.TestCase):
    def test_a_good_bom_passes(self):
        self.assertEqual(sbomcheck.check(bom(lib("a"), lib("b")), min_components=2), [])

    def test_not_cyclonedx(self):
        self.assertEqual(sbomcheck.check({"spdxVersion": "SPDX-2.3"}), ["not a CycloneDX document"])
        self.assertEqual(sbomcheck.check([]), ["not a CycloneDX document"])

    def test_empty_bom_is_below_the_minimum(self):
        self.assertIn("0 components, expected at least 5", sbomcheck.check(bom(), min_components=5))

    def test_missing_spec_version(self):
        self.assertIn("specVersion is missing", sbomcheck.check(bom(lib(), specVersion="")))

    def test_component_without_version_or_purl(self):
        problems = sbomcheck.check(bom({"type": "library", "name": "ghost"}))
        self.assertIn("ghost has no version", problems)
        self.assertIn("ghost has no purl", problems)

    def test_files_and_the_os_need_no_purl(self):
        self.assertEqual(sbomcheck.check(bom({"type": "file", "name": "/etc/x"}, {"type": "operating-system", "name": "debian"})), [])

    def test_unnamed_component(self):
        self.assertIn("a component has no name", sbomcheck.check(bom({"type": "file"})))

    def test_denied_licence_by_id_name_and_expression(self):
        deny = ["AGPL-3.0-only"]
        by_id = lib(licenses=[{"license": {"id": "AGPL-3.0-only"}}])
        by_name = lib(licenses=[{"license": {"name": "agpl-3.0-only"}}])
        by_expr = lib(licenses=[{"expression": "(MIT OR AGPL-3.0-only)"}])
        for component in (by_id, by_name, by_expr):
            self.assertEqual(sbomcheck.check(bom(component), deny=deny), ["requests uses denied licence agpl-3.0-only"])

    def test_allowed_licence_and_no_licence_pass(self):
        self.assertEqual(sbomcheck.check(bom(lib(licenses=[{"license": {"id": "MIT"}}]), lib("b")), deny=["AGPL-3.0-only"]), [])


class Cli(unittest.TestCase):
    def run_cli(self, content, *args):
        with tempfile.TemporaryDirectory() as tmp:
            file = os.path.join(tmp, "sbom.json")
            with open(file, "w", encoding="utf-8") as handle:
                handle.write(content)
            return sbomcheck.main([file, *args])

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(json.dumps(bom(lib()))), 0)
        self.assertEqual(self.run_cli(json.dumps(bom()), "--min-components", "0"), 0)
        self.assertEqual(self.run_cli(json.dumps(bom())), 1)
        self.assertEqual(self.run_cli("not json"), 2)
        self.assertEqual(sbomcheck.main(["/nonexistent/sbom.json"]), 2)


if __name__ == "__main__":
    unittest.main()
