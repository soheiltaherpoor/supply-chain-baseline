"""The rules the pipeline must keep. Each one is a way a supply-chain control quietly stops working."""
import glob
import re
import unittest

from tests.common import path, pipeline, read, step_index, load_yaml

# First-party actions may float on a major version; everything else is pinned exactly or by commit.
FIRST_PARTY = ("actions/", "docker/")
EXACT = re.compile(r"^v?\d+\.\d+\.\d+$|^[0-9a-f]{40}$")


def workflows():
    """File name -> parsed workflow, for every workflow in the repo."""
    files = sorted(glob.glob(path(".github", "workflows", "*.yml")))
    return {f.split("/")[-1]: load_yaml(".github", "workflows", f.split("/")[-1]) for f in files}


def all_steps():
    for file, wf in workflows().items():
        for job in wf["jobs"].values():
            for step in job["steps"]:
                yield file, step


class PipelineRules(unittest.TestCase):
    def setUp(self):
        self.wf = pipeline()
        self.publish = self.wf["jobs"]["publish"]

    def test_no_expression_reaches_a_shell(self):
        for file, step in all_steps():
            self.assertNotIn("${{", step.get("run", ""), file)

    def test_third_party_actions_are_pinned_exactly(self):
        for _, step in all_steps():
            uses = step.get("uses")
            if not uses or uses.startswith("./") or uses.startswith(FIRST_PARTY):
                continue
            self.assertRegex(uses.split("@")[1], EXACT, uses)

    def test_every_job_has_a_timeout_and_a_pinned_runner(self):
        for file, wf in workflows().items():
            for name, job in wf["jobs"].items():
                self.assertIn("timeout-minutes", job, name)
                self.assertRegex(job["runs-on"], r"^ubuntu-\d\d\.\d\d$", name)

    def test_default_permissions_are_read_only(self):
        self.assertEqual(self.wf["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", self.wf["jobs"]["build-scan"])

    def test_only_publish_can_sign_push_or_attest(self):
        self.assertEqual(
            self.publish["permissions"],
            {"contents": "read", "packages": "write", "id-token": "write", "attestations": "write"},
        )
        for file, wf in workflows().items():
            for name, job in wf["jobs"].items():
                if (file, name) != ("supply-chain.yml", "publish"):
                    self.assertNotIn("id-token", job.get("permissions", {}), "%s in %s" % (name, file))

    def test_publish_never_runs_for_pull_requests_and_waits_for_the_scan(self):
        self.assertIn("pull_request", self.publish["if"])
        self.assertEqual(self.publish["needs"], "build-scan")

    def test_build_scan_never_pushes(self):
        steps = self.wf["jobs"]["build-scan"]["steps"]
        for step in steps:
            self.assertNotEqual(step.get("with", {}).get("push"), True)
            self.assertNotIn("docker/login-action", step.get("uses", ""))

    def test_scan_and_sbom_gate_come_before_signing(self):
        order = [step_index(self.publish, n) for n in ("sbomcheck", "scan-action", "cosign sign", "attest")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(len(set(order)), 4)

    def test_publish_scans_and_signs_the_pushed_digest_not_a_tag(self):
        text = str(self.publish)
        self.assertIn("steps.build.outputs.digest", text)
        for step in self.publish["steps"]:
            if "cosign sign" in step.get("run", ""):
                self.assertIn('cosign sign --yes "$IMAGE_REF"', step["run"])
                self.assertNotIn("IMAGE_NAME", step["run"])
                self.assertTrue(step["run"].rstrip().endswith("exit 1"))
                self.assertIn("@", step["env"]["IMAGE_REF"])
                self.assertIn("digest", step["env"]["IMAGE_REF"])
                self.assertNotIn("tag", step["env"]["IMAGE_REF"])
            if "scan-action" in step.get("uses", ""):
                self.assertIn("digest", step["with"]["image"])

    def test_findings_are_printed_even_when_the_scan_fails(self):
        for job in self.wf["jobs"].values():
            steps = job["steps"]
            scan = step_index(job, "scan-action")
            self.assertEqual(steps[scan]["id"], "scan")
            self.assertIn("always()", steps[scan + 1]["if"])
            self.assertIn("steps.scan.outputs.sarif", steps[scan + 1]["env"]["SARIF"])

    def test_scan_blocks_and_has_a_cutoff(self):
        for job in self.wf["jobs"].values():
            for step in job["steps"]:
                if "scan-action" in step.get("uses", ""):
                    self.assertIs(step["with"]["fail-build"], True)
                    self.assertIn("severity-cutoff", step["with"])

    def test_each_attestation_is_retried_and_the_last_attempt_fails_the_job(self):
        attests = [x for x in self.publish["steps"] if x.get("uses", "").startswith("actions/attest")]
        self.assertEqual(len(attests), 10)
        final = [x for x in attests if not x.get("continue-on-error")]
        self.assertEqual(len(final), 2)
        for step in final:
            self.assertIn("failure", step["if"])

    def test_publish_ends_by_verifying_with_the_signer_identity(self):
        last = self.publish["steps"][-1]
        self.assertIn("verify.sh", last["run"])
        self.assertTrue(last["env"]["IDENTITY"].startswith("https://github.com/"))
        self.assertIn("workflow_ref", last["env"]["IDENTITY"])

    def test_buildkit_does_not_add_a_second_unverified_set_of_attestations(self):
        build = self.publish["steps"][step_index(self.publish, "build-push-action")]
        self.assertIs(build["with"]["provenance"], False)
        self.assertIs(build["with"]["sbom"], False)


class VerifyScript(unittest.TestCase):
    def test_refuses_tags_and_wrong_argument_counts(self):
        import subprocess
        script = path("scripts", "verify.sh")
        self.assertEqual(subprocess.run(["bash", script], capture_output=True).returncode, 2)
        tagged = subprocess.run(["bash", script, "ghcr.io/o/r:latest", "id", "o"], capture_output=True)
        self.assertEqual(tagged.returncode, 2)
        self.assertIn(b"refusing a tag", tagged.stderr)

    def test_checks_issuer_and_identity_never_skips_them(self):
        text = read("scripts", "verify.sh")
        self.assertIn("--certificate-identity", text)
        self.assertIn("--certificate-oidc-issuer", text)
        self.assertNotIn("--insecure", text)
        self.assertNotIn("identity-regexp", text)

    def test_syntax(self):
        import subprocess
        self.assertEqual(subprocess.run(["bash", "-n", path("scripts", "verify.sh")]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
