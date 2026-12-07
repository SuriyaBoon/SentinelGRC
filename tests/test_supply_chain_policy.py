import re
import unittest
from pathlib import Path
try:
    import yaml
except ImportError:
    yaml = None
ROOT = Path(__file__).resolve().parents[1]
class SupplyChainPolicyTests(unittest.TestCase):
    def test_runtime_dependencies_are_hash_locked_in_build_and_ci(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        lock = (ROOT / "requirements-hashed.txt").read_text(encoding="utf-8")
        self.assertIn(
            "--only-binary :all: --require-hashes --requirement /app/requirements-hashed.txt",
            dockerfile,
        )
        self.assertEqual(
            workflow.count(
                "--only-binary :all: --require-hashes --requirement requirements-hashed.txt"
            ),
            2,
        )
        for label, text in (
            ("Dockerfile", dockerfile),
            ("ci.yml", workflow),
            (
                "Dockerfile.qualification",
                (ROOT / "Dockerfile.qualification").read_text(encoding="utf-8"),
            ),
        ):
            for line in text.splitlines():
                if "pip install" in line:
                    with self.subTest(target=label, line=line.strip()):
                        self.assertIn("--only-binary :all:", line)
        self.assertNotIn("requirements.txt", dockerfile)
        self.assertIn("--hash=sha256:", lock)
        self.assertNotRegex(lock, r"(?m)^[a-zA-Z0-9_.-]+\s*(?:>=|~=|>|<)")
    @unittest.skipUnless(yaml is not None, "requires hash-locked PyYAML")
    def test_all_ci_actions_are_immutable_and_security_assessment_is_retained(self):
        from scripts.path_policy import _allowed_output_path
        from assurance.security_assessment import _actions_are_pinned
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        pinned, evidence = _actions_are_pinned(ROOT)
        self.assertTrue(pinned, evidence)
        self.assertEqual(
            len(re.findall(r"(?m)^  security-assessment:\s*$", workflow)), 1
        )
        self.assertIn(
            "pypa/gh-action-pip-audit@1220774d901786e6f652ae159f7b6bc8fea6d266",
            workflow,
        )
        parsed_workflow = yaml.safe_load(workflow)
        assessment = parsed_workflow["jobs"]["security-assessment"]
        steps = {step["name"]: step for step in assessment["steps"]}
        checkout = steps["Checkout reviewed source"]
        dependency_setup = steps["Install assessment dependencies"]
        audit = steps["Audit hash-locked dependencies"]
        collect = steps["Collect pre-live security assessment"]
        upload = steps["Retain pre-live security assessment"]
        self.assertFalse(checkout["with"]["persist-credentials"])
        self.assertTrue(dependency_setup["continue-on-error"])
        self.assertEqual(
            audit["if"], "steps.assessment_dependencies.outcome == 'success'"
        )
        self.assertEqual(
            audit["with"]["inputs"].split(),
            ["requirements-hashed.txt", "requirements-assessment-hashed.txt"],
        )
        self.assertEqual(collect["if"], "always()")
        self.assertEqual(collect["env"]["CI_RUN_ID"], "${{ github.run_id }}")
        self.assertEqual(
            collect["env"]["DEPENDENCY_SCAN_OUTCOME"],
            "${{ steps.pip_audit.outcome || 'skipped' }}",
        )
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        self.assertEqual(
            upload["with"]["path"],
            "runtime/staging-assurance/security-assessment-evidence.json",
        )
        expected = (
            ROOT / "runtime/staging-assurance/security-assessment-evidence.json"
        ).resolve()
        self.assertEqual(
            _allowed_output_path(
                "runtime/staging-assurance/security-assessment-evidence.json",
                ROOT,
                purpose="test security assessment output",
            ),
            expected,
        )
        with self.assertRaises(ValueError):
            _allowed_output_path(
                "runtime/staging-assurance/security-assessment-evidence-copy.json",
                ROOT,
                purpose="test neighboring output rejection",
            )
    def test_ci_partitions_unit_and_postgres_integration_suites(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('Where-Object { $_.Name -notlike "test_postgres*.py" }', workflow)
        self.assertIn("python -m unittest -v @unitModules", workflow)
        self.assertIn(
            'python -m unittest discover -v -p "test_postgres*.py"',
            workflow,
        )

    def test_container_context_uses_explicit_runtime_allowlist(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        assurance = (ROOT / "Dockerfile.assurance").read_text(encoding="utf-8")
        qualification = (ROOT / "Dockerfile.qualification").read_text(encoding="utf-8")
        self.assertNotIn("COPY . .", dockerfile)
        self.assertNotRegex(dockerfile, r"(?m)^COPY\s+[^\n]*\*")
        self.assertNotRegex(dockerfile, r"(?m)^COPY\s+(?:tests?|docs|\.git|\.github)(?:/|\s)")
        for required in (
            "COPY sentinelgrc /app/sentinelgrc",
            "sentinelgrc.runtime_app:application",
            "migrations/postgresql/005_service_bus_outbox.sql",
        ):
            with self.subTest(required=required):
                self.assertIn(required, dockerfile)
        self.assertNotIn("assurance", dockerfile)
        self.assertNotIn("staging_assurance.py", dockerfile)
        self.assertNotIn("scripts/azure_staging_validator.py", dockerfile)
        self.assertNotIn("live_gate_harness.py", dockerfile)
        self.assertIn("ARG RUNTIME_IMAGE", assurance)
        self.assertIn("FROM ${RUNTIME_IMAGE}", assurance)
        self.assertIn("scripts/azure_staging_validator.py", assurance)
        self.assertIn("scripts/azure_live_gate_harness.py", assurance)
        self.assertIn("assurance/live_gate_harness.py", assurance)
        self.assertIn("COPY --chown=0:0", assurance)
        self.assertIn("chmod 0444", assurance)
        self.assertNotIn("--chown=10001:10001", assurance)
        self.assertNotIn("COPY . .", assurance)
        self.assertIn("requirements-assessment-hashed.txt", qualification)
        self.assertIn("--require-hashes", qualification)
        assessment_lock = (ROOT / "requirements-assessment-hashed.txt").read_text(encoding="utf-8")
        for pin in ("jsonschema==4.25.1", "rfc3339-validator==0.1.4"):
            with self.subTest(pin=pin):
                self.assertRegex(assessment_lock, r"(?mi)^" + re.escape(pin) + r"\b")
        self.assertNotIn("COPY . .", qualification)
        self.assertIn("USER 10001:10001", qualification)
    def test_runtime_tmpfs_is_private_and_owned_by_the_non_root_user(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "--tmpfs /app/runtime:rw,noexec,nosuid,uid=10001,gid=10001,mode=0700,size=64m",
            workflow,
        )
        self.assertNotIn("destination=/app/runtime,tmpfs-size=", workflow)
    def test_staging_image_publication_is_manual_digest_only_and_does_not_deploy(self):
        workflow = (
            ROOT / ".github" / "workflows" / "publish-staging-images.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", workflow)
        self.assertIn("github.ref == 'refs/heads/main'", workflow)
        self.assertIn("environment: staging-image-publish", workflow)
        self.assertIn(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
            workflow,
        )
        self.assertIn(
            "azure/login@7184910d9eb2b1c5e48f7073824a90609bb9b6d6",
            workflow,
        )
        self.assertIn(
            "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
            workflow,
        )
        self.assertIn(
            "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
            workflow,
        )
        self.assertNotRegex(workflow, r"(?m)^\s*uses:\s+[^\s]+@v\d+")
        self.assertEqual(workflow.count("docker buildx build --load"), 3)
        self.assertIn("--build-arg RUNTIME_IMAGE=sentinelgrc:release", workflow)
        self.assertIn("Push exact qualified layers and resolve digests", workflow)
        self.assertIn("az acr repository show", workflow)
        self.assertIn("@%s", workflow)
        self.assertNotIn("RepoDigests", workflow)
        self.assertNotIn("az containerapp", workflow)
        self.assertNotIn("az deployment", workflow)
    def test_publication_requires_unprivileged_qualification_and_exact_handoff(self):
        workflow = (
            ROOT / ".github" / "workflows" / "publish-staging-images.yml"
        ).read_text(encoding="utf-8")
        qualify = workflow.split("\n  qualify:\n", 1)[1].split(
            "\n  publish:\n", 1
        )[0]
        publish = workflow.split("\n  publish:\n", 1)[1]
        self.assertNotIn("id-token: write", qualify)
        self.assertNotIn("azure/login@", qualify)
        self.assertNotIn("az acr login", qualify)
        for gate in (
            "SENTINEL_TEST_POSTGRES_URL=postgresql://sentinel:",
            'sentinelgrc:release -m unittest -v "${runtime_test_modules[@]}"',
            "sentinelgrc-qualification:release -m unittest -v",
            "az bicep build --file /src/infra/azure/main.bicep",
            "curl --fail --silent --max-time 10 http://127.0.0.1:8080/ready",
            'test "$status" = "503"',
            "Unreachable PostgreSQL unexpectedly started",
            "Production startup unexpectedly passed",
        ):
            with self.subTest(gate=gate):
                self.assertIn(gate, qualify)
        partition = re.search(
            r"runtime_test_modules=\(\s*(.*?)\s*\)", qualify, re.DOTALL
        )
        self.assertIsNotNone(partition)
        expected_runtime_modules = (
            "tests.test_agent_keys tests.test_audit_archive tests.test_audit_delivery tests.test_audit_log tests.test_azure_iac_policy tests.test_azure_staging_validator tests.test_bridge_jml tests.test_bridge_minisoar tests.test_connectors "
            "tests.test_crypto_agility tests.test_crypto_import_isolation tests.test_deployment_contract tests.test_domain_packs tests.test_enterprise_safety tests.test_evidence_metadata tests.test_evidence_store tests.test_governance tests.test_governance_api "
            "tests.test_governance_core tests.test_governance_http tests.test_hermetic_recovery tests.test_historical_evidence_archive tests.test_human_identity tests.test_ingestion_api tests.test_job_queue tests.test_live_gate_harness tests.test_load_soak_baseline tests.test_migrate_json "
            "tests.test_migration_runner tests.test_observability tests.test_offline_evidence tests.test_oidc_auth tests.test_oidc_contract tests.test_outbox_delivery tests.test_path_policy tests.test_path_security tests.test_persistence tests.test_pipeline tests.test_pipeline_worker "
            "tests.test_postgres_integration tests.test_postgres_runtime_state tests.test_pre_live_reliability tests.test_production_contract tests.test_reporting tests.test_repository_layout tests.test_runtime_app tests.test_security_alert_contract tests.test_security_event_connector "
            "tests.test_security_pack tests.test_sentinelgrc tests.test_sonar_configuration tests.test_sonar_security_decisions tests.test_staging_assurance tests.test_staging_logwatcher tests.test_state_store tests.test_workflow"
        ).split()
        self.assertEqual(partition.group(1).split(), expected_runtime_modules)
        self.assertNotIn("find . -maxdepth 1 -type f -name 'test_*.py'", qualify)
        self.assertIn("--platform linux/amd64", qualify)
        qualification = re.search(r"sentinelgrc-qualification:release -m unittest -v \\\s*([^\n]+)", qualify)
        self.assertIsNotNone(qualification)
        all_partition_modules = partition.group(1).split() + qualification.group(1).split()
        self.assertEqual(len(all_partition_modules), len(set(all_partition_modules)))
        self.assertEqual(set(all_partition_modules), {"tests." + path.stem for path in (ROOT / "tests").glob("test_*.py")})
        self.assertNotIn("-m unittest discover", qualify)
        self.assertIn("find_spec('yaml') is None", qualify)
        self.assertIn("docker image save --output qualified-images.tar", qualify)
        self.assertIn("bundle_sha256", qualify)
        self.assertIn("needs: qualify", publish)
        self.assertIn("id-token: write", publish)
        self.assertNotIn("docker build", publish)
        self.assertIn("sha256sum --check", publish)
        self.assertIn("needs.qualify.outputs.runtime_image_id", publish)
        self.assertIn("needs.qualify.outputs.assurance_image_id", publish)
        self.assertLess(
            publish.index("Verify qualification handoff and load exact layers"),
            publish.index("Azure login with repository OIDC"),
        )
    def test_registry_digest_evidence_uses_one_run_bound_tag(self):
        workflow = (
            ROOT / ".github" / "workflows" / "publish-staging-images.yml"
        ).read_text(encoding="utf-8")
        publish = workflow.split("\n  publish:\n", 1)[1]
        self.assertIn(
            'release_tag="run-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${GITHUB_SHA}"',
            publish,
        )
        self.assertGreaterEqual(publish.count(":$release_tag"), 6)
        self.assertNotIn("sentinelgrc:${GITHUB_SHA}", publish)
        self.assertNotIn("sentinelgrc-assurance:${GITHUB_SHA}", publish)
        self.assertIn("github_run_id=%s", publish)
        self.assertIn("github_run_attempt=%s", publish)
        self.assertIn("release_tag=%s", publish)
if __name__ == "__main__":
    unittest.main()
