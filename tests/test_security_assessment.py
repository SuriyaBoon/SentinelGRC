import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from scripts.collect_security_assessment import OUTPUT_PATH, main
from assurance.security_assessment import (
    LIVE_CONTROLS,
    _canonical,
    _actions_are_pinned,
    _boundary_tests_exist,
    _container_file_passes,
    _containers_are_pinned_non_root,
    _copy_spec,
    _dependency_lock_is_hashed,
    _docker_instruction_fragment,
    _docker_instructions,
    _docker_physical_lines,
    _extract_builder_flags,
    _security_decisions_are_bounded,
    _secret_scan,
    build_ci_scan_receipt,
    collect_security_assessment,
    decode_tool_report,
    validate_security_assessment,
    workflow_action_references,
)
SOURCE_SHA = "d" * 40
ASSESSMENT_DATE = "2026-08-13"
REPORT = b"No known vulnerabilities found"
BUILDKIT_FIXTURE_PATH = (
    Path(__file__).resolve().parents[1] / "fixtures" / "buildkit_parser_cases.json"
)
ASSESSMENT_YAML_AVAILABLE = importlib.util.find_spec("yaml") is not None
class SecurityAssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.buildkit_fixture = json.loads(
            BUILDKIT_FIXTURE_PATH.read_text(encoding="utf-8")
        )

    @staticmethod
    def _rehash(envelope):
        canonical = _canonical(envelope["document"])
        envelope["document_sha256"] = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    def test_current_repository_passes_offline_without_live_credit(self):
        root = Path(__file__).resolve().parents[1]
        envelope = collect_security_assessment(root, SOURCE_SHA, ASSESSMENT_DATE, "success", REPORT)
        document = validate_security_assessment(
            envelope, root, "success", REPORT,
            trusted_source_commit=SOURCE_SHA,
            trusted_assessed_on=ASSESSMENT_DATE,
        )["document"]
        self.assertEqual(document["assessment_decision"], "PASS_OFFLINE" if ASSESSMENT_YAML_AVAILABLE else "NO_GO")
        self.assertEqual(not document["findings"], ASSESSMENT_YAML_AVAILABLE)
        self.assertEqual(
            document["live_controls"],
            [{"control": control, "status": "NOT_TESTED_LIVE"} for control in LIVE_CONTROLS],
        )
        self.assertFalse(document["claim_boundary"]["current_live_gate_credit"])
        self.assertEqual(
            document["claim_boundary"]["production_decision"],
            "NO_GO_PENDING_LIVE_EVIDENCE",
        )

    def test_missing_or_failed_dependency_scan_fails_closed(self):
        root = Path(__file__).resolve().parents[1]
        for outcome, report in (("skipped", None), ("cancelled", None), ("failure", None)):
            with self.subTest(outcome=outcome):
                envelope = collect_security_assessment(root, SOURCE_SHA, ASSESSMENT_DATE, outcome, report)
                document = validate_security_assessment(
                    envelope, root, outcome, report,
                    trusted_source_commit=SOURCE_SHA,
                    trusted_assessed_on=ASSESSMENT_DATE,
                )["document"]
                self.assertEqual(document["assessment_decision"], "NO_GO")
                self.assertIn(
                    "SEC-VULN-001",
                    [finding["control_id"] for finding in document["findings"]],
                )

    def test_completed_dependency_scan_requires_nonempty_report(self):
        root = Path(__file__).resolve().parents[1]
        for report in (None, b""):
            with self.subTest(report=report):
                with self.assertRaisesRegex(ValueError, "requires a report"):
                    collect_security_assessment(
                        root, SOURCE_SHA, ASSESSMENT_DATE, "success", report
                    )
        failure = collect_security_assessment(
            root, SOURCE_SHA, ASSESSMENT_DATE, "failure", b""
        )
        self.assertEqual(failure["document"]["controls"][-1]["status"], "FAIL")
        self.assertTrue(failure["document"]["controls"][-1]["evidence"].endswith("=none"))
        for outcome in ("skipped", "cancelled"):
            with self.subTest(outcome=outcome):
                with self.assertRaisesRegex(ValueError, "must not carry"):
                    collect_security_assessment(
                        root, SOURCE_SHA, ASSESSMENT_DATE, outcome, REPORT
                    )
        with self.assertRaises(ValueError):
            decode_tool_report("")
        with self.assertRaisesRegex(ValueError, "base64"):
            decode_tool_report("not base64!")

    @unittest.skipUnless(ASSESSMENT_YAML_AVAILABLE, "requires hash-locked PyYAML")
    def test_workflow_action_forms_are_complete_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            pinned = "a" * 40
            (workflows / "unsafe.yml").write_text(
                f"steps:\n  - uses: owner/action@{pinned}\n"
                f"  - {{ name: flow, uses: owner/other/subdir@{pinned} }}\n"
                f"  - uses: >-\n      owner/folded@{pinned}\n",
                encoding="utf-8",
            )
            passed, evidence = _actions_are_pinned(root)
            self.assertTrue(passed, evidence)
            (workflows / "unsafe.yml").write_text(
                "steps:\n  - { uses: owner/action@main }\n"
                "  - uses: ./.github/actions/local\n"
                "  - uses: docker://example/image:latest\n",
                encoding="utf-8",
            )
            passed, evidence = _actions_are_pinned(root)
            self.assertFalse(passed)
            self.assertIn("3 mutable", evidence)
            self.assertIn("0 unparsed", evidence)
            (workflows / "unsafe.yml").write_text(
                "steps:\n  - uses:\n", encoding="utf-8"
            )
            passed, evidence = _actions_are_pinned(root)
        self.assertFalse(passed)
        self.assertIn("1 unparsed", evidence)

    @unittest.skipUnless(ASSESSMENT_YAML_AVAILABLE, "requires hash-locked PyYAML")
    def test_multiline_action_scalar_is_parsed_as_its_value(self):
        pinned = "a" * 40
        references, unparsed = workflow_action_references(
            f"steps:\n  - uses: >-\n      github/codeql-action/init@{pinned}\n"
        )
        self.assertEqual(references, [f"github/codeql-action/init@{pinned}"])
        self.assertEqual(unparsed, 0)

    @unittest.skipUnless(ASSESSMENT_YAML_AVAILABLE, "requires hash-locked PyYAML")
    def test_escaped_yaml_mapping_keys_are_decoded_structurally(self):
        pinned = "a" * 40
        slash = chr(92)
        escaped_forms = (
            f'"{slash}u0075ses": attacker/action@main',
            f'"u{slash}x73es": attacker/action@main',
            f'"u{slash}U00000073es": attacker/action@main',
        )
        for escaped_key in escaped_forms:
            with self.subTest(escaped_key=escaped_key):
                references, unparsed = workflow_action_references(
                    f"steps:\n  - uses: owner/action@{pinned}\n  - {{{escaped_key}}}\n"
                )
                self.assertEqual(
                    references,
                    [f"owner/action@{pinned}", "attacker/action@main"],
                )
                self.assertEqual(unparsed, 0)
        safe_content = (
            f'steps:\n  - uses: owner/action@{pinned}\n'
            f'  - run: |\n      echo "C:{slash}{slash}temp": safe\n'
            f'  - {{"unrelated{slash}u002dkey": value}}\n'
        )
        references, unparsed = workflow_action_references(safe_content)
        self.assertEqual(references, [f"owner/action@{pinned}"])
        self.assertEqual(unparsed, 0)

    @unittest.skipUnless(ASSESSMENT_YAML_AVAILABLE, "requires hash-locked PyYAML")
    def test_structural_parser_covers_compact_and_ambiguous_yaml(self):
        pinned = "a" * 40
        compact = (
            "steps: [uses: attacker/action@main, "
            f"{{uses: owner/action@{pinned}}}]\n"
        )
        references, unparsed = workflow_action_references(compact)
        self.assertEqual(
            references,
            ["attacker/action@main", f"owner/action@{pinned}"],
        )
        self.assertEqual(unparsed, 0)
        invalid = (
            "steps: [uses: [owner/action@main]]\n",
            "steps: [{uses: owner/action@main, uses: duplicate/action@main}]\n",
            "steps: [uses: owner/action@main\n",
            "---\nsteps: []\n---\nsteps: []\n",
        )
        for workflow in invalid:
            with self.subTest(workflow=workflow):
                references, unparsed = workflow_action_references(workflow)
                self.assertEqual(references, [])
                self.assertEqual(unparsed, 1)

    def test_each_requirement_must_have_its_own_hash(self):
        digest = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "requirements-hashed.txt").write_text(
                f"first==1.0 --hash=sha256:{digest}\nsecond==2.0\n",
                encoding="utf-8",
            )
            (root / "requirements-assessment-hashed.txt").write_text(
                f"parser==1.0 --hash=sha256:{digest}\n",
                encoding="utf-8",
            )
            passed, evidence = _dependency_lock_is_hashed(root)
        self.assertFalse(passed)
        self.assertIn("1 requirements without complete hash coverage", evidence)

    def test_missing_container_files_and_empty_decisions_fail_as_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            container_passed, container_evidence = _containers_are_pinned_non_root(root)
            config = root / "config"
            config.mkdir()
            (config / "sonar-security-decisions.json").write_text(
                json.dumps({
                    "expires_on": "2026-11-08",
                    "production_verdict": "NO_GO_PENDING_LIVE_EVIDENCE",
                    "decisions": [],
                }),
                encoding="utf-8",
            )
            decision_passed, decision_evidence = _security_decisions_are_bounded(
                root, ASSESSMENT_DATE
            )
        self.assertFalse(container_passed)
        self.assertIn("missing or unreadable", container_evidence)
        self.assertFalse(decision_passed)
        self.assertIn("earliest expiry absent", decision_evidence)

    def test_current_repository_decisions_are_valid_on_current_utc_date(self):
        root = Path(__file__).resolve().parents[1]
        current_date = datetime.now(timezone.utc).date().isoformat()
        passed, evidence = _security_decisions_are_bounded(root, current_date)
        self.assertTrue(passed, evidence)

    def test_non_mapping_security_decision_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config"
            config.mkdir()
            (config / "sonar-security-decisions.json").write_text(
                json.dumps({
                    "expires_on": "2026-11-08",
                    "production_verdict": "NO_GO_PENDING_LIVE_EVIDENCE",
                    "decisions": ["not-a-mapping"],
                }),
                encoding="utf-8",
            )
            passed, evidence = _security_decisions_are_bounded(
                root, ASSESSMENT_DATE
            )
        self.assertFalse(passed)
        self.assertEqual(evidence, "security decision registry invalid")

    def test_container_policy_uses_effective_user_and_copy_directives(self):
        digest = "a" * 64
        base = f"FROM python@sha256:{digest}\n"
        valid = base + "COPY app.py /app/app.py\nUSER 10001:10001\n"
        misleading_user = (
            base
            + "# USER 10001:10001\n"
            + "RUN echo USER 10001:10001\nUSER root\n"
        )
        broad_copy = (
            base
            + "COPY --chown=0:0 ./ /app\nUSER 10001:10001\n"
        )
        self.assertTrue(_container_file_passes(valid))
        self.assertFalse(
            _container_file_passes(misleading_user)
        )
        self.assertFalse(
            _container_file_passes(broad_copy)
        )
        for source in ("app/..", "./subdir/../", "../app", "/app", "C:/app", "${SRC}", "$FILE"):
            with self.subTest(source=source):
                dockerfile = (
                    base
                    + f"COPY {source} /app\n"
                    + "USER 10001:10001\n"
                )
                self.assertFalse(
                    _container_file_passes(dockerfile)
                )
        continued_with_comment = (
            base
            + "COPY app.py \\\n"
            + "  # Docker ignores this comment\n"
            + "  helper.py /app/\nUSER 10001:10001\n"
        )
        self.assertTrue(
            _container_file_passes(
                continued_with_comment
            )
        )
        backtick_escape_traversal = (
            "# escape=`\n"
            + base
            + "COPY ..\\..\\secret /app\n"
            + "USER 10001:10001\n"
        )
        self.assertFalse(
            _container_file_passes(
                backtick_escape_traversal
            )
        )
        valid_backtick_escape_path = (
            "# escape=`\n"
            + base
            + "COPY src\\app.py /app/app.py\n"
            + "USER 10001:10001\n"
        )
        self.assertTrue(
            _container_file_passes(
                valid_backtick_escape_path
            )
        )
        for malformed_directive in ("# escape=!", "# escape=`\n# escape=\\"):
            with self.subTest(malformed_directive=malformed_directive):
                self.assertFalse(
                    _container_file_passes(
                        malformed_directive
                        + "\n"
                        + base
                        + "COPY app.py /app/app.py\nUSER 10001:10001\n",
                    )
                )
        malformed_base = (
            'FROM "python@sha256:' + digest + "\nUSER 10001:10001\n"
        )
        self.assertFalse(
            _container_file_passes(malformed_base)
        )

    def test_container_policy_rejects_malformed_sha256_references(self):
        complete_digest = "a" * 64
        malformed_digests = (
            "a" * 63,
            "a" * 65,
            "g" * 64,
            complete_digest + ":latest",
        )
        for digest in malformed_digests:
            with self.subTest(digest=digest):
                external_from = (
                    f"FROM registry/image@sha256:{digest}\n"
                    "COPY app.py /app/app.py\nUSER 10001:10001\n"
                )
                external_copy = (
                    f"FROM python@sha256:{complete_digest}\n"
                    f"COPY --from=registry/image@sha256:{digest} /src /app/src\n"
                    "USER 10001:10001\n"
                )
                self.assertFalse(
                    _container_file_passes(external_from)
                )
                self.assertFalse(
                    _container_file_passes(external_copy)
                )

    def test_parser_directive_window_closes_on_comment_or_blank_line(self):
        digest = "a" * 64
        base = f"FROM python@sha256:{digest}\nUSER 10001:10001\n"
        cases = (
            "# ordinary comment\n# escape=`\n" + base,
            "\n# escape=`\n" + base,
            "# ordinary comment\n# escape=!\n" + base,
        )
        for dockerfile in cases:
            with self.subTest(dockerfile=dockerfile):
                parsed = _docker_instructions(dockerfile)
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed.escape_character, "\\")

    def test_parser_directive_is_honored_only_at_the_top(self):
        digest = "a" * 64
        parsed = _docker_instructions(
            "# escape=`\n"
            f"FROM python@sha256:{digest}\n"
            "COPY src\\app.py /app/app.py\n"
            "USER 10001:10001\n"
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.escape_character, "`")

    def test_multiple_cr_before_lf_does_not_hide_root_user(self):
        digest = "a" * 64
        dockerfile = (
            f"FROM python@sha256:{digest}\n"
            "USER 10001:10001\n"
            "RUN x \\\r\r\n"
            "USER root\n"
        )
        physical_lines = _docker_physical_lines(dockerfile)
        self.assertEqual(physical_lines[2], "RUN x \\\r")

        parsed = _docker_instructions(dockerfile)
        self.assertIsNotNone(parsed)
        self.assertEqual(
            parsed.instructions,
            (
                ("FROM", f"python@sha256:{digest}"),
                ("USER", "10001:10001"),
                ("RUN", "x \\"),
                ("USER", "root"),
            ),
        )
        self.assertFalse(_container_file_passes(dockerfile))

    def test_homoglyph_user_cannot_satisfy_non_root_container_control(self):
        digest = "a" * 64
        dockerfile = (
            f"FROM python@sha256:{digest}\n"
            "u\u017fer 10001:10001\n"
        )
        self.assertIsNone(_docker_instructions(dockerfile))
        self.assertFalse(_container_file_passes(dockerfile))

    def test_single_quoted_backslash_matches_pinned_builder_flag_scanner(self):
        flags, remaining = _extract_builder_flags(
            r"--chown='foo\bar' app.py /app/", "\\"
        )
        self.assertEqual(flags, ("--chown=foobar",))
        self.assertEqual(remaining, "app.py /app/")

    def test_pinned_buildkit_instruction_fixtures(self):
        fixture = self.buildkit_fixture
        self.assertEqual(
            fixture["upstream"]["commit"],
            "30fe6a5116cf8d595a4ffcc96f22464dcf04d1c4",
        )
        for case in fixture["instruction_cases"]:
            with self.subTest(case=case["name"]):
                parsed = _docker_instructions(case["dockerfile"])
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed.escape_character, case["escape_character"])
                self.assertEqual(
                    parsed.instructions,
                    tuple(tuple(item) for item in case["instructions"]),
                )
        for case in fixture["rejected_instruction_cases"]:
            with self.subTest(case=case["name"]):
                if "deviation" in case:
                    self.assertEqual(
                        case["deviation"], "local_fail_closed_policy"
                    )
                self.assertIsNone(_docker_instructions(case["dockerfile"]))

    def test_pinned_buildkit_copy_flag_fixtures_preserve_copy_contract(self):
        fixture = self.buildkit_fixture
        for case in fixture["copy_cases"]:
            with self.subTest(case=case["name"]):
                parsed = _copy_spec(case["argument"])
                self.assertIsNotNone(parsed)
                self.assertEqual(parsed.from_reference, case["from_reference"])
                self.assertEqual(parsed.sources, tuple(case["sources"]))
        for case in fixture["rejected_copy_cases"]:
            with self.subTest(case=case["name"]):
                self.assertIsNone(_copy_spec(case["argument"]))

    def test_builder_flag_refactor_preserves_blank_and_sentinel_contracts(self):
        flags, remaining = _extract_builder_flags(
            '--chown="" app.py /app/', "\\"
        )
        self.assertEqual(flags, ("--chown=",))
        self.assertEqual(remaining, "app.py /app/")
        self.assertIsNone(_copy_spec('--chown="" app.py /app/'))

        flags, remaining = _extract_builder_flags(
            "--link -- app.py /app/", "\\"
        )
        self.assertEqual(flags, ("--link",))
        self.assertEqual(remaining, " app.py /app/")
        parsed = _copy_spec("--link -- app.py /app/")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.sources, ("app.py",))

    def test_parser_directives_and_go_whitespace_remain_fail_closed(self):
        base = "FROM scratch\nUSER 10001:10001\n"
        for directive in (
            "#\u00a0syntax=docker/dockerfile:1",
            "#\u00a0check=skip=all",
        ):
            with self.subTest(directive=directive):
                self.assertIsNone(_docker_instructions(directive + "\n" + base))
        for separator in ("\x1c", "\x1d", "\x1e", "\x1f"):
            with self.subTest(separator=ord(separator)):
                self.assertIsNone(_docker_instructions(separator + base))

    def test_instruction_arguments_preserve_python_only_control_separators(self):
        separator = "\x1f"
        parsed = _docker_instructions(
            "FROM scratch\nRUN " + separator + "payload" + separator + "\n"
        )
        self.assertIsNotNone(parsed)
        self.assertEqual(
            parsed.instructions,
            (("FROM", "scratch"), ("RUN", separator + "payload" + separator)),
        )

    def test_docker_continuations_match_buildkit_escape_regex(self):
        escape = chr(92)
        single = _docker_instruction_fragment("", "RUN echo " + escape, escape)
        doubled = _docker_instruction_fragment(
            "", "RUN echo " + (escape * 2), escape
        )
        tripled = _docker_instruction_fragment(
            "", "RUN echo " + (escape * 3), escape
        )
        self.assertIsNone(single[1])
        self.assertEqual(single[0], "RUN echo ")
        self.assertEqual(doubled, ("", ("RUN", "echo " + (escape * 2))))
        self.assertEqual(tripled, ("", ("RUN", "echo " + (escape * 3))))

    def test_container_policy_rejects_all_add_instructions(self):
        digest = "a" * 64
        for source in (
            "app.py",
            ".",
            "archive.tar.gz",
            "https://example.invalid/untrusted.tar.gz",
        ):
            with self.subTest(source=source):
                dockerfile = (
                    f"FROM python@sha256:{digest}\n"
                    f"ADD {source} /app/\n"
                    "USER 10001:10001\n"
                )
                self.assertFalse(_container_file_passes(dockerfile))

    def test_container_policy_rejects_build_context_copy_globs(self):
        digest = "a" * 64
        for source in ("*", "app/*", "config?.json", "app/[ab].py"):
            with self.subTest(source=source):
                dockerfile = (
                    f"FROM python@sha256:{digest}\n"
                    f"COPY {source} /app/\n"
                    "USER 10001:10001\n"
                )
                self.assertFalse(
                    _container_file_passes(dockerfile)
                )

    def test_container_policy_validates_flags_stages_and_external_images(self):
        digest = "a" * 64
        pinned = f"python@sha256:{digest}"
        boolean_flags = (
            f"FROM {pinned}\nCOPY --link --parents app.py /app/\n"
            "USER 10001:10001\n"
        )
        named_stage = (
            f"FROM {pinned} AS Builder\nCOPY source.py /src/\n"
            "FROM builder AS runtime\n"
            "COPY --from=BUILDER /src/source.py /app/source.py\n"
            "USER 10001:10001\n"
        )
        numeric_stage = (
            f"FROM {pinned} AS builder\nCOPY source.py /src/\n"
            f"FROM {pinned} AS runtime\n"
            "COPY --from=0 /src/source.py /app/source.py\n"
            "USER 10001:10001\n"
        )
        pinned_external_copy = (
            f"FROM {pinned}\n"
            f"COPY --from=registry/image@sha256:{digest} /src /app/src\n"
            "USER 10001:10001\n"
        )
        mutable_external_copy = (
            f"FROM {pinned}\nCOPY --from=registry/image:latest /src /app/src\n"
            "USER 10001:10001\n"
        )
        mutable_external_from = (
            "FROM python:latest\nCOPY app.py /app/app.py\nUSER 10001:10001\n"
        )
        arabic_indic_one = chr(0x0661)
        unicode_numeric_stage = (
            f"FROM {pinned}\nCOPY --from={arabic_indic_one} /src /app/src\n"
            "USER 10001:10001\n"
        )
        for dockerfile in (
            boolean_flags, named_stage, numeric_stage, pinned_external_copy
        ):
            with self.subTest(dockerfile=dockerfile):
                self.assertTrue(
                    _container_file_passes(dockerfile)
                )
        for dockerfile in (
            mutable_external_copy, mutable_external_from, unicode_numeric_stage
        ):
            with self.subTest(dockerfile=dockerfile):
                self.assertFalse(
                    _container_file_passes(dockerfile)
                )
        allowed = frozenset({"${RUNTIME_IMAGE}"})
        overlay = "FROM ${RUNTIME_IMAGE}\nUSER 10001:10001\n"
        mutable_overlay = overlay + "FROM registry/image:latest\nUSER 10001:10001\n"
        self.assertTrue(_container_file_passes(overlay, allowed))
        self.assertFalse(_container_file_passes(mutable_overlay, allowed))

    def test_regression_control_requires_its_own_assessment_suite(self):
        required_without_self = (
            "test_enterprise_safety.py",
            "test_path_security.py",
            "test_sonar_security_decisions.py",
            "test_supply_chain_policy.py",
            "test_crypto_agility.py",
            "test_azure_iac_policy.py",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            for name in required_without_self:
                (root / "tests" / name).touch()
            passed, evidence = _boundary_tests_exist(root)
        self.assertFalse(passed)
        self.assertIn("6/7 required", evidence)

    def test_recomputed_checksum_cannot_hide_repository_control_tampering(self):
        root = Path(__file__).resolve().parents[1]
        envelope = collect_security_assessment(root, SOURCE_SHA, ASSESSMENT_DATE, "success", REPORT)
        envelope["document"]["controls"][0]["status"] = "FAIL"
        envelope["document"]["controls"][0]["evidence"] = "forged"
        envelope["document"]["findings"] = []
        self._rehash(envelope)
        with self.assertRaisesRegex(ValueError, "inconsistent with trusted inputs"):
            validate_security_assessment(
                envelope, root, "success", REPORT,
                trusted_source_commit=SOURCE_SHA,
                trusted_assessed_on=ASSESSMENT_DATE,
            )

    def test_recomputed_checksum_cannot_forge_dependency_scan_result(self):
        root = Path(__file__).resolve().parents[1]
        envelope = collect_security_assessment(root, SOURCE_SHA, ASSESSMENT_DATE, "failure", REPORT)
        dependency = envelope["document"]["controls"][-1]
        dependency["evidence"] = (
            f"{dependency['evidence'].rsplit('=', 1)[0]}={'0' * 64}"
        )
        self._rehash(envelope)
        with self.assertRaisesRegex(ValueError, "inconsistent with trusted inputs"):
            validate_security_assessment(
                envelope, root, "failure", REPORT,
                trusted_source_commit=SOURCE_SHA,
                trusted_assessed_on=ASSESSMENT_DATE,
            )

    def test_recomputed_checksum_cannot_grant_live_credit(self):
        root = Path(__file__).resolve().parents[1]
        envelope = collect_security_assessment(root, SOURCE_SHA, ASSESSMENT_DATE, "success", REPORT)
        envelope["document"]["live_controls"][0]["status"] = "PASS"
        envelope["document"]["claim_boundary"]["current_live_gate_credit"] = True
        self._rehash(envelope)
        with self.assertRaisesRegex(ValueError, "live security controls"):
            validate_security_assessment(
                envelope, root, "success", REPORT,
                trusted_source_commit=SOURCE_SHA,
                trusted_assessed_on=ASSESSMENT_DATE,
            )

    def test_rehashed_identity_fields_cannot_override_trusted_context(self):
        root = Path(__file__).resolve().parents[1]
        mutations = (
            ("source_commit_sha", "e" * 40, "trusted commit"),
            ("assessed_on", "2026-01-01", "trusted date"),
            ("scope", ["repository_policy"], "scope"),
        )
        for field, value, message in mutations:
            with self.subTest(field=field):
                envelope = collect_security_assessment(
                    root, SOURCE_SHA, ASSESSMENT_DATE, "success", REPORT
                )
                envelope["document"][field] = value
                self._rehash(envelope)
                with self.assertRaisesRegex(ValueError, message):
                    validate_security_assessment(
                        envelope, root, "success", REPORT,
                        trusted_source_commit=SOURCE_SHA,
                        trusted_assessed_on=ASSESSMENT_DATE,
                    )

    def test_secret_scan_reports_location_without_secret_value(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "credential.txt"
            secret = "AKIA" + "A" * 16
            marker.write_text(f"token={secret}\n", encoding="utf-8")
            passed, evidence = _secret_scan(Path(directory))
            self.assertFalse(passed)
            self.assertNotIn(secret, evidence)
            self.assertIn("credential.txt:1", evidence)

    def test_secret_scan_fails_closed_on_invalid_utf8_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "unreadable.txt"
            marker.write_bytes(b"\xffAKIA" + b"A" * 16)
            passed, evidence = _secret_scan(Path(directory))
        self.assertFalse(passed)
        self.assertIn("unreadable secret-scan candidates", evidence)
        self.assertIn("unreadable.txt", evidence)
        self.assertNotIn("AKIA", evidence)

    def test_secret_scan_excludes_dependency_and_tool_cache_trees(self):
        excluded = (
            ".venv", "venv", "node_modules", ".mypy_cache",
            ".pytest_cache", ".ruff_cache", ".archify", "analysis",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in excluded:
                candidate = root / name / "fixture.txt"
                candidate.parent.mkdir(parents=True)
                candidate.write_text(
                    "-----BEGIN " + "PRIVATE KEY-----\n", encoding="utf-8"
                )
            passed, evidence = _secret_scan(root)
            self.assertTrue(passed, evidence)
            real = root / "config" / "credential.txt"
            real.parent.mkdir()
            real.write_text("-----BEGIN " + "PRIVATE KEY-----\n", encoding="utf-8")
            passed, evidence = _secret_scan(root)
        self.assertFalse(passed)
        self.assertIn("config/credential.txt:1", evidence)

    def test_ci_scan_receipt_is_source_and_run_bound(self):
        first = build_ci_scan_receipt(SOURCE_SHA, "success", "12345")
        second = build_ci_scan_receipt(SOURCE_SHA, "success", "12345")
        self.assertEqual(first, second)
        self.assertIn(SOURCE_SHA.encode("ascii"), first)
        with self.assertRaisesRegex(ValueError, "CI run ID"):
            build_ci_scan_receipt(SOURCE_SHA, "success", "not-a-run")

    def test_cli_writes_no_go_evidence_without_assessment_dependency(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(root)
            command = (
                "from scripts.collect_security_assessment import main; "
                "raise SystemExit(main(["
                f"'--source-commit','{SOURCE_SHA}',"
                f"'--assessed-on','{ASSESSMENT_DATE}',"
                "'--dependency-scan-outcome','skipped']))"
            )
            completed = subprocess.run(
                [sys.executable, "-S", "-c", command],
                cwd=directory,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            artifact = Path(directory) / OUTPUT_PATH
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertTrue(artifact.is_file(), completed.stdout)
            payload = json.loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(payload["document"]["assessment_decision"], "NO_GO")
            dependency = payload["document"]["controls"][-1]
            self.assertEqual(dependency["status"], "UNAVAILABLE")
            self.assertEqual(
                payload["document"]["claim_boundary"]["production_decision"],
                "NO_GO_PENDING_LIVE_EVIDENCE",
            )

    def test_cli_writes_only_fixed_sanitized_output(self):
        root = Path(__file__).resolve().parents[1]
        stdout = StringIO()
        with (
            patch("scripts.collect_security_assessment.Path.cwd", return_value=root),
            patch("scripts.collect_security_assessment.write_text_under_root") as writer,
            redirect_stdout(stdout),
        ):
            result = main([
                "--source-commit", SOURCE_SHA,
                "--assessed-on", ASSESSMENT_DATE,
                "--dependency-scan-outcome", "success",
                "--ci-run-id", "12345",
            ])
        writer.assert_called_once()
        self.assertEqual(writer.call_args.args[0], OUTPUT_PATH)
        payload = json.loads(writer.call_args.args[2])
        self.assertEqual(result, 0 if ASSESSMENT_YAML_AVAILABLE else 1)
        self.assertEqual(json.loads(stdout.getvalue())["output"], OUTPUT_PATH)
        serialized = json.dumps(payload)
        receipt = build_ci_scan_receipt(SOURCE_SHA, "success", "12345")
        self.assertNotIn(receipt.decode("ascii"), serialized)
        self.assertIn(
            hashlib.sha256(receipt).hexdigest(),
            payload["document"]["controls"][-1]["evidence"],
        )
        self.assertFalse(payload["document"]["claim_boundary"]["current_live_gate_credit"])
        error_stdout, error_stderr = StringIO(), StringIO()
        with redirect_stdout(error_stdout), redirect_stderr(error_stderr):
            error_result = main([
                "--source-commit", "invalid",
                "--dependency-scan-outcome", "success",
                "--ci-run-id", "12345",
            ])
        self.assertEqual((error_result, error_stdout.getvalue()), (2, ""))
        self.assertIn("error", json.loads(error_stderr.getvalue()))

    def test_cli_supplied_report_and_unavailable_normalization(self):
        root = Path(__file__).resolve().parents[1]
        encoded = base64.b64encode(REPORT).decode("ascii")
        for outcome, expected_exit, expected_status, expected_digest in (
            ("success", 0 if ASSESSMENT_YAML_AVAILABLE else 1, "PASS", hashlib.sha256(REPORT).hexdigest()),
            ("skipped", 1, "UNAVAILABLE", "none"),
            ("cancelled", 1, "UNAVAILABLE", "none"),
        ):
            with self.subTest(outcome=outcome):
                stdout = StringIO()
                with (
                    patch(
                        "scripts.collect_security_assessment.Path.cwd",
                        return_value=root,
                    ),
                    patch(
                        "scripts.collect_security_assessment.write_text_under_root"
                    ) as writer,
                    redirect_stdout(stdout),
                ):
                    result = main([
                        "--source-commit", SOURCE_SHA,
                        "--assessed-on", ASSESSMENT_DATE,
                        "--dependency-scan-outcome", outcome,
                        "--dependency-report-base64", encoded,
                    ])
                self.assertEqual(result, expected_exit)
                writer.assert_called_once()
                payload = json.loads(writer.call_args.args[2])
                dependency = payload["document"]["controls"][-1]
                self.assertEqual(dependency["status"], expected_status)
                self.assertTrue(
                    dependency["evidence"].endswith(f"={expected_digest}")
                )
                self.assertFalse(
                    payload["document"]["claim_boundary"]["current_live_gate_credit"]
                )


if __name__ == "__main__":
    unittest.main()
