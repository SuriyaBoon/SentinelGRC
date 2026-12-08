import json
import shutil
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from scripts import pipeline
from scripts.ingestion_api import validate_posture
from scripts.workflow import generate_tickets
from sentinelgrc.security_pack import build_security_findings
from sentinelgrc.state_store import SQLiteStateStore


ROOT = Path(__file__).resolve().parents[1]


def _run_powershell(executable, arguments):
    return subprocess.run(
        [
            executable,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            *arguments,
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )


def _parse_powershell_file(executable, script_path):
    quoted = str(script_path).replace("'", "''")
    command = (
        "$parseErrors = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{quoted}', "
        "$null, [ref]$parseErrors) | Out-Null; "
        "if ($parseErrors.Count -gt 0) { "
        "$parseErrors | ForEach-Object { Write-Output $_.Message }; exit 1 }; "
        "exit 0"
    )
    return _run_powershell(executable, ["-Command", command])


POSTURE_SANDBOX_HARNESS = """param(
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$AssetId = "",
    [string]$FailMode = "none"
)
$source = [System.IO.File]::ReadAllText($SourcePath)
$stripped = (($source -split "`n") | Where-Object { $_ -notmatch '^\\s*#Requires' }) -join "`n"
$global:PostureSandboxFailMode = $FailMode

function Get-CimInstance {
    param([Parameter(Mandatory = $true)][string]$ClassName)
    switch ($ClassName) {
        "Win32_ComputerSystem" { return [pscustomobject]@{ PartOfDomain = $false } }
        "Win32_OperatingSystem" {
            return [pscustomobject]@{ Caption = "Sentinel Sandbox"; Version = "10.0.0" }
        }
        default { throw "Unexpected CIM class: $ClassName" }
    }
}
function Get-BitLockerVolume {
    param([string]$MountPoint)
    if ($global:PostureSandboxFailMode -in @("multiline", "mixed")) {
        throw ("line1`r`nline2")
    }
    return [pscustomobject]@{ ProtectionStatus = "On" }
}
function Get-NetFirewallProfile {
    if ($global:PostureSandboxFailMode -in @("empty", "mixed")) {
        throw ""
    }
    return [pscustomobject]@{ Enabled = $true }
}
function Get-MpComputerStatus {
    return [pscustomobject]@{ RealTimeProtectionEnabled = $true }
}
function Get-HotFix {
    return [pscustomobject]@{ InstalledOn = [datetime]::UtcNow.AddDays(-2) }
}

$env:COMPUTERNAME = "SENTINEL-SANDBOX"
$env:SystemDrive = "C:"
$block = [scriptblock]::Create($stripped)
if ([string]::IsNullOrEmpty($AssetId)) {
    & $block -OutputPath $OutputPath
} else {
    & $block -OutputPath $OutputPath -AssetId $AssetId
}
"""


ACCESS_REVIEW_SANDBOX_HARNESS = """param(
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$OutputPath
)
$source = [System.IO.File]::ReadAllText($SourcePath)
$stripped = (($source -split "`n") | Where-Object { $_ -notmatch '^\\s*#Requires' }) -join "`n"

function Get-ADGroupMember {
    param([string]$Identity, [switch]$Recursive)
    switch ($Identity) {
        "Domain Admins" {
            return @([pscustomobject]@{ objectClass = "user"; SamAccountName = "stale-admin" })
        }
        "Custom Privileged" {
            return @([pscustomobject]@{ objectClass = "user"; SamAccountName = "stale-admin" })
        }
        default { return @() }
    }
}
function Get-ADUser {
    param($Filter, $Properties)
    return @(
        [pscustomobject]@{
            SamAccountName = "new-user"
            Enabled = $true
            Department = "Engineering"
            LastLogonDate = $null
            PasswordLastSet = [DateTime]::UtcNow.AddDays(-5)
            WhenCreated = [DateTime]::UtcNow.AddDays(-2)
        },
        [pscustomobject]@{
            SamAccountName = "old-user"
            Enabled = $true
            Department = "Finance"
            LastLogonDate = $null
            PasswordLastSet = [DateTime]::UtcNow.AddDays(-400)
            WhenCreated = [DateTime]::UtcNow.AddDays(-400)
        },
        [pscustomobject]@{
            SamAccountName = "stale-admin"
            Enabled = $true
            Department = "IT"
            LastLogonDate = [DateTime]::UtcNow.AddDays(-200)
            PasswordLastSet = [DateTime]::UtcNow.AddDays(-200)
            WhenCreated = [DateTime]::UtcNow.AddDays(-500)
        }
    )
}

$block = [scriptblock]::Create($stripped)
& $block -OutputPath $OutputPath -PrivilegedGroups @(
    "Domain Admins", "Enterprise Admins", "Administrators", "Custom Privileged"
)
"""


class EnterpriseSafetyTests(unittest.TestCase):
    def test_pipeline_claim_is_single_winner(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteStateStore(str(Path(directory) / "state.db"))
            results = []
            barrier = threading.Barrier(2)
            def claim():
                barrier.wait()
                results.append(store.claim_pipeline_run("same-input"))
            threads = [threading.Thread(target=claim) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
            self.assertEqual(sorted(results), [False, True])

    def test_stale_pipeline_run_can_be_reclaimed(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteStateStore(str(Path(directory) / "state.db"))
            self.assertTrue(store.claim_pipeline_run("stale", now=1000, lease_seconds=10))
            self.assertFalse(store.claim_pipeline_run("stale", now=1005, lease_seconds=10))
            self.assertTrue(store.claim_pipeline_run("stale", now=1011, lease_seconds=10))
    def test_failed_output_recovers_without_duplicate_ledger_record(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            posture = json.loads(Path("sample_posture.json").read_text(encoding="utf-8"))
            controls = json.loads(Path("controls.json").read_text(encoding="utf-8"))
            assets = json.loads(Path("assets.json").read_text(encoding="utf-8"))
            bad_report = root / "report.json"
            bad_report.mkdir()
            with self.assertRaises(OSError):
                pipeline.run_pipeline(posture, controls, assets, str(root / "ledger.jsonl"), str(root / "remediation.json"), str(root / "tickets.json"), str(bad_report), str(root / "state.db"))
            bad_report.rmdir()
            result = pipeline.run_pipeline(posture, controls, assets, str(root / "ledger.jsonl"), str(root / "remediation.json"), str(root / "tickets.json"), str(root / "report.json"), str(root / "state.db"), created_at=datetime(2026, 7, 16, 12, 0, tzinfo=timezone.utc))
            self.assertEqual(result["status"], "accepted")
            self.assertEqual(len((root / "ledger.jsonl").read_text(encoding="utf-8").splitlines()), 1)

    def test_pipeline_rejects_output_outside_declared_runtime_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "runtime"
            root.mkdir()
            outside = Path(directory) / "escaped-report.json"
            ledger = str(root / "ledger.jsonl")
            remediation = str(root / "remediation.json")
            tickets = str(root / "tickets.json")
            state_db = str(root / "state.db")
            options = pipeline.PipelineRunOptions(runtime_root=root)
            with self.assertRaisesRegex(ValueError, "must remain under"):
                pipeline.run_pipeline(
                    {"asset_id": "APP-1", "hostname": "host"},
                    [],
                    [],
                    ledger,
                    remediation,
                    tickets,
                    str(outside),
                    state_db,
                    options=options,
                )
            self.assertFalse(outside.exists())

    def test_sample_posture_matches_ingestion_contract(self):
        validate_posture(json.loads(Path("sample_posture.json").read_text(encoding="utf-8")))

    def test_powershell_agent_exports_parse_and_satisfy_ingestion_contract(self):
        executable = shutil.which("pwsh") or shutil.which("powershell")
        if executable is None:
            self.skipTest("PowerShell is not available on PATH")
        posture_script = ROOT / "agent" / "Export-SecurityPosture.ps1"
        review_script = ROOT / "agent" / "Export-ADAccessReview.ps1"
        for script in (posture_script, review_script):
            with self.subTest(script=script.name):
                result = _parse_powershell_file(executable, script)
                self.assertEqual(
                    result.returncode,
                    0,
                    f"{script.name} parse errors: {result.stdout}{result.stderr}",
                )
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            harness = sandbox / "posture-harness.ps1"
            harness.write_text(POSTURE_SANDBOX_HARNESS, encoding="utf-8")
            exported = sandbox / "posture.json"
            result = _run_powershell(
                executable,
                [
                    "-File",
                    str(harness),
                    "-SourcePath",
                    str(posture_script),
                    "-OutputPath",
                    str(exported),
                ],
            )
            self.assertEqual(
                result.returncode,
                0,
                f"posture harness failed: {result.stdout}{result.stderr}",
            )
            self.assertTrue(exported.is_file())
            raw = exported.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            payload = json.loads(raw.decode("utf-8"))
            validate_posture(payload)
            self.assertIsInstance(payload["days_since_last_update"], int)
            self.assertNotIsInstance(payload["days_since_last_update"], bool)
            self.assertGreaterEqual(payload["days_since_last_update"], 0)

    def test_posture_agent_accepts_asset_id_and_normalizes_check_errors(self):
        executable = shutil.which("pwsh") or shutil.which("powershell")
        if executable is None:
            self.skipTest("PowerShell is not available on PATH")
        posture_script = ROOT / "agent" / "Export-SecurityPosture.ps1"
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            harness = sandbox / "posture-harness.ps1"
            harness.write_text(POSTURE_SANDBOX_HARNESS, encoding="utf-8")
            exported = sandbox / "posture.json"
            result = _run_powershell(
                executable,
                [
                    "-File",
                    str(harness),
                    "-SourcePath",
                    str(posture_script),
                    "-OutputPath",
                    str(exported),
                    "-AssetId",
                    "WS-CUSTOM-01",
                    "-FailMode",
                    "mixed",
                ],
            )
            self.assertEqual(
                result.returncode,
                0,
                f"posture harness failed: {result.stdout}{result.stderr}",
            )
            raw = exported.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            payload = json.loads(raw.decode("utf-8"))
            validate_posture(payload)
            self.assertEqual(payload["asset_id"], "WS-CUSTOM-01")
            self.assertEqual(payload["hostname"], "SENTINEL-SANDBOX")
            checks = {check["name"]: check for check in payload["checks"]}
            self.assertEqual(checks["bitlocker_system_drive"]["error"], "line1 line2")
            self.assertEqual(
                checks["firewall_all_profiles_enabled"]["error"], "check_failed"
            )

    def test_ad_access_review_uses_when_created_staleness_and_downstream_contract(self):
        executable = shutil.which("pwsh") or shutil.which("powershell")
        if executable is None:
            self.skipTest("PowerShell is not available on PATH")
        review_script = ROOT / "agent" / "Export-ADAccessReview.ps1"
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            harness = sandbox / "access-review-harness.ps1"
            harness.write_text(ACCESS_REVIEW_SANDBOX_HARNESS, encoding="utf-8")
            exported = sandbox / "ad-access-review.json"
            result = _run_powershell(
                executable,
                [
                    "-File",
                    str(harness),
                    "-SourcePath",
                    str(review_script),
                    "-OutputPath",
                    str(exported),
                ],
            )
            self.assertEqual(
                result.returncode,
                0,
                f"access review harness failed: {result.stdout}{result.stderr}",
            )
            raw = exported.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            review = json.loads(raw.decode("utf-8"))
            self.assertEqual(
                review["privileged_groups"],
                ["Domain Admins", "Enterprise Admins", "Administrators", "Custom Privileged"],
            )
            self.assertRegex(
                review["reviewed_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
            )
            users = {user["sam_account_name"]: user for user in review["users"]}
            self.assertFalse(users["new-user"]["stale"])
            self.assertIsNone(users["new-user"]["last_logon"])
            self.assertTrue(users["old-user"]["stale"])
            self.assertIsNone(users["old-user"]["last_logon"])
            self.assertTrue(users["stale-admin"]["privileged"])
            self.assertTrue(users["stale-admin"]["stale"])
            for user in review["users"]:
                for field in ("last_logon", "password_last_set"):
                    if user[field] is not None:
                        self.assertRegex(
                            user[field],
                            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
                        )
            findings = build_security_findings({"asset_id": "WS-AD-01"}, review)
            stale_findings = [
                finding
                for finding in findings
                if finding["control_id"] == "IAM-STALE-ACCOUNT"
            ]
            self.assertEqual(
                {finding["title"] for finding in stale_findings},
                {
                    "Stale account requires review: old-user",
                    "Stale account requires review: stale-admin",
                },
            )
            tickets = generate_tickets({"findings": []}, review)
            self.assertEqual(len(tickets["tickets"]), 2)
            self.assertEqual(
                {ticket["priority"] for ticket in tickets["tickets"]},
                {"high", "critical"},
            )


if __name__ == "__main__":
    unittest.main()
