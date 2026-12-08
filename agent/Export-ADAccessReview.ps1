#Requires -Modules ActiveDirectory
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = ".\ad-access-review.json",
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 90
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$reviewedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
$staleBefore = [DateTime]::UtcNow.AddDays(-$StaleDays)
$privilegedGroups = @("Domain Admins", "Enterprise Admins", "Administrators")
$privilegedMembers = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)

foreach ($groupName in $privilegedGroups) {
    try {
        Get-ADGroupMember -Identity $groupName -Recursive |
            Where-Object { $_.objectClass -eq "user" } |
            ForEach-Object { [void]$privilegedMembers.Add($_.SamAccountName) }
    } catch {
        Write-Error "Could not review group '$groupName': $($_.Exception.Message)"
        exit 1
    }
}

$users = Get-ADUser -Filter * -Properties Enabled,LastLogonDate,PasswordLastSet,Department |
    ForEach-Object {
        $lastLogon = $_.LastLogonDate
        [ordered]@{
            sam_account_name = $_.SamAccountName
            enabled = [bool]$_.Enabled
            department = $_.Department
            last_logon = if ($null -eq $lastLogon) { $null } else { ([datetime]$lastLogon).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture) }
            password_last_set = if ($null -eq $_.PasswordLastSet) { $null } else { ([datetime]$_.PasswordLastSet).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture) }
            privileged = $privilegedMembers.Contains($_.SamAccountName)
            stale = ($null -eq $lastLogon -or ([datetime]$lastLogon).ToUniversalTime() -lt $staleBefore)
        }
    }

$review = [ordered]@{
    schema_version = "1.0"
    reviewed_at = $reviewedAt
    stale_days = $StaleDays
    privileged_groups = $privilegedGroups
    users = @($users)
    mutation_performed = $false
}

if ([System.IO.Path]::IsPathRooted($OutputPath)) {
    $resolvedOutput = [System.IO.Path]::GetFullPath($OutputPath)
} else {
    $resolvedOutput = [System.IO.Path]::GetFullPath(
        (Join-Path -Path (Get-Location).ProviderPath -ChildPath $OutputPath)
    )
}
$parent = Split-Path -Parent $resolvedOutput
if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
    throw "Output directory does not exist: $parent"
}
$json = $review | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText(
    $resolvedOutput,
    $json + "`n",
    [System.Text.UTF8Encoding]::new($false)
)
Write-Output "AD access review exported to $resolvedOutput"
