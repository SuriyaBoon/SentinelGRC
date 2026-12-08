#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = ".\posture.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function New-CheckResult {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Passed,
        [Parameter(Mandatory = $false)]$Value = $null,
        [Parameter(Mandatory = $false)]$Error = $null
    )
    [ordered]@{
        name = $Name
        passed = $Passed
        value = $Value
        error = $Error
    }
}

function Invoke-ReadOnlyCheck {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Check
    )
    try {
        & $Check
    } catch {
        New-CheckResult -Name $Name -Passed $false -Error $_.Exception.Message
    }
}

$computer = $null
$os = $null
try {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem
} catch {
    Write-Verbose ("Unable to query Win32_ComputerSystem: {0}" -f $_.Exception.Message)
}
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
} catch {
    Write-Verbose ("Unable to query Win32_OperatingSystem: {0}" -f $_.Exception.Message)
}

$checks = @(
    (Invoke-ReadOnlyCheck -Name "bitlocker_system_drive" -Check {
        $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive
        $protected = $volume.ProtectionStatus -eq "On"
        New-CheckResult -Name "bitlocker_system_drive" -Passed $protected -Value $protected
    }),
    (Invoke-ReadOnlyCheck -Name "firewall_all_profiles_enabled" -Check {
        $profiles = Get-NetFirewallProfile
        $enabled = @($profiles | Where-Object { $_.Enabled -ne $true }).Count -eq 0
        New-CheckResult -Name "firewall_all_profiles_enabled" -Passed $enabled -Value $enabled
    }),
    (Invoke-ReadOnlyCheck -Name "defender_realtime_enabled" -Check {
        $status = Get-MpComputerStatus
        $enabled = $status.RealTimeProtectionEnabled -eq $true
        New-CheckResult -Name "defender_realtime_enabled" -Passed $enabled -Value $enabled
    }),
    (Invoke-ReadOnlyCheck -Name "days_since_last_update" -Check {
        $latest = Get-HotFix |
            Where-Object { $null -ne $_.InstalledOn } |
            Sort-Object InstalledOn -Descending |
            Select-Object -First 1
        if ($null -eq $latest) {
            throw "No installed update date was available."
        }
        $age = [int][math]::Max(0, [math]::Floor(([DateTime]::UtcNow - ([datetime]$latest.InstalledOn).ToUniversalTime()).TotalDays))
        New-CheckResult -Name "days_since_last_update" -Passed ($age -le 30) -Value $age
    })
)

$posture = [ordered]@{
    schema_version = "1.0"
    collected_at = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
    asset_id = $env:COMPUTERNAME
    hostname = $env:COMPUTERNAME
    os = if ($null -eq $os) { $null } else { $os.Caption }
    os_version = if ($null -eq $os) { $null } else { $os.Version }
    domain = if ($null -eq $computer) { $null } else { [bool]$computer.PartOfDomain }
    checks = $checks
    bitlocker_system_drive = [bool]$checks[0].value
    firewall_all_profiles_enabled = [bool]$checks[1].value
    defender_realtime_enabled = [bool]$checks[2].value
    days_since_last_update = $checks[3].value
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
$json = $posture | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText(
    $resolvedOutput,
    $json + "`n",
    [System.Text.UTF8Encoding]::new($false)
)
Write-Output "Posture exported to $resolvedOutput"
