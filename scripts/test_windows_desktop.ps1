# Run only from test_windows_service.ps1 on a fresh hosted Windows VM.
param([Parameter(Mandatory=$true)][ValidateSet("Install","Repair")][string]$Scenario)
$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne "true" -or $env:RUNNER_ENVIRONMENT -ne "github-hosted" -or $env:RDP_BROKER_TEST_SERVICE -ne "1") {
    throw "Requires a disposable Windows service test runner"
}
$work = Join-Path $env:LOCALAPPDATA "rdp-broker-desktop-fixture"
$install = Join-Path $env:LOCALAPPDATA "rdp-broker"
$download = Join-Path $work "rdp-broker-windows-amd64.exe"
$target = Join-Path $install "rdp-broker.exe"
$launcher = Join-Path $install "rdp-broker-background.exe"
$console = Join-Path $work "console-test.exe"
$serviceExe = Join-Path $env:ProgramFiles "rdp-broker\rdp-broker.exe"
function Get-TestImageHash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}
function Get-TestServiceProcess {
    return (Get-CimInstance Win32_Service -Filter "Name='rdp-broker'").ProcessId
}
function Stop-TestServiceProcess {
    # Only use the historical updater against a stopped fixture. The old
    # updater cannot wait for the original process to release its image.
    $process = Get-Process -Id (Get-TestServiceProcess)
    try {
        if ($process.WaitForExit(0)) { throw "Test service was not running" }
        Stop-Service -Name "rdp-broker"
        (Get-Service -Name "rdp-broker").WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        if (!$process.WaitForExit(10000)) { throw "Test service process failed to exit" }
    } finally {
        $process.Dispose()
    }
}
function Start-TestServiceProcess {
    Start-Service -Name "rdp-broker"
    (Get-Service -Name "rdp-broker").WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
}
function Assert-DesktopPair {
    if ((Get-TestImageHash $target) -ne (Get-TestImageHash $download) -or
        (Get-TestImageHash $launcher) -ne (Get-TestImageHash (Join-Path $work "rdp-broker-background-windows-amd64.exe"))) {
        throw "Installed files differ from the built pair"
    }
    $parts = [Environment]::GetEnvironmentVariable("Path", "User") -split ";"
    if (@($parts | Where-Object { $_ -ieq $install }).Count -ne 1) { throw "Expected exactly one command directory in PATH" }
}

if ($Scenario -eq "Install") {
    if ((Test-Path -LiteralPath $work) -or (Test-Path -LiteralPath $target) -or
        (Test-Path -LiteralPath "HKLM:\SOFTWARE\rdp-broker") -or (Get-Service rdp-broker -ErrorAction SilentlyContinue)) {
        throw "Expected a clean account before first launch"
    }
    $flags = "-s -w -X github.com/bubbleofmoon/rdp-broker/internal/version.Version=v0.7.4"
    python -I (Join-Path $PSScriptRoot "build_windows_pair.py") $work $flags
    if ($LASTEXITCODE) { throw "Windows pair build failed" }
    go build -o $console (Join-Path $PSScriptRoot "test_windows_console.go")
    if ($LASTEXITCODE) { throw "Windows console test build failed" }
    $before = [Environment]::GetEnvironmentVariable("Path", "User")
    & $console $download "cancel" "cancel"
    if ($LASTEXITCODE) { throw "Could not cancel first launch" }
    & $console $download "Import a connection link" "once"
    if ($LASTEXITCODE -or (Test-Path -LiteralPath $target) -or $before -cne [Environment]::GetEnvironmentVariable("Path", "User")) {
        throw "Run once or cancellation changed the installation"
    }
    & $console $download "Import a connection link" "install"
    if ($LASTEXITCODE) { throw "Installation from a single Windows download failed" }
    Assert-DesktopPair
    & $console $download "Import a connection link"
    if ($LASTEXITCODE) { throw "Repeat launch did not open the existing dashboard" }
    Assert-DesktopPair
    if ((Get-Service rdp-broker -ErrorAction SilentlyContinue) -or
        (Get-ScheduledTask -TaskName "rdp-broker-client" -TaskPath "\" -ErrorAction SilentlyContinue)) {
        throw "Opening without a saved connection registered startup"
    }
    Write-Host "PASS first-run cancel, portable use, offline install, one PATH entry and reuse"
    return
}

Assert-DesktopPair
# Pin the historical release before running it in this test account.
$old = Join-Path $work "old.exe"
curl.exe -q --proto "=https" --proto-redir "=https" --max-time 180 --retry 3 --max-filesize 134217728 -fsSL `
    "https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.6.4/rdp-broker-windows-amd64.exe" -o $old
if ($LASTEXITCODE -or (Get-TestImageHash $old) -ne "ecbf27aaf01334d4b4d8953976ce2e8b6ddc85cdcbb1db0d3be167e037b1d257") {
    throw "Unexpected historical client fixture"
}
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$conf = "HKLM:\SOFTWARE\rdp-broker\Configuration"
$before = [Convert]::ToBase64String((Get-ItemPropertyValue -LiteralPath $conf -Name Data))
Stop-TestServiceProcess
& $old -windows-admin update $owner
if ($LASTEXITCODE -or (Get-TestImageHash $old) -ne (Get-TestImageHash $serviceExe)) { throw "Could not stage v0.6.4 service" }
Start-TestServiceProcess
$running = Get-TestServiceProcess
# Simulate an update that replaced the app but left the old launcher
# behind. Never execute an unverified launcher to identify its version.
[IO.File]::WriteAllText($launcher, "stale fixture")
$stale = Get-TestImageHash $launcher
$cancelled = "n" | & $target update
if ($LASTEXITCODE -or ($cancelled -join " ") -notmatch "Service sync cancelled" -or (Get-TestServiceProcess) -ne $running -or
    (Get-TestImageHash $launcher) -ne $stale) {
    throw "CLI cancellation disturbed the running service"
}
& $console $download "Windows service verified" "sync-service"
if ($LASTEXITCODE -or (Get-TestServiceProcess) -eq $running -or (Get-TestImageHash $target) -ne (Get-TestImageHash $serviceExe)) {
    throw "The dashboard did not repair the old service"
}
& $console $target "Client (v0.7.4)"
if ($LASTEXITCODE) { throw "The reopened dashboard did not report the new service version" }
if ($before -cne [Convert]::ToBase64String((Get-ItemPropertyValue -LiteralPath $conf -Name Data))) {
    throw "Service repair changed the connection settings"
}
Assert-DesktopPair
Write-Host "PASS real v0.6.4 service and stale launcher, CLI cancellation, dashboard sync, version check and unchanged settings"

# A stopped service has no management endpoint. Updating its fixed image
# must not start it or require an active client connection.
Stop-TestServiceProcess
& $old -windows-admin update $owner
if ($LASTEXITCODE) { throw "Could not stage a stopped service" }
Remove-Item -LiteralPath $launcher
& $console $target "Windows service verified at v0.7.4" "sync-stopped"
if ($LASTEXITCODE -or (Get-Service -Name "rdp-broker").Status -ne "Stopped" -or
    (Get-TestImageHash $target) -ne (Get-TestImageHash $serviceExe)) { throw "Stopped service repair failed" }
Assert-DesktopPair
Write-Host "PASS stopped service and missing launcher repaired without starting the service"

# Reinstall when the user copy is missing and only the service survives.
& $old -windows-admin update $owner
if ($LASTEXITCODE -or (Get-TestImageHash $old) -ne (Get-TestImageHash $serviceExe)) { throw "Could not restore test service" }
Start-TestServiceProcess
$installer = Join-Path $PSScriptRoot "..\contrib\install\install-client.ps1"
Copy-Item -LiteralPath $launcher -Destination (Join-Path $work "rdp-broker-background.exe")
Rename-Item -LiteralPath $target -NewName "initial.exe"
& $installer -Binary $download
Assert-DesktopPair
if ((Get-TestImageHash $target) -ne (Get-TestImageHash $serviceExe)) { throw "Service still stale after reinstall" }
$running = Get-TestServiceProcess
& $installer -Binary $download
if (!$running -or (Get-TestServiceProcess) -ne $running) { throw "Repeat install restarted a matching service" }
if ($before -cne [Convert]::ToBase64String((Get-ItemPropertyValue -LiteralPath $conf -Name Data))) {
    throw "Reinstall changed service settings"
}
Write-Host "PASS missing user EXE repaired without configuration loss, matching service left running"

# Run the same managed updater as the dashboard from the installed path.
# The signed application replaces the running test executable in place.
$flags = "-s -w -X github.com/bubbleofmoon/rdp-broker/internal/version.Version=v0.7.4"
go test -c -ldflags $flags -o $target ./cmd/rdp-broker
if ($LASTEXITCODE) { throw "Cannot build service update fixture" }
& $target "-test.run=^TestInstalledWindowsServiceUpdate$" "-test.timeout=120s" "-test.v"
if ($LASTEXITCODE -or (Get-TestServiceProcess) -eq $running -or
    (Get-TestImageHash $target) -ne (Get-TestImageHash (Join-Path $env:RDP_BROKER_PAIR_FIXTURE "rdp-broker-windows-amd64.exe")) -or
    (Get-TestImageHash $target) -ne (Get-TestImageHash $serviceExe) -or
    (Get-TestImageHash $launcher) -ine "aab9c90d7deed9b0228c63833b3cf743985a65467ace0e84f4f7d5dc80ae2a8e" -or
    $before -cne [Convert]::ToBase64String((Get-ItemPropertyValue -LiteralPath $conf -Name Data))) {
    throw "Managed update failed to synchronize the application, service and launcher"
}
Write-Host "PASS signed update, identical app and running service, launcher-only repair and preserved settings"
