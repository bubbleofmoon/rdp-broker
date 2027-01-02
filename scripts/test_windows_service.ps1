# Destructive operations are restricted to an empty hosted CI machine.
# The user's machine and existing registrations are never test fixtures.
$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne "true" -or $env:RUNNER_ENVIRONMENT -ne "github-hosted") {
    throw "Run this test only on a fresh GitHub-hosted Windows runner"
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Hosted service test requires administrator access" }
$dir = Join-Path $env:ProgramFiles "rdp-broker"
$exe = Join-Path $PSScriptRoot "..\bin\rdp-broker.exe"
$launcher = Join-Path $PSScriptRoot "..\bin\rdp-broker-background.exe"
$key = "HKLM:\SOFTWARE\rdp-broker"
if ((Get-Service -Name rdp-broker -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $dir) -or (Test-Path -LiteralPath $key)) {
    throw "Refusing to replace an existing installation"
}
# Check both PE subsystem values before testing the real SCM.
foreach ($item in @(@{ Path=$exe; Subsystem=3 },@{ Path=$launcher; Subsystem=2 })) {
    $bytes = [IO.File]::ReadAllBytes($item.Path)
    $pe = [BitConverter]::ToInt32($bytes,0x3c)
    if ([BitConverter]::ToUInt16($bytes,$pe + 24 + 68) -ne $item.Subsystem) { throw "Unexpected executable subsystem: $($item.Path)" }
}
# Pin the public application before running the same-version repair fixture.
# The production updater also verifies its signed manifest before extracting
# the launcher. Use local copies during each isolated update.
$fixture = Join-Path $env:RUNNER_TEMP ("pair-" + [guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $fixture
foreach ($file in "SHA256SUMS.txt", "SHA256SUMS.txt.sigstore.json", "rdp-broker-windows-amd64.exe") {
    curl.exe -q --proto "=https" --proto-redir "=https" --max-time 180 --retry 3 --max-filesize 33554432 -fsSL `
        "https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.7.5/$file" -o (Join-Path $fixture $file)
    if ($LASTEXITCODE) { throw "Missing historical release fixture $file" }
}
if ((Get-FileHash -LiteralPath (Join-Path $fixture "rdp-broker-windows-amd64.exe")).Hash -ine "06f6580f60bec989ddff2d6de95f8677b62bc801ed30943ed8e99f8984ab45ce") {
    throw "Unexpected historical release image"
}
$env:RDP_BROKER_PAIR_FIXTURE = $fixture
go test -count=1 -v -timeout=240s -run "^Test(WindowsSignedPair|StoppedImageContention)" ./internal/updater ./internal/e2e ./internal/winclient ./internal/winservice
if ($LASTEXITCODE) { throw "Signed Windows pair or service file contention test failed" }
$env:RDP_BROKER_TEST_SCHTASKS = "1"
$savedGoArch = $env:GOARCH
try {
    foreach ($arch in @("amd64", "386")) {
        $env:GOARCH = $arch
        go test -count=1 -v -run "^Test(WindowsTaskRegistration|LoginTaskResumePreservesRegistration|COMScheduler|Scheduler)" ./internal/autostart
        if ($LASTEXITCODE -ne 0) { throw "Windows task import failed ($arch)" }
    }
} finally {
    if ($null -eq $savedGoArch) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $savedGoArch }
}
& (Join-Path $PSScriptRoot "test_windows_task_repair.ps1")
if ($LASTEXITCODE -ne 0) { throw "Windows login task repair failed" }
$env:RDP_BROKER_TEST_SERVICE = "1"
$desktopTest = Join-Path $PSScriptRoot "test_windows_desktop.ps1"
& $desktopTest -Scenario Install
& $exe -windows-admin install $identity.User.Value
if ($LASTEXITCODE -ne 0) { throw "Windows service installation failed" }
try {
    $service = Get-CimInstance Win32_Service -Filter "Name='rdp-broker'"
    if ($service.StartName -ine "NT AUTHORITY\LocalService" -or $service.StartMode -ne "Auto") {
        throw "Service registration must use the low-privilege automatic service account"
    }
    if ($service.PathName -match 'rdpbroker://|test-key') { throw "Secret found in service command" }
    go test -count=1 -run "^TestInstalledServiceLifecycle$" ./internal/winservice
    if ($LASTEXITCODE -ne 0) { throw "Windows service lifecycle failed" }
    & $exe -windows-admin update $identity.User.Value
    if ($LASTEXITCODE -ne 0) { throw "Windows service update failed" }
    if ((Get-Service -Name rdp-broker).Status -ne "Stopped") { throw "An update started a previously stopped service" }
    Start-Service -Name rdp-broker
    (Get-Service -Name rdp-broker).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
    & $exe -windows-admin update $identity.User.Value
    if ($LASTEXITCODE -ne 0) { throw "Running service update failed" }
    (Get-Service -Name rdp-broker).WaitForStatus("Running", [TimeSpan]::FromSeconds(20))
    $service = Get-CimInstance Win32_Service -Filter "Name='rdp-broker'"
    $process = Get-Process -Id $service.ProcessId
    if ($process.SessionId -ne 0 -or $process.MainWindowHandle -ne [IntPtr]::Zero) { throw "Background process must run outside the desktop" }
    & $desktopTest -Scenario Repair
} finally {
    & $exe -windows-admin remove $identity.User.Value
    if ($LASTEXITCODE -ne 0) { throw "Windows service removal failed" }
}
# The service history is a protected value in the Runtime subkey.
if (Test-Path -LiteralPath (Join-Path $key "Runtime")) { throw "Service history store survived removal" }
if ((Test-Path -LiteralPath $dir) -or (Test-Path -LiteralPath $key) -or (Get-Service -Name rdp-broker -ErrorAction SilentlyContinue)) {
    throw "Service removal left files, registration or protected data"
}
Write-Host "Windows service install/start/attach/restart/update/removal passed"
