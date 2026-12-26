# Real scheduler coverage only on a disposable Windows runner with an empty
# application profile. All client connections use an unused loopback port.
$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne "true" -or $env:RUNNER_ENVIRONMENT -ne "github-hosted") {
    throw "Use a clean hosted Windows runner for the login task fixture"
}
$install = Join-Path $env:LOCALAPPDATA "rdp-broker"
$config = Join-Path $env:APPDATA "rdp-broker"
$taskName = "rdp-broker-client"
if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $config) -or
    (Test-Path -LiteralPath "HKLM:\SOFTWARE\rdp-broker") -or
    (Get-ScheduledTask -TaskName $taskName -TaskPath "\" -ErrorAction SilentlyContinue)) {
    throw "A pre-existing installation cannot be a test fixture"
}
$dir = Join-Path $env:LOCALAPPDATA ("task-upgrade-" + [guid]::NewGuid().ToString("N"))
$null = New-Item -ItemType Directory -Path $dir
$installer = Join-Path $PSScriptRoot "..\contrib\install\install-client.ps1"
$source = Join-Path $dir "rdp-broker.exe"
$target = Join-Path $install "rdp-broker.exe"
$lease = Join-Path $config "client-daemon.json"
$next = Join-Path $dir "next"
$null = New-Item -ItemType Directory -Path $next
$nextExe = Join-Path $next "rdp-broker.exe"
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\bin\rdp-broker.exe"), (Join-Path $PSScriptRoot "..\bin\rdp-broker-background.exe") -Destination $next
$ld = "-s -w -X github.com/bubbleofmoon/rdp-broker/internal/version.Version=v0.6.3"
go build -ldflags $ld -o $source ./cmd/rdp-broker
if ($LASTEXITCODE) { throw "Cannot build the previous version fixture" }
go build -ldflags "$ld -H=windowsgui" -o (Join-Path $dir "rdp-broker-background.exe") ./cmd/rdp-broker-background
if ($LASTEXITCODE) { throw "Cannot build the previous launcher fixture" }

function Wait-TestLoginClient {
    param([int]$PreviousProcess)
    for ($i = 0; $i -lt 150; $i++) {
        if (Test-Path -LiteralPath $lease -PathType Leaf) {
            $state = [IO.File]::ReadAllText($lease) | ConvertFrom-Json
            if ($state.pid -ne $PreviousProcess -and $state.socks_addr -eq $listen -and
                (Get-Process -Id $state.pid -ErrorAction SilentlyContinue)) { return $state.pid }
        }
        Start-Sleep -Milliseconds 200
    }
    throw "Login task did not publish a new local endpoint"
}

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$listen = "127.0.0.1:$($listener.LocalEndpoint.Port)"
$listener.Stop()
try {
    & $installer -Binary $source -InstallDir $install
    $env:RDP_BROKER_LINK = "rdpbroker://task-upgrade-fixture@127.0.0.1:1?pin=" + ("a" * 64)
    & $target -autostart=start -socks $listen -pool 13 -stream-idle 2h
    if ($LASTEXITCODE) { throw "Could not start isolated login task" }
    Remove-Item Env:RDP_BROKER_LINK
    $before = Wait-TestLoginClient 0
    $original = (Get-ScheduledTask -TaskName $taskName -TaskPath "\").Actions.Arguments
    if ($original -notmatch '-pool 13' -or $original -notmatch '-stream-idle 2h') { throw "Missing non-default fixture settings" }
    # Report how the native scheduler persisted the fixture, without
    # publishing account names, command lines or management state.
    [xml]$registered = Export-ScheduledTask -TaskName $taskName -TaskPath "\"
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $owner = $registered.Task.Principals.Principal
    $trigger = $registered.Task.Triggers.LogonTrigger
    $action = $registered.Task.Actions.Exec
    $expected = Join-Path $install "rdp-broker-background.exe"
    Write-Host ("Task identity check: ownerSID={0}, ownerName={1}, triggerSID={2}, triggerName={3}, interactive={4}, defaultOrLeastPrivilege={5}, launcher={6}" -f
        ($owner.UserId -eq $identity.User.Value), ($owner.UserId -eq $identity.Name),
        ($trigger.UserId -eq $identity.User.Value), ($trigger.UserId -eq $identity.Name),
        ($owner.LogonType -eq "InteractiveToken"), (-not $owner.RunLevel -or $owner.RunLevel -eq "LeastPrivilege"), ($action.Command -eq $expected))
    # Block replacement of the main image after the launcher has changed.
    # The old pair and the original running task must be restored.
    $blocked = $false
    $held = [IO.File]::OpenRead($target)
    try {
        & $installer -Binary $nextExe -InstallDir $install
    } catch [System.ComponentModel.Win32Exception] {
        # Never hide failures in preparation or restoration as a sharing violation.
        if ($_.Exception.NativeErrorCode -notin 5,32 -or $_.ScriptStackTrace -notmatch "Invoke-WinMoveFileDurable") { throw }
        $blocked = $true
    } finally {
        $held.Dispose()
    }
    if (-not $blocked) { throw "Expected a sharing violation during upgrade" }
    if (Get-Process -Id $before -ErrorAction SilentlyContinue) {
        throw "The running fixture was not paused before replacing the application"
    }
    $restored = Wait-TestLoginClient $before
    Write-Host "Verified task recovery after a blocked replacement"
    foreach ($name in @("rdp-broker.exe", "rdp-broker-background.exe")) {
        if ((Get-FileHash -LiteralPath (Join-Path $dir $name)).Hash -ne (Get-FileHash -LiteralPath (Join-Path $install $name)).Hash) {
            throw "Failed repair left a mixed-version pair"
        }
    }
    & $installer -Binary $nextExe -InstallDir $install
    $after = Wait-TestLoginClient $restored
    if ((Get-FileHash -LiteralPath $target).Hash -ne (Get-FileHash -LiteralPath $nextExe).Hash -or
        (Get-ScheduledTask -TaskName $taskName -TaskPath "\").Actions.Arguments -cne $original) {
        throw "Repair did not preserve the exact task settings and new binary"
    }
    & $target -stop
    if ($LASTEXITCODE) { throw "Could not stop upgraded login task" }
    & $installer -Binary $source -InstallDir $install
    & $installer -Binary $nextExe -InstallDir $install
    if ((Test-Path -LiteralPath $lease) -or (Get-ScheduledTask -TaskName $taskName -TaskPath "\").State -eq "Running") {
        throw "Explicitly stopped task was restarted during repair"
    }
    $console = Join-Path $dir "console-test.exe"
    go build -o $console (Join-Path $PSScriptRoot "test_windows_console.go")
    if ($LASTEXITCODE) { throw "Cannot build Windows console test" }
    # A different installation and a fresh profile must get the setup
    # screen, without running or modifying the other client's task.
    $oldAppData = $env:APPDATA
    $lastRun = (Get-ScheduledTaskInfo -TaskName $taskName -TaskPath "\").LastRunTime
    try {
        $env:APPDATA = Join-Path $dir "fresh-profile"
        $null = New-Item -ItemType Directory -Path $env:APPDATA
        & $console $nextExe "Import a connection link"
        if ($LASTEXITCODE) { throw "A foreign task blocked first use" }
    } finally {
        $env:APPDATA = $oldAppData
    }
    if ((Test-Path -LiteralPath $lease) -or
        (Get-ScheduledTaskInfo -TaskName $taskName -TaskPath "\").LastRunTime -ne $lastRun -or
        (Get-ScheduledTask -TaskName $taskName -TaskPath "\").Actions.Arguments -cne $original) {
        throw "The other installation touched the registered client"
    }
    & $console $target "ATTACH"
    if ($LASTEXITCODE) { throw "Opening the dashboard failed to start the task" }
    $running = Wait-TestLoginClient $after
    & $console $target "ATTACH"
    if ($LASTEXITCODE -or (Wait-TestLoginClient 0) -ne $running) {
        throw "A second dashboard failed to reuse the running task"
    }
    Write-Host "Running task restored, stopped task preserved, two dashboard opens reused one process"
    if ($env:RDP_BROKER_PAIR_FIXTURE) {
        go test -count=1 -timeout=120s -v -run "^TestInstalledTaskPairUpdate$" ./internal/winclient
        if ($LASTEXITCODE) { throw "Signed update of the running task failed" }
        $updated = Wait-TestLoginClient $running
        if (!$updated -or (Get-ScheduledTask -TaskName $taskName -TaskPath "\").Actions.Arguments -cne $original -or
            (Get-FileHash -LiteralPath $target).Hash -ne (Get-FileHash -LiteralPath (Join-Path $env:RDP_BROKER_PAIR_FIXTURE 'rdp-broker-windows-amd64.exe')).Hash -or
            (Get-FileHash -LiteralPath $expected).Hash -ine "aab9c90d7deed9b0228c63833b3cf743985a65467ace0e84f4f7d5dc80ae2a8e") {
            throw "Wrong login task, application or launcher after updating"
        }
        Write-Host "PASS active task now runs the matching signed release with its original settings"
    }
} finally {
    Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $target -PathType Leaf) {
        & $installer -Uninstall -InstallDir $install
        if ($LASTEXITCODE) { throw "Failed to remove hosted login task fixture" }
    }
}
