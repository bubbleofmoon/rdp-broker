$ErrorActionPreference = "Stop"

$checkScript = Join-Path $PSScriptRoot "check.ps1"
if (-not (Test-Path -LiteralPath $checkScript)) {
    throw "missing check.ps1 at $checkScript"
}

$expectedByScope = [ordered]@{
    Static = @(
        "static.powershell-syntax"
        "static.shell-lint"
        "static.gofmt"
        "static.glossary"
        "static.go-vet-host"
        "static.dead-internal"
        "static.test-wildcard-bind"
        "static.workflow-action-pins"
        "static.installers"
        "static.error-string-match"
        "static.package-hook-vars"
        "static.write-timeout-zero"
        "static.raw-os-executable"
        "static.windows-tempdir"
        "static.tui-toast-assign"
        "static.win-extended-path"
        "static.throwaway-logstore"
        "static.syscall-socket-errno"
        "static.check-scopes"
    )
    CrossVet = @(
        "crossvet.go-vet-targets"
    )
    WindowsUnit = @(
        "windowsunit.go-test"
    )
    Smoke = @(
        "smoke.loopback"
    )
    Service = @(
        "service.windows-lifecycle"
    )
}

$expectedAll = @()
foreach ($scopeName in $expectedByScope.Keys) {
    $expectedAll += $expectedByScope[$scopeName]
}

function Resolve-PowerShellExe {
    $exeName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh' } else { 'powershell.exe' }
    foreach ($candidate in @((Join-Path $PSHOME $exeName), (Join-Path $PSHOME ($exeName + '.exe')))) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    $cmd = Get-Command $exeName -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    throw "could not resolve PowerShell executable '$exeName'"
}

function Assert-StringListEqual {
    param(
        [string]$Label,
        [string[]]$Actual,
        [string[]]$Expected
    )
    $a = @($Actual | Where-Object { $null -ne $_ })
    $e = @($Expected | Where-Object { $null -ne $_ })
    if ($a.Count -ne $e.Count) {
        throw "$Label mismatch: got $($a.Count) items [$($a -join ', ')], expected $($e.Count) items [$($e -join ', ')]"
    }
    for ($i = 0; $i -lt $a.Count; $i++) {
        if ($a[$i] -cne $e[$i]) {
            throw "$Label mismatch at index ${i}: got '$($a[$i])', expected '$($e[$i])'"
        }
    }
}

function Invoke-CheckListInProcess {
    param(
        [string[]]$Scopes,
        [switch]$OmitScope
    )
    if ($OmitScope) {
        return @(& $checkScript -ListChecks)
    }
    return @(& $checkScript -ListChecks -Scope $Scopes)
}

function Assert-CheckFailsInProcess {
    param(
        [string]$Label,
        [scriptblock]$Invocation,
        [string]$ExpectedError
    )
    if ([string]::IsNullOrWhiteSpace($ExpectedError)) {
        throw "$Label test bug: ExpectedError pattern is required"
    }
    $failed = $false
    $message = ""
    try {
        $null = & $Invocation
    }
    catch {
        $failed = $true
        $message = $_.Exception.Message
    }
    if (-not $failed) {
        throw "$Label unexpectedly succeeded"
    }
    if ($message -notmatch $ExpectedError) {
        throw "$Label failed with unexpected error '$message' (expected pattern '$ExpectedError')"
    }
}

function Assert-CheckSubprocessExit {
    param(
        [string]$Label,
        [string[]]$ScriptArgs,
        [bool]$ExpectSuccess,
        [string]$ExpectedError = ""
    )
    if (-not $ExpectSuccess -and [string]::IsNullOrWhiteSpace($ExpectedError)) {
        throw "$Label test bug: ExpectedError pattern is required for failure assertions"
    }
    $psExe = Resolve-PowerShellExe
    $allArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $checkScript) + $ScriptArgs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $psExe @allArgs 2>&1
        $rc = $LASTEXITCODE
    }
    finally {
        $global:LASTEXITCODE = 0
        $ErrorActionPreference = $prevPref
    }
    $lines = @($output | ForEach-Object { [string]$_ })
    $joined = $lines -join "`n"
    if ($ExpectSuccess -and $rc -ne 0) {
        throw "$Label failed with exit ${rc}: $joined"
    }
    if (-not $ExpectSuccess) {
        if ($rc -eq 0) {
            throw "$Label unexpectedly exited 0"
        }
        if ($joined -notmatch $ExpectedError) {
            throw "$Label exited $rc with unexpected output '$joined' (expected pattern '$ExpectedError')"
        }
    }
    return $lines
}

$allListed = Invoke-CheckListInProcess -Scopes @("All")
$defaultListed = Invoke-CheckListInProcess -OmitScope
Assert-StringListEqual -Label "-ListChecks -Scope All vs independent expected inventory" -Actual $allListed -Expected $expectedAll
Assert-StringListEqual -Label "-ListChecks (default) vs -Scope All" -Actual $defaultListed -Expected $allListed

$unionListed = New-Object System.Collections.Generic.List[string]
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($scopeName in @("Static", "CrossVet", "WindowsUnit", "Smoke", "Service")) {
    $listed = Invoke-CheckListInProcess -Scopes @($scopeName)
    Assert-StringListEqual -Label "-ListChecks -Scope $scopeName" -Actual $listed -Expected $expectedByScope[$scopeName]
    foreach ($id in $listed) {
        if (-not $seen.Add($id)) {
            throw "duplicate check ID '$id' across disjoint scopes (at $scopeName)"
        }
        $unionListed.Add($id)
    }
}
Assert-StringListEqual -Label "union of scopes vs -Scope All" -Actual $unionListed.ToArray() -Expected $allListed

$expectedStaticAndUnit = @($expectedByScope["Static"] + $expectedByScope["WindowsUnit"])
Assert-StringListEqual -Label "comma-separated Static,WindowsUnit" `
    -Actual (Invoke-CheckListInProcess -Scopes @("Static,WindowsUnit")) `
    -Expected $expectedStaticAndUnit
Assert-StringListEqual -Label "array Static WindowsUnit" `
    -Actual (Invoke-CheckListInProcess -Scopes @("Static", "WindowsUnit")) `
    -Expected $expectedStaticAndUnit
Assert-StringListEqual -Label "reverse-order deterministic WindowsUnit,Static" `
    -Actual (Invoke-CheckListInProcess -Scopes @("WindowsUnit,Static")) `
    -Expected $expectedStaticAndUnit
Assert-StringListEqual -Label "duplicate scope Static,Static" `
    -Actual (Invoke-CheckListInProcess -Scopes @("Static,Static")) `
    -Expected $expectedByScope["Static"]
Assert-StringListEqual -Label "duplicate scope All,Static" `
    -Actual (Invoke-CheckListInProcess -Scopes @("All,Static")) `
    -Expected $expectedAll
Assert-StringListEqual -Label "case-insensitive static,windowsunit" `
    -Actual (Invoke-CheckListInProcess -Scopes @("static,windowsunit")) `
    -Expected $expectedStaticAndUnit
Assert-StringListEqual -Label "case-insensitive ALL" `
    -Actual (Invoke-CheckListInProcess -Scopes @("ALL")) `
    -Expected $expectedAll

Assert-CheckFailsInProcess -Label "invalid scope Bogus" -Invocation { & $checkScript -ListChecks -Scope "Bogus" } -ExpectedError "unknown -Scope 'Bogus'"
Assert-CheckFailsInProcess -Label "invalid scope Static,Bogus" -Invocation { & $checkScript -ListChecks -Scope "Static,Bogus" } -ExpectedError "unknown -Scope 'Bogus'"
Assert-CheckFailsInProcess -Label "empty scope array" -Invocation { & $checkScript -ListChecks -Scope @() } -ExpectedError "invalid -Scope: empty scope list"
Assert-CheckFailsInProcess -Label "null scope" -Invocation { & $checkScript -ListChecks -Scope $null } -ExpectedError "invalid -Scope: empty scope list"
Assert-CheckFailsInProcess -Label "empty scope string" -Invocation { & $checkScript -ListChecks -Scope "" } -ExpectedError "invalid -Scope: empty scope token"
Assert-CheckFailsInProcess -Label "whitespace scope string" -Invocation { & $checkScript -ListChecks -Scope "   " } -ExpectedError "invalid -Scope: empty scope token"
Assert-CheckFailsInProcess -Label "trailing comma scope" -Invocation { & $checkScript -ListChecks -Scope "Static," } -ExpectedError "invalid -Scope: empty scope token"
Assert-CheckFailsInProcess -Label "leading comma scope" -Invocation { & $checkScript -ListChecks -Scope ",Static" } -ExpectedError "invalid -Scope: empty scope token"
Assert-CheckFailsInProcess -Label "middle empty scope token" -Invocation { & $checkScript -ListChecks -Scope "Static, ,WindowsUnit" } -ExpectedError "invalid -Scope: empty scope token"

Assert-CheckFailsInProcess -Label "-Scope Static -Fast" -Invocation { & $checkScript -Scope "Static" -Fast } -ExpectedError "cannot combine -Scope or -ListChecks.*-Fast"
Assert-CheckFailsInProcess -Label "-Scope Smoke -LintOnly" -Invocation { & $checkScript -Scope "Smoke" -LintOnly } -ExpectedError "cannot combine -Scope or -ListChecks.*-LintOnly"
Assert-CheckFailsInProcess -Label "-Scope WindowsUnit -Pkg ./internal/obs" -Invocation { & $checkScript -Scope "WindowsUnit" -Pkg "./internal/obs" } -ExpectedError "cannot combine -Scope or -ListChecks.*-Pkg"
Assert-CheckFailsInProcess -Label "-Scope Static -Smoke" -Invocation { & $checkScript -Scope "Static" -Smoke } -ExpectedError "cannot combine -Scope or -ListChecks.*-Smoke"
Assert-CheckFailsInProcess -Label "-Scope Static -Fuzz" -Invocation { & $checkScript -Scope "Static" -Fuzz } -ExpectedError "cannot combine -Scope or -ListChecks.*-Fuzz"
Assert-CheckFailsInProcess -Label "-Scope Static -Race" -Invocation { & $checkScript -Scope "Static" -Race } -ExpectedError "cannot combine -Scope or -ListChecks.*-Race"
Assert-CheckFailsInProcess -Label "-Scope Static -Linux" -Invocation { & $checkScript -Scope "Static" -Linux } -ExpectedError "cannot combine -Scope or -ListChecks.*-Linux"
Assert-CheckFailsInProcess -Label "-Scope Static -E2E Foo" -Invocation { & $checkScript -Scope "Static" -E2E "Foo" } -ExpectedError "cannot combine -Scope or -ListChecks.*-E2E"
Assert-CheckFailsInProcess -Label "-Scope Static -Run TestFoo" -Invocation { & $checkScript -Scope "Static" -Run "TestFoo" } -ExpectedError "cannot combine -Scope or -ListChecks.*-Run"
Assert-CheckFailsInProcess -Label "-ListChecks -Fast" -Invocation { & $checkScript -ListChecks -Fast } -ExpectedError "cannot combine -Scope or -ListChecks.*-Fast"
Assert-CheckFailsInProcess -Label "-ListChecks -Smoke" -Invocation { & $checkScript -ListChecks -Smoke } -ExpectedError "cannot combine -Scope or -ListChecks.*-Smoke"
Assert-CheckFailsInProcess -Label "-ListChecks -LintOnly" -Invocation { & $checkScript -ListChecks -LintOnly } -ExpectedError "cannot combine -Scope or -ListChecks.*-LintOnly"
Assert-CheckFailsInProcess -Label "-ListChecks -Fuzz" -Invocation { & $checkScript -ListChecks -Fuzz } -ExpectedError "cannot combine -Scope or -ListChecks.*-Fuzz"
Assert-CheckFailsInProcess -Label "-ListChecks -Race" -Invocation { & $checkScript -ListChecks -Race } -ExpectedError "cannot combine -Scope or -ListChecks.*-Race"
Assert-CheckFailsInProcess -Label "-ListChecks -Linux" -Invocation { & $checkScript -ListChecks -Linux } -ExpectedError "cannot combine -Scope or -ListChecks.*-Linux"
Assert-CheckFailsInProcess -Label "-ListChecks -E2E Foo" -Invocation { & $checkScript -ListChecks -E2E "Foo" } -ExpectedError "cannot combine -Scope or -ListChecks.*-E2E"
Assert-CheckFailsInProcess -Label "-ListChecks -Pkg ./internal/obs" -Invocation { & $checkScript -ListChecks -Pkg "./internal/obs" } -ExpectedError "cannot combine -Scope or -ListChecks.*-Pkg"
Assert-CheckFailsInProcess -Label "-ListChecks -Run TestFoo" -Invocation { & $checkScript -ListChecks -Run "TestFoo" } -ExpectedError "cannot combine -Scope or -ListChecks.*-Run"
Assert-CheckFailsInProcess -Label "-ListChecks -Fmt" -Invocation { & $checkScript -ListChecks -Fmt } -ExpectedError "cannot combine -Scope or -ListChecks.*-Fmt"

$savedPath = $env:PATH
$savedLocalAppData = $env:LOCALAPPDATA
try {
    $env:PATH = Join-Path $env:SystemRoot "System32"
    $env:LOCALAPPDATA = Join-Path $env:TEMP ("rdp-broker-no-go-" + [guid]::NewGuid().ToString("N"))
    $subOut = Assert-CheckSubprocessExit -Label "subprocess -ListChecks without Go on PATH" -ScriptArgs @("-ListChecks", "-Scope", "All") -ExpectSuccess $true
    Assert-StringListEqual -Label "subprocess -ListChecks output" -Actual $subOut -Expected $expectedAll

    $null = Assert-CheckSubprocessExit -Label "subprocess invalid scope" -ScriptArgs @("-ListChecks", "-Scope", "Bogus") -ExpectSuccess $false -ExpectedError "unknown -Scope 'Bogus'"
    $null = Assert-CheckSubprocessExit -Label "subprocess ambiguous -Scope -Fast" -ScriptArgs @("-Scope", "Static", "-Fast") -ExpectSuccess $false -ExpectedError "cannot combine -Scope or -ListChecks.*-Fast"
}
finally {
    $env:PATH = $savedPath
    $env:LOCALAPPDATA = $savedLocalAppData
}

Write-Host "[test_check_scopes] all $($expectedAll.Count) checks across $($expectedByScope.Count) scopes verified"
