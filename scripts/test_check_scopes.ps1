$ErrorActionPreference = "Stop"

$checkScript = Join-Path $PSScriptRoot "check.ps1"
if (-not (Test-Path -LiteralPath $checkScript)) {
    throw "missing check.ps1 at $checkScript"
}

# Independent expected check inventory (NOT derived from check.ps1).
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
        [scriptblock]$Invocation
    )
    $failed = $false
    try {
        $null = & $Invocation
    }
    catch {
        $failed = $true
    }
    if (-not $failed) {
        throw "$Label unexpectedly succeeded"
    }
}

function Assert-CheckSubprocessExit {
    param(
        [string]$Label,
        [string[]]$ScriptArgs,
        [bool]$ExpectSuccess
    )
    $psExe = Join-Path $PSHOME "powershell.exe"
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
    if ($ExpectSuccess -and $rc -ne 0) {
        throw "$Label failed with exit ${rc}: $($output -join ' | ')"
    }
    if (-not $ExpectSuccess -and $rc -eq 0) {
        throw "$Label unexpectedly exited 0"
    }
    return @($output | ForEach-Object { [string]$_ })
}

# 1. Exact inventory and disjoint union check.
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

# 2. Comma-separated, array, reverse-order, duplicate deduplication, and case-insensitivity.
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

# 3. Invalid scope and empty scope token rejections.
Assert-CheckFailsInProcess -Label "invalid scope Bogus" -Invocation { & $checkScript -ListChecks -Scope "Bogus" }
Assert-CheckFailsInProcess -Label "invalid scope Static,Bogus" -Invocation { & $checkScript -ListChecks -Scope "Static,Bogus" }
Assert-CheckFailsInProcess -Label "empty scope string" -Invocation { & $checkScript -ListChecks -Scope "" }
Assert-CheckFailsInProcess -Label "whitespace scope string" -Invocation { & $checkScript -ListChecks -Scope "   " }
Assert-CheckFailsInProcess -Label "trailing comma scope" -Invocation { & $checkScript -ListChecks -Scope "Static," }
Assert-CheckFailsInProcess -Label "leading comma scope" -Invocation { & $checkScript -ListChecks -Scope ",Static" }
Assert-CheckFailsInProcess -Label "middle empty scope token" -Invocation { & $checkScript -ListChecks -Scope "Static, ,WindowsUnit" }

# 4. Ambiguous -Scope/-ListChecks + legacy execution selector rejections.
Assert-CheckFailsInProcess -Label "-Scope Static -Fast" -Invocation { & $checkScript -Scope "Static" -Fast }
Assert-CheckFailsInProcess -Label "-Scope Smoke -LintOnly" -Invocation { & $checkScript -Scope "Smoke" -LintOnly }
Assert-CheckFailsInProcess -Label "-Scope WindowsUnit -Pkg ./internal/obs" -Invocation { & $checkScript -Scope "WindowsUnit" -Pkg "./internal/obs" }
Assert-CheckFailsInProcess -Label "-Scope Static -Smoke" -Invocation { & $checkScript -Scope "Static" -Smoke }
Assert-CheckFailsInProcess -Label "-Scope Static -Fuzz" -Invocation { & $checkScript -Scope "Static" -Fuzz }
Assert-CheckFailsInProcess -Label "-Scope Static -Race" -Invocation { & $checkScript -Scope "Static" -Race }
Assert-CheckFailsInProcess -Label "-Scope Static -Linux" -Invocation { & $checkScript -Scope "Static" -Linux }
Assert-CheckFailsInProcess -Label "-Scope Static -E2E Foo" -Invocation { & $checkScript -Scope "Static" -E2E "Foo" }
Assert-CheckFailsInProcess -Label "-Scope Static -Run TestFoo" -Invocation { & $checkScript -Scope "Static" -Run "TestFoo" }
Assert-CheckFailsInProcess -Label "-ListChecks -Fast" -Invocation { & $checkScript -ListChecks -Fast }
Assert-CheckFailsInProcess -Label "-ListChecks -Smoke" -Invocation { & $checkScript -ListChecks -Smoke }
Assert-CheckFailsInProcess -Label "-ListChecks -LintOnly" -Invocation { & $checkScript -ListChecks -LintOnly }
Assert-CheckFailsInProcess -Label "-ListChecks -Fmt" -Invocation { & $checkScript -ListChecks -Fmt }

# 5. Subprocess verification: real non-zero exit codes AND pure planning mode with no Go toolchain on PATH.
$savedPath = $env:PATH
$savedLocalAppData = $env:LOCALAPPDATA
try {
    $env:PATH = Join-Path $env:SystemRoot "System32"
    $env:LOCALAPPDATA = Join-Path $env:TEMP ("rdp-broker-no-go-" + [guid]::NewGuid().ToString("N"))
    $subOut = Assert-CheckSubprocessExit -Label "subprocess -ListChecks without Go on PATH" -ScriptArgs @("-ListChecks", "-Scope", "All") -ExpectSuccess $true
    Assert-StringListEqual -Label "subprocess -ListChecks output" -Actual $subOut -Expected $expectedAll

    $null = Assert-CheckSubprocessExit -Label "subprocess invalid scope" -ScriptArgs @("-ListChecks", "-Scope", "Bogus") -ExpectSuccess $false
    $null = Assert-CheckSubprocessExit -Label "subprocess ambiguous -Scope -Fast" -ScriptArgs @("-Scope", "Static", "-Fast") -ExpectSuccess $false
}
finally {
    $env:PATH = $savedPath
    $env:LOCALAPPDATA = $savedLocalAppData
}

Write-Host "[test_check_scopes] all $($expectedAll.Count) checks across $($expectedByScope.Count) scopes verified"
