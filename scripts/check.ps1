param(
    [switch]$Fast,
    [switch]$Smoke,
    [switch]$Fuzz,
    [switch]$Race,
    [switch]$Linux,
    [switch]$LintOnly,
    [switch]$Fmt,
    [string]$E2E = "",
    [string[]]$Pkg = @(),
    [string]$Run = "",
    [string]$FuzzTime = "3s",
    [string[]]$Scope = @(),
    [switch]$ListChecks
)

$ErrorActionPreference = "Stop"

$scopeExplicit = $PSBoundParameters.ContainsKey('Scope')
$canonicalScopes = @("Static", "CrossVet", "WindowsUnit", "Smoke", "Service")
$scopeAliasMap = @{
    "all"         = "All"
    "static"      = "Static"
    "crossvet"    = "CrossVet"
    "windowsunit" = "WindowsUnit"
    "smoke"       = "Smoke"
    "service"     = "Service"
}

function Resolve-CheckScopes {
    param(
        [string[]]$RawScopes,
        [bool]$Explicit
    )
    $selected = New-Object 'System.Collections.Generic.HashSet[string]'
    if (-not $Explicit) {
        foreach ($s in $canonicalScopes) { [void]$selected.Add($s) }
        return $selected
    }
    if ($null -eq $RawScopes -or $RawScopes.Count -eq 0) {
        throw "invalid -Scope: empty scope list (valid scopes: All, $($canonicalScopes -join ', '))"
    }
    foreach ($entry in $RawScopes) {
        if ($null -eq $entry) {
            throw "invalid -Scope: empty scope token (valid scopes: All, $($canonicalScopes -join ', '))"
        }
        foreach ($part in ($entry -split ',')) {
            $token = $part.Trim()
            if ([string]::IsNullOrWhiteSpace($token)) {
                throw "invalid -Scope: empty scope token (valid scopes: All, $($canonicalScopes -join ', '))"
            }
            $canonical = $scopeAliasMap[$token.ToLowerInvariant()]
            if (-not $canonical) {
                throw "unknown -Scope '$token' (valid scopes: All, $($canonicalScopes -join ', '))"
            }
            if ($canonical -eq "All") {
                foreach ($s in $canonicalScopes) { [void]$selected.Add($s) }
            } else {
                [void]$selected.Add($canonical)
            }
        }
    }
    if ($selected.Count -eq 0) {
        throw "invalid -Scope: empty scope list (valid scopes: All, $($canonicalScopes -join ', '))"
    }
    return $selected
}

if ($scopeExplicit -or $ListChecks) {
    $legacyConflicts = New-Object System.Collections.Generic.List[string]
    if ($Fast) { $legacyConflicts.Add("-Fast") }
    if ($Smoke) { $legacyConflicts.Add("-Smoke") }
    if ($LintOnly) { $legacyConflicts.Add("-LintOnly") }
    if ($Fuzz) { $legacyConflicts.Add("-Fuzz") }
    if ($Race) { $legacyConflicts.Add("-Race") }
    if ($Linux) { $legacyConflicts.Add("-Linux") }
    if (-not [string]::IsNullOrWhiteSpace($E2E) -or $PSBoundParameters.ContainsKey('E2E')) { $legacyConflicts.Add("-E2E") }
    if ($Pkg.Count -gt 0 -or $PSBoundParameters.ContainsKey('Pkg')) { $legacyConflicts.Add("-Pkg") }
    if (-not [string]::IsNullOrWhiteSpace($Run) -or $PSBoundParameters.ContainsKey('Run')) { $legacyConflicts.Add("-Run") }
    if ($ListChecks -and $Fmt) { $legacyConflicts.Add("-Fmt") }
    if ($legacyConflicts.Count -gt 0) {
        throw "cannot combine -Scope or -ListChecks with legacy selector(s): $($legacyConflicts -join ', ')"
    }
}

$selectedScopeSet = $null
if ($scopeExplicit -or $ListChecks) {
    $selectedScopeSet = Resolve-CheckScopes -RawScopes $Scope -Explicit:$scopeExplicit
}

$checkRegistry = @(
    [pscustomobject]@{ Id = "static.powershell-syntax"; Scope = "Static"; InModDir = $false }
    [pscustomobject]@{ Id = "static.shell-lint"; Scope = "Static"; InModDir = $false }
    [pscustomobject]@{ Id = "static.gofmt"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.glossary"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.go-vet-host"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.dead-internal"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.test-wildcard-bind"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.workflow-action-pins"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.installers"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.error-string-match"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.package-hook-vars"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.write-timeout-zero"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.raw-os-executable"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.windows-tempdir"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.tui-toast-assign"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.win-extended-path"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.throwaway-logstore"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.syscall-socket-errno"; Scope = "Static"; InModDir = $true }
    [pscustomobject]@{ Id = "static.check-scopes"; Scope = "Static"; InModDir = $false }
    [pscustomobject]@{ Id = "crossvet.go-vet-targets"; Scope = "CrossVet"; InModDir = $true }
    [pscustomobject]@{ Id = "windowsunit.go-test"; Scope = "WindowsUnit"; InModDir = $true }
    [pscustomobject]@{ Id = "smoke.loopback"; Scope = "Smoke"; InModDir = $false }
    [pscustomobject]@{ Id = "service.windows-lifecycle"; Scope = "Service"; InModDir = $false }
)

if ($ListChecks) {
    foreach ($entry in $checkRegistry) {
        if ($selectedScopeSet.Contains($entry.Scope)) {
            Write-Output $entry.Id
        }
    }
    return
}

if (-not [string]::IsNullOrWhiteSpace($E2E) -and (-not [string]::IsNullOrWhiteSpace($Run) -or $Pkg.Count -gt 0)) {
    throw "cannot combine -E2E with -Run or -Pkg"
}

function Invoke-GoTestWithTimingWarn {
    param(
        [string[]]$TestArgs,
        [switch]$RequireTests
    )
    $lines = New-Object System.Collections.Generic.List[string]
    & go @TestArgs | ForEach-Object {
        Write-Host $_
        $lines.Add([string]$_)
    }
    $rc = $LASTEXITCODE
    if ($rc -ne 0) {
        throw "go test failed with exit $rc"
    }
    $ranAnyPackageTests = $false
    foreach ($line in $lines) {
        if ($line -match '^ok\s+(\S+)\s+([0-9]+(?:\.[0-9]+)?)s\b') {
            if ($line -notmatch '\[no tests to run\]') {
                $ranAnyPackageTests = $true
            }
            $pkgName = $Matches[1]
            $sec = [double]$Matches[2]
            $threshold = if ($pkgName -match '/internal/(updater|e2e)($|/)') { 35.0 } else { 15.0 }
            if ($sec -gt $threshold) {
                Write-Warning "[check][warn] slow test package $pkgName took ${sec}s (threshold ${threshold}s)"
            }
        }
    }
    if ($RequireTests -and -not $ranAnyPackageTests) {
        throw "go test matched no tests in any package ([no tests to run])"
    }
}

function Resolve-GoBin {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { return }
    if ($env:LOCALAPPDATA) {
        $fallback = Join-Path $env:LOCALAPPDATA "go-sdk\go\bin"
        if (Test-Path (Join-Path $fallback "go.exe")) {
            $env:PATH = "$fallback;$env:PATH"
            return
        }
    }
    throw "go not found on PATH or under `$env:LOCALAPPDATA\go-sdk\go\bin"
}

function Test-NativeRaceToolchain {
    $cc = $env:CC
    if ([string]::IsNullOrWhiteSpace($cc)) {
        $cc = (& go env CC).Trim()
    }
    if ([string]::IsNullOrWhiteSpace($cc)) {
        $cc = "gcc"
    }
    $ccCmd = Get-Command $cc -ErrorAction SilentlyContinue
    return [bool]($ccCmd -or (Test-Path $cc))
}

function Test-WSLRaceToolchain {
    $wsl = Get-Command wsl -ErrorAction SilentlyContinue
    if (-not $wsl) { return $false }
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $probeCmd = 'export PATH="/usr/local/go/bin:$HOME/go/bin:$HOME/.local/go/bin:$PATH" && command -v go >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1'
        & wsl -e bash -lc $probeCmd *> $null
        return ($LASTEXITCODE -eq 0)
    }
    finally {
        $global:LASTEXITCODE = 0
        $ErrorActionPreference = $prev
    }
}

function Invoke-WSLRaceTests {
    param(
        [string]$ModuleDir,
        [string[]]$Targets
    )
    $winPath = ($ModuleDir -replace '\\', '/')
    $wslPath = (& wsl -e wslpath -a $winPath).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslPath)) {
        throw "failed to translate '$ModuleDir' via wslpath"
    }
    $targetArgs = ($Targets -join " ")
    Write-Host "[check] go test -race -count=1 (via WSL: $targetArgs)"
    $raceScript = 'export PATH="/usr/local/go/bin:$HOME/go/bin:$HOME/.local/go/bin:$PATH" && cd "$1" && shift && go test -race -timeout=240s -count=1 "$@"'
    & wsl -e bash -lc $raceScript bash $wslPath @Targets
    if ($LASTEXITCODE -ne 0) { throw "WSL go test -race failed with exit $LASTEXITCODE" }
}

function Invoke-WSLLinuxTests {
    param(
        [string]$ModuleDir,
        [string[]]$Targets
    )
    $wsl = Get-Command wsl -ErrorAction SilentlyContinue
    if (-not $wsl) {
        throw "wsl not found; -Linux requires WSL on Windows"
    }
    $tmpDir = Join-Path $env:TEMP ("rdp-broker-linux-tests-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

    $savedCgo = $env:CGO_ENABLED
    $savedGOOS = $env:GOOS
    $savedGOARCH = $env:GOARCH
    try {
        $env:CGO_ENABLED = "0"
        $env:GOOS = "linux"
        $env:GOARCH = "amd64"
        $ran = 0
        foreach ($pkg in $Targets) {
            $pkgDir = (& go list -f '{{.Dir}}' $pkg).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($pkgDir)) {
                throw "go list failed for $pkg (exit $LASTEXITCODE)"
            }
            $safeName = ($pkg -replace '[^A-Za-z0-9._-]+', '_').Trim('_')
            if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = "root" }
            $binName = "rdp-broker-$safeName.test"
            $winBin = Join-Path $tmpDir $binName

            Write-Host "[check] linux/amd64 compile $pkg"
            & go test -c -o $winBin $pkg
            if ($LASTEXITCODE -ne 0) { throw "linux go test -c $pkg failed with exit $LASTEXITCODE" }
            if (-not (Test-Path $winBin)) { continue }

            $ran++
            $wslBin = (& wsl -e wslpath -a ($winBin -replace '\\', '/')).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslBin)) {
                throw "failed to translate '$winBin' via wslpath"
            }
            $wslPkgDir = (& wsl -e wslpath -a ($pkgDir -replace '\\', '/')).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslPkgDir)) {
                throw "failed to translate '$pkgDir' via wslpath"
            }

            Write-Host "[check] linux/amd64 run (via WSL) $pkg"
            $wslRunnerWin = Join-Path $tmpDir "wsl-run.sh"
            $bashScript = @'
#!/bin/bash
set -eu
tmpbin="$(mktemp "/tmp/${1}.XXXXXX")" || exit 1
trap 'rm -f "$tmpbin"' EXIT
cp "$2" "$tmpbin"
chmod +x "$tmpbin"
cd "$3"
"$tmpbin" -test.count=1 -test.timeout=120s
'@
            [System.IO.File]::WriteAllText($wslRunnerWin, ($bashScript -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
            $wslRunnerPath = (& wsl -e wslpath -a ($wslRunnerWin -replace '\\', '/')).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslRunnerPath)) {
                throw "failed to translate '$wslRunnerWin' via wslpath"
            }
            & wsl -e bash $wslRunnerPath $binName $wslBin $wslPkgDir
            if ($LASTEXITCODE -ne 0) { throw "WSL linux test for $pkg failed with exit $LASTEXITCODE" }
        }
        if ($ran -eq 0) {
            throw "no Linux test binaries built for targets: $($Targets -join ' ')"
        }
    }
    finally {
        if ($null -eq $savedCgo) { Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue } else { $env:CGO_ENABLED = $savedCgo }
        if ($null -eq $savedGOOS) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $savedGOOS }
        if ($null -eq $savedGOARCH) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $savedGOARCH }
        if (Test-Path $tmpDir) {
            Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
        }
    }
}

function Fail-MissingRaceToolchain {
    $cc = $env:CC
    if ([string]::IsNullOrWhiteSpace($cc)) {
        $cc = (& go env CC).Trim()
    }
    if ([string]::IsNullOrWhiteSpace($cc)) {
        $cc = "gcc"
    }
    $wslCmd = if ($modDir -eq $repoRoot) { "go test -race -count=1 ./..." } else { "cd rdp-broker && go test -race -count=1 ./..." }
    [Console]::Error.WriteLine(@"
[check] -Race requires CGO and a C compiler ('$cc' was not found on PATH, and WSL does not have both go and gcc installed).
To run the Go race detector on Windows, either:
  1) Install MinGW-w64 / MSYS2 gcc (e.g. 'winget install BrechtSanders.WinLibs.POSIX.UCRT') and ensure gcc.exe is on PATH, then re-run:
     powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Race
  2) Or install Go + gcc inside WSL Ubuntu and re-run -Race (it will auto-dispatch to WSL):
     wsl bash -lc "$wslCmd"
"@)
    exit 1
}

Resolve-GoBin

$repoRoot = Split-Path -Parent $PSScriptRoot
$modDir = if (Test-Path (Join-Path $repoRoot "go.mod")) { $repoRoot } else { Join-Path $repoRoot "rdp-broker" }
$installContribDir = Join-Path $modDir "contrib\install"

function Invoke-RegisteredCheck {
    param(
        [string]$CheckId
    )
    switch ($CheckId) {
        "static.powershell-syntax" {
            Write-Host "[check] PowerShell script syntax"
            $psFiles = @()
            $psFiles += Get-ChildItem -Path $PSScriptRoot -Filter "*.ps1"
            if (Test-Path $installContribDir) {
                $psFiles += Get-ChildItem -Path $installContribDir -Filter "*.ps1"
            }
            foreach ($psFile in $psFiles) {
                $parseErrors = $null
                $psAst = [System.Management.Automation.Language.Parser]::ParseFile($psFile.FullName, [ref]$null, [ref]$parseErrors)
                if ($parseErrors -and $parseErrors.Count -gt 0) {
                    $parseErrors | ForEach-Object { Write-Host "$($psFile.Name):$($_.Extent.StartLineNumber): $($_.Message)" }
                    throw "PowerShell syntax error(s) in $($psFile.Name)"
                }
                $badTypeAsts = $psAst.FindAll({
                    param($node)
                    if ($node -is [System.Management.Automation.Language.TypeExpressionAst]) {
                        return $node.TypeName.FullName -ieq 'System.IO.FileSystemRights'
                    }
                    if ($node -is [System.Management.Automation.Language.TypeConstraintAst]) {
                        return $node.TypeName.FullName -ieq 'System.IO.FileSystemRights'
                    }
                    return $false
                }, $true)
                foreach ($bt in $badTypeAsts) {
                    if ($bt.Extent.StartScriptPosition.Line -notmatch '#\s*check:allow-io-filesystemrights') {
                        Write-Host "$($psFile.FullName):$($bt.Extent.StartLineNumber): $($bt.Extent.Text)"
                        throw "invalid System.IO FileSystemRights type reference in $($psFile.Name) (use System.Security.AccessControl.FileSystemRights)"
                    }
                }
                if ((Test-Path $installContribDir) -and $psFile.DirectoryName -ieq $installContribDir) {
                    $fnDefs = $psAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
                    $cmdAsts = $psAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
                    foreach ($fnDef in $fnDefs) {
                        if ($fnDef.Extent.StartScriptPosition.Line -match '#\s*check:allow-unused-func') { continue }
                        $usedOutsideSelf = $false
                        foreach ($cmdAst in $cmdAsts) {
                            $cmdName = $cmdAst.GetCommandName()
                            if (-not $cmdName -or $cmdName -ine $fnDef.Name) { continue }
                            if ($cmdAst.Extent.StartOffset -lt $fnDef.Extent.StartOffset -or $cmdAst.Extent.EndOffset -gt $fnDef.Extent.EndOffset) {
                                $usedOutsideSelf = $true
                                break
                            }
                        }
                        if (-not $usedOutsideSelf) {
                            throw "unused function '$($fnDef.Name)' in $($psFile.Name):$($fnDef.Extent.StartLineNumber) (remove it or annotate # check:allow-unused-func)"
                        }
                    }
                }
            }
        }
        "static.shell-lint" {
            $shFiles = @()
            if (Test-Path $installContribDir) {
                $shFiles += Get-ChildItem -Path $installContribDir -Filter "*.sh"
            }
            $shFiles += Get-ChildItem -LiteralPath (Join-Path $repoRoot "contrib\openwrt") -Filter "*.sh"
            $shFiles += Get-ChildItem -LiteralPath $PSScriptRoot -Filter "*openwrt.sh"
            $shFiles += Get-Item -LiteralPath (Join-Path $repoRoot "contrib\openwrt\rdp-broker\files\rdp-broker.init")
            $shFiles += Get-Item -LiteralPath (Join-Path $repoRoot "contrib\openwrt\rdp-broker\files\luci\rpcd")
            $preCommitHook = Join-Path $repoRoot ".githooks\pre-commit"
            if (Test-Path $preCommitHook) {
                $shFiles += Get-Item -Path $preCommitHook
            }
            if ($shFiles.Count -gt 0) {
                Write-Host "[check] shell script chmod fail-closed & syntax check"
                $chmodHits = $shFiles | Select-String -Pattern '\bchmod\b[^\r\n]*\|\|\s*true' |
                    Where-Object { $_.Line -notmatch '#\s*check:allow-chmod-ignore' }
                if ($chmodHits) {
                    $chmodHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                    throw "fail-open chmod (... || true) found in shell script (fail closed or annotate # check:allow-chmod-ignore)"
                }

                $useWSLSh = $false
                $useNativeSh = $false
                $wslCmdInfo = Get-Command wsl -ErrorAction SilentlyContinue
                if ($wslCmdInfo) {
                    $prevErr = $ErrorActionPreference
                    $ErrorActionPreference = "Continue"
                    try {
                        & wsl -e sh -c "exit 0" *> $null
                        if ($LASTEXITCODE -eq 0) { $useWSLSh = $true }
                    }
                    finally {
                        $global:LASTEXITCODE = 0
                        $ErrorActionPreference = $prevErr
                    }
                }
                if (-not $useWSLSh -and (Get-Command sh -ErrorAction SilentlyContinue)) {
                    $useNativeSh = $true
                }
                if ($useWSLSh -or $useNativeSh) {
                    foreach ($shFile in $shFiles) {
                        if ($useWSLSh) {
                            $wslShPath = (& wsl -e wslpath -a ($shFile.FullName -replace '\\', '/')).Trim()
                            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($wslShPath)) {
                                throw "failed to translate '$($shFile.FullName)' via wslpath"
                            }
                            & wsl -e sh -n $wslShPath
                        } else {
                            & sh -n $shFile.FullName
                        }
                        if ($LASTEXITCODE -ne 0) { throw "sh -n syntax check failed for $($shFile.FullName) (exit $LASTEXITCODE)" }
                    }
                } else {
                    Write-Warning "[check][skip] neither WSL sh nor native sh found on PATH; skipping sh -n syntax check"
                }
            }
        }
        "static.gofmt" {
            if ($Fmt) {
                Write-Host "[check] gofmt -w ."
                & gofmt -w .
                if ($LASTEXITCODE -ne 0) { throw "gofmt -w failed with exit $LASTEXITCODE" }
            }

            Write-Host "[check] gofmt -l ."
            $unformatted = & gofmt -l .
            if ($LASTEXITCODE -ne 0) { throw "gofmt failed with exit $LASTEXITCODE" }
            if ($unformatted) {
                Write-Host ($unformatted -join "`n")
                throw "gofmt found unformatted Go files"
            }
        }
        "static.glossary" {
            $glossaryPath = Join-Path $repoRoot "GLOSSARY.md"
            if (Test-Path $glossaryPath) {
                Write-Host "[check] glossary avoided-terms check"
                $skipGeneric = @("ticket", "epoch")
                $banned = @()
                foreach ($line in Get-Content $glossaryPath) {
                    if ($line -match '_Avoid_:\s*(.+)$') {
                        $raw = $Matches[1] -replace '\([^)]*\)', '' -replace '\.\s*$', ''
                        foreach ($part in ($raw -split ',')) {
                            $term = $part.Trim()
                            if ($term -and ($skipGeneric -notcontains $term)) {
                                $banned += [regex]::Escape($term)
                            }
                        }
                    }
                }
                if ($banned.Count -eq 0) { throw "no avoided terms parsed from GLOSSARY.md" }
                $pattern = "\b(" + ($banned -join "|") + ")\b"
                $docsPrefix = (Join-Path $repoRoot "docs") + [IO.Path]::DirectorySeparatorChar
                $hits = Get-ChildItem -Path $modDir -Include "*.go","*.md" -Recurse |
                    Where-Object {
                        $_.FullName -ine $glossaryPath -and
                        -not $_.FullName.StartsWith($docsPrefix, [System.StringComparison]::OrdinalIgnoreCase)
                    } |
                    Select-String -Pattern $pattern
                if ($hits) {
                    $hits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                    throw "glossary avoided term(s) found in rdp-broker/"
                }
            }
        }
        "static.go-vet-host" {
            Write-Host "[check] go vet ./..."
            & go vet ./...
            if ($LASTEXITCODE -ne 0) { throw "go vet failed with exit $LASTEXITCODE" }
        }
        "static.dead-internal" {
            Write-Host "[check] dead exported internal/ funcs"
            $deadCheckScript = Join-Path $PSScriptRoot "check_dead_internal.go"
            & go run $deadCheckScript -self-test
            if ($LASTEXITCODE -ne 0) { throw "check_dead_internal -self-test failed" }
            & go run $deadCheckScript .
            if ($LASTEXITCODE -ne 0) { throw "dead exported internal/ func(s) detected" }
        }
        "static.test-wildcard-bind" {
            Write-Host "[check] test wildcard-bind check"
            $wildcardRegex = '(?:\bnet\.Listen(?:Packet|TCP|UDP)?|\bListenPacket)\s*\([^,]+,\s*"(?::|0\.0\.0\.0:|\[::\]:)'
            $wildcardHits = Get-ChildItem -Path $modDir -Include "*_test.go" -Recurse | Select-String -Pattern $wildcardRegex
            if ($wildcardHits) {
                $wildcardHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "wildcard socket bind(s) found in *_test.go (use 127.0.0.1:0, [::1]:0, or httptest to avoid Windows Firewall prompts)"
            }
        }
        "static.workflow-action-pins" {
            $workflowsDir = Join-Path $repoRoot ".github\workflows"
            if (Test-Path $workflowsDir) {
                Write-Host "[check] workflow action SHA-pin check"
                $unpinned = Get-ChildItem -Path $workflowsDir -Include "*.yml","*.yaml" -Recurse |
                    Select-String -Pattern 'uses:\s+[^@\s]+@(?![0-9a-f]{40}\b)'
                if ($unpinned) {
                    $unpinned | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                    throw "unpinned GitHub Action reference(s) found (pin full 40-char commit SHA)"
                }
            }
        }
        "static.installers" {
            if (Test-Path $installContribDir) {
                Write-Host "[check] installer HTTP redirect & release asset matrix check"
                $installerCheckScript = Join-Path $PSScriptRoot "check_installers.go"
                $installerCheckArgs = @("run", $installerCheckScript, "-self-test", "-install-dir", $installContribDir)
                $releaseWorkflow = Join-Path $repoRoot ".github\workflows\release.yml"
                if (Test-Path $releaseWorkflow) {
                    $installerCheckArgs += @("-release-workflow", $releaseWorkflow)
                }
                & go @installerCheckArgs
                if ($LASTEXITCODE -ne 0) { throw "installer check failed with exit $LASTEXITCODE" }
            }
        }
        "static.error-string-match" {
            Write-Host "[check] non-test error-string match check"
            $errStrHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
                Select-String -Pattern 'strings\.Contains\([^,]*\.Error\(\)' |
                Where-Object { $_.Line -notmatch '//\s*check:allow-err-string' }
            if ($errStrHits) {
                $errStrHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "strings.Contains(err.Error(), ...) found in production code (use typed/sentinel errors with errors.Is/errors.As)"
            }
        }
        "static.package-hook-vars" {
            Write-Host "[check] production package-level hook var check"
            $hookHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
                Select-String -Pattern '^var\s+\w*(?:Fn|Hook)\b' |
                Where-Object { $_.Line -notmatch '//\s*check:allow-hook' }
            if ($hookHits) {
                $hookHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "package-level *Fn/*Hook var found in production code (use explicit dependency injection seams)"
            }
        }
        "static.write-timeout-zero" {
            Write-Host "[check] non-test unbounded WriteTimeout check"
            $wtHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
                Select-String -Pattern '\bWriteTimeout\s*:\s*0\b' |
                Where-Object { $_.Line -notmatch '//\s*check:allow-write-timeout-zero' }
            if ($wtHits) {
                $wtHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "unbounded WriteTimeout: 0 found in production code (enforce a deadline or annotate // check:allow-write-timeout-zero)"
            }
        }
        "static.raw-os-executable" {
            Write-Host "[check] raw os.Executable() symlink check"
            $exeFiles = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
                Select-String -Pattern '\bos\.Executable\s*\(' |
                Select-Object -ExpandProperty Path -Unique
            foreach ($exeFile in $exeFiles) {
                $content = Get-Content -Raw $exeFile
                if ($content -notmatch '\bEvalSymlinks\b' -and $content -notmatch '//\s*check:allow-raw-executable') {
                    throw "raw os.Executable() without EvalSymlinks found in $exeFile (resolve symlinks or annotate // check:allow-raw-executable)"
                }
            }
        }
        "static.windows-tempdir" {
            Write-Host "[check] Windows os.TempDir() canonicalization check"
            $winTempFiles = Get-ChildItem -Path $modDir -Include "*_windows.go" -Exclude "*_test.go" -Recurse |
                Select-String -Pattern '\bos\.TempDir\s*\(' |
                Select-Object -ExpandProperty Path -Unique
            foreach ($tempFile in $winTempFiles) {
                $content = Get-Content -Raw $tempFile
                if ($content -notmatch '\bEvalSymlinks\b' -and $content -notmatch '//\s*check:allow-raw-tempdir') {
                    throw "raw os.TempDir() without EvalSymlinks canonicalization found in $tempFile (resolve 8.3/symlink aliases or annotate // check:allow-raw-tempdir)"
                }
            }
        }
        "static.tui-toast-assign" {
            $tuiDir = Join-Path $modDir "internal\tui"
            if (Test-Path $tuiDir) {
                Write-Host "[check] TUI direct toast assignment check"
                $toastHits = Get-ChildItem -Path $tuiDir -Filter "*.go" |
                    Where-Object { $_.Name -ne "shell.go" -and $_.Name -notlike "*_test.go" } |
                    Select-String -Pattern '\.toast[A-Za-z0-9_]*\s*(?:\+=|=(?!=))' |
                    Where-Object { $_.Line -notmatch '//\s*check:allow-toast-assign' }
                if ($toastHits) {
                    $toastHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                    throw "direct toast field assignment found outside shell.go (use setToast/applyToast/clearToast or annotate // check:allow-toast-assign)"
                }
            }
        }
        "static.win-extended-path" {
            Write-Host "[check] duplicate Windows extended-path prefix check"
            $securefileDir = (Join-Path $modDir "internal\securefile") + [IO.Path]::DirectorySeparatorChar
            $extPathHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
                Where-Object { -not $_.FullName.StartsWith($securefileDir, [System.StringComparison]::OrdinalIgnoreCase) } |
                Select-String -Pattern '(?:"\\\\\\\\\?\\\\|`\\\\\?\\)' |
                Where-Object { $_.Line -notmatch '//\s*check:allow-win-long-path' }
            if ($extPathHits) {
                $extPathHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "raw Windows extended-path literal found outside internal/securefile (use securefile helpers or annotate // check:allow-win-long-path)"
            }
        }
        "static.throwaway-logstore" {
            Write-Host "[check] throwaway LogStore redactor allocation check"
            $throwawayHits = Get-ChildItem -Path $modDir -Include "*.go" -Recurse |
                Select-String -Pattern 'obs\.NewLogStore\([^)]*\)\.Redactor\s*\(' |
                Where-Object { $_.Line -notmatch '//\s*check:allow-throwaway-logstore' }
            if ($throwawayHits) {
                $throwawayHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "throwaway obs.NewLogStore(...).Redactor() allocation found (use &obs.Redactor{} directly or annotate // check:allow-throwaway-logstore)"
            }
        }
        "static.syscall-socket-errno" {
            Write-Host "[check] cross-platform syscall socket-errno check"
            $errnoHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go","*_unix.go","*_linux.go","*_darwin.go","*_windows.go" -Recurse |
                Select-String -Pattern '\bsyscall\.E(?:NOTSOCK|BADF|INVAL|OPNOTSUPP|ACCES)\b' |
                Where-Object { $_.Line -notmatch '//\s*check:allow-syscall-errno' }
            if ($errnoHits) {
                $errnoHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
                throw "POSIX-only syscall socket errno found in OS-agnostic code (handle Windows WSA* errors via internal/transport or annotate // check:allow-syscall-errno)"
            }
        }
        "static.check-scopes" {
            Write-Host "[check] check.ps1 scope registry & planner check"
            & (Join-Path $PSScriptRoot "test_check_scopes.ps1")
            if ($LASTEXITCODE -ne 0) { throw "test_check_scopes.ps1 failed with exit $LASTEXITCODE" }
        }
        "crossvet.go-vet-targets" {
            $hostGOOS = (& go env GOOS).Trim()
            if ($LASTEXITCODE -ne 0) { throw "go env GOOS failed with exit $LASTEXITCODE" }
            $hostGOARCH = (& go env GOARCH).Trim()
            if ($LASTEXITCODE -ne 0) { throw "go env GOARCH failed with exit $LASTEXITCODE" }
            $savedVetGOOS = $env:GOOS
            $savedVetGOARCH = $env:GOARCH
            try {
                foreach ($target in @(@{ OS = "linux"; Arch = "amd64" }, @{ OS = "darwin"; Arch = "arm64" }, @{ OS = "windows"; Arch = "amd64" })) {
                    if ($target.OS -eq $hostGOOS -and $target.Arch -eq $hostGOARCH) { continue }
                    Write-Host "[check] go vet ./... ($($target.OS)/$($target.Arch))"
                    $env:GOOS = $target.OS
                    $env:GOARCH = $target.Arch
                    & go vet ./...
                    if ($LASTEXITCODE -ne 0) { throw "go vet ($($target.OS)/$($target.Arch)) failed with exit $LASTEXITCODE" }
                }
            }
            finally {
                if ($null -eq $savedVetGOOS) { Remove-Item Env:GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $savedVetGOOS }
                if ($null -eq $savedVetGOARCH) { Remove-Item Env:GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $savedVetGOARCH }
            }
        }
        "windowsunit.go-test" {
            Write-Host "[check] go test -count=1 -timeout=240s ./..."
            Invoke-GoTestWithTimingWarn -TestArgs @("test", "-count=1", "-timeout=240s", "./...")
        }
        "smoke.loopback" {
            & (Join-Path $PSScriptRoot "smoke.ps1")
            if ($LASTEXITCODE -ne 0) { throw "smoke.ps1 failed with exit $LASTEXITCODE" }
        }
        "service.windows-lifecycle" {
            & (Join-Path $PSScriptRoot "test_windows_service.ps1")
            if ($LASTEXITCODE -ne 0) { throw "test_windows_service.ps1 failed with exit $LASTEXITCODE" }
        }
        default {
            throw "unknown registered check id: $CheckId"
        }
    }
}

function Invoke-CheckScopes {
    param(
        [System.Collections.Generic.HashSet[string]]$Scopes
    )
    foreach ($entry in $checkRegistry) {
        if (-not $Scopes.Contains($entry.Scope)) { continue }
        if ($entry.InModDir) {
            Push-Location $modDir
            try {
                Invoke-RegisteredCheck -CheckId $entry.Id
            }
            finally {
                Pop-Location
            }
        } else {
            Invoke-RegisteredCheck -CheckId $entry.Id
        }
    }
}

if ($scopeExplicit) {
    Invoke-CheckScopes -Scopes $selectedScopeSet
    return
}

# Legacy flag dispatcher (unchanged when -Scope is omitted).
if ($Pkg.Count -gt 0) {
    $Pkg = @($Pkg | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}

$useNativeRace = $false
$useWSLRace = $false
if ($Race) {
    if (Test-NativeRaceToolchain) {
        $useNativeRace = $true
    } elseif (Test-WSLRaceToolchain) {
        $useWSLRace = $true
    } else {
        Fail-MissingRaceToolchain
    }
}

$legacyStaticAndVet = New-Object 'System.Collections.Generic.HashSet[string]'
[void]$legacyStaticAndVet.Add("Static")
[void]$legacyStaticAndVet.Add("CrossVet")
Invoke-CheckScopes -Scopes $legacyStaticAndVet

Push-Location $modDir
try {
    $unitPkgs = @(& go list ./... | Where-Object { $_ -notmatch '/internal/e2e($|/)' })
    if ($LASTEXITCODE -ne 0 -or $unitPkgs.Count -eq 0) {
        throw "go list ./... failed to resolve unit packages"
    }

    $linuxTargets = @()
    if ($Linux) {
        if ($Fast) {
            $osFiles = Get-ChildItem -Path $modDir -Include "*.go" -Recurse |
                Select-String -Pattern '(//go:build.*(!windows|\bunix\b|\blinux\b)|\bruntime\.GOOS\b)' |
                Select-Object -ExpandProperty Path -Unique
            $linuxTargets = @($osFiles | ForEach-Object {
                $dir = Split-Path -Parent $_
                if ($dir.Length -le $modDir.Length) { "." } else { "./" + ($dir.Substring($modDir.Length).TrimStart('\', '/') -replace '\\', '/') }
            } | Where-Object { $_ -notmatch '^\./internal/e2e($|/)' } | Sort-Object -Unique)
            if (-not $linuxTargets -or $linuxTargets.Count -eq 0) {
                throw "no OS-sensitive packages found under $modDir"
            }
        } else {
            $linuxTargets = $unitPkgs
        }
    }

    if ($Race) {
        $raceTargets = if ($Fast) { $unitPkgs } else { @("./...") }
        if ($useWSLRace) {
            Invoke-WSLRaceTests -ModuleDir $modDir -Targets $raceTargets
        } else {
            $savedCgo = $env:CGO_ENABLED
            $env:CGO_ENABLED = "1"
            try {
                Write-Host "[check] go test -race -timeout=240s -count=1 ($($raceTargets -join ' '))"
                & go test -race -timeout=240s -count=1 @raceTargets
                if ($LASTEXITCODE -ne 0) { throw "go test -race failed with exit $LASTEXITCODE" }
            }
            finally {
                if ($null -eq $savedCgo) {
                    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
                } else {
                    $env:CGO_ENABLED = $savedCgo
                }
            }
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($E2E)) {
        if ($Fast) {
            Write-Host "[check] go test -count=1 -timeout=120s (unit packages)"
            Invoke-GoTestWithTimingWarn -TestArgs (@("test", "-count=1", "-timeout=120s") + $unitPkgs)
        }
        Write-Host "[check] go test -count=1 -timeout=240s ./internal/e2e -run $E2E"
        Invoke-GoTestWithTimingWarn -TestArgs @("test", "-count=1", "-timeout=240s", "./internal/e2e", "-run", $E2E) -RequireTests
    } elseif (($Pkg.Count -gt 0 -or -not [string]::IsNullOrWhiteSpace($Run)) -and [string]::IsNullOrWhiteSpace($E2E)) {
        $targetPkgs = if ($Pkg.Count -gt 0) { $Pkg } else { @("./...") }
        $targetedArgs = @("test", "-count=1", "-timeout=120s")
        $hasRun = -not [string]::IsNullOrWhiteSpace($Run)
        if ($hasRun) {
            $targetedArgs += @("-v", "-run", $Run)
        }
        $targetedArgs += $targetPkgs
        Write-Host "[check] go $($targetedArgs -join ' ')"
        Invoke-GoTestWithTimingWarn -TestArgs $targetedArgs -RequireTests:$hasRun
    } elseif ($Fast -and -not $Linux) {
        Write-Host "[check] go test -count=1 -timeout=120s (unit packages)"
        Invoke-GoTestWithTimingWarn -TestArgs (@("test", "-count=1", "-timeout=120s") + $unitPkgs)
    } elseif ($LintOnly -and -not $Fuzz -and -not $Smoke -and -not $Linux) {
        Write-Host "[check] lint-only mode: static checks passed"
    } elseif ($Linux -and -not $Smoke -and -not $Fuzz) {
        Write-Host "[check] -Linux mode: skipping host go test in favor of WSL Linux unit tests"
    } elseif (-not $Fuzz -or $Smoke) {
        Write-Host "[check] go test -count=1 -timeout=240s ./..."
        Invoke-GoTestWithTimingWarn -TestArgs @("test", "-count=1", "-timeout=240s", "./...")
    }

    if ($Linux) {
        Invoke-WSLLinuxTests -ModuleDir $modDir -Targets $linuxTargets
    }

    if ($Fuzz) {
        $fuzzFiles = Get-ChildItem -Path $modDir -Include "*_test.go" -Recurse |
            Select-String -Pattern '^\s*func\s+Fuzz\w+\s*\(' |
            Select-Object -ExpandProperty Path -Unique
        $fuzzPackages = $fuzzFiles | ForEach-Object {
            $dir = Split-Path -Parent $_
            $rel = $dir.Substring($modDir.Length).TrimStart('\', '/') -replace '\\', '/'
            "./" + $rel
        } | Sort-Object -Unique
        if (-not $fuzzPackages -or $fuzzPackages.Count -eq 0) {
            throw "no packages containing Fuzz* targets found under $modDir"
        }
        foreach ($pkg in $fuzzPackages) {
            $listed = & go test -list '^Fuzz' $pkg
            if ($LASTEXITCODE -ne 0) { throw "go test -list '^Fuzz' $pkg failed with exit $LASTEXITCODE" }
            $targets = $listed | Where-Object { $_ -match '^Fuzz\w+$' } | ForEach-Object { $_.Trim() }
            if (-not $targets) {
                throw "no Fuzz* targets found in $pkg"
            }
            foreach ($target in $targets) {
                Write-Host "[check] fuzz $pkg :: $target (-fuzztime=$FuzzTime)"
                $fuzzRegex = '^' + $target + '$'
                & go test -run '^$' "-fuzz=$fuzzRegex" "-fuzztime=$FuzzTime" $pkg
                if ($LASTEXITCODE -ne 0) { throw "fuzz target $target in $pkg failed with exit $LASTEXITCODE" }
            }
        }
    }
}
finally {
    Pop-Location
}

if ($Smoke) {
    & (Join-Path $PSScriptRoot "smoke.ps1")
    if ($LASTEXITCODE -ne 0) { throw "smoke.ps1 failed with exit $LASTEXITCODE" }
}
