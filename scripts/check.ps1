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
    [string]$FuzzTime = "3s"
)

$ErrorActionPreference = "Stop"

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
    $noTestsMatched = $false
    foreach ($line in $lines) {
        if ($line -match '\[no tests to run\]') {
            $noTestsMatched = $true
        }
        if ($line -match '^ok\s+(\S+)\s+([0-9]+(?:\.[0-9]+)?)s\b') {
            $pkgName = $Matches[1]
            $sec = [double]$Matches[2]
            $threshold = if ($pkgName -match '/internal/(updater|e2e)($|/)') { 35.0 } else { 15.0 }
            if ($sec -gt $threshold) {
                Write-Warning "[check][warn] slow test package $pkgName took ${sec}s (threshold ${threshold}s)"
            }
        }
    }
    if ($RequireTests -and $noTestsMatched) {
        throw "go test matched no tests ([no tests to run])"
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
    $raceCmd = 'export PATH="/usr/local/go/bin:$HOME/go/bin:$HOME/.local/go/bin:$PATH" && cd ''' + $wslPath + ''' && go test -race -count=1 ' + $targetArgs
    & wsl -e bash -lc $raceCmd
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
            $bashCmd = 'tmpbin="/tmp/' + $binName + '"; trap ''rm -f "$tmpbin"'' EXIT; cp "' + $wslBin + '" "$tmpbin" && chmod +x "$tmpbin" && cd "' + $wslPkgDir + '" && "$tmpbin" -test.count=1'
            & wsl -e bash -lc $bashCmd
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

$repoRoot = Split-Path -Parent $PSScriptRoot
$modDir = if (Test-Path (Join-Path $repoRoot "go.mod")) { $repoRoot } else { Join-Path $repoRoot "rdp-broker" }

Write-Host "[check] PowerShell script syntax"
foreach ($psFile in Get-ChildItem -Path $PSScriptRoot -Filter "*.ps1") {
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($psFile.FullName, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        $parseErrors | ForEach-Object { Write-Host "$($psFile.Name):$($_.Extent.StartLineNumber): $($_.Message)" }
        throw "PowerShell syntax error(s) in $($psFile.Name)"
    }
}

Push-Location $modDir
try {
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
        $hits = Get-ChildItem -Path $modDir -Include "*.go","*.md" -Recurse | Select-String -Pattern $pattern
        if ($hits) {
            $hits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
            throw "glossary avoided term(s) found in rdp-broker/"
        }
    }

    Write-Host "[check] go vet ./..."
    & go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet failed with exit $LASTEXITCODE" }

    Write-Host "[check] dead exported internal/ funcs"
    $deadCheckScript = Join-Path $PSScriptRoot "check_dead_internal.go"
    & go run $deadCheckScript -self-test
    if ($LASTEXITCODE -ne 0) { throw "check_dead_internal -self-test failed" }
    & go run $deadCheckScript .
    if ($LASTEXITCODE -ne 0) { throw "dead exported internal/ func(s) detected" }

    Write-Host "[check] test wildcard-bind check"
    $wildcardRegex = '(?:\bnet\.Listen(?:Packet|TCP|UDP)?|\bListenPacket)\s*\([^,]+,\s*"(?::|0\.0\.0\.0:|\[::\]:)'
    $wildcardHits = Get-ChildItem -Path $modDir -Include "*_test.go" -Recurse | Select-String -Pattern $wildcardRegex
    if ($wildcardHits) {
        $wildcardHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
        throw "wildcard socket bind(s) found in *_test.go (use 127.0.0.1:0, [::1]:0, or httptest to avoid Windows Firewall prompts)"
    }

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

    Write-Host "[check] non-test error-string match check"
    $errStrHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
        Select-String -Pattern 'strings\.Contains\([^,]*\.Error\(\)' |
        Where-Object { $_.Line -notmatch '//\s*check:allow-err-string' }
    if ($errStrHits) {
        $errStrHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
        throw "strings.Contains(err.Error(), ...) found in production code (use typed/sentinel errors with errors.Is/errors.As)"
    }

    Write-Host "[check] production package-level hook var check"
    $hookHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
        Select-String -Pattern '^var\s+\w*(?:Fn|Hook)\b' |
        Where-Object { $_.Line -notmatch '//\s*check:allow-hook' }
    if ($hookHits) {
        $hookHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
        throw "package-level *Fn/*Hook var found in production code (use explicit dependency injection seams)"
    }

    Write-Host "[check] non-test unbounded WriteTimeout check"
    $wtHits = Get-ChildItem -Path $modDir -Include "*.go" -Exclude "*_test.go" -Recurse |
        Select-String -Pattern '\bWriteTimeout\s*:\s*0\b' |
        Where-Object { $_.Line -notmatch '//\s*check:allow-write-timeout-zero' }
    if ($wtHits) {
        $wtHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
        throw "unbounded WriteTimeout: 0 found in production code (enforce a deadline or annotate // check:allow-write-timeout-zero)"
    }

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

    $tuiDir = Join-Path $modDir "internal\tui"
    if (Test-Path $tuiDir) {
        Write-Host "[check] TUI direct toast assignment check"
        $toastHits = Get-ChildItem -Path $tuiDir -Filter "*.go" |
            Where-Object { $_.Name -ne "shell.go" -and $_.Name -notlike "*_test.go" } |
            Select-String -Pattern '\.toast\s*=' |
            Where-Object { $_.Line -notmatch '//\s*check:allow-toast-assign' }
        if ($toastHits) {
            $toastHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
            throw "direct .toast assignment found outside shell.go (use setToast/setProgressToast/applyToast or annotate // check:allow-toast-assign)"
        }
    }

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
                Write-Host "[check] go test -race -count=1 ($($raceTargets -join ' '))"
                & go test -race -count=1 @raceTargets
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
            Write-Host "[check] go test -count=1 (unit packages)"
            Invoke-GoTestWithTimingWarn -TestArgs (@("test", "-count=1") + $unitPkgs)
        }
        Write-Host "[check] go test -count=1 ./internal/e2e -run $E2E"
        Invoke-GoTestWithTimingWarn -TestArgs @("test", "-count=1", "./internal/e2e", "-run", $E2E) -RequireTests
    } elseif (($Pkg.Count -gt 0 -or -not [string]::IsNullOrWhiteSpace($Run)) -and [string]::IsNullOrWhiteSpace($E2E)) {
        $targetPkgs = if ($Pkg.Count -gt 0) { $Pkg } else { @("./...") }
        $targetedArgs = @("test", "-count=1")
        $hasRun = -not [string]::IsNullOrWhiteSpace($Run)
        if ($hasRun) {
            $targetedArgs += @("-v", "-run", $Run)
        }
        $targetedArgs += $targetPkgs
        Write-Host "[check] go $($targetedArgs -join ' ')"
        Invoke-GoTestWithTimingWarn -TestArgs $targetedArgs -RequireTests:$hasRun
    } elseif ($Fast -and -not $Linux) {
        Write-Host "[check] go test -count=1 (unit packages)"
        Invoke-GoTestWithTimingWarn -TestArgs (@("test", "-count=1") + $unitPkgs)
    } elseif ($LintOnly -and -not $Fuzz -and -not $Smoke -and -not $Linux) {
        Write-Host "[check] lint-only mode: static checks passed"
    } elseif ($Linux -and -not $Smoke -and -not $Fuzz) {
        Write-Host "[check] -Linux mode: skipping host go test in favor of WSL Linux unit tests"
    } elseif (-not $Fuzz -or $Smoke) {
        Write-Host "[check] go test -count=1 ./..."
        Invoke-GoTestWithTimingWarn -TestArgs @("test", "-count=1", "./...")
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
