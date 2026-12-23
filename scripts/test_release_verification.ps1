# Invoked by smoke.ps1 with a private directory and a local application fixture.
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$StageRoot
)
$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "test_install_commands.ps1")
& (Join-Path $PSScriptRoot "test_windows_downloads.ps1") -Installer $Installer -StageRoot $StageRoot
$fixtureApp = Join-Path $StageRoot "shim\pinned-app.exe"
$fixtureHash = (Get-FileHash -LiteralPath $fixtureApp -Algorithm SHA256).Hash.ToLowerInvariant()
$fixtureAsset = "rdp-broker-windows-amd64.exe"
$fixtureLauncher = "rdp-broker-background-windows-amd64.exe"
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# Load definitions only. Replace all network I/O with local responses.
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Installer, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw "Cannot parse installer" }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst] -and $statement.Name -ne "Invoke-SafeGitHubDownload") {
        . ([scriptblock]::Create($statement.Extent.Text))
        if ($statement.Name -eq "Get-ReleasePin") { $pinTemplate = $statement.Extent.Text }
    }
}
try {
    $null = Get-ReleasePin
    throw "Unstamped source accepted"
} catch {
    if ($_.Exception.Message -notlike "*template has no pinned verifier*") { throw }
}

function Invoke-SafeGitHubDownload {
    param([string]$Uri, [string]$OutFile, [int]$MaxBytes, [int]$TotalTimeoutSeconds)
    $url = "https://github.com/example/project/releases/download/v1.2.3"
    $downloads.Add($Uri)
    if ($Uri -ceq "$url/SHA256SUMS.txt" -or $Uri -ceq "$url/SHA256SUMS.txt.sigstore.json") {
        if ($MaxBytes -ne 1048576 -or $TotalTimeoutSeconds -ne 20) { throw "Unexpected metadata limits" }
        if ($Uri -ceq "$url/SHA256SUMS.txt") {
            $hash = if ($scenario -eq "conflict") { '0' * 64 } else { $fixtureHash }
            $line = "$hash  $fixtureAsset" + [char]10 + "$fixtureHash  $fixtureLauncher" + [char]10
            if ($scenario -eq "duplicate") { $line += "$fixtureHash  *./$fixtureAsset" + [char]10 }
            [IO.File]::WriteAllText($OutFile, $line)
        } else {
            if ($scenario -eq "missing") { throw "Missing fixture bundle" }
            $sums = Join-Path $caseDir "SHA256SUMS.txt"
            [IO.File]::WriteAllText($OutFile, (Get-FileHash -LiteralPath $sums -Algorithm SHA256).Hash.ToLowerInvariant())
            if ($scenario -eq "changed") { [IO.File]::AppendAllText($sums, "changed") }
        }
        return
    }
    if ($MaxBytes -ne 134217728 -or $TotalTimeoutSeconds -ne 120) { throw "Unexpected asset limits" }
    if ($Uri -cnotin @("$url/$fixtureAsset", "$url/$fixtureLauncher", "https://github.com/example/project/releases/download/$pinTag/$fixtureAsset")) {
        throw "Unexpected release fixture URL $Uri"
    }
    if ($OutFile -ceq $launcherPath -and -not (Test-Path -LiteralPath $marker)) { throw "Launcher downloaded before verification" }
    Copy-Item -LiteralPath $fixtureApp -Destination $OutFile
    if (($scenario -in @("mismatch", "bad-target") -and $OutFile -ceq $candidate) -or
        ($scenario -eq "bad-launcher" -and $OutFile -ceq $launcherPath)) {
        [IO.File]::AppendAllText($OutFile, "changed")
    }
}

$errorsByCase = @{
    missing = "Missing fixture bundle"
    changed = "Release attestation verification failed"
    duplicate = "Duplicate checksum"
    mismatch = "Pinned verifier SHA-256 mismatch"
    conflict = "Signed manifest disagrees"
    "bad-launcher" = "SHA-256 mismatch"
    "bad-target" = "SHA-256 mismatch"
}

$savedFixturePath = $env:Path
try {
    $env:Path = "$env:windir\System32;$env:windir\System32\WindowsPowerShell\v1.0"
    if (Get-Command gh.exe -CommandType Application -ErrorAction SilentlyContinue) { throw "Expected a clean PATH" }

    # Exercise the compiled CLI and its real trust roots before a release is
    # tagged. The local overlays below cover execution order and downloads.
    $nativeApp = Join-Path $StageRoot "src\rdp-broker.exe"
    $nativePin = (Get-FileHash -LiteralPath $nativeApp -Algorithm SHA256).Hash
    $signedDir = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\internal\releaseverify\testdata\v0.6.2")).Path
    Invoke-ReleaseVerification -RepoSlug "bubbleofmoon/rdp-broker" -TagVersion "v0.6.2" -StageDir $signedDir -VerifierPath $nativeApp -CurrentUserSid $sid -PinnedHash $nativePin
    try {
        Invoke-ReleaseVerification -RepoSlug "bubbleofmoon/rdp-broker" -TagVersion "v0.6.3" -StageDir $signedDir -VerifierPath $nativeApp -CurrentUserSid $sid -PinnedHash $nativePin
        throw "Verifier accepted another release's signature"
    } catch {
        if ($_.Exception.Message -notlike "Release attestation verification failed*") { throw }
    }

    # The installed names fit within MAX_PATH, but both temporary filenames
    # exceed it. Exercise the actual copy, rehash, rename and cleanup on 5.1/7.
    $longDir = $StageRoot.TrimEnd('\') + '\' + ('x' * [Math]::Max(1, 221 - $StageRoot.TrimEnd('\').Length))
    & $Installer -Binary $nativeApp -InstallDir $longDir | Out-Null
    $launcherSource = Join-Path $StageRoot "src\rdp-broker-background.exe"
    $launcherHash = (Get-FileHash -LiteralPath $launcherSource -Algorithm SHA256).Hash
    $installedLauncher = Join-Path $longDir "rdp-broker-background.exe"
    $destination = @{ Destination = $installedLauncher; CurrentUserSid = $sid; StageDir = $StageRoot }

    # A running launcher cannot be replaced. An identical image must reuse
    # the destination and remove the temporary copy on the early return.
    $held = [IO.File]::OpenRead((ConvertTo-WinLongPath -Path $installedLauncher))
    try {
        Install-VerifiedImage @destination -Source $launcherSource -ExpectedHash $launcherHash -KeepIdentical
    } finally {
        $held.Dispose()
    }
    # Reject a different image with an invalid digest before moving it. The
    # launcher must still have its original bytes, and both temp names must
    # be gone for the non-recursive directory removal below to succeed.
    try {
        Install-VerifiedImage @destination -Source $nativeApp -ExpectedHash ('0' * 64)
        throw "Long-path staging accepted a wrong digest"
    } catch {
        if ($_.Exception.Message -ne "Staged executable SHA-256 changed while copying") { throw }
    }
    if ((Get-WinFileDigest -Path $installedLauncher) -ine $launcherHash) {
        throw "A rejected copy changed the installed launcher"
    }
    # A different destination must still be replaced on upgrade.
    [IO.File]::WriteAllText((ConvertTo-WinLongPath -Path $installedLauncher), "older launcher")
    Install-VerifiedImage @destination -Source $launcherSource -ExpectedHash $launcherHash -KeepIdentical
    foreach ($name in @("rdp-broker.exe", "rdp-broker-background.exe")) {
        $dest = Join-Path $longDir $name
        $src = Join-Path $StageRoot "src\$name"
        if ((Get-WinFileDigest -Path $dest) -ine (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash) {
            throw "Wrong installed image after long-path staging"
        }
        [IO.File]::Delete((ConvertTo-WinLongPath -Path $dest))
    }
    [IO.File]::Delete((ConvertTo-WinLongPath -Path (Join-Path $longDir ".rdp-broker.install")))
    [IO.Directory]::Delete((ConvertTo-WinLongPath -Path $longDir))

    foreach ($scenario in @("valid", "other-release") + @($errorsByCase.Keys)) {
        $other = $scenario -in @("other-release", "bad-target")
        $pinTag = if ($other) { "v1.2.4" } else { "v1.2.3" }
        $stamped = $pinTemplate.Replace("@@BROKER_REPOSITORY@@", "example/project").Replace("@@BROKER_TAG@@", $pinTag).Replace("@@BROKER_SHA256@@", $fixtureHash)
        . ([scriptblock]::Create($stamped))
        $downloads = [Collections.Generic.List[string]]::new()
        $caseDir = Join-Path $StageRoot ("release " + $PSVersionTable.PSEdition + " " + $scenario)
        New-Item -ItemType Directory -Path $caseDir | Out-Null
        $candidate = Join-Path $caseDir "candidate.exe"
        $launcherPath = Join-Path $caseDir "launcher.exe"
        $marker = Join-Path $caseDir "verifier-ran"
        try {
            $digests = Get-VerifiedClientRelease -RepoSlug "example/project" -TagVersion "v1.2.3" -StageDir $caseDir -OutFile $candidate -CurrentUserSid $sid -LauncherFile $launcherPath
        } catch {
            if (-not $errorsByCase.ContainsKey($scenario) -or $_.Exception.Message -notlike "$($errorsByCase[$scenario])*") { throw }
            if ($scenario -in @("missing", "mismatch") -and (Test-Path -LiteralPath $marker)) {
                throw "Executed the application without a valid pin and evidence"
            }
            if ($scenario -ne "bad-launcher" -and (Test-Path -LiteralPath $launcherPath)) {
                throw "Downloaded the launcher after rejecting the release"
            }
            continue
        }
        $expectedDownloads = if ($other) { 5 } else { 4 }
        $expectedVerifier = if ($other) { "verifier.exe" } else { "candidate.exe" }
        if ($errorsByCase.ContainsKey($scenario) -or $digests.App -cne $fixtureHash -or $digests.Launcher -cne $fixtureHash -or $downloads.Count -ne $expectedDownloads -or
            [IO.File]::ReadAllText($marker) -cne $expectedVerifier -or -not (Test-Path -LiteralPath $launcherPath)) {
            throw "Unexpected verification result for $scenario"
        }
    }
} finally {
    $env:Path = $savedFixturePath
}
