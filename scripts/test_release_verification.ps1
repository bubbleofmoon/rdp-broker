# Invoked by smoke.ps1 with a private directory and its local gh.exe fixture.
param(
    [Parameter(Mandatory = $true)][string]$Installer,
    [Parameter(Mandatory = $true)][string]$StageRoot
)
$ErrorActionPreference = "Stop"
$expectedCLI = Join-Path $StageRoot "shim\gh.exe"
if ((Get-Command gh.exe -CommandType Application | Select-Object -First 1).Source -ine $expectedCLI) {
    throw "Test verifier must be first on PATH"
}
# Load definitions only. Replace all network I/O with local responses.
$parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Installer, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw "Cannot parse installer" }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst] -and $statement.Name -ne "Invoke-SafeGitHubDownload") {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}

function Invoke-SafeGitHubDownload {
    param([string]$Uri, [string]$OutFile, [int]$MaxBytes, [int]$TotalTimeoutSeconds)
    $url = "https://github.com/example/project/releases/download/v1.2.3"
    if ($Uri -ceq "$url/$fixtureAsset") {
        if ($MaxBytes -ne 134217728 -or $TotalTimeoutSeconds -ne 300) { throw "Unexpected asset limits" }
        Copy-Item -LiteralPath $expectedCLI -Destination $OutFile
        if ($scenario -eq "mismatch") { [IO.File]::AppendAllText($OutFile, "changed") }
        return
    }
    if ($MaxBytes -ne 1048576 -or $TotalTimeoutSeconds -ne 60) { throw "Unexpected metadata limits" }
    if ($Uri -ceq "$url/SHA256SUMS.txt") {
        $line = "$fixtureHash  $fixtureAsset" + [char]10
        if ($scenario -eq "duplicate") { $line += "$fixtureHash  *./$fixtureAsset" + [char]10 }
        [IO.File]::WriteAllText($OutFile, $line)
    } elseif ($Uri -ceq "$url/SHA256SUMS.txt.sigstore.json") {
        if ($scenario -eq "missing") { throw "Missing fixture bundle" }
        $manifest = Join-Path $caseDir "SHA256SUMS.txt"
        [IO.File]::WriteAllText($OutFile, (Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash.ToLowerInvariant())
        if ($scenario -eq "changed") { [IO.File]::AppendAllText($manifest, "changed") }
    } else {
        throw "Unexpected release fixture URL"
    }
}

$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$fixtureAsset = "rdp-broker-windows-amd64.exe"
$fixtureHash = (Get-FileHash -LiteralPath $expectedCLI -Algorithm SHA256).Hash.ToLowerInvariant()
$errorsByCase = @{
    missing = "Missing fixture bundle"
    changed = "Release attestation verification failed"
    duplicate = "Duplicate checksum"
    mismatch = "SHA-256 mismatch"
}
foreach ($scenario in @("valid", "missing", "changed", "duplicate", "mismatch")) {
    $caseDir = Join-Path $StageRoot ("release " + $PSVersionTable.PSEdition + " " + $scenario)
    New-Item -ItemType Directory -Path $caseDir | Out-Null
    $candidate = Join-Path $caseDir "candidate.exe"
    try {
        $hash = Get-VerifiedClientRelease -RepoSlug "example/project" -TagVersion "v1.2.3" -StageDir $caseDir -OutFile $candidate -CurrentUserSid $sid
    } catch {
        if ($scenario -eq "valid" -or $_.Exception.Message -notlike "$($errorsByCase[$scenario])*") { throw }
        if ($scenario -ne "mismatch" -and (Test-Path -LiteralPath $candidate)) {
            throw "Downloaded a binary after rejecting the release manifest"
        }
        continue
    }
    if ($scenario -ne "valid" -or $hash -cne $fixtureHash) {
        throw "Unexpected verification result for $scenario"
    }
}
