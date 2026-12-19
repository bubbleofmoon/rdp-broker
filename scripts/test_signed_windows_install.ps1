# Run the actual signed release in a read-only job before publication.
# Substitute local asset copies for HTTP. Keep verification and install intact.
param(
    [Parameter(Mandatory = $true)][string]$ReleaseDir,
    [Parameter(Mandatory = $true)][string]$RepoSlug,
    [Parameter(Mandatory = $true)][string]$Tag
)
$ErrorActionPreference = "Stop"
$distDir = (Resolve-Path -LiteralPath $ReleaseDir).Path
$source = [IO.File]::ReadAllText((Join-Path $distDir "install.ps1"))
$tree = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
$downloader = $tree.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-SafeGitHubDownload'
}, $false)
if (-not $downloader) { throw "Installer download function not found" }
$expectedUrl = "https://github.com/$RepoSlug/releases/download/$Tag"
$remainingFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($assetName in @('rdp-broker-windows-amd64.exe', 'rdp-broker-background-windows-amd64.exe', 'SHA256SUMS.txt', 'SHA256SUMS.txt.sigstore.json')) {
    $null = $remainingFiles.Add($assetName)
}
$fixture = $source.Replace($downloader.Extent.Text, @'
function Invoke-SafeGitHubDownload {
    param([string]$Uri, [string]$OutFile, [int64]$MaxBytes, [int]$TotalTimeoutSeconds)
    $name = [IO.Path]::GetFileName($Uri)
    if ($Uri -cne "$expectedUrl/$name" -or -not $remainingFiles.Remove($name)) {
        throw "Unexpected or duplicate release download $Uri"
    }
    [IO.File]::Copy((Join-Path $distDir $name), $OutFile)
}
'@)
$install = Join-Path $env:LOCALAPPDATA ("rdp-verified-" + [guid]::NewGuid().ToString("N"))
$oldPath = $env:Path
try {
    $env:Path = "$env:windir\System32;$env:windir\System32\WindowsPowerShell\v1.0"
    if (Get-Command gh.exe -CommandType Application -ErrorAction SilentlyContinue) { throw "Unexpected GitHub CLI" }
    & ([scriptblock]::Create($fixture)) -Repo $RepoSlug -Version $Tag -InstallDir $install
    if ($remainingFiles.Count -ne 0) { throw "Missing release downloads" }
    foreach ($name in @('rdp-broker', 'rdp-broker-background')) {
        $installed = Get-FileHash -LiteralPath (Join-Path $install "$name.exe") -Algorithm SHA256
        $built = Get-FileHash -LiteralPath (Join-Path $distDir "$name-windows-amd64.exe") -Algorithm SHA256
        if ($installed.Hash -cne $built.Hash) { throw "Installed bytes changed for $name" }
    }
} finally {
    $env:Path = $oldPath
    if ([IO.Directory]::Exists($install)) {
        foreach ($file in @('rdp-broker.exe', 'rdp-broker-background.exe', '.rdp-broker.install')) {
            [IO.File]::Delete((Join-Path $install $file))
        }
        [IO.Directory]::Delete($install)
    }
}
