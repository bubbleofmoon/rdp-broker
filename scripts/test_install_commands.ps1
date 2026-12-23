# Test the exact Windows examples with a local download fixture and a harmless
# pinned script. The test never installs software or starts a service.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$readme = [IO.File]::ReadAllText((Join-Path $root 'README.md')).Replace([string][char]13,'')
$expectedHash = (Get-FileHash -LiteralPath (Join-Path $root 'contrib/install/install-client.ps1')).Hash
$payload = 'param([switch]$Bootstrap,[switch]$MirrorOnly) if($MirrorOnly){"MIRROR-RAN"}elseif($Bootstrap){"DIRECT-RAN"}' + [char]10
$bytes = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($payload))
$fixtureHash = (Get-FileHash -InputStream $bytes -Algorithm SHA256).Hash
$bytes.Dispose()
$requests = [Collections.Generic.List[string]]::new()
function Invoke-InstallerCurlFixture {
    $url = $args[-1]
    $requests.Add($url)
    if ($args[0] -ne '-q' -or $args -contains '-L' -or $args -contains '--location') { throw "Unexpected curl options" }
    $global:LASTEXITCODE = 0
    if ($url.StartsWith("https://raw.githubusercontent.com/")) {
        if ($args[-2] -ne 5) { throw "Wrong first timeout" }
        if ($case -in 'timeout','blocked') { $global:LASTEXITCODE = 28; return 'partial body' }
        if ($case -eq 'tls') { $global:LASTEXITCODE = 60; return }
    } elseif ($url.StartsWith("https://gh-proxy.com/https://raw.githubusercontent.com/")) {
        if ($args[-2] -ne 12) { throw "Wrong mirror timeout" }
    } else { throw "Unexpected URL" }
    if ($case -eq 'changed') { return '$requests.Add("unverified script ran")' }
    if ($case -eq 'interrupted') { $global:LASTEXITCODE = 18 }
    return $payload.TrimEnd([char]10)
}
$previousOptOut = $env:RDP_BROKER_NO_MIRROR
$previousCode = $global:LASTEXITCODE
try {
    foreach ($mode in 'auto','mirror') {
        $marker = '<!-- install:windows:' + $mode + ' -->' + [char]10 + '```powershell' + [char]10
        $n = $readme.IndexOf($marker, [StringComparison]::Ordinal)
        if ($n -lt 0) { throw "Missing Windows README command" }
        $command = $readme.Substring($n+$marker.Length).Split([char]10)[0]
        if (!$command.Contains($expectedHash.ToLowerInvariant())) { throw "README hash out of date" }
        $url = [regex]::Match($command,'https://raw\.githubusercontent\.com/[\w./-]+\.ps1').Value
        $mirror = "https://gh-proxy.com/$url"
        $command = $command.Replace($expectedHash.ToLowerInvariant(),$fixtureHash).Replace('curl.exe','Invoke-InstallerCurlFixture')
        $block = [scriptblock]::Create($command)
        foreach ($case in 'normal','timeout','tls','changed','blocked','interrupted') {
            $requests.Clear()
            $env:RDP_BROKER_NO_MIRROR = if ($case -eq 'blocked') { '1' } else { '0' }
            $want = @($url)
            $result = 'DIRECT-RAN'
            if ($mode -eq 'mirror') {
                $want = @($mirror)
                $result = 'MIRROR-RAN'
                if ($case -eq 'blocked') { $want = @(); $result = '' }
            } elseif ($case -in 'timeout','interrupted') {
                $want += $mirror
                $result = 'MIRROR-RAN'
            } elseif ($case -in 'tls','blocked') { $result = '' }
            if ($case -in 'changed','interrupted') { $result = '' }
            $output = ""
            $failed = $false
            try { $output = & $block | Out-String } catch { $failed = $true }
            if (($requests -join ',') -cne ($want -join ',') -or $failed -ne ($result -eq '') -or !$output.Contains($result)) {
                throw "README case $mode $case failed ($($requests.Count) calls, failure=$failed)"
            }
        }
    }
    Write-Host "PASS Windows first script, direct, timeout, mirror-only, opt-out and content checks"
} finally {
    $env:RDP_BROKER_NO_MIRROR = $previousOptOut
    $global:LASTEXITCODE = $previousCode
}
