# Exercise the same public download cases as both shell installers. All HTTP
# responses are local. Keep URI checks, redirect logic and streaming intact.
param([Parameter(Mandatory=$true)][string]$Installer, [Parameter(Mandatory=$true)][string]$StageRoot)
$ErrorActionPreference = "Stop"
$errorsFound = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($Installer, [ref]$null, [ref]$errorsFound)
if ($errorsFound) { throw "Installer syntax" }
foreach ($fn in $tree.EndBlock.Statements) {
    if ($fn -isnot [Management.Automation.Language.FunctionDefinitionAst]) { continue }
    $source = $fn.Extent.Text
    if ($fn.Name -eq "Invoke-ReleaseTransfer") {
        $send = '$resp = Wait-ReleaseIO ($req.GetResponseAsync()) $req $transfer'
        if (-not $source.Contains($send)) { throw "HTTP fixture needs updating" }
        $source = $source.Replace($send, '$resp = Get-FixtureResponse $req')
        if ($source.Contains('$req.GetResponse')) { throw "Unexpected network path" }
    }
    . ([scriptblock]::Create($source))
}
function Get-FixtureResponse([System.Net.HttpWebRequest]$Request) {
    $url = $Request.RequestUri.OriginalString
    $requests.Add($url)
    if ($Request.AllowAutoRedirect -or $Request.UseDefaultCredentials -or $Request.Credentials -or
        $Request.Headers["Authorization"] -or $Request.Headers["Cookie"]) { throw "Unsafe release request" }
    $reply = [pscustomobject]@{StatusCode=200; Headers=@{}; Text="official"}
    if ($url.StartsWith("https://gh-proxy.com/")) {
        if ($Request.Timeout -gt 12000) { throw "Unbounded mirror connect" }
        if ($case.failure -eq "mirror-failed") { throw [Net.WebException]::new("mirror timeout", [Net.WebExceptionStatus]::Timeout) }
        $reply.Text = "mirror"
        if ($case.badMirror) {
            $reply.StatusCode = 302
            $reply.Headers["Location"] = "https://other.invalid/file"
        }
    } else {
        if ($Request.Timeout -gt 5000) { throw "Connection timeout above five seconds" }
        switch ($case.failure) {
            "timeout" { throw [Net.WebException]::new("timeout", [Net.WebExceptionStatus]::Timeout) }
            "idle" {
                $pending = [Threading.Tasks.TaskCompletionSource[int]]::new()
                Wait-ReleaseIO $pending.Task $Request $transfer
                throw "Stalled request completed"
            }
            "certificate" { throw [Net.WebException]::new("certificate", [Net.WebExceptionStatus]::TrustFailure) }
            "interrupted" {
                if ($url -ceq $original) {
                    $reply.StatusCode = 302
                    $reply.Headers["Location"] = $signedLocation
                } else {
                    $reply.Text = "partial"
                }
            }
            "404" { $reply.StatusCode = 404 }
            "429" { $reply.StatusCode = 429 }
            "503" { $reply.StatusCode = 503 }
            "oversize" { $reply.Text = "oversized-untrusted-file" }
            "redirect" { $reply.StatusCode = 302; $reply.Headers["Location"]="https://other.invalid/release" }
        }
    }
    $len = if ($reply.Text -ceq "partial") { 10 } else { $reply.Text.Length }
    $reply | Add-Member NoteProperty ContentLength $len
    $reply | Add-Member ScriptMethod GetResponseStream {
        if ($case.failure -in "reset-io","reset-socket","tls-io","unexpected-io" -and $this.Text -eq "official") {
            # The first read succeeds. The next task faults, including the
            # IOException -> SocketException chain used by network streams.
            $stream = [pscustomobject]@{First=$true;Failure=$case.failure}
            $stream | Add-Member ScriptMethod Dispose {}
            $stream | Add-Member ScriptMethod ReadAsync {
                param($Buffer,$Offset,$Count)
                $completion = [Threading.Tasks.TaskCompletionSource[int]]::new()
                if ($this.First) {
                    $this.First = $false
                    $Buffer[$Offset] = 65
                    $completion.SetResult(1)
                } else {
                    $reset = [Net.Sockets.SocketException]::new(10054)
                    switch ($this.Failure) {
                        "reset-io" { $fault = [IO.IOException]::new("network read", $reset) }
                        "reset-socket" { $fault = $reset }
                        "tls-io" { $fault = [IO.IOException]::new("read", [Security.Authentication.AuthenticationException]::new("certificate")) }
                        default { $fault = [InvalidOperationException]::new("unexpected") }
                    }
                    $completion.SetException($fault)
                }
                return $completion.Task
            }
            return $stream
        }
        return [IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($this.Text))
    }
    $reply | Add-Member ScriptMethod Close {}
    return $reply
}

$cases = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "testdata\release_downloads.json") | ConvertFrom-Json
$prior = $env:RDP_BROKER_NO_MIRROR
$dir = Join-Path $StageRoot ("routes-" + [guid]::NewGuid().ToString("N"))
[void][IO.Directory]::CreateDirectory($dir)
$output = Join-Path $dir "response"
$signedLocation = "https://release-assets.githubusercontent.com/asset?temporary=signed"
try {
    $cases += @(
        @{name="nested socket reset"; failure="reset-io"; route="mirror"},
        @{name="socket reset"; failure="reset-socket"; route="mirror"},
        @{name="certificate error in read"; failure="tls-io"; route="stop"},
        @{name="unexpected read failure"; failure="unexpected-io"; route="stop"}
    )
    foreach ($case in $cases) {
        $releaseRoute = @{ PreferMirror = $false }
        $repo = if ($case.repo) { $case.repo } else { "bubbleofmoon/rdp-broker" }
        $tag = if ($case.tag) { $case.tag } else { "v0.7.3" }
        $name = if ($case.asset) { $case.asset } else { "rdp-broker-windows-amd64.exe.gz" }
        $original = "https://github.com/$repo/releases/download/$tag/$name"
        $env:RDP_BROKER_NO_MIRROR = if ($case.disabled) { "1" } else { "0" }
        $requests = [Collections.Generic.List[string]]::new()
        $MirrorOnly = [bool]$case.mirrorOnly
        $expect = @()
        if (-not $MirrorOnly) { $expect += $original }
        if ($case.failure -eq "interrupted") { $expect += $signedLocation }
        if ($case.route -in @("mirror","stop-after-mirror")) { $expect += "https://gh-proxy.com/$original" }
        $ok = $true
        try { $statusLines = Invoke-SafeGitHubDownload -Uri $original -OutFile $output -MaxBytes 12 -TotalTimeoutSeconds 20 6>&1 | Out-String }
        catch { $ok = $false }
        if (($expect -join "|") -cne ($requests -join "|") -or $ok -ne ($case.route -in @("mirror","official"))) {
            throw "Incorrect route for $($case.name), calls=$($requests.Count), success=$ok"
        }
        if ($ok -and [IO.File]::ReadAllText($output) -cne $case.route) { throw "Stale response for $($case.name)" }
        if ($ok -and (!$statusLines.Contains("/s") -or !$statusLines.Contains($name) -or $statusLines.Contains("temporary=signed"))) {
            throw "Missing progress or unsafe label for $($case.name)"
        }
    }
    # Run the real five-second idle timer. A working mirror stays selected
    # for the next authorized file without a second wait on the origin.
    $case = @{failure="idle"}
    $env:RDP_BROKER_NO_MIRROR = "0"
    $MirrorOnly = $false
    $releaseRoute = @{ PreferMirror = $false }
    $requests.Clear()
    $base = "https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.7.4"
    $sums = "$base/SHA256SUMS.txt"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $lines = Invoke-SafeGitHubDownload $sums $output 6>&1 | Out-String
    $watch.Stop()
    Invoke-SafeGitHubDownload "$sums.sigstore.json" $output 6>$null
    $expected = @($sums, "https://gh-proxy.com/$sums", "https://gh-proxy.com/$sums.sigstore.json")
    if ($watch.Elapsed.TotalSeconds -lt 4.7 -or $watch.Elapsed.TotalSeconds -gt 9 -or
        ($requests -join "|") -cne ($expected -join "|") -or $lines -notmatch "Waiting.*KiB/s" -or
        $lines -notmatch "Retrying via gh-proxy.com") {
        throw "Incorrect idle timeout, progress or next-file selection"
    }
    Write-Host ("PASS GitHub stall fallback at {0:N2}s and mirror reuse" -f $watch.Elapsed.TotalSeconds)
    $archive = Join-Path $dir "fixture.gz"
    $stream = [IO.File]::Create($archive)
    $gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Compress)
    try { $gzip.Write((New-Object byte[] 1025),0,1025) } finally { $gzip.Dispose(); $stream.Dispose() }
    $pin = (Get-FileHash -LiteralPath $archive).Hash
    Expand-ReleaseImage $archive (Join-Path $dir "expanded") $pin -Limit 1025
    if ((Get-Item (Join-Path $dir "expanded")).Length -ne 1025) { throw "gzip decode" }
    foreach ($invalid in @("digest","limit")) {
        $expected = if ($invalid -eq "digest") { "0"*64 } else { $pin }
        $rejected = $false
        try { Expand-ReleaseImage $archive (Join-Path $dir $invalid) $expected -Limit 1024 }
        catch {
            $rejected = ($invalid -eq "digest" -and $_.Exception.Message -like "*SHA-256 mismatch*") -or
                ($invalid -eq "limit" -and $_.Exception.Message -like "*exceeds size limit*")
        }
        if (-not $rejected) { throw "Archive $invalid check failed" }
    }
    Write-Host "PASS Windows installer, $($cases.Count) download routes and bounded gzip checks"
} finally {
    $env:RDP_BROKER_NO_MIRROR = $prior
    foreach ($name in @("fixture.gz","response","expanded","limit","digest")) {
        [IO.File]::Delete((Join-Path $dir $name))
    }
    [IO.Directory]::Delete($dir)
}
