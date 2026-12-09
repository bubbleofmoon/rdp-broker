<#
.SYNOPSIS
Install or uninstall rdp-broker-client on Windows.

.DESCRIPTION
Downloads (or installs from -Binary) rdp-broker-client.exe, verifies SHA-256 checksums,
optionally stores a single-line rdpbroker:// connection link with a protected owner-only
NTFS DACL, and delegates start-on-boot registration/removal to rdp-broker-client.exe.

To keep pre-shared keys out of process lists and PowerShell history, connection links
are never accepted as CLI arguments. Supply a link via:
  1. $env:RDP_BROKER_LINK environment variable
  2. -LinkStdin (piped/redirected standard input)
  3. Existing owner-only -LinkFile (default: $env:APPDATA\rdp-broker\client.link)
  4. Hidden interactive prompt when -Autostart or -Start runs without a link above

.PARAMETER Version
Release tag to install (default: latest).

.PARAMETER InstallDir
Target installation directory (default: $env:LOCALAPPDATA\rdp-broker).

.PARAMETER LinkFile
Existing or target owner-only link file path (default: $env:APPDATA\rdp-broker\client.link).

.PARAMETER LinkStdin
Read a single-line rdpbroker:// connection link from standard input.

.PARAMETER Socks
Local SOCKS5 listen address for autostart/service (default: 127.0.0.1:1080).

.PARAMETER Autostart
Enable Windows Task Scheduler logon autostart via rdp-broker-client.exe -autostart=on.

.PARAMETER Start
Enable autostart and start the registered Windows Task Scheduler task now.

.PARAMETER AddToPath
Append InstallDir to the current user's PATH environment variable.

.PARAMETER Binary
Install from a local rdp-broker-client.exe binary instead of downloading from GitHub Releases.

.PARAMETER Repo
GitHub repository slug (default: bubbleofmoon/rdp-broker).

.PARAMETER Uninstall
Stop any running client daemon, unregister autostart via rdp-broker-client.exe -autostart=off,
and remove the installed binary.

.PARAMETER Purge
With -Uninstall, also remove $env:APPDATA\rdp-broker.

.EXAMPLE
.\install-client.ps1 -Autostart -Start -AddToPath
Prompts securely with hidden input if no link exists yet, saves an owner-only client.link,
registers Task Scheduler autostart, and starts the background daemon.

.EXAMPLE
$secLink = Read-Host -AsSecureString -Prompt "rdpbroker:// link"
$env:RDP_BROKER_LINK = (New-Object System.Net.NetworkCredential("", $secLink)).Password
.\install-client.ps1 -Autostart -Start
Remove-Item Env:RDP_BROKER_LINK

.EXAMPLE
Get-Content .\client.link | .\install-client.ps1 -LinkStdin -Autostart
#>
param(
    [string]$Version = "latest",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "rdp-broker"),
    [string]$LinkFile = (Join-Path (Join-Path $env:APPDATA "rdp-broker") "client.link"),
    [switch]$LinkStdin,
    [string]$Socks = "127.0.0.1:1080",
    [switch]$Autostart,
    [switch]$Start,
    [switch]$AddToPath,
    [string]$Binary = "",
    [string]$Repo = "bubbleofmoon/rdp-broker",
    [switch]$Uninstall,
    [switch]$Purge
)

$script:ExpectingPipelineInput = $MyInvocation.ExpectingInput
$script:PipelineInputLines = @($input | ForEach-Object { [string]$_ })

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Resolve-LexicalWinPath {
    param([string]$Path)
    $p = $Path.Trim().Replace('/', '\')
    if ([string]::IsNullOrWhiteSpace($p)) {
        throw "Path cannot be empty"
    }
    $root = ""
    $rest = ""
    if ($p.StartsWith("\\", [System.StringComparison]::Ordinal)) {
        $parts = @($p.Substring(2).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries))
        if ($parts.Length -lt 2) {
            throw "Invalid UNC path: $Path"
        }
        $root = "\\" + $parts[0] + "\" + $parts[1]
        if ($parts.Length -gt 2) {
            $rest = [string]::Join('\', $parts, 2, $parts.Length - 2)
        }
    } elseif ($p.Length -ge 3 -and $p[1] -eq ':' -and $p[2] -eq '\') {
        $root = $p.Substring(0, 3)
        $rest = $p.Substring(3)
    } elseif ($p.Length -ge 2 -and $p[1] -eq ':') {
        $driveBase = [System.IO.Path]::GetFullPath($p.Substring(0, 2))
        $root = $driveBase.Substring(0, 3)
        $baseRest = if ($driveBase.Length -gt 3) { $driveBase.Substring(3).TrimEnd('\') } else { "" }
        $tail = $p.Substring(2)
        $rest = if ($baseRest -ne "") { "$baseRest\$tail" } else { $tail }
    } elseif ($p.StartsWith("\", [System.StringComparison]::Ordinal)) {
        $cur = [Environment]::CurrentDirectory
        if ($cur.StartsWith("\\", [System.StringComparison]::Ordinal)) {
            $curParts = @($cur.Substring(2).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries))
            $root = "\\" + $curParts[0] + "\" + $curParts[1]
        } else {
            $root = $cur.Substring(0, 3)
        }
        $rest = $p.Substring(1)
    } else {
        $cur = [Environment]::CurrentDirectory
        if ($cur.StartsWith("\\", [System.StringComparison]::Ordinal)) {
            $curParts = @($cur.Substring(2).Split('\', [System.StringSplitOptions]::RemoveEmptyEntries))
            $root = "\\" + $curParts[0] + "\" + $curParts[1]
            $curRest = if ($curParts.Length -gt 2) { [string]::Join('\', $curParts, 2, $curParts.Length - 2) } else { "" }
            $rest = if ($curRest -ne "") { "$curRest\$p" } else { $p }
        } else {
            $root = $cur.Substring(0, 3)
            $curRest = if ($cur.Length -gt 3) { $cur.Substring(3).TrimEnd('\') } else { "" }
            $rest = if ($curRest -ne "") { "$curRest\$p" } else { $p }
        }
    }

    $stack = New-Object 'System.Collections.Generic.List[string]'
    foreach ($seg in $rest.Split('\', [System.StringSplitOptions]::RemoveEmptyEntries)) {
        if ($seg -eq ".") {
            continue
        }
        if ($seg -eq "..") {
            if ($stack.Count -gt 0) {
                $stack.RemoveAt($stack.Count - 1)
            }
            continue
        }
        $stack.Add($seg)
    }
    if ($stack.Count -eq 0) {
        return $root
    }
    if ($root.EndsWith("\", [System.StringComparison]::Ordinal)) {
        return $root + ([string]::Join('\', $stack.ToArray()))
    }
    return $root + "\" + ([string]::Join('\', $stack.ToArray()))
}

function ConvertTo-WinLongPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "Path cannot be empty"
    }
    if ($Path.StartsWith("\\?\", [System.StringComparison]::Ordinal) -or
        $Path.StartsWith("\??\", [System.StringComparison]::Ordinal) -or
        $Path.StartsWith("\\.\", [System.StringComparison]::Ordinal)) {
        return $Path
    }
    $abs = Resolve-LexicalWinPath -Path $Path
    if ($abs.Length -lt 248) {
        return $abs
    }
    if ($abs.StartsWith("\\", [System.StringComparison]::Ordinal)) {
        return "\\?\UNC\" + $abs.Substring(2)
    }
    return "\\?\" + $abs
}

function Resolve-CanonicalWinPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ""
    }
    $winPath = ConvertTo-WinLongPath -Path $Path
    $plain = Strip-WinExtendedPrefix -Path $winPath
    if (-not ([System.Management.Automation.PSTypeName]'RdpBrokerWinPath').Type) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class RdpBrokerWinPath {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);
}
"@ | Out-Null
    }
    $sb = New-Object System.Text.StringBuilder 32768
    $n = [RdpBrokerWinPath]::GetLongPathNameW($winPath, $sb, [uint32]$sb.Capacity)
    if ($n -gt 0 -and $n -lt $sb.Capacity) {
        return (Strip-WinExtendedPrefix -Path $sb.ToString()).TrimEnd('\', '/')
    }
    return $plain.TrimEnd('\', '/')
}

function Strip-WinExtendedPrefix {
    param([string]$Path)
    if ($Path.StartsWith("\\?\UNC\", [System.StringComparison]::OrdinalIgnoreCase)) {
        return "\\" + $Path.Substring(8)
    }
    if ($Path.StartsWith("\\?\", [System.StringComparison]::Ordinal) -and $Path.Length -ge 6 -and $Path[5] -eq ':') {
        return $Path.Substring(4)
    }
    return $Path
}

function Test-IsReparsePoint {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }
    $winPath = ConvertTo-WinLongPath -Path $Path
    try {
        $attrs = [System.IO.File]::GetAttributes($winPath)
        return (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    }
    catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] {
        return $false
    }
}

function Resolve-CanonicalRootedDir {
    param(
        [string]$Path,
        [string]$ParamName = "InstallDir"
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "$ParamName cannot be empty"
    }
    $trimmed = $Path.Trim().Replace('/', '\')
    if (-not [System.IO.Path]::IsPathRooted($trimmed)) {
        throw "$ParamName must be an absolute rooted path: $Path"
    }
    if ($trimmed -notmatch '^(?:[A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)') {
        throw "$ParamName must be an absolute drive- or UNC-rooted path: $Path"
    }
    $full = [System.IO.Path]::GetFullPath($trimmed)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.Length -le $root.Length) {
        throw "Refusing root directory for ${ParamName}: $full"
    }
    return $full.TrimEnd('\', '/')
}

function Invoke-WinMoveFileDurable {
    param(
        [string]$SourcePath,
        [string]$DestinationPath
    )
    if (-not ([System.Management.Automation.PSTypeName]'RdpBrokerWinMove').Type) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class RdpBrokerWinMove {
    public const uint MOVEFILE_REPLACE_EXISTING = 0x1;
    public const uint MOVEFILE_WRITE_THROUGH = 0x8;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);
}
"@ | Out-Null
    }
    $winSrc = ConvertTo-WinLongPath -Path $SourcePath
    $winDst = ConvertTo-WinLongPath -Path $DestinationPath
    $flags = [RdpBrokerWinMove]::MOVEFILE_REPLACE_EXISTING -bor [RdpBrokerWinMove]::MOVEFILE_WRITE_THROUGH
    $delaysMs = @(5, 10, 20, 40, 80)
    for ($attempt = 0; ; $attempt++) {
        if ([RdpBrokerWinMove]::MoveFileExW($winSrc, $winDst, $flags)) {
            return
        }
        $errCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($attempt -ge $delaysMs.Length -or ($errCode -ne 5 -and $errCode -ne 32)) {
            throw (New-Object System.ComponentModel.Win32Exception($errCode))
        }
        Start-Sleep -Milliseconds $delaysMs[$attempt]
    }
}

function Test-TrustedWindowsOwnerSid {
    param(
        [string]$OwnerSid,
        [string]$CurrentUserSid,
        [bool]$AllowTrustedInstaller = $false
    )
    if ([string]::IsNullOrWhiteSpace($OwnerSid)) {
        return $false
    }
    if ($OwnerSid -eq $CurrentUserSid -or $OwnerSid -eq "S-1-5-18" -or $OwnerSid -eq "S-1-5-32-544") {
        return $true
    }
    if ($AllowTrustedInstaller -and $OwnerSid -eq "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464") {
        return $true
    }
    return $false
}

function Test-BroadUntrustedWellKnownSid {
    param([string]$SidValue)
    return $SidValue -in @(
        "S-1-1-0",    # Everyone
        "S-1-5-32-545", # BUILTIN\Users
        "S-1-5-11",   # Authenticated Users
        "S-1-5-32-546", # BUILTIN\Guests
        "S-1-5-7",    # Anonymous
        "S-1-5-4",    # Interactive
        "S-1-5-2"     # Network
    )
}

function Expand-FileGenericMask {
    param([int]$RawMask)
    [int64]$uMask = ([int64]$RawMask) -band ([int64]([uint32]::MaxValue))
    [int64]$genericRead = 2147483648    # 0x80000000
    [int64]$genericWrite = 1073741824   # 0x40000000
    [int64]$genericExec = 536870912     # 0x20000000
    [int64]$genericAll = 268435456      # 0x10000000

    [int64]$out = $uMask
    if (($out -band $genericRead) -ne 0) {
        $out = ($out -band (-bnot $genericRead)) -bor 0x00120089
    }
    if (($out -band $genericWrite) -ne 0) {
        $out = ($out -band (-bnot $genericWrite)) -bor 0x00100116
    }
    if (($out -band $genericExec) -ne 0) {
        $out = ($out -band (-bnot $genericExec)) -bor 0x001200A0
    }
    if (($out -band $genericAll) -ne 0) {
        $out = ($out -band (-bnot $genericAll)) -bor 0x001F01FF
    }
    return $out
}

function Get-WinDirAcl {
    param([string]$Path)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        return [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo]::new($Path))
    }
    return [System.IO.Directory]::GetAccessControl($Path)
}

function Get-WinFileAcl {
    param([string]$Path)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        return [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.FileInfo]::new($Path))
    }
    return [System.IO.File]::GetAccessControl($Path)
}

function New-WinOwnerOnlyDirSecurity {
    param([System.Security.Principal.IdentityReference]$Owner)
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $Owner,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $sec.AddAccessRule($rule)
    return $sec
}

function New-WinOwnerOnlyDir {
    param(
        [string]$Path,
        [System.Security.Principal.IdentityReference]$Owner
    )
    $dirSec = New-WinOwnerOnlyDirSecurity -Owner $Owner
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [void][System.IO.FileSystemAclExtensions]::Create([System.IO.DirectoryInfo]::new($Path), $dirSec)
        return
    }
    [void][System.IO.Directory]::CreateDirectory($Path, $dirSec)
}

function New-WinOwnerOnlyFileStream {
    param(
        [string]$Path,
        [System.Security.AccessControl.FileSecurity]$Security
    )
    if ($PSVersionTable.PSEdition -eq 'Core') {
        return [System.IO.FileSystemAclExtensions]::Create(
            [System.IO.FileInfo]::new($Path),
            [System.IO.FileMode]::CreateNew,
            [System.Security.AccessControl.FileSystemRights]::Write,
            [System.IO.FileShare]::None,
            4096,
            [System.IO.FileOptions]::WriteThrough,
            $Security
        )
    }
    return [System.IO.File]::Create($Path, 4096, [System.IO.FileOptions]::WriteThrough, $Security)
}

function Get-TempDirAllowedMasks {
    param([string]$TempPath)
    $out = @{}
    if ([string]::IsNullOrWhiteSpace($TempPath)) {
        return $out
    }
    $winTemp = ConvertTo-WinLongPath -Path $TempPath
    if (-not [System.IO.Directory]::Exists($winTemp)) {
        return $out
    }
    [int64]$alwaysForbidden = [int64](
        [int](
            [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )
    )
    $acl = Get-WinDirAcl -Path $winTemp
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if (($rule.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ContainerInherit) -eq 0) { continue }
        $sidVal = $rule.IdentityReference.Value
        if (Test-BroadUntrustedWellKnownSid -SidValue $sidVal) { continue }
        [int64]$mask = Expand-FileGenericMask -RawMask $rule.FileSystemRights.value__
        if (($mask -band $alwaysForbidden) -ne 0) { continue }
        if (-not $out.ContainsKey($sidVal)) {
            $out[$sidVal] = @()
        }
        $out[$sidVal] += $mask
    }
    return $out
}

function Get-WindowsTempPolicy {
    $tempCandidates = @(
        [System.IO.Path]::GetTempPath(),
        $env:TEMP,
        $env:TMP
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

    $canonTemp = ""
    foreach ($tc in $tempCandidates) {
        try {
            $resolvedTemp = Resolve-CanonicalWinPath -Path $tc
            if (-not [string]::IsNullOrWhiteSpace($resolvedTemp) -and [System.IO.Directory]::Exists((ConvertTo-WinLongPath -Path $resolvedTemp))) {
                $canonTemp = $resolvedTemp
                break
            }
        }
        catch {
        }
    }
    $tempAllowedMasks = Get-TempDirAllowedMasks -TempPath $canonTemp
    return @{
        CanonTemp = $canonTemp
        AllowedMasks = $tempAllowedMasks
    }
}

function Assert-SafeWindowsAncestorDir {
    param(
        [string]$DirPath,
        [bool]$IsRoot,
        [bool]$IsLeaf,
        [string]$CurrentUserSid,
        [string]$CanonTempPath,
        [hashtable]$TempAllowedMasks,
        [string]$Purpose = "link file"
    )
    $winDir = ConvertTo-WinLongPath -Path $DirPath
    if (Test-IsReparsePoint -Path $winDir) {
        throw "Refusing to use $Purpose inside symlink or reparse-point ancestor: $DirPath"
    }
    $attrs = [System.IO.File]::GetAttributes($winDir)
    if (($attrs -band [System.IO.FileAttributes]::Directory) -eq 0) {
        throw "Ancestor for $Purpose is not a directory: $DirPath"
    }

    $acl = Get-WinDirAcl -Path $winDir
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-TrustedWindowsOwnerSid -OwnerSid $ownerSid -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $IsRoot)) {
        throw "Refusing to use $Purpose under untrusted owner ($ownerSid) on directory: $DirPath"
    }

    [int64]$alwaysForbidden = [int64](
        [int](
            [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )
    )
    [int64]$unsafeMask = [int64](
        [int](
            [System.Security.AccessControl.FileSystemRights]::WriteData -bor
            [System.Security.AccessControl.FileSystemRights]::AppendData -bor
            [System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
            [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [System.Security.AccessControl.FileSystemRights]::WriteAttributes -bor
            [System.Security.AccessControl.FileSystemRights]::Delete -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )
    )

    $plainDir = (Resolve-CanonicalWinPath -Path $DirPath)
    $isTempRoot = (-not $IsLeaf) -and (-not [string]::IsNullOrWhiteSpace($CanonTempPath)) -and ($plainDir -ieq $CanonTempPath)
    $inTemp = (-not [string]::IsNullOrWhiteSpace($CanonTempPath)) -and $plainDir.StartsWith($CanonTempPath + "\", [System.StringComparison]::OrdinalIgnoreCase)

    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        $sidVal = $rule.IdentityReference.Value
        if ((Test-TrustedWindowsOwnerSid -OwnerSid $sidVal -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $IsRoot) -or ($sidVal -eq "S-1-3-0")) {
            continue
        }
        [int64]$mask = Expand-FileGenericMask -RawMask $rule.FileSystemRights.value__
        if ($IsRoot) {
            if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            if (($mask -band $alwaysForbidden) -ne 0) {
                throw "Unsafe root directory DACL on $DirPath (grants child-replace/DACL access to $sidVal)"
            }
            continue
        }
        if (($mask -band $unsafeMask) -eq 0) { continue }
        if (Test-BroadUntrustedWellKnownSid -SidValue $sidVal) {
            throw "Unsafe directory DACL on $DirPath (grants write/modify access to untrusted SID $sidVal)"
        }
        if (($mask -band $alwaysForbidden) -ne 0) {
            throw "Unsafe directory DACL on $DirPath (grants write/DACL access to untrusted SID $sidVal)"
        }
        if ($isTempRoot) { continue }
        if ($inTemp -and $rule.IsInherited -and $TempAllowedMasks.ContainsKey($sidVal)) {
            $matched = $false
            foreach ($allowedMask in $TempAllowedMasks[$sidVal]) {
                if (($mask -band (-bnot [int64]$allowedMask)) -eq 0) {
                    $matched = $true
                    break
                }
            }
            if ($matched) { continue }
        }
        throw "Unsafe directory DACL on $DirPath (grants write/modify access to untrusted SID $sidVal)"
    }
}

function Test-SafeWindowsDirChain {
    param(
        [string]$DirPath,
        [string]$CurrentUserSid,
        [hashtable]$TempPolicy,
        [string]$Purpose = "link file",
        [bool]$RejectRootLeaf = $true
    )
    $winDir = ConvertTo-WinLongPath -Path $DirPath
    $plainDir = Strip-WinExtendedPrefix -Path $winDir
    $winRoot = [System.IO.Path]::GetPathRoot($winDir)
    $root = if ([string]::IsNullOrWhiteSpace($winRoot)) { "" } else { Strip-WinExtendedPrefix -Path $winRoot }
    $rel = $plainDir.Substring($root.Length).TrimStart('\', '/')
    $segs = @($rel -split '[\\/]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and $_ -ne '.' })
    if ($RejectRootLeaf -and $segs.Count -eq 0) {
        throw "Refusing to use root directory directly for ${Purpose}: $plainDir"
    }
    if ([string]::IsNullOrWhiteSpace($root) -or -not [System.IO.Directory]::Exists((ConvertTo-WinLongPath -Path $root))) {
        throw "Root directory for $Purpose does not exist: $root"
    }
    Assert-SafeWindowsAncestorDir -DirPath $root -IsRoot $true -IsLeaf ($segs.Count -eq 0) -CurrentUserSid $CurrentUserSid -CanonTempPath $TempPolicy.CanonTemp -TempAllowedMasks $TempPolicy.AllowedMasks -Purpose $Purpose

    $cur = $root
    $creating = $false
    $missingSegments = @()
    for ($i = 0; $i -lt $segs.Count; $i++) {
        $seg = $segs[$i]
        if ($seg -eq "..") {
            throw "Refusing '..' component in $Purpose path: $plainDir"
        }
        $cur = $cur.TrimEnd('\') + '\' + $seg
        $winCur = ConvertTo-WinLongPath -Path $cur
        $isLeaf = ($i -eq ($segs.Count - 1))
        if (-not $creating) {
            if ([System.IO.Directory]::Exists($winCur) -or [System.IO.File]::Exists($winCur) -or (Test-IsReparsePoint -Path $winCur)) {
                Assert-SafeWindowsAncestorDir -DirPath $cur -IsRoot $false -IsLeaf $isLeaf -CurrentUserSid $CurrentUserSid -CanonTempPath $TempPolicy.CanonTemp -TempAllowedMasks $TempPolicy.AllowedMasks -Purpose $Purpose
                continue
            }
            $creating = $true
        }
        $missingSegments += $winCur
    }
    return ,$missingSegments
}

function Assert-ProtectedOwnerOnlyFileAcl {
    param(
        [string]$FilePath,
        [string]$CurrentUserSid
    )
    $winFile = ConvertTo-WinLongPath -Path $FilePath
    $acl = Get-WinFileAcl -Path $winFile
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-TrustedWindowsOwnerSid -OwnerSid $ownerSid -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $false)) {
        throw "Link file $FilePath has untrusted owner SID $ownerSid"
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "Link file $FilePath DACL inheritance is still enabled"
    }
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    if ($rules.Count -eq 0) {
        throw "Link file $FilePath has empty DACL"
    }
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "Link file $FilePath contains non-Allow ACE"
        }
        if ($rule.IsInherited) {
            throw "Link file $FilePath contains inherited ACE"
        }
        if ($rule.IdentityReference.Value -ne $CurrentUserSid) {
            throw "Link file $FilePath grants access to non-owner SID $($rule.IdentityReference.Value)"
        }
    }
}

function Stop-ClientDaemonBestEffort {
    param([string]$ClientExe)
    if ([string]::IsNullOrWhiteSpace($ClientExe) -or -not (Test-Path -LiteralPath $ClientExe)) {
        return
    }
    $prevErr = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $ClientExe -stop *> $null
    }
    finally {
        $global:LASTEXITCODE = 0
        $ErrorActionPreference = $prevErr
    }
}

function Assert-ValidLinkSyntax {
    param([string]$RawLink)
    $trimmed = if ($null -eq $RawLink) { "" } else { $RawLink.Trim() }
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw "Connection link is empty"
    }
    if ($trimmed -match '[\s\x00-\x1f\x7f]') {
        throw "Connection link must be a single line without whitespace or control characters"
    }
    if (-not $trimmed.StartsWith("rdpbroker://", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Connection link must start with rdpbroker://"
    }
    $withoutScheme = $trimmed.Substring("rdpbroker://".Length)
    $beforeFrag = ($withoutScheme -split '#', 2)[0]
    $parts = $beforeFrag -split '\?', 2
    $authority = $parts[0]
    if ($authority -match '/') {
        $authParts = $authority -split '/', 2
        if (-not [string]::IsNullOrEmpty($authParts[1])) {
            throw "Connection link must not contain a path"
        }
        $authority = $authParts[0]
    }
    $atIdx = $authority.LastIndexOf('@')
    if ($atIdx -le 0 -or $atIdx -ge ($authority.Length - 1)) {
        throw "Connection link must have <psk>@<host>:<port> authority"
    }
    $hostPort = $authority.Substring($atIdx + 1)
    if ($hostPort -notmatch '^(\[[^\]]+\]|[^:\[\]]+):([0-9]+)$') {
        throw "Connection link server must be <host>:<port>"
    }
    $portNum = [int]$Matches[2]
    if ($portNum -lt 1 -or $portNum -gt 65535) {
        throw "Connection link port must be between 1 and 65535"
    }
    if ($parts.Count -lt 2 -or [string]::IsNullOrEmpty($parts[1])) {
        throw "Connection link must include a non-empty pin= query parameter"
    }
    $pinValue = $null
    $seenPin = $false
    $seenSni = $false
    foreach ($kv in ($parts[1] -split '&')) {
        if ($kv -match '^pin=(.*)$') {
            if ($seenPin) {
                throw "Connection link contains duplicate pin= query parameter"
            }
            $seenPin = $true
            $pinValue = $Matches[1]
            if ([string]::IsNullOrWhiteSpace($pinValue)) {
                throw "Connection link pin= parameter cannot be empty"
            }
        } elseif ($kv -match '^sni=(.*)$') {
            if ($seenSni) {
                throw "Connection link contains duplicate sni= query parameter"
            }
            $seenSni = $true
            $sniVal = $Matches[1]
            if (-not [string]::IsNullOrEmpty($sniVal) -and $sniVal -match '[\s\x00-\x1f\x7f-\x9f]') {
                throw "Connection link sni= parameter cannot contain whitespace or control characters"
            }
        } elseif ($kv -match '^([^=]+)=') {
            throw "Connection link contains unsupported query parameter: $($Matches[1])"
        } else {
            throw "Connection link contains malformed query parameter"
        }
    }
    if ([string]::IsNullOrWhiteSpace($pinValue)) {
        throw "Connection link must include a non-empty pin= query parameter"
    }
    foreach ($p in ($pinValue -split ',')) {
        if ($p -notmatch '^(?:sha256:)?[0-9a-fA-F]{64}$') {
            throw "Connection link pin must be 64 hex chars (optional sha256: prefix)"
        }
    }
    return $trimmed
}

function Read-LinkFromStdin {
    $line = $null
    if ($script:PipelineInputLines.Count -gt 0) {
        $nonEmpty = @($script:PipelineInputLines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($nonEmpty.Count -gt 1) {
            throw "Connection link must be a single line"
        }
        $line = if ($nonEmpty.Count -eq 1) { $nonEmpty[0] } else { $script:PipelineInputLines[0] }
    } elseif ($script:ExpectingPipelineInput) {
        throw "Connection link is empty"
    } else {
        $line = [Console]::In.ReadLine()
    }
    if ($null -ne $line) {
        $line = $line.TrimStart([char]0xFEFF)
    }
    return (Assert-ValidLinkSyntax -RawLink $line)
}

function Read-LinkInteractive {
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
        return ""
    }
    $sec = Read-Host -AsSecureString "Paste rdpbroker:// connection link (input hidden; press Enter to skip)"
    if ($null -eq $sec -or $sec.Length -eq 0) {
        return ""
    }
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        if ([string]::IsNullOrWhiteSpace($plain)) {
            return ""
        }
        return (Assert-ValidLinkSyntax -RawLink $plain)
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function Assert-ValidGitHubReleaseParams {
    param(
        [string]$RepoSlug,
        [string]$TagVersion
    )
    if ($RepoSlug -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
        throw "Invalid -Repo '$RepoSlug': must match owner/name"
    }
    $slugParts = $RepoSlug -split '/', 2
    if ($slugParts[0] -in @('.', '..') -or $slugParts[1] -in @('.', '..')) {
        throw "Invalid -Repo '$RepoSlug': owner and repository cannot be '.' or '..'"
    }
    if ($TagVersion -cne "latest" -and $TagVersion -cnotmatch '^v\d+\.\d+\.\d+$') {
        throw "Invalid -Version '$TagVersion': must be 'latest' or 'vMAJOR.MINOR.PATCH'"
    }
}

function Assert-AllowedGitHubDownloadUri {
    param([Uri]$TargetUri)
    $allowedHosts = @(
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com"
    )
    if ($null -eq $TargetUri -or -not $TargetUri.IsAbsoluteUri) {
        throw "Download URI must be absolute: $TargetUri"
    }
    if ($TargetUri.Scheme -cne "https") {
        throw "Refusing non-HTTPS download URI '$TargetUri'"
    }
    if (-not $TargetUri.IsDefaultPort) {
        throw "Refusing non-default HTTPS port in URI '$TargetUri'"
    }
    if (-not [string]::IsNullOrEmpty($TargetUri.UserInfo)) {
        throw "Refusing userinfo in download URI '$TargetUri'"
    }
    $hostLower = $TargetUri.Host.ToLowerInvariant()
    if ($hostLower -notin $allowedHosts) {
        throw "Refusing download host '$($TargetUri.Host)' (not in GitHub allowlist)"
    }
}

function Invoke-SafeGitHubDownload {
    param(
        [string]$Uri,
        [string]$OutFile,
        [int]$MaxRedirects = 10
    )
    $currentUri = [Uri]$Uri
    Assert-AllowedGitHubDownloadUri -TargetUri $currentUri
    for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
        $req = [System.Net.HttpWebRequest]::Create($currentUri)
        $req.Method = "GET"
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "rdp-broker-install/1.0"
        $req.Timeout = 60000
        $req.ReadWriteTimeout = 300000
        $resp = $null
        try {
            try {
                $resp = [System.Net.HttpWebResponse]$req.GetResponse()
            }
            catch [System.Net.WebException] {
                if ($null -eq $_.Exception.Response) {
                    throw
                }
                $resp = [System.Net.HttpWebResponse]$_.Exception.Response
            }
            $status = [int]$resp.StatusCode
            if ($status -in @(301, 302, 303, 307, 308)) {
                if ($hop -ge $MaxRedirects) {
                    throw "Exceeded maximum redirect hops ($MaxRedirects) downloading $Uri"
                }
                $loc = $resp.Headers["Location"]
                if ([string]::IsNullOrWhiteSpace($loc)) {
                    throw "Redirect ($status) missing Location header from $currentUri"
                }
                $nextUri = $null
                if (-not [Uri]::TryCreate($currentUri, $loc.Trim(), [ref]$nextUri)) {
                    throw "Invalid redirect Location '$loc' from $currentUri"
                }
                Assert-AllowedGitHubDownloadUri -TargetUri $nextUri
                $currentUri = $nextUri
                continue
            }
            if ($status -lt 200 -or $status -ge 300) {
                throw "HTTP $status downloading $currentUri"
            }
            $winOut = ConvertTo-WinLongPath -Path $OutFile
            $respStream = $resp.GetResponseStream()
            try {
                $fsOut = [System.IO.File]::Create($winOut)
                try {
                    $respStream.CopyTo($fsOut)
                    $fsOut.Flush()
                }
                finally {
                    $fsOut.Dispose()
                }
            }
            finally {
                if ($null -ne $respStream) {
                    $respStream.Dispose()
                }
            }
            return
        }
        finally {
            if ($null -ne $resp) {
                $resp.Close()
            }
        }
    }
}

function Resolve-LatestTag {
    param([string]$RepoSlug)
    $latestUrl = "https://github.com/$RepoSlug/releases/latest"
    $req = [System.Net.HttpWebRequest]::Create($latestUrl)
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "rdp-broker-install/1.0"
    $req.Timeout = 30000
    $resp = $null
    try {
        try {
            $resp = [System.Net.HttpWebResponse]$req.GetResponse()
        }
        catch [System.Net.WebException] {
            if ($null -eq $_.Exception.Response) {
                throw
            }
            $resp = [System.Net.HttpWebResponse]$_.Exception.Response
        }
        if ($null -eq $resp) {
            throw "Failed to query $latestUrl"
        }
        $status = [int]$resp.StatusCode
        if ($status -notin @(301, 302, 303, 307, 308)) {
            throw "Unexpected HTTP $status querying $latestUrl"
        }
        $loc = $resp.Headers["Location"]
        if ([string]::IsNullOrWhiteSpace($loc)) {
            throw "Release redirect Location header missing from $latestUrl"
        }
        $baseUri = [Uri]$latestUrl
        $resolvedUri = $null
        if (-not [Uri]::TryCreate($baseUri, $loc.Trim(), [ref]$resolvedUri)) {
            throw "Failed to parse release redirect Location '$loc'"
        }
        if ($resolvedUri.Scheme -cne "https" -or
            -not $resolvedUri.IsDefaultPort -or
            -not [string]::IsNullOrEmpty($resolvedUri.UserInfo) -or
            $resolvedUri.Host -ine "github.com") {
            throw "Refusing untrusted release redirect target '$resolvedUri'"
        }
        $expectedPrefix = "/$RepoSlug/releases/tag/"
        if (-not $resolvedUri.AbsolutePath.StartsWith($expectedPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
            -not [string]::IsNullOrEmpty($resolvedUri.Query) -or
            -not [string]::IsNullOrEmpty($resolvedUri.Fragment)) {
            throw "Unexpected release redirect path '$resolvedUri'"
        }
        $tag = $resolvedUri.AbsolutePath.Substring($expectedPrefix.Length).TrimEnd('/')
        if ($tag -cnotmatch '^v\d+\.\d+\.\d+$') {
            throw "Failed to parse valid release tag from redirect '$loc' (got '$tag')"
        }
        return $tag
    }
    finally {
        if ($null -ne $resp) {
            $resp.Close()
        }
    }
}

function Save-OwnerOnlyLinkFile {
    param(
        [string]$Path,
        [string]$RawLink
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        throw "LinkFile path cannot be empty"
    }
    $trimmed = Assert-ValidLinkSyntax -RawLink $RawLink
    $winFullPath = ConvertTo-WinLongPath -Path $Path
    $plainFullPath = Strip-WinExtendedPrefix -Path $winFullPath

    if (Test-IsReparsePoint -Path $winFullPath) {
        throw "Refusing to write link file through symlink or reparse point: $plainFullPath"
    }
    if ([System.IO.Directory]::Exists($winFullPath)) {
        throw "LinkFile path points to a directory: $plainFullPath"
    }

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $sid = $currentUser.Value
    $winParentRaw = [System.IO.Path]::GetDirectoryName($winFullPath)
    $parent = if ([string]::IsNullOrWhiteSpace($winParentRaw)) { "" } else { Strip-WinExtendedPrefix -Path $winParentRaw }
    if ([string]::IsNullOrWhiteSpace($parent)) {
        throw "LinkFile path missing parent directory: $plainFullPath"
    }
    $winParent = ConvertTo-WinLongPath -Path $parent

    $tempPolicy = Get-WindowsTempPolicy
    $canonTemp = $tempPolicy.CanonTemp

    $canonParent = Resolve-CanonicalWinPath -Path $parent
    $protectedRoots = @(
        $env:USERPROFILE,
        $env:HOME,
        $env:APPDATA,
        $env:LOCALAPPDATA,
        [System.IO.Path]::GetTempPath(),
        $env:TEMP,
        $env:TMP
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object {
        try { Resolve-CanonicalWinPath -Path $_ } catch { "" }
    } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    foreach ($pr in $protectedRoots) {
        if ($canonParent -ieq $pr) {
            throw "Refusing to place LinkFile directly inside shared root directory: $parent"
        }
    }

    # Phase 1: Walk and verify existing root + ancestors BEFORE creating or mutating any directory.
    $missingSegments = Test-SafeWindowsDirChain -DirPath $parent -CurrentUserSid $sid -TempPolicy $tempPolicy -Purpose "link file" -RejectRootLeaf $true

    # Phase 2: Create missing directories atomically with fresh owner-only DirectorySecurity while preserving safe existing parents (ADR-0009).
    if ($missingSegments.Count -gt 0) {
        foreach ($winMissing in $missingSegments) {
            New-WinOwnerOnlyDir -Path $winMissing -Owner $currentUser
            if (Test-IsReparsePoint -Path $winMissing) {
                throw "Refusing to write link file inside symlink or reparse-point directory: $winMissing"
            }
        }
        Assert-SafeWindowsAncestorDir -DirPath $parent -IsRoot $false -IsLeaf $true -CurrentUserSid $sid -CanonTempPath $canonTemp -TempAllowedMasks $tempPolicy.AllowedMasks -Purpose "link file"
    }
    if (Test-IsReparsePoint -Path $winParent) {
        throw "Refusing to write link file inside symlink or reparse-point directory: $parent"
    }

    $fileSec = New-Object System.Security.AccessControl.FileSecurity
    $fileSec.SetAccessRuleProtection($true, $false)
    $fileRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $currentUser,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $fileSec.AddAccessRule($fileRule)

    $tmpLink = $parent.TrimEnd('\') + '\' + (".client.link." + [guid]::NewGuid().ToString("N") + ".tmp")
    $winTmpLink = ConvertTo-WinLongPath -Path $tmpLink
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    try {
        $bytes = $utf8NoBom.GetBytes($trimmed + "`n")
        $fsWrite = New-WinOwnerOnlyFileStream -Path $winTmpLink -Security $fileSec
        try {
            $fsWrite.Write($bytes, 0, $bytes.Length)
            $fsWrite.Flush($true)
        }
        finally {
            $fsWrite.Dispose()
        }
        Assert-ProtectedOwnerOnlyFileAcl -FilePath $winTmpLink -CurrentUserSid $sid

        if (Test-IsReparsePoint -Path $winFullPath) {
            throw "Refusing to write link file through symlink or reparse point: $plainFullPath"
        }
        Invoke-WinMoveFileDurable -SourcePath $winTmpLink -DestinationPath $winFullPath
        if (Test-IsReparsePoint -Path $winFullPath) {
            throw "Refusing to verify link file through symlink or reparse point: $plainFullPath"
        }
        Assert-ProtectedOwnerOnlyFileAcl -FilePath $winFullPath -CurrentUserSid $sid
    }
    finally {
        if ([System.IO.File]::Exists($winTmpLink)) {
            [System.IO.File]::Delete($winTmpLink)
        }
    }
}

Assert-ValidGitHubReleaseParams -RepoSlug $Repo -TagVersion $Version
$InstallDir = Resolve-CanonicalRootedDir -Path $InstallDir -ParamName "InstallDir"
$targetExe = Join-Path $InstallDir "rdp-broker-client.exe"
$configDir = Join-Path $env:APPDATA "rdp-broker"
$resolvedBinary = ""
if (-not [string]::IsNullOrWhiteSpace($Binary)) {
    $resolvedBinary = [System.IO.Path]::GetFullPath(
        $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Binary.Trim())
    )
}

if ($Uninstall) {
    $uninstExe = $null
    if (Test-Path -LiteralPath $targetExe -PathType Leaf) {
        if ((Test-IsReparsePoint -Path $InstallDir) -or (Test-IsReparsePoint -Path $targetExe)) {
            throw "Refusing to uninstall through symlink or reparse point: $targetExe"
        }
        $uninstExe = $targetExe
    } elseif (-not [string]::IsNullOrWhiteSpace($resolvedBinary) -and (Test-Path -LiteralPath $resolvedBinary -PathType Leaf)) {
        if (Test-IsReparsePoint -Path $resolvedBinary) {
            throw "Refusing to execute symlink or reparse point: $resolvedBinary"
        }
        $binVer = @(& $resolvedBinary -version)
        if ($LASTEXITCODE -ne 0 -or $binVer.Count -ne 1 -or ([string]$binVer[0]).Trim() -cnotmatch '^rdp-broker-client ') {
            throw "Binary failed -version check: $resolvedBinary"
        }
        $uninstExe = $resolvedBinary
    }
    if ($uninstExe) {
        Stop-ClientDaemonBestEffort -ClientExe $uninstExe
        & $uninstExe -autostart=off
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker-client -autostart=off failed with exit $LASTEXITCODE"
        }
    } else {
        Write-Host "[install-client] rdp-broker-client.exe not found; skipping daemon stop and autostart removal"
    }
    if (Test-Path -LiteralPath $targetExe) {
        if ((Test-IsReparsePoint -Path $InstallDir) -or (Test-IsReparsePoint -Path $targetExe)) {
            throw "Refusing to remove symlink or reparse point: $targetExe"
        }
        Remove-Item -LiteralPath $targetExe -Force
        Write-Host "[install-client] Removed $targetExe"
    }
    if ($Purge -and (Test-Path -LiteralPath $configDir)) {
        if (Test-IsReparsePoint -Path $configDir) {
            throw "Refusing to purge symlink or reparse point: $configDir"
        }
        Remove-Item -LiteralPath $configDir -Recurse -Force
        Write-Host "[install-client] Purged $configDir"
    }
    exit 0
}

if ($Start) {
    $Autostart = $true
}

$tmpDir = Join-Path $env:TEMP ("rdp-broker-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$tmpExe = Join-Path $tmpDir "rdp-broker-client.exe"

try {
    $tag = $Version
    if (-not [string]::IsNullOrWhiteSpace($resolvedBinary)) {
        if (-not (Test-Path -LiteralPath $resolvedBinary -PathType Leaf)) {
            throw "Local binary not found: $resolvedBinary"
        }
        Copy-Item -Force -LiteralPath $resolvedBinary -Destination $tmpExe
    } else {
        if ($tag -ceq "latest") {
            Write-Host "[install-client] Resolving latest release from github.com/$Repo..."
            $tag = Resolve-LatestTag -RepoSlug $Repo
        }
        # Releases publish windows-amd64 only; Windows ARM64 runs it via x64 emulation.
        $asset = "rdp-broker-client-windows-amd64.exe"
        $baseUrl = "https://github.com/$Repo/releases/download/$tag"
        $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"

        Write-Host "[install-client] Downloading $asset ($tag)..."
        Invoke-SafeGitHubDownload -Uri "$baseUrl/$asset" -OutFile $tmpExe
        Invoke-SafeGitHubDownload -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath

        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sumsPath) {
            if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') {
                $name = $Matches[2] -replace '^\./', ''
                if ($name -eq $asset) {
                    $expected = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $expected) {
            throw "Checksum entry for $asset not found in SHA256SUMS.txt"
        }
        $actual = (Get-FileHash -LiteralPath $tmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for $asset (got $actual, want $expected)"
        }
    }

    $rawVer = @(& $tmpExe -version)
    if ($LASTEXITCODE -ne 0) {
        throw "Downloaded binary failed -version check (exit $LASTEXITCODE)"
    }
    $verOut = if ($rawVer.Count -eq 1) { ([string]$rawVer[0]).Trim() } else { ($rawVer -join "`n").Trim() }
    if ([string]::IsNullOrWhiteSpace($resolvedBinary)) {
        $expectedVerPattern = "^rdp-broker-client $([regex]::Escape($tag)) \(commit .*, built .*\)$"
        if ($rawVer.Count -ne 1 -or $verOut -cnotmatch $expectedVerPattern) {
            throw "Downloaded binary -version output '$verOut' does not match expected release tag '$tag'"
        }
    } else {
        if ($rawVer.Count -ne 1 -or $verOut -cnotmatch '^rdp-broker-client ') {
            throw "Local binary -version output '$verOut' does not start with 'rdp-broker-client '"
        }
    }

    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $tempPolicy = Get-WindowsTempPolicy
    $missingInstallDirs = Test-SafeWindowsDirChain -DirPath $InstallDir -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "install directory" -RejectRootLeaf $true

    $winTargetExe = ConvertTo-WinLongPath -Path $targetExe
    if (Test-IsReparsePoint -Path $winTargetExe) {
        throw "Refusing to overwrite symlink or reparse-point binary: $targetExe"
    }
    if ([System.IO.Directory]::Exists($winTargetExe)) {
        throw "Target binary path is a directory: $targetExe"
    }

    Stop-ClientDaemonBestEffort -ClientExe $targetExe

    foreach ($winMissing in $missingInstallDirs) {
        [System.IO.Directory]::CreateDirectory($winMissing) | Out-Null
        if (Test-IsReparsePoint -Path $winMissing) {
            throw "Refusing to install into symlink or reparse-point directory: $winMissing"
        }
    }
    if ($missingInstallDirs.Count -gt 0) {
        Assert-SafeWindowsAncestorDir -DirPath $InstallDir -IsRoot $false -IsLeaf $true -CurrentUserSid $currentSid -CanonTempPath $tempPolicy.CanonTemp -TempAllowedMasks $tempPolicy.AllowedMasks -Purpose "install directory"
    }
    if (Test-IsReparsePoint -Path $InstallDir) {
        throw "Refusing to install into symlink or reparse-point directory: $InstallDir"
    }

    $stageExe = Join-Path $InstallDir (".rdp-broker-client." + [guid]::NewGuid().ToString("N") + ".tmp")
    $winStageExe = ConvertTo-WinLongPath -Path $stageExe
    $winTmpExe = ConvertTo-WinLongPath -Path $tmpExe
    try {
        [System.IO.File]::Copy($winTmpExe, $winStageExe, $true)
        if (Test-IsReparsePoint -Path $winTargetExe) {
            throw "Refusing to overwrite symlink or reparse-point binary: $targetExe"
        }
        Invoke-WinMoveFileDurable -SourcePath $winStageExe -DestinationPath $winTargetExe
        if (Test-IsReparsePoint -Path $winTargetExe) {
            throw "Refusing to verify symlink or reparse-point binary: $targetExe"
        }
    }
    finally {
        if ([System.IO.File]::Exists($winStageExe)) {
            [System.IO.File]::Delete($winStageExe)
        }
    }
    Write-Host "[install-client] Installed $targetExe ($verOut)"
}
finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -LiteralPath $tmpDir
    }
}

$explicitLinkFile = $PSBoundParameters.ContainsKey('LinkFile')
$linkValue = ""
if ($LinkStdin) {
    $linkValue = Read-LinkFromStdin
} elseif ($Autostart -and (-not [string]::IsNullOrWhiteSpace($env:RDP_BROKER_LINK))) {
    $linkValue = Assert-ValidLinkSyntax -RawLink $env:RDP_BROKER_LINK
} elseif ($Autostart -and (-not (Test-Path -LiteralPath $LinkFile))) {
    $linkValue = Read-LinkInteractive
}

if ($Autostart -and (-not $explicitLinkFile)) {
    # Delegate default client.link validation and creation to rdp-broker-client -autostart=on
    # via RDP_BROKER_LINK env (never argv) so securefile + proto.ParseConnectionLink own persistence.
    $prevEnvLink = $env:RDP_BROKER_LINK
    try {
        if (-not [string]::IsNullOrWhiteSpace($linkValue)) {
            $env:RDP_BROKER_LINK = $linkValue
        }
        & $targetExe -autostart=on -socks $Socks
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker-client -autostart=on failed with exit $LASTEXITCODE"
        }
    }
    finally {
        if ($null -eq $prevEnvLink) {
            Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
        } else {
            $env:RDP_BROKER_LINK = $prevEnvLink
        }
    }
} else {
    if (-not [string]::IsNullOrWhiteSpace($linkValue)) {
        Save-OwnerOnlyLinkFile -Path $LinkFile -RawLink $linkValue
        Write-Host "[install-client] Saved connection link to $LinkFile"
    }
    if ($Autostart) {
        & $targetExe -autostart=on -link-file $LinkFile -socks $Socks
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker-client -autostart=on failed with exit $LASTEXITCODE"
        }
    }
}

if ($Start) {
    $statusOut = (& $targetExe -autostart=status | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "rdp-broker-client -autostart=status failed with exit $LASTEXITCODE"
    }
    if ($statusOut -notmatch '^autostart:\s+enabled\s+\(.*,\s*config=(.+)\)\s*$') {
        throw "Failed to determine registered task name from -autostart=status output: $statusOut"
    }
    $taskName = $Matches[1].Trim().TrimStart('\')
    & schtasks.exe /Run /TN $taskName
    if ($LASTEXITCODE -ne 0) {
        throw "schtasks /Run failed with exit $LASTEXITCODE"
    }
    Write-Host "[install-client] Started Windows Task Scheduler task '$taskName'"
}

if ($AddToPath) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($userPath) {
        $parts = @($userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    $already = $false
    foreach ($p in $parts) {
        $normEntry = $p.Trim().Trim('"')
        if ([System.IO.Path]::IsPathRooted($normEntry)) {
            try {
                $normEntry = [System.IO.Path]::GetFullPath($normEntry)
            }
            catch {
            }
        }
        if ($normEntry.TrimEnd('\', '/') -ieq $InstallDir.TrimEnd('\', '/')) {
            $already = $true
            break
        }
    }
    if (-not $already) {
        $newPath = if ([string]::IsNullOrWhiteSpace($userPath)) { $InstallDir } else { $userPath.TrimEnd(';') + ";$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "[install-client] Added $InstallDir to user PATH (open a new shell to use it)"
    }
}

Write-Host ""
if (-not (Test-Path -LiteralPath $LinkFile)) {
    Write-Host "Next steps (supply link via RDP_BROKER_LINK or press b in TUI to save client.link & toggle autostart):"
    Write-Host "  `$sec = Read-Host -AsSecureString -Prompt 'rdpbroker:// link'; `$env:RDP_BROKER_LINK = (New-Object System.Net.NetworkCredential('', `$sec)).Password"
    Write-Host "  `"$targetExe`" -socks $Socks"
} else {
    Write-Host "Run interactive TUI (press b anytime to toggle start on boot):"
    Write-Host "  `"$targetExe`" -link-file `"$LinkFile`" -socks $Socks"
}
if ($Start) {
    Write-Host "Attach to running background daemon:"
    Write-Host "  `"$targetExe`" -attach"
}
