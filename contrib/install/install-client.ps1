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
    $plain = Strip-WinExtendedPrefix -Path (ConvertTo-WinLongPath -Path $Path)
    $full = [System.IO.Path]::GetFullPath($plain)
    $root = [System.IO.Path]::GetPathRoot($full)
    if ([string]::IsNullOrWhiteSpace($root)) {
        return $full.TrimEnd('\', '/')
    }
    $rel = $full.Substring($root.Length).TrimStart('\', '/')
    if ([string]::IsNullOrEmpty($rel)) {
        return $root.TrimEnd('\') + '\'
    }
    $cur = $root.TrimEnd('\') + '\'
    $segs = $rel -split '[\\/]+'
    for ($i = 0; $i -lt $segs.Length; $i++) {
        $seg = $segs[$i]
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.') { continue }
        $resolvedSeg = $seg
        try {
            $di = [System.IO.DirectoryInfo]::new($cur)
            if ($di.Exists) {
                $matches = $di.GetFileSystemInfos($seg)
                if ($matches.Length -eq 1 -and -not [string]::IsNullOrEmpty($matches[0].Name)) {
                    $resolvedSeg = $matches[0].Name
                }
            }
        }
        catch {
        }
        $cur = Join-Path $cur $resolvedSeg
    }
    return $cur.TrimEnd('\', '/')
}

function Invoke-AddTypeInSafeTemp {
    param(
        [string]$TypeDefinition,
        [string]$SafeTempDir
    )
    if ([string]::IsNullOrWhiteSpace($SafeTempDir) -or -not [System.IO.Directory]::Exists((ConvertTo-WinLongPath -Path $SafeTempDir))) {
        throw "Safe temporary directory missing for Add-Type: $SafeTempDir"
    }
    $plainTemp = Strip-WinExtendedPrefix -Path $SafeTempDir
    $prevTemp = $env:TEMP
    $prevTmp = $env:TMP
    $env:TEMP = $plainTemp
    $env:TMP = $plainTemp
    try {
        Add-Type -TypeDefinition $TypeDefinition | Out-Null
    }
    finally {
        if ($null -eq $prevTemp) { Remove-Item Env:TEMP -ErrorAction SilentlyContinue } else { $env:TEMP = $prevTemp }
        if ($null -eq $prevTmp) { Remove-Item Env:TMP -ErrorAction SilentlyContinue } else { $env:TMP = $prevTmp }
    }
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

function New-ProtectedOwnerOnlyDir {
    param([string]$Path, [string]$OwnerSid)
    $winPath = ConvertTo-WinLongPath -Path $Path
    $dirSec = New-Object System.Security.AccessControl.DirectorySecurity
    $dirSec.SetAccessRuleProtection($true, $false)
    $sidObj = New-Object System.Security.Principal.SecurityIdentifier($OwnerSid)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $sidObj,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $dirSec.SetAccessRule($rule)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $di = [System.IO.DirectoryInfo]::new($winPath)
        [System.IO.FileSystemAclExtensions]::Create($di, $dirSec)
    } else {
        [System.IO.Directory]::CreateDirectory($winPath, $dirSec) | Out-Null
    }
    if (Test-IsReparsePoint -Path $winPath) {
        throw "Refusing symlink/reparse staging directory: $Path"
    }
}

function Remove-DirectoryTreeNoReparse {
    param(
        [string]$DirPath,
        [string]$CurrentUserSid,
        [hashtable]$TempPolicy
    )
    $winDir = ConvertTo-WinLongPath -Path (Resolve-CanonicalWinPath -Path $DirPath)
    if (Test-IsReparsePoint -Path $winDir) {
        throw "Refusing to purge symlink or reparse point: $DirPath"
    }
    if (-not ([System.Management.Automation.PSTypeName]'RdpBrokerSafePurge').Type) {
        $baseTemp = if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
        $compileTmp = Join-Path $baseTemp ("rdp-broker-purge-" + [guid]::NewGuid().ToString("N"))
        $missingCompile = Test-SafeWindowsDirChain -DirPath $compileTmp -CurrentUserSid $CurrentUserSid -TempPolicy $TempPolicy -Purpose "purge helper temp directory" -RejectRootLeaf $true
        if ($missingCompile.Count -ne 1) {
            throw "Unexpected temp staging chain for $compileTmp"
        }
        New-ProtectedOwnerOnlyDir -Path $compileTmp -OwnerSid $CurrentUserSid
        try {
            Invoke-AddTypeInSafeTemp -SafeTempDir $compileTmp -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class RdpBrokerSafePurge {
    private const uint FILE_LIST_DIRECTORY = 0x0001;
    private const uint FILE_TRAVERSE = 0x0020;
    private const uint FILE_READ_ATTRIBUTES = 0x0080;
    private const uint FILE_WRITE_ATTRIBUTES = 0x0100;
    private const uint DELETE = 0x00010000;
    private const uint READ_CONTROL = 0x00020000;
    private const uint SYNCHRONIZE = 0x00100000;
    private const uint FILE_SHARE_READ = 0x01;
    private const uint FILE_SHARE_WRITE = 0x02;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_READONLY = 0x0001;
    private const uint FILE_ATTRIBUTE_DIRECTORY = 0x0010;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x0080;
    private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x0400;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FILE_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FILE_DIRECTORY_FILE = 0x00000001;
    private const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020;
    private const uint OBJ_CASE_INSENSITIVE = 0x00000040;
    private const int ERROR_NO_MORE_FILES = 18;
    private const int ERROR_FILE_NOT_FOUND = 2;
    private const int ERROR_ACCESS_DENIED = 5;
    private const int FileBasicInfoClass = 0;
    private const int FileDispositionInfoClass = 4;
    private const int FileIdBothDirectoryInfoClass = 10;
    private const int FileIdBothDirectoryRestartInfoClass = 11;
    private const int SE_FILE_OBJECT = 1;
    private const uint OWNER_SECURITY_INFORMATION = 0x00000001;
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;
    private const byte ACCESS_ALLOWED_ACE_TYPE = 0;
    private const byte ACCESS_DENIED_ACE_TYPE = 1;
    private const byte INHERIT_ONLY_ACE = 0x08;
    private const byte INHERITED_ACE = 0x10;

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_BASIC_INFO {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_DISPOSITION_INFO {
        public byte DeleteFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ACL_SIZE_INFORMATION {
        public uint AceCount;
        public uint AclBytesInUse;
        public uint AclBytesFree;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ACE_HEADER {
        public byte AceType;
        public byte AceFlags;
        public ushort AceSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ACCESS_ALLOWED_ACE {
        public ACE_HEADER Header;
        public uint Mask;
        public uint SidStart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct OBJECT_ATTRIBUTES {
        public uint Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_STATUS_BLOCK {
        public IntPtr Status;
        public UIntPtr Information;
    }

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int NtOpenFile(
        out SafeFileHandle fileHandle,
        uint desiredAccess,
        ref OBJECT_ATTRIBUTES objectAttributes,
        out IO_STATUS_BLOCK ioStatusBlock,
        uint shareAccess,
        uint openOptions);

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern uint RtlNtStatusToDosError(int status);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle hFile,
        int FileInformationClass,
        IntPtr lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(
        SafeFileHandle hFile,
        int FileInformationClass,
        IntPtr lpFileInformation,
        uint dwBufferSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        SafeFileHandle handle,
        int ObjectType,
        uint SecurityInfo,
        out IntPtr ppsidOwner,
        IntPtr ppsidGroup,
        out IntPtr ppDacl,
        IntPtr ppSacl,
        out IntPtr ppSecurityDescriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSidToStringSidW(IntPtr pSid, out IntPtr StringSid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetAclInformation(IntPtr pAcl, out ACL_SIZE_INFORMATION pAclInformation, uint nAclInformationLength, int dwAclInformationClass);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetAce(IntPtr pAcl, uint dwAceIndex, out IntPtr pAce);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static string SidToString(IntPtr pSid) {
        IntPtr pStr;
        if (!ConvertSidToStringSidW(pSid, out pStr)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        try {
            return Marshal.PtrToStringUni(pStr) ?? "";
        } finally {
            LocalFree(pStr);
        }
    }

    private static bool IsTrustedDirSid(string sid, string currentUserSid) {
        return sid == currentUserSid || sid == "S-1-5-18" || sid == "S-1-5-32-544" ||
            sid == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    }

    // Keep in sync with Test-BroadUntrustedWellKnownSid.
    private static bool IsBroadUntrustedSid(string sid) {
        switch (sid) {
            case "S-1-1-0":
            case "S-1-5-32-545":
            case "S-1-5-11":
            case "S-1-5-32-546":
            case "S-1-5-7":
            case "S-1-5-4":
            case "S-1-5-2":
                return true;
            default:
                return false;
        }
    }

    private static uint ExpandGeneric(uint rawMask) {
        uint outMask = rawMask;
        if ((outMask & 0x80000000u) != 0) outMask = (outMask & ~0x80000000u) | 0x00120089u;
        if ((outMask & 0x40000000u) != 0) outMask = (outMask & ~0x40000000u) | 0x00100116u;
        if ((outMask & 0x20000000u) != 0) outMask = (outMask & ~0x20000000u) | 0x001200A0u;
        if ((outMask & 0x10000000u) != 0) outMask = (outMask & ~0x10000000u) | 0x001F01FFu;
        return outMask;
    }

    private static void VerifySafeSubdirHandle(SafeFileHandle hDir, string displayPath, string currentUserSid,
        bool volumeRoot = false, string canonTemp = null, IDictionary<string, uint[]> tempAllowedMasks = null) {
        bool useTempPolicy = !volumeRoot && !String.IsNullOrEmpty(canonTemp);
        bool isTempRoot = useTempPolicy && String.Equals(displayPath, canonTemp, StringComparison.OrdinalIgnoreCase);
        bool inTemp = useTempPolicy && displayPath.StartsWith(canonTemp + "\\", StringComparison.OrdinalIgnoreCase);
        IntPtr pOwner, pDacl, pSD;
        uint rc = GetSecurityInfo(hDir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, out pOwner, IntPtr.Zero, out pDacl, IntPtr.Zero, out pSD);
        if (rc != 0) throw new Win32Exception((int)rc);
        try {
            string owner = SidToString(pOwner);
            if (!IsTrustedDirSid(owner, currentUserSid)) {
                throw new UnauthorizedAccessException("Refusing to purge directory with untrusted owner (" + owner + "): " + displayPath);
            }
            if (pDacl == IntPtr.Zero) {
                throw new UnauthorizedAccessException("Refusing to purge directory with null DACL: " + displayPath);
            }
            ACL_SIZE_INFORMATION aclInfo;
            if (!GetAclInformation(pDacl, out aclInfo, (uint)Marshal.SizeOf(typeof(ACL_SIZE_INFORMATION)), 2)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            const uint alwaysForbidden = 0x0040 | 0x00040000 | 0x00080000;
            uint unsafeMask = volumeRoot ? alwaysForbidden : alwaysForbidden | 0x0002 | 0x0004 | 0x0010 | 0x0100 | 0x00010000;
            for (uint i = 0; i < aclInfo.AceCount; i++) {
                IntPtr pAce;
                if (!GetAce(pDacl, i, out pAce)) throw new Win32Exception(Marshal.GetLastWin32Error());
                ACCESS_ALLOWED_ACE ace = (ACCESS_ALLOWED_ACE)Marshal.PtrToStructure(pAce, typeof(ACCESS_ALLOWED_ACE));
                if (ace.Header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
                if (ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE) {
                    throw new UnauthorizedAccessException("Unsupported ACE in directory DACL: " + displayPath);
                }
                IntPtr pSid = new IntPtr(pAce.ToInt64() + Marshal.OffsetOf(typeof(ACCESS_ALLOWED_ACE), "SidStart").ToInt64());
                string sid = SidToString(pSid);
                if (IsTrustedDirSid(sid, currentUserSid) || sid == "S-1-3-0") continue;
                if (volumeRoot && (ace.Header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
                uint m = ExpandGeneric(ace.Mask);
                if ((m & unsafeMask) == 0) continue;
                if ((m & alwaysForbidden) == 0 && !IsBroadUntrustedSid(sid)) {
                    if (isTempRoot) continue;
                    uint[] masks;
                    if (inTemp && (ace.Header.AceFlags & INHERITED_ACE) != 0 && tempAllowedMasks != null &&
                        tempAllowedMasks.TryGetValue(sid, out masks) &&
                        Array.Exists(masks, allowed => (m & ~allowed) == 0)) {
                        continue;
                    }
                }
                throw new UnauthorizedAccessException("Refusing to purge writable directory (" + sid + "): " + displayPath);
            }
        } finally {
            LocalFree(pSD);
        }
    }

    private static string GetFinalPath(SafeFileHandle hFile) {
        StringBuilder sb = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandleW(hFile, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error());
        return sb.ToString();
    }

    private static void DeleteByHandle(SafeFileHandle h) {
        FILE_DISPOSITION_INFO disp;
        disp.DeleteFile = 1;
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO)));
        try {
            Marshal.StructureToPtr(disp, ptr, false);
            if (!SetFileInformationByHandle(h, FileDispositionInfoClass, ptr, (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO)))) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        } finally {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static void ClearReadOnly(SafeFileHandle h, uint curAttrs) {
        FILE_BASIC_INFO info = new FILE_BASIC_INFO();
        uint next = curAttrs & ~FILE_ATTRIBUTE_READONLY;
        info.FileAttributes = next == 0 ? FILE_ATTRIBUTE_NORMAL : next;
        IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FILE_BASIC_INFO)));
        try {
            Marshal.StructureToPtr(info, ptr, false);
            if (!SetFileInformationByHandle(h, FileBasicInfoClass, ptr, (uint)Marshal.SizeOf(typeof(FILE_BASIC_INFO)))) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        } finally {
            Marshal.FreeHGlobal(ptr);
        }
    }

    private static List<string> EnumerateChildNames(SafeFileHandle hDir) {
        List<string> names = new List<string>();
        const uint bufSize = 65536;
        IntPtr buf = Marshal.AllocHGlobal((int)bufSize);
        try {
            int infoClass = FileIdBothDirectoryRestartInfoClass;
            while (GetFileInformationByHandleEx(hDir, infoClass, buf, bufSize)) {
                infoClass = FileIdBothDirectoryInfoClass;
                IntPtr cur = buf;
                while (true) {
                    uint nextOffset = (uint)Marshal.ReadInt32(cur, 0);
                    int nameLenBytes = Marshal.ReadInt32(cur, 60);
                    string name = Marshal.PtrToStringUni(new IntPtr(cur.ToInt64() + 104), nameLenBytes / 2);
                    if (name != "." && name != "..") {
                        names.Add(name);
                    }
                    if (nextOffset == 0) break;
                    cur = new IntPtr(cur.ToInt64() + nextOffset);
                }
            }
            int err = Marshal.GetLastWin32Error();
            if (err != ERROR_NO_MORE_FILES && err != 0) {
                throw new Win32Exception(err);
            }
        } finally {
            Marshal.FreeHGlobal(buf);
        }
        return names;
    }

    private static SafeFileHandle OpenRelative(SafeFileHandle hDir, string name, uint[] access, uint options, bool allowMissing) {
        if (name.Length == 0 || name.Length > 32766 || name == "." || name == ".." ||
            name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0 || name.IndexOf(':') >= 0 || name.IndexOf('\0') >= 0) {
            throw new UnauthorizedAccessException("Invalid directory entry for purge");
        }
        IntPtr nameBuffer = IntPtr.Zero;
        IntPtr nameStruct = IntPtr.Zero;
        bool addedRef = false;
        try {
            nameBuffer = Marshal.StringToHGlobalUni(name);
            UNICODE_STRING childName = new UNICODE_STRING();
            childName.Length = (ushort)(name.Length * 2);
            childName.MaximumLength = (ushort)(childName.Length + 2);
            childName.Buffer = nameBuffer;
            nameStruct = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            Marshal.StructureToPtr(childName, nameStruct, false);

            hDir.DangerousAddRef(ref addedRef);
            OBJECT_ATTRIBUTES attrs = new OBJECT_ATTRIBUTES();
            attrs.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
            attrs.RootDirectory = hDir.DangerousGetHandle();
            attrs.ObjectName = nameStruct;
            attrs.Attributes = OBJ_CASE_INSENSITIVE;

            foreach (uint desired in access) {
                SafeFileHandle hChild;
                IO_STATUS_BLOCK io;
                int status = NtOpenFile(out hChild, desired, ref attrs, out io, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | options);
                if (status == 0 && hChild != null && !hChild.IsInvalid) return hChild;
                if (hChild != null) hChild.Dispose();
                if (status >= 0) throw new InvalidOperationException("Unexpected result opening purge child: " + name);
                int err = (int)RtlNtStatusToDosError(status);
                if (allowMissing && err == ERROR_FILE_NOT_FOUND) return null;
                if (err != ERROR_ACCESS_DENIED) throw new Win32Exception(err);
            }
            throw new Win32Exception(ERROR_ACCESS_DENIED);
        } finally {
            if (addedRef) hDir.DangerousRelease();
            Marshal.FreeHGlobal(nameStruct);
            Marshal.FreeHGlobal(nameBuffer);
        }
    }

    private static readonly uint[] PurgeChildAccess = {
        FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE | FILE_LIST_DIRECTORY | READ_CONTROL | FILE_WRITE_ATTRIBUTES,
        FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE | READ_CONTROL,
        FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE
    };

    private static void PurgeHandle(SafeFileHandle hDir, string expectedFinalPath, string currentUserSid) {
        string parentPrefix = expectedFinalPath.EndsWith("\\", StringComparison.Ordinal) ? expectedFinalPath : expectedFinalPath + "\\";
        List<string> children = EnumerateChildNames(hDir);
        foreach (string name in children) {
            string childWinPath = parentPrefix + name;
            SafeFileHandle hChild = OpenRelative(hDir, name, PurgeChildAccess, 0, true);
            if (hChild == null) continue;
            try {
                string childFinal = GetFinalPath(hChild);
                if (!String.Equals(childFinal, childWinPath, StringComparison.Ordinal)) {
                    throw new UnauthorizedAccessException("Purge child path mismatch: " + childFinal);
                }
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(hChild, out info)) {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    DeleteByHandle(hChild);
                    continue;
                }
                if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    VerifySafeSubdirHandle(hChild, childFinal, currentUserSid);
                    PurgeHandle(hChild, childFinal, currentUserSid);
                    DeleteByHandle(hChild);
                } else {
                    if ((info.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                        ClearReadOnly(hChild, info.FileAttributes);
                    }
                    DeleteByHandle(hChild);
                }
            } finally {
                hChild.Dispose();
            }
        }
    }

    private static void VerifyPurgeDirectory(SafeFileHandle handle, string expected, string currentUserSid, bool volumeRoot,
        string canonTemp = null, IDictionary<string, uint[]> tempAllowedMasks = null) {
        BY_HANDLE_FILE_INFORMATION info;
        if (!GetFileInformationByHandle(handle, out info)) {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            throw new UnauthorizedAccessException("Refusing to purge through non-directory or reparse point: " + expected);
        }
        string finalPath = GetFinalPath(handle).TrimEnd('\\');
        if (!String.Equals(finalPath, expected.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) {
            throw new UnauthorizedAccessException("Purge directory handle path mismatch: " + expected);
        }
        VerifySafeSubdirHandle(handle, finalPath, currentUserSid, volumeRoot, canonTemp, tempAllowedMasks);
    }

    private static string ToExtendedPath(string path) {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path;
        return path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
    }

    public static void Purge(string dirPath, string currentUserSid) {
        Purge(dirPath, currentUserSid, null, null);
    }

    public static void Purge(string dirPath, string currentUserSid, string canonTemp, IDictionary<string, uint[]> tempAllowedMasks) {
        dirPath = ToExtendedPath(dirPath);
        if (!String.IsNullOrEmpty(canonTemp)) canonTemp = ToExtendedPath(canonTemp).TrimEnd('\\');
        int rootLength;
        if (dirPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) {
            int serverEnd = dirPath.IndexOf('\\', 8);
            int shareEnd = serverEnd > 8 ? dirPath.IndexOf('\\', serverEnd + 1) : -1;
            if (shareEnd <= serverEnd + 1) throw new ArgumentException("Invalid purge share path: " + dirPath);
            rootLength = shareEnd + 1;
        } else {
            if (dirPath.Length < 7 || dirPath[5] != ':' || dirPath[6] != '\\' ||
                !((dirPath[4] >= 'A' && dirPath[4] <= 'Z') || (dirPath[4] >= 'a' && dirPath[4] <= 'z'))) {
                throw new ArgumentException("Invalid purge volume path: " + dirPath);
            }
            rootLength = 7;
        }
        if (dirPath.Length == rootLength) throw new ArgumentException("Refusing to purge a volume or share root");
        string volume = dirPath.Substring(0, rootLength);
        string[] segments = dirPath.Substring(rootLength).Split('\\');
        const uint ancestorAccess = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
        List<SafeFileHandle> held = new List<SafeFileHandle>(segments.Length + 1);
        try {
            SafeFileHandle parent = CreateFileW(volume, ancestorAccess, FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            held.Add(parent);
            if (parent.IsInvalid) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            VerifyPurgeDirectory(parent, volume, currentUserSid, true);
            string expected = volume.TrimEnd('\\');
            for (int i = 0; i < segments.Length; i++) {
                string name = segments[i];
                expected += "\\" + name;
                bool isTargetRoot = i == segments.Length - 1;
                uint access = ancestorAccess;
                if (isTargetRoot) access |= FILE_LIST_DIRECTORY | DELETE;
                parent = OpenRelative(parent, name, new uint[] { access }, FILE_DIRECTORY_FILE, false);
                held.Add(parent);
                if (isTargetRoot) {
                    VerifyPurgeDirectory(parent, expected, currentUserSid, false);
                } else {
                    VerifyPurgeDirectory(parent, expected, currentUserSid, false, canonTemp, tempAllowedMasks);
                }
            }
            string rootFinal = GetFinalPath(parent);
            if (!String.Equals(rootFinal, dirPath, StringComparison.OrdinalIgnoreCase)) {
                throw new UnauthorizedAccessException("Purge root path mismatch: " + dirPath);
            }
            PurgeHandle(parent, rootFinal, currentUserSid);
            DeleteByHandle(parent);
        } finally {
            for (int i = held.Count - 1; i >= 0; i--) held[i].Dispose();
        }
    }
}
"@
        }
        finally {
            $winCompileTmp = ConvertTo-WinLongPath -Path $compileTmp
            if ([System.IO.Directory]::Exists($winCompileTmp)) {
                [System.IO.Directory]::Delete($winCompileTmp, $true)
            }
        }
    }
    $tempMasks = [System.Collections.Generic.Dictionary[string,uint32[]]]::new()
    foreach ($sid in $TempPolicy.AllowedMasks.Keys) {
        $tempMasks.Add($sid, [uint32[]]$TempPolicy.AllowedMasks[$sid])
    }
    [RdpBrokerSafePurge]::Purge($winDir, $CurrentUserSid, $TempPolicy.CanonTemp, $tempMasks)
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
        [string]$DestinationPath,
        [string]$SafeTempDir
    )
    if (-not ([System.Management.Automation.PSTypeName]'RdpBrokerWinMove').Type) {
        Invoke-AddTypeInSafeTemp -SafeTempDir $SafeTempDir -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class RdpBrokerWinMove {
    public const uint MOVEFILE_REPLACE_EXISTING = 0x1;
    public const uint MOVEFILE_WRITE_THROUGH = 0x8;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);
}
"@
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

function Assert-SafeWindowsExecutable {
    param(
        [string]$ExePath,
        [string]$CurrentUserSid,
        [string]$Purpose = "client executable"
    )
    $winExe = ConvertTo-WinLongPath -Path $ExePath
    if (Test-IsReparsePoint -Path $winExe) {
        throw "Refusing symlink or reparse $Purpose`: $ExePath"
    }
    if (-not [System.IO.File]::Exists($winExe)) {
        throw "$Purpose does not exist: $ExePath"
    }
    $attrs = [System.IO.File]::GetAttributes($winExe)
    if (($attrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
        throw "$Purpose path is a directory: $ExePath"
    }
    $acl = Get-WinFileAcl -Path $winExe
    $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-TrustedWindowsOwnerSid -OwnerSid $ownerSid -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $true)) {
        throw "Refusing to execute $Purpose with untrusted owner ($ownerSid): $ExePath"
    }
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
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        $sidVal = $rule.IdentityReference.Value
        if ((Test-TrustedWindowsOwnerSid -OwnerSid $sidVal -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $true) -or ($sidVal -eq "S-1-3-0")) {
            continue
        }
        [int64]$mask = Expand-FileGenericMask -RawMask $rule.FileSystemRights.value__
        if (($mask -band $unsafeMask) -ne 0) {
            throw "Unsafe $Purpose DACL on $ExePath (grants write/modify/DACL access to untrusted SID $sidVal)"
        }
    }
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
        [string]$Purpose = "install directory"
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
    if (-not (Test-TrustedWindowsOwnerSid -OwnerSid $ownerSid -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $true)) {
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
        if ((Test-TrustedWindowsOwnerSid -OwnerSid $sidVal -CurrentUserSid $CurrentUserSid -AllowTrustedInstaller $true) -or ($sidVal -eq "S-1-3-0")) {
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
        [string]$Purpose = "install directory",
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
    $trimmed = if ($null -eq $line) { "" } else { $line.TrimStart([char]0xFEFF).Trim() }
    if ([string]::IsNullOrWhiteSpace($trimmed)) {
        throw "Connection link is empty"
    }
    return $trimmed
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
        $trimmed = if ($null -eq $plain) { "" } else { $plain.TrimStart([char]0xFEFF).Trim() }
        return $trimmed
    }
    finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

function Invoke-ClientAutostartWithEnv {
    param(
        [string]$ExePath,
        [string[]]$CliArgs,
        [string]$LinkOverride,
        [bool]$ClearAmbientEnv
    )
    $prevEnvLink = $env:RDP_BROKER_LINK
    try {
        if (-not [string]::IsNullOrWhiteSpace($LinkOverride)) {
            $env:RDP_BROKER_LINK = $LinkOverride
        } elseif ($ClearAmbientEnv) {
            Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
        }
        & $ExePath @CliArgs
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker-client $($CliArgs[0]) failed with exit $LASTEXITCODE"
        }
    }
    finally {
        if ($null -eq $prevEnvLink) {
            Remove-Item Env:RDP_BROKER_LINK -ErrorAction SilentlyContinue
        } else {
            $env:RDP_BROKER_LINK = $prevEnvLink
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
        [int]$MaxRedirects = 10,
        [int64]$MaxBytes = 134217728,
        [int]$TotalTimeoutSeconds = 300
    )
    $currentUri = [Uri]$Uri
    Assert-AllowedGitHubDownloadUri -TargetUri $currentUri
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
        $remainingMs = [int](($TotalTimeoutSeconds * 1000) - $sw.ElapsedMilliseconds)
        if ($remainingMs -le 0) {
            throw "Download timed out after $TotalTimeoutSeconds seconds: $Uri"
        }
        $req = [System.Net.HttpWebRequest]::Create($currentUri)
        $req.Method = "GET"
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "rdp-broker-install/1.0"
        $req.Timeout = [Math]::Min(60000, $remainingMs)
        $req.ReadWriteTimeout = [Math]::Min(60000, $remainingMs)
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
            if ($resp.ContentLength -gt $MaxBytes) {
                throw "Download exceeds maximum allowed size ($($resp.ContentLength) > $MaxBytes bytes): $currentUri"
            }
            $winOut = ConvertTo-WinLongPath -Path $OutFile
            $respStream = $resp.GetResponseStream()
            try {
                $fsOut = [System.IO.File]::Create($winOut)
                try {
                    $buf = New-Object byte[] 65536
                    [int64]$totalRead = 0
                    while ($true) {
                        $remReadMs = [int](($TotalTimeoutSeconds * 1000) - $sw.ElapsedMilliseconds)
                        if ($remReadMs -le 0) {
                            throw "Download timed out after $TotalTimeoutSeconds seconds: $currentUri"
                        }
                        if ($respStream.CanTimeout) {
                            $respStream.ReadTimeout = [Math]::Max(1, [Math]::Min(30000, $remReadMs))
                        }
                        $n = $respStream.Read($buf, 0, $buf.Length)
                        if ($n -le 0) { break }
                        if ($sw.Elapsed.TotalSeconds -gt $TotalTimeoutSeconds) {
                            throw "Download timed out after $TotalTimeoutSeconds seconds: $currentUri"
                        }
                        $totalRead += $n
                        if ($totalRead -gt $MaxBytes) {
                            throw "Download exceeded maximum allowed size ($MaxBytes bytes): $currentUri"
                        }
                        $fsOut.Write($buf, 0, $n)
                    }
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

Assert-ValidGitHubReleaseParams -RepoSlug $Repo -TagVersion $Version
$InstallDir = Resolve-CanonicalRootedDir -Path $InstallDir -ParamName "InstallDir"
$targetExe = Join-Path $InstallDir "rdp-broker-client.exe"
$configDir = Join-Path $env:APPDATA "rdp-broker"
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$tempPolicy = Get-WindowsTempPolicy
$resolvedBinary = ""
if (-not [string]::IsNullOrWhiteSpace($Binary)) {
    $resolvedBinary = [System.IO.Path]::GetFullPath(
        $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Binary.Trim())
    )
}

if ($Uninstall) {
    $null = Test-SafeWindowsDirChain -DirPath $InstallDir -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "install directory" -RejectRootLeaf $true
    if ($Purge) {
        $null = Test-SafeWindowsDirChain -DirPath $configDir -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "config directory" -RejectRootLeaf $true
    }
    $uninstExe = $null
    if (Test-Path -LiteralPath $targetExe -PathType Leaf) {
        if ((Test-IsReparsePoint -Path $InstallDir) -or (Test-IsReparsePoint -Path $targetExe)) {
            throw "Refusing to uninstall through symlink or reparse point: $targetExe"
        }
        Assert-SafeWindowsExecutable -ExePath $targetExe -CurrentUserSid $currentSid -Purpose "installed client executable"
        $uninstExe = $targetExe
    } elseif (-not [string]::IsNullOrWhiteSpace($resolvedBinary) -and (Test-Path -LiteralPath $resolvedBinary -PathType Leaf)) {
        if (Test-IsReparsePoint -Path $resolvedBinary) {
            throw "Refusing to execute symlink or reparse point: $resolvedBinary"
        }
        $null = Test-SafeWindowsDirChain -DirPath (Split-Path -Parent $resolvedBinary) -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "local binary directory" -RejectRootLeaf $true
        Assert-SafeWindowsExecutable -ExePath $resolvedBinary -CurrentUserSid $currentSid -Purpose "local client binary"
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
        Remove-DirectoryTreeNoReparse -DirPath $configDir -CurrentUserSid $currentSid -TempPolicy $tempPolicy
        Write-Host "[install-client] Purged $configDir"
    }
    exit 0
}

if ($Start) {
    $Autostart = $true
}

$baseTemp = if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
$tmpDir = Join-Path $baseTemp ("rdp-broker-install-" + [guid]::NewGuid().ToString("N"))
$missingTmpDirs = Test-SafeWindowsDirChain -DirPath $tmpDir -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "temp staging directory" -RejectRootLeaf $true
if ($missingTmpDirs.Count -ne 1) {
    throw "Unexpected temp staging directory chain for $tmpDir"
}
New-ProtectedOwnerOnlyDir -Path $tmpDir -OwnerSid $currentSid
$tmpExe = Join-Path $tmpDir "rdp-broker-client.exe"

try {
    $tag = $Version
    $expectedHash = ""
    if (-not [string]::IsNullOrWhiteSpace($resolvedBinary)) {
        $missingSourceDirs = Test-SafeWindowsDirChain -DirPath (Split-Path -Parent $resolvedBinary) -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "local binary directory" -RejectRootLeaf $true
        if ($missingSourceDirs.Count -ne 0) {
            throw "Local binary directory does not exist: $resolvedBinary"
        }
        Assert-SafeWindowsExecutable -ExePath $resolvedBinary -CurrentUserSid $currentSid -Purpose "local client binary"
        Copy-Item -Force -LiteralPath $resolvedBinary -Destination $tmpExe
        $expectedHash = (Get-FileHash -LiteralPath $tmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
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
        Invoke-SafeGitHubDownload -Uri "$baseUrl/$asset" -OutFile $tmpExe -MaxBytes 134217728 -TotalTimeoutSeconds 300
        Invoke-SafeGitHubDownload -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -MaxBytes 1048576 -TotalTimeoutSeconds 60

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
        $expectedHash = $expected
    }

    if (Test-IsReparsePoint -Path $tmpExe) {
        throw "Refusing staged symlink or reparse point: $tmpExe"
    }
    Assert-SafeWindowsExecutable -ExePath $tmpExe -CurrentUserSid $currentSid -Purpose "staged client binary"
    $preExecHash = (Get-FileHash -LiteralPath $tmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($preExecHash -ne $expectedHash) {
        throw "Staged binary SHA-256 changed before verification (got $preExecHash, want $expectedHash)"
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

    if (Test-IsReparsePoint -Path $tmpExe) {
        throw "Refusing staged symlink or reparse point before install: $tmpExe"
    }
    $preCopyHash = (Get-FileHash -LiteralPath $tmpExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($preCopyHash -ne $expectedHash) {
        throw "Staged binary SHA-256 changed before copy (got $preCopyHash, want $expectedHash)"
    }
    $missingInstallDirs = Test-SafeWindowsDirChain -DirPath $InstallDir -CurrentUserSid $currentSid -TempPolicy $tempPolicy -Purpose "install directory" -RejectRootLeaf $true

    $winTargetExe = ConvertTo-WinLongPath -Path $targetExe
    if (Test-IsReparsePoint -Path $winTargetExe) {
        throw "Refusing to overwrite symlink or reparse-point binary: $targetExe"
    }
    if ([System.IO.Directory]::Exists($winTargetExe)) {
        throw "Target binary path is a directory: $targetExe"
    }

    if ([System.IO.File]::Exists($winTargetExe)) {
        Assert-SafeWindowsExecutable -ExePath $targetExe -CurrentUserSid $currentSid -Purpose "existing installed executable"
        Stop-ClientDaemonBestEffort -ClientExe $targetExe
    }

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
        Invoke-WinMoveFileDurable -SourcePath $winStageExe -DestinationPath $winTargetExe -SafeTempDir $tmpDir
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
} elseif ($Autostart -and (-not $explicitLinkFile) -and ($null -ne $env:RDP_BROKER_LINK) -and ($env:RDP_BROKER_LINK.Length -gt 0)) {
    $linkValue = $env:RDP_BROKER_LINK.TrimStart([char]0xFEFF).Trim()
    if ([string]::IsNullOrWhiteSpace($linkValue)) {
        throw "RDP_BROKER_LINK must not be whitespace-only"
    }
} elseif ($Autostart -and (-not $explicitLinkFile) -and (-not (Test-Path -LiteralPath $LinkFile))) {
    $linkValue = Read-LinkInteractive
}

$autostartMode = if ($Start) { "start" } elseif ($Autostart) { "on" } else { "" }

if (-not [string]::IsNullOrWhiteSpace($linkValue) -and ($explicitLinkFile -or $autostartMode -eq "")) {
    $saveArgs = @("-autostart=save-link")
    if ($explicitLinkFile) {
        $saveArgs += @("-link-file", $LinkFile)
    }
    Invoke-ClientAutostartWithEnv -ExePath $targetExe -CliArgs $saveArgs -LinkOverride $linkValue -ClearAmbientEnv $false
    Write-Host "[install-client] Saved connection link to $LinkFile"
    $linkValue = ""
}

if ($autostartMode -ne "") {
    $modeArgs = @("-autostart=$autostartMode")
    if ($explicitLinkFile) {
        $modeArgs += @("-link-file", $LinkFile)
    }
    $modeArgs += @("-socks", $Socks)
    $clearEnv = [string]::IsNullOrWhiteSpace($linkValue)
    Invoke-ClientAutostartWithEnv -ExePath $targetExe -CliArgs $modeArgs -LinkOverride $linkValue -ClearAmbientEnv $clearEnv
    if ($Start) {
        Write-Host "[install-client] Enabled autostart and started client service"
    }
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
