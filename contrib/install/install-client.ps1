<#
.SYNOPSIS
Install or uninstall rdp-broker on Windows.

.DESCRIPTION
Verifies downloaded releases with PowerShell and the pinned application, supports offline -Binary,
optionally stores a single-line rdpbroker:// connection link with a protected owner-only
NTFS DACL, and delegates start-on-boot registration/removal to rdp-broker.exe.
Online installation requires a stamped release or the explicit README bootstrap pins.
The installer stages executables under LOCALAPPDATA. Staging, installation, and local
binary paths require directory permissions that prevent replacement by other users.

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
Enable Windows Task Scheduler logon autostart via rdp-broker.exe -autostart=on.

.PARAMETER Start
Enable autostart and start the registered Windows Task Scheduler task now.

.PARAMETER MirrorOnly
Use the approved mirror for every public download, without contacting GitHub directly.

.PARAMETER Bootstrap
Use the release pinned for the README when running the source script.

.PARAMETER AddToPath
Append InstallDir to the current user's PATH environment variable.

.PARAMETER Binary
Install from a local rdp-broker.exe binary instead of downloading from GitHub Releases.

.PARAMETER Repo
GitHub repository slug (default: bubbleofmoon/rdp-broker).

.PARAMETER Uninstall
Stop any running client daemon, unregister autostart via rdp-broker.exe -autostart=off,
and remove the installed binary.

.PARAMETER Purge
Retained for compatibility. Uninstall removes personal settings by default.

.EXAMPLE
.\install.ps1 -Autostart -Start -AddToPath
Prompts securely with hidden input if no link exists yet, saves an owner-only client.link,
registers Task Scheduler autostart, and starts the background daemon.

.EXAMPLE
$secLink = Read-Host -AsSecureString -Prompt "rdpbroker:// link"
$env:RDP_BROKER_LINK = (New-Object System.Net.NetworkCredential("", $secLink)).Password
.\install.ps1 -Autostart -Start
Remove-Item Env:RDP_BROKER_LINK

.EXAMPLE
Get-Content .\client.link | .\install.ps1 -LinkStdin -Autostart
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
    [switch]$MirrorOnly,
    [switch]$Bootstrap,
    [string]$Binary = "",
    [string]$Repo = "bubbleofmoon/rdp-broker",
    [switch]$Uninstall,
    [switch]$Purge,
    [switch]$SelfRemove
)

$script:ExpectingPipelineInput = $MyInvocation.ExpectingInput
$script:PipelineInputLines = @($input | ForEach-Object { [string]$_ })
$releaseRoute = @{ PreferMirror = $false }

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
    $dirSec.SetOwner($sidObj)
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

function Initialize-BrokerRemoval {
    param([string]$CurrentUserSid)
    if (-not ([System.Management.Automation.PSTypeName]'RdpBrokerSafeRemoval').Type) {
        # Executables and compiler inputs must stay under a trusted directory chain.
        $baseTemp = Resolve-CanonicalRootedDir -Path $env:LOCALAPPDATA -ParamName "LOCALAPPDATA"
        $compileTmp = Join-Path $baseTemp ("rdp-broker-purge-" + [guid]::NewGuid().ToString("N"))
        $missingCompile = Test-SafeWindowsDirChain -DirPath $compileTmp -CurrentUserSid $CurrentUserSid -Purpose "purge helper temp directory" -RejectRootLeaf $true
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

public static class RdpBrokerSafeRemoval {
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

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        // FILETIME has two DWORDs and four-byte alignment on Win64.
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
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

    private static uint ExpandGeneric(uint rawMask) {
        uint outMask = rawMask;
        if ((outMask & 0x80000000u) != 0) outMask = (outMask & ~0x80000000u) | 0x00120089u;
        if ((outMask & 0x40000000u) != 0) outMask = (outMask & ~0x40000000u) | 0x00100116u;
        if ((outMask & 0x20000000u) != 0) outMask = (outMask & ~0x20000000u) | 0x001200A0u;
        if ((outMask & 0x10000000u) != 0) outMask = (outMask & ~0x10000000u) | 0x001F01FFu;
        return outMask;
    }

    private static void VerifySafeSubdirHandle(SafeFileHandle hDir, string displayPath, string currentUserSid,
        bool volumeRoot = false) {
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

    private static void VerifyPurgeDirectory(SafeFileHandle handle, string expected, string currentUserSid, bool volumeRoot) {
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
        VerifySafeSubdirHandle(handle, finalPath, currentUserSid, volumeRoot);
    }

    private static string ToExtendedPath(string path) {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path;
        return path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
    }

    // Update metadata can share a directory with binaries and unrelated
    // files. Only the fixed cache entry is removable, never its siblings.
    private static bool OwnedByUser(SafeFileHandle handle, string sid) {
        IntPtr owner, descriptor, unusedDacl;
        uint rc = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, out owner,
            IntPtr.Zero, out unusedDacl, IntPtr.Zero, out descriptor);
        if (rc != 0) throw new Win32Exception((int)rc);
        try { return String.Equals(SidToString(owner), sid, StringComparison.OrdinalIgnoreCase); }
        finally { LocalFree(descriptor); }
    }

    private static void RemoveCacheEntry(SafeFileHandle parent, string root, string sid) {
        const string name = "update-check.json";
        // The directory chain has already passed VerifyPurgeDirectory.
        // Older elevated installers could leave an Administrators-owned
        // parent. The updater always sets the current SID on its file.
        uint access = FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE | READ_CONTROL;
        using (SafeFileHandle child = OpenRelative(parent, name, new uint[] { access }, 0, true)) {
            if (child == null) return;
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(child, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
                info.NumberOfLinks != 1 || !OwnedByUser(child, sid) ||
                !String.Equals(GetFinalPath(child), root + "\\" + name, StringComparison.OrdinalIgnoreCase)) return;
            DeleteByHandle(child);
        }
        if (OwnedByUser(parent, sid) && EnumerateChildNames(parent).Count == 0) DeleteByHandle(parent);
    }

    public static void Purge(string dirPath, string currentUserSid) {
        Remove(dirPath, currentUserSid, false);
    }

    public static void RemoveUpdateCache(string dirPath, string currentUserSid) {
        Remove(dirPath, currentUserSid, true);
    }

    private static void Remove(string dirPath, string currentUserSid, bool cacheOnly) {
        dirPath = ToExtendedPath(dirPath);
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
                VerifyPurgeDirectory(parent, expected, currentUserSid, false);
            }
            string rootFinal = GetFinalPath(parent);
            if (!String.Equals(rootFinal, dirPath, StringComparison.OrdinalIgnoreCase)) {
                throw new UnauthorizedAccessException("Purge root path mismatch: " + dirPath);
            }
            if (cacheOnly) {
                RemoveCacheEntry(parent, rootFinal, currentUserSid);
            } else {
                PurgeHandle(parent, rootFinal, currentUserSid);
                DeleteByHandle(parent);
            }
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
}

function Remove-DirectoryTreeNoReparse {
    param([string]$DirPath, [string]$CurrentUserSid)
    $winDir = ConvertTo-WinLongPath -Path (Resolve-CanonicalWinPath -Path $DirPath)
    if (Test-IsReparsePoint -Path $winDir) {
        throw "Refusing to purge symlink or reparse point: $DirPath"
    }
    Initialize-BrokerRemoval -CurrentUserSid $CurrentUserSid
    [RdpBrokerSafeRemoval]::Purge($winDir, $CurrentUserSid)
}

function Remove-UpdateCache {
    param([string]$CurrentUserSid)
    # os.UserCacheDir() on Windows uses LocalAppData, even with a custom InstallDir.
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { return }
    $cacheBase = Resolve-CanonicalRootedDir -Path $env:LOCALAPPDATA -ParamName "LOCALAPPDATA"
    $cacheDir = Join-Path $cacheBase "rdp-broker"
    $missing = Test-SafeWindowsDirChain -DirPath $cacheDir -CurrentUserSid $CurrentUserSid -Purpose "update cache" -RejectRootLeaf $true
    if ($missing.Count -ne 0) { return }
    Initialize-BrokerRemoval -CurrentUserSid $CurrentUserSid
    [RdpBrokerSafeRemoval]::RemoveUpdateCache((ConvertTo-WinLongPath -Path $cacheDir), $CurrentUserSid)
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

function Assert-SafeWindowsAncestorDir {
    param(
        [string]$DirPath,
        [bool]$IsRoot,
        [string]$CurrentUserSid,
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
        throw "Unsafe directory DACL on $DirPath (grants write/modify access to untrusted SID $sidVal)"
    }
}

function Test-SafeWindowsDirChain {
    param(
        [string]$DirPath,
        [string]$CurrentUserSid,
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
    Assert-SafeWindowsAncestorDir -DirPath $root -IsRoot $true -CurrentUserSid $CurrentUserSid -Purpose $Purpose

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
        if (-not $creating) {
            if ([System.IO.Directory]::Exists($winCur) -or [System.IO.File]::Exists($winCur) -or (Test-IsReparsePoint -Path $winCur)) {
                Assert-SafeWindowsAncestorDir -DirPath $cur -IsRoot $false -CurrentUserSid $CurrentUserSid -Purpose $Purpose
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
    # With -File, PowerShell can decode stdin into $input using the console
    # code page before the script runs. Only reinterpret an actual UTF-8 BOM.
    if ($line -and [Console]::IsInputRedirected -and [Console]::InputEncoding.CodePage -ne 65001 -and
        $line[0] -ne [char]0xFEFF -and $line -notmatch '^\s*rdpbroker://') {
        try {
            $encoding = [Text.Encoding]::GetEncoding([Console]::InputEncoding.CodePage,
                [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
            $bytes = $encoding.GetBytes($line)
            if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
                $line = [Text.UTF8Encoding]::new($false, $true).GetString($bytes, 3, $bytes.Length - 3)
            }
        } catch {
            throw "Connection link input must be valid UTF-8"
        }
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
            throw "rdp-broker $($CliArgs[0]) failed with exit $LASTEXITCODE"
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
    if ($RepoSlug -cnotmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z') {
        throw "Invalid -Repo '$RepoSlug': must match owner/name"
    }
    $slugParts = $RepoSlug -split '/', 2
    if ($slugParts[0] -in @('.', '..') -or $slugParts[1] -in @('.', '..')) {
        throw "Invalid -Repo '$RepoSlug': owner and repository cannot be '.' or '..'"
    }
    if ($TagVersion -cne "latest" -and $TagVersion -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+\z') {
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
        throw "Download URI must be absolute"
    }
    if ($TargetUri.Scheme -cne "https") {
        throw "Refusing non-HTTPS download URI"
    }
    if (-not $TargetUri.IsDefaultPort) {
        throw "Refusing non-default HTTPS port in URI"
    }
    if (-not [string]::IsNullOrEmpty($TargetUri.UserInfo)) {
        throw "Refusing userinfo in download URI"
    }
    $hostLower = $TargetUri.Host.ToLowerInvariant()
    if ($hostLower -notin $allowedHosts) {
        throw "Refusing download host '$($TargetUri.Host)' (not in GitHub allowlist)"
    }
}

function Get-ReleaseMirrorUri {
    param([string]$Uri)
    if ($env:RDP_BROKER_NO_MIRROR -and $env:RDP_BROKER_NO_MIRROR -ne "0") { return }
    # Only use the original public URI. Redirect URLs can contain a signed query.
    if ($Uri -cmatch '^https://github\.com/bubbleofmoon/rdp-broker/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/([A-Za-z0-9_.-]+)\z' -and
        $Matches[1] -cin @("rdp-broker-windows-amd64.exe","rdp-broker-windows-amd64.exe.gz",
            "rdp-broker-background-windows-amd64.exe","SHA256SUMS.txt","SHA256SUMS.txt.sigstore.json")) {
        return "https://gh-proxy.com/$Uri"
    }
}

function Invoke-SafeGitHubDownload {
    param(
        [string]$Uri,
        [string]$OutFile,
        [int]$MaxRedirects = 10,
        [int64]$MaxBytes = 134217728,
        [int]$TotalTimeoutSeconds = 120
    )
    $alternate = Get-ReleaseMirrorUri $Uri
    if ($MirrorOnly -or ($releaseRoute.PreferMirror -and $alternate)) {
        if (-not $alternate) { throw "Mirror-only mode needs an approved public file and an enabled mirror." }
        Invoke-ReleaseTransfer $Uri $OutFile 0 $MaxBytes $TotalTimeoutSeconds -Mirror
        return
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        Invoke-ReleaseTransfer $Uri $OutFile $MaxRedirects $MaxBytes $TotalTimeoutSeconds
    } catch [Net.WebException] {
        if (-not $alternate -or $_.Exception.Status.ToString() -notin @(
            "NameResolutionFailure","ConnectFailure","ReceiveFailure","ConnectionClosed","Timeout","KeepAliveFailure"
        )) { throw }
        $remaining = $TotalTimeoutSeconds - [int][Math]::Ceiling($clock.Elapsed.TotalSeconds)
        if ($remaining -le 0) { throw }
        Write-Host "[rdp-broker] GitHub unavailable ($($_.Exception.Status)). Retrying via gh-proxy.com."
        Invoke-ReleaseTransfer $Uri $OutFile 0 $MaxBytes $remaining -Mirror
        if ($releaseRoute) { $releaseRoute.PreferMirror = $true }
    }
}

function Show-ReleaseProgress {
    param($Transfer, [switch]$Done)
    $elapsed = [Math]::Max(0.001, $Transfer.Clock.Elapsed.TotalSeconds)
    if (-not $Done -and $elapsed -lt $Transfer.Next) { return }
    $Transfer.Next = $elapsed + 1
    $part = if ($Transfer.Length -gt 0) { " {0,3:N0}%" -f (100.0 * $Transfer.Bytes / $Transfer.Length) } else { "" }
    $phase = if ($Done) { "Done" } elseif (!$Transfer.Bytes) { "Waiting" } else { "Downloading" }
    Write-Host ("[rdp-broker] {0} {1} | {2}{3} | {4:N0} B | {5:N1} KiB/s | {6:N1}s" -f
        $Transfer.Source, $Transfer.Name, $phase, $part, $Transfer.Bytes, ($Transfer.Bytes / 1024.0 / $elapsed), $elapsed)
}

# A single idle clock spans DNS, redirects, headers and the first body byte.
# Only receiving actual data extends it. Async I/O also bounds a blocked read
# on streams that do not implement ReadTimeout (including PowerShell 7).
function Wait-ReleaseIO {
    param([Threading.Tasks.Task]$Task, $Request, $Transfer)
    while ($true) {
        $left = $Transfer.Deadline - $Transfer.Clock.ElapsedMilliseconds
        if ($left -le 0) {
            $Request.Abort()
            throw [Net.WebException]::new("Download stalled or exceeded its time budget", [Net.WebExceptionStatus]::Timeout)
        }
        if ($Task.IsCompleted) { break }
        Show-ReleaseProgress $Transfer
        $null = ([IAsyncResult]$Task).AsyncWaitHandle.WaitOne([int][Math]::Min(1000L, $left))
    }
    return $Task.GetAwaiter().GetResult()
}

# Classify only network operations, never local file writes. Both Windows
# PowerShell and pwsh may wrap an interrupted read in several exceptions.
function Resolve-ReleaseIOFailure {
    param([Exception]$Failure)
    $interrupted = $false
    $web = $null
    for ($cause = $Failure; $cause; $cause = $cause.InnerException) {
        if ($cause -is [Security.Authentication.AuthenticationException]) {
            return [Net.WebException]::new("Release TLS authentication failed", [Net.WebExceptionStatus]::TrustFailure)
        }
        if ($cause -is [Net.WebException]) {
            if ($cause.Status -in @("TrustFailure","SecureChannelFailure")) { return $cause }
            if (!$web) { $web = $cause }
        }
        if ($cause -is [IO.IOException] -or $cause -is [Net.Sockets.SocketException]) {
            $interrupted = $true
        }
    }
    if ($web -and $web.Status -ne [Net.WebExceptionStatus]::UnknownError) { return $web }
    if ($interrupted) {
        return [Net.WebException]::new("Interrupted network read", [Net.WebExceptionStatus]::ReceiveFailure)
    }
    return $Failure
}

function Invoke-ReleaseTransfer {
    param(
        [string]$Uri,
        [string]$OutFile,
        [int]$MaxRedirects = 10,
        [int64]$MaxBytes = 134217728,
        [int]$TotalTimeoutSeconds = 120,
        [switch]$Mirror
    )
    $currentUri = [Uri]$Uri
    Assert-AllowedGitHubDownloadUri -TargetUri $currentUri
    if ($Mirror) {
        $approved = Get-ReleaseMirrorUri $Uri
        if (-not $approved) { throw "Unsupported mirror request" }
        $currentUri = [Uri]$approved
    }
    $idleMs = if ($Mirror) { 12000L } else { 5000L }
    $limitMs = 1000L * $TotalTimeoutSeconds
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $name = [IO.Path]::GetFileName(([Uri]$Uri).AbsolutePath)
    if ($name -cnotmatch '^[a-zA-Z0-9_.-]+$') { $name = "release file" }
    $transfer = @{
        Source = $(if ($Mirror) { "Mirror" } else { "GitHub" })
        Name = $name
        Clock = $sw
        Deadline = [Math]::Min($idleMs, $limitMs)
        Next = 0
        Bytes = 0L
        Length = -1L
    }
    Show-ReleaseProgress $transfer
    for ($hop = 0; $hop -le $MaxRedirects; $hop++) {
        $remainingMs = [int]($transfer.Deadline - $sw.ElapsedMilliseconds)
        if ($remainingMs -le 0) {
            throw [Net.WebException]::new("Download deadline reached", [Net.WebExceptionStatus]::Timeout)
        }
        $req = [System.Net.HttpWebRequest]::Create($currentUri)
        $req.Method = "GET"
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "rdp-broker-install/1.0"
        $req.UseDefaultCredentials = $false
        $req.Timeout = $remainingMs
        $req.ReadWriteTimeout = [int]$idleMs
        $resp = $null
        try {
            try {
                $resp = Wait-ReleaseIO ($req.GetResponseAsync()) $req $transfer
            }
            catch {
                $errorResponse = Resolve-ReleaseIOFailure $_.Exception
                if ($errorResponse -isnot [Net.WebException] -or $null -eq $errorResponse.Response) {
                    throw $errorResponse
                }
                $resp = [System.Net.HttpWebResponse]$errorResponse.Response
            }
            $status = [int]$resp.StatusCode
            if ($status -in @(301, 302, 303, 307, 308)) {
                if ($Mirror) { throw "Release mirror redirects are not allowed" }
                if ($hop -ge $MaxRedirects) {
                    throw "Exceeded maximum redirect hops ($MaxRedirects) downloading $Uri"
                }
                $loc = $resp.Headers["Location"]
                if ([string]::IsNullOrWhiteSpace($loc)) {
                    throw "Redirect ($status) missing Location header"
                }
                $nextUri = $null
                if (-not [Uri]::TryCreate($currentUri, $loc.Trim(), [ref]$nextUri)) {
                    throw "Invalid release redirect"
                }
                Assert-AllowedGitHubDownloadUri -TargetUri $nextUri
                $currentUri = $nextUri
                continue
            }
            if ($status -in @(408, 429) -or ($status -ge 500 -and $status -le 599)) {
                throw [Net.WebException]::new("HTTP $status downloading public release", [Net.WebExceptionStatus]::ReceiveFailure)
            }
            if ($status -ne 200) {
                throw "Unexpected HTTP $status downloading the release"
            }
            if ($resp.ContentLength -gt $MaxBytes) {
                throw "Download exceeds maximum allowed size ($($resp.ContentLength) > $MaxBytes bytes)"
            }
            $winOut = ConvertTo-WinLongPath -Path $OutFile
            $respStream = $resp.GetResponseStream()
            try {
                $fsOut = [System.IO.File]::Create($winOut)
                try {
                    $buf = New-Object byte[] 65536
                    $transfer.Length = $resp.ContentLength
                    while ($true) {
                        try {
                            $n = Wait-ReleaseIO ($respStream.ReadAsync($buf, 0, $buf.Length)) $req $transfer
                        } catch {
                            throw (Resolve-ReleaseIOFailure $_.Exception)
                        }
                        if ($n -le 0) { break }
                        $transfer.Deadline = [Math]::Min($limitMs, $sw.ElapsedMilliseconds + $idleMs)
                        $transfer.Bytes += $n
                        if ($transfer.Bytes -gt $MaxBytes) {
                            throw "Download exceeded maximum allowed size ($MaxBytes bytes)"
                        }
                        $fsOut.Write($buf, 0, $n)
                        Show-ReleaseProgress $transfer
                    }
                    if ($resp.ContentLength -ge 0 -and $transfer.Bytes -ne $resp.ContentLength) {
                        throw [Net.WebException]::new("Truncated release", [Net.WebExceptionStatus]::ReceiveFailure)
                    }
                    $fsOut.Flush()
                    Show-ReleaseProgress $transfer -Done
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

function Get-ReleasePin {
    # Stamped in the release build before the installer itself is attested.
    # Never take this value from the manifest we are about to authenticate.
    $pin = @{
        Repo = '@@BROKER_REPOSITORY@@'
        Tag = '@@BROKER_TAG@@'
        Hash = '@@BROKER_SHA256@@'
        PackedHash = '@@BROKER_GZIP_SHA256@@'
    }
    # An explicit README installation can use this verified release from
    # the source script. A stamped release always uses its own pins.
    if (($Bootstrap -or $MirrorOnly) -and $pin.Tag.StartsWith('@@') -and $pin.Hash.StartsWith('@@')) {
        $pin = @{
            Repo = 'bubbleofmoon/rdp-broker'
            Tag = 'v0.7.5'
            Hash = '06f6580f60bec989ddff2d6de95f8677b62bc801ed30943ed8e99f8984ab45ce'
            PackedHash = 'b31220211642621c9d2770b6815988de549637a302638e026f91cf89e646ca74'
        }
    }
    if ($pin.Hash -cnotmatch '^[a-f0-9]{64}\z') {
        throw "This source template has no pinned verifier. Use install.ps1 from a published release or supply -Binary."
    }
    Assert-ValidGitHubReleaseParams -RepoSlug $pin.Repo -TagVersion $pin.Tag
    if ($pin.Tag -ceq "latest") { throw "A pinned verifier needs an exact release tag" }
    return $pin
}

function Get-ReleaseDigest {
    param([string]$Asset, [string]$Manifest)
    $expected = $null
    foreach ($line in Get-Content -LiteralPath $Manifest) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(\S+)\s*$') {
            $name = $Matches[2] -replace '^\./', ''
            if ($name -ceq $Asset) {
                if ($expected) { throw "Duplicate checksum for $Asset" }
                $expected = $Matches[1].ToLowerInvariant()
            }
        }
    }
    if (-not $expected) { throw "Checksum entry for $Asset not found in SHA256SUMS.txt" }
    return $expected
}

function Get-WinFileDigest {
    param([string]$Path)
    $file = [IO.File]::OpenRead((ConvertTo-WinLongPath -Path $Path))
    try {
        return (Get-FileHash -InputStream $file -Algorithm SHA256).Hash.ToLowerInvariant()
    } finally {
        $file.Dispose()
    }
}

function Get-CheckedAsset {
    param([string]$Asset, [string]$Expected, [string]$BaseUrl, [string]$Destination)
    Write-Host "[rdp-broker] Downloading $Asset..."
    Invoke-SafeGitHubDownload -Uri "$BaseUrl/$Asset" -OutFile $Destination -MaxBytes 134217728 -TotalTimeoutSeconds 120
    $actual = Get-WinFileDigest -Path $Destination
    if ($actual -cne $Expected) { throw "SHA-256 mismatch for $Asset (got $actual, want $Expected)" }
}

function Get-LauncherVersion {
    param([string]$Path)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Path
    $start.Arguments = "-version"
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    foreach ($key in @($start.EnvironmentVariables.Keys)) {
        if ($key -like "RDP_BROKER_*") { $start.EnvironmentVariables.Remove($key) }
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        if (-not $process.WaitForExit(10000)) {
            $process.Kill()
            throw "Background launcher did not respond to -version"
        }
        $output = $process.StandardOutput.ReadToEnd().Trim()
        if ($process.ExitCode -ne 0 -or $output -cnotmatch '^rdp-broker-background (\S+) \(commit [^()\r\n]+, built [^()\r\n]+\)$') {
            throw "Background launcher failed -version verification"
        }
        return $Matches[1]
    } finally {
        $process.Dispose()
    }
}

function Install-VerifiedImage {
    param(
        [string]$Source,
        [string]$Destination,
        [string]$ExpectedHash,
        [string]$CurrentUserSid,
        [string]$StageDir,
        [switch]$KeepIdentical
    )
    $target = ConvertTo-WinLongPath -Path $Destination
    if (Test-IsReparsePoint -Path $target) { throw "Unsafe executable destination: $Destination" }
    # A valid install directory can still put the temporary filename past
    # MAX_PATH. Keep extended paths through copy, hash, move and cleanup.
    $tmp = Join-Path (Split-Path -Parent $Destination) (".rdp-broker-" + [guid]::NewGuid().ToString("N") + ".tmp")
    $staged = ConvertTo-WinLongPath -Path $tmp
    try {
        [IO.File]::Copy((ConvertTo-WinLongPath -Path $Source), $staged, $false)
        Assert-SafeWindowsExecutable -ExePath $staged -CurrentUserSid $CurrentUserSid -Purpose "staged install executable"
        if ((Get-WinFileDigest -Path $staged) -ine $ExpectedHash) {
            throw "Staged executable SHA-256 changed while copying"
        }
        if (Test-IsReparsePoint -Path $target) { throw "Unsafe executable destination: $Destination" }
        if ($KeepIdentical -and [IO.File]::Exists($target)) {
            Assert-SafeWindowsExecutable -ExePath $target -CurrentUserSid $CurrentUserSid -Purpose "existing installed image"
            if ((Get-WinFileDigest -Path $target) -ieq $ExpectedHash) { return }
        }
        Invoke-WinMoveFileDurable -SourcePath $staged -DestinationPath $target -SafeTempDir $StageDir
        if (Test-IsReparsePoint -Path $target) { throw "Unsafe installed executable: $Destination" }
    } finally {
        if ([IO.File]::Exists($staged)) { [IO.File]::Delete($staged) }
    }
}

function Write-InstallRecord {
    param([string]$Path)
    if (Test-IsReparsePoint -Path $Path) { throw "Unsafe installation marker: $Path" }
    if (Test-Path -LiteralPath $Path) {
        if ([IO.File]::ReadAllText($Path) -cne 'rdp-broker-v1') { throw "Unexpected installation marker: $Path" }
        return
    }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try {
        $value = [Text.Encoding]::ASCII.GetBytes('rdp-broker-v1')
        $stream.Write($value,0,$value.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
}

function Expand-ReleaseImage {
    param([string]$Archive, [string]$Destination, [string]$Expected, [int64]$Limit = 134217728)
    $inputFile = [IO.File]::OpenRead((ConvertTo-WinLongPath -Path $Archive))
    try {
        if ((Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash -ine $Expected) {
            throw "Pinned archive SHA-256 mismatch"
        }
        $inputFile.Position = 0
        $gzip = [IO.Compression.GZipStream]::new($inputFile, [IO.Compression.CompressionMode]::Decompress)
        try {
            $outputFile = [IO.File]::Open((ConvertTo-WinLongPath -Path $Destination), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            try {
                $buf = New-Object byte[] 65536
                [int64]$total = 0
                while (($read = $gzip.Read($buf, 0, $buf.Length)) -gt 0) {
                    $total += $read
                    if ($total -gt $Limit) { throw "Expanded application exceeds size limit" }
                    $outputFile.Write($buf, 0, $read)
                }
                if ($total -eq 0) { throw "Empty application archive" }
            } finally { $outputFile.Dispose() }
        } finally { $gzip.Dispose() }
    } finally { $inputFile.Dispose() }
}

function Invoke-ReleaseVerification {
    param(
        [string]$RepoSlug,
        [string]$TagVersion,
        [string]$StageDir,
        [string]$VerifierPath,
        [string]$CurrentUserSid,
        [string]$PinnedHash,
        [string]$LauncherOutput
    )
    # Keep the verified file open without write or delete sharing across
    # process creation. Only the two validated names enter the argument list.
    Assert-SafeWindowsExecutable -ExePath $VerifierPath -CurrentUserSid $CurrentUserSid -Purpose "pinned verifier"
    $file = [IO.File]::OpenRead($VerifierPath)
    try {
        if ((Get-FileHash -InputStream $file -Algorithm SHA256).Hash -ine $PinnedHash) {
            throw "Pinned verifier SHA-256 mismatch. Download the official install.ps1 again."
        }
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $VerifierPath
        $start.WorkingDirectory = $StageDir
        $start.Arguments = "-verify-release $RepoSlug $TagVersion"
        if ($LauncherOutput) {
            $start.Arguments += " -emit-launcher"
            $start.RedirectStandardOutput = $true
        }
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardError = $true
        foreach ($key in @($start.EnvironmentVariables.Keys)) {
            if ($key -like "RDP_BROKER_*") { $start.EnvironmentVariables.Remove($key) }
        }
        $launcherStream = $null
        $verifier = $null
        try {
            if ($LauncherOutput) {
                $launcherStream = [IO.File]::Open((ConvertTo-WinLongPath -Path $LauncherOutput), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
            }
            $verifier = [Diagnostics.Process]::Start($start)
            $verifier.StandardInput.Close()
            $diagnostic = $verifier.StandardError.ReadToEndAsync()
            if ($launcherStream) {
                $transfer = $verifier.StandardOutput.BaseStream.CopyToAsync($launcherStream)
            }
            if (-not $verifier.WaitForExit(60000)) {
                $verifier.Kill()
                throw "Release attestation verification timed out"
            }
            if ($launcherStream -and -not $transfer.Wait(10000)) { throw "Launcher extraction timed out" }
            if ($verifier.ExitCode -ne 0) {
                throw "Release attestation verification failed for $RepoSlug $TagVersion. $($diagnostic.Result.Trim())"
            }
        } finally {
            if ($verifier) { $verifier.Dispose() }
            if ($launcherStream) { $launcherStream.Dispose() }
        }
    } finally {
        $file.Dispose()
    }
}

function Get-VerifiedClientRelease {
    param(
        [string]$RepoSlug,
        [string]$TagVersion,
        [string]$StageDir,
        [string]$OutFile,
        [string]$CurrentUserSid,
        [Parameter(Mandatory = $true)][string]$LauncherFile
    )
    Assert-ValidGitHubReleaseParams -RepoSlug $RepoSlug -TagVersion $TagVersion
    $pin = Get-ReleasePin
    $null = Test-SafeWindowsDirChain -DirPath $StageDir -CurrentUserSid $CurrentUserSid -Purpose "verifier directory" -RejectRootLeaf $true
    # Windows ARM64 runs the amd64 release via x64 emulation.
    $asset = "rdp-broker-windows-amd64.exe"
    $launcher = "rdp-broker-background-windows-amd64.exe"
    $baseUrl = "https://github.com/$RepoSlug/releases/download/$TagVersion"
    $sumsPath = Join-Path $StageDir "SHA256SUMS.txt"
    Invoke-SafeGitHubDownload -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -MaxBytes 1048576 -TotalTimeoutSeconds 20
    Invoke-SafeGitHubDownload -Uri "$baseUrl/SHA256SUMS.txt.sigstore.json" -OutFile "$sumsPath.sigstore.json" -MaxBytes 1048576 -TotalTimeoutSeconds 20

    # Normally the application doubles as the verifier and is downloaded once.
    # A saved installer targeting another release must still run its own pin.
    $sameRelease = $pin.Repo -ceq $RepoSlug -and $pin.Tag -ceq $TagVersion
    $verifierPath = if ($sameRelease) { $OutFile } else { Join-Path $StageDir "verifier.exe" }
    $verifierUrl = "https://github.com/$($pin.Repo)/releases/download/$($pin.Tag)/$asset"
    Write-Host "[rdp-broker] Downloading and verifying $asset..."
    $packed = $pin.PackedHash -cmatch '^[a-f0-9]{64}\z'
    $emit = ""
    if ($packed) {
        $archive = Join-Path $StageDir "app.gz"
        Invoke-SafeGitHubDownload -Uri "$verifierUrl.gz" -OutFile $archive -MaxBytes 134217728 -TotalTimeoutSeconds 120
        Write-Host "[rdp-broker] Checking and expanding the verified archive..."
        Expand-ReleaseImage -Archive $archive -Destination $verifierPath -Expected $pin.PackedHash
        if ($sameRelease) { $emit = $LauncherFile }
    } else {
        Invoke-SafeGitHubDownload -Uri $verifierUrl -OutFile $verifierPath -MaxBytes 134217728 -TotalTimeoutSeconds 120
    }

    # The parser must see exactly the bytes authenticated by the verifier.
    Write-Host "[rdp-broker] Verifying release signature, version and hashes..."
    $manifest = [IO.File]::OpenRead($sumsPath)
    try {
        Invoke-ReleaseVerification -RepoSlug $RepoSlug -TagVersion $TagVersion -StageDir $StageDir -VerifierPath $verifierPath -CurrentUserSid $CurrentUserSid -PinnedHash $pin.Hash -LauncherOutput $emit
        $digest = Get-ReleaseDigest -Asset $asset -Manifest $sumsPath
        $launcherDigest = Get-ReleaseDigest -Asset $launcher -Manifest $sumsPath
        if ($emit -and (Get-ReleaseDigest -Asset "$asset.gz" -Manifest $sumsPath) -cne $pin.PackedHash) {
            throw "Signed manifest disagrees with the pinned Windows archive"
        }
    } finally {
        $manifest.Dispose()
    }
    if ($sameRelease) {
        if ($digest -cne $pin.Hash) { throw "Signed manifest disagrees with the pinned application SHA-256" }
    } else {
        Get-CheckedAsset -Asset $asset -Expected $digest -BaseUrl $baseUrl -Destination $OutFile
    }
    if ($emit) {
        if ((Get-WinFileDigest -Path $LauncherFile) -cne $launcherDigest) { throw "Bundled launcher SHA-256 mismatch" }
    } else {
        Get-CheckedAsset -Asset $launcher -Expected $launcherDigest -BaseUrl $baseUrl -Destination $LauncherFile
    }
    return @{ App = $digest; Launcher = $launcherDigest }
}

function Resolve-LatestTag {
    param([string]$RepoSlug)
    $latestUrl = "https://github.com/$RepoSlug/releases/latest"
    $req = [System.Net.HttpWebRequest]::Create($latestUrl)
    $req.AllowAutoRedirect = $false
    $req.UserAgent = "rdp-broker-install/1.0"
    $req.Timeout = 5000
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
$targetExe = Join-Path $InstallDir "rdp-broker.exe"
$configDir = Join-Path $env:APPDATA "rdp-broker"
$launcherExe = Join-Path $InstallDir "rdp-broker-background.exe"
$toolDir = Join-Path $InstallDir ".rdp-broker-tools"
$installMarker = Join-Path $InstallDir ".rdp-broker.install"
$pathMarker = Join-Path $InstallDir ".rdp-broker.path"
if (-not $PSBoundParameters.ContainsKey("InstallDir") -and -not $PSBoundParameters.ContainsKey("AddToPath")) { $AddToPath = $true }
if ($SelfRemove -and -not $Uninstall) { throw "SelfRemove requires Uninstall" }
$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$resolvedBinary = ""
if (-not [string]::IsNullOrWhiteSpace($Binary)) {
    $resolvedBinary = [System.IO.Path]::GetFullPath(
        $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Binary.Trim())
    )
}

if ($Uninstall) {
    $null = Test-SafeWindowsDirChain -DirPath $InstallDir -CurrentUserSid $currentSid -Purpose "install directory" -RejectRootLeaf $true
    $hasValidInstallMarker = (Test-Path -LiteralPath $installMarker -PathType Leaf) -and
        -not (Test-IsReparsePoint -Path $installMarker) -and
        ([IO.File]::ReadAllText($installMarker) -ceq "rdp-broker-v1")
    if (-not $hasValidInstallMarker) {
        if ((Test-Path -LiteralPath $targetExe -PathType Leaf) -or (Test-Path -LiteralPath $installMarker)) {
            throw "Refusing to uninstall from '$InstallDir': missing or invalid .rdp-broker.install marker"
        }
        if (-not $Purge) {
            Write-Host "[rdp-broker] No managed rdp-broker installation found in $InstallDir"
            exit 0
        }
    } elseif (-not $PSBoundParameters.ContainsKey("Purge")) {
        $Purge = $true
    }
    if ($Purge) {
        $null = Test-SafeWindowsDirChain -DirPath $configDir -CurrentUserSid $currentSid -Purpose "config directory" -RejectRootLeaf $true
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
        $null = Test-SafeWindowsDirChain -DirPath (Split-Path -Parent $resolvedBinary) -CurrentUserSid $currentSid -Purpose "local binary directory" -RejectRootLeaf $true
        Assert-SafeWindowsExecutable -ExePath $resolvedBinary -CurrentUserSid $currentSid -Purpose "local client binary"
        $binVer = @(& $resolvedBinary -version)
        if ($LASTEXITCODE -ne 0 -or $binVer.Count -ne 1 -or ([string]$binVer[0]).Trim() -cnotmatch '^rdp-broker ') {
            throw "Binary failed -version check: $resolvedBinary"
        }
        $uninstExe = $resolvedBinary
    }
    if ($uninstExe) {
        Stop-ClientDaemonBestEffort -ClientExe $uninstExe
        & $uninstExe -autostart=off
        if ($LASTEXITCODE -ne 0) {
            throw "rdp-broker -autostart=off failed with exit $LASTEXITCODE"
        }
    } else {
        Write-Host "[rdp-broker] rdp-broker.exe not found; skipping daemon stop and autostart removal"
    }
    if ($Purge) {
        Remove-UpdateCache -CurrentUserSid $currentSid
    }
    if ($Purge -and (Test-Path -LiteralPath $configDir)) {
        Remove-DirectoryTreeNoReparse -DirPath $configDir -CurrentUserSid $currentSid
        Write-Host "[rdp-broker] Purged $configDir"
    }
    if ((Test-IsReparsePoint -Path $InstallDir) -or (Test-IsReparsePoint -Path $targetExe)) {
        throw "Refusing to remove symlink or reparse point: $targetExe"
    }
    if ((Test-Path -LiteralPath $installMarker -PathType Leaf) -and -not (Test-IsReparsePoint -Path $installMarker) -and
        [IO.File]::ReadAllText($installMarker) -ceq "rdp-broker-v1") {
        if ((Test-Path -LiteralPath $pathMarker -PathType Leaf) -and -not (Test-IsReparsePoint -Path $pathMarker) -and
            [IO.File]::ReadAllText($pathMarker) -ceq "rdp-broker-v1") {
            $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
            $remaining = @($userPath -split ';' | Where-Object { $_ -ine $InstallDir })
            [Environment]::SetEnvironmentVariable("Path", ($remaining -join ';'), "User")
            $env:Path = ($env:Path -split ';' | Where-Object { $_ -ine $InstallDir }) -join ';'
            Remove-Item -LiteralPath $pathMarker -Force
        }
        # Clean up only a legacy private verifier on uninstall.
        if (Test-Path -LiteralPath $toolDir) {
            $null = Test-SafeWindowsDirChain -DirPath $toolDir -CurrentUserSid $currentSid -Purpose "verifier directory" -RejectRootLeaf $true
            $privateTool = Join-Path $toolDir "gh.exe"
            if (Test-Path -LiteralPath $privateTool -PathType Leaf) { Remove-Item -LiteralPath $privateTool -Force }
            if (-not [IO.Directory]::GetFileSystemEntries($toolDir).Length) { [IO.Directory]::Delete($toolDir) }
        }
        if (Test-Path -LiteralPath $launcherExe -PathType Leaf) {
            Assert-SafeWindowsExecutable -ExePath $launcherExe -CurrentUserSid $currentSid -Purpose "background launcher"
            Remove-Item -LiteralPath $launcherExe -Force
        }
    }
    $pendingDelete = $null
    if (Test-Path -LiteralPath $targetExe -PathType Leaf) {
        if ($SelfRemove) {
            $pendingDelete = Join-Path $InstallDir (".rdp-broker-uninstall-" + [guid]::NewGuid().ToString("N"))
            Move-Item -LiteralPath $targetExe -Destination $pendingDelete
        } else {
            Remove-Item -LiteralPath $targetExe -Force
        }
        Write-Host "[rdp-broker] Removed $targetExe"
    }
    if (Test-Path -LiteralPath $installMarker -PathType Leaf) { Remove-Item -LiteralPath $installMarker -Force }
    if ($pendingDelete) {
        [Console]::Out.WriteLine("RDP_BROKER_REMOVAL_READY")
        [Console]::Out.Flush()
        for ($attempt = 0; ; $attempt++) {
            try {
                [IO.File]::Delete($pendingDelete)
                break
            } catch {
                if ($attempt -ge 100) { throw }
                Start-Sleep -Milliseconds 100
            }
        }
    }
    if ((Split-Path -Leaf $InstallDir) -ieq "rdp-broker" -and [IO.Directory]::Exists($InstallDir) -and
        -not [IO.Directory]::GetFileSystemEntries($InstallDir).Length) { [IO.Directory]::Delete($InstallDir) }
    exit 0
}

if ($Start) {
    $Autostart = $true
}

# Executables and compiler inputs must stay under a trusted directory chain.
$baseTemp = Resolve-CanonicalRootedDir -Path $env:LOCALAPPDATA -ParamName "LOCALAPPDATA"
$tmpDir = Join-Path $baseTemp ("rdp-broker-install-" + [guid]::NewGuid().ToString("N"))
$missingTmpDirs = Test-SafeWindowsDirChain -DirPath $tmpDir -CurrentUserSid $currentSid -Purpose "temp staging directory" -RejectRootLeaf $true
if ($missingTmpDirs.Count -ne 1) {
    throw "Unexpected temp staging directory chain for $tmpDir"
}
New-ProtectedOwnerOnlyDir -Path $tmpDir -OwnerSid $currentSid
$tmpExe = Join-Path $tmpDir "rdp-broker.exe"
$tmpLauncher = Join-Path $tmpDir "rdp-broker-background.exe"
$appGuard = $null
$launcherGuard = $null
$priorClient = "inactive"
$installedPair = $false

try {
    $tag = $Version
    if (-not [string]::IsNullOrWhiteSpace($resolvedBinary)) {
        $missingSourceDirs = Test-SafeWindowsDirChain -DirPath (Split-Path -Parent $resolvedBinary) -CurrentUserSid $currentSid -Purpose "local binary directory" -RejectRootLeaf $true
        if ($missingSourceDirs.Count -ne 0) {
            throw "Local binary directory does not exist: $resolvedBinary"
        }
        Assert-SafeWindowsExecutable -ExePath $resolvedBinary -CurrentUserSid $currentSid -Purpose "local client binary"
        $sourceLauncher = Join-Path (Split-Path -Parent $resolvedBinary) "rdp-broker-background.exe"
        Assert-SafeWindowsExecutable -ExePath $sourceLauncher -CurrentUserSid $currentSid -Purpose "local background launcher"
        Copy-Item -LiteralPath $sourceLauncher -Destination $tmpLauncher
        Copy-Item -Force -LiteralPath $resolvedBinary -Destination $tmpExe
        $digests = @{
            App = Get-WinFileDigest -Path $resolvedBinary
            Launcher = Get-WinFileDigest -Path $sourceLauncher
        }
    } else {
        if ($MirrorOnly -and ($Repo -cne "bubbleofmoon/rdp-broker" -or
            ($env:RDP_BROKER_NO_MIRROR -and $env:RDP_BROKER_NO_MIRROR -ne "0"))) {
            throw "Mirror-only mode requires the official repository and conflicts with RDP_BROKER_NO_MIRROR."
        }
        if ($tag -ceq "latest") {
            $published = Get-ReleasePin
            if ($published.Repo -ceq $Repo -and ($MirrorOnly -or -not $PSBoundParameters.ContainsKey("Version"))) {
                $tag = $published.Tag
            } else {
                Write-Host "[rdp-broker] Checking the latest GitHub release..."
                $tag = Resolve-LatestTag -RepoSlug $Repo
            }
        }
        Write-Host "[rdp-broker] Preparing Windows $tag. Fetching checksums and signature..."
        $digests = Get-VerifiedClientRelease -RepoSlug $Repo -TagVersion $tag -StageDir $tmpDir -OutFile $tmpExe -CurrentUserSid $currentSid -LauncherFile $tmpLauncher
    }

    if (Test-IsReparsePoint -Path $tmpExe) {
        throw "Refusing staged symlink or reparse point: $tmpExe"
    }
    Assert-SafeWindowsExecutable -ExePath $tmpExe -CurrentUserSid $currentSid -Purpose "staged client binary"
    Assert-SafeWindowsExecutable -ExePath $tmpLauncher -CurrentUserSid $currentSid -Purpose "staged background launcher"
    Write-Host "[rdp-broker] Checking program and launcher versions..."
    # Keep both verified images read-only through their version probes and copies.
    $appGuard = [IO.File]::OpenRead($tmpExe)
    $launcherGuard = [IO.File]::OpenRead($tmpLauncher)
    if ((Get-FileHash -InputStream $appGuard -Algorithm SHA256).Hash -ine $digests.App -or
        (Get-FileHash -InputStream $launcherGuard -Algorithm SHA256).Hash -ine $digests.Launcher) {
        throw "Staged application or launcher SHA-256 changed before verification"
    }
    $launcherVersion = Get-LauncherVersion -Path $tmpLauncher
    $rawVer = @(& $tmpExe -version)
    if ($LASTEXITCODE -ne 0) {
        throw "Downloaded binary failed -version check (exit $LASTEXITCODE)"
    }
    $verOut = if ($rawVer.Count -eq 1) { ([string]$rawVer[0]).Trim() } else { ($rawVer -join "`n").Trim() }
    if ([string]::IsNullOrWhiteSpace($resolvedBinary)) {
        $expectedVerPattern = "^rdp-broker $([regex]::Escape($tag)) \(commit .*, built .*\)$"
        if ($rawVer.Count -ne 1 -or $verOut -cnotmatch $expectedVerPattern) {
            throw "Downloaded binary -version output '$verOut' does not match expected release tag '$tag'"
        }
    } else {
        if ($rawVer.Count -ne 1 -or $verOut -cnotmatch '^rdp-broker ') {
            throw "Local binary -version output '$verOut' does not start with 'rdp-broker '"
        }
    }

    if ($verOut -cnotmatch "^rdp-broker $([regex]::Escape($launcherVersion)) ") {
        throw "The application and its background launcher must have the same version"
    }
    if (Test-IsReparsePoint -Path $tmpExe) {
        throw "Refusing staged symlink or reparse point before install: $tmpExe"
    }
    $missingInstallDirs = Test-SafeWindowsDirChain -DirPath $InstallDir -CurrentUserSid $currentSid -Purpose "install directory" -RejectRootLeaf $true

    $winTargetExe = ConvertTo-WinLongPath -Path $targetExe
    if (Test-IsReparsePoint -Path $winTargetExe) {
        throw "Refusing to overwrite symlink or reparse-point binary: $targetExe"
    }
    if ([System.IO.Directory]::Exists($winTargetExe)) {
        throw "Target binary path is a directory: $targetExe"
    }

    # A per-user directory may have been removed while an owned service
    # remains installed. Check it independently of the previous marker.
    $serviceImage = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "rdp-broker\rdp-broker.exe"
    $managedDefault = $InstallDir -ieq (Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) "rdp-broker")
    $serviceOwner = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\rdp-broker' -Name 'OwnerSID' -ErrorAction SilentlyContinue
    $refreshService = $managedDefault -and $serviceOwner -eq $currentSid -and $InstallDir -ieq (Join-Path $baseTemp 'rdp-broker') -and
        $launcherVersion -cnotmatch '^v0\.(?:[0-5]\.|6\.[0-3]$)' -and
        (Test-Path -LiteralPath $serviceImage -PathType Leaf) -and -not (Test-IsReparsePoint -Path $serviceImage) -and
        (Get-WinFileDigest -Path $serviceImage) -ine $digests.App
    if ([System.IO.File]::Exists($winTargetExe)) {
        Assert-SafeWindowsExecutable -ExePath $targetExe -CurrentUserSid $currentSid -Purpose "existing installed executable"
        $sameApp = (Get-WinFileDigest -Path $targetExe) -ieq $digests.App
        $sameLauncher = [IO.File]::Exists((ConvertTo-WinLongPath -Path $launcherExe)) -and
            -not (Test-IsReparsePoint -Path $launcherExe) -and (Get-WinFileDigest -Path $launcherExe) -ieq $digests.Launcher
        # A repair of identical files leaves the existing client online.
        # Only a verified image can authorize an application-owned reconnect.
        if ((-not $sameApp -or -not $sameLauncher -or $refreshService) -and (Test-Path -LiteralPath $installMarker -PathType Leaf) -and
            $launcherVersion -cnotmatch '^v0\.(?:[0-5]\.|6\.[0-3]$)') {
            Write-Host "[rdp-broker] Checking the existing background client. A running client may briefly reconnect."
            $prepared = & $tmpExe -windows-installer-task $targetExe prepare
            if ($LASTEXITCODE -ne 0 -or $prepared -isnot [string] -or $prepared -cnotmatch '^(inactive|service|[a-f0-9]{64})\z') {
                throw "Could not prepare the current background client. Check its dashboard before retrying."
            }
            $priorClient = $prepared
        }
    }

    Write-Host "[rdp-broker] Installing the verified files..."
    foreach ($winMissing in $missingInstallDirs) {
        [System.IO.Directory]::CreateDirectory($winMissing) | Out-Null
        if (Test-IsReparsePoint -Path $winMissing) {
            throw "Refusing to install into symlink or reparse-point directory: $winMissing"
        }
    }
    if ($missingInstallDirs.Count -gt 0) {
        $null = Test-SafeWindowsDirChain -DirPath $InstallDir -CurrentUserSid $currentSid -Purpose "install directory"
    }
    if (Test-IsReparsePoint -Path $InstallDir) {
        throw "Refusing to install into symlink or reparse-point directory: $InstallDir"
    }

    # Stage the prior launcher for rollback so an interrupted two-image
    # replacement cannot strand an active task on a mixed-version pair.
    $previousLauncher = Join-Path $tmpDir "prior-launcher.exe"
    $rollbackHash = ""
    $hadPriorLauncher = [IO.File]::Exists((ConvertTo-WinLongPath -Path $launcherExe))
    if ($hadPriorLauncher) {
        Assert-SafeWindowsExecutable -ExePath $launcherExe -CurrentUserSid $currentSid -Purpose "previous launcher"
        $originalHash = Get-WinFileDigest -Path $launcherExe
        if ($originalHash -ine $digests.Launcher) {
            [IO.File]::Copy((ConvertTo-WinLongPath -Path $launcherExe), $previousLauncher, $false)
            if ((Get-WinFileDigest -Path $previousLauncher) -ine $originalHash) { throw "Previous launcher changed while copying" }
            $rollbackHash = $originalHash
        }
    }
    Install-VerifiedImage -Source $tmpLauncher -Destination $launcherExe -ExpectedHash $digests.Launcher -CurrentUserSid $currentSid -StageDir $tmpDir -KeepIdentical
    try {
        Install-VerifiedImage -Source $tmpExe -Destination $targetExe -ExpectedHash $digests.App -CurrentUserSid $currentSid -StageDir $tmpDir -KeepIdentical
    } catch {
        if ($rollbackHash) {
            Install-VerifiedImage -Source $previousLauncher -Destination $launcherExe -ExpectedHash $rollbackHash -CurrentUserSid $currentSid -StageDir $tmpDir
        } elseif (-not $hadPriorLauncher) {
            $longLauncher = ConvertTo-WinLongPath -Path $launcherExe
            if ([IO.File]::Exists($longLauncher) -and -not (Test-IsReparsePoint -Path $launcherExe) -and
                (Get-WinFileDigest -Path $launcherExe) -ieq $digests.Launcher) {
                Remove-Item -LiteralPath $launcherExe -Force
            }
        }
        throw
    }
    Write-InstallRecord -Path $installMarker
    $installedPair = $true
    if ($refreshService -and $priorClient -cin @("inactive","service")) {
        Write-Host "[rdp-broker] Windows service update requires administrator approval."
        & $targetExe -windows-refresh-service
        if ($LASTEXITCODE -ne 0) { throw "The app was updated. Rerun the installer to update the Windows service." }
    }
    Write-Host "[rdp-broker] Installed $targetExe ($verOut)"
}
finally {
    try {
        # Restore the exact prior task even if a staged copy failed. An
        # explicit -Start after a successful install handles its own launch.
        if ($priorClient -is [string] -and $priorClient -cmatch '^[a-f0-9]{64}\z' -and (-not $Start -or -not $installedPair)) {
            $restored = & $tmpExe -windows-installer-task $targetExe $priorClient
            if ($LASTEXITCODE -ne 0 -or $restored -cne "ready") {
                throw "Could not restore the login task. Check the local port and reopen rdp-broker."
            }
            Write-Host "[rdp-broker] Previous login task restored and ready."
        }
    } finally {
        if ($launcherGuard) { $launcherGuard.Dispose() }
        if ($appGuard) { $appGuard.Dispose() }
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue -LiteralPath $tmpDir
        }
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
    Write-Host "[rdp-broker] Saved connection link to $LinkFile"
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
        Write-Host "[rdp-broker] Enabled autostart and started client service"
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
        Write-InstallRecord -Path $pathMarker
        Write-Host "[rdp-broker] Added $InstallDir to user PATH"

    }
}

if ($AddToPath -and $InstallDir -notin ($env:Path -split ";")) { $env:Path += ";$InstallDir" }
Write-Host ""
if ($InstallDir -in ($env:Path -split ";")) {
    Write-Host "Open the dashboard: rdp-broker"
} else {
    Write-Host "Open the dashboard: & '$targetExe'"
}
Write-Host "Use comma for settings, u for updates, and D in settings to uninstall."
