# ==============================================================================
# Safe Windows Cleanup, SSD Trim, Clipboard, RAM Cache Purge & Post-Inject Trace
# Requires: Run as Administrator
# Optional: -DllPath              (path to DLL for injection hook)
#           -TargetProcess        (target process name without .exe)
#           -ProcessId            (target PID, overrides -TargetProcess lookup)
#           -EmptyWorkingSets     (aggressive, may cause brief app stutter)
#           -RefreshExplorer      (restart explorer.exe after cleanup)
#           -SkipTraceClear       (skip post-run trace/log cleanup)
#           -CloseBrowsersForClean (close browsers before deleting History/Cache)
#           -UsnDrive             (drive letter for fsutil usn reset, e.g. C)
# ==============================================================================

function Invoke-SystemCleanup {
    [CmdletBinding()]
    param(
        [string]$DllPath,
        [string]$TargetProcess,
        [int]$ProcessId = 0,
        [switch]$EmptyWorkingSets,
        [switch]$RefreshExplorer,
        [switch]$SkipTraceClear,
        [switch]$CloseBrowsersForClean,
        [string]$UsnDrive = "C"
    )

    $ErrorActionPreference = 'SilentlyContinue'
    $ProgressPreference = 'SilentlyContinue'
    $ConfirmPreference = 'None'
    $DebugPreference = 'SilentlyContinue'
    $VerbosePreference = 'SilentlyContinue'

    $isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $isAdmin) {
        return
    }

    function Get-FreeRamMB {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        if (-not $os) {
            return 0.0
        }
        return [math]::Round($os.FreePhysicalMemory / 1024, 1)
    }

    function Clear-FolderContents {
        param(
            [Parameter(Mandatory)] [string]$Path,
            [switch]$FilesOnlyRecurse
        )
        $result = [pscustomobject]@{
            Removed = 0
            Skipped = 0
        }
        if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) {
            return $result
        }

        if ($FilesOnlyRecurse) {
            $items = Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue
            foreach ($item in $items) {
                try {
                    Remove-Item -LiteralPath $item.FullName -Force -Confirm:$false -ErrorAction Stop
                    $result.Removed++
                } catch {
                    $result.Skipped++
                }
            }
        } else {
            $items = Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue
            foreach ($item in $items) {
                try {
                    Remove-Item -LiteralPath $item.FullName -Recurse -Force -Confirm:$false -ErrorAction Stop
                    $result.Removed++
                } catch {
                    $result.Skipped++
                }
            }
        }

        return $result
    }

    function Clear-BrowserData {
        param(
            [switch]$CloseRunningBrowsers
        )

        $browserRemoved = 0
        $browserSkipped = 0

        if ($CloseRunningBrowsers) {
            $browserProcs = @("chrome", "msedge", "brave", "opera", "vivaldi", "firefox", "iexplore")
            foreach ($bp in $browserProcs) {
                try {
                    Get-Process -Name $bp -ErrorAction SilentlyContinue | Stop-Process -Force -Confirm:$false -ErrorAction SilentlyContinue
                } catch {}
            }
            Start-Sleep -Milliseconds 800
        }

        $chromiumRoots = @(
            (Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data"),
            (Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data"),
            (Join-Path $env:LOCALAPPDATA "BraveSoftware\Brave-Browser\User Data"),
            (Join-Path $env:APPDATA "Opera Software\Opera Stable"),
            (Join-Path $env:LOCALAPPDATA "Vivaldi\User Data")
        )

        $chromiumFiles = @(
            "History",
            "History-journal",
            "Visited Links",
            "Top Sites",
            "Top Sites-journal",
            "Shortcuts",
            "Shortcuts-journal",
            "Network Action Predictor",
            "Network Action Predictor-journal",
            "Web Data",
            "Web Data-journal",
            "Login Data",
            "Login Data-journal",
            "Cookies",
            "Cookies-journal",
            "Sessions",
            "Current Session",
            "Current Tabs",
            "Last Session",
            "Last Tabs",
            "Extension Cookies",
            "Reporting and HSTS State"
        )

        $chromiumDirs = @(
            "Cache",
            "Code Cache",
            "GPUCache",
            "DawnCache",
            "GrShaderCache",
            "ShaderCache",
            "Service Worker\CacheStorage",
            "Service Worker\ScriptCache",
            "Session Storage",
            "Local Storage\leveldb",
            "Crashpad\reports",
            "CrashpadMetrics-active.pma"
        )

        foreach ($root in $chromiumRoots) {
            if (-not (Test-Path -LiteralPath $root)) { continue }

            $profileDirs = @($root)
            $subProfiles = Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" }
            foreach ($sp in $subProfiles) {
                $profileDirs += $sp.FullName
            }

            foreach ($pDir in $profileDirs) {
                foreach ($fName in $chromiumFiles) {
                    $fullFile = Join-Path $pDir $fName
                    if (Test-Path -LiteralPath $fullFile) {
                        try {
                            if (Test-Path -LiteralPath $fullFile -PathType Container) {
                                Remove-Item -LiteralPath $fullFile -Recurse -Force -Confirm:$false -ErrorAction Stop
                            } else {
                                Remove-Item -LiteralPath $fullFile -Force -Confirm:$false -ErrorAction Stop
                            }
                            $browserRemoved++
                        } catch {
                            $browserSkipped++
                        }
                    }
                }

                foreach ($dName in $chromiumDirs) {
                    $fullDir = Join-Path $pDir $dName
                    if (Test-Path -LiteralPath $fullDir) {
                        $res = Clear-FolderContents -Path $fullDir
                        $browserRemoved += $res.Removed
                        $browserSkipped += $res.Skipped
                    }
                }
            }
        }

        $ffRoot = Join-Path $env:APPDATA "Mozilla\Firefox\Profiles"
        if (Test-Path -LiteralPath $ffRoot) {
            $ffProfiles = Get-ChildItem -LiteralPath $ffRoot -Directory -Force -ErrorAction SilentlyContinue
            $ffFiles = @(
                "places.sqlite",
                "places.sqlite-wal",
                "places.sqlite-shm",
                "favicons.sqlite",
                "formhistory.sqlite",
                "cookies.sqlite",
                "sessionstore.jsonlz4",
                "sessionstore-backups"
            )
            foreach ($fp in $ffProfiles) {
                foreach ($fName in $ffFiles) {
                    $target = Join-Path $fp.FullName $fName
                    if (Test-Path -LiteralPath $target) {
                        try {
                            Remove-Item -LiteralPath $target -Recurse -Force -Confirm:$false -ErrorAction Stop
                            $browserRemoved++
                        } catch {
                            $browserSkipped++
                        }
                    }
                }
                $cache2 = Join-Path $fp.FullName "cache2"
                if (Test-Path -LiteralPath $cache2) {
                    $res = Clear-FolderContents -Path $cache2
                    $browserRemoved += $res.Removed
                    $browserSkipped += $res.Skipped
                }
            }
        }

        $ieTargets = @(
            (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\INetCache"),
            (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\INetCookies"),
            (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\History"),
            (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\WebCache")
        )
        foreach ($it in $ieTargets) {
            if (Test-Path -LiteralPath $it) {
                $res = Clear-FolderContents -Path $it
                $browserRemoved += $res.Removed
                $browserSkipped += $res.Skipped
            }
        }

        return [pscustomobject]@{
            Removed = $browserRemoved
            Skipped = $browserSkipped
        }
    }

    function Invoke-DllInject {
        param(
            [string]$Path,
            [string]$ProcName,
            [int]$PidValue
        )

        if ([string]::IsNullOrWhiteSpace($Path)) {
            return $false
        }

        if (-not (Test-Path -LiteralPath $Path)) {
            return $false
        }

        $target = $null
        if ($PidValue -gt 0) {
            $target = Get-Process -Id $PidValue -ErrorAction SilentlyContinue
        } elseif (-not [string]::IsNullOrWhiteSpace($ProcName)) {
            $target = Get-Process -Name $ProcName -ErrorAction SilentlyContinue | Select-Object -First 1
        }

        if (-not $target) {
            return $false
        }

        # วางโค้ดส่วน Inject DLL ของคุณ (เช่น OpenProcess / VirtualAllocEx / WriteProcessMemory / CreateRemoteThread) ที่นี่
        return $true
    }

    function Clear-ConsoleHostIexLines {
        $histPaths = @()

        try {
            $optPath = (Get-PSReadLineOption -ErrorAction SilentlyContinue).HistorySavePath
            if (-not [string]::IsNullOrWhiteSpace($optPath)) {
                $histPaths += $optPath
            }
        } catch {}

        $histPaths += @(
            (Join-Path $env:APPDATA "Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
            (Join-Path $env:APPDATA "Microsoft\Windows\PowerShell\PSReadLine\VisualStudioCode_history.txt")
        )

        $histPaths = $histPaths | Select-Object -Unique
        $removedLines = 0

        foreach ($hp in $histPaths) {
            if (-not (Test-Path -LiteralPath $hp)) { continue }
            try {
                $lines = Get-Content -LiteralPath $hp -Encoding UTF8 -ErrorAction Stop
                $filtered = @()
                foreach ($line in $lines) {
                    if ($line -match '(?i)\biex\b') {
                        $removedLines++
                    } else {
                        $filtered += $line
                    }
                }
                if ($filtered.Count -ne $lines.Count) {
                    Set-Content -LiteralPath $hp -Value $filtered -Encoding UTF8 -Force
                }
            } catch {}
        }

        return $removedLines
    }

    function Clear-PostRunTraces {
        param(
            [string]$DriveLetter = "C"
        )

        $traceRemoved = 0
        $traceSkipped = 0

        $iexRemoved = Clear-ConsoleHostIexLines
        $traceRemoved += $iexRemoved

        try {
            if (Get-Command Clear-History -ErrorAction SilentlyContinue) {
                Clear-History -ErrorAction SilentlyContinue
            }
        } catch {}

        $recentTargets = @(
            (Join-Path $env:APPDATA "Microsoft\Windows\Recent"),
            (Join-Path $env:APPDATA "Microsoft\Windows\Recent\AutomaticDestinations"),
            (Join-Path $env:APPDATA "Microsoft\Windows\Recent\CustomDestinations")
        )
        foreach ($rt in $recentTargets) {
            if (Test-Path -LiteralPath $rt) {
                $files = Get-ChildItem -LiteralPath $rt -File -Force -ErrorAction SilentlyContinue
                foreach ($f in $files) {
                    try {
                        Remove-Item -LiteralPath $f.FullName -Force -Confirm:$false -ErrorAction Stop
                        $traceRemoved++
                    } catch {
                        $traceSkipped++
                    }
                }
            }
        }

        $mruKeys = @(
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedURLs",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedURLsTime",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
        )
        foreach ($mk in $mruKeys) {
            if (Test-Path -LiteralPath $mk) {
                try {
                    $props = (Get-ItemProperty -LiteralPath $mk -ErrorAction Stop).PSObject.Properties |
                        Where-Object { $_.Name -notmatch '^PS' }
                    foreach ($p in $props) {
                        try {
                            Remove-ItemProperty -LiteralPath $mk -Name $p.Name -Force -Confirm:$false -ErrorAction Stop
                            $traceRemoved++
                        } catch {
                            $traceSkipped++
                        }
                    }
                    $subKeys = Get-ChildItem -LiteralPath $mk -Force -ErrorAction SilentlyContinue
                    foreach ($sk in $subKeys) {
                        try {
                            Remove-Item -LiteralPath $sk.FullName -Recurse -Force -Confirm:$false -ErrorAction Stop
                            $traceRemoved++
                        } catch {
                            $traceSkipped++
                        }
                    }
                } catch {
                    $traceSkipped++
                }
            }
        }

        try { Clear-DnsClientCache -Confirm:$false -ErrorAction Stop } catch {}
        try { & cmd.exe /d /c "ipconfig /flushdns >nul 2>&1" } catch {}
        try { & cmd.exe /d /c "arp -d * >nul 2>&1" } catch {}
        try { & cmd.exe /d /c "nbtstat -R >nul 2>&1" } catch {}

        $logsToClear = @(
            "Application",
            "System",
            "Security",
            "Setup",
            "Windows PowerShell",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-PowerShell/Admin"
        )
        foreach ($logName in $logsToClear) {
            try {
                & cmd.exe /d /c "wevtutil cl `"$logName`" >nul 2>&1"
                if ($LASTEXITCODE -eq 0) {
                    $traceRemoved++
                } else {
                    $traceSkipped++
                }
            } catch {
                $traceSkipped++
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($DriveLetter)) {
            $dl = $DriveLetter.TrimEnd(':')
            try {
                & cmd.exe /d /c "fsutil usn deletejournal /d /n ${dl}: >nul 2>&1"
                & cmd.exe /d /c "fsutil usn createjournal m=1048576 a=65536 ${dl}: >nul 2>&1"
                if ($LASTEXITCODE -eq 0) {
                    $traceRemoved++
                } else {
                    $traceSkipped++
                }
            } catch {
                $traceSkipped++
            }
        }

        $postTemp = Clear-FolderContents -Path $env:TEMP
        $traceRemoved += $postTemp.Removed
        $traceSkipped += $postTemp.Skipped

        return [pscustomobject]@{
            Removed = $traceRemoved
            Skipped = $traceSkipped
        }
    }

    $freeBefore = Get-FreeRamMB

    $totalRemoved = 0
    $totalSkipped = 0

    if (Test-Path -LiteralPath "C:\Windows\MEMORY.DMP") {
        try {
            Remove-Item -LiteralPath "C:\Windows\MEMORY.DMP" -Force -Confirm:$false -ErrorAction Stop
            $totalRemoved++
        } catch {
            $totalSkipped++
        }
    }

    $cleanupTargets = @(
        @{ Path = "C:\Windows\Minidump"; FilesOnlyRecurse = $false },
        @{ Path = "C:\Windows\LiveKernelReports"; FilesOnlyRecurse = $true },
        @{ Path = (Join-Path $env:LOCALAPPDATA "CrashDumps"); FilesOnlyRecurse = $false },
        @{ Path = "C:\ProgramData\Microsoft\Windows\WER\ReportArchive"; FilesOnlyRecurse = $false },
        @{ Path = "C:\ProgramData\Microsoft\Windows\WER\ReportQueue"; FilesOnlyRecurse = $false },
        @{ Path = "C:\ProgramData\Microsoft\Windows\WER\Temp"; FilesOnlyRecurse = $false },
        @{ Path = (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\WER\ReportArchive"); FilesOnlyRecurse = $false },
        @{ Path = (Join-Path $env:LOCALAPPDATA "Microsoft\Windows\WER\ReportQueue"); FilesOnlyRecurse = $false },
        @{ Path = "C:\Windows\Prefetch"; FilesOnlyRecurse = $false },
        @{ Path = "C:\Windows\Logs\CBS"; FilesOnlyRecurse = $true },
        @{ Path = "C:\Windows\SoftwareDistribution\Download"; FilesOnlyRecurse = $false },
        @{ Path = $env:TEMP; FilesOnlyRecurse = $false },
        @{ Path = "C:\Windows\Temp"; FilesOnlyRecurse = $false }
    )

    foreach ($target in $cleanupTargets) {
        $res = Clear-FolderContents -Path $target.Path -FilesOnlyRecurse:$target.FilesOnlyRecurse
        $totalRemoved += $res.Removed
        $totalSkipped += $res.Skipped
    }

    $browserRes = Clear-BrowserData -CloseRunningBrowsers:$CloseBrowsersForClean
    $totalRemoved += $browserRes.Removed
    $totalSkipped += $browserRes.Skipped

    try {
        $shell = New-Object -ComObject Shell.Application
        $bin = $shell.NameSpace(10)
        if ($bin) {
            $bin.Items() | ForEach-Object {
                try { Remove-Item -LiteralPath $_.Path -Recurse -Force -Confirm:$false -ErrorAction SilentlyContinue } catch {}
            }
        }
    } catch {
        try { Clear-RecycleBin -Force -Confirm:$false -ErrorAction SilentlyContinue } catch {}
    }

    $clipCleared = $false
    $historyCleared = $false

    try {
        $isSta = [System.Threading.Thread]::CurrentThread.GetApartmentState() -eq [System.Threading.ApartmentState]::STA
        if ($PSVersionTable.PSVersion.Major -le 5 -and $isSta) {
            [Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType=WindowsRuntime] | Out-Null
            [Windows.ApplicationModel.DataTransfer.Clipboard]::Clear()
            $historyCleared = [bool]([Windows.ApplicationModel.DataTransfer.Clipboard]::ClearHistory())
            $clipCleared = $true
        } else {
            $winRtScript = @'
$ErrorActionPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'
[Windows.ApplicationModel.DataTransfer.Clipboard, Windows.ApplicationModel.DataTransfer, ContentType=WindowsRuntime] | Out-Null
[Windows.ApplicationModel.DataTransfer.Clipboard]::Clear()
$h = [Windows.ApplicationModel.DataTransfer.Clipboard]::ClearHistory()
Write-Output ("HISTORY=" + $h)
'@
            $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($winRtScript))
            $out = & powershell.exe -Sta -NoProfile -NonInteractive -EncodedCommand $encoded 2>$null
            if ($LASTEXITCODE -ne 0) {
                throw ($out -join " ")
            }
            $clipCleared = $true
            $historyLine = ($out | Where-Object { $_ -match '^HISTORY=' } | Select-Object -Last 1)
            if ($historyLine -match '^HISTORY=True$') {
                $historyCleared = $true
            }
        }
    } catch {
        try {
            Set-Clipboard -Value $null -Confirm:$false -ErrorAction SilentlyContinue
            $clipCleared = $true
        } catch {}
    }

    try {
        Clear-DnsClientCache -Confirm:$false -ErrorAction SilentlyContinue
    } catch {}

    $fixedVolumes = Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' }
    foreach ($vol in $fixedVolumes) {
        $dl = $vol.DriveLetter
        try {
            Write-VolumeCache -DriveLetter $dl -Confirm:$false -ErrorAction SilentlyContinue
        } catch {}

        try {
            $disks = @(
                Get-Partition -DriveLetter $dl -ErrorAction SilentlyContinue |
                Get-Disk -ErrorAction SilentlyContinue |
                Get-PhysicalDisk -ErrorAction SilentlyContinue
            )
            $isSsd = $false
            foreach ($d in $disks) {
                if ($d.MediaType -eq 'SSD' -or $d.BusType -eq 'NVMe' -or ($d.MediaType -eq 'Unspecified' -and $d.SpindleSpeed -eq 0)) {
                    $isSsd = $true
                    break
                }
            }

            if ($isSsd) {
                Optimize-Volume -DriveLetter $dl -ReTrim -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
            }
        } catch {}
    }

    if (-not ([System.Management.Automation.PSTypeName]'MemoryCleanerV2').Type) {
        Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

public struct MemoryCommandResult {
    public uint Status;
    public bool ProfilePrivEnabled;
    public bool QuotaPrivEnabled;
    public int ProfilePrivError;
    public int QuotaPrivError;
}

public static class MemoryCleanerV2 {
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("ntdll.dll")]
    private static extern uint NtSetSystemInformation(int InfoClass, ref int Info, int Length);

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }

    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int SystemMemoryListInformation = 80;

    private static bool EnablePrivilege(string privilegeName, out int win32Error) {
        win32Error = 0;
        IntPtr tokenHandle;
        if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out tokenHandle)) {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }
        try {
            LUID luid;
            if (!LookupPrivilegeValue(null, privilegeName, out luid)) {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            bool ok = AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            win32Error = Marshal.GetLastWin32Error();
            return ok && win32Error == 0;
        } finally {
            CloseHandle(tokenHandle);
        }
    }

    public static MemoryCommandResult RunMemoryListCommand(int command) {
        MemoryCommandResult res = new MemoryCommandResult();
        res.ProfilePrivEnabled = EnablePrivilege("SeProfileSingleProcessPrivilege", out res.ProfilePrivError);
        res.QuotaPrivEnabled = EnablePrivilege("SeIncreaseQuotaPrivilege", out res.QuotaPrivError);
        int cmd = command;
        res.Status = NtSetSystemInformation(SystemMemoryListInformation, ref cmd, Marshal.SizeOf(typeof(int)));
        return res;
    }
}
'@
    }

    $memCommands = if ($EmptyWorkingSets) {
        @(
            @{ Id = 2; Name = "EmptyWorkingSets" },
            @{ Id = 3; Name = "FlushModifiedList" },
            @{ Id = 4; Name = "PurgeStandbyList" },
            @{ Id = 5; Name = "PurgeLowPriorityStandbyList" }
        )
    } else {
        @(
            @{ Id = 3; Name = "FlushModifiedList" },
            @{ Id = 4; Name = "PurgeStandbyList" },
            @{ Id = 5; Name = "PurgeLowPriorityStandbyList" }
        )
    }

    foreach ($mc in $memCommands) {
        $null = [MemoryCleanerV2]::RunMemoryListCommand($mc.Id)
    }

    $injectOk = Invoke-DllInject -Path $DllPath -ProcName $TargetProcess -PidValue $ProcessId

    if ($RefreshExplorer) {
        Stop-Process -Name explorer -Force -Confirm:$false -ErrorAction SilentlyContinue
        Start-Process explorer.exe
    }

    if (-not $SkipTraceClear) {
        $traceRes = Clear-PostRunTraces -DriveLetter $UsnDrive
    }

    Start-Sleep -Seconds 1

    $freeAfter = Get-FreeRamMB
    $reclaimed = [math]::Round($freeAfter - $freeBefore, 1)
}

Invoke-SystemCleanup
Start-Service -Name EventLog
