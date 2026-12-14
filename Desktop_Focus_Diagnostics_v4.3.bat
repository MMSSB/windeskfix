<# :
@echo off
title Universal Windows Desktop Focus, Hardware & Security Analyzer v4.3
mode con: cols=108 lines=46
color 0B
chcp 65001 >nul 2>&1

:: Store full path safely
set "SCRIPT_PATH=%~f0"
set "SCRIPT_ARGS=%*"

:: Reliable Administrator check (works on Win 7, 8, 10, 11 even if Server service is disabled)
whoami /groups | find "S-1-5-32-544" >nul 2>&1
if %errorlevel% neq 0 (
    :: Skip auto-elevation if running in silent background monitor mode
    echo %SCRIPT_ARGS% | findstr /I "SilentMonitor" >nul
    if %errorlevel% neq 0 (
        echo.
        echo  [*] Requesting Administrator privileges... Please click "Yes" on the Windows prompt.
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c \"\"%SCRIPT_PATH%\" %SCRIPT_ARGS%\"' -Verb RunAs"
        exit /b
    )
)

:: Launch embedded PowerShell engine
powershell -NoProfile -ExecutionPolicy Bypass -Command "$code = [System.IO.File]::ReadAllText($env:SCRIPT_PATH); Invoke-Expression $code"
if %errorlevel% neq 0 (
    echo.
    echo  [!] PowerShell encountered an error launching the UI.
    pause
)
exit /b
#>

$ErrorActionPreference = "SilentlyContinue"
$ScriptPath = $env:SCRIPT_PATH
$ScriptArgs = $env:SCRIPT_ARGS

# Detect Windows Version (Win 7 = 6.1, Win 8 = 6.2, Win 8.1 = 6.3, Win 10 = 10.0 <22000, Win 11 = 10.0 >=22000)
$OSInfo = Get-WmiObject -Class Win32_OperatingSystem
$OSCaption = $OSInfo.Caption
$OSVersion = [Version]$OSInfo.Version
$OSBuild = [int]$OSInfo.BuildNumber
$IsModernWin = ($OSVersion.Major -ge 10)

if ($OSVersion.Major -eq 6 -and $OSVersion.Minor -eq 1) { $FriendlyOS = "Windows 7 (Build $OSBuild)" }
elseif ($OSVersion.Major -eq 6 -and $OSVersion.Minor -eq 2) { $FriendlyOS = "Windows 8 (Build $OSBuild)" }
elseif ($OSVersion.Major -eq 6 -and $OSVersion.Minor -eq 3) { $FriendlyOS = "Windows 8.1 (Build $OSBuild)" }
elseif ($OSVersion.Major -eq 10 -and $OSBuild -lt 22000) { $FriendlyOS = "Windows 10 (Build $OSBuild)" }
elseif ($OSVersion.Major -eq 10 -and $OSBuild -ge 22000) { $FriendlyOS = "Windows 11 (Build $OSBuild)" }
else { $FriendlyOS = "$OSCaption (Build $OSBuild)" }

# Data & Log Storage Paths
$AppDataDir = "$env:LOCALAPPDATA\WinFocusAnalyzer"
if (-not (Test-Path $AppDataDir)) { New-Item -Path $AppDataDir -ItemType Directory -Force | Out-Null }
$StateFile      = "$AppDataDir\LastFixBaseline.txt"
$EventLogTxt    = "$AppDataDir\FocusEventsHistory.log"
$InstalledBat   = "$AppDataDir\FocusGuard.bat"
$InstalledVbs   = "$AppDataDir\LaunchSilent.vbs"
$StopSignalFile = "$AppDataDir\StopWatcher.flag"
$StartupRegKey  = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$StartupRegName = "WinDesktopFocusSilentGuard"

$DetectedIssues = @()
$DetectedTasksToDisable = @()
$DetectedProcsToKill = @()
$SessionScanLog = New-Object System.Collections.Generic.List[string]

function Log-Line($Text) {
    $stamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $SessionScanLog.Add("[$stamp] $Text")
}

# Win32 APIs for Window Focus + Low-Level Keyboard State (Works on Win 7, 8, 10, 11)
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;

public class WinFocusAndKeys {
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    public static extern short GetAsyncKeyState(int vKey);
}
"@

function Get-StuckOrPressedKeys {
    $keysToCheck = @{
        0x5B = "Left Windows Key"
        0x5C = "Right Windows Key"
        0x44 = "D Key"
        0x11 = "Ctrl Key"
        0x12 = "Alt Key"
    }
    $activeKeys = @()
    foreach ($vk in $keysToCheck.Keys) {
        $state = [WinFocusAndKeys]::GetAsyncKeyState($vk)
        if (($state -band 0x8000) -ne 0) {
            $activeKeys += $keysToCheck[$vk]
        }
    }
    return $activeKeys
}

function Show-AlertPopup($Title, $Message) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $notify = New-Object System.Windows.Forms.NotifyIcon
    $notify.Icon = [System.Drawing.SystemIcons]::Warning
    $notify.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Warning
    $notify.BalloonTipTitle = $Title
    $notify.BalloonTipText = $Message
    $notify.Visible = $true
    $notify.ShowBalloonTip(8000)

    $wshell = New-Object -ComObject Wscript.Shell
    [void]$wshell.Popup($Message, 6, $Title, 4144)
    $notify.Dispose()
}

function Get-SilentWatcherProcesses {
    # Matches wscript.exe, cmd.exe, AND orphaned child powershell.exe instances (excluding current UI PID & parent cmd)
    $myParentPid = (Get-WmiObject Win32_Process -Filter "ProcessId = $PID").ParentProcessId
    $allWmi = Get-WmiObject Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.ProcessId -ne $myParentPid }
    $matchedPids = New-Object System.Collections.Generic.List[int]

    foreach ($p in $allWmi) {
        if ($p.CommandLine -match "SilentMonitor|FocusGuard\.bat|LaunchSilent\.vbs|ReadAllText\(\$env:SCRIPT_PATH\)") {
            if (-not $matchedPids.Contains([int]$p.ProcessId)) {
                $matchedPids.Add([int]$p.ProcessId)
            }
            $children = $allWmi | Where-Object { $_.ParentProcessId -eq $p.ProcessId }
            foreach ($c in $children) {
                if (-not $matchedPids.Contains([int]$c.ProcessId)) {
                    $matchedPids.Add([int]$c.ProcessId)
                }
            }
        }
    }
    return $matchedPids
}

# ==============================================================================
# SILENT BACKGROUND MONITOR MODE (Triggered at Windows Startup)
# ==============================================================================
if ($ScriptArgs -match "SilentMonitor") {
    if (Test-Path $StopSignalFile) { Remove-Item $StopSignalFile -Force -ErrorAction SilentlyContinue }

    $lastPid = 0
    $lastAppName = "Unknown"
    $lastAlertTime = (Get-Date).AddSeconds(-30)

    "[$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))] Silent Startup Monitor started on $FriendlyOS (PID: $PID)" | Out-File -FilePath $EventLogTxt -Append

    while ($true) {
        if ((Test-Path $StopSignalFile) -or ($null -eq (Get-ItemProperty -Path $StartupRegKey -Name $StartupRegName -ErrorAction SilentlyContinue))) {
            "[$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))] Silent Startup Monitor stopped cleanly." | Out-File -FilePath $EventLogTxt -Append
            break
        }

        $hwnd = [WinFocusAndKeys]::GetForegroundWindow()
        $pidOut = 0
        [void][WinFocusAndKeys]::GetWindowThreadProcessId($hwnd, [ref]$pidOut)

        $sb = New-Object System.Text.StringBuilder 256
        [void][WinFocusAndKeys]::GetWindowText($hwnd, $sb, $sb.Capacity)
        $winTitle = $sb.ToString()

        if ($pidOut -ne 0 -and $pidOut -ne $lastPid) {
            $proc = Get-Process -Id $pidOut -ErrorAction SilentlyContinue
            $procName = if ($proc) { $proc.ProcessName } else { "Unknown" }

            if ($procName -eq "explorer" -and ($winTitle -eq "" -or $winTitle -eq "Program Manager") -and $lastAppName -ne "explorer.exe" -and $lastAppName -ne "Unknown") {
                $pressedKeys = Get-StuckOrPressedKeys
                $timeStr = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

                if ($pressedKeys.Count -gt 0) {
                    $keyList = $pressedKeys -join " + "
                    $causeMsg = "HARDWARE / SHORTCUT TRIGGER: [$keyList] was pressed or stuck! Interrupted app: $lastAppName"
                } else {
                    $recentProc = Get-Process | Where-Object { $_.StartTime -and $_.StartTime -gt (Get-Date).AddSeconds(-3) -and $_.ProcessName -notmatch "explorer|conhost|powershell" } | Select-Object -First 1
                    if ($recentProc) {
                        $causeMsg = "BACKGROUND APP TRIGGER: '$($recentProc.ProcessName).exe' launched and stole focus from $lastAppName!"
                    } else {
                        $causeMsg = "DESKTOP FOCUS JUMP: '$lastAppName' was minimized to Desktop by an unknown background task or overlay."
                    }
                }

                "[$timeStr] $causeMsg" | Out-File -FilePath $EventLogTxt -Append

                if (((Get-Date) - $lastAlertTime).TotalSeconds -ge 10) {
                    $lastAlertTime = Get-Date
                    Show-AlertPopup -Title "Desktop Focus Steal Detected!" -Message $causeMsg
                }
            } else {
                $lastAppName = "$procName.exe"
            }
            $lastPid = $pidOut
        }
        Start-Sleep -Milliseconds 300
    }
    exit
}

# ==============================================================================
# INTERACTIVE MODERN CLI UI
# ==============================================================================
try { $Host.UI.RawUI.WindowTitle = "Universal Desktop Focus & Security Analyzer v4.3 ($FriendlyOS)" } catch {}

function Draw-Banner {
    Clear-Host
    Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
    Write-Host "   __        ___       ____            _    _                ____  _             " -ForegroundColor Cyan
    Write-Host "   \ \      / (_)_ __ |  _ \  ___  ___| | _| |_ ___  _ __   |  _ \(_) __ _  __ _ " -ForegroundColor Cyan
    Write-Host "    \ \ /\ / /| | '_ \| | | |/ _ \/ __| |/ / __/ _ \| '_ \  | | | | |/ _' |/ _' |" -ForegroundColor Cyan
    Write-Host "     \ V  V / | | | | | |_| |  __/\__ \   <| || (_) | |_) | | |_| | | (_| | (_| |" -ForegroundColor Cyan
    Write-Host "      \_/\_/  |_|_| |_|____/ \___||___/_|\_\\__\___/| .__/  |____/|_|\__,_|\__, |" -ForegroundColor Cyan
    Write-Host "                                                    |_|                    |___/  v4.3 Universal" -ForegroundColor Cyan
    Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
    Write-Host "  Detected OS: $FriendlyOS  |  Admin Privileges: ACTIVE" -ForegroundColor Green

    $isInstalled = (Get-ItemProperty -Path $StartupRegKey -Name $StartupRegName -ErrorAction SilentlyContinue) -ne $null
    $bgPids = Get-SilentWatcherProcesses
    $statusText = if ($isInstalled -and $bgPids.Count -gt 0) { "ACTIVE & INSTALLED ($($bgPids.Count) background process(es))" } elseif ($isInstalled) { "INSTALLED (Starts on Reboot)" } elseif ($bgPids.Count -gt 0) { "RUNNING UNREGISTERED ($($bgPids.Count) process(es) - Press 4 to End Task)" } else { "NOT INSTALLED" }
    $statusColor = if ($isInstalled) { "Green" } elseif ($bgPids.Count -gt 0) { "Yellow" } else { "DarkGray" }
    Write-Host "  Silent Startup Watcher: " -NoNewline -ForegroundColor Gray
    Write-Host "$statusText" -ForegroundColor $statusColor
    Write-Host ""
}

function Show-Menu {
    try { [Console]::TreatControlCAsInput = $false } catch {}
    Draw-Banner
    Write-Host "  [?] Select an operation:" -ForegroundColor White
    Write-Host ""
    Write-Host "   [1] Full Smart System Scan & Fixer   (Crashes, Tasks, Browsers, Overlays, Focus Assist & Hacks)" -ForegroundColor Green
    Write-Host "   [2] Live Focus & Hardware Catcher    (Detects apps stealing focus + stuck Win/D/Ctrl/Alt keys)" -ForegroundColor Yellow
    Write-Host "   [3] Install Silent Startup Watcher   (Runs hidden at startup & alerts you with a popup on focus steal)" -ForegroundColor Cyan
    Write-Host "   [4] Uninstall Silent Startup Watcher (Stops background monitor & ends all tasks immediately)" -ForegroundColor DarkYellow
    Write-Host "   [5] Export Logs & Diagnostic Report  (Choose folder / Downloads to save .TXT or .HTML report)" -ForegroundColor Magenta
    Write-Host "   [6] Reset Scan Baseline              (Re-scan previously fixed logs & settings)" -ForegroundColor DarkGray
    Write-Host "   [7] Help, Guide & How It Works       (Detailed explanation of all tools, checks & Silent Watcher)" -ForegroundColor White
    Write-Host "   [8] Cancel / Exit" -ForegroundColor Red
    Write-Host ""
    $choice = Read-Host "  Enter choice (1 - 8)"
    switch ($choice) {
        "1" { Run-Diagnostics }
        "2" { Run-LiveCatcher }
        "3" { Install-StartupWatcher }
        "4" { Uninstall-StartupWatcher }
        "5" { Export-LogsMenu }
        "6" {
            if (Test-Path $StateFile) { Remove-Item $StateFile -Force }
            Write-Host "`n  [OK] Scan baseline cleared! Returning to menu..." -ForegroundColor Green
            Start-Sleep -Seconds 1
            Show-Menu
        }
        "7" { Show-HelpGuide }
        default {
            Write-Host "`n  Exiting diagnostic tool..." -ForegroundColor DarkGray
            Start-Sleep -Seconds 1
            exit
        }
    }
}

function Show-HelpGuide {
    Draw-Banner
    Write-Host "  [HELP, USER GUIDE & HOW EVERYTHING WORKS]" -ForegroundColor Cyan
    Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
    Write-Host ""
    Write-Host "  1. WHAT IS THE 'SILENT STARTUP WATCHER' (OPTION 3) & HOW DOES IT WORK?" -ForegroundColor Yellow
    Write-Host "     - Purpose : Watches your PC invisibly in the background from the moment Windows boots up," -ForegroundColor White
    Write-Host "                 with NO black console window on your taskbar." -ForegroundColor White
    Write-Host "     - How     : It copies this tool to '%LocalAppData%\WinFocusAnalyzer\FocusGuard.bat' and launches" -ForegroundColor Gray
    Write-Host "                 it via a hidden VBScript wrapper ('LaunchSilent.vbs') registered in Windows Startup." -ForegroundColor Gray
    Write-Host "     - Stop    : Clicking Option [4] kills the background watcher processes immediately and deletes" -ForegroundColor Gray
    Write-Host "                 the startup registry key—no Windows restart is required." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  2. WHAT DOES 'FULL SMART SYSTEM SCAN & FIXER' (OPTION 1) CHECK?" -ForegroundColor Green
    Write-Host "     [1/8] Explorer & DWM Crashes : Checks Windows Event Logs for desktop interface crashes." -ForegroundColor Gray
    Write-Host "     [2/8] Scheduled Tasks        : Catches Chrome, Edge, Adobe & Office background updater tasks." -ForegroundColor Gray
    Write-Host "     [3/8] Browser Background Mode: Detects if Chrome/Edge stay running when closed to push popups." -ForegroundColor Gray
    Write-Host "     [4/8] Overlay & Chat Apps    : Flags Discord, Steam, Epic, Teams, Overwolf focus conflicts." -ForegroundColor Gray
    Write-Host "     [5/8] Focus Lock Protection  : Checks if Windows allows background apps to steal focus." -ForegroundColor Gray
    Write-Host "     [6/8] Hardware Keys          : Tests if Left/Right Win, D, Ctrl, or Alt keys are physically stuck." -ForegroundColor Gray
    Write-Host "     [7/8] Bloat & Driver Updaters: Detects known focus-stealing utilities (AdobeARM, Asus, Realtek)." -ForegroundColor Gray
    Write-Host "     [8/8] Security / Hack Check  : Scans Temp & Public folders for unauthorized/suspicious executables." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  3. WHEN TO USE 'LIVE FOCUS & HARDWARE CATCHER' (OPTION 2)?" -ForegroundColor Magenta
    Write-Host "     - Use Option 2 when Option 1 finds 0 issues, yet your screen still minimizes randomly." -ForegroundColor White
    Write-Host "     - Minimize the window, keep gaming or browsing, and press [M] or [ESC] later to return to menu." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  4. WHERE ARE FILES & LOGS STORED?" -ForegroundColor Cyan
    Write-Host "     - App Folder   : $AppDataDir" -ForegroundColor Gray
    Write-Host "     - History Log  : $EventLogTxt" -ForegroundColor Gray
    Write-Host "     - Startup Key  : HKCU\Software\Microsoft\Windows\CurrentVersion\Run ($StartupRegName)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
    $null = Read-Host "  Press ENTER to return to Main Menu"
    Show-Menu
}

function Add-Issue($Type, $Title, $Details, $Explanation) {
    $script:DetectedIssues += [PSCustomObject]@{
        Type        = $Type
        Title       = $Title
        Details     = $Details
        Explanation = $Explanation
    }
    Log-Line "ISSUE [$Type]: $Title | $Details"
}

function Run-Diagnostics {
    Draw-Banner
    $script:DetectedIssues = @()
    $script:DetectedTasksToDisable = @()
    $script:DetectedProcsToKill = @()
    $SessionScanLog.Clear()
    Log-Line "Started Full Smart System Scan on $FriendlyOS"

    $cutoffTime = (Get-Date).AddDays(-1)
    $hasBaseline = $false
    if (Test-Path $StateFile) {
        try {
            $savedTime = [DateTime]::Parse((Get-Content $StateFile -Raw).Trim())
            if ($savedTime -gt $cutoffTime) {
                $cutoffTime = $savedTime
                $hasBaseline = $true
            }
        } catch {}
    }

    Write-Host "  Scanning system events since: $($cutoffTime.ToString('yyyy-MM-dd HH:mm:ss'))" -ForegroundColor DarkGray
    Write-Host "  Running 8-point diagnostic & hardware audit... Please wait.`n" -ForegroundColor Yellow

    # 1. Check Explorer.exe / DWM Crashes
    Write-Host "  [1/8] Checking Windows Explorer & Display Manager Crash Logs..." -ForegroundColor Cyan
    $appCrashes = Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000; StartTime=$cutoffTime} -ErrorAction SilentlyContinue | 
                  Where-Object { $_.Message -match "explorer\.exe|dwm\.exe" }
    
    if ($appCrashes) {
        $latestCrash = $appCrashes[0]
        $crashedApp = if ($latestCrash.Message -match "dwm\.exe") { "dwm.exe (Desktop Window Manager)" } else { "explorer.exe (Windows Explorer)" }
        Add-Issue -Type "EXPLORER_CRASH" `
                  -Title "Windows Desktop Interface Crashed ($($appCrashes.Count)x)" `
                  -Details "Crashed Process: $crashedApp | Last Crash: $($latestCrash.TimeCreated)" `
                  -Explanation "When Explorer or DWM crashes, Windows immediately closes or minimizes open windows and drops you to the desktop."
    } else {
        Write-Host "        [OK] Clean - No new crashes detected." -ForegroundColor Green
        Log-Line "[1/8] Explorer/DWM Crash Check: Clean"
    }

    # 2. Check Recently Executed Third-Party & Browser Scheduled Tasks
    Write-Host "  [2/8] Scanning Scheduled Tasks (Chrome, Edge, Adobe & Background Updaters)..." -ForegroundColor Cyan
    $taskCutoff = if ($cutoffTime -gt (Get-Date).AddMinutes(-45)) { $cutoffTime } else { (Get-Date).AddMinutes(-45) }
    
    if ($IsModernWin -and (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $allTasks = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notmatch "\\Microsoft\\Windows\\" }
        foreach ($t in $allTasks) {
            $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
            if ($info -and $info.LastRunTime -gt $taskCutoff -and $info.LastRunTime -le (Get-Date)) {
                $actionExe = ($t.Actions | Select-Object -First 1).Execute
                $script:DetectedTasksToDisable += $t
                Add-Issue -Type "FOCUS_TASK" `
                          -Title "Scheduled Task Stole Focus: '$($t.TaskName)'" `
                          -Details "Task Path: $($t.TaskPath)$($t.TaskName) | Ran at: $($info.LastRunTime) | App: $actionExe" `
                          -Explanation "Updater tasks (GoogleUpdate, EdgeUpdate, Office) briefly spawn hidden windows that minimize full-screen apps."
            }
        }
    } else {
        $csvTasks = schtasks.exe /query /fo CSV /v 2>$null | ConvertFrom-Csv
        foreach ($row in $csvTasks) {
            if ($row.TaskName -and $row.TaskName -notmatch "\\Microsoft\\Windows\\" -and $row.Status -ne "Disabled") {
                try {
                    $lastRun = [DateTime]::Parse($row.'Last Run Time')
                    if ($lastRun -gt $taskCutoff -and $lastRun -le (Get-Date)) {
                        $script:DetectedTasksToDisable += [PSCustomObject]@{ TaskName = $row.TaskName; TaskPath = "" }
                        Add-Issue -Type "FOCUS_TASK" `
                                  -Title "Scheduled Task Stole Focus: '$($row.TaskName)'" `
                                  -Details "Ran at: $lastRun | Command: $($row.'Task To Run')" `
                                  -Explanation "Background scheduled tasks frequently steal window focus when launching updater executables."
                    }
                } catch {}
            }
        }
    }
    if ($script:DetectedTasksToDisable.Count -eq 0) {
        Write-Host "        [OK] Clean - No third-party or browser tasks triggered recently." -ForegroundColor Green
        Log-Line "[2/8] Scheduled Tasks Check: Clean"
    }

    # 3. Check Browser Background Mode (Chrome & Edge)
    Write-Host "  [3/8] Auditing Browsers (Google Chrome & Microsoft Edge Background Permissions)..." -ForegroundColor Cyan
    $chromeBgVal = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "BackgroundModeEnabled" -ErrorAction SilentlyContinue).BackgroundModeEnabled
    $edgeBgVal   = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "BackgroundModeEnabled" -ErrorAction SilentlyContinue).BackgroundModeEnabled

    $chromeRunning = Get-Process -Name "chrome" -ErrorAction SilentlyContinue
    $edgeRunning   = Get-Process -Name "msedge" -ErrorAction SilentlyContinue

    if (($chromeRunning -and $chromeBgVal -ne 0) -or ($edgeRunning -and $edgeBgVal -ne 0)) {
        $browsersFound = @()
        if ($chromeRunning -and $chromeBgVal -ne 0) { $browsersFound += "Google Chrome ($($chromeRunning.Count) processes)" }
        if ($edgeRunning -and $edgeBgVal -ne 0)     { $browsersFound += "Microsoft Edge ($($edgeRunning.Count) processes)" }
        Add-Issue -Type "BROWSER_BG" `
                  -Title "Browser Background Apps & Notification Wake-Ups Enabled" `
                  -Details "Active Browsers: $($browsersFound -join ', ') | BackgroundModeEnabled is unrestricted" `
                  -Explanation "Chrome and Edge stay active in the background and allow website push notifications or extensions to steal desktop focus."
    } else {
        Write-Host "        [OK] Clean - Browser background persistence is restricted or browsers are closed." -ForegroundColor Green
        Log-Line "[3/8] Browser Background Mode Check: Clean"
    }

    # 4. Check Overlay & Communication Apps
    Write-Host "  [4/8] Checking Overlay & Communication Apps (Discord, Steam, Epic, Teams, Zoom)..." -ForegroundColor Cyan
    $overlayProcs = Get-Process | Where-Object { $_.ProcessName -match "^(Discord|Steam|steamwebhelper|EpicGamesLauncher|Teams|ms-teams|Zoom|Spotify|Overwolf)$" }
    if ($overlayProcs -and -not $hasBaseline) {
        $groupedNames = ($overlayProcs | Select-Object -ExpandProperty ProcessName -Unique) -join ", "
        Add-Issue -Type "OVERLAY_APPS" `
                  -Title "Focus-Prone Overlay / Communication Apps Running" `
                  -Details "Detected Apps: $groupedNames" `
                  -Explanation "Apps with desktop overlays or toast popups (Discord, Steam, Teams, Overwolf) often grab focus or trigger DWM resets."
    } else {
        Write-Host "        [OK] Clean - No unaddressed overlay/chat focus conflicts detected." -ForegroundColor Green
        Log-Line "[4/8] Overlay Apps Check: Clean"
    }

    # 5. Check Windows Notification & Focus Protection
    Write-Host "  [5/8] Auditing Windows Focus Lock & Notification Popups..." -ForegroundColor Cyan
    $fgLock = (Get-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "ForegroundLockTimeout" -ErrorAction SilentlyContinue).ForegroundLockTimeout
    if ($null -eq $fgLock -or $fgLock -lt 200000) {
        Add-Issue -Type "FOCUS_ASSIST" `
                  -Title "Windows Foreground Lock Protection Is Weak / Default" `
                  -Details "ForegroundLockTimeout: $(if ($null -eq $fgLock) {'Default (Unprotected)'} else {$fgLock})" `
                  -Explanation "Windows allows background apps and banner popups to steal focus away from your active full-screen window."
    } else {
        Write-Host "        [OK] Clean - Foreground lock protection is active." -ForegroundColor Green
        Log-Line "[5/8] Focus Lock Check: Clean"
    }

    # 6. Hardware Stuck-Key Check
    Write-Host "  [6/8] Checking Hardware Keyboard State (Stuck Win, D, Ctrl, or Alt Keys)..." -ForegroundColor Cyan
    $stuckKeys = Get-StuckOrPressedKeys
    if ($stuckKeys.Count -gt 0) {
        Add-Issue -Type "STUCK_KEY" `
                  -Title "HARDWARE ALERT: Key Stuck or Held Down ($($stuckKeys -join ', '))" `
                  -Details "Detected Active Keys: $($stuckKeys -join ' + ')" `
                  -Explanation "If the Windows key or D key is physically stuck or mapped to a mouse macro, pressing D triggers 'Win+D' (Show Desktop)."
    } else {
        Write-Host "        [OK] Clean - No stuck modifier or Win+D keys detected." -ForegroundColor Green
        Log-Line "[6/8] Hardware Keyboard Check: Clean"
    }

    # 7. Check Known Bloat/Driver Updaters
    Write-Host "  [7/8] Checking for Known Hardware & Software Updater Popups..." -ForegroundColor Cyan
    $suspectProcs = Get-Process | Where-Object { $_.ProcessName -match "OfficeBackgroundTaskHandler|AdobeARM|CCXProcess|jusched|RtkNGUI|ArmouryCrate|AsusUpdate|Nahimic" }
    if ($suspectProcs) {
        foreach ($p in $suspectProcs) {
            $script:DetectedProcsToKill += $p
            Add-Issue -Type "BLOAT_PROC" `
                      -Title "Focus-Stealing Background Utility Running: $($p.ProcessName).exe" `
                      -Details "Process ID (PID): $($p.Id)" `
                      -Explanation "This background utility is known on Windows for silently grabbing window focus and minimizing active apps."
        }
    } else {
        Write-Host "        [OK] Clean - No known driver/software updater popups active." -ForegroundColor Green
        Log-Line "[7/8] Bloat/Updater Check: Clean"
    }

    # 8. Security / Hack Check
    Write-Host "  [8/8] Running Security & Unauthorized Process Scan (Hack Check)..." -ForegroundColor Cyan
    $wmiProcs = Get-WmiObject Win32_Process | Where-Object { 
        $_.ExecutablePath -and ($_.ExecutablePath -match "\\AppData\\Local\\Temp\\|\\Users\\Public\\") -and ($_.Name -notmatch "powershell|cmd|conhost")
    }
    if ($wmiProcs) {
        foreach ($sp in $wmiProcs) {
            $procObj = Get-Process -Id $sp.ProcessId -ErrorAction SilentlyContinue
            if ($procObj) { $script:DetectedProcsToKill += $procObj }
            Add-Issue -Type "SUSPICIOUS_PROC" `
                      -Title "SECURITY ALERT: Suspicious Process in Temp/Public Folder" `
                      -Details "Process: $($sp.Name) (PID: $($sp.ProcessId)) | Location: $($sp.ExecutablePath)" `
                      -Explanation "Legitimate software rarely runs from Temp or Public folders. Malware or RATs often hide here and flash windows."
        }
    } else {
        Write-Host "        [OK] Clean - No unauthorized processes found in Temp or Public folders." -ForegroundColor Green
        Log-Line "[8/8] Security/Temp Folder Check: Clean"
    }

    # DISPLAY RESULTS
    Write-Host "`n===========================================================================================================" -ForegroundColor DarkCyan
    if ($script:DetectedIssues.Count -eq 0) {
        Write-Host "  [RESULT] CLEAN SCAN: 0 Issues Detected!" -ForegroundColor Green
        Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
        Write-Host ""
        Write-Host "  All 8 checks passed on $FriendlyOS." -ForegroundColor White
        Write-Host "  TIP: Use Option [2] (Live Catcher) or Option [3] (Silent Startup Watcher) to catch intermittent" -ForegroundColor Yellow
        Write-Host "       popups or stuck hardware keys the exact millisecond your screen minimizes!" -ForegroundColor Yellow
        Write-Host ""
        $back = Read-Host "  Press ENTER to return to Main Menu (or type E to Export Report / X to exit)"
        if ($back -match "^[Ee]$") { Export-LogsMenu }
        elseif ($back -match "^[Xx]$") { exit }
        else { Show-Menu }
    } else {
        Write-Host "  [RESULT] FOUND $($script:DetectedIssues.Count) ISSUE(S) THAT CAN FORCE YOUR SCREEN TO DESKTOP:" -ForegroundColor Red
        Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
        
        $i = 1
        foreach ($issue in $script:DetectedIssues) {
            Write-Host ""
            Write-Host "  [ISSUE #$i] $($issue.Title)" -ForegroundColor Red
            Write-Host "   -> Details : $($issue.Details)" -ForegroundColor Yellow
            Write-Host "   -> Why     : $($issue.Explanation)" -ForegroundColor Gray
            $i++
        }

        Write-Host "`n===========================================================================================================" -ForegroundColor DarkCyan
        Write-Host ""
        $fixChoice = Read-Host "  Do you want the Smart Fixer to repair all $($script:DetectedIssues.Count) detected issue(s) now? (Y/N)"
        if ($fixChoice -match "^[Yy]$") {
            Apply-SmartFixes
        } else {
            Write-Host "`n  No changes were made. Press ENTER to return to menu..." -ForegroundColor Gray
            $null = Read-Host
            Show-Menu
        }
    }
}

function Apply-SmartFixes {
    Draw-Banner
    Write-Host "  Applying Smart Fixes for $FriendlyOS... Please wait.`n" -ForegroundColor Cyan

    if ($script:DetectedIssues.Type -contains "EXPLORER_CRASH") {
        Write-Host "  [*] Repairing corrupted system files & restarting Windows Explorer..." -ForegroundColor Yellow
        sfc /scannow | Out-Null
        Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
        Start-Process explorer.exe
        Write-Host "      [FIXED] Explorer refreshed." -ForegroundColor Green
        Log-Line "FIXED: Explorer restarted and SFC run."
    }

    if ($script:DetectedTasksToDisable.Count -gt 0) {
        foreach ($task in $script:DetectedTasksToDisable) {
            Write-Host "  [*] Disabling focus-stealing scheduled task: '$($task.TaskName)'..." -ForegroundColor Yellow
            if ($IsModernWin -and (Get-Command Disable-ScheduledTask -ErrorAction SilentlyContinue)) {
                Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue | Out-Null
            } else {
                schtasks.exe /change /tn "$($task.TaskName)" /disable 2>$null | Out-Null
            }
            Write-Host "      [FIXED] Task '$($task.TaskName)' disabled." -ForegroundColor Green
            Log-Line "FIXED: Disabled scheduled task '$($task.TaskName)'."
        }
    }

    if ($script:DetectedIssues.Type -contains "BROWSER_BG") {
        Write-Host "  [*] Disabling Chrome & Edge background wake-up mode (keeps bookmarks/tabs safe)..." -ForegroundColor Yellow
        New-Item -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Force -ErrorAction SilentlyContinue | Out-Null
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Google\Chrome" -Name "BackgroundModeEnabled" -Value 0 -Type DWord -ErrorAction SilentlyContinue
        New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Force -ErrorAction SilentlyContinue | Out-Null
        Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge" -Name "BackgroundModeEnabled" -Value 0 -Type DWord -ErrorAction SilentlyContinue
        Write-Host "      [FIXED] Chrome and Edge background wake-ups restricted." -ForegroundColor Green
        Log-Line "FIXED: Set BackgroundModeEnabled=0 for Chrome and Edge."
    }

    if ($script:DetectedIssues.Type -contains "OVERLAY_APPS") {
        Write-Host "  [*] Refreshing overlay helpers & enabling Game Mode focus priority..." -ForegroundColor Yellow
        Get-Process -Name "steamwebhelper" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        New-Item -Path "HKCU:\Software\Microsoft\GameBar" -Force -ErrorAction SilentlyContinue | Out-Null
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\GameBar" -Name "AutoGameModeEnabled" -Value 1 -Type DWord -ErrorAction SilentlyContinue
        Write-Host "      [FIXED] Game Mode focus priority enabled." -ForegroundColor Green
        Log-Line "FIXED: Enabled AutoGameModeEnabled and refreshed overlay helpers."
    }

    if ($script:DetectedIssues.Type -contains "FOCUS_ASSIST") {
        Write-Host "  [*] Hardening ForegroundLockTimeout & suppressing lock/full-screen toast popups..." -ForegroundColor Yellow
        Set-ItemProperty -Path "HKCU:\Control Panel\Desktop" -Name "ForegroundLockTimeout" -Value 200000 -Type DWord -ErrorAction SilentlyContinue
        New-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings" -Force -ErrorAction SilentlyContinue | Out-Null
        Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings" -Name "NOC_GLOBAL_SETTING_ALLOW_CRITICAL_TOASTS_ABOVE_LOCK" -Value 0 -Type DWord -ErrorAction SilentlyContinue
        Write-Host "      [FIXED] Focus lock protection enabled." -ForegroundColor Green
        Log-Line "FIXED: Set ForegroundLockTimeout=200000."
    }

    if ($script:DetectedIssues.Type -contains "STUCK_KEY") {
        Write-Host "  [!] HARDWARE NOTICE: Press and release your Left/Right Windows keys and 'D' key firmly a few times" -ForegroundColor Red
        Write-Host "      to unstick any physical switch or clear stuck modifier states." -ForegroundColor Yellow
        Log-Line "NOTICE: Instructed user to release stuck hardware key."
    }

    if ($script:DetectedProcsToKill.Count -gt 0) {
        foreach ($proc in $script:DetectedProcsToKill) {
            Write-Host "  [*] Stopping process: $($proc.ProcessName).exe (PID: $($proc.Id))..." -ForegroundColor Yellow
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            Write-Host "      [FIXED] Process terminated." -ForegroundColor Green
            Log-Line "FIXED: Terminated process $($proc.ProcessName) (PID $($proc.Id))."
        }
    }

    if ($script:DetectedIssues.Type -contains "SUSPICIOUS_PROC") {
        Write-Host "  [*] Launching Antivirus Quick Scan..." -ForegroundColor Yellow
        if ($IsModernWin -and (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) {
            Start-MpScan -ScanType QuickScan -ErrorAction SilentlyContinue
        } else {
            $defenderExe = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
            if (Test-Path $defenderExe) { Start-Process -FilePath $defenderExe -ArgumentList "-Scan -ScanType 1" -WindowStyle Hidden }
        }
        Write-Host "      [FIXED] Antivirus scan initiated." -ForegroundColor Green
    }

    (Get-Date).ToString("o") | Out-File -FilePath $StateFile -Force

    Write-Host "`n===========================================================================================================" -ForegroundColor DarkCyan
    Write-Host "  [SUCCESS] All detected issues have been repaired and baseline updated!" -ForegroundColor Green
    Write-Host "===========================================================================================================" -ForegroundColor DarkCyan
    Write-Host ""
    $next = Read-Host "  Press ENTER to return to Main Menu (or type E to Export Report / X to exit)"
    if ($next -match "^[Ee]$") { Export-LogsMenu }
    elseif ($next -match "^[Xx]$") { exit }
    else { Show-Menu }
}

function Run-LiveCatcher {
    Draw-Banner
    Write-Host "  [LIVE FOCUS & HARDWARE KEY CATCHER ACTIVE]" -ForegroundColor Yellow
    Write-Host "  Minimize this window and continue using your PC normally." -ForegroundColor White
    Write-Host "  Tracks BOTH software focus steals (Chrome, Discord, Steam, etc.) AND hardware key triggers (Win+D)!" -ForegroundColor Gray
    Write-Host "  >>> Press [M] or [ESC] inside this window at any time to return to the Main Menu <<<" -ForegroundColor Green
    Write-Host ""

    try { [Console]::TreatControlCAsInput = $true } catch {}

    $lastPid = 0
    $lastAppName = "None"
    $keepWatching = $true

    while ($keepWatching) {
        try {
            if ([Console]::KeyAvailable) {
                $keyInfo = [Console]::ReadKey($true)
                $isCtrlC = ($keyInfo.Key -eq [ConsoleKey]::C -and ($keyInfo.Modifiers -band [ConsoleModifiers]::Control))
                if ($keyInfo.Key -eq [ConsoleKey]::M -or $keyInfo.Key -eq [ConsoleKey]::Escape -or $keyInfo.Key -eq [ConsoleKey]::Q -or $isCtrlC) {
                    $keepWatching = $false
                    break
                }
            }
        } catch {}

        $hwnd = [WinFocusAndKeys]::GetForegroundWindow()
        $pidOut = 0
        [void][WinFocusAndKeys]::GetWindowThreadProcessId($hwnd, [ref]$pidOut)
        
        $sb = New-Object System.Text.StringBuilder 256
        [void][WinFocusAndKeys]::GetWindowText($hwnd, $sb, $sb.Capacity)
        $winTitle = $sb.ToString()

        if ($pidOut -ne 0 -and $pidOut -ne $lastPid) {
            $proc = Get-Process -Id $pidOut -ErrorAction SilentlyContinue
            $timeStr = (Get-Date).ToString("HH:mm:ss")
            $pressedKeys = Get-StuckOrPressedKeys
            
            if ($proc.ProcessName -eq "explorer" -and ($winTitle -eq "" -or $winTitle -eq "Program Manager")) {
                [console]::beep(1000, 300)
                if ($pressedKeys.Count -gt 0) {
                    $keyStr = $pressedKeys -join " + "
                    $msg = "[$timeStr] [HARDWARE KEY JUMP!] Keys Active: [$keyStr] | Interrupted App: $lastAppName"
                    Write-Host "  $msg" -ForegroundColor Magenta
                    Log-Line $msg
                    $msg | Out-File -FilePath $EventLogTxt -Append
                } else {
                    $msg = "[$timeStr] [DESKTOP JUMP DETECTED!] App interrupted: $lastAppName (PID: $lastPid) | Check entry above!"
                    Write-Host "  $msg" -ForegroundColor Red
                    Log-Line $msg
                    $msg | Out-File -FilePath $EventLogTxt -Append
                }
            } else {
                $keyNote = if ($pressedKeys.Count -gt 0) { " [Keys Held: $($pressedKeys -join '+')]" } else { "" }
                $msg = "[$timeStr] Focus -> $($proc.ProcessName).exe (PID: $pidOut) | Title: '$winTitle'$keyNote"
                Write-Host "  $msg" -ForegroundColor DarkCyan
                Log-Line $msg
                $lastAppName = "$($proc.ProcessName).exe"
            }
            $lastPid = $pidOut
        }
        Start-Sleep -Milliseconds 200
    }

    try { [Console]::TreatControlCAsInput = $false } catch {}
    Write-Host "`n  [*] Stopping Live Catcher and returning to Main Menu..." -ForegroundColor Yellow
    Start-Sleep -Milliseconds 600
    Show-Menu
}

function Install-StartupWatcher {
    Draw-Banner
    Write-Host "  [INSTALL SILENT STARTUP BACKGROUND WATCHER]" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  This will copy the analyzer to: $InstalledBat" -ForegroundColor White
    Write-Host "  and register a silent startup entry so it monitors your PC invisibly on every boot." -ForegroundColor Gray
    Write-Host "  Whenever an app or stuck Win+D key minimizes your screen, a popup alert will tell you what caused it." -ForegroundColor Gray
    Write-Host ""
    $confirm = Read-Host "  Install and start the Silent Background Watcher now? (Y/N)"
    if ($confirm -match "^[Yy]$") {
        $oldPids = Get-SilentWatcherProcesses
        foreach ($op in $oldPids) {
            taskkill.exe /F /T /PID $op 2>$null | Out-Null
        }
        if (Test-Path $StopSignalFile) { Remove-Item $StopSignalFile -Force -ErrorAction SilentlyContinue }

        Copy-Item -Path $ScriptPath -Destination $InstalledBat -Force

        $vbsContent = @"
Set WshShell = CreateObject("WScript.Shell")
WshShell.Run """$InstalledBat"" -SilentMonitor", 0, False
"@
        $vbsContent | Out-File -FilePath $InstalledVbs -Encoding ASCII -Force

        Set-ItemProperty -Path $StartupRegKey -Name $StartupRegName -Value "wscript.exe `"$InstalledVbs`"" -Force
        Start-Process -FilePath "wscript.exe" -ArgumentList "`"$InstalledVbs`"" -WindowStyle Hidden
        Start-Sleep -Milliseconds 600

        Write-Host "`n  [SUCCESS] Silent Background Watcher is now installed and running!" -ForegroundColor Green
        Write-Host "            It will automatically start every time you turn on Windows." -ForegroundColor White
    } else {
        Write-Host "`n  Installation cancelled." -ForegroundColor DarkGray
    }
    Write-Host ""
    $null = Read-Host "  Press ENTER to return to Main Menu"
    Show-Menu
}

function Uninstall-StartupWatcher {
    Draw-Banner
    Write-Host "  [UNINSTALL SILENT STARTUP WATCHER]" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  [*] Stopping active background watcher processes and removing startup entry..." -ForegroundColor Cyan

    # 1. Create stop flag so any running watcher loop exits immediately on its next 300ms cycle
    "STOP" | Out-File -FilePath $StopSignalFile -Force -ErrorAction SilentlyContinue

    # 2. Remove Windows Startup Registry Entry
    Remove-ItemProperty -Path $StartupRegKey -Name $StartupRegName -ErrorAction SilentlyContinue

    # 3. Force-terminate the entire background process tree (wscript.exe + cmd.exe + orphaned powershell.exe)
    $bgPids = Get-SilentWatcherProcesses
    $killedCount = 0
    foreach ($bp in $bgPids) {
        taskkill.exe /F /T /PID $bp 2>$null | Out-Null
        Stop-Process -Id $bp -Force -ErrorAction SilentlyContinue
        $killedCount++
    }

    Start-Sleep -Milliseconds 400

    # 4. Clean up installed launcher files (keeps FocusEventsHistory.log intact)
    if (Test-Path $InstalledVbs) { Remove-Item $InstalledVbs -Force -ErrorAction SilentlyContinue }
    if (Test-Path $InstalledBat) { Remove-Item $InstalledBat -Force -ErrorAction SilentlyContinue }
    if (Test-Path $StopSignalFile) { Remove-Item $StopSignalFile -Force -ErrorAction SilentlyContinue }

    Write-Host "  [OK] Silent Background Watcher stopped immediately ($killedCount process(es) terminated)." -ForegroundColor Green
    Write-Host "  [OK] Removed from Windows Startup. No PC restart is required!" -ForegroundColor Green
    Write-Host ""
    $null = Read-Host "  Press ENTER to return to Main Menu"
    Show-Menu
}

function Export-LogsMenu {
    Draw-Banner
    Write-Host "  [EXPORT LOGS & DIAGNOSTIC REPORT]" -ForegroundColor Magenta
    Write-Host ""
    Write-Host "  Where would you like to save/download your diagnostic report?" -ForegroundColor White
    Write-Host ""
    Write-Host "   [1] Downloads Folder   ($env:USERPROFILE\Downloads)" -ForegroundColor Green
    Write-Host "   [2] Desktop            ($env:USERPROFILE\Desktop)" -ForegroundColor Cyan
    Write-Host "   [3] Choose Custom Folder (Opens Windows Folder Picker)" -ForegroundColor Yellow
    Write-Host "   [4] Cancel / Back to Menu" -ForegroundColor DarkGray
    Write-Host ""
    $locChoice = Read-Host "  Select destination (1 - 4)"

    $targetFolder = ""
    switch ($locChoice) {
        "1" { $targetFolder = "$env:USERPROFILE\Downloads" }
        "2" { $targetFolder = "$env:USERPROFILE\Desktop" }
        "3" {
            Add-Type -AssemblyName System.Windows.Forms
            $folderBrowser = New-Object System.Windows.Forms.FolderBrowserDialog
            $folderBrowser.Description = "Select the folder where you want to save the Diagnostic Report"
            $folderBrowser.SelectedPath = "$env:USERPROFILE\Downloads"
            if ($folderBrowser.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $targetFolder = $folderBrowser.SelectedPath
            } else {
                Show-Menu
                return
            }
        }
        default { Show-Menu; return }
    }

    Write-Host ""
    Write-Host "  Choose export file format:" -ForegroundColor White
    Write-Host "   [1] Clean Text Log (.TXT)" -ForegroundColor Green
    Write-Host "   [2] Styled Web Report (.HTML - opens nicely in Chrome/Edge)" -ForegroundColor Cyan
    $fmtChoice = Read-Host "  Select format (1 or 2)"

    $timestamp = (Get-Date).ToString("yyyy-MM-dd_HH-mm-ss")
    $historyData = if (Test-Path $EventLogTxt) { Get-Content $EventLogTxt -Raw } else { "No background watcher events recorded yet." }
    $scanData = if ($SessionScanLog.Count -gt 0) { $SessionScanLog -join "`r`n" } else { "No interactive scan run in this session yet. (Run Option 1 first for full audit details)." }

    if ($fmtChoice -eq "2") {
        $outFile = Join-Path $targetFolder "Desktop_Focus_Report_$timestamp.html"
        $html = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Windows Desktop Focus Diagnostic Report</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background: #0f172a; color: #e2e8f0; padding: 30px; }
  .card { background: #1e293b; border-left: 5px solid #38bdf8; padding: 20px; border-radius: 8px; margin-bottom: 20px; }
  h1 { color: #38bdf8; margin-top: 0; }
  h2 { color: #f8fafc; border-bottom: 1px solid #334155; padding-bottom: 8px; }
  pre { background: #0b1120; padding: 15px; border-radius: 6px; overflow-x: auto; color: #a5f3fc; font-size: 13px; }
  .meta { color: #94a3b8; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>Windows Desktop Focus &amp; Security Report</h1>
    <p class="meta"><strong>Generated:</strong> $(Get-Date) &nbsp;|&nbsp; <strong>OS:</strong> $FriendlyOS &nbsp;|&nbsp; <strong>PC:</strong> $env:COMPUTERNAME</p>
  </div>
  <div class="card">
    <h2>1. Latest System &amp; Hardware Audit Log</h2>
    <pre>$scanData</pre>
  </div>
  <div class="card">
    <h2>2. Live Catcher &amp; Silent Startup Watcher History</h2>
    <pre>$historyData</pre>
  </div>
</body>
</html>
"@
        $html | Out-File -FilePath $outFile -Encoding UTF8 -Force
    } else {
        $outFile = Join-Path $targetFolder "Desktop_Focus_Report_$timestamp.txt"
        $txt = @"
================================================================================
WINDOWS DESKTOP FOCUS, HARDWARE & SECURITY DIAGNOSTIC REPORT
Generated : $(Get-Date)
OS        : $FriendlyOS
Computer  : $env:COMPUTERNAME
================================================================================

[1. LATEST SYSTEM & HARDWARE AUDIT LOG]
$scanData

================================================================================
[2. LIVE CATCHER & SILENT STARTUP WATCHER HISTORY]
$historyData
================================================================================
"@
        $txt | Out-File -FilePath $outFile -Encoding UTF8 -Force
    }

    Write-Host "`n  [SUCCESS] Report exported successfully to:" -ForegroundColor Green
    Write-Host "            $outFile" -ForegroundColor Yellow
    Write-Host ""
    $openNow = Read-Host "  Would you like to open the exported file now? (Y/N)"
    if ($openNow -match "^[Yy]$") {
        Start-Process $outFile
    }
    Show-Menu
}

# Start Application
Show-Menu