# Universal Windows Desktop Focus, Hardware & Security Analyzer (`v4.3`)

![Release](https://img.shields.io/badge/Release-v4.3%20Universal-2563eb?style=for-the-badge)
![Platform](https://img.shields.io/badge/Windows-7%20%7C%208%20%7C%2010%20%7C%2011-0078D6?style=for-the-badge&logo=windows)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(.bat)-10b981?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-neutral?style=for-the-badge)

A zero-dependency polyglot Batch + PowerShell diagnostic CLI designed to detect, catch in real time, and resolve unexpected **jumps to the Windows Desktop**—whether caused by focus-stealing background updaters, Chrome/Edge background wake-ups, Explorer/DWM crashes, unauthorized Temp executables, or stuck `Win + D` hardware keys.

---

## Key Features

- **8-Point Focus & Security Audit:** Scans Windows Event Logs, non-Windows scheduled tasks, browser background permissions, overlay/chat utilities, Focus Lock registry keys, stuck keyboard modifiers, known bloatware updaters, and suspicious `Temp`/`Public` executables.
- **Live Focus & Hardware Key Catcher:** Monitors `GetForegroundWindow` and `GetAsyncKeyState` every 200ms to pinpoint the exact `.exe` or stuck `Win` / `D` / `Ctrl` / `Alt` key that minimized your active window. Press `M` or `ESC` at any time to return safely to the menu without closing `cmd.exe`.
- **Silent Startup Background Watcher:** Installs a zero-flash VBScript wrapper in Windows Startup that monitors invisibly on boot (`<1%` CPU) and displays a system tray balloon + modal alert the instant an app or stuck shortcut drops you to the desktop.
- **Custom `.TXT` & `.HTML` Report Exporter:** Saves scan results and incident logs to your `Downloads` folder, `Desktop`, or any custom directory selected via the Windows Folder Picker.
- **Universal OS Support:** Runs natively on **Windows 7, 8, 8.1, 10, and 11** with automatic UAC elevation (`S-1-5-32-544`) and legacy fallbacks (`schtasks.exe`, WMI, `MpCmdRun.exe`).

---

## Quick Start

1. **Download:** Grab `Desktop_Focus_Diagnostics_v4.3.bat` from the [Releases](../../releases) page.
2. **Launch:** Double-click `Desktop_Focus_Diagnostics_v4.3.bat` and approve the Windows Administrator (UAC) prompt.
3. **Scan & Repair:** Choose **`[1] Full Smart System Scan & Fixer`** to inspect any detected issues (highlighted in red with plain-English explanations) and type `Y` to apply non-destructive fixes.
4. **Catch Intermittent Drops:** If Option `[1]` reports `0 Issues Detected`, run **`[2] Live Focus & Hardware Catcher`** while gaming/browsing or install **`[3] Silent Startup Watcher`**.

---

## 8-Point Audit & Repair Matrix

| Check | Target / API / Registry Key | Smart Fix Action |
| :--- | :--- | :--- |
| **[1/8] Desktop Interface Crashes** | Event ID `1000` (`explorer.exe` / `dwm.exe`) | Runs `sfc /scannow` and cleanly restarts `explorer.exe`. |
| **[2/8] Focus-Stealing Tasks** | Non-Windows Scheduled Tasks (Last 45 mins) | Disables the exact third-party or browser updater task (`GoogleUpdate`, `EdgeUpdate`, Office) that fired. |
| **[3/8] Browser Background Mode** | `HKLM\SOFTWARE\Policies\Google\Chrome` & `Microsoft\Edge` | Sets `BackgroundModeEnabled = 0` so closed browsers cannot run hidden wake-up processes. |
| **[4/8] Overlay & Chat Apps** | `Discord`, `Steam`, `Epic`, `Teams`, `Zoom`, `Overwolf` | Refreshes stuck overlay helpers and sets `AutoGameModeEnabled = 1`. |
| **[5/8] Focus Lock & Toasts** | `HKCU\Control Panel\Desktop\ForegroundLockTimeout` | Locks `ForegroundLockTimeout = 200000` and suppresses lock/full-screen toast interruptions. |
| **[6/8] Hardware Keys** | `user32.dll!GetAsyncKeyState` (`LWin`, `RWin`, `D`, `Ctrl`, `Alt`) | Alerts you immediately if a physical modifier or `Win + D` macro key is stuck down. |
| **[7/8] Bloat & Driver Updaters** | `AdobeARM`, `CCXProcess`, `jusched`, `ArmouryCrate`, `Nahimic` | Terminates known focus-stealing background updater utilities cleanly. |
| **[8/8] Temp/Public Hack Check** | `Win32_Process` in `\AppData\Local\Temp\` or `\Users\Public\` | Stops unauthorized Temp/Public executables and initiates a Windows Defender Quick Scan. |

---

## Storage & Registry Paths

- **Application Directory:** `%LocalAppData%\WinFocusAnalyzer`
- **Scan Baseline Timestamp:** `%LocalAppData%\WinFocusAnalyzer\LastFixBaseline.txt`
- **Incident History Log:** `%LocalAppData%\WinFocusAnalyzer\FocusEventsHistory.log`
- **Silent Startup Entry:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WinDesktopFocusSilentGuard`

---

## License

Distributed under the **MIT License**. See `LICENSE` for more information.
