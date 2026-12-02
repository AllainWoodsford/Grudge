# Grudge

A watchdog for a Windows 10 or 11 PC. It looks for a remote-control tool, a hidden desktop, or something going through your files, and, once armed, contains it. It only ever acts on the PC it is installed on.

> **Read this before touching anything Grudge guards**
>
> - **The decoy files are tripwires. Do not open them to "check" them.** Opening one in any program raises a red flag, and in Enforce mode Grudge suspends that program. Decoys made as Canarytokens also email their owner.
> - **Reading these docs is safe.** `README.md` and `RUNSHEETS.md` are not decoys.
> - **An alert is real until you have shown it is not.** Do the two-minute check in `RUNSHEETS.md` section 1 before you undo anything or allow a program.
> - **Tell any helper (a person or an AI) working in your Documents folder that decoys exist.** Grudge > Status lists how many there are; `C:\ProgramData\Grudge\decoys.json` and the settings file list where.

## Files

| Path | What |
|---|---|
| `src\` | Source code and `build.cmd` (builds with the C# compiler that ships with Windows) |
| `tests\Harness.cs` | Checks that run against a build without administrator rights |
| `build\Grudge.exe` | What `build.cmd` produces: the whole program in one file. Not kept in the repository. Copy it to another PC and double-click it to install there. |
| `Sign-Build.ps1` | Optional: signs a build with a certificate that exists only on your PC |
| `New-GrudgeLogo.ps1`, `grudge.png`, `grudge.ico` | The icon and the script that draws it |
| `C:\Program Files\Grudge\` | Installed copy and `grudge-config.json`. Administrators only. |
| `C:\ProgramData\Grudge\` (or the folder chosen in setup) | `grudge-log.txt`, `alerts.jsonl`, `actions.jsonl`, `decoys.json`, `evidence\` |

Grudge is not a replacement for antivirus. It is an extra layer for when that fails, meant to limit what an intruder who has reached a personal PC over the internet (for example through a Trojan) can do.

## Building on a new PC

Nothing to download: the C# compiler that ships with Windows (.NET Framework 4) is enough. The source targets that compiler's C# 5, so no string interpolation, `?.` or `out var`.

1. Clone the repository.
2. Run `src\build.cmd`. It writes `build\Grudge.exe`.
3. Optional: from an administrator PowerShell, `.\Sign-Build.ps1 -Path .\build\Grudge.exe`. The signature is trusted on that PC only and gives antivirus no reputation to go on.
4. Run `build\Grudge.exe` to open setup. Leave it in Log only for a few days before arming it (see `RUNSHEETS.md` section 10).

To run the checks (no administrator rights; they use a scratch folder), from PowerShell in the repository folder:

```
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$b = "$PWD\build"
& $csc /nologo /target:exe "/out:$b\grudge-harness.exe" "/r:$b\Grudge.exe" /r:System.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:Microsoft.CSharp.dll .\tests\Harness.cs
& "$b\grudge-harness.exe" "$b\harness-data"
Remove-Item "$b\grudge-harness.exe", "$b\harness-data" -Recurse -Force
```

The harness must sit beside the build it references. It does not cover the windows, the setup pages or the add-on's experimental auto mode.

## Using it

- **Tray icon (the eye, near the clock):** double-click to open Grudge. Right-click for Settings or Exit.
- **Start menu > Grudge:** the same window.
- **Needs attention:** open alerts, most severe first. Mark as dealt with, or undo what Grudge did for that one alert.
- **History:** every alert. Select several and choose "Prepare incident report" to save a Markdown report.
- **Contained now:** every program suspended, firewall block, disabled service and switched-off adapter still in force, with undo per alert or for everything.
- **Status and log:** mode, whether the watcher is running, the vengeance meter, and buttons for Settings, Rotate decoys and the drill.

Setup can be run again at any time (Settings and setup). It shows the current settings and changes only what you change.

## What it watches

| Flag | Level | Meaning |
|---|---|---|
| `canary-read` | Red | A program not on the safe list opened a decoy file or looked inside a decoy folder. Noticed within a couple of seconds. |
| `hidden-desktop` | Red | A desktop you cannot see exists in your session |
| `remote-tool` | Red | A known remote-control program is running |
| `watched-log` | Red | A watched log file (for example RemoteWatch's) gained a line containing ALERT |
| `decoy-on-removable` | Red, local | A decoy was copied onto a USB drive. Never counts towards the network kill switch. |
| `tamper` | Red | Locked mode only: part of Grudge was stopped, removed or changed without the passphrase |
| new service, startup entry, scheduled task, Defender exclusion; Defender switched off; unknown service using the internet | Amber | Alert only, never acts |

## What it does about a red flag

| Mode | Action |
|---|---|
| Log only | Alert window, notification and log entry saying what it would do |
| Enforce | Saves evidence, suspends the program, blocks it in the firewall, disables its service or startup entry |

Windows' own programs and signed everyday apps (browsers, VS Code, Claude Code, Steam, Word, Excel, Adobe Reader) are suspended but never firewall-blocked. Nothing is ever deleted.

**Kill switch** (Enforce only) fires on two different red flags within 10 minutes, when the vengeance meter reaches its threshold, or on tampering in locked mode. What it switches off is chosen in setup: Wi-Fi and Ethernet, a full firewall lockdown (block all traffic in and out), and optionally the Bluetooth service. An experimental last resort can shut the PC down at a higher vengeance score (off by default; `shutdown /a` within 60 seconds cancels it).

A decoy being opened always suspends that program immediately; the vengeance meter only decides the broader response.

**Vengeance meter:** amber adds 10 points, red 40, tampering 100; points fade after 30 minutes. Three red flags in half an hour reach the default threshold of 100 even if they are all the same kind.

## Options (all in setup)

- **Decoys:** random names and contents per install; planted in the folders you pick; optional rotation every N days; optional Canarytokens by entering an email address.
- **Eject a USB drive** when a decoy lands on it.
- **Watched logs** and the bundled RemoteWatch.
- **Email ping:** a Canarytokens web-bug address touched on every alert.
- **Locked mode ("Unkillable Demon King"):** a Windows service (the guardian) restarts the watcher, re-creates its scheduled task and restores its settings if they are changed without the passphrase, and fires the kill switch when it detects tampering. Changing settings, stopping the watcher and uninstalling all need the passphrase.
  - **You name the guardian.** Its display name and description (as shown in services.msc and Task Manager) are your own words — plain text, emoji or a random label, set and rotated from setup. Grudge records the name in its settings and log, and the add-on reports it, so you can always find it. It refuses names that impersonate Windows or a vendor, and whatever you call it, uninstall finds and removes it by its program path.
- **AI assistant add-on (MCP), off by default.** Four choices in setup: Off; Read-only (an assistant can review alerts, logs, evidence and status, and build incident reports for a set of alerts or a date range, but change nothing); Experimental write (adds request-tools that each need you to approve a prompt on screen); Experimental auto (an assistant may act on alerts without asking: mark them dealt with, undo one it can show is a false alarm, contain a program, isolate the PC, rotate decoys, run the drill). Register with `claude mcp add grudge -- "C:\Program Files\Grudge\Grudge.exe" --mcp`. Designed for people who scope their AI's access down: read-only is the safe default, and no mode can change settings, add ignore rules, end a lockdown, switch Grudge off or uninstall it.
  - **Auto mode is a trade.** Switching it on (with the passphrase, in locked mode) is the one confirmation. After that, any program running under your account could use the same door to release a contained program. Auto mode never releases tampering, remote-control, command-shell, hidden-desktop, unsigned-program or Defender-exclusion alerts, never acts during a lockdown, logs everything, and raises an amber alert whenever it relaxes something. It has not been tested on a real case.
- **Defender exclusion:** an opt-in box (off by default) that tells Microsoft Defender not to scan Grudge's own admin-only program folder, in case your antivirus flags the unsigned program.

## Limits

- It does not stop malware being installed. It shortens what happens afterwards.
- Malware with full system rights that knows how Grudge works can still stop it; locked mode makes that slower and noisier, not impossible.
- Windows records no network address for a file being opened, so alerts name the program, not an IP.
- It must be installed by, and runs for, an administrator account, while that person is signed in.
- The program is unsigned. Windows SmartScreen may warn on another PC, and Smart App Control (if on) will block it.
- Not yet tested on a real case: the kill switch, USB eject, Bluetooth off, locked mode, decoy rotation and Canarytoken creation. The drill button tests suspend, firewall block and undo.
