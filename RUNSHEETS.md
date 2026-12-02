# Grudge runsheets

What to do when Grudge does something. These files are stored on this PC, so they still open when the network is off.

> **Warning: do not skip section 1.**
> Every runsheet below that ends in "undo" or "allow" assumes you have already decided the alert was a false alarm. Undo reverses *all* of Grudge's containment at once, and an allow-list entry is permanent. If an intruder is the cause, both hand them back what Grudge took away.
>
> **Do not open the decoy files** while investigating. That raises another red flag, and two different red flags inside 10 minutes trip the network kill switch.

## Updated for the compiled version

Grudge is now a program with a window, so most steps below are buttons. Open it from the eye icon near the clock or Start menu > Grudge. Where a runsheet shows an old command, use this instead:

| Old command | Now |
|---|---|
| `-Status` | Grudge > Status and log |
| `-Undo` | Grudge > Contained now > Undo everything, or undo one alert from Needs attention. Command: `& 'C:\Program Files\Grudge\Grudge.exe' --undo` |
| `-SetMode LogOnly` / `Enforce` | Grudge > Status and log > Settings and setup, first page |
| `-Drill` | Grudge > Status and log > Run the drill. With the kill switch: `& 'C:\Program Files\Grudge\Grudge.exe' --drill --killswitch` |
| `-ApplyAudit` | Not needed. Add decoys through setup; the watcher re-applies the rules hourly. |
| `Install-Grudge.ps1` / `-Remove` | Run `Grudge.exe` (setup) / Settings > Remove Grudge, or Windows Settings > Apps |
| Editing `grudge-config.json` in Notepad | Still works when locked mode is off. In locked mode, change settings through setup; a hand edit is reversed and raises a tamper alert. |

The safe list in section 5 is on the third page of setup ("Programs allowed to open decoys"). Decoys now have random names, so the file names in section 3 are examples; `C:\ProgramData\Grudge\decoys.json` lists the real ones.

Shorthand used in the older commands below:

```
$g = 'C:\Program Files\Grudge\Grudge.ps1'   # superseded, see the table above
```

| # | Situation |
|---|---|
| 1 | [An alert appeared: is it real?](#1-an-alert-appeared-is-it-real) |
| 2 | [It is real](#2-it-is-real) |
| 3 | [Grudge suspended Claude Code and I want it back](#3-grudge-suspended-claude-code-and-i-want-it-back) |
| 4 | [Grudge suspended or blocked Steam, a browser or another app I use](#4-grudge-suspended-or-blocked-steam-a-browser-or-another-app-i-use) |
| 5 | [Allow something safely](#5-allow-something-safely) |
| 6 | [The kill switch fired and the network is off](#6-the-kill-switch-fired-and-the-network-is-off) |
| 7 | [Amber notifications](#7-amber-notifications) |
| 8 | [Is Grudge running? Start, pause, stop](#8-is-grudge-running-start-pause-stop) |
| 9 | [Undo did not work: reverse things by hand](#9-undo-did-not-work-reverse-things-by-hand) |
| 10 | [Housekeeping: new decoys, new software, arming](#10-housekeeping-new-decoys-new-software-arming) |

---

## 1. An alert appeared: is it real?

Two minutes, before anything else. The alert window stays on top until you close it; closing it changes nothing.

1. **Read the alert.** It names the flag, the program's full path, who signed it, what launched it, and its connections.
2. **Ask "was that me, just now?"**
   - `canary-read`: did you, Claude, a backup tool or a new antivirus just open a decoy or the decoy folder?
   - `remote-tool`: did you install a remote-support tool on purpose?
   - `hidden-desktop`: did you just use a password manager's "secure desktop" or a tool that makes virtual desktops?
3. **Check the program.**
   - Path under `AppData`, `Temp`, `ProgramData`, `Downloads` or `Users\Public` and you do not recognise it: treat as real.
   - "Signed by" is blank, or a company unrelated to the program's name: treat as real.
   - "Launched by" is something you did not start: treat as real.
4. **Check the connections line.** An address you have seen in an earlier break-in, or one in a country you have no dealings with: real.
5. **Still unsure?** It is real until shown otherwise. Go to section 2. Being offline for an hour costs little.

Only if step 2 gave a clear "yes, that was me" and step 3 found nothing odd is it a false alarm.

More detail is in `C:\ProgramData\Grudge\evidence\` (newest file) and `C:\ProgramData\Grudge\grudge-log.txt`.

## 2. It is real

1. **Do not press Undo.** Leave the program suspended; it is evidence and it is harmless while frozen.
2. **Cut the network yourself** if the kill switch has not: unplug the Ethernet cable and turn Wi-Fi off.
3. **Photograph the alert window** with your phone.
4. **Do not type passwords on this PC.** From your phone: change the email password first, then banking, GitHub, Steam, and sign out other sessions.
5. **Keep the evidence:** copy `C:\ProgramData\Grudge\evidence\` and `grudge-log.txt` to a USB stick.
6. **In LogOnly mode nothing was contained.** End the program in Task Manager (Details tab > right-click > End process tree) after the photo.
7. **Plan the reset.** After a real break-in, "Reset this PC > Remove everything" is the only way to trust the PC again. Back up your data first (documents and source, no installers).

## 3. Grudge suspended Claude Code and I want it back

This happens when Claude (or a command it ran) opened a decoy file or looked inside the decoy folder. The window freezes mid-task.

**Confirm it was Claude:** the alert says `canary-read` and the program is one of `claude.exe`, `bash.exe` (under `C:\Program Files\Git\`), `powershell.exe` or `Code.exe`, launched by `claude.exe` or VS Code, at a moment you had Claude working.

**Bring it back, option A (only Claude, leaves everything else contained):**

1. Task Manager > Details tab > find the frozen program (status "Suspended") > End task.
2. Start Claude Code again. `claude --continue` resumes the last conversation.
3. If the frozen program was Git's `bash.exe`, it is also blocked in the firewall, because it is not on the shared-apps list. Remove just that block from an admin PowerShell:
   ```
   Get-NetFirewallRule -Group Grudge | Where-Object DisplayName -like '*bash.exe*' | Remove-NetFirewallRule
   ```

**Option B (reverses everything Grudge has done):** press "Undo everything" on the alert window, or

```
powershell -ExecutionPolicy Bypass -File $g -Undo
```

Use B only when Claude was the *only* thing Grudge acted on. `-Status` shows how many actions are waiting.

**Stop it happening again:**

- Tell Claude at the start of a session: "Grudge has planted decoy files in my folders; they are tripwires, do not open them". With the AI add-on switched on, the assistant can list them itself (`grudge_decoy_locations`).
- Do not add `claude.exe`, `bash.exe` or `powershell.exe` to `SafeReaders`. They are exactly what an intruder would use to read your files.
- For a long session in Documents, switch to LogOnly first and back afterwards (section 8).

## 4. Grudge suspended or blocked Steam, a browser or another app I use

Steam cloud saves, Google Drive uploads and normal browsing do not touch the decoys, so this should be rare. If it happens, work out *why* first (section 1): an app you trust opening a decoy by itself is strange.

**Apps on the shared list** (`steam.exe`, `steamwebhelper.exe`, `chrome.exe`, `msedge.exe`, `brave.exe`, `firefox.exe`, `Code.exe`, `claude.exe`, Word, Excel, Adobe Reader) are only ever suspended, never firewall-blocked:

1. Task Manager > Details > End task on the suspended one.
2. Start the app again. Nothing else needs undoing.

**Any other app** is suspended *and* blocked in the firewall, and its service or startup entry may be disabled:

1. Run `-Undo` (or the Undo button). This reverses all three.
2. If you want Grudge to treat it gently in future, add it as a shared app (section 5).

**If the alert was amber, not red,** nothing was blocked. An amber notification about Steam ("system-level program using the internet") is only a heads-up; add its folder to `AllowedSystemNetPaths` to silence it (section 5).

## 5. Allow something safely

The settings file is `C:\Program Files\Grudge\grudge-config.json`. Grudge re-reads it every 30 seconds; no restart needed.

**Pick the narrowest list that fixes the problem:**

| List | Effect of adding an entry | Use for |
|---|---|---|
| `SharedApps` (file name) | Still suspended on a red flag, but never firewall-blocked and its startup entry is left alone. Only counts if the file's signature is valid. | An app you use daily that Grudge blocked |
| `AllowedSystemNetPaths` (path) | No amber notification when it uses the internet as a service | Updaters and helper services of software you installed |
| `AllowRemoteTools` (pattern) | That remote-control tool is ignored | A remote-support tool you chose to install |
| `AllowedDesktops` (exact name) | That desktop name is not a red flag | A tool you use that makes its own desktop |
| `SafeReaders` (path) | **Allowed to open the decoys with no alert at all** | Backup or antivirus software only. Avoid if at all possible. |
| `SafeListers` (path) | May *list* a decoy folder with no alert, if its signature is valid. Opening a decoy file is still a red flag. | Windows shell programs that look inside folders to draw a menu. The Start menu host is there by default. |
| "Ignore alerts like this" (button) | That one alert, about that one signed program at that path, is logged (`SUPPR`) but not shown or acted on. Adding needs the passphrase in locked mode; removing (Grudge > Ignored alerts) never does. | A harmless, signed program that keeps raising the same alert. Not offered for tampering, remote-control tools, command shells or unsigned programs. |

**Before adding anything, verify the program:**

```
Get-AuthenticodeSignature 'C:\full\path\to\program.exe' | Format-List Status, SignerCertificate
```

`Status` must be `Valid` and the signer must be the company you expect. Or right-click the file > "Check this download".

**Rules:**

- Use the **full path**, not a bare name, in the path lists. `C:\Program Files\Vendor\App\*` is fine.
- **Never** allow a folder that programs can write to without admin rights: anything under `C:\Users\`, `C:\ProgramData\`, `Temp` or `Downloads`. Malware copies itself there.
- **Never** add `powershell.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `bash.exe` or `python.exe` to `SafeReaders`.
- One entry at a time, and note in a comment to yourself *why* (the log line that prompted it).

**How to edit:**

1. Start menu > type `notepad` > right-click > Run as administrator > open the settings file.
2. Add the entry. It is JSON: every `\` in a path is written `\\`, entries are in double quotes, separated by commas, no comma after the last one.
   ```
   "SharedApps": [ "chrome.exe", "steam.exe", "MyGameTool.exe" ],
   ```
3. Save, then check the file is still valid:
   ```
   Get-Content 'C:\Program Files\Grudge\grudge-config.json' -Raw | ConvertFrom-Json | Out-Null; 'settings file is valid'
   ```
   An error instead of that message means a typo. Grudge keeps using the last good settings while it is running and logs a `WARN`, but it will not start after a restart until the file is fixed.
4. `-Status` a minute later should show no new `WARN` lines.

To start over with the original settings, re-run the installer with `-ResetConfig` (this also sets the mode back to LogOnly).

## 6. The kill switch fired and the network is off

The alert window says "THE NETWORK HAS BEEN SWITCHED OFF" and lists two different red flags. Wi-Fi and Ethernet are disabled, not broken.

1. **Stay offline while you check.** Do section 1 for *each* of the flags listed. Being offline is the safe state.
2. **Real, or not sure:** go to section 2. Leave the network off. Use your phone on mobile data for anything urgent.
3. **Both were false alarms** (for example Claude opened a decoy while you were testing a remote tool):
   - Press **"End lockdown and reconnect"**. It is on the alert window, on Grudge > Contained now, and on the right-click menu of the Grudge icon near the clock. If the Start menu is frozen, press Win+R and run `"C:\Program Files\Grudge\Grudge.exe" --endlockdown`.
   - It asks for the passphrase in locked mode (a yes/no otherwise), then switches the adapters, Bluetooth and the firewall back, releases every suspended program, removes Grudge's own firewall blocks, clears the lockdown timer and resets the vengeance meter. Grudge then shows alerts without acting for three minutes, so it cannot re-contain what it just released.
   - Defender exclusions Grudge removed stay removed. The result window lists them; add one back in Windows Security only if you want it.
   - Then fix the cause (sections 3 to 5) so it does not repeat. For a harmless program that keeps tripping the same alert, use "Ignore alerts like this" (section 5).
4. **Anything it could not put back** is listed in the result window as STILL IN FORCE and stays under Contained now. Press it again. If it still fails, use section 9.
5. **Do not press "Restore defaults" in Windows Firewall.** It deletes every custom rule you have, not only Grudge's. Grudge's kill switch only changes the default policy and adds rules named "Grudge block ...". If you did reset it, your rules as they stood just before the kill switch are saved in `C:\ProgramData\Grudge\firewall-before-killswitch.wfw`; bring them back from an admin PowerShell with:
   ```
   netsh advfirewall import "C:\ProgramData\Grudge\firewall-before-killswitch.wfw"
   ```
   That file is from the most recent kill switch only.

Email alerts cannot reach you while the network is off; the on-screen window and the log are the record.

## 7. Amber notifications

Amber never changes anything. Each one appears once and is written to the log.

| Notification | Normal when | Worry when |
|---|---|---|
| new service installed | You just installed or updated software, or a scanner like Emsisoft loaded its driver | You installed nothing in the last few minutes |
| new startup entry / new scheduled task | Same; browsers add updater tasks | The path is under `AppData`, `Temp` or `Public`, or the name imitates Windows ("Windows Security", "Updater") |
| new Defender exclusion | You added it yourself | **Any other time.** Malware often adds one for all of `C:\Users` so that it is not scanned. Remove it: Windows Security > Virus & threat protection > Manage settings > Exclusions |
| Defender real-time protection is OFF | You turned it off briefly | You did not. Turn it back on and treat as section 2 if it will not stay on |
| system-level program using the internet | It belongs to software you installed | Unknown path or unsigned |

When an amber worries you: do not approve anything, look the program up with the signature check in section 5, and if it fails that check go to section 2.

## 8. Is Grudge running? Start, pause, stop

```
powershell -ExecutionPolicy Bypass -File $g -Status
```

- **"RUNNING"** with a heartbeat under a minute old: fine.
- **"NOT RUNNING (stale)"**: wait 5 minutes (the task relaunches it), or start it from an admin PowerShell: `Start-ScheduledTask -TaskName Grudge`. If it will not stay up, check the settings file is valid (section 5 step 3) and read the end of `grudge-log.txt`.

**Pause the enforcement, keep the alerts** (for a session where you expect false alarms):

```
powershell -ExecutionPolicy Bypass -File $g -SetMode LogOnly
...
powershell -ExecutionPolicy Bypass -File $g -SetMode Enforce
```

**Stop it completely** (admin PowerShell):

```
Disable-ScheduledTask -TaskName Grudge; Stop-ScheduledTask -TaskName Grudge
Enable-ScheduledTask  -TaskName Grudge; Start-ScheduledTask -TaskName Grudge     # to bring it back
```

**Uninstall:** `Install-Grudge.ps1 -Remove`. It undoes outstanding actions first and keeps the logs.

A watchdog you have paused is one an intruder does not have to beat. Set a reminder to turn it back on.

## 9. Undo did not work: reverse things by hand

Try "End lockdown and reconnect" first (section 6): it also works from `C:\ProgramData\Grudge\killswitch.json`, a separate record of what the kill switch switched off, so it can put the network back even when the action list is incomplete. An alert that was closed with something still switched off can be brought back with Grudge > History > "Move back to Needs attention".

`C:\ProgramData\Grudge\actions.jsonl` lists every change still in force, one per line. In an admin PowerShell:

| What Grudge did | Reverse it by hand |
|---|---|
| Suspended a program | Task Manager > Details > End task, then start the program again |
| Firewall block | `Get-NetFirewallRule -Group Grudge \| Remove-NetFirewallRule` (all rules are named "Grudge block ...") |
| Disabled a service | `Set-Service -Name <name> -StartupType Automatic` (or `Manual`; the journal line records which it was) |
| Removed a startup entry | The journal line holds the key, name and value: `Set-ItemProperty -Path '<Key>' -Name '<Name>' -Value '<Value>'` |
| Disabled a scheduled task | `Enable-ScheduledTask -TaskName '<name>' -TaskPath '<path>'` |
| Disabled network adapters | `Get-NetAdapter -Physical \| Enable-NetAdapter -Confirm:$false` |
| Bluetooth switched off | `Set-Service bthserv -StartupType Manual; Start-Service bthserv` |
| Firewall blocking everything | `netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound` (not "Restore defaults": see section 6) |

When everything is back, rename `actions.jsonl` to `actions-done.jsonl` so Grudge does not count those actions as waiting.

## 10. Housekeeping: new decoys, new software, arming

**Add a decoy file or folder:** add its full path to `CanaryFiles` or `CanaryFolders` in the settings file (section 5), then run `-ApplyAudit`. Without that step Windows does not log opens of the new file.

**Before installing software while armed:** expect amber notifications for its service, startup entry and updater task. That is Grudge working. Nothing is blocked.

**A remote-support tool you want to use:** add its program name to `AllowRemoteTools` as a pattern, for example `"^(remoting_host)$"`. `RemoteWatch` has its own separate allow line at the top of `C:\Program Files\RemoteWatch\RemoteWatch.ps1` and will otherwise kill it at next sign-in.

**Arming for the first time:**

1. Leave it in LogOnly for several days of normal use.
2. Read the log: `Select-String -Path C:\ProgramData\Grudge\grudge-log.txt -Pattern 'RED|AMBER'`.
3. Every `RED` line in that period was either a false alarm to fix (sections 3 to 5) or something to investigate (section 1). Do not arm with unexplained reds.
4. Run `-Drill`, then `-Drill -IncludeKillSwitch`, and confirm every line says PASS.
5. `-SetMode Enforce`.

**After a Windows reset:** reinstall with `Install-Grudge.ps1`. The decoy files come back through OneDrive, but their audit rules do not; the installer re-applies them.
