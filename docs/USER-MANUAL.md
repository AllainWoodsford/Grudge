# Grudge user manual

How Grudge works, what each feature does, and what to do when it raises an alert.

- New here? Read [1](#1-what-grudge-is), [2](#2-installing-and-first-run) and [7](#7-triage-what-to-do-when-an-alert-appears).
- An alert is on screen right now? Go to [7](#7-triage-what-to-do-when-an-alert-appears).
- For what Grudge does and does not protect against, see the [threat matrix](THREAT-MATRIX.md).

> **Two rules before anything else**
>
> 1. **Do not open the decoy files to "check" them.** They are tripwires. Opening one raises a red flag and, when Grudge is armed, suspends the program you opened it with.
> 2. **An alert is real until you have shown it is not.** Being offline for an hour costs little. Releasing an intruder costs a lot.

## Contents

1. [What Grudge is](#1-what-grudge-is)
2. [Installing and first run](#2-installing-and-first-run)
3. [What it watches](#3-what-it-watches)
4. [What it does about a red flag](#4-what-it-does-about-a-red-flag)
5. [Decoys](#5-decoys)
6. [The windows](#6-the-windows)
7. [Triage: what to do when an alert appears](#7-triage-what-to-do-when-an-alert-appears)
8. [Allowing something safely](#8-allowing-something-safely)
9. [Locked mode](#9-locked-mode)
10. [Notifications](#10-notifications)
11. [The AI assistant add-on](#11-the-ai-assistant-add-on)
12. [Housekeeping](#12-housekeeping)
13. [Commands](#13-commands)
14. [Files Grudge keeps](#14-files-grudge-keeps)

---

## 1. What Grudge is

Grudge is a watchdog for one Windows 10 or 11 PC. It assumes that one day something gets past your antivirus, and it tries to shorten what happens next: it notices an intruder going through your files or controlling the PC remotely, freezes the program involved, and can cut the PC off from the network.

It is **not** an antivirus and does not replace one. It does not scan files for known malware and it does not stop malware being installed. Keep Microsoft Defender (or your own antivirus) on.

It only ever acts on the PC it is installed on. It never deletes anything: programs are suspended, blocked or switched off, and every action can be undone.

## 2. Installing and first run

1. Build `Grudge.exe` (see the [README](../README.md#building)) or copy a build from another PC.
2. Double-click it. Windows asks for administrator rights, then setup opens.
3. Work through the setup pages (below). The defaults are sensible; the two things to choose yourself are where the decoys go and whether to use locked mode.
4. Leave the box "Test it after installing" ticked. Setup then trips one decoy on purpose and runs the containment drill on a harmless dummy program, and tells you whether both worked.
5. **Stay in Log only for several days.** In Log only, Grudge raises the same alerts and records what it *would* have done, but changes nothing. Read the alerts, fix the false alarms ([section 8](#8-allowing-something-safely)), and only then switch to Enforce.

Setup can be run again at any time (Grudge > Status and log > Settings and setup). It shows the current settings and changes only what you change.

### The setup pages

| Page | What you decide |
|---|---|
| How strict should it be? | Log only or Enforce. The kill switch and what it switches off. The vengeance threshold. Lockdown. Locked mode and its passphrase. |
| Decoy files | Which folders get decoys, which file types, whether to make a decoy folder, rotation, and an optional email address for Canarytoken decoys. |
| Logs and helpers | Other log files to watch, the bundled RemoteWatch, programs allowed to open decoys, the AI assistant add-on, and the Defender exclusion for Grudge's own folder. |
| New programs and command shells | The download check, the program-start check, the watch on AI and developer tools, and the (experimental) command-shell watch. |
| Notifications | Where alerts are sent besides the screen. |
| Extras | Alert sounds, the upload watch, the language watch. |
| Locked preferences | In locked mode: how often the passphrase is asked for, and which actions need it. |

### Modes

| Mode | What happens on a red flag |
|---|---|
| **Log only** | Alert window, notification, log entry and evidence file. Nothing is changed. |
| **Enforce** ("armed") | All of that, and Grudge contains the program ([section 4](#4-what-it-does-about-a-red-flag)). |

Two temporary states sit on top of Enforce. In both, Grudge still watches and alerts but does not act:

- **Sleeping**: you asked for it from the tray icon, for 5 or 15 minutes. It needs the passphrase in locked mode, raises an amber alert, cannot be started during a lockdown, and ends by itself or at a restart.
- **Holding back**: for one to three minutes after you press Undo or End lockdown, so Grudge cannot immediately re-contain what you just released.

## 3. What it watches

**Red flags** mean "this looks like an intruder". **Amber alerts** mean "this changed; was it you?" and never change anything.

### Red flags

| Flag | Raised when | On by default |
|---|---|---|
| `canary-read` | A program that is not on the safe list opened a decoy file or looked inside a decoy folder. Noticed within a couple of seconds. | Yes |
| `decoy-on-removable` | A decoy was copied onto a USB drive. Grudge can eject the drive to stop a bulk copy part-way. This flag is "local": it never counts towards the kill switch. | Yes |
| `remote-tool` | A remote-control program is running (recognised by name, or by the vendor in the file's details). | Yes |
| `hidden-desktop` | A desktop you cannot see exists in your session. Some remote-access malware works on one so you do not see it. | Yes |
| `defender-exclusion` | Microsoft Defender was told to stop scanning a risky area, such as a whole drive, your user folders, or every `.exe`. Grudge removes the exclusion. | Yes |
| `defender-off` | Defender's real-time protection was switched off while Grudge was already dealing with a red flag. | Yes |
| `bad-download` | A newly arrived `.exe` or `.msi` is not what it claims to be (signature, size, origin, or its SHA-256 compared with winget's). | Yes |
| `flagged-download-run` | A download Grudge had marked "do not run" was started. | Yes |
| `new-program-run` | An unsigned program that only just appeared (60 minutes by default), or one with a broken signature, was started from AppData, Temp, Public, Downloads or Desktop. | Yes |
| `upload-spike` | An unusual amount of data left the PC (5,000 MB in 10 minutes by default). | Yes |
| `watched-log` | A log file you asked Grudge to watch gained a line containing ALERT. | If you add a log |
| `suspicious-shell` | A command shell (cmd, PowerShell, a script host) was started in a way malware uses: a known malicious command pattern, or started by a browser or document, over the network, or by an unsigned program in a user folder. | No (experimental) |
| `shell-burst` | Many command shells were opened in a short time. | No (experimental) |
| `language-change` | A language you did not list appeared on your account. | No |
| `tamper` | Locked mode only: part of Grudge was stopped, removed or changed without the passphrase. | With locked mode |
| `dismissal-pattern` | Several red flags (3 in 10 minutes by default) were dismissed or undone one after another. If someone else is doing it, this cuts them off. | Yes |
| `assistant-contain` | An AI assistant, in the experimental auto mode, asked Grudge to contain a program. Local: never counts towards the kill switch. | Only in auto mode |

### Amber alerts

| Alert | Usually fine when | Worry when |
|---|---|---|
| new service installed | You just installed or updated software | You installed nothing |
| new startup entry, new scheduled task | Same; browsers add updater tasks | The path is under AppData, Temp or Public, or the name imitates Windows |
| new Defender exclusion | You added it | Any other time |
| Defender real-time protection was turned OFF | You turned it off briefly | You did not |
| system-level program using the internet | It belongs to software you installed | Unknown path or unsigned |
| unsigned program started from a user folder | It is your own build or a tool you chose | You do not recognise it |
| download needs a closer look | The installer is from a small publisher | You were not expecting a download |
| a flagged download was started | Never | Always |
| a lot of data is leaving this PC | A backup or a large upload you started | Nothing of yours is uploading |
| restore points look tampered with | You cleaned up disk space | You did not |
| a high-risk command was run by an AI or developer tool | You asked your assistant or IDE to do it | You did not |
| AI add-on activity, AI add-on acted by itself | You are working with an assistant on Grudge | You are not |
| Grudge is sleeping | You put it to sleep | You did not |
| a request to hold Grudge back was ignored | Never | Always: something with administrator rights tried to make Grudge stand down without the passphrase |
| the disk is nearly full | - | Free some space; Grudge needs room for its log |
| notification problem | - | An alert could not be delivered. Fix the address in setup. |

### What it deliberately leaves alone

- **Programs on the safe-reader list** may open decoys without an alert: by default Defender, Explorer, the Windows search indexer and OneDrive.
- **The Start menu** and **Windows' nightly maintenance** (`taskhostw.exe` started by the Task Scheduler) may *list* a decoy folder. Opening a decoy file is still a red flag.
- **Developer tools and terminals** (Claude Code, VS Code, Windows Terminal, Git and similar) may start command shells without a shell flag. High-risk commands they run raise an amber alert instead.
- **A browser starting the registered helper of one of its own extensions** is not a shell flag.

## 4. What it does about a red flag

### Containment (Enforce only)

For each program named in the alert, Grudge:

1. **Saves evidence**: path, SHA-256, signer, what launched it, its connections.
2. **Suspends it.** The program is frozen, not closed. Protected Windows processes are never suspended.
3. **Blocks it in the firewall**, in and out.
4. **Disables its service, startup entry or scheduled task**, if it has one.

Steps 3 and 4 are skipped for Windows' own programs and for signed everyday apps on the shared-apps list (browsers, VS Code, Claude Code, Steam, Word, Excel, Adobe Reader). Those are only ever suspended.

Every step is written to an action list, which is what Undo works from.

### The vengeance meter

Each alert adds points: amber 10, red 40, tampering 100, and 40 more when a program that was released with Undo in the last 15 minutes does it again. Points fade after 30 minutes. The meter decides the broader response; a decoy being opened always suspends that program straight away, whatever the meter says.

### The kill switch

Fires (Enforce only) when any of these is true:

- two different kinds of red flag within 10 minutes (both numbers are settings),
- the vengeance meter reaches its threshold (100 by default),
- tampering in locked mode, or a dismissal pattern.

What it does is chosen in setup: switch off Wi-Fi and Ethernet, set the firewall to block all traffic in and out, and stop the Bluetooth service. It also blocks the incoming ports used for remote access (SSH, Telnet, Remote Desktop, VNC, Windows Remote Management), saves a snapshot of everything running, and saves your firewall rules as they stood.

### Lockdown

At the vengeance threshold, or on tampering, Grudge can also start a lockdown (15 minutes by default): untrusted command shells, newly started unsigned programs and remote-control tools are suspended as they start. Nothing is closed.

### Last resort (experimental, off by default)

At a higher vengeance score Grudge can shut the PC down with a 60-second warning. `shutdown /a` (Win+R) cancels it.

### Getting back

| Button | What it reverses | Passphrase (locked mode) |
|---|---|---|
| **Undo this alert** | What Grudge did for that one alert. The released program is on probation for 15 minutes. | By your locked preferences (red: yes by default) |
| **Undo everything** | Every action still in force | Yes by default |
| **End lockdown and reconnect** | The kill switch and lockdown: adapters, Bluetooth, firewall, every suspended program, Grudge's own firewall blocks, the lockdown timer and the vengeance meter | Always |

Defender exclusions that Grudge removed stay removed. Add one back in Windows Security only if you want it.

## 5. Decoys

Decoys are files and folders with tempting names (bank logins, card numbers, wallet recovery phrases) planted in the folders you pick. Nothing legitimate has a reason to open them, so anything that does is suspect.

- **Random per install.** Names and contents are generated, so one PC's decoys do not give away another's.
- **Made to look lived-in.** New decoys get dates 1 to 11 months old, and their contents are kept out of the Windows search index.
- **Rotation.** Optionally replaced with new names and contents every N days, or on demand (Status and log > Rotate decoys now).
- **Canarytokens (optional).** Enter an email address in setup and some decoys are created as Canarytokens, which also email you if they are opened on another computer after being copied.
- **Decoy folders** raise a flag when anything looks inside them.

Where they are: Grudge > Status and log shows the count; `decoys.json` in the data folder and the settings file list the paths. **Tell any helper working in your folders, a person or an AI, that they exist.**

## 6. The windows

### Tray icon (the eye, near the clock)

Double-click opens Grudge. Right-click gives:

- **ISOLATE THIS PC NOW**: your own emergency button. Cuts the network without waiting for a flag. No passphrase needed to isolate; reconnecting needs it in locked mode.
- **End lockdown and reconnect**: always here, because the Start menu or the alert window may themselves be frozen when you need it.
- Open Grudge, Settings and setup, Sleep, Mute alert sounds, Exit.

### The red-flag window

Appears on top of everything when a red flag is raised, and stays until you close it. Closing it changes nothing. It names the flag, the program's full path, who signed it, what launched it, its connections, and each step Grudge took. Buttons: Undo this alert, Ignore alerts like this, Open Grudge, Close, and End lockdown when the kill switch has fired.

### The Grudge window

| Tab | What it is for |
|---|---|
| **Triage** | What to do now, in order, then each stopped program with a suggestion: "End it" or "Review". Grudge never suggests letting one run again; that is your decision, with Undo. Buttons to end a suspended program, show its file, and turn Defender back on. |
| **Needs attention** | Open alerts, most severe first. Mark as dealt with, undo what Grudge did for one alert, ignore alerts like it, open the evidence folder. |
| **History** | Every alert. Select several and prepare an incident report as a Markdown file. Move a closed alert back to Needs attention. |
| **Contained now** | Every suspended program, firewall block, disabled service and switched-off adapter still in force. Undo per alert or for everything, and End lockdown. |
| **Ignored alerts** | Your ignore rules, and a button to stop ignoring one. |
| **Status and log** | Mode, whether the watcher is running, the vengeance meter, the kill-switch settings, the last lines of the log. Buttons for setup, rotating decoys and the drill. |

## 7. Triage: what to do when an alert appears

### Step 1. Is it real? (two minutes)

1. **Read the alert.** It names the flag, the program's full path, who signed it, what launched it and its connections.
2. **Ask "was that me, just now?"**
   - `canary-read`: did you, an assistant, a backup tool or a new antivirus just open a decoy or its folder?
   - `remote-tool`: did you install a remote-support tool on purpose?
   - `hidden-desktop`: did you just use a password manager's "secure desktop" or a virtual-desktop tool?
   - `new-program-run`, `bad-download`: did you just download or build that program yourself?
3. **Check the program.**
   - Its path is under AppData, Temp, ProgramData, Downloads or Users\Public and you do not recognise it: treat as real.
   - "Signed by" is blank, or names a company unrelated to the program: treat as real.
   - "Launched by" is something you did not start: treat as real.
4. **Check the connections line.** An address you do not recognise, on a program that has no business being online: treat as real.
5. **Still unsure?** It is real. Go to step 2b.

Only a clear "yes, that was me" at step 2 *and* nothing odd at step 3 makes it a false alarm.

### Step 2a. It was a false alarm

1. Press **Undo this alert** (not Undo everything, unless this was the only alert).
2. If the same harmless thing will happen again, fix the cause: see [section 8](#8-allowing-something-safely).
3. Do not dismiss several red flags in a row to tidy up. Three in ten minutes is itself a red flag and fires the kill switch.

### Step 2b. It is real, or you are not sure

1. **Do not press Undo.** Leave the program suspended. It is evidence, and it is harmless while frozen.
2. **Cut the network** if the kill switch has not: the tray menu's ISOLATE THIS PC NOW, or unplug the cable and turn Wi-Fi off.
3. **Do not type passwords on this PC.** From your phone on mobile data, change your email password first, then banking, then everything else, and sign out other sessions.
4. **Check Defender is on** (Triage tab > Turn Defender back on).
5. **Do not restart yet.** A restart lets anything that set itself to start with Windows run again, and frozen programs come back unfrozen. If you must stop everything, shut down and leave the PC off.
6. **Photograph the alert window** and copy the evidence folder and the log to a USB stick.
7. Work through the **Triage** tab row by row.
8. **Plan a Windows reset.** After a real break-in, "Reset this PC > Remove everything" is the only way to trust the PC again. Back up your data first: documents and source, no installers.

### The kill switch fired and the network is off

The network is switched off, not broken. Being offline is the safe state.

1. Do step 1 for *each* red flag listed.
2. Any of them real or uncertain: step 2b. Leave the network off.
3. All false alarms: press **End lockdown and reconnect**. If the Start menu is frozen, press Win+R and run `"C:\Program Files\Grudge\Grudge.exe" --endlockdown`.
4. Anything it could not put back is listed as STILL IN FORCE and stays under Contained now. Press it again.
5. Do not press "Restore defaults" in Windows Firewall: it deletes every custom rule you have, not only Grudge's. Your rules as they stood just before the kill switch are saved in `firewall-before-killswitch.wfw` in the data folder.

### Grudge suspended a program I use

- **A browser, Steam, Office, VS Code or Claude Code** (the shared apps) is only ever suspended. End it in Task Manager and start it again, or press Undo this alert.
- **Anything else** is also blocked in the firewall and may have its startup entry disabled. Use Undo this alert, which reverses all three.
- Then work out *why* it happened. An app you trust opening a decoy by itself is strange.

## 8. Allowing something safely

Pick the narrowest thing that fixes the problem.

| What | Effect | Use for |
|---|---|---|
| **Ignore alerts like this** (button) | That one alert, about that one signed program at that path, is logged but no longer shown or acted on. Remove it under Ignored alerts. | A harmless, signed program that keeps raising the same alert |
| **Shared apps** | Still suspended on a red flag, but never firewall-blocked. Only counts when the file's signature is valid. | An app you use daily |
| **Programs allowed to open decoys** (safe readers) | May open decoys with no alert at all | Backup or antivirus software only. Avoid if you can. |
| **Safe listers** | May list a decoy folder, not open a decoy file, if signed | Windows shell programs that look inside folders |
| **Never check these** (setup, page 4) | One exact file, by fingerprint, is exempt from the download and program-start checks | Your own builds |
| **Allowed remote tools** | That remote-control tool is ignored | A remote-support tool you chose to install |

Rules:

- Use full paths, not bare names.
- Never allow a folder that programs can write to without administrator rights: anything under `C:\Users\`, `C:\ProgramData\`, Temp or Downloads. Malware copies itself there.
- Never add `powershell.exe`, `cmd.exe`, script hosts, `bash.exe` or `python.exe` to the safe readers. They are exactly what an intruder would use.
- Ignore rules are **never offered** for tampering, remote-control tools, command-shell flags, hidden desktops, or unsigned and downloaded programs.

## 9. Locked mode

Locked mode is for the case where the intruder knows Grudge is there and tries to switch it off.

- **A passphrase** (at least 8 characters) is set in setup. Changing settings, stopping the watcher, putting it to sleep, ending a lockdown and uninstalling all need it. Opening the Grudge window needs it too, even just to look.
- **The guardian**, a Windows service, restarts the watcher if it is stopped, re-creates its scheduled task, and restores the settings if they are changed without the passphrase.
- **Tampering fires the kill switch straight away.**
- **You name the guardian.** Its display name and description in `services.msc` are your own words. Grudge records the name, and refuses names that impersonate Windows or a vendor.
- **Data-folder protection** (on by default): the guardian keeps protected copies of the decoy list, the alert list, the baseline and the ignore-rule record, puts them back if they are deleted or cut down, and raises a tamper alert.

### Locked preferences

After you have opened the Grudge window with the passphrase, these decide how often it is asked for again:

| Setting | Default |
|---|---|
| Ask again before a protected action when the passphrase was last entered more than N minutes ago | On, 5 minutes |
| Close the Grudge window when it has not been used for N minutes | On, 5 minutes |
| Red flags: Mark as dealt with / Undo / Ignore need the passphrase | All three |
| Amber alerts: the same three | None |

Ending a lockdown and adding an ignore rule always need the passphrase, whatever these say.

**Keep the passphrase somewhere that is not this PC.** Setup, uninstall and End lockdown all need it.

## 10. Notifications

Besides the on-screen window, Grudge can send alerts to Slack, Microsoft Teams, Discord, a generic webhook, a syslog server, or a Canarytoken web address (which emails you).

- Each destination chooses red flags only or everything, and full detail or a summary.
- Addresses can be given as references (`env:NAME`, `cred:Name` for Windows Credential Manager, `cmd:command`) so the secret is not stored in the settings.
- Details can be protected with a shared key or encrypted to a certificate. If an alert cannot be protected, a destination can be sent a short notice with no details.
- "Remove anything that looks like a password, token or key" scrubs alerts before they are sent (best effort).
- Alerts can also be written to the Windows Event Log (Application log, source "Grudge": 1002 red, 1001 amber, 1003 problems with Grudge, 2001 calls made by the AI add-on).
- A master switch turns sending off without losing the list.

Notifications are sent *before* the kill switch cuts the network. Once the network is off, the screen and the log are the record.

## 11. The AI assistant add-on

Grudge includes a Model Context Protocol (MCP) server so an AI assistant can help you read alerts and manage the watchdog. It is **off by default** and runs without administrator rights.

Register it, for example with Claude Code:

```
claude mcp add grudge -- "C:\Program Files\Grudge\Grudge.exe" --mcp
```

### Modes (setup, "Logs and helpers" page)

| Mode | The assistant can |
|---|---|
| **Off** | Nothing. |
| **Read-only** | Read status, alerts, the log, evidence, what is contained, settings (with secrets removed) and the decoy locations; run a self-check; build an incident report. |
| **Experimental: ask you to approve changes** | All of that, and *ask* to mark an alert dealt with, undo one alert, rotate decoys or run the drill. Each request opens a confirmation on your screen (and the passphrase prompt where your locked preferences say so). It can also save an incident report to `Documents\Grudge reports`. |
| **Experimental auto** | All of that, and act **without asking**: mark alerts dealt with or reopen them, undo one alert it can show is a false alarm, contain a program, end a program Grudge has suspended, isolate the PC, rotate decoys, run the drill. |

No mode lets an assistant change settings, add ignore rules, end a lockdown, put Grudge to sleep, stop it or remove it.

### Incident reports

Ask the assistant for a report of a set of alerts or of a period, for example "summarise last week's events as an incident report". It reads the alerts, writes a plain-English summary, and Grudge builds a Markdown report with the summary, a table of alerts and their outcomes, the internet addresses involved and the full detail. Nothing is sent anywhere; you review it and decide who gets it.

### Auto mode: read this before switching it on

Switching auto mode on in setup is the one confirmation. In locked mode, setup has already asked for your passphrase.

Limits that always apply:

- It **never releases** tampering, remote-control, command-shell, hidden-desktop, unsigned-program, downloaded-program or Defender-exclusion alerts. Those stay yours.
- It releases nothing during a lockdown or after the kill switch has fired.
- Undoing an alert needs a stated reason, which is logged and shown to you.
- Anything that relaxes Grudge (releasing a program, closing a red flag) raises an amber alert saying what was done and why.
- Closing several red flags in a row still trips the dismissal-pattern flag.
- At most 20 actions in ten minutes.
- A program it contains is recorded as an `assistant-contain` red flag, shown on screen, and undone like any other.

**The risk you accept:** any program running under your Windows account can start the add-on and talk to it, exactly as an assistant does. In auto mode such a program could release a contained program without a prompt. Use auto mode while you are working with an assistant, and switch back to read-only afterwards.

### Other safeguards

- Every call an assistant makes is recorded in the Windows Event Log and Grudge's log.
- Bursts of calls, repeated requests for something you declined, and a request to release containment soon after a red flag raise amber alerts.
- Text returned to an assistant is scrubbed of anything that looks like a password or token.
- An assistant can ask to see a notification address only if you have turned on two separate "keys" in setup, and even then you approve each request on screen.

## 12. Housekeeping

- **Drill**: Status and log > Run the drill. Suspends, firewall-blocks and releases a harmless dummy program. Run it after installing and after Windows updates.
- **Rotate decoys**: Status and log > Rotate decoys now, or automatically every N days.
- **Old data**: Grudge can delete its own old logs, evidence and closed alerts after N days (minimum 2).
- **Installing software while armed**: expect amber alerts for its service, startup entry and updater task. That is Grudge working. Nothing is blocked.
- **Updating Grudge**: run the new `Grudge.exe`. Setup freezes the running copy, replaces it and re-runs the tests.
- **If your antivirus blocks Grudge**: it suspends programs and changes the firewall, which is also what some malware does. Setup has an opt-in box to exclude Grudge's own administrators-only program folder from Defender. Do not "Allow" a generic detection in Defender's history: that allows the whole detection, not just Grudge.
- **Uninstalling**: Settings and setup > Remove Grudge, or Windows Settings > Apps. It needs the passphrase in locked mode. Logs, evidence and the decoy files are kept.

## 13. Commands

Everything has a button; these exist for when the windows cannot be reached. Apart from `--mcp`, they ask Windows for administrator rights when they need them.

| Command | Does |
|---|---|
| `Grudge.exe` or `--setup` | Opens setup |
| `--console` | Opens the Grudge window |
| `--mcp` | Runs the AI add-on server (started by the assistant's client, not by you) |
| `--isolate` | Cuts the PC off from the network |
| `--endlockdown` | Ends a kill switch or lockdown and reconnects |
| `--undo [alert id]` | Undoes one alert, or everything |
| `--resolve <alert id>` | Marks an alert as dealt with |
| `--reopen <alert id> ...` | Moves closed alerts back to Needs attention |
| `--suppress <alert id>` / `--unsuppress <rule id>` | Adds or removes an ignore rule |
| `--endprogram <pid>` | Ends a program Grudge has suspended |
| `--recoverdefender` | Tries to turn Defender's protection back on |
| `--rotate` | Rotates the decoys |
| `--drill [--killswitch]` | Runs the drill, optionally including the kill switch |
| `--uninstall` | Removes Grudge |

## 14. Files Grudge keeps

| Where | What |
|---|---|
| `C:\Program Files\Grudge\` | The program and `grudge-config.json` (settings). Administrators only. |
| `C:\ProgramData\Grudge\` (or the folder chosen in setup) | Everything below. Readable by you, writable by administrators. |
| `grudge-log.txt` | The log |
| `alerts.jsonl` | Every alert |
| `actions.jsonl` | Every containment action still in force (what Undo works from) |
| `killswitch.json` | A separate record of what the kill switch switched off |
| `decoys.json` | Where the decoys are |
| `evidence\` | One file per red flag, plus snapshots of what was running |
| `firewall-before-killswitch.wfw` | Your firewall rules as they stood before the most recent kill switch |

Older, step-by-step runsheets, including how to reverse each kind of action by hand if Undo fails, are in [`RUNSHEETS.md`](../RUNSHEETS.md). Parts of that file still describe the earlier script version of Grudge; its first table maps the old commands to the current buttons.
