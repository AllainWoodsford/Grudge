# Grudge threat matrix

What Grudge is built to catch, what it does about it, and what it does not cover. Read the last two sections before relying on it.

**The scenario it is designed for:** a home or personal Windows PC. Something gets past the antivirus, typically a Trojan the owner was tricked into running, and gives a remote person control of the PC over the internet. Grudge does not try to stop that first step. It tries to notice the intruder quickly and limit what they can do next.

**How to read the tables**

| Column | Meaning |
|---|---|
| Detects | Grudge raises an alert. Red means it acts (when armed); amber means it only tells you. |
| Responds | What Grudge does by itself in Enforce mode. In Log only it does nothing but record. |
| Gaps | What the same intruder can do to avoid it. |
| ATT&CK | The closest MITRE ATT&CK technique. This is a loose mapping to help comparison, not a claim of full coverage of that technique. |

Coverage ratings: **Strong** = a direct, fast signal that is hard to avoid by accident. **Partial** = caught in common cases, with known ways round. **None** = not covered.

## 1. Coverage by what the intruder does

### Getting in and getting started

| Intruder action | Detects | Responds | Coverage | Gaps | ATT&CK |
|---|---|---|---|---|---|
| Tricks you into downloading a fake installer | Red `bad-download` when the file's signature, size, origin or winget SHA-256 does not fit what it claims to be; amber "download needs a closer look" otherwise | Marks it "do not run"; suspends it if started | Partial | A validly signed installer for a product winget does not know can pass. Only watched folders (Downloads, Desktop by default) are checked. | T1204.002 User Execution: Malicious File |
| Runs a freshly dropped unsigned program from AppData, Temp, Public, Downloads or Desktop | Red `new-program-run` (new or broken signature); amber for an older unsigned one | Suspends it | Partial | Signed malware. Programs dropped elsewhere. DLLs loaded into a legitimate program. | T1204.002 |
| Types commands into a shell, or launches one from a document, a browser or remotely | Red `suspicious-shell`, `shell-burst` | Suspends the shell (if you allowed it to) | Partial, **off by default** | Experimental. Shells started by developer tools and terminals are trusted and only raise amber for high-risk commands. | T1059 Command and Scripting Interpreter |

### Staying in

| Intruder action | Detects | Responds | Coverage | Gaps | ATT&CK |
|---|---|---|---|---|---|
| Installs a service | Amber "new service installed" | None (alert only) | Partial | You have to read the alert and judge it. | T1543.003 Windows Service |
| Adds a startup entry or scheduled task | Amber "new startup entry", "new scheduled task" | None for the new entry. A *contained* program's own startup entry, service or task is disabled. | Partial | Other persistence methods (WMI subscriptions, COM hijacks, DLL search order, browser extensions) are not watched. | T1547.001 Registry Run Keys, T1053.005 Scheduled Task |

### Hiding and switching defences off

| Intruder action | Detects | Responds | Coverage | Gaps | ATT&CK |
|---|---|---|---|---|---|
| Tells Defender to stop scanning your user folders, a whole drive or every `.exe` | Red `defender-exclusion`; amber for narrower exclusions | Removes the risky exclusion | Strong (Microsoft Defender only) | Other antivirus products are not watched. | T1562.001 Impair Defenses: Disable or Modify Tools |
| Switches Defender's real-time protection off | Amber; red `defender-off` if it happens during an incident | Tries to turn it back on | Partial | Tamper protection in Windows is the real control here; Grudge only notices and retries. | T1562.001 |
| Works on a desktop you cannot see | Red `hidden-desktop` | Suspends programs with windows on it | Partial | Checked at each poll (every 15 to 30 seconds), so a brief one can be missed. | T1564.003 Hidden Window (closest) |
| Stops, removes or reconfigures Grudge | Red `tamper` (locked mode) | Guardian restores it; kill switch fires at once | Partial | See "An intruder who targets Grudge" below. | T1562.001 |
| Dismisses Grudge's red flags to cover their tracks | Red `dismissal-pattern` | Kill switch | Strong | An intruder who dismisses slowly (under the limit) is not caught by this alone. | T1562.001 |
| Deletes restore points | Amber "restore points look tampered with" | None | Partial | Alert only. | T1490 Inhibit System Recovery |

### Controlling the PC

| Intruder action | Detects | Responds | Coverage | Gaps | ATT&CK |
|---|---|---|---|---|---|
| Runs a remote-control tool (commercial remote-support software used as a backdoor) | Red `remote-tool`, by program name or vendor details | Suspends it, firewall-blocks it, disables its service. The bundled RemoteWatch also ends such tools at startup, sign-in and unlock. | Strong for known tools | A custom or renamed tool with its file details stripped. A tool you have allow-listed. | T1219 Remote Access Software |
| Runs an unknown service that talks to the internet | Amber "system-level program using the internet" | None | Partial | Alert only. Programs running as you (not as a service) are not covered by this check. | T1071 Application Layer Protocol (closest) |
| Connects in over Remote Desktop, SSH, VNC or WinRM | Not detected as such | The kill switch blocks those incoming ports | Partial | Only once the kill switch has fired for another reason. | T1021 Remote Services |

### Looking for and taking your data

| Intruder action | Detects | Responds | Coverage | Gaps | ATT&CK |
|---|---|---|---|---|---|
| Browses your folders and opens files that look valuable | Red `canary-read`, within a couple of seconds | Suspends the program at once; firewall-blocks it | **Strong: this is Grudge's main tripwire** | An intruder who opens only real files and never touches a decoy. A program on the safe-reader list. Listing a folder's *names* by the Start menu or Windows maintenance is allowed. | T1005 Data from Local System, T1083 File and Directory Discovery |
| Copies your files to a USB drive | Red `decoy-on-removable` when a decoy is among them | Ejects the drive (optional) | Partial | Only if a decoy is in the copy. Someone at the keyboard can re-insert the drive. | T1052.001 Exfiltration over USB |
| Uploads a large amount of data | Amber at 1,000 MB, red `upload-spike` at 5,000 MB in 10 minutes (defaults) | Counts towards the kill switch | Partial | Slow or small uploads. Your documents and passwords are far smaller than the thresholds. It measures the whole PC, not one program. | T1041 Exfiltration Over C2 Channel |
| Opens a copied decoy later, on their own computer | Canarytoken decoys email you | None (it is already off your PC) | Partial | Only if you set up Canarytokens, and only tells you after the fact. | - |

### Whatever they are doing, once Grudge is suspicious

| Situation | Response | Coverage |
|---|---|---|
| Two different red flags close together, or the vengeance meter reaches its threshold | Kill switch: network adapters off, firewall blocks everything, Bluetooth off (each optional). A remote intruder loses the connection. | Strong against a *remote* intruder, by design |
| The same, with lockdown on | New command shells, newly started unsigned programs and remote-control tools are suspended as they start | Partial |
| You see something wrong yourself | ISOLATE THIS PC NOW on the tray menu | Strong |

## 2. What Grudge does not cover

These are not gaps in a feature. They are outside what Grudge does at all.

| Not covered | Why it matters | What does cover it |
|---|---|---|
| **Stopping malware being installed or run in the first place** | Grudge is a second layer. By the time it acts, the malware has already run. | Antivirus, Smart App Control, installing only from sources you trust |
| **Known-malware detection** | Grudge has no signatures and does not scan files for malware. | Antivirus |
| **Keyloggers and screen capture** | Passwords typed during a break-in are stolen without touching a decoy. | Antivirus; changing passwords from another device afterwards |
| **Theft of saved browser passwords, session cookies and tokens** | These live in known locations that no decoy guards, and are small enough to leave unnoticed. | A password manager with its own lock; signing out sessions and revoking tokens after an incident |
| **Ransomware and file encryption or deletion** | A program that encrypts files will trip a decoy only if it reaches one, and by then others are already encrypted. | Offline or versioned backups |
| **Kernel-level malware, rootkits and firmware implants** | They sit below anything Grudge can see or suspend. | Secure Boot, a clean reinstall |
| **Exploits of Windows or of your programs** | No exploit detection. | Updates |
| **Attacks that never run a program on the PC** (phishing for a password, a stolen account, a compromised router) | Nothing happens on the PC for Grudge to see. | Two-factor sign-in, router updates |
| **Attacks on other devices** | It only ever acts on the PC it is installed on. | - |
| **Someone at the keyboard signed in as you** | They are, to Windows, you. Only the decoys and the passphrase stand in the way. | A screen lock, disk encryption |
| **When nobody is signed in** | The watcher runs for an administrator account while that person is signed in. | - |
| **Cleaning up after a break-in** | Grudge contains; it does not remove malware or prove the PC is clean. | Resetting Windows |

## 3. An intruder who targets Grudge

Grudge runs on the PC it is protecting, so anyone with enough rights on that PC can fight it.

| What they have | What they can do | What Grudge does about it |
|---|---|---|
| **Your account, without administrator rights** | Read the log, the alert list and the list of decoy paths, which tells them what to avoid. Run the AI add-on. | The settings and program folder are writable by administrators only. The add-on is off by default and read-only unless you choose otherwise. |
| **Your account, with the add-on in experimental auto mode** | Use the add-on to release a contained program or close an alert without a prompt. | Auto mode never releases tampering, remote-tool, shell, hidden-desktop, unsigned-program or Defender-exclusion alerts, never acts during a lockdown, logs everything, raises an amber alert for anything it relaxes, and trips the dismissal-pattern flag if it closes several. This is a real weakening; leave auto mode off when you are not using it. |
| **Administrator rights, locked mode off** | Stop the watcher, edit the settings, delete the task. | Nothing reliable. Use locked mode. |
| **Administrator rights, locked mode on** | Try the same. | The guardian service restores the watcher, task and settings, treats it as tampering and fires the kill switch. A request to make Grudge stand down that does not carry the passphrase is refused and reported. |
| **Administrator or SYSTEM rights and knowledge of how Grudge works** | Stop the guardian and the watcher together; rewrite a data file with believable contents; delete the action list (containment then stays in force, but Undo breaks). | Locked mode makes this slower and noisier, not impossible. The action list and kill-switch record are not protected or signed. |

The decoy list has to be readable by your own account so that tools working for you can avoid the decoys. That also means an intruder running as you can read it. Decoy *names* are still findable by search; only their contents are kept out of the index.

## 4. How well tested is it?

Honestly: lightly.

| Area | State |
|---|---|
| Decoy tripwire, suspend, firewall block, undo | Checked by the installer's self-test and the drill on every install |
| Kill switch, lockdown, End lockdown, Defender-exclusion removal, guardian install | Have run for real on a development PC, on false alarms |
| The automated harness (`tests\Harness.cs`) | Covers the action list, undo, ignore rules, data-folder protection, notification scrubbing and similar logic. It does not cover any window, the setup pages or the add-on's auto mode. |
| USB eject, Bluetooth off, the last-resort shutdown, Canarytoken creation, the language and upload watches | Not exercised on a real case |
| The add-on's experimental auto mode | Not yet tested end to end |
| **A live intruder** | **Never tested against one.** Every detection here is a design claim until that happens. |

False alarms are part of the design: Grudge would rather freeze something harmless than let something harmful run. Expect to spend the first days in Log only teaching it what is normal on your PC.
