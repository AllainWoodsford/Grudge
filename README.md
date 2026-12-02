# Grudge

**Someone got unauthorized access to my PC and now I have a Grudge.**

Grudge is a watchdog for a personal Windows 10 or 11 PC. It is not an antivirus and does not replace one. It is the layer for when the antivirus fails: if an intruder reaches your PC over the internet, for example through a Trojan, Grudge tries to notice quickly and limit the damage they can do.

It plants decoy files that nothing legitimate should open, watches for remote-control tools and other signs of someone else at the controls, and when it sees one it freezes the program, blocks it in the firewall and, if things look bad enough, cuts the PC off from the network. Nothing is ever deleted, and everything it does can be undone.

> **Status: a personal project, lightly tested.** It has never been tested against a live intruder. It suspends programs and changes firewall and network settings, so it can interrupt your work on a false alarm. Read the [threat matrix](docs/THREAT-MATRIX.md) before relying on it, and run it in Log only mode first.

## What it does

| | |
|---|---|
| **Decoy tripwires** | Fake "bank logins" and "wallet keys" files in the folders you choose. Opening one is a red flag within seconds. |
| **Remote-control detection** | Known remote-access tools, hidden desktops, and unknown services talking to the internet. |
| **Defence watching** | Notices Microsoft Defender being switched off or told to stop scanning your folders, and puts it back. |
| **New-program checks** | Vets downloaded installers and unsigned programs started from user folders. |
| **Containment** | Suspends the program, blocks it in the firewall, disables its startup entry. |
| **Kill switch** | Switches off the network adapters, locks the firewall down and stops Bluetooth when several red flags arrive together. |
| **Locked mode** | A passphrase and a guardian service, so an intruder cannot simply switch Grudge off. |
| **AI assistant add-on** | An optional MCP server so an assistant such as Claude can read alerts, help triage them and write incident reports. Off by default. |

## Documentation

| Document | Read it for |
|---|---|
| [User manual](docs/USER-MANUAL.md) | Every feature, setup, what each alert means, how to triage an alert, locked mode, notifications, the AI add-on |
| [Threat matrix](docs/THREAT-MATRIX.md) | What Grudge detects and how well, what it does not cover, how it can be attacked, and how much of it has been tested |
| [Runsheets](RUNSHEETS.md) | Older step-by-step sheets, including reversing each kind of action by hand if Undo fails. Parts still describe the earlier script version. |

If an alert is on your screen right now, go straight to [Triage](docs/USER-MANUAL.md#7-triage-what-to-do-when-an-alert-appears).

## Building

Nothing to download. The C# compiler that ships with Windows (.NET Framework 4) is enough.

1. Clone the repository.
2. Run `src\build.cmd`. It writes `build\Grudge.exe`, the whole program in one file.
3. Optional: from an administrator PowerShell, `.\Sign-Build.ps1 -Path .\build\Grudge.exe` signs it with a certificate that exists only on your PC. That makes it show as validly signed there; it gives antivirus no reputation to go on.

The source targets that compiler's C# 5: no string interpolation, `?.` or `out var`.

To run the checks (no administrator rights; they use a scratch folder), from PowerShell in the repository folder:

```
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$b = "$PWD\build"
& $csc /nologo /target:exe "/out:$b\grudge-harness.exe" "/r:$b\Grudge.exe" /r:System.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:Microsoft.CSharp.dll .\tests\Harness.cs
& "$b\grudge-harness.exe" "$b\harness-data"
Remove-Item "$b\grudge-harness.exe", "$b\harness-data" -Recurse -Force
```

The harness must sit beside the build it references. It does not cover the windows, the setup pages or the add-on's experimental auto mode.

## Getting started

1. Run `build\Grudge.exe`. It asks for administrator rights and opens setup.
2. Choose where the decoys go, and leave the mode on **Log only**.
3. Let setup run its tests: it trips one decoy on purpose and runs a containment drill on a harmless dummy program.
4. Use the PC normally for a few days. Read the alerts and fix the false alarms.
5. Switch to **Enforce** in setup when the alerts have been right for a while.

**Do not open the decoy files to check them.** They are tripwires, and when Grudge is armed it suspends whatever opened one. Tell anyone, or any AI assistant, working in your folders that they exist.

## What is in the repository

| Path | What |
|---|---|
| `src\` | The program: `Core.cs` (engine and detections), `Decoys.cs`, `Ui.cs` (windows and setup), `Mcp.cs` (AI add-on), `Program.cs` (commands and installer), `RemoteWatch.ps1`, `build.cmd` |
| `tests\Harness.cs` | Checks that run against a build |
| `docs\` | User manual and threat matrix |
| `Sign-Build.ps1` | Local code signing |
| `New-GrudgeLogo.ps1`, `grudge.png`, `grudge.ico` | The icon and the script that draws it |

Once installed, the program lives in `C:\Program Files\Grudge\` and its log, alerts and evidence in `C:\ProgramData\Grudge\`.

## Limits, in short

- It does not stop malware being installed. It shortens what happens afterwards.
- It does not catch keyloggers, password or cookie theft, or ransomware.
- Malware with full system rights that knows how Grudge works can still stop it. Locked mode makes that slower and noisier, not impossible.
- It runs for an administrator account while that person is signed in.
- Builds are unsigned unless you sign them yourself. Windows SmartScreen may warn, Smart App Control will block it, and antivirus may flag it for behaving the way it is designed to.

The full list is in the [threat matrix](docs/THREAT-MATRIX.md).

## License

MIT. See [LICENSE](LICENSE).
