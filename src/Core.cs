// Grudge - core: settings, logging, Windows plumbing, detectors and responses.
// Written for the C# 5 compiler that ships with Windows (.NET Framework 4.x), so it builds and runs on any Windows 10 or 11 PC.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Grudge
{
    public class WatchedLog
    {
        public string Label { get; set; }
        public string Path { get; set; }
        public string Pattern { get; set; }
        public string Level { get; set; }      // "Red" or "Amber"
    }

    public class Config
    {
        public string Mode { get; set; }
        public int IntervalSeconds { get; set; }
        public bool KillSwitchEnabled { get; set; }
        public int KillSwitchRedFlagsNeeded { get; set; }
        public int KillSwitchWindowMinutes { get; set; }
        public string AlertPingUrl { get; set; }
        public string DataDir { get; set; }
        public List<string> CanaryFiles { get; set; }
        public List<string> CanaryFolders { get; set; }
        public List<string> SafeReaders { get; set; }
        public List<string> SharedApps { get; set; }
        public List<string> AllowedDesktops { get; set; }
        public List<string> AllowedSystemNetPaths { get; set; }
        public string AllowRemoteTools { get; set; }
        public List<WatchedLog> WatchLogs { get; set; }
        public bool RemoteWatchInstalled { get; set; }
        public int ConfigVersion { get; set; }
        public bool KillNetwork { get; set; }            // kill switch: disable Wi-Fi and Ethernet
        public bool KillBluetooth { get; set; }          // kill switch: stop the Windows Bluetooth service
        public bool EjectUsbOnDecoyCopy { get; set; }    // eject a removable drive when a decoy lands on it
        public bool DemonKing { get; set; }              // self-repair plus passphrase lock
        public string PassSalt { get; set; }
        public string PassVerifier { get; set; }
        public bool DownloadWatch { get; set; }           // check programs that arrive in Downloads / Desktop
        public List<string> DownloadFolders { get; set; } // empty = this user's Downloads and Desktop
        public List<string> DownloadExceptions { get; set; } // file names or paths (* allowed) that are never checked, e.g. your own builds
        public bool SoundOn { get; set; }                 // play a sound with alerts
        public string SoundRed { get; set; }              // optional .wav for red flags (empty = the Windows "critical stop" sound)
        public string SoundAmber { get; set; }            // optional .wav for amber alerts
        public bool UploadWatch { get; set; }             // watch for an unusual amount of data leaving the PC
        public int UploadWindowMinutes { get; set; }
        public int UploadAmberMB { get; set; }
        public int UploadRedMB { get; set; }
        public bool LanguageWatch { get; set; }            // the owner considers a new language on the account suspicious (off by default)
        public List<string> AllowedLanguages { get; set; } // the languages the owner uses, e.g. en, en-AU
        public bool ScrubSecrets { get; set; }            // remove password/token-looking text from alerts that are sent out or shown to an AI assistant
        public bool AgentSecretsKey1 { get; set; }        // both keys must be on before an AI assistant may even ask to see a notification address
        public bool AgentSecretsKey2 { get; set; }
        public List<NotifyTarget> Notify { get; set; }    // where alerts are sent (Slack, Teams, Discord, webhook, syslog); empty = nowhere
        public bool NotifyEventLog { get; set; }          // also write alerts to the Windows Event Log (Application, source "Grudge")
        public int DismissLimit { get; set; }             // this many red flags dismissed or undone inside the window is itself a red flag (0 = off)
        public int DismissWindowMinutes { get; set; }
        public int LogCleanupDays { get; set; }           // delete Grudge's old logs, evidence and closed alerts after this many days (0 = keep; minimum 2 when on)
        public bool AgentWatch { get; set; }              // amber-only flags for risky AI add-on use and for high-risk commands run by AI / developer tools
        public bool RunWatch { get; set; }                // check unsigned programs when they START from user-writable folders (AppData, Temp, Public, Downloads, Desktop)
        public bool RunEnforce { get; set; }              // false = only alert
        public int RunNewMinutes { get; set; }            // "new" = the file appeared this recently
        public bool ShellWatch { get; set; }              // watch for suspicious / too-many command shells (off by default)
        public bool ShellEnforce { get; set; }            // false = shell flags only alert, even when the rest of Grudge is in Enforce
        public int ShellBurstThreshold { get; set; }      // this many conventional shells in the window = a flag
        public int ShellBurstWindowSeconds { get; set; }
        public int RotateDays { get; set; }              // replace generated decoys every N days (0 = never)
        public int VengeanceThreshold { get; set; }      // points at which the kill switch fires by itself (0 = off)
        public bool KillFirewallLockdown { get; set; }   // kill switch: firewall blocks all traffic, in and out
        public bool LockdownEnabled { get; set; }        // at the top threshold or on tampering: also suspend untrusted shells and newly started unsigned programs for a while
        public int LockdownMinutes { get; set; }
        public int VengeanceShutdownAt { get; set; }     // experimental last resort: shut the PC down at this many points (0 = off)
        public bool DefenderExclusion { get; set; }      // owner chose to exclude Grudge's program folder from Defender scans
        public string McpMode { get; set; }              // AI add-on: "Off" (default), "ReadOnly", "Write" (experimental: may ask for changes), or "Auto" (experimental: may act on alerts without asking; see Auto in Mcp.cs)
        public string GuardianKey { get; set; }           // the guardian service's internal name (you choose; Grudge records it)
        public string GuardianDisplay { get; set; }       // what services.msc / Task Manager show
        public string GuardianDescription { get; set; }
        public List<string> SafeListers { get; set; }      // signed Windows shell programs that may LIST a decoy folder without an alert. Opening a decoy file is still a red flag.
        public List<Suppression> Suppressed { get; set; }  // alerts the owner chose to ignore (adding one needs the passphrase in locked mode)
        // ---- locked preferences: how often the passphrase is asked for when working through alerts. Only meaningful in locked mode, and (like every
        //      setting) only changeable through setup with the passphrase. Opening Grudge always asks once; these decide what happens after that.
        public bool ReauthEnabled { get; set; }            // ask again before a protected action when the passphrase was last entered more than ReauthMinutes ago
        public int ReauthMinutes { get; set; }
        public bool IdleCloseEnabled { get; set; }         // close the Grudge window after IdleCloseMinutes without mouse or keyboard use in it
        public int IdleCloseMinutes { get; set; }
        public bool PassRedResolve { get; set; }           // which actions are "protected", by alert level
        public bool PassRedUndo { get; set; }
        public bool PassRedIgnore { get; set; }
        public bool PassAmberResolve { get; set; }
        public bool PassAmberUndo { get; set; }
        public bool PassAmberIgnore { get; set; }
        public string DecoyEmail { get; set; }             // the address Canarytoken decoys report to, kept as a reference into the encrypted store (never the address itself)
        public bool NotifyEnabled { get; set; }            // master switch for sending alerts to the destinations in Notify (on by default). Off keeps the list but sends nothing.
        public bool DataGuard { get; set; }                // locked mode: the guardian puts back and reports a deleted or cut-down decoy list, alert list, baseline or ignore-rule record (on by default)

        // Does this action on an alert of this level need the passphrase? action: Resolve, Undo or Ignore.
        public bool NeedsPass(string action, string level)
        {
            if (!Locked) return false;
            bool red = !string.Equals(level, "AMBER", StringComparison.OrdinalIgnoreCase);
            if (action == "Resolve") return red ? PassRedResolve : PassAmberResolve;
            if (action == "Undo") return red ? PassRedUndo : PassAmberUndo;
            if (action == "Ignore") return red ? PassRedIgnore : PassAmberIgnore;
            return true;
        }

        // Sleeping: the owner asked Grudge to watch without acting for a few minutes. Held in memory only, in the watcher, so a restart always wakes it.
        public static DateTime SleepUntil = DateTime.MinValue;
        public static bool Sleeping { get { return DateTime.Now < SleepUntil; } }
        // Holding: the owner is undoing containment or ending a lockdown right now. The watcher still alerts but does not act, so it cannot
        // re-contain what is being released. Held in memory only, a few minutes at most, and set only by an authorised control request.
        public static DateTime HoldUntil = DateTime.MinValue;
        public static bool Holding { get { return DateTime.Now < HoldUntil; } }
        public bool Enforce { get { return !Sleeping && !Holding && string.Equals(Mode, "Enforce", StringComparison.OrdinalIgnoreCase); } }

        public static Config Defaults()
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string sys = Path.Combine(win, "System32");
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? pf;
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string users = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)) ?? @"C:\Users";
            Config c = new Config();
            c.Mode = "LogOnly"; c.IntervalSeconds = 15; c.KillSwitchEnabled = true; c.KillSwitchRedFlagsNeeded = 2; c.KillSwitchWindowMinutes = 10;
            c.AlertPingUrl = ""; c.DataDir = Path.Combine(pd, "Grudge"); c.AllowRemoteTools = "^$";
            c.ConfigVersion = 11; c.NotifyEnabled = true; c.DataGuard = true; c.ReauthEnabled = true; c.ReauthMinutes = 5; c.IdleCloseEnabled = true; c.IdleCloseMinutes = 5; c.PassRedResolve = true; c.PassRedUndo = true; c.PassRedIgnore = true; c.DecoyEmail = "";
            c.DismissLimit = 3; c.DismissWindowMinutes = 10; c.AgentWatch = true; c.UploadWatch = true; c.UploadWindowMinutes = 10; c.UploadAmberMB = 1000; c.UploadRedMB = 5000; c.AllowedLanguages = new List<string>(); c.SoundRed = ""; c.SoundAmber = "";
            c.ScrubSecrets = true; c.Notify = new List<NotifyTarget>(); c.DownloadWatch = true; c.DownloadFolders = new List<string>(); c.KillNetwork = true; c.PassSalt = ""; c.PassVerifier = ""; c.VengeanceThreshold = 100;
            c.CanaryFiles = new List<string>(); c.CanaryFolders = new List<string>(); c.WatchLogs = new List<WatchedLog>();
            c.SafeReaders = new List<string> {
                Path.Combine(pd, @"Microsoft\Windows Defender\Platform\*"), Path.Combine(pf, @"Windows Defender\*"),
                Path.Combine(win, "explorer.exe"), Path.Combine(sys, "svchost.exe"), Path.Combine(sys, "dllhost.exe"), Path.Combine(sys, "prevhost.exe"),
                Path.Combine(sys, "SearchProtocolHost.exe"), Path.Combine(sys, "SearchIndexer.exe"), Path.Combine(sys, "SearchFilterHost.exe"),
                Path.Combine(sys, "CompatTelRunner.exe"), Path.Combine(sys, "MRT.exe"), Path.Combine(sys, "smartscreen.exe"),
                Path.Combine(win, @"SystemApps\*\SearchHost.exe"), Path.Combine(win, @"SystemApps\*\SearchApp.exe"),
                Path.Combine(pf, @"Microsoft OneDrive\*"), Path.Combine(users, @"*\AppData\Local\Microsoft\OneDrive\*") };
            // The Start menu lists the folder of anything in its "Recent" list every time it opens. Listing only, and only the signed Windows copy.
            c.SafeListers = new List<string> { Path.Combine(win, @"SystemApps\*\StartMenuExperienceHost.exe") };
            c.Suppressed = new List<Suppression>();
            c.SharedApps = new List<string> { "chrome.exe", "msedge.exe", "msedgewebview2.exe", "brave.exe", "firefox.exe", "Code.exe", "claude.exe",
                "steam.exe", "steamwebhelper.exe", "WINWORD.EXE", "EXCEL.EXE", "Acrobat.exe", "AcroRd32.exe" };
            c.AllowedDesktops = new List<string> { "Default", "Winlogon", "Disconnect", "Screen-saver" };
            c.AllowedSystemNetPaths = new List<string> {
                Path.Combine(pd, @"Microsoft\Windows Defender\Platform\*"), Path.Combine(pf, @"Common Files\Microsoft Shared\ClickToRun\*"),
                Path.Combine(pf86, @"Microsoft\EdgeUpdate\*"), Path.Combine(pf86, @"Microsoft\Edge\*"), Path.Combine(pf86, @"Google\GoogleUpdater\*"),
                Path.Combine(pf, @"Google\Chrome\*"), Path.Combine(pf, @"NVIDIA Corporation\*"), Path.Combine(pf86, @"Common Files\Steam\*"),
                Path.Combine(pf, @"WindowsApps\*") };
            return c;
        }

        // Fills anything missing (for example a settings file written by an older version) from the defaults.
        public void Normalize()
        {
            Config d = Defaults();
            if (string.IsNullOrEmpty(Mode)) Mode = d.Mode;
            if (IntervalSeconds < 5) IntervalSeconds = d.IntervalSeconds;
            if (KillSwitchRedFlagsNeeded < 2) KillSwitchRedFlagsNeeded = 2;
            if (KillSwitchWindowMinutes < 1) KillSwitchWindowMinutes = 10;
            if (AlertPingUrl == null) AlertPingUrl = "";
            if (string.IsNullOrEmpty(DataDir)) DataDir = d.DataDir;
            if (string.IsNullOrEmpty(AllowRemoteTools)) AllowRemoteTools = "^$";
            if (CanaryFiles == null) CanaryFiles = new List<string>();
            if (CanaryFolders == null) CanaryFolders = new List<string>();
            if (SafeReaders == null || SafeReaders.Count == 0) SafeReaders = d.SafeReaders;
            if (SharedApps == null || SharedApps.Count == 0) SharedApps = d.SharedApps;
            if (AllowedDesktops == null || AllowedDesktops.Count == 0) AllowedDesktops = d.AllowedDesktops;
            if (AllowedSystemNetPaths == null || AllowedSystemNetPaths.Count == 0) AllowedSystemNetPaths = d.AllowedSystemNetPaths;
            if (WatchLogs == null) WatchLogs = new List<WatchedLog>();
            if (ConfigVersion < 2) KillNetwork = true;                             // settings written before these options existed
            if (ConfigVersion < 3) { VengeanceThreshold = 100; ConfigVersion = 3; }
            if (ConfigVersion < 4) DownloadWatch = true;
            if (ConfigVersion < 5) ScrubSecrets = true;
            if (ConfigVersion < 6) UploadWatch = true;
            if (ConfigVersion < 7) AgentWatch = true;
            if (ConfigVersion < 8) { DismissLimit = 3; ConfigVersion = 8; }
            // settings written before the locked preferences existed: red flags need the passphrase for every action, amber ones do not
            if (ConfigVersion < 9) { ReauthEnabled = true; ReauthMinutes = 5; IdleCloseEnabled = true; IdleCloseMinutes = 5; PassRedResolve = true; PassRedUndo = true; PassRedIgnore = true; PassAmberResolve = false; PassAmberUndo = false; PassAmberIgnore = false; ConfigVersion = 9; }
            if (ConfigVersion < 10) { DataGuard = true; ConfigVersion = 10; }      // settings written before the data-folder protection existed: on
            if (ConfigVersion < 11) { NotifyEnabled = true; ConfigVersion = 11; }  // settings written before the switch existed: sending stays as it was
            if (ReauthMinutes < 1) ReauthMinutes = 5; if (ReauthMinutes > 120) ReauthMinutes = 120;
            if (IdleCloseMinutes < 1) IdleCloseMinutes = 5; if (IdleCloseMinutes > 240) IdleCloseMinutes = 240;
            if (DecoyEmail == null) DecoyEmail = "";
            if (DismissWindowMinutes < 1) DismissWindowMinutes = 10; if (DismissLimit < 0) DismissLimit = 0;
            if (UploadWindowMinutes < 1) UploadWindowMinutes = 10;
            if (UploadAmberMB < 1) UploadAmberMB = 1000;
            if (UploadRedMB <= UploadAmberMB) UploadRedMB = Math.Max(5000, UploadAmberMB * 5);
            if (AllowedLanguages == null) AllowedLanguages = new List<string>();
            if (SoundRed == null) SoundRed = ""; if (SoundAmber == null) SoundAmber = "";
            if (DownloadFolders == null) DownloadFolders = new List<string>();
            if (DownloadExceptions == null) DownloadExceptions = new List<string>();
            if (RunNewMinutes < 1) RunNewMinutes = 60;
            if (LockdownMinutes < 1) LockdownMinutes = 15;
            if (LogCleanupDays == 1) LogCleanupDays = 2; if (LogCleanupDays < 0) LogCleanupDays = 0;
            if (Notify == null) Notify = new List<NotifyTarget>();
            if (ShellBurstThreshold < 2) ShellBurstThreshold = 6;
            if (ShellBurstWindowSeconds < 10) ShellBurstWindowSeconds = 60;
            if (McpMode != "ReadOnly" && McpMode != "Write" && McpMode != "Auto") McpMode = "Off";
            if (string.IsNullOrEmpty(GuardianKey)) GuardianKey = "GrudgeGuardian";
            if (PassSalt == null) PassSalt = "";
            if (PassVerifier == null) PassVerifier = "";
            if (SafeListers == null) SafeListers = d.SafeListers;      // settings written before this list existed; an empty list is the owner's choice and is kept
            if (Suppressed == null) Suppressed = new List<Suppression>();
            Suppressed.RemoveAll(s => s == null || string.IsNullOrEmpty(s.Id) || string.IsNullOrEmpty(s.Kind));
        }
        public bool Locked { get { return DemonKing && !string.IsNullOrEmpty(PassVerifier); } }

        public static Config Load()
        {
            Config c = null;
            try { if (File.Exists(Paths.ConfigFile)) c = new JavaScriptSerializer().Deserialize<Config>(File.ReadAllText(Paths.ConfigFile, Encoding.UTF8)); } catch { c = null; }
            if (c == null) c = Defaults();
            c.Normalize();
            return c;
        }

        public void Save() { File.WriteAllText(Paths.ConfigFile, Json.Pretty(new JavaScriptSerializer().Serialize(this)), new UTF8Encoding(false)); }
    }

    public static class Paths
    {
        public static string InstallDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Grudge"); } }
        public static string InstalledExe { get { return Path.Combine(InstallDir, "Grudge.exe"); } }
        public static string ConfigFile { get { return Path.Combine(InstallDir, "grudge-config.json"); } }
        public static string ThisExe { get { return System.Reflection.Assembly.GetExecutingAssembly().Location; } }
    }

    public static class Json
    {
        public static string Pretty(string json)
        {
            StringBuilder sb = new StringBuilder(); int depth = 0; bool inString = false;
            for (int i = 0; i < json.Length; i++)
            {
                char c = json[i];
                if (inString) { sb.Append(c); if (c == '\\') { sb.Append(json[++i]); } else if (c == '"') inString = false; continue; }
                switch (c)
                {
                    case '"': inString = true; sb.Append(c); break;
                    case '{': case '[':
                        if (i + 1 < json.Length && (json[i + 1] == '}' || json[i + 1] == ']')) { sb.Append(c).Append(json[++i]); break; }
                        sb.Append(c).Append("\r\n").Append(new string(' ', ++depth * 2)); break;
                    case '}': case ']': sb.Append("\r\n").Append(new string(' ', --depth * 2)).Append(c); break;
                    case ',': sb.Append(c).Append("\r\n").Append(new string(' ', depth * 2)); break;
                    case ':': sb.Append(": "); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }
    }

    public static class Log
    {
        static readonly object gate = new object();
        public static string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Grudge");
        public static Action<string> Echo;
        public static string File_ { get { return Path.Combine(Dir, "grudge-log.txt"); } }
        // How full the drive holding the log is, in percent. Looked up at most once a minute.
        static DateTime lastDiskLook = DateTime.MinValue; static double usedPercent; static int dropped;
        public static double DiskUsedPercent()
        {
            if ((DateTime.Now - lastDiskLook).TotalSeconds > 60)
            {
                lastDiskLook = DateTime.Now;
                try { DriveInfo d = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(Dir))); usedPercent = 100.0 * (d.TotalSize - d.AvailableFreeSpace) / d.TotalSize; } catch { usedPercent = 0; }
            }
            return usedPercent;
        }
        static readonly string[] Essential = { "RED", "AMBER", "TAMPR", "WARN", "ERROR", "FAIL", "UNDO", "START", "STOP" };

        public static void Write(string level, string msg)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + level.PadRight(5) + " " + msg;
            // With the disk 95% full, routine lines are not written; alerts, tamper notices and errors still are.
            bool full = DiskUsedPercent() >= 95;
            if (full && Array.IndexOf(Essential, level) < 0) { dropped++; if (Echo != null) { try { Echo(line); } catch { } } return; }
            if (!full && dropped > 0) { line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  INFO  " + dropped + " routine line(s) were not written while the disk was over 95% full\r\n" + line; dropped = 0; }
            lock (gate) { try { Directory.CreateDirectory(Dir); File.AppendAllText(File_, line + "\r\n", Encoding.UTF8); } catch { } }
            if (Echo != null) { try { Echo(line); } catch { } }
        }
        public static string[] Tail(int n)
        {
            try { string[] all = File.ReadAllLines(File_); return all.Skip(Math.Max(0, all.Length - n)).ToArray(); } catch { return new string[0]; }
        }
    }

    public static class Native
    {
        public delegate bool EnumDesktopsProc([MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr lParam);
        public delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);
        [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
        [DllImport("user32.dll", EntryPoint = "EnumDesktopsW", SetLastError = true)] static extern bool EnumDesktops(IntPtr hwinsta, EnumDesktopsProc cb, IntPtr lParam);
        [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenDesktop(string name, uint flags, bool inherit, uint access);
        [DllImport("user32.dll", SetLastError = true)] static extern bool EnumDesktopWindows(IntPtr hDesktop, EnumWindowsProc cb, IntPtr lParam);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
        [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
        [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);

        public static List<string> Desktops()
        {
            List<string> l = new List<string>();
            EnumDesktops(GetProcessWindowStation(), delegate(string n, IntPtr p) { l.Add(n); return true; }, IntPtr.Zero);
            return l;
        }
        public static List<int> DesktopPids(string name)
        {
            HashSet<int> s = new HashSet<int>();
            IntPtr d = OpenDesktop(name, 0, false, 0x0041);
            if (d == IntPtr.Zero) return new List<int>();
            try { EnumDesktopWindows(d, delegate(IntPtr h, IntPtr p) { uint id; GetWindowThreadProcessId(h, out id); s.Add((int)id); return true; }, IntPtr.Zero); }
            finally { CloseDesktop(d); }
            return s.ToList();
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        // Reads a named stream of a file, such as the "Zone.Identifier" record a browser attaches to a download. Null if there is none.
        public static string ReadStream(string path, string stream)
        {
            try
            {
                using (Microsoft.Win32.SafeHandles.SafeFileHandle h = CreateFile(path + ":" + stream, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
                {
                    if (h.IsInvalid) return null;
                    using (FileStream fs = new FileStream(h, FileAccess.Read)) using (StreamReader r = new StreamReader(fs)) return r.ReadToEnd();
                }
            }
            catch { return null; }
        }
        public static bool Suspend(int pid) { IntPtr h = OpenProcess(0x0800, false, pid); if (h == IntPtr.Zero) return false; try { return NtSuspendProcess(h) == 0; } finally { CloseHandle(h); } }
        public static bool Resume(int pid) { IntPtr h = OpenProcess(0x0800, false, pid); if (h == IntPtr.Zero) return false; try { return NtResumeProcess(h) == 0; } finally { CloseHandle(h); } }

        // ---- Authenticode (embedded signatures; files signed only through a Windows catalog read as not signed)
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_FILE_INFO { public uint cbStruct; [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct WINTRUST_DATA
        {
            public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData; public uint dwUIChoice; public uint fdwRevocationChecks;
            public uint dwUnionChoice; public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
            public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
        }
        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WINTRUST_DATA data);

        public static bool SignatureValid(string path)
        {
            IntPtr pFile = IntPtr.Zero;
            try
            {
                WINTRUST_FILE_INFO fi = new WINTRUST_FILE_INFO(); fi.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)); fi.pcwszFilePath = path;
                pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fi, pFile, false);
                WINTRUST_DATA d = new WINTRUST_DATA(); d.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                d.dwUIChoice = 2; d.fdwRevocationChecks = 0; d.dwUnionChoice = 1; d.pFile = pFile; d.dwProvFlags = 0x1010;   // no revocation check, no network
                return WinVerifyTrust(IntPtr.Zero, new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"), ref d) == 0;
            }
            catch { return false; }
            finally { if (pFile != IntPtr.Zero) { Marshal.DestroyStructure(pFile, typeof(WINTRUST_FILE_INFO)); Marshal.FreeHGlobal(pFile); } }
        }
    }

    // Passphrase for the locked ("DemonKing") mode. Only a verifier is stored; the key itself is what unlocks a change.
    public static class Pass
    {
        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }
        static byte[] UnHex(string s) { byte[] b = new byte[s.Length / 2]; for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16); return b; }
        public static string NewSalt() { byte[] b = new byte[16]; using (RandomNumberGenerator r = RandomNumberGenerator.Create()) r.GetBytes(b); return Hex(b); }
        public static string Key(string pass, string saltHex) { using (Rfc2898DeriveBytes k = new Rfc2898DeriveBytes(pass ?? "", UnHex(saltHex), 100000)) return Hex(k.GetBytes(32)); }
        public static string Verifier(string keyHex) { try { using (SHA256 sha = SHA256.Create()) return Hex(sha.ComputeHash(UnHex(keyHex))); } catch { return "-"; } }
        public static bool Check(Config c, string pass) { return !string.IsNullOrEmpty(c.PassSalt) && Verifier(Key(pass, c.PassSalt)) == c.PassVerifier; }
    }

    public class DecoyItem
    {
        public string Path { get; set; }
        public string Type { get; set; }
        public string Folder { get; set; }
        public bool IsFolder { get; set; }
        public bool Tokened { get; set; }
    }

    // Decoys Grudge generated itself (as opposed to ones listed by hand in the settings). Kept in decoys.json in the data folder.
    public class DecoyState
    {
        public List<DecoyItem> Items { get; set; }
        public string LastRotation { get; set; }
        public static DecoyState Load(string dataDir)
        {
            DecoyState s = null;
            try { string f = System.IO.Path.Combine(dataDir, "decoys.json"); if (File.Exists(f)) s = new JavaScriptSerializer().Deserialize<DecoyState>(File.ReadAllText(f, Encoding.UTF8)); } catch { }
            if (s == null) s = new DecoyState();
            if (s.Items == null) s.Items = new List<DecoyItem>();
            return s;
        }
        public void Save(string dataDir) { Sys.WriteAtomic(System.IO.Path.Combine(dataDir, "decoys.json"), Json.Pretty(new JavaScriptSerializer().Serialize(this)), Encoding.UTF8); }
        public void Add(string path, string type, string folder, bool isFolder, bool tokened)
        {
            if (Items.Any(i => string.Equals(i.Path, path, StringComparison.OrdinalIgnoreCase))) return;
            DecoyItem d = new DecoyItem(); d.Path = path; d.Type = type; d.Folder = folder; d.IsFolder = isFolder; d.Tokened = tokened; Items.Add(d);
        }
    }

    public static class Canary
    {
        public static List<string> Files(Config cfg) { return cfg.CanaryFiles.Concat(DecoyState.Load(cfg.DataDir).Items.Where(i => !i.IsFolder).Select(i => i.Path)).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); }
        public static List<string> Folders(Config cfg) { return cfg.CanaryFolders.Concat(DecoyState.Load(cfg.DataDir).Items.Where(i => i.IsFolder).Select(i => i.Path)).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); }

        // Keeps the decoys' made-up contents out of the Windows search index, so a search for "password" or "bank" does not offer them to the owner.
        // (Their names can still be found, and they still show in their folders: that is what makes them bait.) Reading attributes is not an audited open.
        public static void HideFromIndex(Config cfg)
        {
            foreach (string p in Files(cfg).Concat(Folders(cfg)))
            {
                try { FileAttributes a = File.GetAttributes(p); if ((a & FileAttributes.NotContentIndexed) == 0) File.SetAttributes(p, a | FileAttributes.NotContentIndexed); } catch { }
            }
        }
    }

    // One "ignore alerts like this" rule. Deliberately narrow: the same kind of alert, about the same signed program, saying the same thing.
    public class Suppression
    {
        public string Id { get; set; }
        public string Kind { get; set; }
        public string Level { get; set; }       // RED or AMBER, as it was when ignored (for display)
        public string Program { get; set; }     // full path of the program the alert was about; empty when the alert names no program
        public string Signer { get; set; }      // who signed that program when the rule was made; a different or missing signature no longer matches
        public string Match { get; set; }       // the alert's summary with numbers generalised
        public string Summary { get; set; }     // the summary as it read when the rule was made (for display)
        public string Added { get; set; }
    }

    public static class Suppress
    {
        // These can never be ignored. Tampering and remote-control tools are what an intruder most wants silenced, and unsigned or downloaded
        // programs have their own control in setup ("Never check these"), which takes an exact file fingerprint.
        // Shell flags are on the list because their summary is the same for every command ("cmd.exe was started in a way malware uses"): a rule made from
        // one harmless shell would cover every shell. Those are fixed by teaching Grudge the pattern instead (see IsRegisteredNativeHost).
        public static readonly string[] NeverKinds = { "tamper", "remote-tool", "dismissal-pattern", "manual-isolation", "suspicious-shell", "shell-burst", "hidden-desktop", "new-program-run", "flagged-download-run", "bad-download",
            "unsigned program started from a user folder", "a flagged download was started", "download needs a closer look", "secret shown to an AI assistant",
            "Grudge is sleeping", "a request to hold Grudge back was ignored", "restore points look tampered with" };

        public static string Key(string summary) { return Regex.Replace(summary ?? "", @"\d+", "#").Trim(); }
        public static bool Signed(string status) { return status == "Valid" || status == "Windows catalog"; }

        // Ignored rules live in the settings file, which the guardian protects in locked mode. Taking one away only makes Grudge stricter, so that needs
        // no passphrase: the rule's id is written here, and the rule itself is dropped from the settings the next time they are saved.
        static string RevokedFile(string dataDir) { return Path.Combine(dataDir, "suppress-revoked.txt"); }
        public static HashSet<string> Revoked(string dataDir)
        {
            HashSet<string> ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try { string f = RevokedFile(dataDir); if (File.Exists(f)) foreach (string l in File.ReadAllLines(f)) if (l.Trim().Length > 0) ids.Add(l.Trim()); } catch { }
            return ids;
        }
        public static void Revoke(string dataDir, string id) { File.AppendAllText(RevokedFile(dataDir), id + "\r\n"); }
        public static void ClearRevoked(string dataDir) { try { File.Delete(RevokedFile(dataDir)); } catch { } }
        public static List<Suppression> Active(Config cfg)
        {
            HashSet<string> revoked = Revoked(cfg.DataDir);
            return (cfg.Suppressed ?? new List<Suppression>()).Where(s => s != null && !revoked.Contains(s.Id ?? "")).ToList();
        }

        // Why an alert of this kind, about these programs, may not be ignored. Null when it may.
        public static string Refusal(string kind, List<string> programPaths)
        {
            if (Array.IndexOf(NeverKinds, kind) >= 0) return "Alerts of the type \"" + kind + "\" can never be ignored. For a program of your own, use setup > \"Never check these\" instead.";
            if (programPaths.Count > 1) return "This alert is about more than one program, so it cannot be turned into an ignore rule.";
            foreach (string p in programPaths)
                if (!Signed(Sys.Sig(p).Status)) return Path.GetFileName(p) + " is not signed (or its signature does not verify), so alerts about it cannot be ignored. If it is yours, use setup > \"Never check these\" instead.";
            return null;
        }

        // The rule that covers this alert, or null. Checked again at match time: a rule never covers a never-ignorable kind or a program whose signature has changed.
        public static Suppression Find(Config cfg, string kind, string summary, List<Target> targets)
        {
            if (cfg.Suppressed == null || cfg.Suppressed.Count == 0 || Array.IndexOf(NeverKinds, kind) >= 0) return null;
            if (targets != null && targets.Count > 1) return null;
            Target t = targets != null && targets.Count == 1 ? targets[0] : null;
            string key = Key(summary); HashSet<string> revoked = null;
            foreach (Suppression s in cfg.Suppressed)
            {
                if (s == null || s.Kind != kind || s.Match != key) continue;
                if (t == null) { if (!string.IsNullOrEmpty(s.Program)) continue; }
                else if (string.IsNullOrEmpty(s.Program) || !string.Equals(t.Path, s.Program, StringComparison.OrdinalIgnoreCase) || !Signed(t.SigStatus) || !string.Equals(t.Signer ?? "", s.Signer ?? "", StringComparison.Ordinal)) continue;
                if (revoked == null) revoked = Revoked(cfg.DataDir);
                if (revoked.Contains(s.Id ?? "")) continue;
                return s;
            }
            return null;
        }
    }

    // A short-lived request from an elevated Grudge command to the running watcher: "the owner is undoing things, hold back", "the lockdown is over",
    // "this Defender exclusion is being put back by Undo". It sits in a folder only administrators and SYSTEM can open, is read once and deleted,
    // and in locked mode is obeyed only if it carries the passphrase key.
    public static class OwnerControl
    {
        public static string Dir(string dataDir) { return Path.Combine(dataDir, "control"); }
        public static string FilePath(string dataDir) { return Path.Combine(Dir(dataDir), "request.json"); }

        public static void EnsureDir(string dataDir)
        {
            string dir = Dir(dataDir); if (Directory.Exists(dir)) return;
            Directory.CreateDirectory(dir);
            int code; Sys.Run(Path.Combine(Environment.SystemDirectory, "icacls.exe"), "\"" + dir + "\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F", 20000, out code);
        }

        static List<string> Strings(Dictionary<string, object> d, string name)
        {
            object o; List<string> list = new List<string>();
            if (d != null && d.TryGetValue(name, out o) && o is System.Collections.IEnumerable && !(o is string)) foreach (object x in (System.Collections.IEnumerable)o) list.Add(Convert.ToString(x));
            return list;
        }
        public static List<string> Expected(Dictionary<string, object> d) { return Strings(d, "Expect"); }

        public static void Write(Config cfg, string keyHex, int holdSeconds, bool endLockdown, IEnumerable<string> expectExclusions)
        {
            try
            {
                EnsureDir(cfg.DataDir); string f = FilePath(cfg.DataDir);
                Dictionary<string, object> old = null;     // a request the watcher has not picked up yet is added to, not replaced
                try { if (File.Exists(f)) old = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(f, Encoding.UTF8)); } catch { }
                List<string> expect = Strings(old, "Expect"); if (expectExclusions != null) expect.AddRange(expectExclusions);
                object v; bool end = endLockdown || (old != null && old.TryGetValue("EndLockdown", out v) && Convert.ToBoolean(v));
                int hold = holdSeconds; if (old != null && old.TryGetValue("Hold", out v)) hold = Math.Max(hold, Convert.ToInt32(v));
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["Time"] = DateTime.Now.ToString("o"); d["Hold"] = hold; d["EndLockdown"] = end; d["Expect"] = expect.Distinct(StringComparer.OrdinalIgnoreCase).ToList(); d["Key"] = keyHex ?? "";
                // written under another name and renamed into place, so the watcher never reads half a file
                string tmp = f + ".tmp"; File.WriteAllText(tmp, new JavaScriptSerializer().Serialize(d), Encoding.UTF8);
                try { if (File.Exists(f)) File.Delete(f); } catch { }
                File.Move(tmp, f);
            }
            catch (Exception ex) { Log.Write("WARN", "could not tell the watcher to hold back: " + ex.Message); }
        }

        // Reads the request and deletes it. Null when there is none.
        public static Dictionary<string, object> Take(string dataDir)
        {
            string f = FilePath(dataDir);
            try
            {
                if (!File.Exists(f)) return null;
                string text = File.ReadAllText(f, Encoding.UTF8); File.Delete(f);
                return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(text);
            }
            catch (IOException) { return null; }                       // still being written: the next look gets it
            catch { try { File.Delete(f); } catch { } return null; }   // unreadable: drop it
        }
        public static void Clear(string dataDir) { try { File.Delete(FilePath(dataDir)); } catch { } try { File.Delete(FilePath(dataDir) + ".tmp"); } catch { } }
    }

    public class AlertRecord
    {
        public string Id { get; set; }
        public string Time { get; set; }
        public string Level { get; set; }       // RED or AMBER
        public int Severity { get; set; }       // 3 = red with something switched off, 2 = red, 1 = amber
        public string Kind { get; set; }
        public string Summary { get; set; }
        public List<string> Lines { get; set; }
        public string Status { get; set; }      // open, resolved, undone
        public bool Enforced { get; set; }
    }

    // Every alert Grudge has raised, newest last, in alerts.jsonl in the data folder.
    public static class AlertStore
    {
        static readonly object gate = new object();
        static string FilePath { get { return Path.Combine(Log.Dir, "alerts.jsonl"); } }
        public static List<AlertRecord> Load()
        {
            List<AlertRecord> list = new List<AlertRecord>();
            lock (gate)
            {
                try
                {
                    if (File.Exists(FilePath))
                        foreach (string line in File.ReadAllLines(FilePath, Encoding.UTF8))
                        { if (line.Trim().Length == 0) continue; try { list.Add(new JavaScriptSerializer().Deserialize<AlertRecord>(line)); } catch { } }
                }
                catch { }
            }
            return list;
        }
        static void SaveAll(List<AlertRecord> list)
        {
            JavaScriptSerializer js = new JavaScriptSerializer();
            Sys.WriteAtomic(FilePath, string.Join("\r\n", list.Select(a => js.Serialize(a)).ToArray()) + (list.Count > 0 ? "\r\n" : ""), Encoding.UTF8);
        }
        // Every change reads the list again inside a lock shared by all of Grudge's programs, so two of them cannot lose each other's change.
        public const string LockName = "GrudgeAlerts";
        public static void Add(AlertRecord a)
        {
            string line = new JavaScriptSerializer().Serialize(a) + "\r\n";
            Sys.WithLock<int>(LockName, delegate { lock (gate) { try { Directory.CreateDirectory(Log.Dir); File.AppendAllText(FilePath, line, Encoding.UTF8); } catch { } } return 0; });
        }
        // Removes alerts older than the cutoff that are no longer open. Returns how many went.
        public static int Trim(DateTime cutoff)
        {
            return Sys.WithLock<int>(LockName, delegate
            {
                List<AlertRecord> all = Load(); DateTime t;
                List<AlertRecord> keep = all.Where(a => a.Status == "open" || !DateTime.TryParse(a.Time, out t) || t >= cutoff).ToList();
                if (keep.Count == all.Count) return 0;
                lock (gate) { try { SaveAll(keep); } catch { return 0; } }
                return all.Count - keep.Count;
            });
        }
        public static void SetStatus(string id, string status)
        {
            Sys.WithLock<int>(LockName, delegate
            {
                List<AlertRecord> all = Load();
                lock (gate) { try { foreach (AlertRecord a in all) if (id == null ? a.Status == "open" && a.Level == "RED" : a.Id == id) a.Status = status; SaveAll(all); } catch { } }
                return 0;
            });
        }
        // Puts back records that have gone missing (used by the guardian). Records already present are left as they are.
        public static int Restore(List<AlertRecord> missing)
        {
            return Sys.WithLock<int>(LockName, delegate
            {
                List<AlertRecord> all = Load(); HashSet<string> have = new HashSet<string>(all.Select(a => a.Id ?? ""));
                List<AlertRecord> back = missing.Where(a => !have.Contains(a.Id ?? "")).ToList(); if (back.Count == 0) return 0;
                all.AddRange(back);
                lock (gate) { try { Directory.CreateDirectory(Log.Dir); SaveAll(all.OrderBy(a => a.Time ?? "", StringComparer.Ordinal).ToList()); } catch { return 0; } }
                return back.Count;
            });
        }
        public static List<AlertRecord> Parse(string text)
        {
            List<AlertRecord> list = new List<AlertRecord>(); JavaScriptSerializer js = new JavaScriptSerializer();
            foreach (string line in (text ?? "").Split('\n')) { if (line.Trim().Length == 0) continue; try { AlertRecord a = js.Deserialize<AlertRecord>(line); if (a != null && !string.IsNullOrEmpty(a.Id)) list.Add(a); } catch { } }
            return list;
        }
    }

    // Grudge's data folder holds files that decide what it watches and what it shows: the list of decoys, the alert list, the baseline of startup
    // entries and exclusions, and the record of ignore rules that were switched off. Deleting one of them used to switch part of Grudge off silently.
    // The guardian (which runs as SYSTEM) keeps a copy of each in its own folder, which only SYSTEM can open, and on every look compares:
    // a file that has vanished, or lost entries it could not legitimately lose, is put back and reported as tampering.
    // A problem has to be there on two looks in a row before anything is done, so a file caught mid-change is never mistaken for an attack.
    // This stops deletion and crude editing. It does not stop someone with administrator rights who rewrites a file with believable contents.
    public static class DataGuard
    {
        static string Read(string path) { try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null; } catch { return null; } }
        static void Keep(string shadow, string text) { try { if (text != null && Read(shadow) != text) File.WriteAllText(shadow, text, Encoding.UTF8); } catch { } }
        static bool Strike(Dictionary<string, int> strikes, string what) { int n; strikes.TryGetValue(what, out n); strikes[what] = ++n; return n >= 2; }

        // The owner switched this protection off: drop the copies, so that switching it on again starts from how things are then, not from an old picture.
        public static void Forget(string guardDir, Dictionary<string, int> strikes)
        {
            strikes.Clear();
            foreach (string name in new string[] { "decoys.shadow", "alerts.shadow", "state2.shadow", "revoked.shadow" }) { try { string f = Path.Combine(guardDir, name); if (File.Exists(f)) File.Delete(f); } catch { } }
        }

        // Returns a line for each thing that had to be put back and should be reported as tampering. guardDir is the guardian's own folder.
        public static List<string> Check(Config trusted, string guardDir, Dictionary<string, int> strikes)
        {
            List<string> repaired = new List<string>(); string dataDir = trusted.DataDir;
            try { Decoys(dataDir, guardDir, strikes, repaired); } catch (Exception ex) { Log.Write("WARN", "guardian could not check the decoy list: " + ex.Message); }
            try { Alerts(dataDir, guardDir, strikes, repaired); } catch (Exception ex) { Log.Write("WARN", "guardian could not check the alert list: " + ex.Message); }
            try { Baseline(dataDir, guardDir, strikes, repaired); } catch (Exception ex) { Log.Write("WARN", "guardian could not check the baseline: " + ex.Message); }
            try { Revoked(trusted, guardDir, strikes, repaired); } catch (Exception ex) { Log.Write("WARN", "guardian could not check the ignore rules: " + ex.Message); }
            return repaired;
        }

        // Decoys are only ever added or renamed (rotation), never taken off the list. Fewer than before, or no readable list at all, is tampering.
        static void Decoys(string dataDir, string guardDir, Dictionary<string, int> strikes, List<string> repaired)
        {
            string path = Path.Combine(dataDir, "decoys.json"), shadow = Path.Combine(guardDir, "decoys.shadow");
            string now = Read(path), was = Read(shadow);
            DecoyState cur = null, old = null; JavaScriptSerializer js = new JavaScriptSerializer();
            try { if (now != null) cur = js.Deserialize<DecoyState>(now); } catch { }
            try { if (was != null) old = js.Deserialize<DecoyState>(was); } catch { }
            int had = old == null || old.Items == null ? 0 : old.Items.Count, have = cur == null || cur.Items == null ? -1 : cur.Items.Count;
            if (had == 0 || have >= had) { strikes.Remove("decoys"); if (have >= 0) Keep(shadow, now); return; }
            if (!Strike(strikes, "decoys")) return;
            Sys.WriteAtomic(path, was, Encoding.UTF8); strikes.Remove("decoys");
            repaired.Add("The list of decoys (decoys.json) had been " + (have < 0 ? "deleted or made unreadable" : "cut from " + had + " to " + have + " item(s)") + ". It was put back, so every decoy is being watched again.");
        }

        // Alerts leave the list only through clean-up, which takes closed alerts at least a day old. Anything else missing was removed by hand:
        // recent ones are put back and reported; old open ones are put back quietly (clean-up may have run in the same moment as a legitimate close).
        static void Alerts(string dataDir, string guardDir, Dictionary<string, int> strikes, List<string> repaired)
        {
            string path = Path.Combine(dataDir, "alerts.jsonl"), shadow = Path.Combine(guardDir, "alerts.shadow");
            string now = Read(path), was = Read(shadow);
            List<AlertRecord> old = AlertStore.Parse(was); HashSet<string> have = new HashSet<string>(AlertStore.Parse(now).Select(a => a.Id));
            List<AlertRecord> recent = new List<AlertRecord>(), oldOpen = new List<AlertRecord>();
            foreach (AlertRecord a in old)
            {
                if (have.Contains(a.Id)) continue;
                DateTime t; bool young = !DateTime.TryParse(a.Time, out t) || (DateTime.Now - t).TotalHours < 20;
                if (young) recent.Add(a); else if (a.Status == "open") oldOpen.Add(a);
            }
            if (recent.Count == 0 && oldOpen.Count == 0) { strikes.Remove("alerts"); if (now != null) Keep(shadow, now); return; }
            if (!Strike(strikes, "alerts")) return;
            strikes.Remove("alerts");
            string keepDir = Log.Dir; Log.Dir = dataDir; int back;
            try { back = AlertStore.Restore(recent.Concat(oldOpen).ToList()); } finally { Log.Dir = keepDir; }
            if (back == 0) return;
            if (recent.Count > 0) repaired.Add(recent.Count + " alert(s) from the last day had been removed from Grudge's alert list (alerts.jsonl)" + (now == null ? ", which was deleted" : "") + ". They were put back; look at Needs attention and History.");
            else Log.Write("WARN", "guardian put back " + back + " open alert(s) that were missing from the alert list");
        }

        // The baseline is what "new startup entry" and "new Defender exclusion" are measured against. Without it the next start accepts whatever is there.
        static void Baseline(string dataDir, string guardDir, Dictionary<string, int> strikes, List<string> repaired)
        {
            string path = Path.Combine(dataDir, "state2.json"), shadow = Path.Combine(guardDir, "state2.shadow");
            string now = Read(path), was = Read(shadow);
            if (now != null && now.Trim().Length > 2) { strikes.Remove("baseline"); Keep(shadow, now); return; }
            if (was == null || !Strike(strikes, "baseline")) return;
            Sys.WriteAtomic(path, was, Encoding.UTF8); strikes.Remove("baseline");
            repaired.Add("Grudge's baseline of startup entries, scheduled tasks and Defender exclusions (state2.json) had been deleted. It was put back, so nothing added since then is accepted as normal.");
        }

        // An ignore rule the owner switched off stays in the (protected) settings until they are next saved; the record that it is off lives in the data folder.
        // That record may only lose an id once the settings no longer hold the rule.
        static void Revoked(Config trusted, string guardDir, Dictionary<string, int> strikes, List<string> repaired)
        {
            string shadow = Path.Combine(guardDir, "revoked.shadow");
            HashSet<string> now = Suppress.Revoked(trusted.DataDir), was = new HashSet<string>((Read(shadow) ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0), StringComparer.OrdinalIgnoreCase);
            List<string> gone = was.Where(id => !now.Contains(id) && (trusted.Suppressed ?? new List<Suppression>()).Any(s => s != null && string.Equals(s.Id, id, StringComparison.OrdinalIgnoreCase))).ToList();
            if (gone.Count == 0) { strikes.Remove("revoked"); Keep(shadow, string.Join("\n", now.ToArray())); return; }
            if (!Strike(strikes, "revoked")) return;
            strikes.Remove("revoked");
            foreach (string id in gone) Suppress.Revoke(trusted.DataDir, id);
            repaired.Add(gone.Count + " ignore rule(s) you had switched off were switched back on by removing Grudge's record of them. They are off again.");
        }
    }

    public class SigInfo { public string Status; public string Signer; }

    public class Target
    {
        public int ProcId; public bool Alive; public string Name = ""; public string Path = ""; public string CommandLine = ""; public string Started = "";
        public int SessionId = -1; public int ParentId; public string ParentName = ""; public string ParentPath = "";
        public string SigStatus = ""; public string Signer = ""; public string Sha256 = ""; public List<string> Connections = new List<string>();
    }

    public class ProcRow { public int Id; public string Name; public string Path; public int SessionId; public int ParentId; public DateTime Started; public string CommandLine; }

    public static class Sys
    {
        public static bool IsAdmin { get { try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } catch { return false; } } }
        public static string WindowsDir { get { return Environment.GetFolderPath(Environment.SpecialFolder.Windows); } }
        public static bool IsWindowsPath(string p) { return !string.IsNullOrEmpty(p) && p.StartsWith(WindowsDir + "\\", StringComparison.OrdinalIgnoreCase); }

        // Several Grudge programs (watcher, guardian, a command started from a window) change the same files. A named lock keeps them from
        // overwriting each other. A program that may not open the lock (one without administrator rights) simply carries on without it.
        public static T WithLock<T>(string name, Func<T> work)
        {
            System.Threading.Mutex m = null; bool held = false;
            try
            {
                try { m = new System.Threading.Mutex(false, "Global\\" + name); } catch { m = null; }
                if (m != null) { try { held = m.WaitOne(15000); } catch (System.Threading.AbandonedMutexException) { held = true; } }
                return work();
            }
            finally { if (m != null) { if (held) { try { m.ReleaseMutex(); } catch { } } m.Dispose(); } }
        }

        // Replaces a file in one step: the new contents are written beside it and swapped in. Nothing ever reads it half-written or briefly empty,
        // which matters because the guardian treats a data file that has shrunk or vanished as tampering.
        public static void WriteAtomic(string path, string text, Encoding enc)
        {
            string tmp = path + ".new";
            File.WriteAllText(tmp, text, enc);
            try { if (File.Exists(path)) File.Replace(tmp, path, null); else File.Move(tmp, path); }
            catch { try { File.Copy(tmp, path, true); } finally { try { File.Delete(tmp); } catch { } } }      // a file system without Replace: fall back to an ordinary overwrite
        }

        public static bool Like(string value, IEnumerable<string> patterns)
        {
            if (string.IsNullOrEmpty(value) || patterns == null) return false;
            foreach (string p in patterns)
            {
                if (string.IsNullOrEmpty(p)) continue;
                string rx = "^" + Regex.Escape(p).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                if (Regex.IsMatch(value, rx, RegexOptions.IgnoreCase)) return true;
            }
            return false;
        }

        static readonly Dictionary<string, SigInfo> sigCache = new Dictionary<string, SigInfo>(StringComparer.OrdinalIgnoreCase);
        public static SigInfo Sig(string path)
        {
            SigInfo r = new SigInfo(); r.Status = "NoFile"; r.Signer = "";
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return r;
            lock (sigCache) { SigInfo c; if (sigCache.TryGetValue(path, out c)) return c; }
            try { r.Signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(path)).GetNameInfo(X509NameType.SimpleName, false); } catch { r.Signer = ""; }
            if (r.Signer == "" && IsWindowsPath(path)) { r.Status = "Windows catalog"; r.Signer = "part of Windows (signed through the Windows catalog, not checked here)"; }   // most Windows programs carry no signature inside the file
            else if (r.Signer == "") r.Status = "NotSigned"; else r.Status = Native.SignatureValid(path) ? "Valid" : "Invalid";
            lock (sigCache) { sigCache[path] = r; }
            return r;
        }

        public static string Sha256(string path)
        {
            try { using (SHA256 sha = SHA256.Create()) using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", ""); }
            catch { return ""; }
        }

        public static string Run(string exe, string args, int timeoutMs, out int exitCode)
        {
            exitCode = -1;
            try
            {
                ProcessStartInfo si = new ProcessStartInfo(exe, args); si.UseShellExecute = false; si.CreateNoWindow = true; si.RedirectStandardOutput = true; si.RedirectStandardError = true;
                using (Process p = Process.Start(si))
                {
                    StringBuilder sb = new StringBuilder();
                    p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                    p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                    p.BeginOutputReadLine(); p.BeginErrorReadLine();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return sb.ToString(); }
                    p.WaitForExit(); exitCode = p.ExitCode; return sb.ToString();
                }
            }
            catch (Exception ex) { return ex.Message; }
        }

        public static List<ProcRow> Processes(string where)
        {
            List<ProcRow> list = new List<ProcRow>();
            try
            {
                string q = "SELECT ProcessId,Name,ExecutablePath,SessionId,ParentProcessId,CreationDate,CommandLine FROM Win32_Process" + (where == null ? "" : " WHERE " + where);
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(q))
                    foreach (ManagementObject o in s.Get())
                    {
                        ProcRow r = new ProcRow();
                        r.Id = Convert.ToInt32(o["ProcessId"]); r.Name = Convert.ToString(o["Name"]); r.Path = Convert.ToString(o["ExecutablePath"]);
                        r.SessionId = Convert.ToInt32(o["SessionId"]); r.ParentId = Convert.ToInt32(o["ParentProcessId"]); r.CommandLine = Convert.ToString(o["CommandLine"]);
                        try { r.Started = ManagementDateTimeConverter.ToDateTime(Convert.ToString(o["CreationDate"])); } catch { }
                        list.Add(r);
                    }
            }
            catch { }
            return list;
        }

        // pid -> "STATE local -> remote" lines, from netstat (works on every Windows version)
        public static Dictionary<int, List<string>> Connections()
        {
            Dictionary<int, List<string>> map = new Dictionary<int, List<string>>();
            int code; string text = Run(Path.Combine(Environment.SystemDirectory, "netstat.exe"), "-ano", 15000, out code);
            foreach (string raw in text.Split('\n'))
            {
                string[] f = raw.Trim().Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (f.Length != 5 || f[0] != "TCP") continue;
                int id; if (!int.TryParse(f[4], out id)) continue;
                if (!map.ContainsKey(id)) map[id] = new List<string>();
                map[id].Add(f[3] + " " + f[1] + " -> " + f[2]);
            }
            return map;
        }

        public static bool IsPublicRemote(string connectionLine)
        {
            int i = connectionLine.IndexOf("-> ", StringComparison.Ordinal); if (i < 0 || !connectionLine.StartsWith("ESTABLISHED")) return false;
            string r = connectionLine.Substring(i + 3);
            return !Regex.IsMatch(r, @"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|\[::1?\]|\[fe80|\[f[cd])", RegexOptions.IgnoreCase);
        }

        public static Target GetTarget(int procId, string fallbackPath)
        {
            Target t = new Target(); t.ProcId = procId;
            ProcRow p = Processes("ProcessId=" + procId).FirstOrDefault();
            t.Path = fallbackPath ?? "";
            if (p != null)
            {
                t.Alive = true; t.Name = p.Name; if (!string.IsNullOrEmpty(p.Path)) t.Path = p.Path; t.CommandLine = p.CommandLine ?? ""; t.SessionId = p.SessionId; t.ParentId = p.ParentId;
                if (p.Started != DateTime.MinValue) t.Started = p.Started.ToString("yyyy-MM-dd HH:mm:ss");
                ProcRow pp = Processes("ProcessId=" + p.ParentId).FirstOrDefault();
                if (pp != null) { t.ParentName = pp.Name; t.ParentPath = pp.Path ?? ""; }
                if (string.IsNullOrEmpty(t.Path)) { try { t.Path = Process.GetProcessById(procId).MainModule.FileName; } catch { } }
                try { List<string> c; if (Connections().TryGetValue(procId, out c)) t.Connections = c; } catch { }
            }
            else if (!string.IsNullOrEmpty(t.Path)) t.Name = Path.GetFileName(t.Path);
            SigInfo s = Sig(t.Path); t.SigStatus = s.Status; t.Signer = s.Signer;
            if (!string.IsNullOrEmpty(t.Path) && File.Exists(t.Path)) t.Sha256 = Sha256(t.Path);
            return t;
        }

        // ---- firewall (Windows Firewall COM interface)
        public static void FirewallBlock(string ruleName, string program, bool outbound)
        {
            dynamic pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
            rule.Name = ruleName; rule.ApplicationName = program; rule.Action = 0; rule.Direction = outbound ? 2 : 1; rule.Enabled = true;
            rule.Grouping = "Grudge"; rule.Profiles = 0x7FFFFFFF; rule.Description = "Added by the Grudge watchdog. Remove with Grudge > Undo.";
            pol.Rules.Add(rule);
        }
        // Blocks incoming connections to a list of ports (protocol 6 = TCP, 17 = UDP).
        public static void FirewallBlockPorts(string ruleName, int protocol, string ports)
        {
            dynamic pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
            rule.Name = ruleName; rule.Protocol = protocol; rule.LocalPorts = ports; rule.Action = 0; rule.Direction = 1; rule.Enabled = true;
            rule.Grouping = "Grudge"; rule.Profiles = 0x7FFFFFFF; rule.Description = "Added by the Grudge watchdog during a lockdown. Remove with Grudge > Undo.";
            pol.Rules.Add(rule);
        }
        public static List<string> FirewallGrudgeRules()
        {
            List<string> names = new List<string>();
            dynamic pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            foreach (dynamic r in pol.Rules) { try { if ((string)r.Grouping == "Grudge") names.Add((string)r.Name); } catch { } }
            return names;
        }
        public static void FirewallRemove(string ruleName)
        {
            dynamic pol = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            pol.Rules.Remove(ruleName);
        }

        // ---- scheduled tasks (Task Scheduler COM interface)
        static void WalkTasks(dynamic folder, List<object> into)
        {
            try { foreach (dynamic t in folder.GetTasks(1)) into.Add(t); } catch { }
            try { foreach (dynamic f in folder.GetFolders(0)) WalkTasks(f, into); } catch { }
        }
        public static List<object> AllTasks()
        {
            List<object> list = new List<object>();
            try { dynamic svc = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")); svc.Connect(); WalkTasks(svc.GetFolder("\\"), list); } catch { }
            return list;
        }
        public static string TaskActions(dynamic task)
        {
            List<string> parts = new List<string>();
            try { foreach (dynamic a in task.Definition.Actions) { if ((int)a.Type == 0) parts.Add(((string)a.Path + " " + (string)a.Arguments).Trim()); } } catch { }
            return string.Join(" ; ", parts.ToArray());
        }

        // ---- network adapters
        public static List<string> PhysicalAdapters(bool onlyEnabled)
        {
            List<string> names = new List<string>();
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT Name,InterfaceAdminStatus,HardwareInterface FROM MSFT_NetAdapter"))
                    foreach (ManagementObject o in s.Get())
                    {
                        if (!Convert.ToBoolean(o["HardwareInterface"])) continue;
                        bool up = Convert.ToInt32(o["InterfaceAdminStatus"]) == 1;
                        if (!onlyEnabled || up) names.Add(Convert.ToString(o["Name"]));
                    }
            }
            catch { }
            return names;
        }
        public static bool SetAdapter(string name, bool enable)
        {
            int code; Run(Path.Combine(Environment.SystemDirectory, "netsh.exe"), "interface set interface name=\"" + name + "\" admin=" + (enable ? "enabled" : "disabled"), 20000, out code);
            return code == 0;
        }

        // ---- audit rules on decoys
        public static int SetCanaryAudit(Config cfg, bool remove)
        {
            SecurityIdentifier everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            int done = 0;
            foreach (string f in Canary.Files(cfg))
            {
                try
                {
                    if (!File.Exists(f)) { Log.Write("WARN", "decoy file missing: " + f); continue; }
                    FileSecurity sec = File.GetAccessControl(f, AccessControlSections.Audit);
                    FileSystemAuditRule rule = new FileSystemAuditRule(everyone, FileSystemRights.ReadData, AuditFlags.Success);
                    if (remove) sec.RemoveAuditRuleAll(rule); else sec.SetAuditRule(rule);
                    File.SetAccessControl(f, sec); done++;
                }
                catch (Exception ex) { Log.Write("WARN", "audit rule failed on " + f + ": " + ex.Message); }
            }
            foreach (string d in Canary.Folders(cfg))
            {
                try
                {
                    if (!Directory.Exists(d)) { Log.Write("WARN", "decoy folder missing: " + d); continue; }
                    DirectorySecurity sec = Directory.GetAccessControl(d, AccessControlSections.Audit);
                    FileSystemAuditRule rule = new FileSystemAuditRule(everyone, FileSystemRights.ListDirectory, InheritanceFlags.None, PropagationFlags.None, AuditFlags.Success);
                    if (remove) sec.RemoveAuditRuleAll(rule); else sec.SetAuditRule(rule);
                    Directory.SetAccessControl(d, sec); done++;
                }
                catch (Exception ex) { Log.Write("WARN", "audit rule failed on " + d + ": " + ex.Message); }
            }
            return done;
        }
    }

    public class NotifyTarget
    {
        public string Type { get; set; }      // Slack, Teams, Discord, Webhook, Syslog
        public string Url { get; set; }       // webhook address, or host:port for Syslog
        public string When { get; set; }      // Red (default), All, Decoys
        public bool Details { get; set; }     // include the full alert text, not just the one-line summary
        public bool NoticeOnFail { get; set; } // if the alert cannot be protected as configured: send this destination a short notice with no details (default: send it nothing)
        public string Key { get; set; }       // Webhook only: shared key (a secret reference). The message is signed with it.
        public bool Encrypt { get; set; }     // Webhook only: also encrypt the message with that key
    }

    // Best-effort removal of things that look like secrets from text that is about to leave the PC or be shown to an AI assistant.
    public static class Scrub
    {
        static readonly KeyValuePair<Regex, string>[] Rules = {
            new KeyValuePair<Regex, string>(new Regex(@"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"), "[private key removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"https://hooks\.slack\.com/services/\S+|https://(ptb\.|canary\.)?discord(app)?\.com/api/webhooks/\S+|https://\S*webhook\.office\.com/\S+|https://\S*\.logic\.azure\.com\S+", RegexOptions.IgnoreCase), "[webhook address removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"(://)[^/\s:@]+:[^/\s@]+@"), "$1[credentials removed]@"),
            new KeyValuePair<Regex, string>(new Regex(@"\b(authorization\s*[:=]\s*)((bearer|basic|token|negotiate)\s+)?[^\s""']+", RegexOptions.IgnoreCase), "$1[removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"\b(bearer\s+)[A-Za-z0-9._~+/\-]{8,}=*", RegexOptions.IgnoreCase), "$1[removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\b(\s*[=:]\s*)(""[^""]*""|'[^']*'|[^\s\[]\S*)", RegexOptions.IgnoreCase), "$1$2[removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"(?<![A-Za-z0-9])(--?|/)(password|pass|pwd|p|token|key|secret|apikey|credential)(\s+|[=:])(""[^""]*""|'[^']*'|[^\s\[]\S*)", RegexOptions.IgnoreCase), "$1$2$3[removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|sk-[A-Za-z0-9_\-]{20,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,})"), "[token removed]"),
            new KeyValuePair<Regex, string>(new Regex(@"(?<![A-Za-z0-9+/=])(?![0-9a-fA-F]{60,}(?![A-Za-z0-9+/=]))[A-Za-z0-9+/]{60,}={0,2}"), "[long encoded text removed]") };
        public static string Text(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            foreach (KeyValuePair<Regex, string> r in Rules) { try { s = r.Key.Replace(s, r.Value); } catch { } }
            return s;
        }
        public static List<string> Lines(List<string> lines) { return lines == null ? null : lines.Select(Text).ToList(); }
    }

    // Where a secret (a webhook address, say) really lives. The settings file only ever holds a reference:
    //   secret:<id>   Grudge's own store: encrypted with Windows data protection, in a folder only administrators and SYSTEM can read
    //   env:NAME      an environment variable
    //   cred:Name     a generic credential in Windows Credential Manager (the password field holds the address)
    //   cmd:...       a command that prints the secret on its first line, e.g. a vault tool:  cmd:op read "op://Security/Grudge/webhook"
    public static class Secrets
    {
        static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Grudge.secrets.v1");
        static readonly Dictionary<string, KeyValuePair<DateTime, string>> cache = new Dictionary<string, KeyValuePair<DateTime, string>>();
        static string Folder(Config c) { return Path.Combine(c.DataDir, "secrets"); }
        static string StoreFile(Config c) { return Path.Combine(Folder(c), "secrets.dat"); }

        // "cert:" names a public certificate (a thumbprint in the Windows certificate store, or a .cer/.pem file). It is not a secret, so it is kept as written.
        public static bool IsReference(string v) { return !string.IsNullOrEmpty(v) && Regex.IsMatch(v, "^(secret|env|cred|cmd|cert):", RegexOptions.IgnoreCase); }
        public static string Describe(string v)
        {
            if (string.IsNullOrEmpty(v)) return "";
            if (v.StartsWith("secret:", StringComparison.OrdinalIgnoreCase)) return "(stored encrypted)";
            if (v.StartsWith("cmd:", StringComparison.OrdinalIgnoreCase)) return "(from a command)";
            return IsReference(v) ? v : "(not yet stored)";
        }

        static Dictionary<string, string> Load(Config c)
        {
            try { if (File.Exists(StoreFile(c))) return new JavaScriptSerializer().Deserialize<Dictionary<string, string>>(File.ReadAllText(StoreFile(c), Encoding.UTF8)) ?? new Dictionary<string, string>(); } catch { }
            return new Dictionary<string, string>();
        }
        static void Save(Config c, Dictionary<string, string> d)
        {
            Directory.CreateDirectory(Folder(c));
            int code; Sys.Run(Path.Combine(Environment.SystemDirectory, "icacls.exe"), "\"" + Folder(c) + "\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F", 20000, out code);   // SYSTEM and administrators only
            File.WriteAllText(StoreFile(c), new JavaScriptSerializer().Serialize(d), Encoding.UTF8);
        }

        // Encrypts a value into Grudge's store and returns the reference to keep in the settings file.
        public static string Store(Config c, string value)
        {
            Dictionary<string, string> d = Load(c); string id = Guid.NewGuid().ToString("N").Substring(0, 12);
            d[id] = Convert.ToBase64String(System.Security.Cryptography.ProtectedData.Protect(Encoding.UTF8.GetBytes(value), Entropy, System.Security.Cryptography.DataProtectionScope.LocalMachine));
            Save(c, d); return "secret:" + id;
        }
        // Drops stored values nothing refers to any more.
        public static void Prune(Config c, IEnumerable<string> inUse)
        {
            Dictionary<string, string> d = Load(c); if (d.Count == 0) return;
            HashSet<string> keep = new HashSet<string>(inUse.Where(r => r != null && r.StartsWith("secret:", StringComparison.OrdinalIgnoreCase)).Select(r => r.Substring(7)));
            foreach (string id in d.Keys.ToList()) if (!keep.Contains(id)) d.Remove(id);
            Save(c, d);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct CREDENTIAL { public int Flags; public int Type; public string TargetName; public string Comment; public long LastWritten; public int BlobSize; public IntPtr Blob; public int Persist; public int AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }
        [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CredRead(string target, int type, int flags, out IntPtr credential);
        [DllImport("advapi32.dll")] static extern void CredFree(IntPtr credential);

        // Turns a reference into the real value. A plain value is returned as it is. Results are remembered for ten minutes.
        public static string Resolve(Config c, string v, out string error)
        {
            error = null; if (string.IsNullOrEmpty(v) || !IsReference(v)) return v;
            if (v.StartsWith("cert:", StringComparison.OrdinalIgnoreCase)) return v;
            lock (cache) { KeyValuePair<DateTime, string> hit; if (cache.TryGetValue(v, out hit) && (DateTime.Now - hit.Key).TotalMinutes < 10) return hit.Value; }
            string kind = v.Substring(0, v.IndexOf(':')).ToLowerInvariant(), arg = v.Substring(v.IndexOf(':') + 1).Trim(), value = null;
            try
            {
                if (kind == "secret")
                {
                    string enc; if (!Load(c).TryGetValue(arg, out enc)) { error = "it is not in Grudge's encrypted store (or this account may not read the store)"; return null; }
                    value = Encoding.UTF8.GetString(System.Security.Cryptography.ProtectedData.Unprotect(Convert.FromBase64String(enc), Entropy, System.Security.Cryptography.DataProtectionScope.LocalMachine));
                }
                else if (kind == "env") { value = Environment.GetEnvironmentVariable(arg) ?? Environment.GetEnvironmentVariable(arg, EnvironmentVariableTarget.Machine); if (string.IsNullOrEmpty(value)) error = "environment variable " + arg + " is not set"; }
                else if (kind == "cred")
                {
                    IntPtr p; if (!CredRead(arg, 1, 0, out p)) { error = "no credential named '" + arg + "' in Windows Credential Manager for this account"; return null; }
                    try { CREDENTIAL cr = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL)); value = cr.BlobSize > 0 ? Marshal.PtrToStringUni(cr.Blob, cr.BlobSize / 2) : ""; } finally { CredFree(p); }
                }
                else if (kind == "cmd")
                {
                    int code; string outp = Sys.Run(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c " + arg, 20000, out code);
                    value = outp.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0);
                    if (code != 0 || string.IsNullOrEmpty(value)) { error = "the command exited with code " + code + " and gave no value"; return null; }
                }
            }
            catch (Exception ex) { error = ex.Message; return null; }
            if (string.IsNullOrEmpty(value)) { if (error == null) error = "it is empty"; return null; }
            lock (cache) cache[v] = new KeyValuePair<DateTime, string>(DateTime.Now, value);
            return value;
        }
    }

    // Sends alerts to wherever the owner asked for them. Nothing is sent unless a destination has been added in setup.
    public static class Notifier
    {
        static bool Wants(NotifyTarget t, string level, string kind)
        {
            if (level == "SYSTEM") return t.When == "Health";        // notices about Grudge itself go only to the admin channel(s)
            if (t.When == "Health") return false;
            if (t.When == "All") return true;
            if (t.When == "Decoys") return kind == "canary-read" || kind == "decoy-on-removable";
            return level == "RED";
        }

        // A short message with no alert content, sent as plain text. Used to say "an alert could not be delivered" without leaking what the alert was.
        public static string Notice(Config cfg, NotifyTarget target, string text)
        {
            try
            {
                string why; string address = Secrets.Resolve(cfg, target.Url, out why); if (address == null) return "FAILED could not get its address: " + why;
                if (target.Type == "Slack" || target.Type == "Teams") return Post(address, new Dictionary<string, object> { { "text", text } });
                if (target.Type == "Discord") return Post(address, new Dictionary<string, object> { { "content", text } });
                if (target.Type == "Webhook") return Post(address, new Dictionary<string, object> { { "source", "Grudge" }, { "level", "SYSTEM" }, { "kind", "notice" }, { "summary", text }, { "host", Environment.MachineName }, { "time", DateTime.Now.ToString("o") } });
                return "not sent (this kind of destination cannot carry a notice)";
            }
            catch (Exception ex) { return "FAILED " + ex.Message; }
        }
        static string Post(string url, object body)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST"; req.ContentType = "application/json"; req.Timeout = 4000; req.ReadWriteTimeout = 4000; req.UserAgent = "Grudge";
            byte[] data = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(body));
            using (Stream s = req.GetRequestStream()) s.Write(data, 0, data.Length);
            using (HttpWebResponse r = (HttpWebResponse)req.GetResponse()) return "HTTP " + (int)r.StatusCode;
        }

        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant(); }

        // A webhook with a shared key. Always signed: header X-Grudge-Signature = "sha256=" + HMAC-SHA256(key, body), so the receiver can prove who sent it.
        // With encrypt on, the body is { source, format, iv, data, mac }: AES-256-CBC, then HMAC-SHA256 over iv+data. Keys are derived from the shared key:
        //   encryption key = HMAC-SHA256(shared key, "grudge-enc"),   mac key = HMAC-SHA256(shared key, "grudge-mac").   iv, data and mac are base64.
        static string PostProtected(string url, object message, string sharedKey, bool encrypt)
        {
            byte[] key = Encoding.UTF8.GetBytes(sharedKey);
            byte[] body = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(message));
            if (encrypt)
            {
                byte[] encKey, macKey;
                using (HMACSHA256 h = new HMACSHA256(key)) { encKey = h.ComputeHash(Encoding.UTF8.GetBytes("grudge-enc")); macKey = h.ComputeHash(Encoding.UTF8.GetBytes("grudge-mac")); }
                using (Aes aes = Aes.Create())
                {
                    aes.KeySize = 256; aes.Key = encKey; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7; aes.GenerateIV();
                    byte[] data; using (ICryptoTransform enc = aes.CreateEncryptor()) data = enc.TransformFinalBlock(body, 0, body.Length);
                    byte[] mac; using (HMACSHA256 h = new HMACSHA256(macKey)) mac = h.ComputeHash(aes.IV.Concat(data).ToArray());
                    body = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(new Dictionary<string, object> { { "source", "Grudge" }, { "format", "aes-256-cbc+hmac-sha256" },
                        { "iv", Convert.ToBase64String(aes.IV) }, { "data", Convert.ToBase64String(data) }, { "mac", Convert.ToBase64String(mac) } }));
                }
            }
            string signature; using (HMACSHA256 h = new HMACSHA256(key)) signature = "sha256=" + Hex(h.ComputeHash(body));
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST"; req.ContentType = "application/json"; req.Timeout = 4000; req.ReadWriteTimeout = 4000; req.UserAgent = "Grudge"; req.Headers["X-Grudge-Signature"] = signature;
            using (Stream s = req.GetRequestStream()) s.Write(body, 0, body.Length);
            using (HttpWebResponse r = (HttpWebResponse)req.GetResponse()) return "HTTP " + (int)r.StatusCode + (encrypt ? " (signed, encrypted)" : " (signed)");
        }

        public static X509Certificate2 FindCertificate(string id)
        {
            if (File.Exists(id)) return new X509Certificate2(id);
            string thumb = Regex.Replace(id, "[^0-9A-Fa-f]", "");
            string own = Path.Combine(Paths.InstallDir, "certs", thumb.ToUpperInvariant() + ".cer");       // Grudge's own copy, saved by setup
            if (thumb.Length >= 8 && File.Exists(own)) return new X509Certificate2(own);
            foreach (StoreLocation loc in new StoreLocation[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
                foreach (StoreName name in new StoreName[] { StoreName.TrustedPeople, StoreName.My, StoreName.AddressBook })
                {
                    X509Store store = new X509Store(name, loc);
                    try { store.Open(OpenFlags.ReadOnly); X509Certificate2Collection hit = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, false); if (hit.Count > 0) return hit[0]; }
                    catch { }
                    finally { store.Close(); }
                }
            throw new Exception("no certificate with that thumbprint in the Windows certificate store, and no such file");
        }

        // Encrypts the message to the receiver's public certificate (CMS / PKCS#7 enveloped data, AES-256). Only the holder of the matching private key can read it,
        // and this PC holds nothing secret. Body: { source, format: "cms-enveloped", data: base64 DER }.
        // A receiver can open it with:  openssl cms -decrypt -inform DER -in data.der -inkey private.pem -recip certificate.pem
        // An expired certificate still encrypts safely (the mathematics does not expire), so the alert is sent and a warning is returned;
        // what cannot be done safely - no certificate, or one that cannot encrypt - throws, and the caller sends nothing.
        static string PostToCertificate(string url, object message, string certificateId, out string warning)
        {
            warning = null;
            X509Certificate2 cert = FindCertificate(certificateId);
            if (cert.PublicKey.Oid.Value != "1.2.840.113549.1.1.1") throw new CryptographicException("the receiver certificate has no RSA key, so nothing can be encrypted to it");
            if (cert.NotAfter < DateTime.Now) warning = "the receiver certificate " + cert.Thumbprint.Substring(0, 8) + "... expired on " + cert.NotAfter.ToString("yyyy-MM-dd") + ". The alert was still encrypted to it; replace the certificate in setup.";
            else if ((cert.NotAfter - DateTime.Now).TotalDays < 14) warning = "the receiver certificate " + cert.Thumbprint.Substring(0, 8) + "... expires in " + (int)(cert.NotAfter - DateTime.Now).TotalDays + " day(s).";
            byte[] body = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(message));
            System.Security.Cryptography.Pkcs.EnvelopedCms cms = new System.Security.Cryptography.Pkcs.EnvelopedCms(new System.Security.Cryptography.Pkcs.ContentInfo(body),
                new System.Security.Cryptography.Pkcs.AlgorithmIdentifier(new Oid("2.16.840.1.101.3.4.1.42")));     // AES-256-CBC
            cms.Encrypt(new System.Security.Cryptography.Pkcs.CmsRecipient(cert));
            return Post(url, new Dictionary<string, object> { { "source", "Grudge" }, { "format", "cms-enveloped" }, { "recipient", cert.Thumbprint }, { "data", Convert.ToBase64String(cms.Encode()) } }) + " (encrypted to certificate " + cert.Thumbprint.Substring(0, 8) + "...)";
        }

        public class Result
        {
            public NotifyTarget Target;          // as written in the settings (null for the Windows Event Log)
            public string Type; public bool Ok; public string Message; public string Warning;
            public bool CouldNotProtect;         // the message could not be signed/encrypted as configured, so NOTHING was sent
            public override string ToString() { return Type + ": " + (Ok ? Message : "FAILED " + Message) + (CouldNotProtect ? " (nothing was sent unprotected)" : "") + (Warning == null ? "" : "  WARNING: " + Warning); }
        }
        static Result Fail(NotifyTarget t, string message, bool protect) { Result r = new Result(); r.Target = t; r.Type = t.Type; r.Message = message; r.CouldNotProtect = protect; return r; }

        // One line per destination saying what happened. Web addresses are never written to the log.
        public static List<string> Send(Config cfg, string level, string kind, string summary, List<string> lines) { return SendDetailed(cfg, level, kind, summary, lines).Select(r => r.ToString()).ToList(); }

        // RULE: a destination set up with a key or a certificate never receives the alert unprotected. If protection is not possible, that destination gets nothing.
        public static List<Result> SendDetailed(Config cfg, string level, string kind, string summary, List<string> lines)
        {
            List<Result> results = new List<Result>();
            if (cfg.ScrubSecrets) { summary = Scrub.Text(summary); lines = Scrub.Lines(lines); }
            string host = Environment.MachineName;
            string head = "Grudge " + level + " on " + host + ": " + kind + " - " + summary;
            string detail = lines == null ? "" : string.Join("\n", lines.ToArray()); if (detail.Length > 1500) detail = detail.Substring(0, 1500) + "\n...";
            if (cfg.NotifyEventLog)
            {
                Result ev = new Result(); ev.Type = "Windows Event Log";
                try { EventLog.WriteEntry("Grudge", head + "\r\n\r\n" + detail.Replace("\n", "\r\n"), level == "RED" ? EventLogEntryType.Error : EventLogEntryType.Warning, level == "RED" ? 1002 : level == "SYSTEM" ? 1003 : 1001); ev.Ok = true; ev.Message = "written"; }
                catch (Exception ex) { ev.Message = ex.Message; }
                results.Add(ev);
            }
            List<System.Threading.Tasks.Task> tasks = new List<System.Threading.Tasks.Task>();
            foreach (NotifyTarget target in cfg.Notify ?? new List<NotifyTarget>())
            {
                if (string.IsNullOrEmpty(target.Url) || !Wants(target, level, kind)) continue;
                string why; string address = Secrets.Resolve(cfg, target.Url, out why);
                if (address == null) { lock (results) results.Add(Fail(target, "could not get its address: " + why, false)); continue; }
                if (address.Trim().Length == 0) continue;          // a destination left without an address is simply not in use: no send, no failure
                NotifyTarget t = new NotifyTarget(); t.Type = target.Type; t.Url = address; t.When = target.When; t.Details = target.Details; t.Encrypt = target.Encrypt;
                if (!string.IsNullOrEmpty(target.Key)) { t.Key = Secrets.Resolve(cfg, target.Key, out why); if (t.Key == null) { lock (results) results.Add(Fail(target, "could not get its shared key: " + why, true)); continue; } }
                NotifyTarget original = target;
                string text = t.Details && detail != "" ? head + "\n" + detail : head;
                tasks.Add(System.Threading.Tasks.Task.Factory.StartNew(delegate
                {
                    string outcome; string warn = null; bool sending = false;
                    try
                    {
                        if (t.Type == "Slack") outcome = Post(t.Url, new Dictionary<string, object> { { "text", t.Details && detail != "" ? "*" + head + "*\n```" + detail + "```" : "*" + head + "*" } });
                        else if (t.Type == "Teams") outcome = Post(t.Url, new Dictionary<string, object> { { "text", text.Replace("\n", "<br>") } });
                        else if (t.Type == "Discord") outcome = Post(t.Url, new Dictionary<string, object> { { "content", text.Length > 1900 ? text.Substring(0, 1900) : text } });
                        else if (t.Type == "Canarytoken")
                        {
                            // A Canarytokens "web bug": touching the address makes that service email its owner. It carries only the alert type.
                            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(t.Url); req.Timeout = 4000; req.UserAgent = "Grudge " + level + " " + kind;
                            using (HttpWebResponse r = (HttpWebResponse)req.GetResponse()) outcome = "HTTP " + (int)r.StatusCode;
                        }
                        else if (t.Type == "Syslog")
                        {
                            string[] hp = t.Url.Split(':'); int port = hp.Length > 1 ? int.Parse(hp[1]) : 514;
                            string msg = "<" + (level == "RED" ? 34 : 36) + ">1 " + DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") + " " + host + " Grudge - " + kind + " - " + level + " " + summary;
                            byte[] b = Encoding.UTF8.GetBytes(msg);
                            using (System.Net.Sockets.UdpClient u = new System.Net.Sockets.UdpClient()) u.Send(b, b.Length, hp[0], port);
                            outcome = "sent";
                        }
                        else
                        {
                            Dictionary<string, object> message = new Dictionary<string, object> { { "source", "Grudge" }, { "level", level }, { "kind", kind }, { "summary", summary }, { "host", host },
                                { "time", DateTime.Now.ToString("o") }, { "details", t.Details && lines != null ? lines : new List<string>() } };
                            sending = true;
                            outcome = string.IsNullOrEmpty(t.Key) ? Post(t.Url, message)
                                : t.Key.StartsWith("cert:", StringComparison.OrdinalIgnoreCase) ? PostToCertificate(t.Url, message, t.Key.Substring(5).Trim(), out warn)
                                : PostProtected(t.Url, message, t.Key, t.Encrypt);
                        }
                    }
                    catch (Exception ex)
                    {
                        // A network or server error is a delivery failure. Anything else on a protected destination means the protection itself failed.
                        bool network = ex is WebException || ex is IOException || ex is System.Net.Sockets.SocketException;
                        lock (results) results.Add(Fail(original, ex.Message, sending && !string.IsNullOrEmpty(t.Key) && !network)); return;
                    }
                    Result ok = new Result(); ok.Target = original; ok.Type = t.Type; ok.Ok = true; ok.Message = outcome; ok.Warning = warn;
                    lock (results) results.Add(ok);
                }));
            }
            try { System.Threading.Tasks.Task.WaitAll(tasks.ToArray(), 6000); } catch { }
            lock (results) return results.ToList();
        }
    }

    // Advice for a person working through what Grudge stopped. It only ever says "End it" or "Review": letting something run again is the owner's
    // deliberate choice (Undo), never Grudge's suggestion.
    public static class Triage
    {
        // What is queued to happen at the next restart. Read-only. Updates and installers queue things too, so this informs; it does not accuse.
        public static List<string> RestartRisks()
        {
            List<string> notes = new List<string>();
            try
            {
                using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager"))
                {
                    string[] pend = k == null ? null : k.GetValue("PendingFileRenameOperations") as string[];
                    if (pend != null)
                    {
                        List<string> sources = new List<string>(); for (int i = 0; i < pend.Length; i += 2) if (!string.IsNullOrEmpty(pend[i])) sources.Add(Regex.Replace(pend[i], @"^\*\d+", "").Replace(@"\??\", ""));
                        if (sources.Count > 0) notes.Add(sources.Count + " file change(s) are queued for the next restart (updates and installers do this too), for example: " + string.Join("; ", sources.Distinct().Take(3).ToArray()));
                    }
                    string[] boot = k == null ? null : k.GetValue("BootExecute") as string[];
                    if (boot != null) foreach (string b in boot) if (!string.IsNullOrEmpty(b) && !b.Trim().Equals("autocheck autochk *", StringComparison.OrdinalIgnoreCase)) notes.Add("UNUSUAL: something is set to run before Windows starts at the next boot: " + b);
                }
            }
            catch { }
            return notes;
        }

        public static string Suggest(string path, string kind, bool alive, Config cfg, out string advice)
        {
            string name = string.IsNullOrEmpty(path) ? "this program" : Path.GetFileName(path);
            if (!alive) { advice = name + " is no longer running. Nothing more to do for it here; its file is still at " + path + " if you want to look at it or report it."; return "Gone"; }
            SigInfo sig = Sys.Sig(path); bool signed = sig.Status == "Valid", windows = Sys.IsWindowsPath(path);
            bool userFolder = Engine.IsRiskyPath(path) || Regex.IsMatch(path ?? "", @"\\Users\\", RegexOptions.IgnoreCase);
            string who = signed ? "It is signed by " + sig.Signer + "." : windows ? "It is part of Windows." : "It is NOT signed, so nothing proves who made it.";
            if (kind == "remote-tool" || kind == "watched-log")
            { advice = "END IT. " + name + " is a remote-control program: it lets someone else see and use this PC. " + who + " Unless you installed it yourself and were expecting someone to connect, end it, then uninstall it (Settings > Apps) once things are calm."; return "End it"; }
            if (kind == "flagged-download-run" || kind == "bad-download")
            { advice = "END IT. Grudge had already judged this file to be not what it claims to be, and it was started anyway. " + who + " End it. Do not open the file again; keep it for a report or delete it."; return "End it"; }
            if (windows)
            {
                advice = "REVIEW. " + name + " is a Windows tool (a command shell or script host). The tool itself is harmless; what matters is what it was told to do and what started it. Read the command and \"Launched by\" in the alert. "
                    + "If you did not start it, or the command means nothing to you, end it. Ending it loses nothing: it can always be opened again."; return "Review";
            }
            if (!signed || userFolder)
            {
                advice = "END IT. " + who + (userFolder ? " It was running from a folder any program can write to (" + Path.GetDirectoryName(path) + "), which is where malware puts itself." : "")
                    + " If this is something you built or installed yourself, you will recognise the name and location; otherwise end it. The file is not deleted, so it can still be examined."; return "End it";
            }
            if (kind == "canary-read")
            {
                advice = "REVIEW. " + who + " It is installed normally, but it opened one of your decoy files. Did you open that decoy yourself just before the alert? If yes, this was you. "
                    + "If not, something else was driving this program: end it, and start it again only after the rest of this list is dealt with."; return "Review";
            }
            advice = "REVIEW. " + who + " It is installed in " + Path.GetDirectoryName(path) + ". If you installed it and were using it, it is probably legitimate and was caught up in the lockdown. If you do not recognise it, end it and uninstall it later.";
            return "Review";
        }
    }

    public class DownloadVerdict { public int Level; public string Summary = ""; public string Sha = ""; public List<string> Notes = new List<string>(); }

    // Vets a downloaded installer without running it: signature, size, where it came from, and winget's copy of the same product.
    public static class Downloads
    {
        static string Norm(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            string t = " " + Regex.Replace(s.ToLowerInvariant(), @"[^\p{L}\p{Nd}]+", " ") + " ";
            t = Regex.Replace(t, @" (inc|incorporated|llc|ltd|limited|corp|corporation|gmbh|co|company|plc|pty|bv|ag|sarl|srl|doo|the)(?= )", "");
            return Regex.Replace(t, @"\s+", " ").Trim();
        }
        static bool NameMatch(string a, string b) { string x = Norm(a), y = Norm(b); return x.Length > 0 && y.Length > 0 && ((" " + x + " ").Contains(" " + y + " ") || (" " + y + " ").Contains(" " + x + " ")); }
        // The part of a host name that identifies whose site it is: download.example.com -> example.com, mirror.example.co.uk -> example.co.uk.
        // A few families are folded together because the same owner serves downloads from more than one name.
        static string Site(string host)
        {
            host = (host ?? "").ToLowerInvariant().TrimEnd('.'); string[] p = host.Split('.');
            if (p.Length < 2) return host;
            bool cc = p.Length >= 3 && p[p.Length - 1].Length == 2 && new string[] { "co", "com", "org", "net", "gov", "edu", "ac" }.Contains(p[p.Length - 2]);
            string site = cc ? string.Join(".", p.Skip(p.Length - 3).ToArray()) : string.Join(".", p.Skip(p.Length - 2).ToArray());
            if (site == "githubusercontent.com" || site == "github.io") return "github.com";
            if (site == "gvt1.com" || site == "googleapis.com" || site == "googleusercontent.com") return "google.com";
            if (site == "azureedge.net" || site == "windowsupdate.com" || site == "visualstudio.com" || site == "live.com") return "microsoft.com";
            return site;
        }
        static string VerKey(string v) { Match m = Regex.Match(v ?? "", @"\d+(\.\d+)*"); return m.Success ? Regex.Replace(m.Value, @"(\.0+)+$", "") : ""; }

        static List<string> Winget(string args)
        {
            int code; string text = Sys.Run("winget.exe", args + " --source winget --accept-source-agreements --disable-interactivity", 45000, out code);
            List<string> lines = new List<string>();
            foreach (string raw in text.Split('\n')) { string s = raw; int cr = s.LastIndexOf('\r', Math.Max(0, s.Length - 2)); if (cr >= 0) s = s.Substring(cr + 1); s = s.TrimEnd(); if (s.Trim().Length > 0) lines.Add(s); }
            return lines;
        }

        static void Raise(DownloadVerdict v, int level, string note) { if (level > v.Level) { v.Level = level; v.Summary = note; } v.Notes.Add((level >= 2 ? "[!!] " : level == 1 ? "[!]  " : "") + note); }

        public static DownloadVerdict Check(string file)
        {
            DownloadVerdict v = new DownloadVerdict(); FileInfo fi = new FileInfo(file);
            string signer = ""; try { signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(file)).GetNameInfo(X509NameType.SimpleName, false); } catch { }
            bool valid = signer != "" && Native.SignatureValid(file);
            string product = "", company = "", version = "";
            try { FileVersionInfo vi = FileVersionInfo.GetVersionInfo(file); product = (vi.ProductName ?? "").Trim(); company = (vi.CompanyName ?? "").Trim(); version = vi.ProductVersion ?? ""; } catch { }
            string zone = Native.ReadStream(file, "Zone.Identifier"); string from = ""; List<string> origins = new List<string>();
            if (zone != null)
            {
                Match m = Regex.Match(zone, @"HostUrl=(\S+)"); if (m.Success) { try { from = new Uri(m.Groups[1].Value).Host; } catch { from = m.Groups[1].Value; } origins.Add(from); }
                Match rf = Regex.Match(zone, @"ReferrerUrl=(\S+)"); if (rf.Success) { try { origins.Add(new Uri(rf.Groups[1].Value).Host); } catch { } }
            }
            v.Sha = Sys.Sha256(file).ToLowerInvariant();
            double mb = Math.Round(fi.Length / 1048576.0, 1);
            v.Notes.Add("File: " + file + "  (" + mb + " MB)");
            v.Notes.Add("Signed by: " + (signer == "" ? "nobody" : signer + (valid ? "" : "  (SIGNATURE NOT VALID)")));
            v.Notes.Add("Says it is: " + (product == "" ? "(no product name)" : product) + " by " + (company == "" ? "(no company)" : company) + (version == "" ? "" : ", version " + version));
            v.Notes.Add("Downloaded from: " + (from != "" ? from : zone != null ? "(no address recorded)" : "(no download record on the file)"));
            v.Notes.Add("SHA-256: " + v.Sha);

            if (signer == "") Raise(v, 1, "Not signed. Nothing proves who made this file.");
            else if (!valid) Raise(v, 2, "The signature is not valid. The file may have been altered.");
            if (mb > 300) Raise(v, 1, "Very large (" + mb + " MB). Padding a file is a known trick to avoid virus scanners.");
            if (valid && company != "" && !NameMatch(signer, company)) Raise(v, 1, "It says it is made by '" + company + "' but it is signed by '" + signer + "'.");

            if (product != "" && !product.StartsWith("-") && file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    string q = Regex.Replace(product, "[\"\\r\\n]", " ").Trim();
                    List<string> rows = Winget("search --name \"" + q + "\" --count 30");
                    int sep = rows.FindIndex(l => Regex.IsMatch(l, "^-{10,}$"));
                    List<string[]> exact = new List<string[]>();
                    if (sep >= 1)
                    {
                        MatchCollection cols = Regex.Matches(rows[sep - 1], @"\S+");
                        if (cols.Count >= 3)
                            for (int i = sep + 1; i < rows.Count; i++)
                            {
                                string l = rows[i]; if (l.Length <= cols[2].Index) continue;
                                string name = l.Substring(cols[0].Index, cols[1].Index - cols[0].Index).Trim(), id = l.Substring(cols[1].Index, cols[2].Index - cols[1].Index).Trim();
                                string ver = l.Substring(cols[2].Index).Trim().Split(' ')[0];
                                if (id.Length > 0 && !id.Contains(" ") && string.Equals(name, q, StringComparison.OrdinalIgnoreCase)) exact.Add(new string[] { name, id, ver });
                            }
                    }
                    if (exact.Count > 1) { List<string[]> same = exact.Where(e => VerKey(e[2]) == VerKey(version)).ToList(); if (same.Count == 1) exact = same; }
                    if (exact.Count != 1) v.Notes.Add("winget: no confident match for a product named '" + q + "', so nothing to compare against.");
                    else
                    {
                        List<string> show = Winget("show --id " + exact[0][1] + " --exact");
                        string pub = "", wver = exact[0][2]; List<string> hashes = new List<string>(), homes = new List<string>();
                        foreach (string l in show)
                        {
                            Match p = Regex.Match(l, @"^\s*Publisher:\s*(.+)$"); if (p.Success && pub == "") pub = p.Groups[1].Value.Trim();
                            Match ve = Regex.Match(l, @"^\s*Version:\s*(.+)$"); if (ve.Success) wver = ve.Groups[1].Value.Trim();
                            Match h = Regex.Match(l, @":\s*([0-9a-fA-F]{64})\s*$"); if (h.Success) hashes.Add(h.Groups[1].Value.ToLowerInvariant());
                            foreach (Match u in Regex.Matches(l, @"https?://[^\s""']+")) { try { homes.Add(new Uri(u.Value).Host); } catch { } }      // home page, publisher and installer addresses
                        }
                        // winget keeps older versions too: if this file is not the newest, ask for the hash of its own version
                        if (VerKey(version) != "" && VerKey(version) != VerKey(wver))
                            foreach (string l in Winget("show --id " + exact[0][1] + " --exact --version " + VerKey(version)))
                            { Match h = Regex.Match(l, @":\s*([0-9a-fA-F]{64})\s*$"); if (h.Success) hashes.Add(h.Groups[1].Value.ToLowerInvariant()); }
                        string wsha = hashes.Count > 0 ? hashes[0] : "";
                        v.Notes.Add("winget: " + exact[0][0] + " [" + exact[0][1] + "] version " + wver + ", published by " + (pub == "" ? "unknown" : pub));
                        if (hashes.Contains(v.Sha))
                        {
                            // The strongest evidence there is: byte for byte the file winget distributes. That clears the softer warnings above.
                            v.Level = 0; v.Summary = "the same file winget distributes"; v.Notes.Add("winget: SHA-256 MATCHES. This is the same file winget would install.");
                        }
                        else
                        {
                            bool sameVersion = VerKey(version) != "" && VerKey(version) == VerKey(wver);
                            bool pubMatch = valid && pub != "" && NameMatch(signer, pub);
                            List<string> known = origins.Where(x => !string.IsNullOrEmpty(x)).ToList();
                            bool originRelated = known.Any(x => homes.Any(hh => Site(hh) == Site(x)));
                            if (homes.Count > 0) v.Notes.Add("winget: the real " + q + " comes from " + string.Join(", ", homes.Select(Site).Distinct().Take(4).ToArray()));
                            if (pub != "" && !pubMatch && known.Count > 0 && homes.Count > 0 && !originRelated)
                                Raise(v, 2, "It says it is " + q + ", but it was downloaded from " + Site(known[0]) + " (not where " + q + " is published), it is not the file winget distributes, and it is " + (valid ? "signed by '" + signer + "', not by '" + pub + "'." : "not validly signed."));
                            else if (pub != "" && !pubMatch)
                                // Amber, not "do not run": some genuine software is signed in a person's name (Git is), so this needs a human look.
                                Raise(v, 1, "Signed by " + (valid ? "'" + signer + "'" : "nobody trustworthy") + ", but winget says " + q + " is published by '" + pub + "'" + (sameVersion ? ", and its SHA-256 differs for the same version." : "."));
                            else if (sameVersion && wsha != "") Raise(v, 1, "SHA-256 differs from winget's installer for the same version (" + wver + "). It may be another edition (32/64-bit, exe/msi) or not the real file.");
                            else v.Notes.Add("winget: a different version (" + wver + "), so the SHA-256 cannot be compared; the signer matches the publisher.");
                        }
                    }
                }
                catch (Exception ex) { v.Notes.Add("winget comparison failed: " + ex.Message); }
            }
            if (v.Level == 0) v.Summary = "nothing contradicts";
            return v;
        }
    }

    public class State
    {
        public List<string> Run { get; set; }
        public List<string> Tasks { get; set; }
        public List<string> Exclusions { get; set; }
        public List<string> SystemNet { get; set; }
        public int RealTime { get; set; }      // 1 on, 0 off, -1 unknown
    }

    public interface IAlertSink
    {
        void Amber(string kind, string text);
        void Red(string title, List<string> lines, bool enforce, bool networkCut);
    }

    public class ContainResult { public bool Ok = true; public List<string> Steps = new List<string>(); }

    public class Engine
    {
        public Config Cfg;
        readonly IAlertSink sink;
        State state;
        readonly Dictionary<string, DateTime> dedupe = new Dictionary<string, DateTime>();
        readonly List<KeyValuePair<string, DateTime>> recentRed = new List<KeyValuePair<string, DateTime>>();
        readonly Dictionary<string, int> desktopSeen = new Dictionary<string, int>();
        readonly Dictionary<string, long> logOffsets = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> vendorCache = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int pass; DateTime lastOk = DateTime.MinValue; DateTime lastAudit = DateTime.Now;

        static readonly string[] ProtectedNames = { "System", "Registry", "Idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm",
            "fontdrvhost", "MsMpEng", "NisSrv", "MpDefenderCoreService", "Memory Compression", "Secure System", "LsaIso", "sihost", "ctfmon" };
        const string RemoteProc = @"^(rutserv|rfusclient|rutview|AnyDesk|TeamViewer.*|tv_w32|tv_x64|ScreenConnect.*|ConnectWise.*|SRService|SRManager|SRServer|strwinclt|Splashtop.*|AteraAgent|AgentPackage.*|LogMeIn.*|LMIGuardianSvc|GoToAssist.*|g2ax_.*|rustdesk|vncserver|winvnc.*|tvnserver|uvnc_service|rserver3|DWRCS|DWRCST|client32|meshagent.*|AA_v3|Supremo.*|ZA(Service|Connect).*|RemotePC.*|ngrok|remoting_host|remote_assistance_host|NinjaRMM.*|hvnc.*|tacticalrmm|SimpleHelp.*|fleetdeck.*|level-windows.*|action1.*)$";
        const string RemoteVendor = "Remote Utilities|Usoris|TektonIT|Remote Manipulator|AnyDesk|TeamViewer|ScreenConnect|ConnectWise Control|Splashtop|Atera|LogMeIn|GoTo Resolve|RustDesk|RealVNC|TightVNC|UltraVNC|TigerVNC|Radmin|Famatech|DameWare|NetSupport|MeshCentral|Ammyy|Supremo|Zoho Assist|RemotePC|NinjaOne|SimpleHelp";

        public Engine(Config cfg, IAlertSink sink) { Cfg = cfg; this.sink = sink; Log.Dir = cfg.DataDir; }

        string DataFile(string name) { return Path.Combine(Cfg.DataDir, name); }
        public string JournalPath { get { return DataFile("actions.jsonl"); } }
        public string SelfTestFlag { get { return DataFile("selftest.flag"); } }

        // ------------------------------------------------------------ journal, evidence, undo
        string currentAlert;       // actions taken while handling an alert are tagged with it, so one alert can be undone alone
        public Action<Action> Post = delegate(Action a) { a(); };     // runs work on the engine's own thread
        readonly Dictionary<string, FileSystemWatcher> driveWatchers = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        public Func<Engine, string> TamperCheck;                      // set by the watcher when the locked mode is on

        // The watcher, an Undo started from a window, the guardian and the drill are separate programs that all change the journal.
        // Every change goes through this lock, and nobody writes back a copy of the file they read earlier: that is how actions were once lost.
        static T WithJournalLock<T>(Func<T> work) { return Sys.WithLock<T>("GrudgeJournal", work); }

        void Journal(Dictionary<string, object> e)
        {
            e["Id"] = Guid.NewGuid().ToString("N").Substring(0, 12);
            e["Time"] = DateTime.Now.ToString("o");
            if (currentAlert != null) e["Alert"] = currentAlert;
            string line = new JavaScriptSerializer().Serialize(e) + "\r\n";
            WithJournalLock<int>(delegate { File.AppendAllText(JournalPath, line, Encoding.UTF8); return 0; });
        }

        static string EntryKey(Dictionary<string, object> e)
        {
            object id; if (e.TryGetValue("Id", out id) && id != null) return "id:" + id;
            return new JavaScriptSerializer().Serialize(e);        // records written before entries had ids
        }

        // Takes these records out of the journal. The file is read again inside the lock, so records another copy of Grudge added meanwhile stay.
        void RemoveFromJournal(List<Dictionary<string, object>> gone, bool keepAsUndone)
        {
            if (gone.Count == 0) return;
            JavaScriptSerializer js = new JavaScriptSerializer();
            HashSet<string> keys = new HashSet<string>(gone.Select(EntryKey));
            WithJournalLock<int>(delegate
            {
                List<Dictionary<string, object>> keep = PendingEntries().Where(e => !keys.Contains(EntryKey(e))).ToList();
                if (keep.Count == 0) { if (File.Exists(JournalPath)) File.Delete(JournalPath); }
                else File.WriteAllLines(JournalPath, keep.Select(e => js.Serialize(e)).ToArray(), Encoding.UTF8);
                if (keepAsUndone) File.AppendAllLines(DataFile("actions-undone.jsonl"), gone.Select(e => js.Serialize(e)), Encoding.UTF8);
                return 0;
            });
        }
        static Dictionary<string, object> Entry(string type, params object[] kv)
        {
            Dictionary<string, object> d = new Dictionary<string, object>(); d["Type"] = type;
            for (int i = 0; i + 1 < kv.Length; i += 2) d[(string)kv[i]] = kv[i + 1];
            return d;
        }
        public int PendingActions() { try { return File.Exists(JournalPath) ? File.ReadAllLines(JournalPath).Count(l => l.Trim().Length > 0) : 0; } catch { return 0; } }

        string SaveEvidence(string kind, List<Target> targets, List<string> notes)
        {
            try
            {
                string dir = DataFile("evidence"); Directory.CreateDirectory(dir);
                string file = Path.Combine(dir, DateTime.Now.ToString("yyyyMMdd-HHmmss") + "_" + kind + ".json");
                Dictionary<string, object> doc = new Dictionary<string, object>();
                doc["Time"] = DateTime.Now.ToString("o"); doc["Kind"] = kind; doc["Notes"] = notes; doc["Targets"] = targets;
                File.WriteAllText(file, Json.Pretty(new JavaScriptSerializer().Serialize(doc)), Encoding.UTF8);
                return file;
            }
            catch (Exception ex) { Log.Write("WARN", "could not save evidence: " + ex.Message); return ""; }
        }

        public List<Dictionary<string, object>> PendingEntries()
        {
            List<Dictionary<string, object>> entries = new List<Dictionary<string, object>>();
            try
            {
                if (File.Exists(JournalPath))
                    foreach (string line in File.ReadAllLines(JournalPath, Encoding.UTF8))
                    { if (line.Trim().Length == 0) continue; try { entries.Add(new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(line)); } catch { } }
            }
            catch { }
            return entries;
        }

        // Drops "suspended program" records whose program has since exited, so the list only shows what is really still held.
        public int PruneStale()
        {
            List<Dictionary<string, object>> all = PendingEntries(); if (all.Count == 0) return 0;
            List<Dictionary<string, object>> gone = new List<Dictionary<string, object>>(); int dropped = 0;
            foreach (Dictionary<string, object> e in all)
            {
                bool stale = false;
                try
                {
                    if (Convert.ToString(e["Type"]) == "suspend")
                    {
                        int id = Convert.ToInt32(e["ProcId"]); string started = e.ContainsKey("Started") ? Convert.ToString(e["Started"]) : "";
                        ProcRow p = Sys.Processes("ProcessId=" + id).FirstOrDefault();
                        stale = p == null || (started != "" && p.Started.ToString("yyyy-MM-dd HH:mm:ss") != started);
                        if (stale) Log.Write("INFO", "pid " + id + " [" + (e.ContainsKey("Path") ? e["Path"] : "") + "] was suspended by Grudge and has since exited; removed from the contained list");
                    }
                }
                catch { }
                if (stale) { dropped++; gone.Add(e); }
            }
            if (dropped > 0) { try { RemoveFromJournal(gone, false); } catch { } }
            return dropped;
        }

        // Triage: end one program that Grudge itself has suspended. Refuses anything that is not on the contained list (so it cannot be used to kill arbitrary programs).
        // The file on disk is left alone.
        public bool EndContained(int procId, out string message)
        {
            Dictionary<string, object> entry = PendingEntries().FirstOrDefault(e => Convert.ToString(e["Type"]) == "suspend" && Convert.ToInt32(e["ProcId"]) == procId);
            if (entry == null) { message = "That program is not one Grudge has suspended, so Grudge will not end it."; return false; }
            ProcRow p = Sys.Processes("ProcessId=" + procId).FirstOrDefault(); string started = entry.ContainsKey("Started") ? Convert.ToString(entry["Started"]) : "";
            if (p == null || (started != "" && p.Started.ToString("yyyy-MM-dd HH:mm:ss") != started)) { PruneStale(); message = "It had already exited."; return true; }
            try { Process.GetProcessById(procId).Kill(); } catch (Exception ex) { message = "Windows would not end it: " + ex.Message; return false; }
            Log.Write("TRIAG", "ended " + p.Name + " (pid " + procId + ") [" + p.Path + "] at the owner's request. The file was not deleted.");
            System.Threading.Thread.Sleep(500); PruneStale();
            message = p.Name + " was ended. Its file is still at " + p.Path + "."; return true;
        }

        public int Undo() { return Undo(null); }
        public int Undo(string alertId) { List<string> notes; return Undo(alertId, false, out notes); }

        public string OwnerKey;       // the passphrase key, when the owner gave it to the command that is running (locked mode). Never written to the log.

        static string Describe(Dictionary<string, object> e)
        {
            return string.Join("  ", e.Where(k => k.Key != "Time" && k.Key != "Alert" && k.Key != "Id").Select(k => k.Key + "=" + k.Value).ToArray());
        }

        // Reverses what Grudge did: everything (alertId null) or only the actions taken for one alert.
        // A record leaves the journal only when its action was reversed or has nothing left to reverse. One that fails stays, so Undo can be pressed again,
        // and its alert stays open instead of being marked "undone" with something still switched off.
        // keepExclusionsRemoved: Defender exclusions Grudge removed are left removed and listed in notes (used when ending a lockdown).
        public int Undo(string alertId, bool keepExclusionsRemoved, out List<string> notes)
        {
            notes = new List<string>(); int n = 0, failed = 0;
            List<Dictionary<string, object>> entries = PendingEntries().Where(e => alertId == null || (e.ContainsKey("Alert") && Convert.ToString(e["Alert"]) == alertId)).ToList();
            List<Dictionary<string, object>> done = new List<Dictionary<string, object>>();
            entries.Reverse();
            foreach (Dictionary<string, object> e in entries)
            {
                string type = "";
                try
                {
                    type = Convert.ToString(e["Type"]); bool counted;
                    if (UndoOne(e, type, keepExclusionsRemoved, notes, out counted)) { done.Add(e); if (counted) n++; }
                    else { failed++; notes.Add("STILL IN FORCE: " + Describe(e)); Log.Write("WARN", "undo could not reverse: " + Describe(e)); }
                }
                catch (Exception ex) { failed++; notes.Add("STILL IN FORCE: " + Describe(e) + "  (" + ex.Message + ")"); Log.Write("WARN", "undo of one action failed (" + type + "): " + ex.Message); }
            }
            if (alertId == null)
            {
                try { foreach (string r in Sys.FirewallGrudgeRules()) Sys.FirewallRemove(r); } catch { }   // no Grudge rule survives a full undo
                try { foreach (string s in RestoreKillState()) { notes.Add(s); if (s.StartsWith("STILL IN FORCE")) failed++; else n++; } }
                catch (Exception ex) { Log.Write("WARN", "could not check the kill-switch record: " + ex.Message); }
            }
            try { RemoveFromJournal(done, true); } catch (Exception ex) { Log.Write("WARN", "could not update the action list: " + ex.Message); }
            try
            {
                // an alert is closed only when nothing it did is still in force
                HashSet<string> still = new HashSet<string>(PendingEntries().Where(e => e.ContainsKey("Alert")).Select(e => Convert.ToString(e["Alert"])));
                if (alertId != null) { if (!still.Contains(alertId)) AlertStore.SetStatus(alertId, "undone"); else Log.Write("WARN", "alert " + alertId + " stays open: part of what Grudge did for it is still in force"); }
                else if (still.Count == 0 && failed == 0) AlertStore.SetStatus(null, "undone");
                else foreach (AlertRecord a in AlertStore.Load().Where(a => a.Status == "open" && a.Level == "RED" && !still.Contains(a.Id)).ToList()) AlertStore.SetStatus(a.Id, "undone");
            }
            catch { }
            Log.Write("UNDO", "undo finished: " + n + " action(s) reversed" + (failed > 0 ? ", " + failed + " COULD NOT be reversed and stay on the list" : "") + (alertId == null ? "" : " for alert " + alertId));
            return n;
        }

        static bool RestoreBluetooth(string mode)
        {
            int code;
            using (ManagementObject svc = new ManagementObject("Win32_Service.Name='bthserv'")) svc.InvokeMethod("ChangeStartMode", new object[] { mode });
            Sys.Run(Path.Combine(Environment.SystemDirectory, "net.exe"), "start bthserv", 30000, out code);
            using (ManagementObject svc = new ManagementObject("Win32_Service.Name='bthserv'")) { svc.Get(); return Convert.ToString(svc["StartMode"]) != "Disabled"; }
        }

        // Reverses one recorded action. True = the record can be closed. counted = something was really changed back.
        // The journal sits in a folder only administrators can write, but values from it are still checked before they reach a command line.
        bool UndoOne(Dictionary<string, object> e, string type, bool keepExclusionsRemoved, List<string> notes, out bool counted)
        {
            counted = true;
            if (type == "btservice")
            {
                string mode = Convert.ToString(e["StartMode"]) == "Auto" ? "Automatic" : "Manual";
                if (!RestoreBluetooth(mode)) return false;
                Log.Write("UNDO", "Bluetooth service restored (" + mode + ") and started"); return true;
            }
            if (type == "mpexclusion")
            {
                string param = Convert.ToString(e["Param"]), value = Convert.ToString(e["Value"]);
                string kind = param == "ExclusionProcess" ? "process" : param == "ExclusionExtension" ? "extension" : param == "ExclusionPath" ? "path" : null;
                if (kind == null) { Log.Write("WARN", "an exclusion record of an unknown type was closed without doing anything: " + param); counted = false; return true; }
                if (keepExclusionsRemoved)
                {
                    counted = false; notes.Add("Left removed: the Defender exclusion for " + value + ". Add it again in Windows Security if you want it back.");
                    Log.Write("UNDO", "Defender exclusion left removed: " + value); return true;
                }
                // so the watcher does not flag Undo's own change as a new exclusion. (A locked watcher only listens when the passphrase key comes with it.)
                if (!Cfg.Locked || !string.IsNullOrEmpty(OwnerKey)) OwnerControl.Write(Cfg, OwnerKey, 60, false, new string[] { kind + ": " + value });
                int rc; Sys.Run(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -Command \"Add-MpPreference -" + param + " '" + value.Replace("'", "''") + "'\"", 60000, out rc);
                if (state != null && state.Exclusions != null) { state.Exclusions = Snapshot().Exclusions; SaveState(); }       // so putting it back is not flagged as new
                Log.Write("UNDO", "Defender exclusion put back: " + value + " (exit " + rc + ")"); return rc == 0;
            }
            if (type == "rdp")
            {
                using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server", true))
                    if (k != null) k.SetValue("fDenyTSConnections", Convert.ToInt32(e["Previous"]) == 0 ? 0 : 1, RegistryValueKind.DWord);
                Log.Write("UNDO", "Remote Desktop setting put back as it was (it had been switched on before the lockdown)"); return true;
            }
            if (type == "fwpolicy")
            {
                string restore = Convert.ToString(e["Restore"]);
                if (!Regex.IsMatch(restore, "^(blockinbound|blockinboundalways|allowinbound|notconfigured),(allowoutbound|blockoutbound|notconfigured)$")) restore = "blockinbound,allowoutbound";
                int code; Sys.Run(Path.Combine(Environment.SystemDirectory, "netsh.exe"), "advfirewall set allprofiles firewallpolicy " + restore, 20000, out code);
                Log.Write("UNDO", "firewall back to normal: incoming blocked unless allowed, outgoing allowed (exit " + code + ")"); return code == 0;
            }
            if (type == "volume")
            {
                string letter = Convert.ToString(e["Letter"]), volume = Convert.ToString(e["Volume"]); string mv = Path.Combine(Environment.SystemDirectory, "mountvol.exe"); int code;
                if (!Regex.IsMatch(letter, "^[A-Za-z]:$") || !Regex.IsMatch(volume, @"^\\\\\?\\Volume\{[0-9A-Fa-f-]+\}\\$")) { Log.Write("WARN", "a drive record that does not look right was closed without doing anything"); counted = false; return true; }
                Sys.Run(mv, letter + " " + volume, 20000, out code);
                if (code == 0) { Log.Write("UNDO", "drive " + letter + " mounted again"); return true; }
                if (Sys.Run(mv, "", 20000, out code).IndexOf(volume, StringComparison.OrdinalIgnoreCase) < 0) { Log.Write("UNDO", "drive " + letter + " has been unplugged, nothing to mount"); counted = false; return true; }
                return Directory.Exists(letter + "\\");
            }
            if (type == "adapter")
            {
                string name = Convert.ToString(e["Name"]); List<string> present = Sys.PhysicalAdapters(false);
                if (name.Contains("\"") || (present.Count > 0 && !present.Contains(name, StringComparer.OrdinalIgnoreCase))) { Log.Write("UNDO", "network adapter '" + name + "' is no longer present, nothing to enable"); counted = false; return true; }
                if (!Sys.SetAdapter(name, true)) return false;
                Log.Write("UNDO", "network adapter '" + name + "' enabled"); return true;
            }
            if (type == "suspend")
            {
                int id = Convert.ToInt32(e["ProcId"]); string started = e.ContainsKey("Started") ? Convert.ToString(e["Started"]) : "";
                ProcRow p = Sys.Processes("ProcessId=" + id).FirstOrDefault();
                bool same = p != null && (started == "" || p.Started.ToString("yyyy-MM-dd HH:mm:ss") == started);
                if (!same) { Log.Write("UNDO", "pid " + id + " [" + e["Path"] + "] is no longer running, nothing to resume"); counted = false; return true; }
                if (!Native.Resume(id)) return false;
                Log.Write("UNDO", "resumed pid " + id + " [" + e["Path"] + "]"); return true;
            }
            if (type == "firewall")
            {
                string rule = Convert.ToString(e["Rule"]);
                if (!rule.StartsWith("Grudge block ")) { counted = false; return true; }
                try { Sys.FirewallRemove(rule); } catch { }
                bool gone = true; try { gone = !Sys.FirewallGrudgeRules().Contains(rule); } catch { }
                if (gone) Log.Write("UNDO", "removed firewall rule '" + rule + "'");
                return gone;
            }
            if (type == "service")
            {
                string name = Convert.ToString(e["Name"]).Replace("'", ""); string mode = Convert.ToString(e["StartMode"]) == "Auto" ? "Automatic" : "Manual";
                try { using (ManagementObject svc = new ManagementObject("Win32_Service.Name='" + name + "'")) svc.InvokeMethod("ChangeStartMode", new object[] { mode }); }
                catch (ManagementException mx) { if (mx.ErrorCode != ManagementStatus.NotFound) throw; Log.Write("UNDO", "service " + name + " is no longer installed, nothing to restore"); counted = false; return true; }
                Log.Write("UNDO", "service " + name + " start type back to " + mode); return true;
            }
            if (type == "runkey")
            {
                string hive = Convert.ToString(e["Hive"]); string sub = Convert.ToString(e["Key"]);
                if (!Regex.IsMatch(sub, @"\\CurrentVersion\\Run(Once)?$", RegexOptions.IgnoreCase)) { counted = false; return true; }
                RegistryKey root = RegistryKey.OpenBaseKey(hive == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine, RegistryView.Registry64);
                using (RegistryKey k = root.OpenSubKey(sub, true)) { if (k != null) k.SetValue(Convert.ToString(e["Name"]), Convert.ToString(e["Value"])); }
                Log.Write("UNDO", "restored startup entry '" + e["Name"] + "'"); return true;
            }
            if (type == "task")
            {
                string path = Convert.ToString(e["TaskPath"]); counted = false;
                foreach (dynamic t in Sys.AllTasks()) { if ((string)t.Path == path) { t.Enabled = true; Log.Write("UNDO", "re-enabled task " + path); counted = true; } }
                return true;
            }
            Log.Write("WARN", "an action record of an unknown type was closed without doing anything: " + type); counted = false; return true;
        }

        // ---- the kill-switch record: what the kill switch switched off, written BEFORE each step and kept apart from the journal.
        // It belongs to the lockdown, not to any one alert, so "End lockdown" and "Undo everything" can put the network back even if the journal is incomplete.
        string KillStatePath { get { return DataFile("killswitch.json"); } }
        public string FirewallExportPath { get { return DataFile("firewall-before-killswitch.wfw"); } }
        Dictionary<string, object> LoadKillState()
        {
            try { if (File.Exists(KillStatePath)) return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(KillStatePath, Encoding.UTF8)); } catch { }
            return null;
        }
        static List<string> KillAdapters(Dictionary<string, object> ks)
        {
            List<string> names = new List<string>(); object o;
            if (ks != null && ks.TryGetValue("Adapters", out o) && o is System.Collections.IEnumerable && !(o is string)) foreach (object x in (System.Collections.IEnumerable)o) names.Add(Convert.ToString(x));
            return names;
        }
        void NoteKillState(IEnumerable<string> adapters, string bluetoothMode, bool firewall)
        {
            try
            {
                WithJournalLock<int>(delegate
                {
                    Dictionary<string, object> ks = LoadKillState();
                    if (ks == null)
                    {
                        ks = new Dictionary<string, object>(); ks["Time"] = DateTime.Now.ToString("o");
                        // A copy of every firewall rule as it stood before the kill switch touched anything. Grudge's own Undo does not need it;
                        // it is there so nobody has to press "Restore defaults" in Windows Firewall (which deletes every custom rule) to get back online.
                        int code; try { if (File.Exists(FirewallExportPath)) File.Delete(FirewallExportPath); } catch { }
                        Sys.Run(Path.Combine(Environment.SystemDirectory, "netsh.exe"), "advfirewall export \"" + FirewallExportPath + "\"", 30000, out code);
                    }
                    List<string> names = KillAdapters(ks);
                    if (adapters != null) foreach (string a in adapters) if (!names.Contains(a, StringComparer.OrdinalIgnoreCase)) names.Add(a);
                    ks["Adapters"] = names;
                    if (bluetoothMode != null && !ks.ContainsKey("Bluetooth")) ks["Bluetooth"] = bluetoothMode;
                    if (firewall) ks["Firewall"] = true;
                    File.WriteAllText(KillStatePath, new JavaScriptSerializer().Serialize(ks), Encoding.UTF8);
                    return 0;
                });
            }
            catch (Exception ex) { Log.Write("WARN", "could not write the kill-switch record: " + ex.Message); }
        }

        // Puts back anything in the kill-switch record that is still switched off, looking at how the PC is now. The record is deleted once all of it is back.
        List<string> RestoreKillState()
        {
            List<string> steps = new List<string>(); Dictionary<string, object> ks = LoadKillState(); if (ks == null) return steps;
            bool clean = true; string netsh = Path.Combine(Environment.SystemDirectory, "netsh.exe");
            List<string> present = Sys.PhysicalAdapters(false), up = Sys.PhysicalAdapters(true);
            foreach (string a in KillAdapters(ks))
            {
                if (a.Contains("\"") || !present.Contains(a, StringComparer.OrdinalIgnoreCase) || up.Contains(a, StringComparer.OrdinalIgnoreCase)) continue;
                if (Sys.SetAdapter(a, true)) { steps.Add("network adapter '" + a + "' enabled (from the kill-switch record)"); Log.Write("UNDO", "network adapter '" + a + "' enabled (from the kill-switch record)"); }
                else { clean = false; steps.Add("STILL IN FORCE: network adapter '" + a + "' could not be enabled. Settings > Network & internet > Advanced network settings > Enable."); }
            }
            object bt;
            if (ks.TryGetValue("Bluetooth", out bt))
            {
                try
                {
                    string now; using (ManagementObject svc = new ManagementObject("Win32_Service.Name='bthserv'")) { svc.Get(); now = Convert.ToString(svc["StartMode"]); }
                    if (now == "Disabled")
                    {
                        string mode = Convert.ToString(bt) == "Auto" ? "Automatic" : "Manual";
                        if (RestoreBluetooth(mode)) { steps.Add("Bluetooth service restored (" + mode + ") (from the kill-switch record)"); Log.Write("UNDO", "Bluetooth service restored (" + mode + ") (from the kill-switch record)"); }
                        else { clean = false; steps.Add("STILL IN FORCE: the Bluetooth service is still disabled. In services.msc set \"Bluetooth Support Service\" to Manual and start it."); }
                    }
                }
                catch (Exception ex) { clean = false; steps.Add("STILL IN FORCE: the Bluetooth service could not be checked (" + ex.Message + ")"); }
            }
            if (ks.ContainsKey("Firewall"))
            {
                int code; string shown = Sys.Run(netsh, "advfirewall show allprofiles firewallpolicy", 20000, out code);
                if (shown.IndexOf("BlockOutbound", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Sys.Run(netsh, "advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound", 20000, out code);
                    if (code == 0) { steps.Add("firewall back to normal (from the kill-switch record)"); Log.Write("UNDO", "firewall back to normal: incoming blocked unless allowed, outgoing allowed (from the kill-switch record)"); }
                    else { clean = false; steps.Add("STILL IN FORCE: the firewall still blocks outgoing traffic. From an administrator prompt: netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"); }
                }
            }
            if (clean) { try { File.Delete(KillStatePath); } catch { } }
            return steps;
        }

        // The owner's way out of a kill switch or lockdown that turned out to be a false alarm: one action that puts everything back and tells the watcher to stand easy.
        // The caller has already asked for the passphrase (locked mode) or a yes (otherwise). Defender exclusions Grudge removed stay removed.
        public List<string> EndLockdown()
        {
            List<string> lines = new List<string>(), notes;
            OwnerControl.Write(Cfg, OwnerKey, 180, true, null);
            Log.Write("UNDO", "END LOCKDOWN asked for by the Windows account " + Environment.UserName + (Cfg.Locked ? " (passphrase given)" : ""));
            int n = Undo(null, true, out notes);
            bool stuck = notes.Any(x => x.StartsWith("STILL IN FORCE")) || PendingActions() > 0;
            lines.Add(stuck ? "The lockdown was ended, but NOT everything could be put back. " + n + " action(s) reversed." : "The lockdown is over. " + n + " action(s) reversed.");
            lines.AddRange(notes);
            lines.Add("");
            try { List<string> off = Sys.PhysicalAdapters(false).Except(Sys.PhysicalAdapters(true)).ToList(); lines.Add("Network adapters: " + (off.Count == 0 ? "all enabled" : "disabled: " + string.Join(", ", off.ToArray()) + " (enable in Settings > Network & internet if that was not your choice)")); } catch { }
            try { using (ManagementObject svc = new ManagementObject("Win32_Service.Name='bthserv'")) { svc.Get(); lines.Add("Bluetooth service: " + svc["State"] + ", start type " + svc["StartMode"]); } } catch { }
            try { int code; string shown = Sys.Run(Path.Combine(Environment.SystemDirectory, "netsh.exe"), "advfirewall show allprofiles firewallpolicy", 20000, out code); lines.Add("Firewall: " + (shown.IndexOf("BlockOutbound", StringComparison.OrdinalIgnoreCase) >= 0 ? "STILL BLOCKING outgoing traffic" : "normal") + ", " + Sys.FirewallGrudgeRules().Count + " Grudge block rule(s) left"); } catch { }
            lines.Add(""); lines.Add("Grudge stays armed. For the next three minutes it shows alerts but does not act, so it cannot re-contain what was just released.");
            foreach (string l in lines) if (l != "") Log.Write("UNDO", "end lockdown - " + l);
            return lines;
        }

        // ------------------------------------------------------------ requests from the owner, handed over by an elevated Grudge command (see OwnerControl)
        DateTime amnestyUntil = DateTime.MinValue; FileSystemWatcher controlWatch;
        readonly Dictionary<string, DateTime> expectedExclusions = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        public void StartControlWatch()
        {
            try
            {
                OwnerControl.EnsureDir(Cfg.DataDir);
                controlWatch = new FileSystemWatcher(OwnerControl.Dir(Cfg.DataDir)); controlWatch.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite;
                controlWatch.Created += delegate(object s, FileSystemEventArgs e) { Post(delegate { ReadControl(); }); };
                controlWatch.Changed += delegate(object s, FileSystemEventArgs e) { Post(delegate { ReadControl(); }); };
                controlWatch.Renamed += delegate(object s, RenamedEventArgs e) { Post(delegate { ReadControl(); }); };
                controlWatch.EnableRaisingEvents = true;
            }
            catch (Exception ex) { Log.Write("WARN", "cannot watch for owner requests (they are still read at every check): " + ex.Message); }
        }

        // Runs on the engine's own thread only.
        public void ReadControl()
        {
            if (!File.Exists(OwnerControl.FilePath(Cfg.DataDir))) return;
            Dictionary<string, object> d = OwnerControl.Take(Cfg.DataDir); if (d == null) return;
            object v; DateTime when = DateTime.MinValue;
            if (!d.TryGetValue("Time", out v) || !DateTime.TryParse(Convert.ToString(v), null, System.Globalization.DateTimeStyles.RoundtripKind, out when) || Math.Abs((DateTime.Now - when).TotalMinutes) > 5)
            { Log.Write("WARN", "an owner request that was out of date was ignored"); return; }
            if (Cfg.Locked)
            {
                string key = d.TryGetValue("Key", out v) ? Convert.ToString(v) : "";
                if (string.IsNullOrEmpty(key) || Pass.Verifier(key) != Cfg.PassVerifier)
                {
                    Log.Write("WARN", "an owner request that did not carry the passphrase was ignored");
                    if (Fresh("control|nopass", 10))
                        Amber("a request to hold Grudge back was ignored", "It did not carry the passphrase, so Grudge carried on as normal.", new List<string> { "Every Grudge command that releases containment asks for the passphrase first, so this request did not come from one.", "Someone or something with administrator rights tried to make Grudge stand down." });
                    return;
                }
            }
            int hold = d.TryGetValue("Hold", out v) ? Math.Max(0, Math.Min(300, Convert.ToInt32(v))) : 0;
            if (hold > 0)
            {
                DateTime until = DateTime.Now.AddSeconds(hold); if (until > Config.HoldUntil) Config.HoldUntil = until;
                Log.Write("INFO", "holding back for " + hold + " seconds while the owner undoes containment: alerts still show, nothing is contained");
            }
            foreach (string ex in OwnerControl.Expected(d)) expectedExclusions[ex] = DateTime.Now.AddMinutes(5);
            if (d.TryGetValue("EndLockdown", out v) && Convert.ToBoolean(v))
            {
                lockdownUntil = DateTime.MinValue; lockdownAlert = null;
                vengeance.Clear(); recentRed.Clear(); probation.Clear(); dismissals.Clear(); shellTimes.Clear();
                amnestyUntil = DateTime.Now.AddMinutes(3);
                Log.Write("INFO", "the owner ended the lockdown: lockdown timer cleared, vengeance meter back to 0");
            }
        }

        // Windows remembers every file that is opened in its "Recent" list, and the Start menu then lists that file's folder each time it is shown.
        // One mistaken click on a decoy would otherwise keep raising red flags. Only shortcuts whose target is exactly a decoy are removed; reading a
        // shortcut does not touch its target.
        public int SweepRecent()
        {
            int removed = 0;
            try
            {
                string recent = Environment.GetFolderPath(Environment.SpecialFolder.Recent); if (string.IsNullOrEmpty(recent) || !Directory.Exists(recent)) return 0;
                List<string> all = Canary.Files(Cfg).Concat(Canary.Folders(Cfg)).Select(p => p.TrimEnd('\\')).ToList(); if (all.Count == 0) return 0;
                HashSet<string> full = new HashSet<string>(all, StringComparer.OrdinalIgnoreCase);
                HashSet<string> leaves = new HashSet<string>(all.Select(p => Path.GetFileName(p)), StringComparer.OrdinalIgnoreCase);
                dynamic shell = null;
                foreach (string lnk in Directory.GetFiles(recent, "*.lnk"))
                {
                    if (!leaves.Contains(Path.GetFileNameWithoutExtension(lnk))) continue;
                    try
                    {
                        if (shell == null) shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
                        string target = Convert.ToString(shell.CreateShortcut(lnk).TargetPath).TrimEnd('\\');
                        if (!full.Contains(target)) continue;
                        File.Delete(lnk); removed++;
                    }
                    catch { }
                }
            }
            catch { }
            if (removed > 0) Log.Write("INFO", "removed " + removed + " shortcut(s) to decoys from the Windows Recent list, so the Start menu does not keep touching them");
            return removed;
        }

        // ------------------------------------------------------------ response
        bool IsProtected(Target t)
        {
            if (t.ProcId <= 4 || t.ProcId == Process.GetCurrentProcess().Id) return true;
            string b = Path.GetFileNameWithoutExtension(t.Name ?? "");
            return ProtectedNames.Any(n => string.Equals(n, b, StringComparison.OrdinalIgnoreCase));
        }
        bool IsSharedApp(Target t)
        {
            if (string.IsNullOrEmpty(t.Path) || t.SigStatus != "Valid") return false;
            string leaf = Path.GetFileName(t.Path);
            return Cfg.SharedApps.Any(n => string.Equals(n, leaf, StringComparison.OrdinalIgnoreCase));
        }

        public ContainResult Contain(Target t, bool enforce)
        {
            ContainResult r = new ContainResult();
            string label = t.Name + " (pid " + t.ProcId + ")";
            if (!t.Alive) r.Steps.Add(label + " had already exited");
            else if (IsProtected(t)) { r.Steps.Add(label + " is a protected Windows process: NOT suspended"); r.Ok = false; }
            else if (!enforce) r.Steps.Add("would suspend " + label);
            else if (Native.Suspend(t.ProcId)) { Journal(Entry("suspend", "ProcId", t.ProcId, "Path", t.Path, "Started", t.Started)); r.Steps.Add("suspended " + label); }
            else { r.Steps.Add("COULD NOT suspend " + label); r.Ok = false; }

            string skip = "";
            if (string.IsNullOrEmpty(t.Path)) skip = "its file path is unknown";
            else if (Sys.IsWindowsPath(t.Path)) skip = "it is a Windows system program";
            else if (IsSharedApp(t)) skip = "it is a signed app you use (" + Path.GetFileName(t.Path) + ")";
            if (skip != "") { r.Steps.Add("no firewall block or startup change because " + skip); return r; }
            if (!enforce)
            {
                r.Steps.Add("would block " + t.Path + " in the firewall (in and out)");
                r.Steps.Add("would disable its service / startup entry / scheduled task, if it has one");
                return r;
            }

            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            foreach (bool outbound in new bool[] { true, false })
            {
                string dir = outbound ? "Outbound" : "Inbound";
                string rule = "Grudge block " + dir + " - " + Path.GetFileName(t.Path) + " - " + stamp;
                try { Sys.FirewallBlock(rule, t.Path, outbound); Journal(Entry("firewall", "Rule", rule)); r.Steps.Add("firewall: blocked " + dir + " for " + t.Path); }
                catch (Exception ex) { r.Steps.Add("COULD NOT add " + dir + " firewall block: " + ex.Message); r.Ok = false; }
            }

            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name,ProcessId,PathName,StartMode FROM Win32_Service"))
                    foreach (ManagementObject o in s.Get())
                    {
                        string pathName = Convert.ToString(o["PathName"]); string mode = Convert.ToString(o["StartMode"]);
                        bool hit = (t.Alive && Convert.ToInt32(o["ProcessId"]) == t.ProcId) || pathName.IndexOf(t.Path, StringComparison.OrdinalIgnoreCase) >= 0;
                        if (!hit || mode == "Disabled") continue;
                        o.InvokeMethod("ChangeStartMode", new object[] { "Disabled" });
                        Journal(Entry("service", "Name", Convert.ToString(o["Name"]), "StartMode", mode));
                        r.Steps.Add("service " + o["Name"] + ": start type " + mode + " -> Disabled");
                    }
            }
            catch (Exception ex) { r.Steps.Add("could not check services: " + ex.Message); }

            foreach (string[] rk in RunKeys)
            {
                try
                {
                    RegistryKey root = RegistryKey.OpenBaseKey(rk[0] == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine, RegistryView.Registry64);
                    using (RegistryKey k = root.OpenSubKey(rk[1], true))
                    {
                        if (k == null) continue;
                        foreach (string name in k.GetValueNames())
                        {
                            string val = Convert.ToString(k.GetValue(name));
                            if (val.IndexOf(t.Path, StringComparison.OrdinalIgnoreCase) < 0) continue;
                            Journal(Entry("runkey", "Hive", rk[0], "Key", rk[1], "Name", name, "Value", val));
                            k.DeleteValue(name);
                            r.Steps.Add("startup entry '" + name + "' removed (saved for undo)");
                        }
                    }
                }
                catch (Exception ex) { r.Steps.Add("could not check a startup key: " + ex.Message); }
            }

            foreach (dynamic task in Sys.AllTasks())
            {
                try
                {
                    if (!(bool)task.Enabled) continue;
                    if (Sys.TaskActions(task).IndexOf(t.Path, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    string path = (string)task.Path; task.Enabled = false;
                    Journal(Entry("task", "TaskPath", path)); r.Steps.Add("scheduled task " + path + " disabled");
                }
                catch { }
            }
            return r;
        }

        public List<string> KillSwitch(bool enforce)
        {
            List<string> steps = new List<string>();
            if (Cfg.KillNetwork)
            {
                List<string> adapters = Sys.PhysicalAdapters(true);
                if (adapters.Count == 0) steps.Add("kill switch: no enabled network adapters found");
                if (enforce && adapters.Count > 0) NoteKillState(adapters, null, false);
                foreach (string a in adapters)
                {
                    if (!enforce) { steps.Add("would disable network adapter '" + a + "'"); continue; }
                    if (Sys.SetAdapter(a, false)) { Journal(Entry("adapter", "Name", a)); steps.Add("KILL SWITCH: network adapter '" + a + "' disabled"); }
                    else steps.Add("COULD NOT disable adapter '" + a + "'");
                }
            }
            if (Cfg.KillBluetooth)
            {
                try
                {
                    using (ManagementObject svc = new ManagementObject("Win32_Service.Name='bthserv'"))
                    {
                        svc.Get(); string mode = Convert.ToString(svc["StartMode"]); string st = Convert.ToString(svc["State"]);
                        if (mode == "Disabled" && st != "Running") steps.Add("Bluetooth service is already off");
                        else if (!enforce) steps.Add("would stop the Windows Bluetooth service");
                        else
                        {
                            int code; NoteKillState(null, mode, false); Journal(Entry("btservice", "StartMode", mode));
                            svc.InvokeMethod("ChangeStartMode", new object[] { "Disabled" });
                            Sys.Run(Path.Combine(Environment.SystemDirectory, "net.exe"), "stop bthserv /y", 30000, out code);
                            steps.Add("KILL SWITCH: Windows Bluetooth service stopped and disabled");
                        }
                    }
                }
                catch (Exception ex) { steps.Add("could not switch Bluetooth off: " + ex.Message); }
            }
            if (Cfg.KillFirewallLockdown)
            {
                if (!enforce) steps.Add("would set the firewall to block all traffic, in and out");
                else
                {
                    int code; NoteKillState(null, null, true);
                    Sys.Run(Path.Combine(Environment.SystemDirectory, "netsh.exe"), "advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound", 20000, out code);
                    if (code == 0) { Journal(Entry("fwpolicy", "Restore", "blockinbound,allowoutbound")); steps.Add("KILL SWITCH: firewall now blocks all traffic, in and out"); }
                    else steps.Add("COULD NOT lock the firewall down (exit " + code + ")");
                }
            }
            if (steps.Count == 0) steps.Add("kill switch: nothing is selected to switch off");
            return steps;
        }

        // ---- lockdown: for a while after the top threshold, freeze (never kill) what an intruder would use next ----
        //   - command shells and script hosts that do not descend from a program the owner trusts
        //   - unsigned programs that started in the last 10 minutes from a user-writable folder (malware that works offline, such as ransomware)
        // Everything is only suspended and recorded against the alert, so one Undo releases all of it.
        DateTime lockdownUntil = DateTime.MinValue; string lockdownAlert;
        public bool LockdownActive { get { return DateTime.Now < lockdownUntil; } }

        bool LockdownSuspend(ProcRow p, string why)
        {
            Target t = new Target(); t.ProcId = p.Id; t.Name = p.Name;
            if (IsProtected(t) || string.Equals(p.Path, Paths.InstalledExe, StringComparison.OrdinalIgnoreCase) || string.Equals(p.Path, Paths.ThisExe, StringComparison.OrdinalIgnoreCase)) return false;
            if (!Native.Suspend(p.Id)) return false;
            string keep = currentAlert; currentAlert = lockdownAlert;
            try { Journal(Entry("suspend", "ProcId", p.Id, "Path", p.Path ?? "", "Started", p.Started == DateTime.MinValue ? "" : p.Started.ToString("yyyy-MM-dd HH:mm:ss"))); } finally { currentAlert = keep; }
            Log.Write("RED", "lockdown - suspended " + p.Name + " (pid " + p.Id + "): " + why);
            return true;
        }

        bool LockdownWanted(ProcRow p, Dictionary<int, ProcRow> byId, out string why)
        {
            why = ""; string r;
            if (p.Id == Process.GetCurrentProcess().Id) return false;
            if (IsShell(p.Name)) { why = "a command shell that was not started from a program you trust"; return ClassifyShell(p, byId, out r) != "trusted"; }
            if (IsRiskyPath(p.Path) && p.Started > DateTime.Now.AddMinutes(-10) && Sys.Sig(p.Path).Status != "Valid")
            { why = "an unsigned program started in the last 10 minutes from a user folder"; return ClassifyShell(p, byId, out r) != "trusted"; }
            return false;
        }

        List<string> StartLockdown(bool enforce)
        {
            List<string> steps = new List<string>();
            if (!enforce) { steps.Add("would start a " + Cfg.LockdownMinutes + "-minute lockdown: suspend untrusted command shells, newly started unsigned programs and remote-control programs; block incoming SSH, Remote Desktop, VNC and remote-management ports; switch Remote Desktop and the SSH server off"); return steps; }
            lockdownUntil = DateTime.Now.AddMinutes(Cfg.LockdownMinutes); lockdownAlert = currentAlert;
            List<ProcRow> all = Sys.Processes(null); Dictionary<int, ProcRow> byId = new Dictionary<int, ProcRow>(); foreach (ProcRow x in all) byId[x.Id] = x;
            int shells = 0, programs = 0;
            foreach (ProcRow p in all) { string why; if (LockdownWanted(p, byId, out why) && LockdownSuspend(p, why)) { if (IsShell(p.Name)) shells++; else programs++; } }
            steps.Add("LOCKDOWN for " + Cfg.LockdownMinutes + " minutes: suspended " + shells + " command shell(s) and " + programs + " recently started unsigned program(s). New ones are suspended as they start. Nothing was closed; Undo releases them all.");

            // ---- shut the ways in from outside ----
            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            foreach (int proto in new int[] { 6, 17 })
            {
                string ports = proto == 6 ? "22,23,3389,5900-5910,5985,5986" : "3389";
                string rule = "Grudge block Inbound - remote access ports " + (proto == 6 ? "TCP" : "UDP") + " - " + stamp;
                try { Sys.FirewallBlockPorts(rule, proto, ports); Journal(Entry("firewall", "Rule", rule)); steps.Add("firewall: incoming " + (proto == 6 ? "TCP " : "UDP ") + ports + " blocked (SSH, Telnet, Remote Desktop, VNC, Windows Remote Management)"); }
                catch (Exception ex) { steps.Add("COULD NOT block remote-access ports: " + ex.Message); }
            }
            try
            {
                using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server", true))
                {
                    int deny = k == null ? 1 : Convert.ToInt32(k.GetValue("fDenyTSConnections", 1));
                    if (deny == 0) { k.SetValue("fDenyTSConnections", 1, RegistryValueKind.DWord); Journal(Entry("rdp", "Previous", 0)); steps.Add("Remote Desktop switched off"); }
                }
                int code; string sessions = Sys.Run(Path.Combine(Environment.SystemDirectory, "qwinsta.exe"), "", 15000, out code);
                foreach (Match m in Regex.Matches(sessions, @"rdp-tcp#\d+\s+(\S+)?\s+(\d+)\s+Active", RegexOptions.IgnoreCase))
                { Sys.Run(Path.Combine(Environment.SystemDirectory, "logoff.exe"), m.Groups[2].Value, 20000, out code); steps.Add("remote desktop session " + m.Groups[2].Value + " (" + m.Groups[1].Value + ") signed out"); }
            }
            catch (Exception ex) { steps.Add("could not switch Remote Desktop off: " + ex.Message); }
            try
            {
                using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT Name,StartMode,State FROM Win32_Service WHERE Name='sshd'"))
                    foreach (ManagementObject o in s.Get())
                    {
                        string mode = Convert.ToString(o["StartMode"]); if (mode == "Disabled" && Convert.ToString(o["State"]) != "Running") continue;
                        Journal(Entry("service", "Name", "sshd", "StartMode", mode));
                        o.InvokeMethod("ChangeStartMode", new object[] { "Disabled" }); o.InvokeMethod("StopService", null);
                        steps.Add("SSH server stopped and disabled");
                    }
            }
            catch (Exception ex) { steps.Add("could not stop the SSH server: " + ex.Message); }
            int remote = 0;
            foreach (KeyValuePair<ProcRow, string> rt in RemoteTools(all, true)) if (LockdownSuspend(rt.Key, "a remote-control program (" + rt.Value + ")")) remote++;
            if (remote > 0) steps.Add("suspended " + remote + " remote-control program(s), including any you normally allow");

            try { steps.Add(CheckRestorePoints(true)); } catch { }
            steps.Add("DO NOT RESTART YET. A restart lets anything set to start with Windows run again, and the programs frozen here would come back unfrozen. If you need to stop everything, shut down and leave the PC off.");
            foreach (string risk in Triage.RestartRisks()) steps.Add(risk);
            string shot = SaveStateSnapshot("lockdown"); if (shot != "") steps.Add("a snapshot of everything running was saved: " + shot);

            // ---- is the antivirus still looking? ----
            try
            {
                State s = Snapshot();
                steps.Add("Microsoft Defender real-time protection is " + (s.RealTime == 1 ? "on" : s.RealTime == 0 ? "OFF" : "in an unknown state") + "; " + s.Exclusions.Count + " exclusion(s) are set");
                if (s.RealTime == 0) steps.AddRange(RecoverDefender());
                foreach (string ex in s.Exclusions)
                {
                    if (Cfg.DefenderExclusion && ex.Equals("path: " + Paths.InstallDir, StringComparison.OrdinalIgnoreCase)) continue;
                    List<string> why = new List<string>(); if (!GradeExclusion(ex, why)) continue;
                    steps.Add("RISKY exclusion found: " + ex + "  (" + string.Join(" ", why.ToArray()) + ")");
                    steps.AddRange(RemoveExclusion(ex, true));
                }
            }
            catch (Exception ex) { steps.Add("could not check Defender: " + ex.Message); }
            return steps;
        }

        // A program started while a lockdown is running.
        bool LockdownOnStart(ProcRow p, List<ProcRow> all)
        {
            if (!LockdownActive) return false;
            Dictionary<int, ProcRow> byId = new Dictionary<int, ProcRow>(); foreach (ProcRow x in all) byId[x.Id] = x;
            string why; if (LockdownWanted(p, byId, out why)) LockdownSuspend(p, why);
            return true;
        }

        // The owner pressed "Isolate this PC": fire the kill switch now, whatever the mode. Recorded as an alert so Undo can reconnect it.
        public List<string> IsolateNow()
        {
            AlertRecord rec = new AlertRecord(); rec.Id = Guid.NewGuid().ToString("N").Substring(0, 10); rec.Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            rec.Level = "RED"; rec.Severity = 3; rec.Kind = "manual-isolation"; rec.Summary = "You isolated this PC from the network."; rec.Status = "open"; rec.Enforced = true;
            List<string> steps; bool net = Cfg.KillNetwork;
            currentAlert = rec.Id;
            try { if (!Cfg.KillNetwork && !Cfg.KillFirewallLockdown) Cfg.KillNetwork = true; steps = KillSwitch(true); }      // with nothing chosen in setup, switch the adapters off
            finally { Cfg.KillNetwork = net; currentAlert = null; }
            rec.Lines = new List<string> { rec.Summary }; foreach (string s in steps) { rec.Lines.Add("  - " + s); Log.Write("RED", "manual-isolation - " + s); }
            rec.Lines.Add(""); rec.Lines.Add("Programs keep running and nothing was deleted. To reconnect: Grudge > Contained now > Undo.");
            AlertStore.Add(rec);
            return steps;
        }

        // Takes a removable drive offline (this also aborts a copy in progress). Undo mounts it again.
        List<string> EjectDrive(string root, bool enforce)
        {
            List<string> steps = new List<string>();
            string letter = root.TrimEnd('\\');
            if (!Cfg.EjectUsbOnDecoyCopy) { steps.Add("drive " + letter + " left connected (the eject option is off)"); return steps; }
            if (!enforce) { steps.Add("would eject drive " + letter); return steps; }
            try
            {
                FileSystemWatcher w; if (driveWatchers.TryGetValue(root, out w)) { w.Dispose(); driveWatchers.Remove(root); }
                string mv = Path.Combine(Environment.SystemDirectory, "mountvol.exe"); int code;
                string vol = Sys.Run(mv, letter + " /L", 15000, out code).Trim();
                Sys.Run(mv, letter + " /P", 30000, out code);
                if (code == 0) { Journal(Entry("volume", "Letter", letter, "Volume", vol)); steps.Add("drive " + letter + " ejected (taken offline)"); }
                else steps.Add("COULD NOT eject drive " + letter + " (exit " + code + ")");
            }
            catch (Exception ex) { steps.Add("could not eject drive " + letter + ": " + ex.Message); }
            return steps;
        }

        void WatchRemovableDrives()
        {
            List<string> ready = new List<string>();
            try { foreach (DriveInfo d in DriveInfo.GetDrives()) if (d.DriveType == DriveType.Removable && d.IsReady) ready.Add(d.RootDirectory.FullName); } catch { }
            foreach (string gone in driveWatchers.Keys.Where(k => !ready.Contains(k, StringComparer.OrdinalIgnoreCase)).ToList()) { try { driveWatchers[gone].Dispose(); } catch { } driveWatchers.Remove(gone); }
            foreach (string root in ready)
            {
                if (driveWatchers.ContainsKey(root)) continue;
                try
                {
                    FileSystemWatcher w = new FileSystemWatcher(root); w.IncludeSubdirectories = true; w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName;
                    string r = root;
                    w.Created += delegate(object s, FileSystemEventArgs e) { string p = e.FullPath; Post(delegate() { OnRemovableFile(r, p); }); };
                    w.Renamed += delegate(object s, RenamedEventArgs e) { string p = e.FullPath; Post(delegate() { OnRemovableFile(r, p); }); };
                    w.EnableRaisingEvents = true; driveWatchers[root] = w;
                }
                catch { }
            }
        }

        void OnRemovableFile(string root, string fullPath)
        {
            string leaf = Path.GetFileName(fullPath);
            bool decoy = Canary.Files(Cfg).Any(f => string.Equals(Path.GetFileName(f), leaf, StringComparison.OrdinalIgnoreCase))
                || Canary.Folders(Cfg).Any(f => string.Equals(Path.GetFileName(f.TrimEnd('\\')), leaf, StringComparison.OrdinalIgnoreCase));
            if (!decoy || !Fresh("usb|" + root, 5)) return;
            string r = root;
            Red("decoy-on-removable", "A decoy was copied to the removable drive " + root.TrimEnd('\\') + ".", new List<Target>(),
                new List<string> { "Copied item: " + fullPath, "Someone at this PC (or a program) is copying your files to a USB drive." }, true,
                delegate(bool enforce) { return EjectDrive(r, enforce); });
        }

        // ------------------------------------------------------------ vengeance meter: trouble adds up
        // Each alert adds points (amber 10, red 40, tampering 100). Points older than 30 minutes drop off.
        // When the total reaches the threshold the kill switch fires even if every alert was the same kind.
        readonly List<KeyValuePair<DateTime, int>> vengeance = new List<KeyValuePair<DateTime, int>>();
        public int Vengeance
        {
            get { DateTime cut = DateTime.Now.AddMinutes(-30); vengeance.RemoveAll(v => v.Key < cut); return vengeance.Sum(v => v.Value); }
        }
        void AddVengeance(int points) { vengeance.Add(new KeyValuePair<DateTime, int>(DateTime.Now, points)); }

        // ------------------------------------------------------------ alerts
        bool Fresh(string key, int minutes)
        {
            DateTime last; DateTime now = DateTime.Now;
            if (dedupe.TryGetValue(key, out last) && (now - last).TotalMinutes < minutes) return false;
            dedupe[key] = now; return true;
        }

        // Red flags wait (a few seconds at most) so the message is out before a kill switch can cut the network; amber ones go in the background.
        // Tells every destination about something that is not a detection, such as Grudge being removed. Waits for the send, because the caller may be about to exit.
        public void Announce(string kind, string summary, List<string> lines) { Log.Write("WARN", kind + " - " + summary); SendNotifications("RED", kind, summary, lines, true); }

        void SendNotifications(string level, string kind, string summary, List<string> lines, bool wait)
        {
            bool sending = Cfg.NotifyEnabled && Cfg.Notify != null && Cfg.Notify.Count > 0;
            if (!Cfg.NotifyEventLog && !sending) return;
            if (kind == NotifyProblem) return;                 // problems with notifications are reported through the admin channel below, never back through themselves
            Config cfg = Cfg; List<string> copy = lines == null ? null : new List<string>(lines);
            // The owner switched sending off: the destinations stay in the settings but nothing goes to them (the Event Log, which stays on this PC, still gets its copy).
            if (!Cfg.NotifyEnabled) { cfg = Config.Load(); cfg.Notify = new List<NotifyTarget>(); }
            System.Threading.WaitCallback work = delegate
            {
                try { HandleDelivery(cfg, level, kind, summary, copy, Notifier.SendDetailed(cfg, level, kind, summary, copy), true); }
                catch (Exception ex) { Log.Write("WARN", "notifications failed: " + ex.Message); }
            };
            if (wait) work(null); else System.Threading.ThreadPool.QueueUserWorkItem(work);
        }

        const string NotifyProblem = "notification problem";
        class Pending { public NotifyTarget Target; public string Level, Kind, Summary; public List<string> Lines; public int Attempts; public DateTime Next; }
        readonly List<Pending> retryQueue = new List<Pending>();

        // What to do with the outcome of a send:
        //   - could not be protected as configured -> nothing was sent; raise a local alert, tell the admin channel, optionally send that destination a detail-free notice
        //   - network or server failure            -> keep it and try again later (about a day), and tell the admin channel
        //   - certificate expired or about to      -> the alert went out encrypted; warn locally and on the admin channel
        void HandleDelivery(Config cfg, string level, string kind, string summary, List<string> lines, List<Notifier.Result> results, bool queueRetries)
        {
            List<string> problems = new List<string>(); string host = Environment.MachineName;
            foreach (Notifier.Result r in results)
            {
                if (r.Ok) { if (r.Warning != null) problems.Add(r.Type + ": " + r.Warning); continue; }
                Log.Write("WARN", "notification not delivered - " + r);
                if (r.Target == null) continue;
                if (r.CouldNotProtect)
                {
                    problems.Add("A " + level + " alert (" + kind + ") was NOT sent to " + r.Type + " because it could not be protected as configured: " + r.Message);
                    if (r.Target.NoticeOnFail)
                        Log.Write("INFO", "detail-free notice to " + r.Type + ": " + Notifier.Notice(cfg, r.Target, "Grudge on " + host + " raised a " + level + " alert but could not encrypt it for this channel, so no details were sent. Look at Grudge on that PC."));
                }
                else
                {
                    problems.Add("A " + level + " alert (" + kind + ") could not be delivered to " + r.Type + ": " + r.Message + (queueRetries ? " Grudge will keep trying." : ""));
                    if (queueRetries) lock (retryQueue) { if (retryQueue.Count < 100) { Pending p = new Pending(); p.Target = r.Target; p.Level = level; p.Kind = kind; p.Summary = summary; p.Lines = lines; p.Next = DateTime.Now.AddMinutes(1); retryQueue.Add(p); } }
                }
            }
            if (problems.Count == 0) return;
            Post(delegate
            {
                List<string> fresh = problems.Where(p => Fresh("notify|" + Regex.Replace(p, @"\d+", "#"), 60)).ToList(); if (fresh.Count == 0) return;
                foreach (string p in fresh) Amber(NotifyProblem, p);                                  // on screen and in the alert list
                System.Threading.ThreadPool.QueueUserWorkItem(delegate
                {
                    try { foreach (Notifier.Result r in Notifier.SendDetailed(cfg, "SYSTEM", NotifyProblem, fresh.Count + " problem(s) sending alerts from " + host + ".", fresh)) if (!r.Ok) Log.Write("WARN", "admin channel not reached - " + r); } catch { }
                });
            });
        }

        void RetryNotifications()
        {
            if (!Cfg.NotifyEnabled) { lock (retryQueue) retryQueue.Clear(); return; }      // sending was switched off: nothing waits to be sent later
            List<Pending> due; lock (retryQueue) due = retryQueue.Where(p => p.Next <= DateTime.Now).ToList();
            foreach (Pending p in due)
            {
                Config one = Config.Load(); one.Notify = new List<NotifyTarget> { p.Target }; one.NotifyEventLog = false;
                NotifyTarget always = new NotifyTarget(); always.Type = p.Target.Type; always.Url = p.Target.Url; always.Key = p.Target.Key; always.Encrypt = p.Target.Encrypt; always.Details = p.Target.Details; always.When = p.Level == "SYSTEM" ? "Health" : "All";
                one.Notify[0] = always;
                Notifier.Result r = Notifier.SendDetailed(one, p.Level, p.Kind, p.Summary, p.Lines).FirstOrDefault();
                p.Attempts++;
                if (r != null && r.Ok) { Log.Write("INFO", "alert delivered late to " + p.Target.Type + " after " + p.Attempts + " attempt(s): " + p.Kind); lock (retryQueue) retryQueue.Remove(p); }
                else if (p.Attempts >= 40 || (r != null && r.CouldNotProtect)) { Log.Write("WARN", "gave up delivering an alert to " + p.Target.Type + " (" + p.Kind + ")"); lock (retryQueue) retryQueue.Remove(p); }
                else p.Next = DateTime.Now.AddMinutes(Math.Min(60, Math.Pow(2, Math.Min(6, p.Attempts))));     // 2, 4, 8 ... up to 60 minutes: roughly a day in all
            }
        }

        // Once in a while: is any receiver certificate missing, expired or about to expire?
        void CheckCertificates()
        {
            if (!Cfg.NotifyEnabled) return;
            foreach (NotifyTarget t in Cfg.Notify ?? new List<NotifyTarget>())
            {
                if (string.IsNullOrEmpty(t.Key) || !t.Key.StartsWith("cert:", StringComparison.OrdinalIgnoreCase)) continue;
                string problem = null;
                try
                {
                    X509Certificate2 c = Notifier.FindCertificate(t.Key.Substring(5).Trim()); double days = (c.NotAfter - DateTime.Now).TotalDays;
                    if (days < 0) problem = "The certificate for the " + t.Type + " destination expired on " + c.NotAfter.ToString("yyyy-MM-dd") + ". Alerts are still encrypted to it, but replace it in setup.";
                    else if (days < 14) problem = "The certificate for the " + t.Type + " destination expires in " + (int)days + " day(s). Replace it in setup.";
                }
                catch (Exception ex) { problem = "The certificate for the " + t.Type + " destination cannot be used (" + ex.Message + "). Alerts to it are NOT being sent until that is fixed."; }
                if (problem == null || !Fresh("cert|" + problem, 1440)) continue;
                Amber(NotifyProblem, problem);
                Config cfg = Cfg; string text = problem;
                System.Threading.ThreadPool.QueueUserWorkItem(delegate { try { Notifier.SendDetailed(cfg, "SYSTEM", NotifyProblem, text, new List<string> { text }); } catch { } });
            }
        }

        void Ping(string level, string kind)
        {
            if (string.IsNullOrEmpty(Cfg.AlertPingUrl) || !Cfg.NotifyEnabled) return;
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(Cfg.AlertPingUrl);
                req.Timeout = 5000; req.UserAgent = "Grudge " + level + " " + kind; req.GetResponse().Close();
            }
            catch { }
        }

        // ---- programs arriving in Downloads / Desktop ----
        readonly Dictionary<string, int> flaggedDownloads = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        readonly List<FileSystemWatcher> downloadWatchers = new List<FileSystemWatcher>();
        readonly HashSet<string> downloadsPending = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public List<string> DownloadDirs()
        {
            List<string> dirs = Cfg.DownloadFolders.Where(d => !string.IsNullOrEmpty(d)).ToList();
            if (dirs.Count == 0)
            {
                string dl = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                try { using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")) { object o = k == null ? null : k.GetValue("{374DE290-123F-4565-9164-39C4925E467B}"); if (o != null) dl = Environment.ExpandEnvironmentVariables(Convert.ToString(o)); } } catch { }
                dirs.Add(dl); dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            }
            return dirs.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
        public bool InDownloadDir(string path) { if (string.IsNullOrEmpty(path)) return false; try { string dir = Path.GetDirectoryName(path); return DownloadDirs().Any(d => string.Equals(d.TrimEnd('\\'), dir, StringComparison.OrdinalIgnoreCase)); } catch { return false; } }

        public void StartDownloadWatch()
        {
            foreach (string dir in DownloadDirs())
            {
                try
                {
                    FileSystemWatcher w = new FileSystemWatcher(dir); w.NotifyFilter = NotifyFilters.FileName; w.IncludeSubdirectories = false;
                    w.Created += delegate(object s, FileSystemEventArgs e) { OnDownloadFile(e.FullPath); };
                    w.Renamed += delegate(object s, RenamedEventArgs e) { OnDownloadFile(e.FullPath); };     // browsers finish a download by renaming it
                    w.EnableRaisingEvents = true; downloadWatchers.Add(w);
                }
                catch (Exception ex) { Log.Write("WARN", "cannot watch " + dir + ": " + ex.Message); }
            }
            Log.Write("INFO", "download check is on for: " + string.Join("; ", DownloadDirs().ToArray()));
        }

        void OnDownloadFile(string path)
        {
            string ext = (Path.GetExtension(path) ?? "").ToLowerInvariant();
            if (ext != ".exe" && ext != ".msi" && ext != ".scr" && ext != ".com") return;
            if (Sys.Like(Path.GetFileName(path), Cfg.DownloadExceptions) || Sys.Like(path, Cfg.DownloadExceptions)) { Log.Write("INFO", "download check skipped (on your exceptions list): " + path); return; }
            lock (downloadsPending) { if (!downloadsPending.Add(path)) return; }
            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    // wait until the browser has finished writing it
                    long last = -1;
                    for (int i = 0; i < 120; i++)
                    {
                        System.Threading.Thread.Sleep(2000);
                        if (!File.Exists(path)) return;
                        try { using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) { if (fs.Length == last && last > 0) break; last = fs.Length; } } catch (IOException) { }
                    }
                    DownloadVerdict v = Downloads.Check(path);
                    Post(delegate { ReportDownload(path, v); });
                }
                catch (Exception ex) { Log.Write("WARN", "download check failed for " + path + ": " + ex.Message); }
                finally { lock (downloadsPending) downloadsPending.Remove(path); }
            });
        }

        void ReportDownload(string path, DownloadVerdict v)
        {
            string name = Path.GetFileName(path);
            if (v.Level == 0) { Log.Write("INFO", "download checked, " + v.Summary + ": " + name + "  sha256 " + v.Sha); return; }
            // Marked safe by the owner, by exact fingerprint. That can only be done in setup (which asks for the passphrase in locked mode), never from an alert.
            if (v.Sha != "" && Cfg.DownloadExceptions.Any(x => string.Equals(x.Trim(), "sha256:" + v.Sha, StringComparison.OrdinalIgnoreCase))) { Log.Write("INFO", "download check skipped (this exact file is on your exceptions list): " + name); return; }
            v.Notes.Add("To mark this exact file as safe: Grudge setup > page 4 > \"Never check these\" > add the line  sha256:" + v.Sha);
            flaggedDownloads[path] = v.Level;
            v.Notes.Add(v.Level >= 2 ? "Verdict: DO NOT RUN." : "Verdict: needs a closer look before you run it.");
            if (v.Level >= 2)
            {
                // The evidence says this is not what it claims to be. Nothing is running yet, so there is nothing to suspend: the file is left where it is,
                // and starting it would be the next red flag (and is suspended at once in Enforce mode).
                v.Notes.Add("The file has not been deleted. Do not open it; delete it yourself, or keep it to report.");
                Red("bad-download", name + " is not what it claims to be: " + v.Summary, new List<Target>(), v.Notes, false, delegate(bool enforce) { return new List<string> { enforce ? "if it is started, Grudge will suspend it immediately" : "if it is started, Grudge will raise another red flag" }; });
            }
            else Amber("download needs a closer look", name + ": " + v.Summary, v.Notes);
        }

        // A program in a watched folder was started. Only matters if Grudge had flagged that file.
        public void OnExeStart(ProcRow p)
        {
            int level; if (string.IsNullOrEmpty(p.Path)) return;
            if (LockdownActive && LockdownOnStart(p, Sys.Processes(null))) return;
            if (!flaggedDownloads.TryGetValue(p.Path, out level)) { CheckProgramStart(p); return; }
            if (level >= 2)
            {
                if (!Fresh("dlrun|" + p.Id, 5)) return;
                Red("flagged-download-run", p.Name + " was started although Grudge had marked it DO NOT RUN.", new List<Target> { Sys.GetTarget(p.Id, p.Path) }, new List<string> { "See the earlier 'download: DO NOT RUN' alert for why. If you are sure it is genuine, press Undo." });
            }
            else Amber("a flagged download was started", p.Name + " is running; Grudge had asked for a closer look at it first.");
        }

        // ---- Defender exclusions: an exclusion tells the antivirus to look away, so malware adds one for wherever it lives ----
        // Red when the excluded area is broad or user-writable, holds unsigned programs, or covers the owner's personal folders (decoys are inside it).
        // Amber otherwise (a specific signed app's folder, a data file type).
        public bool GradeExclusion(string entry, List<string> notes)
        {
            int colon = entry.IndexOf(": "); string kind = colon > 0 ? entry.Substring(0, colon) : "path", value = colon > 0 ? entry.Substring(colon + 2).Trim() : entry;
            bool red = false;
            if (kind == "extension")
            {
                string ext = value.TrimStart('.', '*').ToLowerInvariant();
                if (new string[] { "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jse", "wsf", "hta", "scr", "com", "msi", "sys" }.Contains(ext)) { red = true; notes.Add("It tells Defender to ignore every ." + ext + " file, which are programs."); }
                return red;
            }
            string path = Environment.ExpandEnvironmentVariables(value).TrimEnd('\\');
            if (kind == "process" && !path.Contains("\\")) { notes.Add("It names a program (" + value + ") without saying where it lives, so any file with that name is ignored."); return false; }
            if (Regex.IsMatch(path, @"^[A-Za-z]:$|^[A-Za-z]:\\Users(\\[^\\]+)?$|\\AppData(\\|$)|\\Temp(\\|$)|\\Downloads(\\|$)|\\Desktop(\\|$)|\\Documents(\\|$)|^[A-Za-z]:\\ProgramData$|^[A-Za-z]:\\Windows(\\Temp)?$|\\Users\\Public(\\|$)", RegexOptions.IgnoreCase))
            { red = true; notes.Add("It covers a whole drive, a user's folders or another place any program can write to. Malware excludes such places so it is not scanned."); }
            int decoys = Canary.Files(Cfg).Count(f => f.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase)) + Canary.Folders(Cfg).Count(f => (f + "\\").StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase));
            if (decoys > 0) { red = true; notes.Add(decoys + " of your decoy items are inside it, so it covers your personal folders."); }
            try
            {
                List<string> exes = new List<string>();
                if (File.Exists(path)) exes.Add(path);
                else if (Directory.Exists(path))
                {
                    // look a little way in, not the whole tree: this must stay quick
                    Queue<KeyValuePair<string, int>> todo = new Queue<KeyValuePair<string, int>>(); todo.Enqueue(new KeyValuePair<string, int>(path, 0));
                    while (todo.Count > 0 && exes.Count < 200)
                    {
                        KeyValuePair<string, int> d = todo.Dequeue();
                        try { exes.AddRange(Directory.GetFiles(d.Key, "*.exe").Take(200 - exes.Count)); if (d.Value < 2) foreach (string sub in Directory.GetDirectories(d.Key).Take(40)) todo.Enqueue(new KeyValuePair<string, int>(sub, d.Value + 1)); } catch { }
                    }
                }
                List<string> unsigned = exes.Where(f => { string s = Sys.Sig(f).Status; return s != "Valid" && s != "Windows catalog"; }).ToList();
                if (unsigned.Count > 0) { red = true; notes.Add(unsigned.Count + " unsigned program(s) are inside it, for example " + unsigned[0]); }
                else if (exes.Count > 0) notes.Add("The " + exes.Count + " program(s) checked inside it are all signed.");
            }
            catch { }
            return red;
        }

        // ---- getting Defender back: what is holding it off, and an attempt to switch it on again ----
        static readonly string[][] DefenderPolicies = {
            new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware" }, new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiVirus" },
            new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring" }, new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableBehaviorMonitoring" },
            new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableOnAccessProtection" }, new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableScanOnRealtimeEnable" },
            new string[] { @"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableIOAVProtection" } };

        static int DefenderRealTime()
        {
            try { using (ManagementObjectSearcher q = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus")) foreach (ManagementObject o in q.Get()) return Convert.ToBoolean(o["RealTimeProtectionEnabled"]) ? 1 : 0; } catch { }
            return -1;
        }

        // Read-only: reports what it finds and changes nothing.
        public List<string> DefenderDiagnosis(out string otherAntivirus, out List<string[]> policies)
        {
            List<string> notes = new List<string>(); otherAntivirus = ""; policies = new List<string[]>();
            int rt = DefenderRealTime(); notes.Add("real-time protection: " + (rt == 1 ? "on" : rt == 0 ? "OFF" : "unknown"));
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName,productState FROM AntiVirusProduct"))
                    foreach (ManagementObject o in q.Get())
                    {
                        string n = Convert.ToString(o["displayName"]); int st = Convert.ToInt32(o["productState"]);
                        if (n.IndexOf("Defender", StringComparison.OrdinalIgnoreCase) < 0 && ((st >> 12) & 0xF) == 1) otherAntivirus = n;
                    }
            }
            catch { }
            if (otherAntivirus != "") notes.Add("another antivirus is switched on and in charge: " + otherAntivirus);
            foreach (string[] p in DefenderPolicies)
            {
                try { using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(p[0])) { if (k == null) continue; object v = k.GetValue(p[1]); if (v != null && Convert.ToString(v) != "0") policies.Add(p); } } catch { }
            }
            if (policies.Count > 0) notes.Add(policies.Count + " policy setting(s) are holding Defender off: " + string.Join(", ", policies.Select(p => p[1]).ToArray()));
            try { using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController("WinDefend")) notes.Add("Defender's service is " + sc.Status.ToString().ToLowerInvariant()); } catch { notes.Add("Defender's service could not be found"); }
            return notes;
        }

        public List<string> RecoverDefender()
        {
            List<string> steps = new List<string>(); string other; List<string[]> policies;
            DefenderDiagnosis(out other, out policies);
            if (DefenderRealTime() == 1 && policies.Count == 0) { steps.Add("Microsoft Defender's real-time protection is already on"); return steps; }
            if (other != "") { steps.Add("Microsoft Defender is standing aside because " + other + " is switched on. That is normal with a second antivirus, so Grudge left it alone. Check that " + other + " is running and up to date."); return steps; }
            foreach (string[] p in policies)
            {
                try
                {
                    using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(p[0], true)) { object was = k.GetValue(p[1]); k.DeleteValue(p[1], false); Log.Write("TRIAG", "removed the policy setting " + p[0] + "\\" + p[1] + " (it was " + was + "), which was holding Defender off"); }
                    steps.Add("removed the policy setting " + p[1] + ", which was holding Defender off");
                }
                catch (Exception ex) { steps.Add("COULD NOT remove the policy setting " + p[1] + ": " + ex.Message); }
            }
            try { using (System.ServiceProcess.ServiceController sc = new System.ServiceProcess.ServiceController("WinDefend")) if (sc.Status != System.ServiceProcess.ServiceControllerStatus.Running) { sc.Start(); sc.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(20)); steps.Add("started Defender's service"); } }
            catch (Exception ex) { steps.Add("could not start Defender's service: " + ex.Message); }
            int rc; Sys.Run(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -Command \"Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false\"", 60000, out rc);
            int rt = -1; for (int i = 0; i < 5 && rt != 1; i++) { System.Threading.Thread.Sleep(2000); rt = DefenderRealTime(); }
            if (rt == 1) { steps.Add("Microsoft Defender's real-time protection is back ON"); Log.Write("TRIAG", "Defender real-time protection was switched back on"); }
            else
            {
                steps.Add("COULD NOT switch Defender's real-time protection back on (exit " + rc + "). Try by hand: Windows Security > Virus & threat protection > Manage settings.");
                steps.Add("If the switch is greyed out or turns itself off again, something on this PC is still holding it off. Stay offline and run \"Microsoft Defender Antivirus (offline scan)\" from Scan options on that page.");
                Log.Write("WARN", "Defender real-time protection could not be switched back on (exit " + rc + ")");
            }
            return steps;
        }

        List<string> RemoveExclusion(string entry, bool enforce)
        {
            List<string> steps = new List<string>();
            int colon = entry.IndexOf(": "); string kind = entry.Substring(0, colon), value = entry.Substring(colon + 2).Trim();
            string param = kind == "process" ? "ExclusionProcess" : kind == "extension" ? "ExclusionExtension" : "ExclusionPath";
            if (!enforce) { steps.Add("would remove the exclusion (Undo would put it back)"); return steps; }
            int rc; Sys.Run(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -Command \"Remove-MpPreference -" + param + " '" + value.Replace("'", "''") + "'\"", 60000, out rc);
            if (rc == 0) { Journal(Entry("mpexclusion", "Param", param, "Value", value)); steps.Add("the exclusion was removed, so Defender scans that area again (Undo puts it back)"); }
            else steps.Add("COULD NOT remove the exclusion (exit " + rc + "). Remove it in Windows Security > Virus & threat protection > Manage settings > Exclusions.");
            return steps;
        }

        void HandleNewExclusion(string entry)
        {
            if (Cfg.DefenderExclusion && entry.Equals("path: " + Paths.InstallDir, StringComparison.OrdinalIgnoreCase)) return;     // the one the owner chose in setup
            DateTime expected;
            if (expectedExclusions.TryGetValue(entry, out expected) && expected > DateTime.Now)
            { expectedExclusions.Remove(entry); Log.Write("INFO", "a Defender exclusion was put back by the owner's Undo, so it is not flagged: " + entry); return; }
            List<string> notes = new List<string>(); bool red = GradeExclusion(entry, notes);
            notes.Insert(0, "Exclusion: " + entry);
            if (!red) { notes.Add("If you did not add it, remove it in Windows Security > Virus & threat protection > Manage settings > Exclusions."); Amber("new Defender exclusion", entry, notes); return; }
            string e = entry;
            Red("defender-exclusion", "Microsoft Defender was told to stop scanning a risky area: " + entry.Substring(entry.IndexOf(": ") + 2), new List<Target>(), notes, false, delegate(bool enforce) { return RemoveExclusion(e, enforce); });
        }

        // Defender logged a settings change (event 5007): look straight away instead of waiting for the next routine check.
        DateTime lastDefenderLook = DateTime.MinValue;
        public void CheckDefenderNow()
        {
            if ((DateTime.Now - lastDefenderLook).TotalSeconds < 3) return; lastDefenderLook = DateTime.Now;
            ReadControl();
            List<string> current = new List<string>();
            foreach (string sub in new string[] { "Paths", "Processes", "Extensions" })
            {
                try { using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\" + sub)) { if (k != null) foreach (string n in k.GetValueNames()) current.Add(sub.TrimEnd('s').ToLowerInvariant() + ": " + n); } } catch { return; }
            }
            current.Sort();
            List<string> added = current.Except(state.Exclusions ?? new List<string>()).ToList();
            foreach (string a in added) HandleNewExclusion(a);
            if (added.Count > 0 || !current.SequenceEqual(state.Exclusions ?? new List<string>())) { state.Exclusions = current; SaveState(); }
        }

        // ---- someone dismissing alerts: an intruder at the keyboard would do exactly that ----
        readonly Dictionary<string, string> alertStatus = new Dictionary<string, string>();
        readonly List<KeyValuePair<DateTime, string>> dismissals = new List<KeyValuePair<DateTime, string>>();
        readonly Dictionary<string, List<string>> alertPaths = new Dictionary<string, List<string>>();              // which programs each red flag contained
        readonly Dictionary<string, DateTime> probation = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        bool statusLoaded;

        // A picture of the whole PC at one moment, for looking back at later.
        public string SaveStateSnapshot(string reason)
        {
            try
            {
                string dir = DataFile("evidence"); Directory.CreateDirectory(dir);
                string file = Path.Combine(dir, DateTime.Now.ToString("yyyyMMdd-HHmmss") + "_state-check.json");
                List<ProcRow> procs = Sys.Processes(null); Dictionary<int, ProcRow> byId = new Dictionary<int, ProcRow>(); foreach (ProcRow x in procs) byId[x.Id] = x;
                Dictionary<int, List<string>> conns = Sys.Connections();
                List<object> programs = new List<object>();
                foreach (ProcRow p in procs.Where(p => !string.IsNullOrEmpty(p.Path) && !Sys.IsWindowsPath(p.Path)).Take(400))
                {
                    SigInfo s = Sys.Sig(p.Path); ProcRow parent; byId.TryGetValue(p.ParentId, out parent); List<string> c; conns.TryGetValue(p.Id, out c);
                    programs.Add(new Dictionary<string, object> { { "pid", p.Id }, { "name", p.Name }, { "path", p.Path }, { "started", p.Started.ToString("yyyy-MM-dd HH:mm:ss") }, { "startedBy", parent == null ? "" : parent.Name },
                        { "signer", s.Signer }, { "signature", s.Status }, { "session", p.SessionId }, { "internet", c == null ? new List<string>() : c.Where(Sys.IsPublicRemote).Take(10).ToList() } });
                }
                List<string> services = new List<string>();
                try { using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT Name,State,StartMode,PathName FROM Win32_Service")) foreach (ManagementObject o in q.Get()) { string pn = Convert.ToString(o["PathName"]); if (pn.IndexOf(Sys.WindowsDir, StringComparison.OrdinalIgnoreCase) < 0) services.Add(o["Name"] + " [" + o["State"] + ", " + o["StartMode"] + "] " + pn); } } catch { }
                State snap = Snapshot();
                Dictionary<string, object> doc = new Dictionary<string, object> { { "time", DateTime.Now.ToString("o") }, { "reason", reason }, { "desktops", Native.Desktops() }, { "programsOutsideWindows", programs }, { "servicesOutsideWindows", services },
                    { "startupEntries", snap.Run }, { "scheduledTasks", snap.Tasks }, { "defenderExclusions", snap.Exclusions }, { "defenderRealTime", snap.RealTime }, { "vengeance", Vengeance } };
                File.WriteAllText(file, Json.Pretty(new JavaScriptSerializer { MaxJsonLength = int.MaxValue }.Serialize(doc)), Encoding.UTF8);
                return file;
            }
            catch (Exception ex) { Log.Write("WARN", "could not save a state snapshot: " + ex.Message); return ""; }
        }

        void CheckDismissals()
        {
            List<AlertRecord> all = AlertStore.Load(); DateTime now = DateTime.Now;
            if (!statusLoaded) { foreach (AlertRecord a in all) alertStatus[a.Id] = a.Status; statusLoaded = true; return; }      // what was already there when Grudge started is not news
            foreach (AlertRecord a in all)
            {
                string before; if (!alertStatus.TryGetValue(a.Id, out before)) { alertStatus[a.Id] = a.Status; continue; }
                if (before == a.Status) continue;
                alertStatus[a.Id] = a.Status;
                if (a.Status == "undone" && lockdownAlert != null && a.Id == lockdownAlert)
                { lockdownUntil = DateTime.MinValue; lockdownAlert = null; Log.Write("INFO", "the alert that started the lockdown has been fully undone, so the lockdown is over"); }
                if (now < amnestyUntil) continue;                  // closed by the owner's "End lockdown": not a dismissal, and nothing goes on probation
                if (a.Level != "RED" || before != "open" || a.Kind == "dismissal-pattern" || a.Kind == "manual-isolation") continue;
                dismissals.Add(new KeyValuePair<DateTime, string>(now, a.Kind + " from " + a.Time.Substring(Math.Max(0, a.Time.Length - 8)) + " (" + (a.Status == "undone" ? "undone" : "dismissed") + ")"));
                if (a.Status == "undone")
                {
                    // released programs are watched again from this moment, not after the usual quiet period
                    foreach (string k in dedupe.Keys.Where(k => !k.StartsWith("amber|")).ToList()) dedupe.Remove(k);
                    List<string> paths; if (alertPaths.TryGetValue(a.Id, out paths)) foreach (string p in paths) probation[p] = now.AddMinutes(15);
                }
                if (Cfg.DismissLimit > 0)
                {
                    DateTime raised; bool rapid = DateTime.TryParse(a.Time, out raised) && (now - raised).TotalSeconds < 90;
                    AddVengeance(rapid ? 20 : 10);
                    Log.Write("INFO", "red flag " + a.Kind + " was " + (a.Status == "undone" ? "undone" : "dismissed") + (rapid ? " within 90 seconds of being raised" : "") + "; vengeance +" + (rapid ? 20 : 10) + " (now " + Vengeance + ")");
                }
            }
            if (Cfg.DismissLimit <= 0) return;
            dismissals.RemoveAll(d => (now - d.Key).TotalMinutes > Cfg.DismissWindowMinutes);
            bool tooMany = dismissals.Count >= Cfg.DismissLimit, boiling = Cfg.VengeanceThreshold > 0 && Vengeance >= Cfg.VengeanceThreshold && dismissals.Count > 0;
            if (!(tooMany || boiling) || !Fresh("dismissals", Cfg.DismissWindowMinutes)) return;
            string shot = SaveStateSnapshot("red flags were being dismissed");
            List<string> notes = dismissals.Select(d => d.Key.ToString("HH:mm:ss") + "  " + d.Value).ToList();
            notes.Add("Someone who has got into a PC will dismiss its warnings. If this was you clearing false alarms, undo this one too and raise the limit in setup.");
            if (shot != "") notes.Add("A snapshot of everything running right now was saved: " + shot);
            Red("dismissal-pattern", dismissals.Count + " red flag(s) were dismissed or undone within " + Cfg.DismissWindowMinutes + " minutes.", new List<Target>(), notes);
        }

        // ---- sleep: watch, log and alert, but do not suspend anything or trip the kill switch, for at most 15 minutes ----
        bool wasAsleep;
        public string Sleep(int minutes)
        {
            if (LockdownActive) { Log.Write("WARN", "a request to put Grudge to sleep was refused: a lockdown is in progress"); return "Grudge cannot sleep while a lockdown is in progress. If the alerts were false alarms, use \"End lockdown and reconnect\" instead."; }
            minutes = Math.Max(1, Math.Min(15, minutes));
            Config.SleepUntil = DateTime.Now.AddMinutes(minutes); wasAsleep = true;
            Log.Write("WARN", "Grudge was put to sleep for " + minutes + " minute(s), until " + Config.SleepUntil.ToString("HH:mm:ss") + ". It still watches and alerts, but will not act.");
            Amber("Grudge is sleeping", "Put to sleep for " + minutes + " minute(s), until " + Config.SleepUntil.ToString("HH:mm") + ".", new List<string> { "It still watches, logs and shows alerts, but will not suspend programs or cut the network until it wakes.", "If you did not do this, right-click the Grudge icon and choose Wake now." });
            return null;
        }
        public void Wake()
        {
            if (!Config.Sleeping && !wasAsleep) return;
            Config.SleepUntil = DateTime.MinValue; wasAsleep = false;
            Log.Write("INFO", "Grudge is awake again" + (Cfg.Enforce ? " and armed" : "") + ".");
        }

        // ---- restore points: intruders and ransomware delete them so the PC cannot be rolled back ----
        // Windows also removes old ones by itself when space is short, so only two things count: System Restore switched off by a policy setting, or every restore point gone at once.
        public string CheckRestorePoints(bool alert)
        {
            string status; bool worry = false; int count = -1; long newest = 0;
            bool off = false;
            try { using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore")) { if (k != null) off = Convert.ToString(k.GetValue("DisableSR")) == "1" || Convert.ToString(k.GetValue("DisableConfig")) == "1"; } } catch { }
            try { using (ManagementObjectSearcher q = new ManagementObjectSearcher(@"root\default", "SELECT SequenceNumber FROM SystemRestore")) { count = 0; foreach (ManagementObject o in q.Get()) { count++; newest = Math.Max(newest, Convert.ToInt64(o["SequenceNumber"])); } } } catch { count = -1; }
            int before = -1; string memo = DataFile("restore-points.txt");
            try { before = int.Parse(File.ReadAllText(memo).Split('|')[0]); } catch { }
            if (off) { worry = true; status = "System Restore has been switched OFF by a policy setting. Unless you or your IT team did that, treat it as tampering."; }
            else if (count < 0) status = "Restore points could not be counted (this needs administrator rights).";
            else if (count == 0 && before > 0) { worry = true; status = "ALL " + before + " restore point(s) have been deleted since Grudge last looked. Windows removes old ones when space is short, but not all of them at once."; }
            else if (count == 0) status = "There are no restore points on this PC. System Restore may be switched off (Control Panel > Recovery > Configure System Restore).";
            else status = count + " restore point(s) exist" + (before > count ? " (" + (before - count) + " fewer than before; Windows removes old ones by itself)" : "") + ".";
            if (count >= 0) { try { File.WriteAllText(memo, count + "|" + newest); } catch { } }
            try { File.WriteAllText(DataFile("restore-status.txt"), status); } catch { }
            if (worry && alert && Fresh("restore-points", 1440))
                Amber("restore points look tampered with", status, new List<string> { "Do not rely on System Restore to undo what has happened on this PC.", "If you have a backup on another drive or in the cloud, that is the one to trust.", "Deleting restore points is something intruders and ransomware do so the PC cannot be rolled back." });
            return (worry ? "WARNING: " : "") + status;
        }

        // ---- housekeeping: Grudge's own files must never be what fills the disk ----
        DateTime lastHousekeeping = DateTime.MinValue;
        public int Purge(int days)
        {
            DateTime cutoff = DateTime.Now.AddDays(-days); int removed = 0;
            List<string> files = new List<string>();
            try { files.AddRange(Directory.GetFiles(Cfg.DataDir, "grudge-log-*.txt")); files.AddRange(Directory.GetFiles(Cfg.DataDir, "alert-*.json")); files.AddRange(Directory.GetFiles(Cfg.DataDir, "actions-undone*.jsonl")); } catch { }
            try { string ev = DataFile("evidence"); if (Directory.Exists(ev)) files.AddRange(Directory.GetFiles(ev, "*.json")); } catch { }
            foreach (string f in files) { try { if (File.GetLastWriteTime(f) < cutoff) { File.Delete(f); removed++; } } catch { } }
            removed += AlertStore.Trim(cutoff);
            return removed;
        }
        public void Housekeeping(bool force)
        {
            if (!force && (DateTime.Now - lastHousekeeping).TotalMinutes < 60) return; lastHousekeeping = DateTime.Now;
            double used = Log.DiskUsedPercent();
            try { CheckRestorePoints(true); } catch { }
            try
            {
                FileInfo lf = new FileInfo(Log.File_);
                if (lf.Exists && (lf.Length > 5 * 1048576 || (used >= 90 && lf.Length > 262144)))
                { File.Move(lf.FullName, DataFile("grudge-log-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".txt")); Log.Write("INFO", "log rotated (" + (lf.Length / 1024) + " KB)" + (used >= 90 ? " early, because the disk is " + (int)used + "% full" : "")); }
            }
            catch { }
            int days = Cfg.LogCleanupDays >= 2 ? Cfg.LogCleanupDays : 0;
            if (used >= 95) days = 1; else if (used >= 90) days = days == 0 ? 2 : Math.Min(days, 2);       // a nearly full disk purges early, even with clean-up off
            if (days > 0) { int n = Purge(days); if (n > 0) Log.Write("INFO", "housekeeping removed " + n + " item(s) older than " + days + " day(s)" + (used >= 90 ? " (disk " + (int)used + "% full)" : "")); }
            if (used >= 90 && Fresh("disk|" + (used >= 95 ? "95" : "90"), 1440))
                Amber("the disk is nearly full", "The drive holding Grudge's log is " + (int)used + "% full.", new List<string> { used >= 95 ? "Grudge has purged its older files and now writes only alerts and errors to its log until space is freed." : "Grudge has rotated its log and purged files older than two days. At 95% it stops writing routine log lines.", "Free some space: Settings > System > Storage." });
        }

        // ---- data leaving the PC: total bytes sent over the real network adapters, in a sliding window ----
        readonly List<KeyValuePair<DateTime, long>> sentSamples = new List<KeyValuePair<DateTime, long>>();
        public static long BytesSentNow()
        {
            long total = 0;
            foreach (System.Net.NetworkInformation.NetworkInterface n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                if (n.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback || n.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                try { total += n.GetIPStatistics().BytesSent; } catch { }
            }
            return total;
        }
        void CheckUpload(List<ProcRow> procs)
        {
            if (!Cfg.UploadWatch) return;
            DateTime now = DateTime.Now; long sent = BytesSentNow();
            if (sentSamples.Count > 0 && sent < sentSamples[sentSamples.Count - 1].Value) sentSamples.Clear();     // an adapter was reset or removed: start again
            sentSamples.Add(new KeyValuePair<DateTime, long>(now, sent));
            sentSamples.RemoveAll(s => (now - s.Key).TotalMinutes > Cfg.UploadWindowMinutes);
            double mb = (sent - sentSamples[0].Value) / 1048576.0; double minutes = Math.Max(0.5, (now - sentSamples[0].Key).TotalMinutes);
            if (mb < Cfg.UploadAmberMB) return;
            bool red = mb >= Cfg.UploadRedMB;
            if (!Fresh("upload|" + (red ? "red" : "amber"), Cfg.UploadWindowMinutes)) return;
            List<string> talkers = new List<string>();
            try { Dictionary<int, List<string>> conns = Sys.Connections(); foreach (ProcRow p in procs) { List<string> c; if (conns.TryGetValue(p.Id, out c) && c.Any(Sys.IsPublicRemote)) talkers.Add(p.Name); } } catch { }
            string summary = (int)mb + " MB left this PC in the last " + (int)Math.Round(minutes) + " minute(s).";
            List<string> notes = new List<string> { "Thresholds: amber at " + Cfg.UploadAmberMB + " MB, red at " + Cfg.UploadRedMB + " MB, per " + Cfg.UploadWindowMinutes + " minutes (change them in setup).",
                "Programs with an internet connection right now: " + (talkers.Count == 0 ? "(none seen)" : string.Join(", ", talkers.Distinct().Take(15).ToArray())),
                "Windows does not say which program sent the data. A backup, a cloud sync, a game or video upload can all cause this; so can someone copying your files out." };
            if (red) Red("upload-spike", summary, new List<Target>(), notes); else Amber("a lot of data is leaving this PC", summary, notes);
        }

        // ---- languages: a display language or keyboard layout the owner does not use being added to the account ----
        public static List<string> AccountLanguages()
        {
            List<string> tags = new List<string>();
            try { using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Control Panel\International\User Profile")) { string[] l = k == null ? null : k.GetValue("Languages") as string[]; if (l != null) tags.AddRange(l); } } catch { }
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Keyboard Layout\Preload"))
                    if (k != null) foreach (string n in k.GetValueNames())
                    {
                        string hex = Convert.ToString(k.GetValue(n)); if (hex.Length < 4) continue;
                        try { tags.Add(System.Globalization.CultureInfo.GetCultureInfo(Convert.ToInt32(hex.Substring(hex.Length - 4), 16)).Name); } catch { }
                    }
            }
            catch { }
            return tags.Where(t => !string.IsNullOrEmpty(t)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
        void CheckLanguages()
        {
            if (!Cfg.LanguageWatch || Cfg.AllowedLanguages == null || Cfg.AllowedLanguages.Count == 0) return;
            foreach (string tag in AccountLanguages())
            {
                string primary = tag.Split('-')[0];
                if (Cfg.AllowedLanguages.Any(a => string.Equals(a.Trim(), tag, StringComparison.OrdinalIgnoreCase) || string.Equals(a.Trim().Split('-')[0], primary, StringComparison.OrdinalIgnoreCase))) continue;
                if (!Fresh("language|" + tag, 720)) continue;
                string name = tag; try { name = System.Globalization.CultureInfo.GetCultureInfo(tag).EnglishName + " (" + tag + ")"; } catch { }
                Red("language-change", "A language you did not list is now set up on this account: " + name + ".", new List<Target>(),
                    new List<string> { "Languages you listed in setup: " + string.Join(", ", Cfg.AllowedLanguages.ToArray()), "Intruders sometimes switch a PC or a tool to their own language. If you added it yourself, add it to the list in setup." });
            }
        }

        // ---- Grudge's own program folder: nothing should appear in it or vanish from it while Grudge is running ----
        FileSystemWatcher selfWatch;
        static readonly string[] OwnFiles = { "Grudge.exe", "grudge-config.json", "grudge-task.xml", "RemoteWatch.ps1", "grudge.ico", "grudge.png" };
        public void StartSelfWatch()
        {
            try
            {
                if (!Directory.Exists(Paths.InstallDir)) return;
                selfWatch = new FileSystemWatcher(Paths.InstallDir); selfWatch.IncludeSubdirectories = true; selfWatch.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName;
                selfWatch.Created += delegate(object s, FileSystemEventArgs e) { string p = e.FullPath; Post(delegate { OnOwnFolderChange(p, "appeared in"); }); };
                selfWatch.Renamed += delegate(object s, RenamedEventArgs e) { string p = e.FullPath; Post(delegate { OnOwnFolderChange(p, "was renamed inside"); }); };
                selfWatch.Deleted += delegate(object s, FileSystemEventArgs e) { string p = e.FullPath; Post(delegate { OnOwnFolderChange(p, "was deleted from"); }); };
                selfWatch.EnableRaisingEvents = true;
            }
            catch (Exception ex) { Log.Write("WARN", "cannot watch Grudge's own folder: " + ex.Message); }
        }
        void OnOwnFolderChange(string path, string what)
        {
            string name = Path.GetFileName(path);
            bool own = OwnFiles.Any(f => string.Equals(f, name, StringComparison.OrdinalIgnoreCase)) && string.Equals(Path.GetDirectoryName(path), Paths.InstallDir, StringComparison.OrdinalIgnoreCase);
            if (own && what != "was deleted from") return;                 // Grudge's own files being written (the guardian restoring settings, for example)
            if (!Fresh("ownfolder|" + path + what, 10)) return;
            List<string> notes = new List<string> { "Item: " + path, "Only an administrator can change that folder, and Grudge's setup was not running.",
                own ? "A file Grudge needs was removed." : "Something that is not part of Grudge was put next to it. Do not run it; look at it with 'Check this download' or delete it." };
            Red("tamper", name + " " + what + " Grudge's program folder.", new List<Target>(), notes);
        }

        // Folders any program can write to without administrator rights: where droppers put their payloads.
        public static bool IsRiskyPath(string path)
        {
            return !string.IsNullOrEmpty(path) && Regex.IsMatch(path, @"\\AppData\\Roaming\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\Downloads\\|\\Desktop\\|\\Windows\\Temp\\|^[A-Za-z]:\\ProgramData\\[^\\]+$", RegexOptions.IgnoreCase);
        }

        // An unsigned program started from one of those folders: the usual way a dropped second-stage payload is run.
        void CheckProgramStart(ProcRow p)
        {
            if (!Cfg.RunWatch || !IsRiskyPath(p.Path) || p.Id == Process.GetCurrentProcess().Id) return;
            if (Sys.Like(Path.GetFileName(p.Path), Cfg.DownloadExceptions) || Sys.Like(p.Path, Cfg.DownloadExceptions)) return;
            string signer = ""; try { signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(p.Path)).GetNameInfo(X509NameType.SimpleName, false); } catch { }
            bool valid = signer != "" && Native.SignatureValid(p.Path);
            if (valid) return;                                                           // properly signed: not this check's business
            string sha = Sys.Sha256(p.Path).ToLowerInvariant();
            if (sha != "" && Cfg.DownloadExceptions.Any(x => string.Equals(x.Trim(), "sha256:" + sha, StringComparison.OrdinalIgnoreCase))) return;   // the owner marked this exact file safe in setup
            List<ProcRow> all = Sys.Processes(null); Dictionary<int, ProcRow> byId = new Dictionary<int, ProcRow>(); foreach (ProcRow x in all) byId[x.Id] = x;
            string why; if (ClassifyShell(p, byId, out why) == "trusted") return;        // started from Claude Code, VS Code, a terminal, a game engine or build tool
            double ageMin = 1e9; try { FileInfo fi = new FileInfo(p.Path); ageMin = (DateTime.Now - (fi.CreationTime > fi.LastWriteTime ? fi.CreationTime : fi.LastWriteTime)).TotalMinutes; } catch { }
            ProcRow parent; byId.TryGetValue(p.ParentId, out parent);
            string parentName = parent == null ? "" : (parent.Name ?? "").ToLowerInvariant();
            bool direct = parent == null || IsShell(parentName) || parentName == "explorer.exe" || parentName == "rundll32.exe" || parentName == "wmiprvse.exe" || parentName == "svchost.exe";
            bool broken = signer != "";                                                  // has a signature and it does not verify
            bool fresh = ageMin <= Cfg.RunNewMinutes;
            List<string> notes = new List<string> {
                "Program: " + p.Path, "Signed by: " + (signer == "" ? "nobody" : signer + " (SIGNATURE NOT VALID)"),
                "The file appeared " + (ageMin > 1e8 ? "at an unknown time" : ageMin < 120 ? (int)ageMin + " minute(s) ago" : (int)(ageMin / 60) + " hour(s) ago") + ".   Started by: " + (parent == null ? "(unknown)" : parent.Name),
                "If this is yours, press Undo, then mark it safe in setup (page 4, \"Never check these\"): add its name, or this exact file as  sha256:" + sha };
            if (broken || (fresh && direct))
            {
                if (!Fresh("run|" + p.Id, 5)) return;
                Red("new-program-run", p.Name + (broken ? " has a broken signature and was started from a user folder." : " is unsigned, only just appeared, and was started from a user folder."), new List<Target> { Sys.GetTarget(p.Id, p.Path) }, notes);
            }
            else Amber("unsigned program started from a user folder", p.Path, notes);     // once per file
        }

        void Amber(string kind, string text) { Amber(kind, text, null); }
        void Amber(string kind, string text, List<string> detail)
        {
            if (!Fresh("amber|" + kind + "|" + text, 720)) return;
            Suppression ignored = Suppress.Find(Cfg, kind, text, null);
            if (ignored != null) { Log.Write("SUPPR", kind + " - " + text + "  (you chose to ignore alerts like this, rule " + ignored.Id + ")"); return; }
            Log.Write("AMBER", kind + " - " + text);
            AlertRecord a = new AlertRecord(); a.Id = Guid.NewGuid().ToString("N").Substring(0, 10); a.Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            a.Level = "AMBER"; a.Severity = 1; a.Kind = kind; a.Summary = text; a.Lines = new List<string> { text }; a.Status = "open";
            if (detail != null) { a.Lines.Add(""); a.Lines.AddRange(detail); }
            AlertStore.Add(a);
            AddVengeance(10);
            SendNotifications("AMBER", kind, text, a.Lines, false);
            Ping("AMBER", kind);
            sink.Amber(kind, text);
        }

        void Red(string kind, string summary, List<Target> targets, List<string> notes) { Red(kind, summary, targets, notes, false, null); }

        // local = a flag about something physical at this PC (a USB copy): it never counts towards the network kill switch.
        void Red(string kind, string summary, List<Target> targets, List<string> notes, bool local, Func<bool, List<string>> extraAction)
        {
            ReadControl();                                       // an owner's "hold back" or "lockdown over" that arrived a moment ago counts for this flag
            Suppression ignored = Suppress.Find(Cfg, kind, summary, targets);
            if (ignored != null) { Log.Write("SUPPR", kind + " - " + summary + "  (you chose to ignore alerts like this, rule " + ignored.Id + "; nothing was done)"); return; }
            bool enforce = Cfg.Enforce;
            if ((kind == "suspicious-shell" || kind == "shell-burst") && !Cfg.ShellEnforce) enforce = false;   // the shell watch has its own switch
            if (kind == "new-program-run" && !Cfg.RunEnforce) enforce = false;                                // and so does the program-start check
            List<string> lines = new List<string>(); lines.Add(summary); lines.AddRange(notes.Where(n => !string.IsNullOrEmpty(n)));
            AlertRecord rec = new AlertRecord(); rec.Id = Guid.NewGuid().ToString("N").Substring(0, 10); rec.Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            rec.Level = "RED"; rec.Severity = 2; rec.Kind = kind; rec.Summary = summary; rec.Status = "open"; rec.Enforced = enforce;
            currentAlert = rec.Id;
            try { RedCore(kind, summary, targets, notes, local, extraAction, enforce, lines, rec); }
            finally { currentAlert = null; }
        }

        void RedCore(string kind, string summary, List<Target> targets, List<string> notes, bool local, Func<bool, List<string>> extraAction, bool enforce, List<string> lines, AlertRecord rec)
        {
            Log.Write("RED", kind + " - " + summary);
            string evidence = SaveEvidence(kind, targets, notes);
            alertPaths[rec.Id] = targets.Where(x => !string.IsNullOrEmpty(x.Path)).Select(x => x.Path).ToList();
            foreach (Target t in targets)
            {
                lines.Add("");
                lines.Add("Program: " + t.Path + "  (pid " + t.ProcId + ", started " + t.Started + ")");
                DateTime until;
                if (!string.IsNullOrEmpty(t.Path) && probation.TryGetValue(t.Path, out until) && until > DateTime.Now)
                { lines.Add("THIS PROGRAM WAS RELEASED WITH UNDO LESS THAN 15 MINUTES AGO AND HAS DONE IT AGAIN."); AddVengeance(40); Log.Write("RED", kind + " - repeat by a program released from containment: " + t.Path); }
                lines.Add("Signed by: " + t.Signer + " [" + t.SigStatus + "]   Launched by: " + t.ParentName);
                if (t.Connections.Count > 0) lines.Add("Connections: " + string.Join(" ; ", t.Connections.Take(4).ToArray()));
                ContainResult r = Contain(t, enforce);
                foreach (string s in r.Steps) { lines.Add("  - " + s); Log.Write("RED", kind + " - " + s); }
            }
            if (targets.Count == 0 && extraAction == null) lines.Add("No program could be tied to this flag, so nothing was suspended.");
            if (extraAction != null) foreach (string s in extraAction(enforce)) { lines.Add("  - " + s); Log.Write("RED", kind + " - " + s); }

            DateTime now = DateTime.Now;
            bool cut = false;
            SendNotifications("RED", kind, summary, lines, true);     // before the network goes away
            Ping("RED", kind);
            if (!local)
            {
                recentRed.Add(new KeyValuePair<string, DateTime>(kind, now));
                List<string> kinds = recentRed.Where(k => (now - k.Value).TotalMinutes <= Cfg.KillSwitchWindowMinutes).Select(k => k.Key).Distinct().ToList();
                // Two things are reason enough by themselves: someone trying to switch Grudge off (locked mode), and someone dismissing its red flags one after another.
                bool dismissing = kind == "dismissal-pattern";
                bool tamper = (kind == "tamper" && Cfg.DemonKing) || dismissing;
                if (kind == "tamper" && Cfg.DemonKing && Cfg.KillSwitchEnabled) lines.Add("Tampering with Grudge trips the kill switch straight away in locked mode.");
                if (dismissing && Cfg.KillSwitchEnabled) lines.Add("Red flags being dismissed one after another trips the kill switch straight away: if someone else is doing it, this cuts them off.");
                AddVengeance(kind == "tamper" ? 100 : 40);
                int meter = Vengeance; bool boiling = Cfg.VengeanceThreshold > 0 && meter >= Cfg.VengeanceThreshold;
                lines.Add(""); lines.Add("Vengeance meter: " + meter + (Cfg.VengeanceThreshold > 0 ? " / " + Cfg.VengeanceThreshold : "") + (boiling ? "  - threshold reached" : ""));
                if (Cfg.KillSwitchEnabled && (tamper || boiling || kinds.Count >= Cfg.KillSwitchRedFlagsNeeded))
                {
                    lines.Add(""); lines.Add(kinds.Count + " different red flags within " + Cfg.KillSwitchWindowMinutes + " minutes: " + string.Join(", ", kinds.ToArray()));
                    foreach (string s in KillSwitch(enforce)) { lines.Add("  - " + s); Log.Write("RED", "kill-switch - " + s); if (s.StartsWith("KILL SWITCH")) cut = true; }
                }
                if (Cfg.LockdownEnabled && (tamper || boiling))
                {
                    lines.Add("");
                    foreach (string s in StartLockdown(enforce)) { lines.Add("  - " + s); Log.Write("RED", "lockdown - " + s); if (s.StartsWith("LOCKDOWN")) cut = true; }
                }
                if (Cfg.VengeanceShutdownAt > 0 && meter >= Cfg.VengeanceShutdownAt)
                {
                    lines.Add("");
                    if (!enforce) lines.Add("Vengeance meter passed " + Cfg.VengeanceShutdownAt + ": would shut this PC down.");
                    else
                    {
                        int code; Sys.Run(Path.Combine(Environment.SystemDirectory, "shutdown.exe"), "/s /t 60 /c \"Grudge: too many red flags. This PC shuts down in 60 seconds. To cancel, run: shutdown /a\"", 15000, out code);
                        lines.Add("LAST RESORT: this PC shuts down in 60 seconds (vengeance " + meter + " of " + Cfg.VengeanceShutdownAt + "). To cancel: press Win+R and run  shutdown /a");
                        Log.Write("RED", "last resort - shutdown scheduled in 60 seconds"); cut = true;
                    }
                }
            }
            if (evidence != "") { lines.Add(""); lines.Add("Evidence saved: " + evidence); }
            if (!enforce) { lines.Add(""); lines.Add("Grudge is in LOG-ONLY mode: nothing was changed. This is what it would have done."); }
            rec.Lines = lines; if (cut) rec.Severity = 3;
            AlertStore.Add(rec);
            sink.Red("RED FLAG: " + kind, lines, enforce, cut);
        }

        // ------------------------------------------------------------ snapshot for amber checks
        static readonly string[][] RunKeys = {
            new string[] { "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run" }, new string[] { "HKLM", @"Software\Microsoft\Windows\CurrentVersion\Run" },
            new string[] { "HKLM", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" },
            new string[] { "HKCU", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" }, new string[] { "HKLM", @"Software\Microsoft\Windows\CurrentVersion\RunOnce" } };

        public State Snapshot()
        {
            State s = new State(); s.Run = new List<string>(); s.Tasks = new List<string>(); s.Exclusions = new List<string>(); s.SystemNet = new List<string>(); s.RealTime = -1;
            foreach (string[] rk in RunKeys)
            {
                try
                {
                    RegistryKey root = RegistryKey.OpenBaseKey(rk[0] == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine, RegistryView.Registry64);
                    using (RegistryKey k = root.OpenSubKey(rk[1])) { if (k != null) foreach (string n in k.GetValueNames()) s.Run.Add(rk[0] + " " + rk[1].Substring(rk[1].LastIndexOf('\\') + 1) + (rk[1].Contains("WOW6432") ? " (32-bit)" : "") + " | " + n + " = " + k.GetValue(n)); }
                }
                catch { }
            }
            foreach (Environment.SpecialFolder f in new Environment.SpecialFolder[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
            {
                try { foreach (string file in Directory.GetFiles(Environment.GetFolderPath(f))) if (!file.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) s.Run.Add("Startup folder | " + file); } catch { }
            }
            foreach (dynamic t in Sys.AllTasks())
            {
                try { string path = (string)t.Path; if (!path.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) s.Tasks.Add(path + " -> " + Sys.TaskActions(t)); } catch { }
            }
            foreach (string sub in new string[] { "Paths", "Processes", "Extensions" })
            {
                try
                {
                    using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\" + sub))
                    { if (k != null) foreach (string n in k.GetValueNames()) s.Exclusions.Add(sub.TrimEnd('s').ToLowerInvariant() + ": " + n); }
                }
                catch { }
            }
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus"))
                    foreach (ManagementObject o in q.Get()) s.RealTime = Convert.ToBoolean(o["RealTimeProtectionEnabled"]) ? 1 : 0;
            }
            catch { }
            s.Run.Sort(); s.Tasks.Sort(); s.Exclusions.Sort();
            return s;
        }

        void SaveState() { try { Sys.WriteAtomic(DataFile("state2.json"), Json.Pretty(new JavaScriptSerializer().Serialize(state)), Encoding.UTF8); } catch { } }

        // ------------------------------------------------------------ lifecycle
        public void Start()
        {
            Directory.CreateDirectory(Cfg.DataDir);
            try { Process.EnterDebugMode(); } catch { }
            try { if (File.Exists(DataFile("state2.json"))) state = new JavaScriptSerializer().Deserialize<State>(File.ReadAllText(DataFile("state2.json"))); } catch { state = null; }
            if (state == null || state.Run == null) { state = Snapshot(); SaveState(); Log.Write("INFO", "baseline of startup entries, tasks and Defender exclusions recorded"); }
            if (state.SystemNet == null) state.SystemNet = new List<string>();
            foreach (WatchedLog w in Cfg.WatchLogs) { try { logOffsets[w.Path] = File.Exists(w.Path) ? new FileInfo(w.Path).Length : 0; } catch { } }
            Log.Write("START", "Grudge is watching. mode=" + Cfg.Mode + " admin=" + Sys.IsAdmin + " interval=" + Cfg.IntervalSeconds + "s decoys=" + (Canary.Files(Cfg).Count + Canary.Folders(Cfg).Count) + " watched-logs=" + Cfg.WatchLogs.Count);
            if (Sys.IsAdmin) { Sys.SetCanaryAudit(Cfg, false); Canary.HideFromIndex(Cfg); StartControlWatch(); }
            SweepRecent();
        }

        public void ReloadConfig()
        {
            try { Config c = Config.Load(); Cfg = c; Log.Dir = c.DataDir; } catch (Exception ex) { Log.Write("WARN", "settings unreadable, keeping the previous ones: " + ex.Message); }
        }

        public void Poll()
        {
            ReloadConfig();
            ReadControl();
            if (pass % 4 == 3) SweepRecent();
            List<ProcRow> procs = Sys.Processes(null);
            int red = 0;
            try { red += CheckDesktops(); } catch (Exception ex) { Log.Write("WARN", "hidden-desktop check failed: " + ex.Message); }
            try { red += CheckRemoteTools(procs); } catch (Exception ex) { Log.Write("WARN", "remote-tool check failed: " + ex.Message); }
            try { red += CheckWatchedLogs(); } catch (Exception ex) { Log.Write("WARN", "log watch failed: " + ex.Message); }
            try { WatchRemovableDrives(); } catch { }
            try { CheckUpload(procs); } catch (Exception ex) { Log.Write("WARN", "upload check failed: " + ex.Message); }
            if (wasAsleep && !Config.Sleeping) Wake();
            try { CheckDismissals(); } catch (Exception ex) { Log.Write("WARN", "dismissal check failed: " + ex.Message); }
            try { RetryNotifications(); } catch (Exception ex) { Log.Write("WARN", "notification retry failed: " + ex.Message); }
            if (Sys.IsAdmin) { try { Housekeeping(false); } catch (Exception ex) { Log.Write("WARN", "housekeeping failed: " + ex.Message); } }
            if (lockdownUntil != DateTime.MinValue && DateTime.Now >= lockdownUntil) { lockdownUntil = DateTime.MinValue; Log.Write("INFO", "lockdown period over. Programs it suspended stay suspended until you press Undo."); }
            if (pass % 120 == 3) { try { CheckCertificates(); } catch { } }
            if (pass % 4 == 2) { try { CheckLanguages(); } catch (Exception ex) { Log.Write("WARN", "language check failed: " + ex.Message); } }
            if (pass % 4 == 1 && Sys.IsAdmin) { try { PruneStale(); } catch { } }
            if (Cfg.DemonKing && TamperCheck != null)
            {
                try
                {
                    string repaired = TamperCheck(this);
                    if (!string.IsNullOrEmpty(repaired) && Fresh("tamper|" + repaired, 10))
                    { Red("tamper", "Part of Grudge was stopped or removed, and has been put back.", new List<Target>(), new List<string> { repaired }); red++; }
                }
                catch (Exception ex) { Log.Write("WARN", "self-check failed: " + ex.Message); }
            }
            if (pass % 4 == 0) { try { CheckAmber(procs); } catch (Exception ex) { Log.Write("WARN", "amber checks failed: " + ex.Message); } }
            pass++;
            try { File.WriteAllText(DataFile("heartbeat.txt"), DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  mode=" + Cfg.Mode + "  vengeance=" + Vengeance + "/" + Cfg.VengeanceThreshold + (LockdownActive ? "  lockdown-until=" + lockdownUntil.ToString("HH:mm") : ""), Encoding.UTF8); } catch { }
            if (Cfg.RotateDays > 0 && Sys.IsAdmin)
            {
                try
                {
                    DecoyState ds = DecoyState.Load(Cfg.DataDir); DateTime last;
                    if (ds.Items.Count > 0 && (!DateTime.TryParse(ds.LastRotation, out last) || (DateTime.Now - last).TotalDays >= Cfg.RotateDays))
                        Log.Write("INFO", "scheduled decoy rotation: " + Decoys.Rotate(Cfg, delegate(string s) { Log.Write("INFO", "rotate: " + s); }) + " item(s) replaced");
                }
                catch (Exception ex) { Log.Write("WARN", "decoy rotation failed: " + ex.Message); }
            }
            if (red == 0 && (DateTime.Now - lastOk).TotalMinutes >= 60) { Log.Write("OK", "nothing found (mode=" + Cfg.Mode + ")"); lastOk = DateTime.Now; }
            if (Sys.IsAdmin && (DateTime.Now - lastAudit).TotalMinutes >= 60) { Sys.SetCanaryAudit(Cfg, false); Canary.HideFromIndex(Cfg); lastAudit = DateTime.Now; }   // a sync tool can replace a file and drop the rule
        }

        // ------------------------------------------------------------ detectors
        public List<string> SuspiciousDesktops()
        {
            List<string> bad = new List<string>();
            foreach (string n in Native.Desktops())
            {
                if (Cfg.AllowedDesktops.Any(a => string.Equals(a, n, StringComparison.OrdinalIgnoreCase))) continue;
                Match m = Regex.Match(n, "^sbox_alternate_desktop_(local_winstation_)?0x([0-9A-Fa-f]+)$");
                if (m.Success)
                {
                    // Chromium-based apps make these for their sandbox. Accept only if the process named in it is running and validly signed.
                    try { Process p = Process.GetProcessById(Convert.ToInt32(m.Groups[2].Value, 16)); if (Sys.Sig(p.MainModule.FileName).Status == "Valid") continue; } catch { }
                }
                bad.Add(n);
            }
            return bad;
        }

        int CheckDesktops()
        {
            int red = 0;
            List<string> bad = SuspiciousDesktops();
            foreach (string k in desktopSeen.Keys.ToList()) if (!bad.Contains(k)) desktopSeen.Remove(k);
            foreach (string n in bad)
            {
                int c; desktopSeen.TryGetValue(n, out c); desktopSeen[n] = ++c;
                if (c < 2 || !Fresh("desktop|" + n, 30)) continue;       // must be there on two checks in a row
                List<int> pids = Native.DesktopPids(n);
                List<Target> targets = new List<Target>();
                foreach (int id in pids) if (id > 4 && id != Process.GetCurrentProcess().Id) targets.Add(Sys.GetTarget(id, ""));
                foreach (Target t in targets.ToList())
                    if (t.ParentId > 4 && !string.IsNullOrEmpty(t.ParentPath) && !Sys.IsWindowsPath(t.ParentPath) && !targets.Any(x => x.ProcId == t.ParentId)) targets.Add(Sys.GetTarget(t.ParentId, ""));
                Red("hidden-desktop", "A hidden desktop named '" + n + "' exists in your session.", targets, new List<string> { "Programs with windows on it: " + pids.Count });
                red++;
            }
            return red;
        }

        public List<KeyValuePair<ProcRow, string>> RemoteTools(List<ProcRow> procs) { return RemoteTools(procs, false); }
        public List<KeyValuePair<ProcRow, string>> RemoteTools(List<ProcRow> procs, bool ignoreAllowList)
        {
            List<KeyValuePair<ProcRow, string>> found = new List<KeyValuePair<ProcRow, string>>();
            foreach (ProcRow p in procs)
            {
                string b = Path.GetFileNameWithoutExtension(p.Name ?? "");
                try { if (!ignoreAllowList && Regex.IsMatch(b, Cfg.AllowRemoteTools, RegexOptions.IgnoreCase)) continue; } catch { }
                string why = "";
                if (Regex.IsMatch(b, RemoteProc, RegexOptions.IgnoreCase)) why = "known remote-control program name";
                else if (!string.IsNullOrEmpty(p.Path) && !Sys.IsWindowsPath(p.Path))
                {
                    string text;
                    if (!vendorCache.TryGetValue(p.Path, out text))
                    {
                        text = "";
                        try { FileVersionInfo vi = FileVersionInfo.GetVersionInfo(p.Path); text = vi.ProductName + " " + vi.CompanyName + " " + vi.FileDescription; } catch { }
                        vendorCache[p.Path] = text;
                    }
                    Match m = Regex.Match(text, RemoteVendor, RegexOptions.IgnoreCase);
                    if (m.Success) why = "remote-control vendor in file details (" + m.Value + ")";
                }
                if (why != "") found.Add(new KeyValuePair<ProcRow, string>(p, why));
            }
            return found;
        }

        int CheckRemoteTools(List<ProcRow> procs)
        {
            int red = 0;
            foreach (KeyValuePair<ProcRow, string> f in RemoteTools(procs))
            {
                if (!Fresh("remote|" + f.Key.Id + "|" + f.Key.Started.Ticks, 720)) continue;
                Target t = Sys.GetTarget(f.Key.Id, f.Key.Path);
                Red("remote-tool", "A remote-control program is running: " + t.Name + ".", new List<Target> { t }, new List<string> { f.Value });
                red++;
            }
            return red;
        }

        // Called the moment Windows logs an audited open (Security event 4663).
        public void OnCanaryEvent(string obj, int procId, string procPath, string user, DateTime time)
        {
            bool isFile = Canary.Files(Cfg).Any(f => string.Equals(f, obj, StringComparison.OrdinalIgnoreCase));
            bool isFolder = Canary.Folders(Cfg).Any(f => string.Equals(f, obj, StringComparison.OrdinalIgnoreCase));
            if (!isFile && !isFolder) return;
            if (procId <= 4 || procId == Process.GetCurrentProcess().Id) return;
            if (Sys.Like(procPath, Cfg.SafeReaders)) return;
            // The Start menu (and any other shell program the owner lists) looks inside the folder of each "Recent" item when it is shown. Listing a decoy
            // folder by the signed copy of such a program is not a flag; the same program OPENING a decoy file still is.
            if (isFolder && !isFile && Sys.Like(procPath, Cfg.SafeListers) && Suppress.Signed(Sys.Sig(procPath).Status)) return;
            // Windows' Automatic Maintenance (search index upkeep, Storage Sense, disk check) runs every day inside taskhostw.exe and walks the user's folders.
            // The signed copy in System32, started by the Task Scheduler's svchost.exe, may LIST a decoy folder. Opening a decoy file is still a red flag.
            if (isFolder && !isFile && IsMaintenanceHost(procId, procPath))
            { if (Fresh("maintenance|" + obj, 720)) Log.Write("INFO", "Windows maintenance (taskhostw.exe, started by the Task Scheduler) listed a decoy folder; not flagged (" + Path.GetFileName(obj) + ")"); return; }
            // An installer run asks for a harmless end-to-end test by naming its own process in a file only administrators can write.
            try
            {
                if (File.Exists(SelfTestFlag) && (DateTime.Now - File.GetLastWriteTime(SelfTestFlag)).TotalSeconds < 120 && File.ReadAllText(SelfTestFlag).Trim() == procId.ToString())
                { Log.Write("TEST", "canary-read detected for the installer's self-test (" + Path.GetFileName(obj) + "); no action taken"); try { File.Delete(SelfTestFlag); } catch { } return; }
            }
            catch { }
            // Grudge's own setup and maintenance touch the decoy folders to refresh the audit rules. Never flag Grudge on itself.
            // (Its program folder is writable by administrators only, so this cannot be used to read decoys without admin already.)
            if (!string.IsNullOrEmpty(procPath) && (string.Equals(procPath, Paths.InstalledExe, StringComparison.OrdinalIgnoreCase) || string.Equals(procPath, Paths.ThisExe, StringComparison.OrdinalIgnoreCase)))
            { Log.Write("INFO", "ignored a decoy access by Grudge's own setup or maintenance (" + Path.GetFileName(obj) + ")"); return; }
            if (!Fresh("canary|" + procPath + "|" + procId, 10)) return;
            Target t = Sys.GetTarget(procId, procPath);
            string what = isFolder ? "listed the decoy folder" : "opened the decoy file";
            Red("canary-read", Path.GetFileName(procPath ?? "") + " " + what + ".", new List<Target> { t },
                new List<string> { "As user: " + user + "   At: " + time.ToString("HH:mm:ss"), "Touched: " + obj });
        }

        static bool IsMaintenanceHost(int procId, string procPath)
        {
            try
            {
                string sys = Environment.SystemDirectory;
                if (!string.Equals(procPath, Path.Combine(sys, "taskhostw.exe"), StringComparison.OrdinalIgnoreCase)) return false;
                if (!Suppress.Signed(Sys.Sig(procPath).Status)) return false;
                Target t = Sys.GetTarget(procId, procPath);
                return t.Alive && string.Equals(t.ParentPath, Path.Combine(sys, "svchost.exe"), StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        public void OnNewService(string name, string imagePath) { Amber("new service installed", name + " -> " + imagePath); }

        // ---- experimental auto mode of the AI add-on (see Auto in Mcp.cs). Both run on the engine's own thread only. ----
        // Contains one program because an assistant asked. It is recorded as a red flag of its own, so it shows on screen and can be undone like any other,
        // but it is "local": it never counts towards the kill switch or the vengeance meter, so an assistant cannot cut the network this way.
        public string AgentContain(int procId, string reason)
        {
            ProcRow p = Sys.Processes("ProcessId=" + procId).FirstOrDefault();
            if (p == null) return "Not done: no running program has pid " + procId + ".";
            Target t = Sys.GetTarget(procId, p.Path);
            if (IsProtected(t)) return "Not done: " + t.Name + " is a protected Windows process, so Grudge will not suspend it.";
            if (!string.IsNullOrEmpty(t.Path) && (string.Equals(t.Path, Paths.InstalledExe, StringComparison.OrdinalIgnoreCase) || string.Equals(t.Path, Paths.ThisExe, StringComparison.OrdinalIgnoreCase))) return "Not done: that is Grudge itself.";
            if (!Cfg.Enforce) return "Not done: Grudge is in log-only mode, asleep or holding back, so it is not containing anything right now.";
            reason = Regex.Replace(reason ?? "", @"\s+", " ").Trim(); if (reason.Length > 200) reason = reason.Substring(0, 200);
            Red("assistant-contain", "An AI assistant asked Grudge to contain " + t.Name + ".", new List<Target> { t },
                new List<string> { "Reason it gave: " + (reason == "" ? "(none)" : reason), "Experimental auto mode is on, so this was done without asking. If it was a mistake, press Undo." }, true, null);
            AlertRecord made = AlertStore.Load().LastOrDefault(a => a.Kind == "assistant-contain");
            return made == null ? "Asked, but no alert was recorded: see the log." : "Alert " + made.Id + " raised.\n" + string.Join("\n", (made.Lines ?? new List<string>()).ToArray());
        }

        // Tells the owner, as an amber alert, about something the assistant did by itself that relaxed Grudge (released a program, closed a red flag).
        public void AgentNote(string text, List<string> detail) { Amber("AI add-on acted by itself", text, detail); }

        // ---- suspicious / too-many command shells ----
        public static readonly string[] ShellNames = { "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe" };
        public static bool IsShell(string name) { name = (name ?? "").ToLowerInvariant(); return Array.IndexOf(ShellNames, name) >= 0; }
        static readonly string[] TrustedParents = { "claude.exe", "code.exe", "devenv.exe", "windowsterminal.exe", "openconsole.exe", "conhost.exe", "node.exe", "bash.exe", "git.exe", "sh.exe", "fork.exe", "wt.exe", "unity.exe", "unity hub.exe", "dotnet.exe", "msbuild.exe" };
        static readonly string[] ExploitParents = { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "onenote.exe", "mspub.exe", "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "acrobat.exe", "acrord32.exe", "winrar.exe", "7zfm.exe", "outlook.exe" };
        static readonly string[] RemoteExecParents = { "wsmprovhost.exe", "winrshost.exe", "psexesvc.exe", "paexec.exe", "wmiprvse.exe" };
        const string ShellMalware = @"(-enc(odedcommand)?\s|\s-e\s+[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|downloadfile|net\.webclient|invoke-expression|\biex\b|invoke-webrequest[^\n]*\|[^\n]*iex|certutil[^\n]*(-urlcache|-decode|-encode)|bitsadmin[^\n]*/transfer|start-bitstransfer|mshta\s+(http|javascript:|vbscript:)|regsvr32[^\n]*(scrobj|/i:http)|rundll32[^\n]*(javascript:|\\users\\|\\temp\\|\\appdata\\)|-w(indowstyle)?\s+hidden|set-mppreference[^\n]*disable|add-mppreference[^\n]*exclusion|vssadmin[^\n]*delete[^\n]*shadow|wmic[^\n]*process\s+call\s+create|new-object\s+net\.|reg\s+add[^\n]*\\run)";

        // Returns one of: trusted (ignore), exploit/remote/drop (bad origin), or plain (conventional). Walks up to 5 ancestors.
        string ClassifyShell(ProcRow p, Dictionary<int, ProcRow> byId, out string reason)
        {
            reason = "";
            int cur = p.ParentId;
            for (int hop = 0; hop < 5 && cur > 4; hop++)
            {
                ProcRow a; if (!byId.TryGetValue(cur, out a)) break;
                string an = (a.Name ?? "").ToLowerInvariant();
                if (Array.IndexOf(TrustedParents, an) >= 0) { reason = "started by " + a.Name; return "trusted"; }
                if (!string.IsNullOrEmpty(a.Path) && (string.Equals(a.Path, Paths.InstalledExe, StringComparison.OrdinalIgnoreCase) || string.Equals(a.Path, Paths.ThisExe, StringComparison.OrdinalIgnoreCase))) { reason = "started by Grudge"; return "trusted"; }
                if (Array.IndexOf(ExploitParents, an) >= 0) { reason = "started by " + a.Name + " (a document or browser starting a shell is a common attack)"; return "exploit"; }
                if (Array.IndexOf(RemoteExecParents, an) >= 0) { reason = "started over the network by " + a.Name + " (a shell launched remotely)"; return "remote"; }
                if (!string.IsNullOrEmpty(a.Path) && !Sys.IsWindowsPath(a.Path) && Regex.IsMatch(a.Path, @"\\(AppData|Temp|Downloads|Public)\\", RegexOptions.IgnoreCase) && Sys.Sig(a.Path).Status != "Valid")
                { reason = "started by an unsigned program in a user folder: " + a.Path; return "drop"; }
                cur = a.ParentId;
            }
            return "plain";
        }

        // Browsers start a browser extension's helper program (a "native messaging host") through cmd.exe when the helper is a .bat file, which looks exactly
        // like "a browser started a shell". It is accepted only when the script named on the command line is a helper registered with that browser family
        // AND the extension asking for it is one the registration allows. Registering a helper already needs the ability to run programs as this user.
        static readonly string[] NativeHostKeys = { @"Software\Google\Chrome\NativeMessagingHosts", @"Software\Microsoft\Edge\NativeMessagingHosts", @"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts", @"Software\Chromium\NativeMessagingHosts" };
        public static bool IsRegisteredNativeHost(string commandLine, out string host)
        {
            host = "";
            Match m = Regex.Match(commandLine ?? "", @"/c\s+""+([^""]+\.(?:bat|cmd))""\s+(chrome-extension://[a-p]{32}/)", RegexOptions.IgnoreCase);
            if (!m.Success) return false;
            string script = m.Groups[1].Value, origin = m.Groups[2].Value;
            foreach (RegistryHive hive in new RegistryHive[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
                foreach (RegistryView view in new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 })
                    foreach (string keyPath in NativeHostKeys)
                    {
                        try
                        {
                            using (RegistryKey k = RegistryKey.OpenBaseKey(hive, view).OpenSubKey(keyPath))
                            {
                                if (k == null) continue;
                                foreach (string name in k.GetSubKeyNames())
                                {
                                    try
                                    {
                                        string manifest; using (RegistryKey h = k.OpenSubKey(name)) manifest = h == null ? null : Convert.ToString(h.GetValue(""));
                                        if (string.IsNullOrEmpty(manifest) || !File.Exists(manifest) || new FileInfo(manifest).Length > 65536) continue;
                                        Dictionary<string, object> doc = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(manifest));
                                        object p, origins; if (!doc.TryGetValue("path", out p) || !doc.TryGetValue("allowed_origins", out origins)) continue;
                                        string path = Convert.ToString(p); if (!Path.IsPathRooted(path)) path = Path.Combine(Path.GetDirectoryName(manifest), path);
                                        if (!string.Equals(Path.GetFullPath(path), Path.GetFullPath(script), StringComparison.OrdinalIgnoreCase)) continue;
                                        bool allowed = false;
                                        if (origins is System.Collections.IEnumerable && !(origins is string)) foreach (object o in (System.Collections.IEnumerable)origins) if (string.Equals(Convert.ToString(o), origin, StringComparison.OrdinalIgnoreCase)) allowed = true;
                                        if (allowed) { host = name; return true; }
                                    }
                                    catch { }
                                }
                            }
                        }
                        catch { }
                    }
            return false;
        }

        // ---- AI assistants and developer tools: best effort, amber only. A risky-looking command may be exactly what the owner asked for. ----
        const string AgentRisk = @"(set-mppreference[^\n]*-disable|add-mppreference[^\n]*-exclusion|remove-mppreference|sc(\.exe)?\s+(stop|delete|config)\s+\S*(windefend|grudge|sense)|vssadmin[^\n]*delete[^\n]*shadow|wbadmin[^\n]*delete|bcdedit[^\n]*recoveryenabled[^\n]*no|wevtutil[^\n]*\bcl\b|clear-eventlog|netsh[^\n]*advfirewall[^\n]*state\s+off|set-netfirewallprofile[^\n]*-enabled\s+false|net(\.exe)?\s+user\s+\S+\s+\S+\s+/add|net(\.exe)?\s+localgroup\s+administrators[^\n]*/add|reg(\.exe)?\s+add[^\n]*\\currentversion\\run|new-service\b|schtasks[^\n]*/delete[^\n]*grudge|taskkill[^\n]*grudge|stop-process[^\n]*grudge|grudge-config\.json|downloadstring|downloadfile|invoke-webrequest[^\n]*\|[^\n]*(iex|invoke-expression)|curl[^\n]*\|\s*(sh|bash|iex)|certutil[^\n]*-urlcache|bitsadmin[^\n]*/transfer|cipher\s+/w|format(\.com)?\s+[a-z]:|remove-item[^\n]*-recurse[^\n]*(\\users\\[^\\\s]+\\?(\s|$)|\$env:userprofile\s|\$home\s))";

        // PowerShell tools often pass the command base64-encoded. Returns the command line with any such blob decoded, so it can be read.
        public static string DecodeEncodedCommand(string commandLine)
        {
            try
            {
                Match m = Regex.Match(commandLine ?? "", @"-e(nc(odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})", RegexOptions.IgnoreCase);
                if (m.Success) return commandLine + "\n[decoded] " + Encoding.Unicode.GetString(Convert.FromBase64String(m.Groups[3].Value));
            }
            catch { }
            return commandLine ?? "";
        }

        void CheckAgentCommand(ProcRow p, string startedBy)
        {
            if (!Cfg.AgentWatch || startedBy == "started by Grudge") return;
            string text = DecodeEncodedCommand(p.CommandLine);
            Match m; try { m = Regex.Match(text, AgentRisk, RegexOptions.IgnoreCase); } catch { return; }
            if (!m.Success) return;
            string shown = text.Length > 400 ? text.Substring(0, 400) + " ..." : text;
            Amber("a high-risk command was run by an AI or developer tool", p.Name + " (" + startedBy + "): matched \"" + m.Value.Trim() + "\"",
                new List<string> { "Command: " + shown, "This is only a heads-up: Grudge did nothing to it. If you asked for this, ignore it. If you did not, stop the assistant and check what else it ran." });
        }

        // One call made through the AI add-on, as recorded in the Windows Event Log.
        readonly List<KeyValuePair<DateTime, string[]>> mcpCalls = new List<KeyValuePair<DateTime, string[]>>();
        public void OnMcpCall(string tool, string outcome, string client, string args, DateTime when)
        {
            Log.Write("MCP", (client == "" ? "an assistant" : client) + " called " + tool + " -> " + outcome + (args == "" ? "" : "   " + (args.Length > 120 ? args.Substring(0, 120) + "..." : args)));
            if (!Cfg.AgentWatch) return;
            DateTime now = DateTime.Now; mcpCalls.Add(new KeyValuePair<DateTime, string[]>(now, new string[] { tool, outcome }));
            mcpCalls.RemoveAll(c => (now - c.Key).TotalMinutes > 15);
            string who = client == "" ? "An AI assistant" : "An AI assistant (" + client + ")";
            List<string> tip = new List<string> { "Amber only: Grudge cannot know whether you asked for this. The full record is in the Windows Event Log (Application, source Grudge, event 2001) and in Grudge's log." };
            if (tool == "grudge_request_secret" && Fresh("mcp|secret", 5)) Amber("AI add-on activity", who + " asked to see a stored notification address (" + outcome + ").", tip);
            int recent = mcpCalls.Count(c => (now - c.Key).TotalMinutes <= 2);
            if (recent >= 40 && Fresh("mcp|burst", 30)) Amber("AI add-on activity", who + " made " + recent + " requests to Grudge in two minutes.", tip);
            int declined = mcpCalls.Count(c => (now - c.Key).TotalMinutes <= 10 && c.Value[1] == "declined");
            if (declined >= 3 && Fresh("mcp|declined", 30)) Amber("AI add-on activity", who + " has asked " + declined + " times in ten minutes for something you declined.", tip);
            if (tool == "grudge_request_undo" && recentRed.Any(r => (now - r.Value).TotalMinutes <= 15) && Fresh("mcp|undo", 15))
                Amber("AI add-on activity", who + " asked to release what Grudge contained, within 15 minutes of a red flag (" + outcome + ").", tip);
        }

        readonly List<DateTime> shellTimes = new List<DateTime>();
        public void OnProcessStart(ProcRow p, List<ProcRow> all)
        {
            if (!IsShell(p.Name) || p.Id == Process.GetCurrentProcess().Id) return;
            if (LockdownOnStart(p, all)) return;                    // during a lockdown, untrusted shells are simply frozen
            if (!Cfg.ShellWatch && !Cfg.AgentWatch) return;
            Dictionary<int, ProcRow> byId = new Dictionary<int, ProcRow>();
            foreach (ProcRow x in all) byId[x.Id] = x;
            string reason; string verdict = ClassifyShell(p, byId, out reason);
            if (verdict == "trusted") { CheckAgentCommand(p, reason); return; }         // AI and developer tools, terminals: never red-flagged or suspended; high-risk commands get an amber heads-up
            if (!Cfg.ShellWatch) return;
            string cl = p.CommandLine ?? "";
            if (cl.IndexOf(Path.Combine(Paths.InstallDir, "RemoteWatch.ps1"), StringComparison.OrdinalIgnoreCase) >= 0) return;   // Grudge's own RemoteWatch task runs hidden
            bool malCmd = false; try { malCmd = Regex.IsMatch(cl, ShellMalware, RegexOptions.IgnoreCase); } catch { }
            bool badOrigin = verdict == "exploit" || verdict == "remote" || verdict == "drop";
            string nativeHost;
            if (verdict == "exploit" && !malCmd && string.Equals(p.Name, "cmd.exe", StringComparison.OrdinalIgnoreCase) && IsRegisteredNativeHost(cl, out nativeHost))
            {
                if (Fresh("nativehost|" + nativeHost, 720)) Log.Write("INFO", "a browser started the registered helper of one of its extensions (" + nativeHost + "); not flagged");
                return;
            }
            if (malCmd || badOrigin)
            {
                if (!Fresh("shell|" + p.Id, 5)) return;
                Target t = Sys.GetTarget(p.Id, p.Path);
                List<string> notes = new List<string>();
                if (badOrigin) notes.Add(reason);
                if (malCmd) notes.Add("Its command line matches a known malware pattern.");
                notes.Add("Command: " + (cl.Length > 300 ? cl.Substring(0, 300) + " ..." : cl));
                notes.Add("If this was you, press Undo to release it.");
                Red("suspicious-shell", p.Name + " was started in a way malware uses.", new List<Target> { t }, notes);
                return;
            }
            // conventional: count within the window
            DateTime now = DateTime.Now; shellTimes.Add(now);
            shellTimes.RemoveAll(delegate(DateTime d) { return (now - d).TotalSeconds > Cfg.ShellBurstWindowSeconds; });
            if (shellTimes.Count >= Cfg.ShellBurstThreshold && Fresh("shellburst", Cfg.ShellBurstWindowSeconds / 60 + 2))
            {
                List<Target> targets = new List<Target>();
                foreach (ProcRow s in all) if (IsShell(s.Name) && s.Started >= now.AddSeconds(-Cfg.ShellBurstWindowSeconds))
                    { string r; if (ClassifyShell(s, byId, out r) != "trusted") targets.Add(Sys.GetTarget(s.Id, s.Path)); }
                Red("shell-burst", shellTimes.Count + " command shells were opened within " + Cfg.ShellBurstWindowSeconds + " seconds.", targets,
                    new List<string> { "That is more than the threshold of " + Cfg.ShellBurstThreshold + ". If you are doing this yourself, press Undo and raise the threshold in setup." });
            }
        }

        int CheckWatchedLogs()
        {
            int red = 0;
            foreach (WatchedLog w in Cfg.WatchLogs)
            {
                if (string.IsNullOrEmpty(w.Path) || !File.Exists(w.Path)) continue;
                long len = new FileInfo(w.Path).Length; long from;
                if (!logOffsets.TryGetValue(w.Path, out from)) { logOffsets[w.Path] = len; continue; }
                if (len < from) from = 0;                 // the log was replaced or cleared
                if (len == from) continue;
                string added;
                using (FileStream fs = new FileStream(w.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                { fs.Seek(from, SeekOrigin.Begin); using (StreamReader sr = new StreamReader(fs, Encoding.UTF8)) added = sr.ReadToEnd(); }
                logOffsets[w.Path] = len;
                string pattern = string.IsNullOrEmpty(w.Pattern) ? "ALERT" : w.Pattern;
                List<string> hits = added.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && Regex.IsMatch(l, pattern, RegexOptions.IgnoreCase)).ToList();
                if (hits.Count == 0) continue;
                string label = string.IsNullOrEmpty(w.Label) ? Path.GetFileName(w.Path) : w.Label;
                if (string.Equals(w.Level, "Amber", StringComparison.OrdinalIgnoreCase)) { foreach (string h in hits.Take(5)) Amber("watched log: " + label, h); }
                else
                {
                    List<string> notes = new List<string> { "Log: " + w.Path }; notes.AddRange(hits.Take(8));
                    Red("watched-log", label + " reported " + hits.Count + " alert line(s).", new List<Target>(), notes); red++;
                }
            }
            return red;
        }

        void CheckAmber(List<ProcRow> procs)
        {
            bool changed = false;
            State now = Snapshot();
            foreach (string a in now.Run.Except(state.Run ?? new List<string>())) Amber("new startup entry", a);
            foreach (string a in now.Tasks.Except(state.Tasks ?? new List<string>())) Amber("new scheduled task", a);
            foreach (string a in now.Exclusions.Except(state.Exclusions ?? new List<string>())) HandleNewExclusion(a);
            if (!now.Run.SequenceEqual(state.Run ?? new List<string>())) { state.Run = now.Run; changed = true; }
            if (!now.Tasks.SequenceEqual(state.Tasks ?? new List<string>())) { state.Tasks = now.Tasks; changed = true; }
            if (!now.Exclusions.SequenceEqual(state.Exclusions ?? new List<string>())) { state.Exclusions = now.Exclusions; changed = true; }
            if (now.RealTime == 0 && state.RealTime == 1)
            {
                // Alone, this is often the owner. During an incident (a lockdown, or a red flag in the last ten minutes) it is treated as part of the attack.
                bool incident = LockdownActive || recentRed.Any(r => (DateTime.Now - r.Value).TotalMinutes <= 10);
                if (incident) Red("defender-off", "Microsoft Defender's real-time protection was switched off while Grudge was already dealing with a red flag.", new List<Target>(), new List<string> { "If Grudge cannot turn it back on: Windows Security > Virus & threat protection > Manage settings." }, false,
                    delegate(bool enforce) { return enforce ? RecoverDefender() : new List<string> { "would try to switch Defender's real-time protection back on" }; });
                else Amber("Defender real-time protection was turned OFF", "Turn it back on in Windows Security unless you switched it off yourself.");
            }
            if (now.RealTime != state.RealTime) { state.RealTime = now.RealTime; changed = true; }

            // programs running as a service (session 0), outside the Windows folder, with a connection to the internet
            Dictionary<int, List<string>> conns = Sys.Connections();
            foreach (ProcRow p in procs)
            {
                List<string> c;
                if (p.SessionId != 0 || string.IsNullOrEmpty(p.Path) || !conns.TryGetValue(p.Id, out c) || !c.Any(Sys.IsPublicRemote)) continue;
                if (Sys.IsWindowsPath(p.Path) || Sys.Like(p.Path, Cfg.AllowedSystemNetPaths) || state.SystemNet.Contains(p.Path, StringComparer.OrdinalIgnoreCase)) continue;
                if (string.Equals(p.Path, Paths.InstalledExe, StringComparison.OrdinalIgnoreCase)) continue;
                SigInfo sig = Sys.Sig(p.Path);
                Amber("system-level program using the internet", p.Path + "  signed by: " + sig.Signer + " [" + sig.Status + "]");
                state.SystemNet.Add(p.Path); changed = true;
            }
            if (changed) SaveState();
        }

        // ------------------------------------------------------------ drill: the real containment code against a harmless dummy
        public int Drill(bool includeKillSwitch)
        {
            int fail = 0;
            PruneStale();
            if (PendingActions() > 0) { Log.Write("FAIL", "drill refused: Grudge has real actions waiting to be undone. Deal with those first (Undo)."); return 1; }
            try { Process.EnterDebugMode(); } catch { }
            string dir = DataFile("drill"); Directory.CreateDirectory(dir);
            string exe = Path.Combine(dir, "grudge-drill.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "PING.EXE"), exe, true);
            ProcessStartInfo si = new ProcessStartInfo(exe, "-n 600 127.0.0.1"); si.UseShellExecute = false; si.CreateNoWindow = true;
            Process proc = Process.Start(si);
            System.Threading.Thread.Sleep(2000);
            try
            {
                Log.Write("DRILL", "dummy program started: " + exe + " pid " + proc.Id);
                Target t = Sys.GetTarget(proc.Id, exe);
                string ev = SaveEvidence("drill", new List<Target> { t }, new List<string> { "drill" });
                if (ev != "" && t.Sha256 != "") Log.Write("PASS", "evidence saved with file fingerprint"); else { Log.Write("FAIL", "evidence not saved"); fail++; }
                foreach (string s in Contain(t, true).Steps) Log.Write("DRILL", s);
                System.Threading.Thread.Sleep(1000);
                if (AllSuspended(proc.Id)) Log.Write("PASS", "suspend: every thread of the dummy is suspended"); else { Log.Write("FAIL", "suspend: the dummy is still running"); fail++; }
                int rules = Sys.FirewallGrudgeRules().Count;
                if (rules >= 2) Log.Write("PASS", "firewall: " + rules + " block rules present"); else { Log.Write("FAIL", "firewall: expected 2 block rules, found " + rules); fail++; }
                if (includeKillSwitch)
                {
                    int before = Sys.PhysicalAdapters(true).Count;
                    foreach (string s in KillSwitch(true)) Log.Write("DRILL", s);
                    System.Threading.Thread.Sleep(4000);
                    int still = Sys.PhysicalAdapters(true).Count;
                    if (before > 0 && still == 0) Log.Write("PASS", "kill switch: " + before + " adapter(s) switched off"); else { Log.Write("FAIL", "kill switch: " + still + " adapter(s) still enabled"); fail++; }
                }
                Undo();
                System.Threading.Thread.Sleep(2000);
                if (!AllSuspended(proc.Id)) Log.Write("PASS", "undo: dummy program resumed"); else { Log.Write("FAIL", "undo: dummy still suspended"); fail++; }
                rules = Sys.FirewallGrudgeRules().Count;
                if (rules == 0) Log.Write("PASS", "undo: firewall rules removed"); else { Log.Write("FAIL", "undo: " + rules + " firewall rules left"); fail++; }
                if (includeKillSwitch)
                {
                    System.Threading.Thread.Sleep(6000);
                    int off = Sys.PhysicalAdapters(false).Count - Sys.PhysicalAdapters(true).Count;
                    if (off == 0) Log.Write("PASS", "undo: network adapters enabled again"); else { Log.Write("FAIL", "undo: " + off + " adapter(s) still disabled"); fail++; }
                }
            }
            catch (Exception ex) { Log.Write("FAIL", "drill stopped: " + ex.Message); fail++; }
            finally
            {
                try { Native.Resume(proc.Id); proc.Kill(); } catch { }
                System.Threading.Thread.Sleep(500);
                try { Directory.Delete(dir, true); } catch { }
            }
            if (fail == 0) Log.Write("PASS", "DRILL PASSED: suspend, firewall block and undo all work on this PC"); else Log.Write("FAIL", "DRILL FAILED: " + fail + " step(s) did not work");
            return fail;
        }

        static bool AllSuspended(int procId)
        {
            try
            {
                Process p = Process.GetProcessById(procId); int n = 0, s = 0;
                foreach (ProcessThread th in p.Threads) { n++; if (th.ThreadState == System.Diagnostics.ThreadState.Wait && th.WaitReason == ThreadWaitReason.Suspended) s++; }
                return n > 0 && s == n;
            }
            catch { return false; }
        }
    }
}
