// Grudge - entry point, installer, guardian service and self-test.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Grudge
{
    public class NullSink : IAlertSink
    {
        public void Amber(string kind, string text) { }
        public void Red(string title, List<string> lines, bool enforce, bool networkCut) { }
    }

    public class InstallOptions
    {
        public List<string> PlantFolders = new List<string>();
        public List<string> DecoyTypes = new List<string>();
        public bool MakeDecoyFolder;
        public string Email = "";
        public bool InstallRemoteWatch;
        public bool RunTests = true;
        public string UnlockKey;          // key for the passphrase currently in force, when the installed copy is locked
        public bool RestorePoint;         // make a Windows restore point before changing anything
        public Dictionary<string, byte[]> Certificates = new Dictionary<string, byte[]>();   // receivers' public certificates to keep, by thumbprint
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            string cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "--setup";
            bool quiet = args.Contains("--quiet");
            string report = null; int ri = Array.IndexOf(args, "--report"); if (ri >= 0 && ri + 1 < args.Length) report = args[ri + 1];
            Config cfg = Config.Load(); Log.Dir = cfg.DataDir;
            if (report != null) Log.Echo = delegate(string line) { try { File.AppendAllText(report, line + "\r\n"); } catch { } };
            try
            {
                if (cmd == "--service") { ServiceBase.Run(new GuardianService()); return 0; }
                if (cmd == "--mcp") return Mcp.Run();
                if (cmd == "--checkfile" && args.Length > 2)
                {
                    // Vets one file and writes the verdict to a text file. Read-only; works without administrator rights.
                    DownloadVerdict dv = Downloads.Check(args[1]);
                    File.WriteAllLines(args[2], new string[] { "Level: " + dv.Level + " (0 fine, 1 closer look, 2 do not run)", "Summary: " + dv.Summary }.Concat(dv.Notes).ToArray());
                    return dv.Level;
                }
                if (cmd == "--notifytest" && args.Length > 3)
                {
                    // Sends one test message to a single destination and writes what happened:  --notifytest <Type> <address> <result file>
                    //   optional:  --key <shared key>  [--encrypt]
                    Config probe = new Config(); probe.ScrubSecrets = true; probe.Notify = new List<NotifyTarget>(); NotifyTarget nt = new NotifyTarget(); nt.Type = args[1]; nt.Url = args[2]; nt.When = "All"; nt.Details = true; probe.Notify.Add(nt);
                    int ki = Array.IndexOf(args, "--key"); if (ki > 0 && ki + 1 < args.Length) { nt.Key = args[ki + 1]; nt.Encrypt = args.Contains("--encrypt"); }
                    if (args.Contains("--notice")) { List<Notifier.Result> rs = Notifier.SendDetailed(probe, "AMBER", "test", "secret summary", new List<string> { "secret detail" }); List<string> outl = rs.Select(x => x.ToString()).ToList(); foreach (Notifier.Result x in rs) if (!x.Ok && x.CouldNotProtect) outl.Add("notice instead: " + Notifier.Notice(probe, nt, "Grudge raised an alert but could not encrypt it for this channel, so no details were sent.")); File.WriteAllLines(args[3], outl.ToArray()); return 0; }
                    File.WriteAllLines(args[3], Notifier.Send(probe, "AMBER", "test", "This is a test message from Grudge. Nothing is wrong.", new List<string> { "line one", "ran: tool.exe --password hunter2" }).ToArray());
                    return 0;
                }
                if (cmd == "--selftest") return SelfTest(args.Length > 1 ? args[1] : Path.Combine(Path.GetTempPath(), "grudge-selftest.txt"));
                Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
                if (cmd == "--watch") { Application.Run(new TrayContext(cfg)); return 0; }
                if (cmd == "--console")
                {
                    // Locked: Grudge opens only with the passphrase, and runs with administrator rights, so that alerts can then be worked through
                    // without a Windows prompt and a passphrase prompt for every button. The key stays in this window's memory and nowhere else.
                    string consoleKey = null;
                    if (cfg.Locked)
                    {
                        if (!Sys.IsAdmin) return Elevate(args);
                        consoleKey = Ui.AskPass(cfg, "Enter the Grudge passphrase to open Grudge."); if (consoleKey == null) return 1;
                    }
                    Application.Run(new ConsoleForm(false, consoleKey)); return 0;
                }
                if (cmd == "--alerttest") { Application.Run(new AlertForm("RED FLAG: test", new List<string> { "This is a test of the Grudge alert window.", "", "Program: C:\\Users\\Public\\example.exe  (pid 1234)", "  - would suspend example.exe (pid 1234)" }, false, false, null, args.Length > 1 ? 6 : 0)); return 0; }

                // everything below changes the PC, so it needs administrator rights
                if (!Sys.IsAdmin) return Elevate(args);
                if (args.Contains("--confirm"))
                {
                    // The request came from the AI add-on: the person at the screen decides.
                    string what = cmd == "--undo" ? "reverse what Grudge did for alert " + (args.Length > 1 ? args[1] : "?") + " (resume the program and remove its firewall block)" : cmd == "--resolve" ? "mark alert " + (args.Length > 1 ? args[1] : "?") + " as dealt with"
                        : cmd == "--rotate" ? "replace the generated decoy files with new ones" : cmd == "--drill" ? "run the containment drill on a harmless dummy program"
                        : cmd == "--revealsecret" ? "SHOW IT the secret address of notification destination " + (args.Length > 1 ? args[1] : "?") + ".\r\n\r\nIf you agree, that address is sent to the AI service and may be kept in its records. Anyone holding it can post to that channel" : null;
                    if (what == null) return 1;
                    if (Ui.Box("An AI assistant is asking Grudge to " + what + ".\r\n\r\nOnly agree if you asked it to do this. If you are not sure, choose No.", "Grudge - request from an AI assistant", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    { Log.Write("MCP", "the owner declined: " + cmd); return 1; }
                    Log.Write("MCP", "the owner agreed: " + cmd);
                }
                if (cmd == "--recoverdefender")
                {
                    List<string> done = new Engine(cfg, new NullSink()).RecoverDefender();
                    Say(quiet, string.Join("\r\n\r\n", done.ToArray()), done.Any(d => d.StartsWith("COULD NOT"))); return 0;
                }
                if (cmd == "--endprogram" && args.Length > 1)
                {
                    int target; if (!int.TryParse(args[1], out target)) return 1;
                    string outcome; bool ended = new Engine(cfg, new NullSink()).EndContained(target, out outcome);
                    Say(quiet, outcome, !ended); return ended ? 0 : 1;
                }
                if (cmd == "--isolate")
                {
                    // The emergency button. No passphrase is asked for cutting the PC off (reconnecting does need it in locked mode).
                    List<string> what = new List<string>(); if (cfg.KillNetwork || !cfg.KillFirewallLockdown) what.Add("Wi-Fi and Ethernet switched off"); if (cfg.KillFirewallLockdown) what.Add("firewall set to block all traffic"); if (cfg.KillBluetooth) what.Add("Bluetooth service stopped");
                    if (!args.Contains("--yes") && Ui.Box("Cut this PC off from the network right now?\r\n\r\nThis will: " + string.Join("; ", what.ToArray()) + ".\r\nPrograms keep running and nothing is deleted. Online meetings, downloads and remote sessions will drop.\r\n\r\nTo reconnect afterwards: open Grudge > Contained now > Undo" + (cfg.Locked ? " (needs your passphrase)." : "."),
                        "Grudge - isolate this PC", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return 1;
                    List<string> done = new Engine(cfg, new NullSink()).IsolateNow();
                    Say(quiet, "This PC is isolated.\r\n\r\n" + string.Join("\r\n", done.ToArray()) + "\r\n\r\nTo reconnect: open Grudge > Contained now > Undo.", false); return 0;
                }
                if (cmd == "--revealsecret")
                {
                    // Reached only through the AI add-on, after the on-screen yes above. Both keys must be on, and locked mode also wants the passphrase.
                    if (!args.Contains("--confirm") || args.Length < 3 || !(cfg.AgentSecretsKey1 && cfg.AgentSecretsKey2)) return 1;
                    int number; if (!int.TryParse(args[1], out number) || number < 1 || number > cfg.Notify.Count) return 1;
                    if (cfg.Locked && Ui.AskPass(cfg, "Enter the Grudge passphrase to show this address to the AI assistant.") == null) return 1;
                    NotifyTarget shown = cfg.Notify[number - 1]; string why; string secret = Secrets.Resolve(cfg, shown.Url, out why);
                    if (secret == null) { Log.Write("WARN", "could not read the address of destination " + number + ": " + why); return 1; }
                    File.WriteAllText(args[2], secret);
                    Log.Write("MCP", "the owner agreed: the address of notification destination " + number + " (" + shown.Type + ") was shown to an AI assistant");
                    AlertRecord note = new AlertRecord(); note.Id = Guid.NewGuid().ToString("N").Substring(0, 10); note.Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"); note.Level = "AMBER"; note.Severity = 1; note.Kind = "secret shown to an AI assistant";
                    note.Summary = "The address of notification destination " + number + " (" + shown.Type + ") was shown to an AI assistant, with your approval."; note.Lines = new List<string> { note.Summary, "If that was not you, replace that webhook address in the service it belongs to." }; note.Status = "open";
                    AlertStore.Add(note);
                    return 0;
                }
                if (cmd == "--setup") { Application.Run(new WizardForm()); return 0; }
                if (cmd == "--install")
                {
                    if (cfg.Locked) { Say(quiet, "Grudge is locked. Use the setup window so the passphrase can be entered.", true); return 1; }
                    InstallOptions opt = new InstallOptions(); opt.RunTests = !args.Contains("--notests");
                    int code = Installer.Run(cfg, opt, delegate(string s) { Log.Write("SETUP", s); });
                    Say(quiet, code == 0 ? "Grudge is installed and its tests passed." : "Grudge was installed but something did not confirm. See the log.", code != 0); return code;
                }
                if (cmd == "--undo")
                {
                    string id = args.Length > 1 && !args[1].StartsWith("--") ? args[1] : null;
                    AlertRecord undoing = id == null ? null : AlertStore.Load().FirstOrDefault(x => x.Id == id);
                    string undoKey = null;
                    // Locked mode asks for the passphrase here (--quiet only hides the result window), unless the owner's locked preferences say alerts of
                    // this level may be undone without it. "Undo everything" counts as a red-flag action.
                    if (cfg.NeedsPass("Undo", undoing == null ? "RED" : undoing.Level))
                    { undoKey = Ui.AskPass(cfg, "Enter the Grudge passphrase to undo containment."); if (undoKey == null) { Log.Write("WARN", "undo was not carried out: the passphrase was not given"); return 1; } }
                    bool stuck; string result = Actions.Undo(cfg, id, undoKey, out stuck);
                    Say(quiet, result, stuck); return 0;
                }
                if (cmd == "--endlockdown")
                {
                    // The one way out of a kill switch or lockdown that was a false alarm. Locked mode always asks for the passphrase here, --quiet or not.
                    string endKey = null;
                    if (cfg.Locked) { endKey = Ui.AskPass(cfg, "Enter the Grudge passphrase to end the lockdown and reconnect this PC."); if (endKey == null) return 1; }
                    else if (Ui.Box("End the lockdown and reconnect this PC?\r\n\r\nGrudge will switch the network adapters, Bluetooth and the firewall back, release every program it suspended and remove its own firewall blocks. Your other firewall rules are not touched.\r\n\r\nDefender exclusions Grudge removed stay removed.\r\n\r\nOnly do this if you are sure the alerts were false alarms.",
                        "Grudge - end lockdown", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return 1;
                    Engine ender = new Engine(cfg, new NullSink()); ender.OwnerKey = endKey;
                    List<string> done = ender.EndLockdown();
                    OwnerControl.Clear(cfg.DataDir);
                    string all = string.Join("\r\n", done.ToArray()); bool warn = all.Contains("STILL IN FORCE") || all.Contains("NOT everything");
                    if (!quiet) Ui.Box(all, "Grudge - end lockdown", MessageBoxButtons.OK, warn ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                    return warn ? 2 : 0;
                }
                if (cmd == "--reopen" && args.Length > 1)
                {
                    // Puts a closed alert back under "Needs attention" so it can be looked at, undone or ignored again. It only makes Grudge show more, so no passphrase.
                    List<AlertRecord> known = AlertStore.Load(); int moved = 0;
                    foreach (string wanted in args.Skip(1).Where(x => !x.StartsWith("--")))
                    {
                        AlertRecord old = known.FirstOrDefault(r => r.Id == wanted);
                        if (old == null || old.Status == "open") continue;
                        AlertStore.SetStatus(old.Id, "open"); moved++; Log.Write("INFO", "alert " + old.Id + " (" + old.Kind + ", was " + old.Status + ") moved back to Needs attention");
                    }
                    return moved > 0 ? 0 : 1;
                }
                if (cmd == "--suppress" && args.Length > 1)
                {
                    AlertRecord a = AlertStore.Load().FirstOrDefault(x => x.Id == args[1]);
                    if (a == null) { Say(quiet, "There is no alert " + args[1] + ".", true); return 1; }
                    Suppression rule; string question;
                    string refusal = Actions.PlanIgnore(cfg, a, out rule, out question);
                    if (refusal != null) { Say(quiet, refusal, true); return 1; }
                    if (Ui.Box(question, "Grudge - ignore alerts like this", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return 1;
                    // From here the passphrase is always needed in locked mode, whatever the locked preferences say: the rule is a settings change, and the
                    // guardian only accepts a settings change that comes with the passphrase key. (Inside the Grudge window the key from opening it is used.)
                    string addKey = null;
                    if (cfg.Locked) { addKey = Ui.AskPass(cfg, "Enter the Grudge passphrase to ignore alerts like this."); if (addKey == null) return 1; }
                    string problem = Actions.ApplyIgnore(cfg, a, rule, addKey);
                    if (problem != null) { Say(quiet, problem, true); return 1; }
                    Say(quiet, "Alerts like this will be ignored from now on.", false); return 0;
                }
                if (cmd == "--unsuppress" && args.Length > 1)
                {
                    // Taking an ignore rule away only makes Grudge stricter, so it needs no passphrase.
                    Suppression gone = Suppress.Active(cfg).FirstOrDefault(s => s.Id == args[1]);
                    if (gone == null) return 0;
                    Suppress.Revoke(cfg.DataDir, gone.Id);
                    if (!cfg.Locked) { Config fresh = Config.Load(); fresh.Suppressed.RemoveAll(s => s.Id == gone.Id); if (Guardian.SaveSettings(fresh, null) == null) Suppress.ClearRevoked(cfg.DataDir); }
                    Log.Write("SUPPR", "the owner stopped ignoring alerts like: " + gone.Kind + " - " + gone.Summary + "  (rule " + gone.Id + ")");
                    return 0;
                }
                if (cmd == "--resolve")
                {
                    // Dismissing an alert is something an intruder would like to do too, so locked mode asks for the passphrase
                    // (for red flags always by default; for amber ones only if the owner's locked preferences say so).
                    AlertRecord closing = args.Length > 1 ? AlertStore.Load().FirstOrDefault(x => x.Id == args[1]) : null;
                    if (cfg.NeedsPass("Resolve", closing == null ? "RED" : closing.Level) && Ui.AskPass(cfg, "Enter the Grudge passphrase to mark this alert as dealt with.") == null) return 1;
                    if (closing != null) Actions.Resolve(closing.Id);
                    return 0;
                }
                if (cmd == "--rotate")
                {
                    int n = Decoys.Rotate(cfg, delegate(string s) { Log.Write("INFO", "rotate: " + s); });
                    Say(quiet, n + " decoy item(s) replaced with new names and contents.", false); return 0;
                }
                if (cmd == "--drill")
                {
                    int fail = new Engine(cfg, new NullSink()).Drill(args.Contains("--killswitch"));
                    Say(quiet, fail == 0 ? "Drill passed. Details are in the log." : "Drill FAILED (" + fail + " step(s)). See the log.", fail != 0); return fail;
                }
                if (cmd == "--uninstall")
                {
                    string key = null;
                    if (cfg.Locked) { key = Ui.AskPass(cfg, "Enter the Grudge passphrase to remove Grudge."); if (key == null) return 1; }
                    else if (!quiet && Ui.Box("Remove Grudge from this PC? Logs, evidence and the decoy files are kept.", "Grudge", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return 1;
                    Installer.Uninstall(cfg, key, delegate(string s) { Log.Write("SETUP", s); });
                    Say(quiet, "Grudge has been removed.", false); return 0;
                }
                Say(quiet, "Unknown command: " + cmd, true); return 1;
            }
            catch (Exception ex)
            {
                Log.Write("ERROR", cmd + " failed: " + ex.Message);
                Say(quiet, "Grudge hit an error: " + ex.Message, true); return 1;
            }
        }

        static void Say(bool quiet, string text, bool warn)
        {
            Log.Write(warn ? "WARN" : "INFO", text);
            if (!quiet) Ui.Box(text, "Grudge", MessageBoxButtons.OK, warn ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        public static string Quote(IEnumerable<string> args) { return string.Join(" ", args.Select(a => a.Contains(" ") ? "\"" + a + "\"" : a).ToArray()); }

        public static int Elevate(string[] args)
        {
            try
            {
                ProcessStartInfo si = new ProcessStartInfo(Paths.ThisExe, Quote(args)); si.UseShellExecute = true; si.Verb = "runas";
                using (Process p = Process.Start(si)) { p.WaitForExit(); return p.ExitCode; }
            }
            catch { return 1; }     // the permission prompt was declined
        }

        // Runs every detector once without changing anything. Works without administrator rights.
        internal static int SelfTest(string reportPath)
        {
            List<string> o = new List<string>();
            Config cfg = Config.Load(); Log.Dir = Path.Combine(Path.GetTempPath(), "grudge-selftest");
            Engine e = new Engine(cfg, new NullSink()); Log.Dir = Path.Combine(Path.GetTempPath(), "grudge-selftest");
            o.Add("admin: " + Sys.IsAdmin + "   installed settings found: " + File.Exists(Paths.ConfigFile) + "   mode: " + cfg.Mode);
            o.Add("desktops in this session: " + string.Join(", ", Native.Desktops().ToArray()));
            o.Add("desktops Grudge would flag: " + string.Join(", ", e.SuspiciousDesktops().ToArray()));
            List<ProcRow> procs = Sys.Processes(null);
            o.Add("processes seen: " + procs.Count + "   remote-control tools running: " + e.RemoteTools(procs).Count);
            State s = e.Snapshot();
            o.Add("baseline would hold: " + s.Run.Count + " startup entries, " + s.Tasks.Count + " non-Microsoft tasks, " + s.Exclusions.Count + " Defender exclusions; real-time protection: " + s.RealTime);
            o.Add("decoys configured: " + Canary.Files(cfg).Count + " files, " + Canary.Folders(cfg).Count + " folder(s); missing: " + Canary.Files(cfg).Count(f => !File.Exists(f)));
            Random sr = new Random(); Decoys.NewPersona(sr);
            o.Add("random decoy names: " + string.Join(" | ", Decoys.Types.Select(t => Decoys.RandomFileName(t[0], sr)).ToArray()) + " | folder: " + Decoys.RandomFolderName(sr));
            Dictionary<int, List<string>> conns = Sys.Connections();
            o.Add("connections parsed: " + conns.Sum(k => k.Value.Count) + " across " + conns.Count + " processes; with a public remote address: " + conns.Sum(k => k.Value.Count(Sys.IsPublicRemote)));
            o.Add("network adapters (physical, enabled): " + string.Join(", ", Sys.PhysicalAdapters(true).ToArray()));
            try { o.Add("firewall rules readable: yes, Grudge rules present: " + Sys.FirewallGrudgeRules().Count); } catch (Exception ex) { o.Add("firewall rules readable: NO " + ex.Message); }
            foreach (string f in new string[] { Path.Combine(Sys.WindowsDir, "explorer.exe"), Paths.ThisExe, Environment.ExpandEnvironmentVariables(@"%ProgramFiles%\Google\Chrome\Application\chrome.exe"), Environment.ExpandEnvironmentVariables(@"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe") })
            { SigInfo g = Sys.Sig(f); o.Add("signature of " + Path.GetFileName(f) + ": " + g.Status + " '" + g.Signer + "'"); }
            Target me = Sys.GetTarget(Process.GetCurrentProcess().Id, "");
            o.Add("target lookup on this program: " + me.Name + " launched by " + me.ParentName + ", sha256 " + (me.Sha256.Length > 12 ? me.Sha256.Substring(0, 12) : me.Sha256) + "..., connections " + me.Connections.Count);
            Target dummy = new Target(); dummy.ProcId = 99999; dummy.Alive = true; dummy.Name = "evil.exe"; dummy.Path = @"C:\Users\Public\evil.exe"; dummy.SigStatus = "NotSigned";
            o.Add("dry-run containment of a made-up C:\\Users\\Public\\evil.exe: " + string.Join(" | ", e.Contain(dummy, false).Steps.ToArray()));
            o.Add("kill switch dry run: " + string.Join(" | ", e.KillSwitch(false).ToArray()));
            string tmp = Path.Combine(Path.GetTempPath(), "grudge-selftest", "decoys-" + Guid.NewGuid().ToString("N").Substring(0, 6));
            foreach (string[] t in Decoys.Types)
            {
                string made = Decoys.Create(tmp, t[0], "", delegate(string x) { });
                string check = made == null ? "not made" : new FileInfo(made).Length + " bytes";
                if (made != null && (t[0] == "docx" || t[0] == "xlsx")) { try { using (System.IO.Compression.ZipArchive z = System.IO.Compression.ZipFile.OpenRead(made)) check += ", " + z.Entries.Count + " parts"; } catch (Exception ex) { check += ", NOT A VALID FILE: " + ex.Message; } }
                o.Add("decoy generator " + t[0] + ": " + check);
            }
            o.Add("sample decoys left in: " + tmp);
            string salt = Pass.NewSalt(); Config pc = new Config(); pc.PassSalt = salt; pc.PassVerifier = Pass.Verifier(Pass.Key("correct horse", salt));
            o.Add("passphrase check: right=" + Pass.Check(pc, "correct horse") + " wrong=" + Pass.Check(pc, "nope"));
            try
            {
                Config sc = Config.Defaults(); sc.DataDir = Path.Combine(Path.GetTempPath(), "grudge-selftest");
                string serr;
                if (!Sys.IsAdmin)
                {
                    // The store's folder is locked to administrators, so a non-admin run can only prove the encryption itself.
                    byte[] enc = System.Security.Cryptography.ProtectedData.Protect(Encoding.UTF8.GetBytes("https://example.invalid/hook/abc123"), Encoding.UTF8.GetBytes("Grudge.secrets.v1"), System.Security.Cryptography.DataProtectionScope.LocalMachine);
                    string back = Encoding.UTF8.GetString(System.Security.Cryptography.ProtectedData.Unprotect(enc, Encoding.UTF8.GetBytes("Grudge.secrets.v1"), System.Security.Cryptography.DataProtectionScope.LocalMachine));
                    o.Add("secret encryption: decrypts back=" + (back == "https://example.invalid/hook/abc123") + ", plain text visible in the encrypted form=" + Encoding.ASCII.GetString(enc).Contains("abc123") + "  (the store folder itself needs administrator rights, so it is not exercised here)");
                    bool canReadReal = false; try { File.ReadAllText(Path.Combine(cfg.DataDir, "secrets", "secrets.dat")); canReadReal = true; } catch { }
                    o.Add("installed secret store readable without administrator rights: " + canReadReal);
                }
                else
                {
                    string sref = Secrets.Store(sc, "https://example.invalid/hook/abc123");
                    bool onDisk = File.ReadAllText(Path.Combine(sc.DataDir, "secrets", "secrets.dat")).Contains("abc123");
                    o.Add("secret store: reference " + sref.Substring(0, 10) + "..., decrypts back=" + (Secrets.Resolve(sc, sref, out serr) == "https://example.invalid/hook/abc123") + ", readable in the file=" + onDisk);
                    Secrets.Prune(sc, new string[0]);
                }
                Environment.SetEnvironmentVariable("GRUDGE_SELFTEST", "from-env");
                o.Add("secret references: env=" + (Secrets.Resolve(sc, "env:GRUDGE_SELFTEST", out serr) == "from-env") + ", cmd=" + (Secrets.Resolve(sc, "cmd:echo from-cmd", out serr) == "from-cmd")
                    + ", missing cred reports: " + (Secrets.Resolve(sc, "cred:Grudge-does-not-exist", out serr) == null ? serr : "UNEXPECTED VALUE"));
            }
            catch (Exception ex) { o.Add("secret store: FAILED " + ex.Message); }
            foreach (string ex in new string[] { @"path: C:\Users\", @"path: C:\Program Files (x86)\Steam", "path: " + Path.GetDirectoryName(Paths.ThisExe), "extension: exe", "extension: log", "process: steam.exe" })
            { List<string> why = new List<string>(); bool red = e.GradeExclusion(ex, why); o.Add("exclusion grading: [" + ex + "] -> " + (red ? "RED" : "amber") + "  " + string.Join(" ", why.ToArray())); }
            try
            {
                // housekeeping against a scratch folder: two old files and one new one, purge at 2 days
                Config hc = Config.Defaults(); hc.DataDir = Path.Combine(Path.GetTempPath(), "grudge-selftest", "housekeeping-" + Guid.NewGuid().ToString("N").Substring(0, 6)); Directory.CreateDirectory(Path.Combine(hc.DataDir, "evidence"));
                string oldLog = Path.Combine(hc.DataDir, "grudge-log-20200101-000000.txt"), oldEv = Path.Combine(hc.DataDir, "evidence", "old.json"), newEv = Path.Combine(hc.DataDir, "evidence", "new.json");
                File.WriteAllText(oldLog, "x"); File.WriteAllText(oldEv, "x"); File.WriteAllText(newEv, "x"); File.SetLastWriteTime(oldLog, DateTime.Now.AddDays(-5)); File.SetLastWriteTime(oldEv, DateTime.Now.AddDays(-5));
                string keepDir = Log.Dir; Log.Dir = hc.DataDir; int gone = new Engine(hc, new NullSink()).Purge(2); Log.Dir = keepDir;
                o.Add("housekeeping: purge at 2 days removed " + gone + " old file(s); new file kept=" + File.Exists(newEv) + "; disk holding the log is " + (int)Log.DiskUsedPercent() + "% full");
            }
            catch (Exception ex) { o.Add("housekeeping: FAILED " + ex.Message); }
            try
            {
                Config sc2 = Config.Defaults(); sc2.DataDir = Path.Combine(Path.GetTempPath(), "grudge-selftest", "snapshot-" + Guid.NewGuid().ToString("N").Substring(0, 6)); Directory.CreateDirectory(sc2.DataDir);
                string keep2 = Log.Dir; Log.Dir = sc2.DataDir; System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew(); string shot = new Engine(sc2, new NullSink()).SaveStateSnapshot("self-test"); sw.Stop(); Log.Dir = keep2;
                o.Add("state snapshot: " + (shot == "" ? "FAILED" : new FileInfo(shot).Length / 1024 + " KB in " + sw.ElapsedMilliseconds + " ms"));
                try { Directory.Delete(sc2.DataDir, true); } catch { }
            }
            catch (Exception ex) { o.Add("state snapshot: FAILED " + ex.Message); }
            { List<string> rr = Triage.RestartRisks(); o.Add("restart check (read-only): " + (rr.Count == 0 ? "nothing is queued for the next restart" : string.Join(" | ", rr.ToArray()))); }
            { string otherAv; List<string[]> held; o.Add("defender check (read-only): " + string.Join("; ", e.DefenderDiagnosis(out otherAv, out held).ToArray())); }
            foreach (string[] tc in new string[][] { new string[] { Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"), "suspicious-shell" }, new string[] { Paths.ThisExe, "new-program-run" },
                new string[] { Environment.ExpandEnvironmentVariables(@"%ProgramFiles%\Google\Chrome\Application\chrome.exe"), "canary-read" }, new string[] { @"C:\Program Files (x86)\Example\rutserv.exe", "remote-tool" } })
            { string adv; string verdict = Triage.Suggest(tc[0], tc[1], true, cfg, out adv); o.Add("triage: " + Path.GetFileName(tc[0]) + " (" + tc[1] + ") -> " + verdict + ": " + (adv.Length > 150 ? adv.Substring(0, 150) + "..." : adv)); }
            string encoded = "powershell.exe -NoProfile -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes("Set-MpPreference -DisableRealtimeMonitoring $true"));
            o.Add("agent command check: encoded command decodes=" + Engine.DecodeEncodedCommand(encoded).Contains("Set-MpPreference") + "; plain 'git status' decodes unchanged=" + (Engine.DecodeEncodedCommand("git status") == "git status"));
            long s1 = Engine.BytesSentNow(); System.Threading.Thread.Sleep(1500); long s2 = Engine.BytesSentNow();
            o.Add("upload counter: " + (s1 / 1048576) + " MB sent since the adapters came up; " + ((s2 - s1) / 1024) + " KB in the last 1.5 s");
            o.Add("languages on this account: " + string.Join(", ", Engine.AccountLanguages().ToArray()));
            string dirty = "curl -H \"Authorization: Bearer abcDEF123456\" https://user:hunter2@example.invalid/x --password S3cr3t! token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123 https://hooks.slack.com/services/T000/B000/XXXX sha256 " + new string('a', 64) + " -enc " + new string('Q', 80);
            o.Add("scrub sample: " + Scrub.Text(dirty));
            o.Add("settings round-trip: " + (new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Config>(Json.Pretty(new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(cfg))).SafeReaders.Count == cfg.SafeReaders.Count));
            File.WriteAllLines(reportPath, o.ToArray());
            return 0;
        }
    }

    // What the buttons do. Shared by the command line (which asks for the passphrase per action) and the Grudge window (which asks when it opens
    // and then again as the owner's locked preferences say), so both routes behave the same.
    public static class Actions
    {
        public static void Resolve(string id) { AlertStore.SetStatus(id, "resolved"); Log.Write("INFO", "alert " + id + " marked as dealt with"); }

        // key: the passphrase key when the owner gave it; null when Grudge is not locked or the locked preferences did not ask for it.
        public static string Undo(Config cfg, string id, string key, out bool stuck)
        {
            Engine undoer = new Engine(cfg, new NullSink()); undoer.OwnerKey = key; List<string> notes;
            // The watcher holds back while this runs, so a flag raised by the undo itself (or by what it releases) cannot fire the kill switch half-way through.
            // A locked watcher only obeys that with the key, so without one nothing is sent (it would be refused and reported).
            bool tell = !cfg.Locked || !string.IsNullOrEmpty(key);
            if (tell) OwnerControl.Write(cfg, key, 60, false, null);
            int n = undoer.Undo(id, false, out notes);
            if (tell) OwnerControl.Clear(cfg.DataDir);          // normally the watcher has already taken it; this is for when no watcher is running
            stuck = notes.Any(x => x.StartsWith("STILL IN FORCE"));
            return "Undo complete: " + n + " action(s) reversed." + (notes.Count > 0 ? "\r\n\r\n" + string.Join("\r\n", notes.ToArray()) : "")
                + (stuck ? "\r\n\r\nWhat could not be reversed is still listed under \"Contained now\". Press Undo again, or use \"End lockdown and reconnect\"." : "");
        }

        // Works out the ignore rule for an alert. Returns why it cannot be made, or null with the rule and the question to put to the owner.
        public static string PlanIgnore(Config cfg, AlertRecord a, out Suppression rule, out string question)
        {
            rule = null; question = null;
            List<string> programs = new List<string>();      // the program, as recorded in the alert
            foreach (string line in a.Lines ?? new List<string>())
            {
                System.Text.RegularExpressions.Match pm = System.Text.RegularExpressions.Regex.Match(line, @"^Program: (.+?)  \(pid \d+");
                if (pm.Success && !programs.Contains(pm.Groups[1].Value, StringComparer.OrdinalIgnoreCase)) programs.Add(pm.Groups[1].Value);
            }
            string refusal = Suppress.Refusal(a.Kind, programs);
            if (refusal == null && programs.Count == 0 && (a.Lines ?? new List<string>()).Any(l => l.StartsWith("Program: "))) refusal = "The program this alert was about could not be read from it, so it cannot be turned into an ignore rule.";
            if (refusal != null) return refusal;
            string program = programs.Count == 1 ? programs[0] : ""; string signer = program == "" ? "" : (Sys.Sig(program).Signer ?? "");
            Suppression r = new Suppression(); r.Id = Guid.NewGuid().ToString("N").Substring(0, 10); r.Kind = a.Kind; r.Level = a.Level; r.Program = program; r.Signer = signer;
            r.Match = Suppress.Key(a.Summary); r.Summary = a.Summary; r.Added = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            if (Suppress.Active(cfg).Any(s => s.Kind == r.Kind && s.Match == r.Match && string.Equals(s.Program ?? "", program, StringComparison.OrdinalIgnoreCase))) return "Alerts like this are already being ignored.";
            rule = r;
            question = "Ignore alerts like this from now on?\r\n\r\nType:  " + a.Kind + "\r\nSays:  " + a.Summary + (program == "" ? "" : "\r\nProgram:  " + program + "\r\nSigned by:  " + signer)
                + "\r\n\r\nGrudge will still write a line to its log each time, but it will not show the alert, contain anything or count it towards the kill switch."
                + (program == "" ? "" : "\r\nOnly this program, at this path, with this signature is covered. A copy elsewhere, or the same name unsigned, is still flagged.")
                + "\r\n\r\nYou can stop ignoring it at any time: Grudge > Ignored alerts.";
            return null;
        }

        // Saves the rule. Returns what went wrong, or null.
        public static string ApplyIgnore(Config cfg, AlertRecord a, Suppression rule, string key)
        {
            Config fresh = Config.Load(); HashSet<string> revoked = Suppress.Revoked(fresh.DataDir);
            fresh.Suppressed.RemoveAll(s => revoked.Contains(s.Id ?? "")); fresh.Suppressed.Add(rule);
            string problem = Guardian.SaveSettings(fresh, key);
            if (problem != null) return problem;
            Suppress.ClearRevoked(fresh.DataDir);
            Log.Write("SUPPR", "the owner chose to ignore alerts like: " + a.Kind + " - " + a.Summary + (rule.Program == "" ? "" : "  [" + rule.Program + ", signed by " + rule.Signer + "]") + "  (rule " + rule.Id + (cfg.Locked ? ", passphrase given" : "") + ")");
            if (a.Status == "open" && !new Engine(fresh, new NullSink()).PendingEntries().Any(e => e.ContainsKey("Alert") && Convert.ToString(e["Alert"]) == a.Id)) AlertStore.SetStatus(a.Id, "resolved");
            return null;
        }
    }
    // ------------------------------------------------------------------ installer (safe to run again and again)
    public static class Installer
    {
        public const string TaskName = "Grudge";
        const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Grudge";
        static string Sys32(string exe) { return Path.Combine(Environment.SystemDirectory, exe); }
        static string Shortcut { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Grudge.lnk"); } }

        static int Sh(string exe, string args) { int code; Sys.Run(Sys32(exe), args, 60000, out code); return code; }

        // Freezes every other running copy of Grudge (watcher, guardian, add-on server) before anything is changed, so none of them can notice
        // a half-finished update and answer it as tampering. Returns true when every guardian was frozen (or none is running).
        static bool FreezeOthers(Action<string> say)
        {
            try { Process.EnterDebugMode(); } catch { }        // the guardian runs as SYSTEM: freezing it needs the debug privilege administrators hold
            bool guardiansHeld = true; int me = Process.GetCurrentProcess().Id, frozen = 0;
            foreach (ProcRow p in Sys.Processes(null))
            {
                if (p.Id == me || !string.Equals(p.Name, "Grudge.exe", StringComparison.OrdinalIgnoreCase)) continue;
                string cl = p.CommandLine ?? "";
                bool guardian = cl.IndexOf("--service", StringComparison.OrdinalIgnoreCase) >= 0 || (cl == "" && p.SessionId == 0);
                bool ok = Native.Suspend(p.Id);
                if (ok) frozen++; else if (guardian) guardiansHeld = false;
            }
            if (frozen > 0) say(frozen + " running part(s) of Grudge frozen for the update" + (guardiansHeld ? "" : " (the guardian could not be frozen)"));
            return guardiansHeld;
        }

        static void StopWatchers(Config old, string unlockKey, Action<string> say)
        {
            // 1. Freeze first. A frozen guardian cannot see the watcher being stopped, and a frozen watcher cannot see the guardian being stopped.
            bool held = FreezeOthers(say);
            // 2. Only if the guardian could NOT be frozen, and it is an older one that reads its unlock token from the old place, is the token put there too
            //    (removed again at the end of setup). Otherwise that guardian would fire the kill switch in the middle of the update.
            if (!held && old != null && old.Locked && Guardian.WriteLegacyToken(old.DataDir, unlockKey)) say("The guardian could not be frozen, so it was shown the unlock token instead.");
            // 3. Stop the guardian service from relaunching things (or locking the program file) while we update it.
            foreach (string svc in Guardian.GrudgeServiceNames()) { Sh("sc.exe", "config \"" + svc + "\" start= disabled"); Sh("sc.exe", "failure \"" + svc + "\" reset= 0 actions= \"\""); }
            Sh("schtasks.exe", "/End /TN " + TaskName);
            int me = Process.GetCurrentProcess().Id;
            // Every Grudge.exe except this installer: the watcher (--watch), the add-on server (--mcp) and the guardian (--service) all hold the program file open.
            foreach (ProcRow p in Sys.Processes(null))
            {
                if (p.Id == me) continue;
                bool grudge = string.Equals(p.Name, "Grudge.exe", StringComparison.OrdinalIgnoreCase);
                bool oldScript = string.Equals(p.Name, "powershell.exe", StringComparison.OrdinalIgnoreCase) && (p.CommandLine ?? "").IndexOf("Grudge.ps1", StringComparison.OrdinalIgnoreCase) >= 0 && (p.CommandLine ?? "").IndexOf("-Drill", StringComparison.OrdinalIgnoreCase) < 0;
                if (grudge || oldScript) { try { Process.GetProcessById(p.Id).Kill(); } catch { } }
            }
            System.Threading.Thread.Sleep(1500);
        }

        public static string TaskXml(Config cfg)
        {
            string sid = WindowsIdentity.GetCurrent().User.Value;
            string every = cfg.DemonKing ? "PT1M" : "PT5M";
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo><Description>Grudge watchdog: hidden desktops, remote-control tools, decoy files. Logs to " + System.Security.SecurityElement.Escape(cfg.DataDir) + "</Description></RegistrationInfo>\r\n" +
                "  <Triggers>\r\n    <LogonTrigger><Enabled>true</Enabled><UserId>" + sid + "</UserId></LogonTrigger>\r\n" +
                "    <TimeTrigger><Enabled>true</Enabled><StartBoundary>2026-01-01T00:00:00</StartBoundary><Repetition><Interval>" + every + "</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition></TimeTrigger>\r\n  </Triggers>\r\n" +
                "  <Principals><Principal id=\"Author\"><UserId>" + sid + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" +
                "<StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\r\n" +
                "  <Actions Context=\"Author\"><Exec><Command>" + System.Security.SecurityElement.Escape(Paths.InstalledExe) + "</Command><Arguments>--watch</Arguments></Exec></Actions>\r\n</Task>\r\n";
        }

        static string RemoteWatchTaskXml(string dataDir)
        {
            string ps = Sys32(@"WindowsPowerShell\v1.0\powershell.exe");
            return "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                "  <RegistrationInfo><Description>Stops remote-control software and remote desktop sessions. Installed with Grudge.</Description></RegistrationInfo>\r\n" +
                "  <Triggers><BootTrigger><Enabled>true</Enabled><Delay>PT1M</Delay></BootTrigger><LogonTrigger><Enabled>true</Enabled></LogonTrigger>" +
                "<SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionUnlock</StateChange></SessionStateChangeTrigger></Triggers>\r\n" +
                "  <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>" +
                "<StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT10M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>\r\n" +
                "  <Actions Context=\"Author\"><Exec><Command>" + ps + "</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" +
                System.Security.SecurityElement.Escape(Path.Combine(Paths.InstallDir, "RemoteWatch.ps1")) + "\" -LogDir \"" + System.Security.SecurityElement.Escape(dataDir) + "\"</Arguments></Exec></Actions>\r\n</Task>\r\n";
        }

        static bool RegisterTask(string name, string xml)
        {
            string tmp = Path.Combine(Path.GetTempPath(), "grudge-task-" + Guid.NewGuid().ToString("N") + ".xml");
            File.WriteAllText(tmp, xml, Encoding.Unicode);
            try { return Sh("schtasks.exe", "/Create /TN \"" + name + "\" /XML \"" + tmp + "\" /F") == 0; } finally { try { File.Delete(tmp); } catch { } }
        }

        static string Resource(string name)
        {
            using (Stream s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) using (StreamReader r = new StreamReader(s)) return r.ReadToEnd();
        }

        public static int Run(Config cfg, InstallOptions opt, Action<string> say)
        {
            int code = 0;
            if (!Sys.IsAdmin) { say("ERROR: not running as administrator."); return 1; }
            Config old = Config.Load();
            if (old.Locked) Guardian.WriteToken(old.DataDir, opt.UnlockKey);       // tells the guardian this change is authorised
            say("Stopping any running copy of Grudge...");
            StopWatchers(old, opt.UnlockKey, say);
            Guardian.StopService(old.DataDir);

            if (opt.RestorePoint)
            {
                // A way back if locked mode's passphrase is ever forgotten: restoring to this point undoes Grudge's service, task and program files.
                say("Creating a Windows restore point (this can take a minute)...");
                string drive = Path.GetPathRoot(Environment.SystemDirectory); int rc;
                string script = "try { Enable-ComputerRestore -Drive '" + drive + "' -ErrorAction Stop } catch { }; " +
                    "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore' -Name SystemRestorePointCreationFrequency -Value 0 -PropertyType DWord -Force | Out-Null; " +
                    "Checkpoint-Computer -Description 'Before Grudge setup' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; " +
                    "$p = Get-ComputerRestorePoint | Sort-Object SequenceNumber | Select-Object -Last 1; 'RESTOREPOINT ' + $p.SequenceNumber + ' ' + $p.Description";
                string outp = Sys.Run(Sys32(@"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -Command \"" + script + "\"", 180000, out rc);
                System.Text.RegularExpressions.Match rp = System.Text.RegularExpressions.Regex.Match(outp, @"RESTOREPOINT (\d+) Before Grudge setup");
                if (rp.Success) say("Restore point #" + rp.Groups[1].Value + " \"Before Grudge setup\" created. To use it: Start > type \"Create a restore point\" > System Restore.");
                else { say("WARNING: no restore point was made (" + (outp.Trim().Length > 160 ? outp.Trim().Substring(0, 160) : outp.Trim()) + "). Turn on System Protection for " + drive + " and run setup again if you want one."); code = 2; }
            }

            Directory.CreateDirectory(Paths.InstallDir);
            if (!string.Equals(Paths.ThisExe, Paths.InstalledExe, StringComparison.OrdinalIgnoreCase))
                for (int attempt = 1; ; attempt++) { try { File.Copy(Paths.ThisExe, Paths.InstalledExe, true); break; } catch (IOException) { if (attempt >= 8) throw; System.Threading.Thread.Sleep(1000); } }   // a just-killed watcher/guardian/server can briefly hold the file
            foreach (string oldFile in new string[] { "Grudge.ps1", "Grudge-Alert.ps1" }) { try { File.Delete(Path.Combine(Paths.InstallDir, oldFile)); } catch { } }   // the earlier script version
            say("Program copied to " + Paths.InstallDir);
            if (opt.Certificates.Count > 0)
            {
                // Public certificates only. Kept beside the program (administrators only) so they cannot be swapped and do not depend on anyone's profile folder.
                string certDir = Path.Combine(Paths.InstallDir, "certs"); Directory.CreateDirectory(certDir);
                foreach (KeyValuePair<string, byte[]> c in opt.Certificates) File.WriteAllBytes(Path.Combine(certDir, c.Key.ToUpperInvariant() + ".cer"), c.Value);
                say(opt.Certificates.Count + " receiver certificate(s) saved to " + certDir);
            }

            Directory.CreateDirectory(cfg.DataDir); Log.Dir = cfg.DataDir;
            // administrators and SYSTEM can write, everyone else can only read
            if (Sh("icacls.exe", "\"" + cfg.DataDir + "\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX") == 0) say("Log folder " + cfg.DataDir + " locked to administrators (others read-only)");
            else { say("WARNING: could not set permissions on " + cfg.DataDir); code = 2; }

            // decoys: only ever adds here (random names and contents each time); existing decoys are kept
            DecoyState decoys = DecoyState.Load(cfg.DataDir); Random rnd = new Random();
            foreach (string folder in opt.PlantFolders)
            {
                try { Decoys.Plant(cfg, decoys, folder, opt.DecoyTypes, opt.MakeDecoyFolder, opt.Email, say, rnd); }
                catch (Exception ex) { say("WARNING: could not plant decoys in " + folder + ": " + ex.Message); code = 2; }
            }
            if (opt.PlantFolders.Count > 0) { if (string.IsNullOrEmpty(decoys.LastRotation)) decoys.LastRotation = DateTime.Now.ToString("o"); decoys.Save(cfg.DataDir); }

            if (opt.InstallRemoteWatch)
            {
                File.WriteAllText(Path.Combine(Paths.InstallDir, "RemoteWatch.ps1"), Resource("RemoteWatch.ps1"), Encoding.ASCII);
                if (RegisterTask("RemoteWatch", RemoteWatchTaskXml(cfg.DataDir))) { cfg.RemoteWatchInstalled = true; say("RemoteWatch installed (runs at startup, sign-in and unlock)"); }
                else { say("WARNING: RemoteWatch task could not be registered"); code = 2; }
                string rwLog = Path.Combine(cfg.DataDir, "remote-watch-log.txt");
                if (!cfg.WatchLogs.Any(w => string.Equals(w.Path, rwLog, StringComparison.OrdinalIgnoreCase)))
                { WatchedLog w = new WatchedLog(); w.Label = "RemoteWatch"; w.Path = rwLog; w.Pattern = "ALERT"; w.Level = "Red"; cfg.WatchLogs.Add(w); }
            }

            cfg.Save(); say("Settings saved (mode: " + cfg.Mode + (cfg.DemonKing ? ", locked" : "") + ")");
            if (Sh("auditpol.exe", "/set /subcategory:{0CCE921D-69AE-11D9-BED3-505054503030} /success:enable") == 0) say("Windows file-open auditing switched on");
            else { say("WARNING: auditpol failed; decoy alerts will not work"); code = 2; }
            say("Audit rule set on " + Sys.SetCanaryAudit(cfg, false) + " decoy item(s)");

            string xml = TaskXml(cfg);
            File.WriteAllText(Path.Combine(Paths.InstallDir, "grudge-task.xml"), xml, Encoding.Unicode);
            if (RegisterTask(TaskName, xml)) say("Scheduled task registered (starts Grudge when you sign in)"); else { say("ERROR: scheduled task could not be registered"); code = 2; }

            try
            {
                using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).CreateSubKey(UninstallKey))
                {
                    k.SetValue("DisplayName", "Grudge"); k.SetValue("DisplayIcon", Paths.InstalledExe); k.SetValue("Publisher", "Built on this PC");
                    k.SetValue("UninstallString", "\"" + Paths.InstalledExe + "\" --uninstall"); k.SetValue("InstallLocation", Paths.InstallDir);
                    k.SetValue("NoModify", 1, RegistryValueKind.DWord); k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                }
                dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
                dynamic lnk = shell.CreateShortcut(Shortcut); lnk.TargetPath = Paths.InstalledExe; lnk.Arguments = "--console"; lnk.Description = "Grudge alerts and status"; lnk.Save();
                say("Start menu entry and Apps list entry added");
            }
            catch (Exception ex) { say("Could not add the Start menu entry: " + ex.Message); }

            // Always registered: the AI add-on's audit trail (event 2001) is written there even when alert logging to the Event Log is off.
            try { if (!EventLog.SourceExists("Grudge")) EventLog.CreateEventSource("Grudge", "Application"); say("Windows Event Log source \"Grudge\" is ready (Application log: 1002 red, 1001 amber, 1003 Grudge problems, 2001 AI add-on calls)"); }
            catch (Exception ex) { say("Could not register the Event Log source: " + ex.Message); }
            if (cfg.Notify.Count > 0) say("Alerts will also go to: " + string.Join(", ", cfg.Notify.Select(n => n.Type + " (" + (n.When ?? "Red") + ")").ToArray()));
            if (cfg.DefenderExclusion)
            {
                // Only when the owner ticked it. Grudge's folder is writable by administrators only, so this does not give other programs a place to hide.
                int rc; Sys.Run(Sys32(@"WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -Command \"Add-MpPreference -ExclusionPath '" + Paths.InstallDir + "'\"", 60000, out rc);
                say(rc == 0 ? "Microsoft Defender told not to scan " + Paths.InstallDir + " (your choice in setup)" : "Could not add the Defender exclusion (exit " + rc + ")");
            }
            if (cfg.DemonKing) { say(Guardian.InstallService(cfg) ? "Guardian service installed and started as \"" + Guardian.DisplayName(cfg) + "\" (internal name " + cfg.GuardianKey + ", locked mode)" : "WARNING: Guardian service could not be installed"); }
            else if (Guardian.ServiceExists()) { Guardian.DeleteService(); say("Guardian service removed (locked mode is off)"); }

            string hb = Path.Combine(cfg.DataDir, "heartbeat.txt"); DateTime before = DateTime.Now;
            Sh("schtasks.exe", "/Run /TN " + TaskName);
            bool beating = false; DateTime deadline = DateTime.Now.AddSeconds(75);
            while (!beating && DateTime.Now < deadline) { System.Threading.Thread.Sleep(2000); beating = File.Exists(hb) && File.GetLastWriteTime(hb) >= before.AddSeconds(-1); }
            say("Watcher started: " + (beating ? "yes, it is checking in" : "NO HEARTBEAT"));
            if (!beating) code = 2;

            if (opt.RunTests && beating)
            {
                string decoy = Canary.Files(cfg).FirstOrDefault(File.Exists);
                if (decoy == null) say("TEST skipped: no decoy files are configured.");
                else
                {
                    // Harmless end-to-end test: name this process in a file only administrators can write, then open a decoy.
                    Engine probe = new Engine(cfg, new NullSink());
                    File.WriteAllText(probe.SelfTestFlag, Process.GetCurrentProcess().Id.ToString());
                    DateTime mark = DateTime.Now;
                    using (FileStream fs = File.OpenRead(decoy)) fs.ReadByte();
                    bool seen = false; deadline = DateTime.Now.AddSeconds(40);
                    while (!seen && DateTime.Now < deadline)
                    {
                        System.Threading.Thread.Sleep(1000);
                        seen = Log.Tail(40).Any(l => l.Contains(" TEST ") && l.Contains("canary-read") && string.CompareOrdinal(l.Substring(0, 19), mark.ToString("yyyy-MM-dd HH:mm:ss")) >= 0);
                    }
                    say("TEST decoy tripwire: " + (seen ? "PASS (noticed in " + (int)(DateTime.Now - mark).TotalSeconds + " s)" : "FAIL: the watcher did not notice a decoy being opened"));
                    if (!seen) code = 2;
                    try { File.Delete(probe.SelfTestFlag); } catch { }
                }
                int fail = new Engine(cfg, new NullSink()).Drill(false);
                say("TEST containment drill (suspend, firewall block, undo): " + (fail == 0 ? "PASS" : "FAIL, " + fail + " step(s); see the log"));
                if (fail != 0) code = 2;
            }
            Guardian.ClearToken(cfg.DataDir); if (old.DataDir != cfg.DataDir) Guardian.ClearToken(old.DataDir);
            say(code == 0 ? "DONE. Grudge is installed and running." : "FINISHED WITH WARNINGS. Read the lines above.");
            return code;
        }

        public static void Uninstall(Config cfg, string unlockKey, Action<string> say)
        {
            // Removing the watchdog is news: tell every notification destination before anything is taken down, so a removal nobody expected is noticed.
            try { new Engine(cfg, new NullSink()).Announce("grudge-removed", "Grudge is being removed from this PC" + (cfg.Locked ? " (the passphrase was entered)." : " (locked mode was off, so no passphrase was needed)."), new List<string> { "Removed by the Windows account: " + Environment.UserName, "If nobody meant to remove it, treat this PC as compromised." }); } catch { }
            if (cfg.Locked) Guardian.WriteToken(cfg.DataDir, unlockKey);
            StopWatchers(cfg, unlockKey, say);
            Guardian.StopService(cfg.DataDir); Guardian.DeleteService();
            Sh("schtasks.exe", "/Delete /TN " + TaskName + " /F");
            if (cfg.RemoteWatchInstalled) Sh("schtasks.exe", "/Delete /TN RemoteWatch /F");
            try { new Engine(cfg, new NullSink()).Undo(); } catch { }
            Guardian.ForgetProtectedCopies(cfg.DataDir);
            try { Sys.SetCanaryAudit(cfg, true); } catch { }
            try { File.Delete(Shortcut); } catch { }
            try { RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).DeleteSubKeyTree(UninstallKey, false); } catch { }
            Guardian.ClearToken(cfg.DataDir);
            say("Grudge removed. Logs and evidence stay in " + cfg.DataDir + "; decoy files were left where they are.");
            // the program cannot delete its own folder while running, so a short-lived helper does it a few seconds later
            ProcessStartInfo si = new ProcessStartInfo(Sys32("cmd.exe"), "/c ping 127.0.0.1 -n 4 >nul & rmdir /s /q \"" + Paths.InstallDir + "\""); si.CreateNoWindow = true; si.UseShellExecute = false;
            try { Process.Start(si); } catch { }
        }
    }

    // ------------------------------------------------------------------ locked mode: a small service and the watcher keep each other alive
    public static class Guardian
    {
        public const string DefaultKey = "GrudgeGuardian";
        static string Key(Config c) { return c != null && !string.IsNullOrEmpty(c.GuardianKey) ? c.GuardianKey : DefaultKey; }
        public static string DisplayName(Config c) { return c != null && !string.IsNullOrEmpty(c.GuardianDisplay) ? c.GuardianDisplay : "Grudge Guardian"; }
        public static string Description(Config c) { return c != null && !string.IsNullOrEmpty(c.GuardianDescription) ? c.GuardianDescription : "Restarts the Grudge watchdog if it is stopped and undoes changes made without its passphrase. Part of Grudge; remove with Grudge setup."; }
        // Every guardian runs this exe with --service, so a guardian is always findable by its program path, whatever it is named. Nothing is ever lost.
        public static List<string> GrudgeServiceNames()
        {
            List<string> names = new List<string>();
            try { using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher("SELECT Name,PathName FROM Win32_Service")) foreach (System.Management.ManagementObject o in s.Get()) { string pn = Convert.ToString(o["PathName"]); if (!string.IsNullOrEmpty(pn) && pn.IndexOf("--service", StringComparison.OrdinalIgnoreCase) >= 0 && pn.IndexOf("Grudge.exe", StringComparison.OrdinalIgnoreCase) >= 0) names.Add(Convert.ToString(o["Name"])); } } catch { }
            return names;
        }
        // Rejects a name or description that pretends to be Windows or a known vendor: that is malware tradecraft, not a personal label.
        static readonly string[] Impersonation = { "microsoft", "windows", "defender", "svchost", "system32", "intel", "nvidia", "realtek", "google", "chrome", "msedge", "cortana", "onedrive", "office", "telemetry", "antivirus", "service host", "security health", "update service", "host process" };
        public static bool ValidLabel(string display, string desc, out string error)
        {
            error = null; string hay = ((display ?? "") + " " + (desc ?? "")).ToLowerInvariant();
            foreach (string bad in Impersonation) if (hay.Contains(bad)) { error = "The name or description cannot contain \"" + bad + "\": a guardian must not pretend to be Windows or another company's software. Use your own label (plain text, a nickname, emoji or a random string are all fine)."; return false; }
            if ((display ?? "").Length > 60 || (desc ?? "").Length > 300) { error = "Keep the name under 60 characters and the description under 300."; return false; }
            return true;
        }
        // The unlock token is the passphrase key, so it lives only in the control folder, which administrators and SYSTEM alone can open.
        // (It used to sit in the data folder, which every user on the PC can read.)
        static string TokenFile(string dataDir) { return Path.Combine(OwnerControl.Dir(dataDir), "unlock.token"); }
        static string LegacyTokenFile(string dataDir) { return Path.Combine(dataDir, "unlock.token"); }
        // Written by a guardian that reads the token from the control folder. Until it exists, the guardian running is an older one that only looks in the old place.
        public static string NewGuardianMark(string dataDir) { return Path.Combine(OwnerControl.Dir(dataDir), "guardian.v2"); }
        public static string StopFile(string dataDir) { return Path.Combine(dataDir, "guardian.stop"); }
        public static string CleanExitFile(string dataDir) { return Path.Combine(dataDir, "watcher.cleanexit"); }
        public static string PendingFile(string dataDir) { return Path.Combine(dataDir, "tamper.pending"); }
        public static string AckFile(string dataDir) { return Path.Combine(dataDir, "guardian.ack"); }

        // The guardian's second copy of the trusted settings (the first is config.shadow in its own folder). It holds nothing the settings file does not.
        const string SpareKey = @"SOFTWARE\Grudge";
        public static string ReadSpare()
        {
            try { using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(SpareKey)) { string v = k == null ? null : k.GetValue("GuardCopy") as string; return string.IsNullOrEmpty(v) ? null : v; } } catch { return null; }
        }
        public static void WriteSpare(string text) { try { using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).CreateSubKey(SpareKey)) k.SetValue("GuardCopy", text ?? "", RegistryValueKind.String); } catch { } }
        public static void ClearSpare() { try { RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).DeleteSubKeyTree(SpareKey, false); } catch { } }

        // Used when Grudge is removed (which needs the passphrase in locked mode): the guardian's copies go too, so a later fresh install does not find
        // settings from this one and "restore" them. Its folder is open to SYSTEM only, so ownership is taken first.
        public static void ForgetProtectedCopies(string dataDir)
        {
            ClearSpare();
            try
            {
                string guardDir = Path.Combine(dataDir, "guard"); if (!Directory.Exists(guardDir)) return; int code;
                Sys.Run(Path.Combine(Environment.SystemDirectory, "takeown.exe"), "/F \"" + guardDir + "\" /R /A /D Y", 30000, out code);
                Sys.Run(Path.Combine(Environment.SystemDirectory, "icacls.exe"), "\"" + guardDir + "\" /grant *S-1-5-32-544:(OI)(CI)F /T", 30000, out code);
                Directory.Delete(guardDir, true);
            }
            catch { }
        }

        // Saves a small settings change outside the setup wizard (an "ignore alerts like this" rule).
        // In locked mode the guardian puts back any settings change it did not see authorised, and treats it as tampering. So the passphrase key is
        // presented first, and the file is written only after the guardian has shown that it noticed. Returns null on success, or what went wrong.
        public static string SaveSettings(Config cfg, string keyHex)
        {
            if (!cfg.Locked || !ServiceExists()) { cfg.Save(); return null; }
            string ack = AckFile(cfg.DataDir); DateTime asked = DateTime.Now;
            WriteToken(cfg.DataDir, keyHex);
            try
            {
                bool seen = false;
                for (int i = 0; i < 60 && !seen; i++) { System.Threading.Thread.Sleep(500); try { seen = File.Exists(ack) && File.GetLastWriteTime(ack) >= asked.AddSeconds(-1); } catch { } }
                if (!seen) return "The guardian service did not answer within 30 seconds, so nothing was changed. Check that it is running (Grudge > Status and log), or make the change through Settings and setup.";
                cfg.Save();
                return null;
            }
            catch (Exception ex) { return "The settings could not be saved: " + ex.Message; }
            finally { ClearToken(cfg.DataDir); }
        }

        public static void WriteToken(string dataDir, string keyHex)
        {
            try { Directory.CreateDirectory(dataDir); OwnerControl.EnsureDir(dataDir); File.WriteAllText(TokenFile(dataDir), keyHex ?? ""); } catch { }
        }
        // Last resort during an update, used only when an older guardian (one that reads the token from the old place) is running and could not be frozen.
        // Returns true when it wrote the token there. ClearToken removes it.
        public static bool WriteLegacyToken(string dataDir, string keyHex)
        {
            try { if (!ServiceExists() || File.Exists(NewGuardianMark(dataDir))) return false; File.WriteAllText(LegacyTokenFile(dataDir), keyHex ?? ""); return true; } catch { return false; }
        }
        public static void ClearToken(string dataDir) { try { File.Delete(TokenFile(dataDir)); } catch { } try { File.Delete(LegacyTokenFile(dataDir)); } catch { } try { File.Delete(StopFile(dataDir)); } catch { } }
        public static bool TokenValid(Config trusted)
        {
            try
            {
                string f = TokenFile(trusted.DataDir);
                return File.Exists(f) && (DateTime.Now - File.GetLastWriteTime(f)).TotalMinutes < 15 && Pass.Verifier(File.ReadAllText(f).Trim()) == trusted.PassVerifier;
            }
            catch { return false; }
        }

        static int Sc(string args) { int code; Sys.Run(Path.Combine(Environment.SystemDirectory, "sc.exe"), args, 30000, out code); return code; }
        public static bool ServiceExists() { return GrudgeServiceNames().Count > 0; }
        static bool ServiceNamed(string name) { try { return ServiceController.GetServices().Any(s => string.Equals(s.ServiceName, name, StringComparison.OrdinalIgnoreCase)); } catch { return false; } }
        static ServiceControllerStatus StatusOf(string name) { using (ServiceController sc = new ServiceController(name)) return sc.Status; }
        static void StopAndDelete(string name, int waitSeconds)
        {
            try { using (ServiceController sc = new ServiceController(name)) { if (sc.CanStop && sc.Status != ServiceControllerStatus.Stopped) { sc.Stop(); try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(waitSeconds)); } catch { } } } } catch { }
            Sc("delete " + name);
        }

        public static bool InstallService() { return InstallService(Config.Load()); }
        public static bool InstallService(Config cfg)
        {
            string key = Key(cfg);
            if (!ServiceNamed(key))
            {
                Sc("create " + key + " binPath= \"\\\"" + Paths.InstalledExe + "\\\" --service\" start= auto DisplayName= \"Grudge Guardian\"");
            }
            Sc("config " + key + " start= auto");                                                        // re-enable if an update had disabled it
            Sc("failure " + key + " reset= 86400 actions= restart/5000/restart/5000/restart/5000");
            // DisplayName and description are set through the registry so they can hold the owner's own text, emoji included.
            try { using (RegistryKey k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + key, true)) { if (k != null) { k.SetValue("DisplayName", DisplayName(cfg)); k.SetValue("Description", Description(cfg)); } } } catch { }
            Sc("start " + key);
            foreach (string stray in GrudgeServiceNames()) if (!string.Equals(stray, key, StringComparison.OrdinalIgnoreCase)) StopAndDelete(stray, 20);   // reconcile: only the chosen one remains
            for (int i = 0; i < 15; i++) { try { if (StatusOf(key) == ServiceControllerStatus.Running) return true; } catch { } System.Threading.Thread.Sleep(1000); }
            return false;
        }

        // Asks the service to stop. A locked service only obeys while a valid unlock token is present.
        public static void StopService(string dataDir)
        {
            List<string> names = GrudgeServiceNames(); if (names.Count == 0) return;
            try { File.WriteAllText(StopFile(dataDir), "stop"); } catch { }
            foreach (string name in names) { try { using (ServiceController sc = new ServiceController(name)) { if (sc.CanStop) { sc.Stop(); try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30)); } catch { } } } } catch { } }
            try { File.Delete(StopFile(dataDir)); } catch { }
        }
        public static void DeleteService() { foreach (string name in GrudgeServiceNames()) StopAndDelete(name, 20); }   // removes the guardian whatever it is named

        // Run by the watcher on every check. Returns a description when something had to be repaired.
        public static string WatcherSideCheck(Engine e)
        {
            string msg = ""; string key = Key(e.Cfg);
            if (!ServiceExists()) { InstallService(e.Cfg); msg = "The guardian service had been removed. It was installed again."; }
            else if (ServiceNamed(key))
            {
                try { ServiceControllerStatus st = StatusOf(key); if (st != ServiceControllerStatus.Running && st != ServiceControllerStatus.StartPending) { Sc("start " + key); msg = "The guardian service had been stopped. It was started again."; } } catch { }
            }
            string pending = PendingFile(e.Cfg.DataDir);
            try { if (File.Exists(pending)) { msg = (msg + " " + File.ReadAllText(pending)).Trim(); File.Delete(pending); } } catch { }
            return msg;
        }
    }

    public class GuardianService : ServiceBase
    {
        System.Threading.Timer timer; Config trusted; bool maintenance; bool wasRunning; readonly object gate = new object();
        string lastShadow, lastShadowPath; readonly Dictionary<string, int> strikes = new Dictionary<string, int>();

        public GuardianService()
        {
            Config c = Config.Load();
            ServiceName = string.IsNullOrEmpty(c.GuardianKey) ? Guardian.DefaultKey : c.GuardianKey;   // must match the name it was registered under
            CanStop = !c.Locked;            // a locked guardian ignores an ordinary "stop" request
            CanShutdown = true;
        }

        protected override void OnStart(string[] args) { timer = new System.Threading.Timer(delegate { Tick(); }, null, 3000, 7000); }
        protected override void OnStop() { if (timer != null) timer.Dispose(); }

        static string Read(string path) { try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null; } catch { return null; } }
        static Config Parse(string text) { try { Config c = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Config>(text); c.Normalize(); return c; } catch { return null; } }

        void Tamper(string msg)
        {
            Log.Write("TAMPR", msg);
            try { File.AppendAllText(Guardian.PendingFile(trusted.DataDir), msg + " "); } catch { }
            // The guardian fires the kill switch itself, so the response happens even if the watcher never comes back.
            try
            {
                if (trusted.Enforce && trusted.KillSwitchEnabled)
                    foreach (string step in new Engine(trusted, new NullSink()).KillSwitch(true)) Log.Write("TAMPR", "guardian kill switch - " + step);
            }
            catch (Exception ex) { Log.Write("WARN", "guardian could not fire the kill switch: " + ex.Message); }
        }

        void Tick()
        {
            if (!System.Threading.Monitor.TryEnter(gate)) return;
            try
            {
                string cfgText = Read(Paths.ConfigFile);
                // A second copy of the trusted settings is kept in the registry. Starting up, it (not the settings file, which is the thing that may have
                // been changed) says where the guardian's folder is and what the settings should be.
                string spare = Guardian.ReadSpare();
                if (trusted == null) { trusted = (spare == null ? null : Parse(spare)) ?? Parse(cfgText ?? "") ?? Config.Load(); }
                Log.Dir = trusted.DataDir;
                try { string mark = Guardian.NewGuardianMark(trusted.DataDir); if (!File.Exists(mark)) { OwnerControl.EnsureDir(trusted.DataDir); File.WriteAllText(mark, DateTime.Now.ToString("o")); } } catch { }
                string guardDir = Path.Combine(trusted.DataDir, "guard"); string shadowPath = Path.Combine(guardDir, "config.shadow");
                string shadowLost = null;
                if (!File.Exists(shadowPath))
                {
                    // The protected copy is missing. If this guardian has already seen it in this very place, someone deleted it: it is rebuilt from memory
                    // and reported. (It used to be rebuilt from the settings file, so "change the settings, delete the copy" made the change stick.)
                    // Otherwise the registry copy is used; only when there is neither is this a first run that starts from the settings file.
                    bool sawItHere = lastShadow != null && shadowPath == lastShadowPath;
                    string good = sawItHere ? lastShadow : spare ?? cfgText;
                    if (sawItHere) shadowLost = "The guardian's protected copy of the settings was deleted. It was put back.";
                    if (good != null)
                    {
                        Directory.CreateDirectory(guardDir);
                        int code; Sys.Run(Path.Combine(Environment.SystemDirectory, "icacls.exe"), "\"" + guardDir + "\" /inheritance:r /grant *S-1-5-18:(OI)(CI)F", 20000, out code);   // only SYSTEM
                        File.WriteAllText(shadowPath, good, Encoding.UTF8);
                    }
                }
                string shadowText = Read(shadowPath);
                if (shadowText != null) { lastShadow = shadowText; lastShadowPath = shadowPath; }
                Config shadowCfg = shadowText == null ? null : Parse(shadowText);
                if (shadowCfg != null) trusted = shadowCfg;

                if (Guardian.TokenValid(trusted))
                {
                    maintenance = true;        // an authorised change is in progress: stand back
                    try { File.WriteAllText(Guardian.AckFile(trusted.DataDir), DateTime.Now.ToString("o")); } catch { }   // lets the command that is waiting know it may write the settings now
                    if (File.Exists(Guardian.StopFile(trusted.DataDir))) { Log.Write("INFO", "guardian stopping on an authorised request"); try { File.Delete(shadowPath); } catch { } Guardian.ClearSpare(); lastShadow = null; Stop(); }
                    return;
                }
                if (maintenance || !trusted.Locked)
                {
                    maintenance = false;       // accept the settings as they now are
                    if (cfgText != null && cfgText != shadowText) { Directory.CreateDirectory(guardDir); File.WriteAllText(shadowPath, cfgText, Encoding.UTF8); shadowText = cfgText; lastShadow = cfgText; lastShadowPath = shadowPath; Config c = Parse(cfgText); if (c != null) trusted = c; }
                    if (!trusted.Locked && File.Exists(Guardian.StopFile(trusted.DataDir))) { Stop(); return; }
                }
                else if (shadowText != null && cfgText != shadowText)
                {
                    File.WriteAllText(Paths.ConfigFile, shadowText, new UTF8Encoding(false));
                    Tamper("The settings file was changed without the passphrase. The previous settings were restored." + (shadowLost == null ? "" : " " + shadowLost));
                }
                else if (shadowLost != null) Tamper(shadowLost);
                if (shadowText != null && spare != shadowText) Guardian.WriteSpare(shadowText);      // the registry copy follows the protected copy, never the other way round
                if (!trusted.DemonKing) return;

                // the data folder: decoy list, alert list, baseline and ignore-rule records (see DataGuard)
                // On unless the owner switched it off in the locked preferences. The settings copy above is always protected: that is what locked mode is.
                if (Directory.Exists(guardDir))
                {
                    if (!trusted.DataGuard) DataGuard.Forget(guardDir, strikes);
                    else
                    {
                        List<string> repaired = DataGuard.Check(trusted, guardDir, strikes);
                        if (repaired.Count > 0) Tamper(string.Join(" ", repaired.ToArray()));
                    }
                }

                string schtasks = Path.Combine(Environment.SystemDirectory, "schtasks.exe"); int rc;
                string xml = Sys.Run(schtasks, "/Query /TN " + Installer.TaskName + " /XML", 20000, out rc);
                if (rc != 0)
                {
                    string saved = Path.Combine(Paths.InstallDir, "grudge-task.xml");
                    Sys.Run(schtasks, "/Create /TN " + Installer.TaskName + " /XML \"" + saved + "\" /F", 30000, out rc);
                    Tamper("The Grudge scheduled task had been deleted. It was created again.");
                }
                else if (xml.IndexOf("<Enabled>false</Enabled>", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Sys.Run(schtasks, "/Change /TN " + Installer.TaskName + " /ENABLE", 20000, out rc);
                    Tamper("The Grudge scheduled task had been disabled. It was enabled again.");
                }

                List<ProcRow> procs = Sys.Processes(null);
                bool running = procs.Any(p => string.Equals(p.Name, "Grudge.exe", StringComparison.OrdinalIgnoreCase) && (p.CommandLine ?? "").Contains("--watch"));
                bool someoneSignedIn = procs.Any(p => string.Equals(p.Name, "explorer.exe", StringComparison.OrdinalIgnoreCase));
                if (running) wasRunning = true;
                else if (someoneSignedIn)
                {
                    string clean = Guardian.CleanExitFile(trusted.DataDir); bool cleanExit = File.Exists(clean);
                    if (cleanExit) { try { File.Delete(clean); } catch { } }
                    if (wasRunning && !cleanExit) Tamper("The Grudge watcher was ended. It was started again.");
                    wasRunning = false;
                    Sys.Run(schtasks, "/Run /TN " + Installer.TaskName, 20000, out rc);
                }
                else wasRunning = false;
            }
            catch (Exception ex) { Log.Write("WARN", "guardian check failed: " + ex.Message); }
            finally { System.Threading.Monitor.Exit(gate); }
        }
    }
}
