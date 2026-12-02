using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using Grudge;

static class Harness
{
    static int fails = 0;
    static void Check(string name, bool ok) { Console.WriteLine((ok ? "PASS  " : "FAIL  ") + name); if (!ok) fails++; }
    static object Call(object target, string method, params object[] args)
    {
        MethodInfo m = typeof(Engine).GetMethod(method, BindingFlags.Instance | BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        return m.Invoke(m.IsStatic ? null : target, args);
    }

    static int Main(string[] argv)
    {
        string dir = argv[0]; Directory.CreateDirectory(dir); Directory.CreateDirectory(Path.Combine(dir, "control"));
        Config cfg = Config.Defaults(); cfg.Normalize(); cfg.DataDir = dir; cfg.Mode = "Enforce"; cfg.Notify = new List<NotifyTarget>();
        Engine e = new Engine(cfg, new NullSink());
        string journal = e.JournalPath;

        // ---- 1. the race that lost actions: a record added after Undo read the journal must survive
        File.WriteAllText(journal, "{\"Type\":\"firewall\",\"Rule\":\"not ours A\",\"Alert\":\"aaaa\",\"Id\":\"id1\"}\r\n{\"Type\":\"firewall\",\"Rule\":\"not ours B\",\"Alert\":\"aaaa\"}\r\n", Encoding.UTF8);
        List<Dictionary<string, object>> read = e.PendingEntries();
        File.AppendAllText(journal, "{\"Type\":\"btservice\",\"StartMode\":\"Manual\",\"Alert\":\"bbbb\",\"Id\":\"late\"}\r\n", Encoding.UTF8);   // "the watcher" fires meanwhile
        Call(e, "RemoveFromJournal", read, true);
        List<Dictionary<string, object>> after = e.PendingEntries();
        Check("late record survives a journal rewrite", after.Count == 1 && Convert.ToString(after[0]["Id"]) == "late");
        Check("removed records were kept in actions-undone.jsonl", File.ReadAllLines(Path.Combine(dir, "actions-undone.jsonl")).Length == 2);

        // ---- 2. an action that cannot be reversed stays on the list and its alert stays open
        AlertRecord a = new AlertRecord(); a.Id = "cccc"; a.Time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"); a.Level = "RED"; a.Severity = 2; a.Kind = "canary-read"; a.Summary = "x"; a.Lines = new List<string>(); a.Status = "open";
        AlertRecord b = new AlertRecord(); b.Id = "dddd"; b.Time = a.Time; b.Level = "RED"; b.Severity = 2; b.Kind = "canary-read"; b.Summary = "y"; b.Lines = new List<string>(); b.Status = "open";
        AlertStore.Add(a); AlertStore.Add(b);
        File.WriteAllText(journal, "{\"Type\":\"suspend\",\"ProcId\":4,\"Path\":\"System\",\"Started\":\"\",\"Alert\":\"cccc\",\"Id\":\"s1\"}\r\n{\"Type\":\"firewall\",\"Rule\":\"not ours\",\"Alert\":\"dddd\",\"Id\":\"f1\"}\r\n", Encoding.UTF8);
        List<string> notes; e.Undo("cccc", false, out notes);
        Check("failed reversal is reported", notes.Any(n => n.StartsWith("STILL IN FORCE")));
        Check("failed reversal stays in the journal", e.PendingEntries().Any(x => Convert.ToString(x["Id"]) == "s1"));
        Check("its alert stays open", AlertStore.Load().First(x => x.Id == "cccc").Status == "open");
        e.Undo("dddd", false, out notes);
        Check("a fully reversed alert is marked undone", AlertStore.Load().First(x => x.Id == "dddd").Status == "undone");
        Check("the other alert's record is untouched", e.PendingEntries().Count == 1);
        File.Delete(journal);

        // ---- 3. a Defender exclusion is left removed when ending a lockdown
        File.WriteAllText(journal, "{\"Type\":\"mpexclusion\",\"Param\":\"ExclusionPath\",\"Value\":\"C:\\\\Somewhere\",\"Alert\":\"eeee\",\"Id\":\"m1\"}\r\n", Encoding.UTF8);
        bool counted; object[] args = new object[] { e.PendingEntries()[0], "mpexclusion", true, new List<string>(), false };
        bool closed = (bool)typeof(Engine).GetMethod("UndoOne", BindingFlags.Instance | BindingFlags.NonPublic).Invoke(e, args); counted = (bool)args[4];
        Check("exclusion record closes without being put back", closed && !counted && ((List<string>)args[3]).Any(n => n.StartsWith("Left removed")));
        File.Delete(journal);

        // ---- 4. hold / end-lockdown requests, with and without the passphrase
        Config.HoldUntil = DateTime.MinValue;
        OwnerControl.Write(cfg, null, 30, true, new string[] { "path: C:\\X" });
        e.ReadControl();
        Check("unlocked: hold request is obeyed", Config.Holding && !cfg.Enforce);
        Check("request file is consumed", !File.Exists(OwnerControl.FilePath(dir)));
        Config.HoldUntil = DateTime.MinValue;
        Check("enforcing again when the hold is cleared", cfg.Enforce);
        string salt = Pass.NewSalt(); string key = Pass.Key("correct horse", salt);
        cfg.DemonKing = true; cfg.PassSalt = salt; cfg.PassVerifier = Pass.Verifier(key);
        OwnerControl.Write(cfg, null, 30, true, null); e.ReadControl();
        Check("locked: request with no passphrase is ignored", !Config.Holding);
        OwnerControl.Write(cfg, Pass.Key("wrong", salt), 30, true, null); e.ReadControl();
        Check("locked: request with the wrong passphrase is ignored", !Config.Holding);
        OwnerControl.Write(cfg, key, 9999, true, null); e.ReadControl();
        Check("locked: request with the right passphrase is obeyed", Config.Holding);
        Check("hold is capped at five minutes", Config.HoldUntil <= DateTime.Now.AddSeconds(301));
        Config.HoldUntil = DateTime.MinValue; cfg.DemonKing = false;

        // ---- 5. ignore rules
        string host = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe");
        Target t = Sys.GetTarget(0, host);
        Suppression rule = new Suppression(); rule.Id = "r1"; rule.Kind = "canary-read"; rule.Program = host; rule.Signer = t.Signer; rule.Match = Suppress.Key("StartMenuExperienceHost.exe listed the decoy folder.");
        cfg.Suppressed = new List<Suppression> { rule };
        Check("start menu host is seen as signed (" + t.SigStatus + ", " + t.Signer + ")", Suppress.Signed(t.SigStatus));
        Check("rule matches the same alert", Suppress.Find(cfg, "canary-read", "StartMenuExperienceHost.exe listed the decoy folder.", new List<Target> { t }) != null);
        Check("rule does not match opening a decoy FILE", Suppress.Find(cfg, "canary-read", "StartMenuExperienceHost.exe opened the decoy file.", new List<Target> { t }) == null);
        Target other = new Target(); other.Path = @"C:\Users\Public\StartMenuExperienceHost.exe"; other.SigStatus = "NotSigned"; other.Signer = "";
        Check("rule does not match a copy elsewhere", Suppress.Find(cfg, "canary-read", "StartMenuExperienceHost.exe listed the decoy folder.", new List<Target> { other }) == null);
        Target forged = new Target(); forged.Path = host; forged.SigStatus = "Invalid"; forged.Signer = t.Signer;
        Check("rule does not match a broken signature", Suppress.Find(cfg, "canary-read", "StartMenuExperienceHost.exe listed the decoy folder.", new List<Target> { forged }) == null);
        rule.Kind = "tamper"; rule.Match = Suppress.Key("x"); rule.Program = "";
        Check("a tamper rule is never honoured", Suppress.Find(cfg, "tamper", "x", new List<Target>()) == null);
        rule.Kind = "upload-spike";
        Check("a rule with no program matches an alert with no program", Suppress.Find(cfg, "upload-spike", "x", new List<Target>()) != null);
        Suppress.Revoke(dir, "r1");
        Check("a revoked rule stops matching", Suppress.Find(cfg, "upload-spike", "x", new List<Target>()) == null && Suppress.Active(cfg).Count == 0);
        Check("never-ignorable kinds are refused", Suppress.Refusal("remote-tool", new List<string>()) != null && Suppress.Refusal("suspicious-shell", new List<string>()) != null && Suppress.Refusal("new-program-run", new List<string>()) != null);
        Check("unsigned program is refused", Suppress.Refusal("canary-read", new List<string> { Assembly.GetExecutingAssembly().Location }) != null);
        Check("signed program is allowed", Suppress.Refusal("canary-read", new List<string> { host }) == null);

        // ---- 6. the Chrome helper from tonight's alert
        string cl = "C:\\Windows\\system32\\cmd.exe /d /s /c \"\"C:\\Users\\Someone\\.claude\\chrome\\chrome-native-host.bat\" chrome-extension://fcoeoabgfenejglbffodgkkbkcdhcgfn/ --parent-window=0\" < \\\\.\\pipe\\chrome.nativeMessaging.in.381119c477da7b0a > \\\\.\\pipe\\chrome.nativeMessaging.out.381119c477da7b0a";
        string name;
        Check("registered helper is recognised", Engine.IsRegisteredNativeHost(cl, out name) && name == "com.anthropic.claude_code_browser_extension");
        Check("same helper asked for by another extension is not", !Engine.IsRegisteredNativeHost(cl.Replace("fcoeoabgfenejglbffodgkkbkcdhcgfn", "abcdefghijklmnopabcdefghijklmnop"), out name));
        Check("an unregistered script is not", !Engine.IsRegisteredNativeHost(cl.Replace("chrome-native-host.bat", "evil.bat"), out name));
        Check("an ordinary shell is not", !Engine.IsRegisteredNativeHost("cmd.exe /c whoami", out name));

        // ---- 7. Recent-list sweep: only a shortcut whose target is exactly a decoy goes
        string fake = Path.Combine(dir, "zz-grudge-harness-decoy.txt"); File.WriteAllText(fake, "x"); string elsewhere = Path.Combine(dir, "sub"); Directory.CreateDirectory(elsewhere); string twin = Path.Combine(elsewhere, "zz-grudge-harness-decoy.txt"); File.WriteAllText(twin, "x");
        cfg.CanaryFiles = new List<string> { fake };
        string recent = Environment.GetFolderPath(Environment.SpecialFolder.Recent); string lnk = Path.Combine(recent, "zz-grudge-harness-decoy.txt.lnk");
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic s1 = shell.CreateShortcut(lnk); s1.TargetPath = twin; s1.Save();
        Check("a same-named shortcut to another file is left alone", e.SweepRecent() == 0 && File.Exists(lnk));
        dynamic s2 = shell.CreateShortcut(lnk); s2.TargetPath = fake; s2.Save();
        Check("a shortcut to the decoy is removed", e.SweepRecent() == 1 && !File.Exists(lnk));
        try { File.Delete(lnk); } catch { }

        // ---- 8. settings round trip with the new fields
        cfg.Suppressed = new List<Suppression> { rule };
        Config back = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Config>(Json.Pretty(new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(cfg))); back.Normalize();
        Check("settings round trip keeps ignore rules and safe listers", back.Suppressed.Count == 1 && back.Suppressed[0].Id == "r1" && back.SafeListers.Count == 1);
        Config oldStyle = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Config>("{\"Mode\":\"Enforce\",\"ConfigVersion\":8}"); oldStyle.Normalize();
        Check("settings from the installed version gain the Start menu safe lister", oldStyle.SafeListers.Count == 1 && oldStyle.SafeListers[0].EndsWith("StartMenuExperienceHost.exe") && oldStyle.Suppressed.Count == 0);
        Check("the Start menu path matches the safe lister pattern", Sys.Like(host, oldStyle.SafeListers));

        // ---- 9. locked preferences
        Check("old settings: not locked means nothing needs the passphrase", !oldStyle.NeedsPass("Undo", "RED"));
        oldStyle.DemonKing = true; oldStyle.PassSalt = salt; oldStyle.PassVerifier = Pass.Verifier(key);
        Check("old settings, locked: every red-flag action needs the passphrase", oldStyle.NeedsPass("Resolve", "RED") && oldStyle.NeedsPass("Undo", "RED") && oldStyle.NeedsPass("Ignore", "RED"));
        Check("old settings, locked: amber actions do not", !oldStyle.NeedsPass("Resolve", "AMBER") && !oldStyle.NeedsPass("Undo", "AMBER") && !oldStyle.NeedsPass("Ignore", "AMBER"));
        Check("old settings: re-ask after 5 minutes and idle close are on", oldStyle.ReauthEnabled && oldStyle.ReauthMinutes == 5 && oldStyle.IdleCloseEnabled && oldStyle.IdleCloseMinutes == 5 && oldStyle.ConfigVersion == 11);
        Check("old settings: sending to destinations stays on", oldStyle.NotifyEnabled);
        Check("old settings: data-folder protection is on", oldStyle.DataGuard);
        Config saved = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Config>("{\"Mode\":\"Enforce\",\"ConfigVersion\":9,\"DemonKing\":true,\"PassVerifier\":\"x\",\"PassSalt\":\"y\",\"ReauthEnabled\":false,\"PassRedResolve\":false,\"PassRedUndo\":true,\"PassAmberIgnore\":true,\"ReauthMinutes\":12,\"IdleCloseMinutes\":30}"); saved.Normalize();
        Check("saved choices survive a reload (not reset to defaults)", !saved.ReauthEnabled && !saved.NeedsPass("Resolve", "RED") && saved.NeedsPass("Undo", "RED") && saved.NeedsPass("Ignore", "AMBER") && saved.ReauthMinutes == 12 && saved.IdleCloseMinutes == 30);
        Config offCfg = new System.Web.Script.Serialization.JavaScriptSerializer().Deserialize<Config>("{\"Mode\":\"Enforce\",\"ConfigVersion\":11,\"DataGuard\":false,\"NotifyEnabled\":false}"); offCfg.Normalize();
        Check("data-folder protection stays off once the owner has switched it off", !offCfg.DataGuard);
        Check("sending stays off once the owner has switched it off", !offCfg.NotifyEnabled);
        Config blank = Config.Defaults(); blank.DataDir = dir; NotifyTarget nt = new NotifyTarget(); nt.Type = "Webhook"; nt.Url = "env:GRUDGE_HARNESS_EMPTY"; nt.When = "All"; blank.Notify = new List<NotifyTarget> { nt }; Environment.SetEnvironmentVariable("GRUDGE_HARNESS_EMPTY", " ");
        Check("a destination whose address is blank is skipped without a failure", Notifier.SendDetailed(blank, "AMBER", "test", "x", new List<string>()).Count == 0);

        // ---- 10. shared actions
        cfg.DemonKing = true; cfg.PassSalt = salt; cfg.PassVerifier = Pass.Verifier(key); cfg.Suppressed = new List<Suppression>();
        File.WriteAllText(journal, "{\"Type\":\"firewall\",\"Rule\":\"not ours\",\"Alert\":\"zzzz\",\"Id\":\"k1\"}\r\n", Encoding.UTF8);
        bool stuckNow; string said = Actions.Undo(cfg, "zzzz", null, out stuckNow);
        Check("locked undo with no key sends no request to the watcher", !File.Exists(OwnerControl.FilePath(dir)) && !stuckNow && said.StartsWith("Undo complete"));
        cfg.DemonKing = false;
        AlertRecord shellAlert = new AlertRecord(); shellAlert.Id = "sh"; shellAlert.Level = "RED"; shellAlert.Kind = "suspicious-shell"; shellAlert.Summary = "cmd.exe was started in a way malware uses."; shellAlert.Lines = new List<string> { shellAlert.Summary, "Program: C:\\Windows\\system32\\cmd.exe  (pid 6168, started 2026-12-01 01:01:03)" }; shellAlert.Status = "open";
        Suppression planned; string asked;
        Check("a shell flag cannot be turned into an ignore rule", Actions.PlanIgnore(cfg, shellAlert, out planned, out asked) != null && planned == null);
        AlertRecord menu = new AlertRecord(); menu.Id = "sm"; menu.Level = "RED"; menu.Kind = "canary-read"; menu.Summary = "StartMenuExperienceHost.exe listed the decoy folder."; menu.Lines = new List<string> { menu.Summary, "", "Program: " + host + "  (pid 13284, started 2026-11-30 18:12:44)" }; menu.Status = "open";
        Check("a start menu flag can, and the rule names the program and signer", Actions.PlanIgnore(cfg, menu, out planned, out asked) == null && planned != null && planned.Program == host && planned.Signer == "Microsoft Windows" && asked.Contains(host));

        Console.WriteLine(fails == 0 ? "ALL PASSED" : fails + " FAILED");
        return fails + DataGuardTests(Path.Combine(dir, "dg"));
    }

    static int DataGuardTests(string dir)
    {
        int before = fails;
        Directory.CreateDirectory(dir); string guard = Path.Combine(dir, "guard"); Directory.CreateDirectory(guard);
        Config cfg = Config.Defaults(); cfg.Normalize(); cfg.DataDir = dir; Log.Dir = dir;
        Dictionary<string, int> strikes = new Dictionary<string, int>();
        Func<List<string>> look = delegate { return DataGuard.Check(cfg, guard, strikes); };

        // decoys
        DecoyState ds = new DecoyState(); ds.Items = new List<DecoyItem>();
        ds.Add(@"C:\x\a.pdf", "pdf", @"C:\x", false, false); ds.Add(@"C:\x\b.docx", "docx", @"C:\x", false, false); ds.Add(@"C:\x\Private", "folder", @"C:\x", true, false);
        ds.Save(dir); string decoys = Path.Combine(dir, "decoys.json");
        Check("first look just records the decoy list", look().Count == 0 && File.Exists(Path.Combine(guard, "decoys.shadow")));
        File.Delete(decoys);
        Check("a decoy list missing on ONE look is not acted on", look().Count == 0 && !File.Exists(decoys));
        List<string> r = look();
        Check("missing on a second look: put back and reported", r.Count == 1 && r[0].Contains("decoys.json") && DecoyState.Load(dir).Items.Count == 3);
        File.Delete(decoys); look(); ds.Save(dir);
        Check("a list that comes back by itself is not reported", look().Count == 0 && look().Count == 0);
        DecoyState cut = DecoyState.Load(dir); cut.Items.RemoveAt(0); cut.Save(dir); look(); r = look();
        Check("a list cut from 3 to 2 is put back and reported", r.Count == 1 && r[0].Contains("3 to 2") && DecoyState.Load(dir).Items.Count == 3);
        DecoyState rot = DecoyState.Load(dir); rot.Items[0].Path = @"C:\x\renamed.pdf"; rot.Save(dir); look();
        Check("a rotation (same number, new names) is accepted", look().Count == 0 && DecoyState.Load(dir).Items[0].Path.EndsWith("renamed.pdf"));
        DecoyState more = DecoyState.Load(dir); more.Add(@"C:\x\c.txt", "txt", @"C:\x", false, false); more.Save(dir); look();
        Check("an added decoy is accepted", look().Count == 0 && DecoyState.Load(dir).Items.Count == 4);
        File.WriteAllText(decoys, "not json"); look(); r = look();
        Check("an unreadable list is put back and reported", r.Count == 1 && DecoyState.Load(dir).Items.Count == 4);

        // alerts
        string alerts = Path.Combine(dir, "alerts.jsonl");
        Func<string, string, double, AlertRecord> mk = delegate(string id, string status, double hoursAgo)
        { AlertRecord a = new AlertRecord(); a.Id = id; a.Time = DateTime.Now.AddHours(-hoursAgo).ToString("yyyy-MM-dd HH:mm:ss"); a.Level = "RED"; a.Severity = 2; a.Kind = "canary-read"; a.Summary = id; a.Lines = new List<string> { id }; a.Status = status; return a; };
        AlertStore.Add(mk("new1", "open", 1)); AlertStore.Add(mk("new2", "resolved", 2)); AlertStore.Add(mk("oldclosed", "resolved", 80)); AlertStore.Add(mk("oldopen", "open", 80));
        Check("first look just records the alert list", look().Count == 0);
        AlertStore.Trim(DateTime.Now.AddDays(-2)); look();
        Check("clean-up of an old closed alert is not reported", look().Count == 0 && AlertStore.Load().Count == 3);
        AlertStore.SetStatus("new1", "resolved"); look();
        Check("closing an alert is not reported", look().Count == 0);
        File.Delete(alerts);
        Check("an alert list missing on ONE look is not acted on", look().Count == 0);
        r = look();
        Check("deleted alert list: recent alerts put back and reported", r.Count == 1 && r[0].Contains("2 alert(s)") && AlertStore.Load().Count == 3);
        Check("the old open alert came back with it", AlertStore.Load().Any(a => a.Id == "oldopen" && a.Status == "open"));
        File.WriteAllLines(alerts, File.ReadAllLines(alerts).Where(l => !l.Contains("\"oldopen\"")).ToArray()); look(); r = look();
        Check("an old open alert removed by hand is put back quietly", r.Count == 0 && AlertStore.Load().Any(a => a.Id == "oldopen"));
        File.WriteAllLines(alerts, File.ReadAllLines(alerts).Where(l => !l.Contains("\"new2\"")).ToArray()); look(); r = look();
        Check("one recent alert cut out by hand is put back and reported", r.Count == 1 && r[0].Contains("1 alert(s)") && AlertStore.Load().Count == 3);
        AlertStore.Add(mk("new3", "open", 0)); look();
        Check("a new alert is accepted", look().Count == 0 && AlertStore.Load().Count == 4);

        // baseline
        string state = Path.Combine(dir, "state2.json"); File.WriteAllText(state, "{\"Run\":[\"a\"],\"Tasks\":[],\"Exclusions\":[],\"SystemNet\":[],\"RealTime\":1}"); look();
        File.Delete(state); look(); r = look();
        Check("a deleted baseline is put back and reported", r.Count == 1 && r[0].Contains("state2.json") && File.ReadAllText(state).Contains("\"Run\""));
        File.WriteAllText(state, "{\"Run\":[\"a\",\"b\"],\"Tasks\":[],\"Exclusions\":[],\"SystemNet\":[],\"RealTime\":1}"); look();
        Check("a changed baseline is accepted", look().Count == 0 && File.ReadAllText(Path.Combine(guard, "state2.shadow")).Contains("\"b\""));

        // switched-off ignore rules
        Suppression rule = new Suppression(); rule.Id = "rule1"; rule.Kind = "upload-spike"; rule.Match = "x"; cfg.Suppressed = new List<Suppression> { rule };
        Suppress.Revoke(dir, "rule1"); look();
        Suppress.ClearRevoked(dir); look(); r = look();
        Check("removing the record that a rule is off: put back and reported", r.Count == 1 && Suppress.Revoked(dir).Contains("rule1") && Suppress.Active(cfg).Count == 0);
        cfg.Suppressed.Clear(); Suppress.ClearRevoked(dir); look();
        Check("clearing the record after the rule left the settings is accepted", look().Count == 0 && Suppress.Revoked(dir).Count == 0);

        DataGuard.Forget(guard, strikes);
        Check("switching the protection off drops its copies", !File.Exists(Path.Combine(guard, "decoys.shadow")) && !File.Exists(Path.Combine(guard, "alerts.shadow")) && strikes.Count == 0);
        File.Delete(decoys); Check("switched back on, it starts from how things are now (no false alarm)", look().Count == 0 && look().Count == 0);
        // atomic writes
        string f = Path.Combine(dir, "atomic.txt"); Sys.WriteAtomic(f, "one", Encoding.UTF8); Sys.WriteAtomic(f, "two", Encoding.UTF8);
        Check("atomic write replaces the file and leaves nothing behind", File.ReadAllText(f) == "two" && !File.Exists(f + ".new"));
        Console.WriteLine(fails == before ? "DATA GUARD: ALL PASSED" : "DATA GUARD: " + (fails - before) + " FAILED");
        return 0;
    }
}
