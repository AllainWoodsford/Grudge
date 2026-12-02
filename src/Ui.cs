// Grudge - windows: tray watcher, alert window, console and the setup wizard.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using System.Xml.Linq;

namespace Grudge
{
    public static class Ui
    {
        public static readonly Color Dark = Color.FromArgb(20, 22, 28), Panel = Color.FromArgb(32, 35, 44), Red = Color.FromArgb(224, 27, 36), Text = Color.FromArgb(235, 235, 235), Amber = Color.FromArgb(230, 160, 30);

        public static Image Logo()
        {
            try { using (Stream s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("grudge.png")) return Image.FromStream(new MemoryStream(ReadAll(s))); } catch { return null; }
        }
        static byte[] ReadAll(Stream s) { using (MemoryStream m = new MemoryStream()) { s.CopyTo(m); return m.ToArray(); } }
        public static Icon AppIcon() { try { return Icon.ExtractAssociatedIcon(Paths.ThisExe); } catch { return SystemIcons.Shield; } }

        public static Button Btn(string text, int width, EventHandler click)
        {
            Button b = new Button(); b.Text = text; b.Width = width; b.Height = 32; b.FlatStyle = FlatStyle.Flat; b.BackColor = Panel; b.ForeColor = Text; b.Click += click; return b;
        }
        public static void Theme(Form f, string title, int w, int h)
        {
            f.Text = title; f.ClientSize = new Size(w, h); f.StartPosition = FormStartPosition.CenterScreen; f.BackColor = Dark; f.ForeColor = Text; f.Font = new Font("Segoe UI", 9.5f); f.Icon = AppIcon();
        }
        public static Panel Header(string title, string sub, Color titleColor)
        {
            Panel p = new Panel(); p.Dock = DockStyle.Top; p.Height = 88; p.BackColor = Dark;
            PictureBox pic = new PictureBox(); pic.SetBounds(14, 10, 68, 68); pic.SizeMode = PictureBoxSizeMode.Zoom; pic.Image = Logo();
            Label t = new Label(); t.Text = title; t.Font = new Font("Segoe UI", 17, FontStyle.Bold); t.ForeColor = titleColor; t.AutoSize = true; t.Location = new Point(96, 12);
            Label s = new Label(); s.Text = sub; s.AutoSize = true; s.Location = new Point(98, 52); s.ForeColor = Text;
            p.Controls.Add(pic); p.Controls.Add(t); p.Controls.Add(s); return p;
        }

        // Every message box goes through here. The red-flag window is always-on-top, and most questions come from a second (elevated)
        // copy of Grudge, so a plain message box opened underneath it where it could not be clicked. This one is always on top,
        // takes the keyboard, and opens on the screen the mouse is on.
        public static DialogResult Box(string text) { return Box(text, "Grudge", MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1); }
        public static DialogResult Box(string text, string caption) { return Box(text, caption, MessageBoxButtons.OK, MessageBoxIcon.None, MessageBoxDefaultButton.Button1); }
        public static DialogResult Box(string text, string caption, MessageBoxButtons buttons) { return Box(text, caption, buttons, MessageBoxIcon.None, MessageBoxDefaultButton.Button1); }
        public static DialogResult Box(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon) { return Box(text, caption, buttons, icon, MessageBoxDefaultButton.Button1); }
        public static DialogResult Box(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon, MessageBoxDefaultButton def)
        {
            using (Form owner = new Form())
            {
                Rectangle area = Screen.FromPoint(Cursor.Position).WorkingArea;
                owner.FormBorderStyle = FormBorderStyle.None; owner.ShowInTaskbar = false; owner.Opacity = 0; owner.TopMost = true;
                owner.StartPosition = FormStartPosition.Manual; owner.SetBounds(area.Left + area.Width / 2, area.Top + area.Height / 2, 1, 1);
                try { owner.Show(); owner.Activate(); } catch { }
                return System.Windows.Forms.MessageBox.Show(owner, text, caption, buttons, icon, def);
            }
        }

        // Asks for the passphrase. Returns the unlock key, or null if cancelled or wrong.
        public static string AskPass(Config cfg, string prompt)
        {
            using (Form f = new Form())
            {
                Theme(f, "Grudge", 420, 172); f.FormBorderStyle = FormBorderStyle.FixedDialog; f.MaximizeBox = false; f.MinimizeBox = false; f.TopMost = true;
                Label l = new Label(); l.Text = prompt; l.SetBounds(16, 14, 390, 36);
                TextBox t = new TextBox(); t.UseSystemPasswordChar = true; t.SetBounds(16, 56, 388, 26);
                // A wrong passphrase is reported here, in this window, and the window stays open for another try.
                // (It used to be a separate message box, which could open where it could not be clicked.)
                Label err = new Label(); err.SetBounds(16, 88, 388, 22); err.ForeColor = Amber;
                string good = null;
                Button ok = Btn("OK", 90, delegate
                {
                    string key = Pass.Key(t.Text, cfg.PassSalt);
                    if (Pass.Verifier(key) == cfg.PassVerifier) { good = key; f.DialogResult = DialogResult.OK; return; }
                    err.Text = t.Text.Length == 0 ? "Type the passphrase, then press OK." : "That passphrase is not right. Try again.";
                    t.Clear(); t.Focus();
                }); ok.Location = new Point(218, 122);
                Button cancel = Btn("Cancel", 90, delegate { f.DialogResult = DialogResult.Cancel; }); cancel.Location = new Point(314, 122);
                f.Controls.AddRange(new Control[] { l, t, err, ok, cancel }); f.AcceptButton = ok; f.CancelButton = cancel;
                f.Shown += delegate { f.Activate(); t.Focus(); };
                return f.ShowDialog() == DialogResult.OK ? good : null;
            }
        }

        // Runs another Grudge command, asking Windows for administrator rights when this window does not have them.
        public static int RunSelf(params string[] args)
        {
            try
            {
                string exe = File.Exists(Paths.InstalledExe) ? Paths.InstalledExe : Paths.ThisExe;
                ProcessStartInfo si = new ProcessStartInfo(exe, Program.Quote(args)); si.UseShellExecute = true; if (!Sys.IsAdmin) si.Verb = "runas";
                using (Process p = Process.Start(si)) { p.WaitForExit(); return p.ExitCode; }
            }
            catch { return 1; }
        }
        // The same, without freezing the window that asked: the command runs on its own thread and "done" is called back on the window's thread.
        // The red-flag window lives inside the watcher, so waiting on its thread froze every Grudge window until the command's question was answered.
        public static void RunSelfThen(Control owner, Action<int> done, params string[] args)
        {
            Thread t = new Thread(delegate()
            {
                int code = RunSelf(args);
                try { if (done != null && owner != null && owner.IsHandleCreated && !owner.IsDisposed) owner.BeginInvoke((Action)delegate { if (!owner.IsDisposed) done(code); }); } catch { }
            });
            t.IsBackground = true; t.SetApartmentState(ApartmentState.STA); t.Start();
        }
    }

    // ------------------------------------------------------------------ red-flag window
    public class AlertForm : Form
    {
        public AlertForm(string title, List<string> lines, bool enforce, bool networkCut, string alertId, int autoCloseSeconds)
        {
            Ui.Theme(this, "Grudge", 940, 540); TopMost = true; MinimumSize = new Size(900, 420);
            string sub = "Detected " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + ".  " + (networkCut ? "THE KILL SWITCH HAS FIRED." : enforce ? "Grudge has contained it." : "Log-only mode: nothing was changed.");
            TextBox box = new TextBox(); box.Multiline = true; box.ReadOnly = true; box.ScrollBars = ScrollBars.Vertical; box.Dock = DockStyle.Fill; box.BackColor = Ui.Panel; box.ForeColor = Ui.Text;
            box.BorderStyle = BorderStyle.None; box.Font = new Font("Consolas", 10); box.Text = string.Join("\r\n", lines.ToArray()); box.TabStop = false;
            Panel pad = new Panel(); pad.Dock = DockStyle.Fill; pad.Padding = new Padding(16, 8, 16, 8); pad.BackColor = Ui.Panel; pad.Controls.Add(box);
            FlowLayoutPanel bar = new FlowLayoutPanel(); bar.Dock = DockStyle.Bottom; bar.Height = 54; bar.FlowDirection = FlowDirection.RightToLeft; bar.Padding = new Padding(10); bar.BackColor = Ui.Dark;
            Button close = Ui.Btn("Close", 100, delegate { Close(); });
            bar.Controls.Add(close);
            bar.Controls.Add(Ui.Btn("Open Grudge", 130, delegate { ConsoleForm.Open(); }));
            if (enforce && alertId != null)
            {
                // After an undo the window stays open, so "Ignore alerts like this" can still be chosen, but the button shows it has been done.
                Button undo = null;
                undo = Ui.Btn("Undo this alert", 150, delegate
                {
                    if (Ui.Box("Reverse what Grudge did for this alert? Only do this if you are sure it was a false alarm.", "Grudge", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                    undo.Enabled = false;
                    Ui.RunSelfThen(this, delegate(int code) { if (code == 0) { undo.Text = "Undone"; undo.BackColor = Ui.Panel; } else undo.Enabled = true; }, "--undo", alertId);
                });
                undo.BackColor = Ui.Red; bar.Controls.Add(undo);
            }
            if (alertId != null) { Button ignore = null; ignore = Ui.Btn("Ignore alerts like this...", 190, delegate { ignore.Enabled = false; Ui.RunSelfThen(this, delegate(int code) { ignore.Enabled = true; }, "--suppress", alertId); }); bar.Controls.Add(ignore); }
            if (enforce && networkCut)
            {
                // The way back from a kill switch or lockdown: asks for the passphrase in locked mode, a yes otherwise.
                Button end = null; end = Ui.Btn("End lockdown and reconnect...", 230, delegate { end.Enabled = false; Ui.RunSelfThen(this, delegate(int code) { if (code == 0) Close(); else end.Enabled = true; }, "--endlockdown"); });
                end.BackColor = Ui.Amber; end.ForeColor = Color.Black; bar.Controls.Add(end);
            }
            Controls.Add(pad); Controls.Add(bar); Controls.Add(Ui.Header(title, sub, Ui.Red));
            Shown += delegate { Activate(); close.Focus(); };
            if (autoCloseSeconds > 0) { System.Windows.Forms.Timer t = new System.Windows.Forms.Timer(); t.Interval = autoCloseSeconds * 1000; t.Tick += delegate { t.Stop(); Close(); }; t.Start(); }
        }
    }

    // ------------------------------------------------------------------ console: alerts by severity, history, what is contained, status
    public class ConsoleForm : Form
    {
        readonly ListView open = NewList("Severity:90", "Time:140", "Type:150", "What happened:560");
        readonly ListView history = NewList("Time:140", "Level:70", "Type:150", "Status:80", "What happened:500");
        readonly ListView contained = NewList("Time:140", "Action:120", "Detail:520", "Alert:110");
        readonly ListView triage = NewList("Suggestion:100", "Program:190", "Signed by:210", "Why it was stopped:170", "Started:140", "Where:420");
        readonly ListView ignoredList = NewList("Since:140", "Level:70", "Type:170", "What is ignored:380", "Program:330", "Signed by:170");
        readonly Label guide = new Label();
        readonly TextBox detail = new TextBox(), status = new TextBox();
        List<AlertRecord> alerts = new List<AlertRecord>();
        string lastStamp = "";

        static ListView NewList(params string[] cols)
        {
            ListView l = new ListView(); l.View = View.Details; l.FullRowSelect = true; l.HideSelection = false; l.MultiSelect = false; l.Dock = DockStyle.Fill;
            l.BackColor = Ui.Panel; l.ForeColor = Ui.Text; l.BorderStyle = BorderStyle.None;
            foreach (string c in cols) { string[] p = c.Split(':'); l.Columns.Add(p[0], int.Parse(p[1])); }
            return l;
        }
        static TabPage Page(string title, Control body, params Button[] buttons)
        {
            TabPage t = new TabPage(title); t.BackColor = Ui.Dark;
            FlowLayoutPanel bar = new FlowLayoutPanel(); bar.Dock = DockStyle.Bottom; bar.Height = 48; bar.Padding = new Padding(6); bar.BackColor = Ui.Dark;
            foreach (Button b in buttons) bar.Controls.Add(b);
            t.Controls.Add(body); if (buttons.Length > 0) t.Controls.Add(bar); return t;
        }

        // ---- passphrase session (locked mode). The passphrase is asked once when the window opens, then again before a protected action when the
        //      owner's locked preferences say it is due. The key is kept only in this window's memory and is dropped when the window closes.
        string sessionKey; DateTime authAt = DateTime.MinValue; bool busy; ActivityFilter activity; static ConsoleForm openForm;
        bool Session { get { return sessionKey != null && Sys.IsAdmin; } }

        class ActivityFilter : IMessageFilter
        {
            public DateTime Last = DateTime.Now; public Form Owner;
            public bool PreFilterMessage(ref Message m)
            {
                // a key press, mouse move, click or wheel turn while this window is the one in use
                if ((m.Msg == 0x0100 || m.Msg == 0x0200 || m.Msg == 0x0201 || m.Msg == 0x0204 || m.Msg == 0x020A) && Form.ActiveForm == Owner) Last = DateTime.Now;
                return false;
            }
        }

        // Opens the Grudge window from inside the watcher (tray icon, alert window). One window at a time; locked mode asks for the passphrase first.
        public static void Open()
        {
            if (openForm != null && !openForm.IsDisposed) { if (openForm.WindowState == FormWindowState.Minimized) openForm.WindowState = FormWindowState.Normal; openForm.Activate(); return; }
            Config c = Config.Load(); string key = null;
            if (c.Locked) { key = Ui.AskPass(c, "Enter the Grudge passphrase to open Grudge."); if (key == null) return; }
            openForm = new ConsoleForm(true, key); openForm.Show();
        }

        // True when the action may go ahead. Asks for the passphrase only when it is due.
        bool Authorize(string action, string level, string what)
        {
            Config now = Config.Load(); if (!now.Locked) return true;
            bool stale = sessionKey == null || Pass.Verifier(sessionKey) != now.PassVerifier;        // the passphrase was changed while this window was open
            bool due = now.NeedsPass(action, level) && now.ReauthEnabled && (DateTime.Now - authAt).TotalMinutes >= now.ReauthMinutes;
            if (!stale && !due) return true;
            string key = Ui.AskPass(now, "Enter the Grudge passphrase to " + what + "." + (stale ? "" : " (Last entered more than " + now.ReauthMinutes + " min ago.)"));
            if (key == null) return false;
            sessionKey = key; authAt = DateTime.Now; return true;
        }

        void DoResolve(string id)
        {
            AlertRecord a = alerts.FirstOrDefault(x => x.Id == id); if (a == null) return;
            busy = true;
            try { if (!Session) Ui.RunSelf("--resolve", id); else if (Authorize("Resolve", a.Level, "mark this alert as dealt with")) Actions.Resolve(id); }
            finally { busy = false; }
            Reload(true);
        }

        // id null = undo everything, which counts as a red-flag action
        void DoUndo(string id)
        {
            if (!Confirm()) return;
            AlertRecord a = id == null ? null : alerts.FirstOrDefault(x => x.Id == id);
            busy = true;
            try
            {
                if (!Session) Ui.RunSelf(id == null ? new string[] { "--undo" } : new string[] { "--undo", id });
                else if (Authorize("Undo", a == null ? "RED" : a.Level, "undo containment"))
                {
                    bool stuck; string result = Actions.Undo(Config.Load(), id, sessionKey, out stuck);
                    Ui.Box(result, "Grudge", MessageBoxButtons.OK, stuck ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                }
            }
            finally { busy = false; }
            Reload(true);
        }

        void DoIgnore(string id)
        {
            AlertRecord a = alerts.FirstOrDefault(x => x.Id == id); if (a == null) return;
            busy = true;
            try
            {
                if (!Session) Ui.RunSelf("--suppress", id);
                else
                {
                    Config now = Config.Load(); Suppression rule; string question;
                    string refusal = Actions.PlanIgnore(now, a, out rule, out question);
                    if (refusal != null) Ui.Box(refusal, "Grudge", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else if (Ui.Box(question, "Grudge - ignore alerts like this", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes && Authorize("Ignore", a.Level, "ignore alerts like this"))
                    {
                        Cursor = Cursors.WaitCursor; string problem;
                        try { problem = Actions.ApplyIgnore(now, a, rule, sessionKey); } finally { Cursor = Cursors.Default; }       // in locked mode this waits a few seconds for the guardian
                        Ui.Box(problem ?? "Alerts like this will be ignored from now on.", "Grudge", MessageBoxButtons.OK, problem == null ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    }
                }
            }
            finally { busy = false; }
            Reload(true);
        }

        // Every few seconds: close an unlocked window nobody is using, keep the title honest about when the passphrase is next asked for, refresh the lists.
        void Tick()
        {
            if (IsDisposed) return;
            if (sessionKey != null && !busy)
            {
                Config now = Config.Load();
                if (now.Locked && now.IdleCloseEnabled && (DateTime.Now - activity.Last).TotalMinutes >= now.IdleCloseMinutes)
                { Log.Write("INFO", "the Grudge window closed itself after " + now.IdleCloseMinutes + " minute(s) without use"); Close(); return; }
                if (now.Locked)
                {
                    DateTime again = authAt.AddMinutes(now.ReauthMinutes);
                    Text = "Grudge - unlocked" + (!now.ReauthEnabled ? "" : again > DateTime.Now ? "; protected actions ask for the passphrase again after " + again.ToString("HH:mm") : "; the next protected action asks for the passphrase")
                        + (now.IdleCloseEnabled ? "; closes after " + now.IdleCloseMinutes + " min without use" : "");
                }
            }
            Reload(false);
        }

        public ConsoleForm(bool insideWatcher) : this(insideWatcher, null) { }

        public ConsoleForm(bool insideWatcher, string key)
        {
            Ui.Theme(this, "Grudge", 1000, 680); MinimumSize = new Size(820, 520);
            Config cfg = Config.Load(); Log.Dir = cfg.DataDir;
            if (key != null && cfg.Locked)
            {
                sessionKey = key; authAt = DateTime.Now; activity = new ActivityFilter(); activity.Owner = this; Application.AddMessageFilter(activity);
                FormClosed += delegate { Application.RemoveMessageFilter(activity); sessionKey = null; };
            }
            detail.Multiline = true; detail.ReadOnly = true; detail.ScrollBars = ScrollBars.Vertical; detail.Dock = DockStyle.Bottom; detail.Height = 170; detail.BackColor = Ui.Panel; detail.ForeColor = Ui.Text; detail.Font = new Font("Consolas", 9.5f); detail.BorderStyle = BorderStyle.None;
            status.Multiline = true; status.ReadOnly = true; status.ScrollBars = ScrollBars.Vertical; status.Dock = DockStyle.Fill; status.BackColor = Ui.Panel; status.ForeColor = Ui.Text; status.Font = new Font("Consolas", 9.5f); status.BorderStyle = BorderStyle.None;
            TabControl tabs = new TabControl(); tabs.Dock = DockStyle.Fill;
            // Triage: what to do now, then each stopped program with a suggestion ("End it" or "Review", never "let it run")
            guide.Dock = DockStyle.Top; guide.Height = 272; guide.Padding = new Padding(12, 8, 12, 4); guide.BackColor = Ui.Dark; guide.ForeColor = Ui.Text; guide.Font = new Font("Segoe UI", 9.75f);
            Panel triagePanel = new Panel(); triagePanel.Dock = DockStyle.Fill; triagePanel.Controls.Add(triage); triagePanel.Controls.Add(guide);
            triage.SelectedIndexChanged += delegate { if (triage.SelectedItems.Count > 0) detail.Text = Convert.ToString(triage.SelectedItems[0].Tag); };
            tabs.TabPages.Add(Page("Triage", triagePanel,
                Ui.Btn("End the selected program", 200, delegate
                {
                    if (triage.SelectedItems.Count == 0) return; ListViewItem it = triage.SelectedItems[0]; string pid = it.Name;
                    if (Ui.Box("End " + it.SubItems[1].Text + " now?\r\n\r\nAnything unsaved in it is lost. Its file is not deleted, so it can still be examined or reported.", "Grudge", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                    Ui.RunSelf("--endprogram", pid); Reload(true);
                }),
                Ui.Btn("Show its file in Explorer", 190, delegate { try { if (triage.SelectedItems.Count > 0) Process.Start("explorer.exe", "/select,\"" + triage.SelectedItems[0].ToolTipText + "\""); } catch { } }),
                Ui.Btn("Turn Defender back on", 180, delegate { Ui.RunSelf("--recoverdefender"); Reload(true); }),
                Ui.Btn("Open Windows Security", 180, delegate { try { Process.Start("windowsdefender:"); } catch { } })));
            tabs.TabPages.Add(Page("Needs attention", open,
                Ui.Btn("Mark as dealt with", 150, delegate { string id = Selected(open); if (id != null) DoResolve(id); }),
                Ui.Btn("Undo what Grudge did for this alert", 270, delegate { string id = Selected(open); if (id != null) DoUndo(id); }),
                Ui.Btn("Ignore alerts like this...", 190, delegate { string id = Selected(open); if (id != null) DoIgnore(id); }),
                Ui.Btn("Open evidence folder", 160, delegate { try { Process.Start(Path.Combine(Log.Dir, "evidence")); } catch { } })));
            history.MultiSelect = true;
            tabs.TabPages.Add(Page("History", history, Ui.Btn("Prepare incident report from the selected alerts...", 340, delegate { SaveReport(); }),
                // A closed alert can be brought back: to undo something that was left in force, to look again, or to ignore alerts like it.
                Ui.Btn("Move back to Needs attention", 220, delegate
                {
                    List<string> ids = history.SelectedItems.Cast<ListViewItem>().Select(i => (string)i.Tag).ToList();
                    if (ids.Count == 0) { Ui.Box("Select an alert in the list first.", "Grudge"); return; }
                    Ui.RunSelf(new string[] { "--reopen" }.Concat(ids.Take(40)).ToArray());      // one request (one Windows permission prompt) for all of them
                    Reload(true);
                })));
            Button endLockdown = Ui.Btn("END LOCKDOWN AND RECONNECT...", 270, delegate { Ui.RunSelf("--endlockdown"); Reload(true); });
            endLockdown.BackColor = Ui.Amber; endLockdown.ForeColor = Color.Black;
            tabs.TabPages.Add(Page("Contained now", contained,
                endLockdown,
                Ui.Btn("Undo the selected alert's actions", 250, delegate { string id = contained.SelectedItems.Count > 0 ? contained.SelectedItems[0].SubItems[3].Text : null; if (!string.IsNullOrEmpty(id)) DoUndo(id); }),
                Ui.Btn("Undo everything", 140, delegate { DoUndo(null); })));
            tabs.TabPages.Add(Page("Ignored alerts", ignoredList,
                Ui.Btn("Stop ignoring the selected one", 230, delegate { string id = Selected(ignoredList); if (id != null) { Ui.RunSelf("--unsuppress", id); Reload(true); } })));
            tabs.TabPages.Add(Page("Status and log", status,
                Ui.Btn("Settings and setup...", 160, delegate { Ui.RunSelf("--setup"); Reload(true); }),
                Ui.Btn("Rotate decoys now", 150, delegate { Ui.RunSelf("--rotate"); Reload(true); }),
                Ui.Btn("Run the drill", 120, delegate { Ui.RunSelf("--drill"); Reload(true); }),
                Ui.Btn("Open log folder", 130, delegate { try { Process.Start(Log.Dir); } catch { } })));
            Panel head = Ui.Header("Grudge", "Alerts, what is contained, and status. It never forgets.", Ui.Red);
            Button isolate = Ui.Btn("ISOLATE THIS PC", 210, delegate { if (Ui.RunSelf("--isolate") == 0) Reload(true); });
            isolate.BackColor = Ui.Red; isolate.ForeColor = Color.White; isolate.Font = new Font("Segoe UI", 12, FontStyle.Bold); isolate.Height = 52;
            isolate.Location = new Point(ClientSize.Width - 230, 18); isolate.Anchor = AnchorStyles.Top | AnchorStyles.Right; head.Controls.Add(isolate);
            Controls.Add(tabs); Controls.Add(detail); Controls.Add(head);
            open.SelectedIndexChanged += delegate { Show(Selected(open)); };
            history.SelectedIndexChanged += delegate { Show(Selected(history)); };
            System.Windows.Forms.Timer t = new System.Windows.Forms.Timer(); t.Interval = 4000; t.Tick += delegate { Tick(); }; t.Start();
            FormClosed += delegate { t.Stop(); t.Dispose(); };
            Reload(true);
        }

        // Writes the selected alerts (Ctrl+click or Shift+click to pick several) to a Markdown file you can attach to a report.
        void SaveReport()
        {
            List<AlertRecord> picked = history.SelectedItems.Cast<ListViewItem>().Select(i => alerts.FirstOrDefault(a => a.Id == (string)i.Tag)).Where(a => a != null).OrderBy(a => a.Time).ToList();
            if (picked.Count == 0) { Ui.Box("Select one or more alerts in the list first (Ctrl+click for several).", "Grudge"); return; }
            HashSet<string> addresses = new HashSet<string>();
            foreach (AlertRecord a in picked) foreach (string line in a.Lines ?? new List<string>())
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(line, @"-> (\[[0-9a-fA-F:]+\]|\d{1,3}(?:\.\d{1,3}){3}):(\d+)"))
                    if (Sys.IsPublicRemote("ESTABLISHED x " + m.Value)) addresses.Add(m.Groups[1].Value + " port " + m.Groups[2].Value);
            List<string> md = new List<string>();
            md.Add("# Incident report"); md.Add("");
            md.Add("**Prepared:** " + DateTime.Now.ToString("d MMMM yyyy HH:mm")); md.Add("**Reported by:** [your name], [phone], [email]"); md.Add("**Device:** Windows PC named " + Environment.MachineName);
            md.Add("**Source:** alerts recorded by the Grudge watchdog on this PC. Times are local to the PC."); md.Add("");
            md.Add("## Summary"); md.Add(""); md.Add("[One or two sentences in your own words: what happened and what you want done.]"); md.Add("");
            md.Add("## Alerts"); md.Add(""); md.Add("| Time | Level | Type | What happened |"); md.Add("|---|---|---|---|");
            foreach (AlertRecord a in picked) md.Add("| " + a.Time + " | " + a.Level + " | " + a.Kind + " | " + (a.Summary ?? "").Replace("|", "/") + " |");
            md.Add(""); md.Add("## Internet addresses the flagged programs were connected to"); md.Add("");
            if (addresses.Count == 0) md.Add("None recorded. (Windows does not record an address for a file being opened; addresses appear only when the flagged program had a connection open.)");
            else foreach (string ad in addresses.OrderBy(x => x)) md.Add("- " + ad);
            md.Add(""); md.Add("## Detail"); md.Add("");
            foreach (AlertRecord a in picked) { md.Add("### " + a.Time + "  " + a.Kind); md.Add(""); md.Add("```"); md.AddRange(a.Lines ?? new List<string>()); md.Add("```"); md.Add(""); }
            md.Add("## Evidence held"); md.Add(""); md.Add("- Grudge log and alert history: `" + Log.Dir + "`"); md.Add("- One evidence file per red flag (program path, SHA-256, signer, parent, connections): `" + Path.Combine(Log.Dir, "evidence") + "`");
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Filter = "Markdown (*.md)|*.md"; d.FileName = "Incident-Report-" + DateTime.Now.ToString("yyyy-MM-dd") + ".md"; d.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (d.ShowDialog(this) != DialogResult.OK) return;
                File.WriteAllLines(d.FileName, md.ToArray(), new System.Text.UTF8Encoding(false));
                try { Process.Start("notepad.exe", "\"" + d.FileName + "\""); } catch { }
            }
        }

        bool Confirm() { return Ui.Box("Reverse what Grudge did? Only do this if you are sure the alert was a false alarm.", "Grudge", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes; }
        static string Selected(ListView l) { return l.SelectedItems.Count > 0 ? (string)l.SelectedItems[0].Tag : null; }
        void Show(string id) { AlertRecord a = alerts.FirstOrDefault(x => x.Id == id); if (a != null) detail.Text = a.Time + "  " + a.Level + "  " + a.Kind + "  [" + a.Status + "]\r\n\r\n" + string.Join("\r\n", (a.Lines ?? new List<string>()).ToArray()); }

        void Reload(bool force)
        {
            Config cfg = Config.Load(); Log.Dir = cfg.DataDir;
            string stamp = "";
            foreach (string f in new string[] { "alerts.jsonl", "actions.jsonl", "heartbeat.txt", "grudge-log.txt" }) { try { stamp += File.GetLastWriteTime(Path.Combine(Log.Dir, f)).Ticks + "|"; } catch { } }
            if (!force && stamp == lastStamp) return;
            lastStamp = stamp;
            alerts = AlertStore.Load();
            string keepOpen = Selected(open), keepHist = Selected(history);
            open.BeginUpdate(); open.Items.Clear();
            foreach (AlertRecord a in alerts.Where(x => x.Status == "open").OrderByDescending(x => x.Severity).ThenByDescending(x => x.Time))
            {
                ListViewItem it = new ListViewItem(new string[] { a.Severity >= 3 ? "CRITICAL" : a.Severity == 2 ? "RED" : "AMBER", a.Time, a.Kind, a.Summary }); it.Tag = a.Id;
                it.ForeColor = a.Severity >= 2 ? Color.FromArgb(255, 110, 110) : Ui.Amber; if (a.Id == keepOpen) it.Selected = true; open.Items.Add(it);
            }
            open.EndUpdate();
            history.BeginUpdate(); history.Items.Clear();
            foreach (AlertRecord a in alerts.OrderByDescending(x => x.Time).Take(500))
            { ListViewItem it = new ListViewItem(new string[] { a.Time, a.Level, a.Kind, a.Status, a.Summary }); it.Tag = a.Id; if (a.Id == keepHist) it.Selected = true; history.Items.Add(it); }
            history.EndUpdate();
            List<Dictionary<string, object>> pending = new Engine(cfg, new NullSink()).PendingEntries();
            // ---- triage ----
            string keepTriage = triage.SelectedItems.Count > 0 ? triage.SelectedItems[0].Name : null;
            triage.BeginUpdate(); triage.Items.Clear(); int toEnd = 0, toReview = 0;
            foreach (Dictionary<string, object> e in pending.Where(x => Convert.ToString(x["Type"]) == "suspend"))
            {
                int id = Convert.ToInt32(e["ProcId"]); string path = Convert.ToString(e.ContainsKey("Path") ? e["Path"] : ""), started = Convert.ToString(e.ContainsKey("Started") ? e["Started"] : "");
                AlertRecord why = e.ContainsKey("Alert") ? alerts.FirstOrDefault(a => a.Id == Convert.ToString(e["Alert"])) : null; string kind = why == null ? "" : why.Kind;
                ProcRow live = Sys.Processes("ProcessId=" + id).FirstOrDefault(); bool alive = live != null && (started == "" || live.Started.ToString("yyyy-MM-dd HH:mm:ss") == started);
                string advice; string verdict = Triage.Suggest(path, kind, alive, cfg, out advice); SigInfo sig = Sys.Sig(path);
                if (verdict == "End it") toEnd++; else if (verdict == "Review") toReview++;
                ListViewItem it = new ListViewItem(new string[] { verdict.ToUpperInvariant(), Path.GetFileName(path) + " (" + id + ")", sig.Status == "Valid" ? sig.Signer : sig.Status == "Windows catalog" ? "Windows" : "NOT SIGNED", kind == "" ? "lockdown" : kind, started, path });
                it.Name = id.ToString(); it.ToolTipText = path; it.ForeColor = verdict == "End it" ? Color.FromArgb(255, 110, 110) : verdict == "Review" ? Ui.Amber : Color.Gray;
                it.Tag = advice + (why == null ? "" : "\r\n\r\n--- the alert that stopped it ---\r\n" + string.Join("\r\n", (why.Lines ?? new List<string>()).ToArray()));
                if (it.Name == keepTriage) it.Selected = true; triage.Items.Add(it);
            }
            triage.EndUpdate();
            bool lockdown = false; int defender = -1;
            try { lockdown = File.ReadAllText(Path.Combine(Log.Dir, "heartbeat.txt")).Contains("lockdown-until="); } catch { }
            try { using (System.Management.ManagementObjectSearcher q = new System.Management.ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT RealTimeProtectionEnabled FROM MSFT_MpComputerStatus")) foreach (System.Management.ManagementObject o in q.Get()) defender = Convert.ToBoolean(o["RealTimeProtectionEnabled"]) ? 1 : 0; } catch { }
            string restoreNote = ""; try { restoreNote = File.ReadAllText(Path.Combine(Log.Dir, "restore-status.txt")).Trim(); } catch { }
            List<string> risks = Triage.RestartRisks();
            bool cut = pending.Any(x => { string t = Convert.ToString(x["Type"]); return t == "adapter" || t == "fwpolicy"; });
            int openRed = alerts.Count(a => a.Status == "open" && a.Level == "RED");
            if (pending.Count == 0 && openRed == 0) guide.Text = "Nothing is contained and no red flags are open.\r\n\r\nIf Grudge ever stops something, this page lists each item with a suggestion, and the steps to take first.";
            else guide.Text = (lockdown ? "LOCKDOWN IS ON.  " : "") + "WHAT TO DO NOW  (Grudge works without the internet, so you can do all of this offline)\r\n"
                + "1.  " + (cut ? "Grudge has switched this PC's network off. Make sure: " : "This PC may still be online. ") + "unplug the network cable, or switch your router off.\r\n"
                + "2.  Do not type passwords on this PC. From your phone on mobile data, change your email password first, then banking.\r\n"
                + "3.  " + (defender == 0 ? "MICROSOFT DEFENDER IS SWITCHED OFF. Grudge tried to turn it back on at lockdown and it is still off: press \"Turn Defender back on\" below, or do it by hand in Windows Security." : defender == 1 ? "Microsoft Defender's real-time protection is on." : "Check that Microsoft Defender is on: press \"Open Windows Security\" below.") + "\r\n"
                + "4.  DO NOT RESTART YET. A restart is when anything that set itself to start with Windows runs again, and the programs frozen below would come back unfrozen. Finish this list first. If you must stop everything now, shut down and leave the PC off: off is safe, starting up again is the risk."
                + (risks.Count > 0 ? "  At the next restart: " + string.Join("  ", risks.ToArray()) : "") + "\r\n"
                + "5.  Restore points: " + (restoreNote == "" ? "not checked yet." : restoreNote) + "\r\n"
                + "6.  Go through the list below, one row at a time: " + toEnd + " to end, " + toReview + " to review. Select a row to read why. Grudge never suggests letting one run again; that is your decision, with Undo.\r\n"
                + "7.  Then read the " + openRed + " open red flag(s) under \"Needs attention\". If any of it was real, plan to reset Windows; the saved snapshot in the evidence folder shows what was running.";
            contained.BeginUpdate(); contained.Items.Clear();
            foreach (Dictionary<string, object> e in pending)
            {
                string type = Convert.ToString(e["Type"]);
                string what = type == "suspend" ? "Suspended program" : type == "firewall" ? "Firewall block" : type == "service" ? "Service disabled" : type == "runkey" ? "Startup entry removed" : type == "task" ? "Task disabled" : type == "adapter" ? "Network adapter off" : type == "btservice" ? "Bluetooth off" : type == "volume" ? "Drive ejected" : type;
                string info = string.Join("  ", e.Where(k => k.Key != "Type" && k.Key != "Time" && k.Key != "Alert").Select(k => k.Key + "=" + k.Value).ToArray());
                string time = Convert.ToString(e.ContainsKey("Time") ? e["Time"] : ""); if (time.Length >= 19) time = time.Substring(0, 19).Replace('T', ' ');
                contained.Items.Add(new ListViewItem(new string[] { time, what, info, e.ContainsKey("Alert") ? Convert.ToString(e["Alert"]) : "" }));
            }
            contained.EndUpdate();
            string keepIgnored = Selected(ignoredList);
            ignoredList.BeginUpdate(); ignoredList.Items.Clear();
            foreach (Suppression sp in Suppress.Active(cfg))
            {
                ListViewItem it = new ListViewItem(new string[] { sp.Added ?? "", sp.Level ?? "", sp.Kind ?? "", sp.Summary ?? "", string.IsNullOrEmpty(sp.Program) ? "(no program named)" : sp.Program, sp.Signer ?? "" }); it.Tag = sp.Id;
                if (sp.Id == keepIgnored) it.Selected = true; ignoredList.Items.Add(it);
            }
            ignoredList.EndUpdate();
            string hb = ""; double age = -1;
            try { string hf = Path.Combine(Log.Dir, "heartbeat.txt"); hb = File.ReadAllText(hf).Trim(); age = (DateTime.Now - File.GetLastWriteTime(hf)).TotalSeconds; } catch { }
            List<string> s = new List<string>();
            s.Add("Mode:            " + (cfg.Enforce ? "ENFORCE (armed)" : "Log only (alerts, no action)") + (cfg.Locked ? "   LOCKED with a passphrase" : ""));
            s.Add("Watcher:         " + (age < 0 ? "has not run yet" : age > 180 ? "NOT RUNNING (last check-in " + (int)(age / 60) + " min ago)" : "running") + "   " + hb);
            s.Add("Kill switch:     " + (cfg.KillSwitchEnabled ? "on - network " + (cfg.KillNetwork ? "yes" : "no") + ", Bluetooth " + (cfg.KillBluetooth ? "yes" : "no") + "; fires on " + cfg.KillSwitchRedFlagsNeeded + " different red flags in " + cfg.KillSwitchWindowMinutes + " min, or vengeance " + cfg.VengeanceThreshold : "off"));
            s.Add("Decoys:          " + Canary.Files(cfg).Count + " files, " + Canary.Folders(cfg).Count + " folder(s)" + (cfg.RotateDays > 0 ? "; rotated every " + cfg.RotateDays + " day(s)" : "; rotation off") + "; eject USB on copy: " + (cfg.EjectUsbOnDecoyCopy ? "yes" : "no"));
            s.Add("Watched logs:    " + (cfg.WatchLogs.Count == 0 ? "none" : string.Join("; ", cfg.WatchLogs.Select(w => w.Path).ToArray())));
            s.Add("Guardian:        " + (cfg.DemonKing ? (Guardian.ServiceExists() ? "installed as \"" + Guardian.DisplayName(cfg) + "\" (service " + string.Join(", ", Guardian.GrudgeServiceNames().ToArray()) + ")" : "MISSING") : "not used (locked mode is off)"));
            s.Add("Log folder:      " + Log.Dir); s.Add(""); s.Add("---- last 40 log lines ----");
            s.AddRange(Log.Tail(40));
            status.Text = string.Join("\r\n", s.ToArray());
        }
    }

    // ------------------------------------------------------------------ the watcher: tray icon plus the engine on its own thread
    public class TrayContext : ApplicationContext, IAlertSink
    {
        readonly NotifyIcon tray = new NotifyIcon(); readonly Control marshal = new Control(); readonly BlockingCollection<Action> queue = new BlockingCollection<Action>();
        System.Management.ManagementEventWatcher procWatch; EventLogWatcher mcpAudit, defender;
        Engine engine; Mutex mutex; EventLogWatcher security, system; System.Threading.Timer timer; int pollQueued; Config cfg;

        public TrayContext(Config c)
        {
            cfg = c; bool mine;
            mutex = new Mutex(true, "Global\\GrudgeWatchdog", out mine);
            if (!mine) { System.Windows.Forms.Timer quit = new System.Windows.Forms.Timer(); quit.Interval = 10; quit.Tick += delegate { quit.Stop(); ExitThread(); }; quit.Start(); return; }   // another copy is already watching
            IntPtr h = marshal.Handle;      // creates the control on this (UI) thread so other threads can call into it
            tray.Icon = Ui.AppIcon(); tray.Visible = true; tray.Text = "Grudge";
            ContextMenuStrip m = new ContextMenuStrip();
            ToolStripItem iso = m.Items.Add("ISOLATE THIS PC NOW...", null, delegate { Ui.RunSelfThen(marshal, null, "--isolate"); }); iso.ForeColor = Ui.Red; iso.Font = new Font(iso.Font, FontStyle.Bold);
            // Always on the tray menu, because the Start menu and the alert window may themselves be frozen when it is needed.
            m.Items.Add("End lockdown and reconnect...", null, delegate { Ui.RunSelfThen(marshal, null, "--endlockdown"); });
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("Open Grudge", null, delegate { ConsoleForm.Open(); });
            m.Items.Add("Settings and setup...", null, delegate { Ui.RunSelfThen(marshal, null, "--setup"); });
            ToolStripMenuItem sleep = new ToolStripMenuItem("Sleep (watch, but do not act)");
            foreach (int choice in new int[] { 5, 15 })
            {
                int mins = choice;
                sleep.DropDownItems.Add("For " + mins + " minutes", null, delegate
                {
                    Config now = Config.Load();
                    if (engine.LockdownActive) { engine.Sleep(mins); Ui.Box("Grudge cannot sleep while a lockdown is in progress.\r\n\r\nIf the alerts were false alarms, right-click the Grudge icon and choose \"End lockdown and reconnect\".", "Grudge", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
                    if (now.Locked) { if (Ui.AskPass(now, "Enter the Grudge passphrase to put Grudge to sleep for " + mins + " minutes.") == null) return; }
                    else if (Ui.Box("Put Grudge to sleep for " + mins + " minutes?\r\n\r\nIt will still watch and show alerts, but it will not suspend programs or cut the network until it wakes.", "Grudge", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                    engine.Sleep(mins);
                });
            }
            sleep.DropDownItems.Add("Wake now", null, delegate { engine.Wake(); });
            m.Items.Add(sleep);
            ToolStripMenuItem mute = new ToolStripMenuItem("Mute alert sounds"); mute.CheckOnClick = true;
            try { mute.Checked = File.Exists(MuteFile); } catch { }
            mute.CheckedChanged += delegate { try { if (mute.Checked) File.WriteAllText(MuteFile, DateTime.Now.ToString("o")); else File.Delete(MuteFile); } catch { } };
            m.Items.Add(mute);
            m.Items.Add("Exit", null, delegate
            {
                Config now = Config.Load();
                // During a lockdown, Grudge will not close while red flags are still open: deal with them (or undo them) first.
                int openRed = 0; try { openRed = AlertStore.Load().Count(a => a.Status == "open" && a.Level == "RED"); } catch { }
                if (engine.LockdownActive && openRed > 0)
                {
                    Log.Write("WARN", "an attempt to close Grudge from the tray was refused: lockdown is active with " + openRed + " red flag(s) open");
                    Ui.Box("Grudge cannot be closed right now.\r\n\r\nA lockdown is in progress and " + openRed + " red flag(s) have not been dealt with. Open Grudge, look at \"Needs attention\", and deal with or undo each one first.", "Grudge", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                if (now.Locked) { if (Ui.AskPass(now, "Enter the Grudge passphrase to stop the watcher.") == null) return; }
                else if (Ui.Box("Stop watching? Grudge starts again at next sign-in (or within a few minutes).", "Grudge", MessageBoxButtons.YesNo) != DialogResult.Yes) return;
                Shutdown(true);
            });
            tray.ContextMenuStrip = m; tray.DoubleClick += delegate { ConsoleForm.Open(); };
            Microsoft.Win32.SystemEvents.SessionEnding += delegate { MarkCleanExit(); };
            engine = new Engine(cfg, this); engine.Post = Enqueue; engine.TamperCheck = Guardian.WatcherSideCheck;
            Thread worker = new Thread(Work); worker.IsBackground = true; worker.Start();
        }

        void Enqueue(Action a) { try { queue.Add(a); } catch { } }
        void MarkCleanExit() { try { File.WriteAllText(Guardian.CleanExitFile(engine.Cfg.DataDir), DateTime.Now.ToString("o")); } catch { } }
        void Shutdown(bool clean)
        {
            if (clean) MarkCleanExit();
            Log.Write("STOP", "watcher stopped from the tray menu");
            tray.Visible = false; try { mutex.ReleaseMutex(); } catch { } ExitThread();
        }

        void Work()
        {
            try
            {
                engine.Start();
                try { security = new EventLogWatcher(new EventLogQuery("Security", PathType.LogName, "*[System[(EventID=4663)]]")); security.EventRecordWritten += OnSecurity; security.Enabled = true; }
                catch (Exception ex) { Log.Write("WARN", "cannot watch the Security log, so decoy alerts are off (needs administrator rights): " + ex.Message); }
                try { system = new EventLogWatcher(new EventLogQuery("System", PathType.LogName, "*[System[(EventID=7045)]]")); system.EventRecordWritten += OnSystem; system.Enabled = true; } catch { }
                if (engine.Cfg.DownloadWatch) { try { engine.StartDownloadWatch(); } catch (Exception ex) { Log.Write("WARN", "download check could not start: " + ex.Message); } }
                try
                {
                    // Defender records every settings change as event 5007; react to a new exclusion within seconds
                    defender = new EventLogWatcher(new EventLogQuery("Microsoft-Windows-Windows Defender/Operational", PathType.LogName, "*[System[(EventID=5007)]]"));
                    defender.EventRecordWritten += delegate(object s, EventRecordWrittenEventArgs e) { Enqueue(delegate { engine.CheckDefenderNow(); }); };
                    defender.Enabled = true;
                }
                catch (Exception ex) { Log.Write("WARN", "cannot follow Defender's settings changes (they are still checked every minute or two): " + ex.Message); }
                engine.StartSelfWatch();
                Auto.StartServer(engine);      // the AI add-on's experimental auto mode; every request is refused unless the settings say McpMode = Auto
                try
                {
                    // the AI add-on's audit trail: each call it records is read here as it is written
                    mcpAudit = new EventLogWatcher(new EventLogQuery("Application", PathType.LogName, "*[System[Provider[@Name='Grudge'] and (EventID=2001)]]"));
                    mcpAudit.EventRecordWritten += delegate(object s, EventRecordWrittenEventArgs e)
                    {
                        if (e.EventRecord == null) return;
                        try
                        {
                            string body = Convert.ToString(e.EventRecord.Properties[0].Value); DateTime when = e.EventRecord.TimeCreated ?? DateTime.Now;
                            Dictionary<string, string> f = new Dictionary<string, string>();
                            foreach (string line in body.Split('\n')) { int eq = line.IndexOf('='); if (eq > 0) f[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Trim(); }
                            string tool, outcome, client, a; f.TryGetValue("tool", out tool); f.TryGetValue("outcome", out outcome); f.TryGetValue("client", out client); f.TryGetValue("args", out a);
                            if (!string.IsNullOrEmpty(tool)) Enqueue(delegate { engine.OnMcpCall(tool, outcome ?? "", client ?? "", a ?? "", when); });
                        }
                        catch { }
                    };
                    mcpAudit.Enabled = true;
                }
                catch (Exception ex) { Log.Write("WARN", "cannot follow the AI add-on's audit trail: " + ex.Message); }
                if (engine.Cfg.RunWatch) Log.Write("INFO", "program-start check is on (unsigned programs started from AppData, Temp, Public, Downloads, Desktop; new = " + engine.Cfg.RunNewMinutes + " min; suspend = " + engine.Cfg.RunEnforce + ")");
                if (engine.Cfg.ShellWatch || engine.Cfg.DownloadWatch || engine.Cfg.RunWatch || engine.Cfg.LockdownEnabled || engine.Cfg.AgentWatch)
                {
                    try
                    {
                        // Windows tells us about each new program within about a second of it starting.
                        procWatch = new System.Management.ManagementEventWatcher(new System.Management.WqlEventQuery("__InstanceCreationEvent", TimeSpan.FromSeconds(1), "TargetInstance ISA 'Win32_Process'"));
                        procWatch.EventArrived += delegate(object s, System.Management.EventArrivedEventArgs e)
                        {
                            try
                            {
                                System.Management.ManagementBaseObject ti = (System.Management.ManagementBaseObject)e.NewEvent["TargetInstance"];
                                int id = Convert.ToInt32(ti["ProcessId"]);
                                if (!Engine.IsShell(Convert.ToString(ti["Name"])))
                                {
                                    string exePath = Convert.ToString(ti["ExecutablePath"]);      // not a shell: only of interest if it runs from a watched download folder
                                    if ((engine.Cfg.DownloadWatch && engine.InDownloadDir(exePath)) || ((engine.Cfg.RunWatch || engine.LockdownActive) && Engine.IsRiskyPath(exePath))) Enqueue(delegate { ProcRow r = Sys.Processes("ProcessId=" + id).FirstOrDefault(); if (r != null) engine.OnExeStart(r); });
                                    return;
                                }
                                if (!engine.Cfg.ShellWatch && !engine.Cfg.AgentWatch && !engine.LockdownActive) return;
                                Enqueue(delegate { List<ProcRow> all = Sys.Processes(null); ProcRow row = all.FirstOrDefault(x => x.Id == id); if (row != null) engine.OnProcessStart(row, all); });
                            }
                            catch { }
                        };
                        procWatch.Start();
                        if (engine.Cfg.ShellWatch) Log.Write("INFO", "command-shell watch is on (burst threshold " + engine.Cfg.ShellBurstThreshold + " in " + engine.Cfg.ShellBurstWindowSeconds + " s)");
                    }
                    catch (Exception ex) { Log.Write("WARN", "cannot watch program starts, so the command-shell watch is off: " + ex.Message); }
                }
                timer = new System.Threading.Timer(delegate
                {
                    if (Interlocked.CompareExchange(ref pollQueued, 1, 0) != 0) return;
                    Enqueue(delegate { try { engine.Poll(); UpdateTip(); } finally { pollQueued = 0; } });
                }, null, 500, Math.Max(5, engine.Cfg.IntervalSeconds) * 1000);
            }
            catch (Exception ex) { Log.Write("ERROR", "watcher could not start: " + ex.Message); }
            foreach (Action a in queue.GetConsumingEnumerable()) { try { a(); } catch (Exception ex) { Log.Write("WARN", "check failed: " + ex.Message); } }
        }

        void UpdateTip()
        {
            string tip = "Grudge - " + (Config.Sleeping ? "SLEEPING until " + Config.SleepUntil.ToString("HH:mm") : engine.Cfg.Enforce ? "armed" : "log only") + (engine.Cfg.Locked ? ", locked" : "") + " - vengeance " + engine.Vengeance;
            try { marshal.BeginInvoke((Action)delegate { tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip; }); } catch { }
        }

        void OnSecurity(object sender, EventRecordWrittenEventArgs e)
        {
            if (e.EventRecord == null) return;
            try
            {
                string xml = e.EventRecord.ToXml(); DateTime when = e.EventRecord.TimeCreated ?? DateTime.Now;
                Enqueue(delegate
                {
                    XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
                    Dictionary<string, string> d = new Dictionary<string, string>();
                    foreach (XElement x in XDocument.Parse(xml).Descendants(ns + "Data")) { XAttribute n = x.Attribute("Name"); if (n != null) d[n.Value] = x.Value; }
                    string obj, pidText, proc, user; int id = 0;
                    d.TryGetValue("ObjectName", out obj); d.TryGetValue("ProcessId", out pidText); d.TryGetValue("ProcessName", out proc); d.TryGetValue("SubjectUserName", out user);
                    try { id = Convert.ToInt32((pidText ?? "0").Replace("0x", ""), 16); } catch { }
                    if (!string.IsNullOrEmpty(obj)) engine.OnCanaryEvent(obj, id, proc ?? "", user ?? "", when);
                });
            }
            catch { }
        }

        void OnSystem(object sender, EventRecordWrittenEventArgs e)
        {
            if (e.EventRecord == null) return;
            try { string name = Convert.ToString(e.EventRecord.Properties[0].Value), path = Convert.ToString(e.EventRecord.Properties[1].Value); Enqueue(delegate { engine.OnNewService(name, path); }); } catch { }
        }

        string MuteFile { get { return Path.Combine(cfg.DataDir, "mute.flag"); } }

        [System.Runtime.InteropServices.DllImport("winmm.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int mciSendString(string command, System.Text.StringBuilder ret, int retLen, IntPtr hwnd);
        System.Windows.Forms.Timer mediaStop; static bool mediaWarned;
        // Returns false when Windows cannot play the file (for example an .ogg on a PC with no Ogg decoder), so the caller can use the ordinary sound.
        // Playback is cut off after 20 seconds: an alert sound, not a song.
        bool PlayMedia(string file)
        {
            try
            {
                mciSendString("close grudgesnd", null, 0, IntPtr.Zero);
                int rc = mciSendString("open \"" + file + "\" type mpegvideo alias grudgesnd", null, 0, IntPtr.Zero);
                if (rc == 0) { rc = mciSendString("play grudgesnd", null, 0, IntPtr.Zero); if (rc != 0) mciSendString("close grudgesnd", null, 0, IntPtr.Zero); }
                if (rc != 0) { if (!mediaWarned) { mediaWarned = true; Log.Write("WARN", "Windows could not play the alert sound " + file + " (code " + rc + "); using the ordinary Windows sound. MP3 and WAV always work; OGG needs a decoder installed."); } return false; }
                if (mediaStop == null) { mediaStop = new System.Windows.Forms.Timer(); mediaStop.Interval = 20000; mediaStop.Tick += delegate { mediaStop.Stop(); mciSendString("close grudgesnd", null, 0, IntPtr.Zero); }; }
                mediaStop.Stop(); mediaStop.Start();
                return true;
            }
            catch { return false; }
        }

        // Plays the owner's sound file (.wav, .mp3 or .ogg) if one is set and exists; otherwise the ordinary Windows sound. Never lets a bad path break an alert.
        void PlaySound(string level)
        {
            try
            {
                Config c = engine.Cfg; if (c == null || !c.SoundOn || File.Exists(MuteFile)) return;
                string file = level == "RED" ? c.SoundRed : c.SoundAmber;
                if (!string.IsNullOrEmpty(file) && file.EndsWith(".wav", StringComparison.OrdinalIgnoreCase) && File.Exists(file)) { new System.Media.SoundPlayer(file).Play(); return; }
                if (!string.IsNullOrEmpty(file) && (file.EndsWith(".mp3", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".ogg", StringComparison.OrdinalIgnoreCase)) && File.Exists(file))
                {
                    // MP3 and OGG go through Windows' own media player parts, on the UI thread (the player belongs to the thread that opened it).
                    string f = file, lv = level;
                    marshal.BeginInvoke((Action)delegate { if (!PlayMedia(f)) { if (lv == "RED") System.Media.SystemSounds.Hand.Play(); else System.Media.SystemSounds.Exclamation.Play(); } });
                    return;
                }
                if (level == "RED") System.Media.SystemSounds.Hand.Play(); else System.Media.SystemSounds.Exclamation.Play();
            }
            catch { }
        }

        public void Amber(string kind, string text)
        {
            PlaySound("AMBER");
            try { marshal.BeginInvoke((Action)delegate { tray.ShowBalloonTip(15000, "Grudge: " + kind, text.Length > 240 ? text.Substring(0, 240) : text, ToolTipIcon.Warning); }); } catch { }
        }

        public void Red(string title, List<string> lines, bool enforce, bool networkCut)
        {
            PlaySound("RED");
            AlertRecord last = AlertStore.Load().LastOrDefault(); string id = last == null ? null : last.Id;
            try
            {
                marshal.BeginInvoke((Action)delegate
                {
                    tray.ShowBalloonTip(15000, "Grudge - " + title, lines.Count > 0 ? lines[0] : "", ToolTipIcon.Error);
                    new AlertForm(title, lines, enforce, networkCut, id, 0).Show();
                });
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------ setup wizard (run it again any time to change settings)
    public class WizardForm : Form
    {
        readonly Config cfg = Config.Load(); readonly string unlockKey; readonly bool wasInstalled = File.Exists(Paths.ConfigFile);
        readonly ListBox lbDlFolders = new ListBox(); readonly TextBox tbDlExcept = new TextBox();
        readonly CheckBox cbRun = new CheckBox(), cbRunEnforce = new CheckBox(); readonly NumericUpDown numRunNew = new NumericUpDown();
        readonly CheckBox cbRestore = new CheckBox(), cbKey1 = new CheckBox(), cbKey2 = new CheckBox(), cbScrub = new CheckBox(); readonly TextBox tbNKey = new TextBox();
        readonly ComboBox cbNProtect = new ComboBox(); readonly Label lbNKey = new Label(), lbNCert = new Label(); readonly CheckBox cbNNotice = new CheckBox();
        readonly CheckBox cbEventLog = new CheckBox(), cbNDetails = new CheckBox(); readonly ListBox lbNotify = new ListBox(); readonly ComboBox cbNType = new ComboBox(), cbNWhen = new ComboBox(); readonly TextBox tbNUrl = new TextBox();
        readonly List<NotifyTarget> notifyTargets = new List<NotifyTarget>();
        readonly CheckBox cbAgent = new CheckBox(); readonly NumericUpDown numCleanup = new NumericUpDown(), numDismiss = new NumericUpDown();
        readonly CheckBox cbLang = new CheckBox(), cbLockdown = new CheckBox(); readonly NumericUpDown numLockdown = new NumericUpDown();
        readonly CheckBox cbSound = new CheckBox(), cbUpload = new CheckBox(); readonly TextBox tbSoundRed = new TextBox(), tbSoundAmber = new TextBox(), tbLangs = new TextBox();
        readonly NumericUpDown numUpWin = new NumericUpDown(), numUpAmber = new NumericUpDown(), numUpRed = new NumericUpDown();
        readonly FlowLayoutPanel tabBar = new FlowLayoutPanel(); bool installing;
        static readonly string[] TabNames = { "1 Strictness", "2 Decoys", "3 Logs", "4 Programs", "5 Notifications", "6 Extras", "7 Locked" };
        const int LockedPage = 6, InstallPage = 7;
        readonly Panel[] pages = new Panel[8]; int page; readonly Button back, next; readonly Label stepLabel = new Label();
        readonly CheckBox cbReauth = new CheckBox(), cbIdle = new CheckBox(), cbRedResolve = new CheckBox(), cbRedUndo = new CheckBox(), cbRedIgnore = new CheckBox(), cbAmberResolve = new CheckBox(), cbAmberUndo = new CheckBox(), cbAmberIgnore = new CheckBox();
        readonly NumericUpDown numReauth = new NumericUpDown(), numIdle = new NumericUpDown(); readonly Panel lockedPanel = new Panel(); readonly Label lockedHint = new Label();
        readonly CheckBox cbDataGuard = new CheckBox(), cbNotifyOn = new CheckBox();
        readonly RadioButton rbLog = new RadioButton(), rbEnforce = new RadioButton();
        readonly CheckBox cbKill = new CheckBox(), cbNet = new CheckBox(), cbBt = new CheckBox(), cbUsb = new CheckBox(), cbDemon = new CheckBox(), cbFolder = new CheckBox(), cbRemoteWatch = new CheckBox(), cbTests = new CheckBox();
        readonly NumericUpDown numFlags = new NumericUpDown(), numWindow = new NumericUpDown(), numVengeance = new NumericUpDown(), numRotate = new NumericUpDown(), numShutdown = new NumericUpDown();
        readonly CheckBox cbLock = new CheckBox(), cbDefender = new CheckBox(), cbRotate = new CheckBox(); readonly ComboBox cbMcp = new ComboBox();
        readonly TextBox tbGName = new TextBox(), tbGDesc = new TextBox();
        readonly CheckBox cbShell = new CheckBox(), cbShellEnforce = new CheckBox(), cbDownloads = new CheckBox(); readonly NumericUpDown numShell = new NumericUpDown(), numShellWin = new NumericUpDown();
        static readonly string[] Emoji = { "\U0001F6E1", "\U0001F989", "\U0001F512", "\U0001F409", "\U0001F441", "⚙", "\U0001F9E9", "\U0001F526", "\U0001F320", "\U0001F43A", "\U0001F6A8", "⚡" };
        readonly TextBox tbPass1 = new TextBox(), tbPass2 = new TextBox(), tbEmail = new TextBox(), tbData = new TextBox(), tbPing = new TextBox(), tbSafe = new TextBox(), tbOut = new TextBox();
        readonly ListBox lbFolders = new ListBox(), lbLogs = new ListBox(); readonly CheckedListBox clbTypes = new CheckedListBox();
        static readonly string[] Titles = { "1 of 5   How strict should it be?", "2 of 5   Decoy files", "3 of 5   Logs and helpers", "4 of 5   New programs and command shells", "5 of 7   Notifications: where alerts are sent", "6 of 7   Extras: sounds, uploads, languages", "7 of 7   Locked preferences: when the passphrase is asked for", "Installing" };

        public WizardForm()
        {
            Ui.Theme(this, "Grudge setup", 780, 640); FormBorderStyle = FormBorderStyle.FixedSingle; MaximizeBox = false;
            if (cfg.Locked) { unlockKey = Ui.AskPass(cfg, "Grudge is locked. Enter the passphrase to change its settings."); if (unlockKey == null) { Load += delegate { Close(); }; } }
            Panel bar = new Panel(); bar.Dock = DockStyle.Bottom; bar.Height = 54; bar.BackColor = Ui.Dark;
            Button remove = Ui.Btn("Remove Grudge...", 140, delegate { if (Ui.RunSelf("--uninstall") == 0) Close(); }); remove.Location = new Point(14, 10); remove.Visible = wasInstalled;
            back = Ui.Btn("Back", 90, delegate { Go(page - 1); }); back.Location = new Point(560, 10);
            next = Ui.Btn("Next", 110, delegate { if (page == LockedPage) Install(); else if (page == InstallPage) Close(); else Go(page + 1); }); next.Location = new Point(656, 10);
            Button isolateNow = Ui.Btn("Isolate this PC...", 150, delegate { Ui.RunSelf("--isolate"); }); isolateNow.BackColor = Ui.Red; isolateNow.ForeColor = Color.White; isolateNow.Location = new Point(wasInstalled ? 162 : 14, 10); isolateNow.Visible = wasInstalled;
            bar.Controls.AddRange(new Control[] { remove, isolateNow, back, next });
            stepLabel.Dock = DockStyle.Top; stepLabel.Height = 34; stepLabel.Font = new Font("Segoe UI", 12, FontStyle.Bold); stepLabel.Padding = new Padding(16, 6, 0, 0); stepLabel.BackColor = Ui.Panel;
            for (int i = 0; i < pages.Length; i++) { pages[i] = new Panel(); pages[i].Dock = DockStyle.Fill; pages[i].BackColor = Ui.Panel; pages[i].AutoScroll = true; pages[i].Visible = false; Controls.Add(pages[i]); }
            // tabs: jump straight to any page, as well as Back and Next
            tabBar.Dock = DockStyle.Top; tabBar.Height = 38; tabBar.BackColor = Ui.Dark; tabBar.Padding = new Padding(10, 4, 0, 0);
            for (int i = 0; i < TabNames.Length; i++) { int target = i; Button tb = Ui.Btn(TabNames[i], 102, delegate { if (!installing) Go(target); }); tb.Height = 28; tb.Margin = new Padding(2, 0, 2, 0); tabBar.Controls.Add(tb); }
            Controls.Add(stepLabel); Controls.Add(tabBar); Controls.Add(bar);
            Controls.Add(Ui.Header("Grudge setup", wasInstalled ? "Grudge is already installed. Change what you like; the rest is kept." : "A watchdog for this PC. It only ever acts on this PC.", Ui.Red));
            BuildProtection(); BuildDecoys(); BuildLogs(); BuildNotify(); BuildExtras(); BuildLocked(); BuildInstall(); Go(0);
        }

        // ---- small layout helpers
        int y;
        void Start(int p) { y = 14; current = pages[p]; }
        Panel current;
        Label Note(string text, int height) { Label l = new Label(); l.Text = text; l.SetBounds(20, y, 720, height); l.ForeColor = Color.FromArgb(190, 190, 190); current.Controls.Add(l); y += height + 4; return l; }
        T Add<T>(T c, string text, int x, int w, int h, bool advance) where T : Control { if (text != null) c.Text = text; c.SetBounds(x, y, w, h); if (c is TextBox || c is ListBox || c is NumericUpDown || c is CheckedListBox) { c.BackColor = Ui.Dark; c.ForeColor = Ui.Text; } current.Controls.Add(c); if (advance) y += h + 6; return c; }
        void Num(NumericUpDown n, int min, int max, int value) { n.Minimum = min; n.Maximum = max; n.Value = Math.Max(min, Math.Min(max, value)); }

        void BuildProtection()
        {
            Start(0);
            Add(rbLog, "Log only: alert me and record what it would have done, but change nothing", 20, 720, 24, true);
            Add(rbEnforce, "Enforce: suspend the program, block it in the firewall, disable its startup entry", 20, 720, 24, true);
            rbEnforce.Checked = cfg.Enforce; rbLog.Checked = !cfg.Enforce;
            Note("Start with Log only on a new PC, look at the alerts for a few days, then switch to Enforce.", 22);
            y += 6; Add(cbKill, "Kill switch: when things look bad enough, also switch these off until I undo it:", 20, 720, 24, true); cbKill.Checked = cfg.KillSwitchEnabled;
            Add(cbNet, "Wi-Fi and Ethernet (cuts off an attacker on the internet)", 44, 690, 24, true); cbNet.Checked = cfg.KillNetwork;
            Add(cbLock, "Firewall lockdown: block all traffic in and out (works even if an adapter is re-enabled)", 44, 690, 24, true); cbLock.Checked = cfg.KillFirewallLockdown;
            Add(cbBt, "Bluetooth service (experimental; a Bluetooth keyboard or mouse may stop working)", 44, 690, 24, true); cbBt.Checked = cfg.KillBluetooth;
            Add(new Label(), "Fires on this many different red flags:", 44, 260, 24, false); Add(numFlags, null, 310, 60, 24, false); Num(numFlags, 2, 6, cfg.KillSwitchRedFlagsNeeded);
            Add(new Label(), "within (minutes):", 390, 120, 24, false); Add(numWindow, null, 515, 60, 24, true); Num(numWindow, 1, 120, cfg.KillSwitchWindowMinutes);
            Add(new Label(), "or when the vengeance meter reaches:", 44, 260, 24, false); Add(numVengeance, null, 310, 70, 24, true); Num(numVengeance, 0, 1000, cfg.VengeanceThreshold);
            Add(new Label(), "Experimental last resort: shut the PC down at:", 44, 300, 24, false); Add(numShutdown, null, 350, 70, 24, true); Num(numShutdown, 0, 2000, cfg.VengeanceShutdownAt);
            Add(new Label(), "Red flag if this many red flags are dismissed or undone within 10 minutes (0 = off):", 44, 540, 24, false); Add(numDismiss, null, 590, 60, 24, true); Num(numDismiss, 0, 50, cfg.DismissLimit);
            Note("An intruder at the keyboard would dismiss warnings. Dismissing or undoing a red flag never lowers the meter; it adds a little (more if done within 90 seconds). A program released with Undo is watched closely for 15 minutes.", 40);
            Add(cbLockdown, "Lockdown at that point (and on tampering): also suspend untrusted command shells and newly started unsigned programs for (min):", 44, 640, 24, false); cbLockdown.Checked = cfg.LockdownEnabled;
            Add(numLockdown, null, 690, 50, 24, true); Num(numLockdown, 1, 240, cfg.LockdownMinutes);
            Note("Lockdown also blocks incoming SSH, Telnet, Remote Desktop, VNC and remote-management ports, switches Remote Desktop and the SSH server off, signs out remote sessions and suspends remote-control programs (even ones you normally allow). Programs are suspended, never closed, and one Undo restores everything except a remote session that was signed out. Shells opened from Windows Terminal, VS Code or your AI coding tool still work; a classic Command Prompt from the Start menu is frozen while it lasts. Do not use it on a PC you can only reach remotely.", 92);
            Note("Vengeance meter: every alert adds points (amber 10, red 40, tampering 100) that fade after 30 minutes. 0 turns either threshold off. A decoy being opened always suspends that program at once; the meter only decides the bigger response.", 40);
            y += 6; Add(cbUsb, "Eject a USB drive if a decoy file is copied onto it (stops a bulk copy part-way)", 20, 720, 24, true); cbUsb.Checked = cfg.EjectUsbOnDecoyCopy;
            // ---- these controls live on their own page (4 of 4) ----
            int keepY = y; Panel keepPage = current; Start(3);
            Add(cbDownloads, "Check new programs as they arrive (.exe, .msi): signature, size, where from, and winget's SHA-256", 20, 740, 24, true); cbDownloads.Checked = cfg.DownloadWatch;
            Note("Something odd raises an amber alert; nothing is blocked. A file with a broken signature is marked \"do not run\", and starting it anyway is a red flag.", 38);
            Add(new Label(), "Folders to watch (leave empty for your Downloads and Desktop):", 20, 500, 22, true);
            Add(lbDlFolders, null, 20, 590, 62, false); foreach (string d in cfg.DownloadFolders) lbDlFolders.Items.Add(d);
            Button addDl = Ui.Btn("Add folder...", 120, delegate { using (FolderBrowserDialog d = new FolderBrowserDialog()) if (d.ShowDialog() == DialogResult.OK && !lbDlFolders.Items.Contains(d.SelectedPath)) lbDlFolders.Items.Add(d.SelectedPath); }); addDl.SetBounds(620, y, 120, 30); current.Controls.Add(addDl);
            Button remDl = Ui.Btn("Remove", 120, delegate { if (lbDlFolders.SelectedIndex >= 0) lbDlFolders.Items.RemoveAt(lbDlFolders.SelectedIndex); }); remDl.SetBounds(620, y + 34, 120, 30); current.Controls.Add(remDl);
            y += 72;
            Add(new Label(), "Never check these (one per line; a file name or a full path, * allowed). For example your own builds:", 20, 740, 22, true);
            Add(tbDlExcept, string.Join("\r\n", (cfg.DownloadExceptions ?? new List<string>()).ToArray()), 20, 720, 84, true); tbDlExcept.Multiline = true; tbDlExcept.ScrollBars = ScrollBars.Vertical; tbDlExcept.WordWrap = false;
            Note("Examples:   MyGame*.exe      MyTool-Setup.exe      C:\\Users\\*\\Desktop\\Builds\\*      sha256:9f2c...  (one exact file; each alert shows the line to paste)", 22);
            Note("This list is the only way to mark something safe. Closing or dismissing an alert never does, so someone at the keyboard cannot wave a file through; in locked mode changing this list needs the passphrase.", 38);
            y += 6; Add(cbRun, "Check unsigned programs when they START from AppData, Temp, Public, Downloads or Desktop", 20, 740, 24, true); cbRun.Checked = cfg.RunWatch;
            Add(cbRunEnforce, "Suspend one that is brand new or has a broken signature (otherwise alert only)", 44, 700, 24, true); cbRunEnforce.Checked = cfg.RunEnforce;
            Add(new Label(), "A program counts as \"brand new\" if its file appeared on this PC within the last (minutes):", 64, 560, 24, false); Add(numRunNew, null, 630, 60, 24, true); Num(numRunNew, 1, 1440, cfg.RunNewMinutes);
            Note("Malware that gets onto a PC usually drops a second program into one of these folders and starts it within minutes. Older unsigned programs only get one amber alert each. The \"Never check these\" list above applies here too.", 40);
            y += 6; Add(cbAgent, "Keep an eye on AI assistants and developer tools (amber alerts only; nothing is ever blocked)", 20, 740, 24, true); cbAgent.Checked = cfg.AgentWatch;
            Note("Flags a high-risk command run by one of those tools (antivirus switched off, backups deleted, download-and-run, changes to Grudge), and unusual use of the AI add-on: a burst of requests, asking again after you said no, asking for a stored address, or asking to release containment soon after a red flag. Best effort: it reads command lines, not intent.", 56);
            y += 6; Add(cbShell, "Watch command shells (cmd, PowerShell, script hosts). Experimental; try it in Log only first", 20, 720, 24, true); cbShell.Checked = cfg.ShellWatch;
            Add(cbShellEnforce, "Let it suspend flagged shells (leave off until its alerts have been right for a few days)", 44, 690, 24, true); cbShellEnforce.Checked = cfg.ShellEnforce;
            Add(new Label(), "Ordinary shells allowed before a flag:", 44, 260, 24, false); Add(numShell, null, 310, 60, 24, false); Num(numShell, 2, 100, cfg.ShellBurstThreshold);
            Add(new Label(), "within (seconds):", 390, 120, 24, false); Add(numShellWin, null, 515, 60, 24, true); Num(numShellWin, 10, 3600, cfg.ShellBurstWindowSeconds);
            Note("A shell that is hidden, encoded, downloading, started by a document or browser, or started over the network is a red flag the first time. Shells started from Claude Code, VS Code, a terminal or Git Bash are never counted.", 40);
            y = keepY; current = keepPage;
            y += 6; Add(cbDemon, "Locked mode (\"Unkillable Demon King\"): self-repair, and a passphrase to change, stop or remove Grudge", 20, 740, 24, true); cbDemon.Checked = cfg.DemonKing;
            Add(new Label(), "Passphrase:", 44, 90, 24, false); Add(tbPass1, null, 140, 220, 24, false); Add(new Label(), "again:", 372, 50, 24, false); Add(tbPass2, null, 424, 220, 24, true);
            tbPass1.UseSystemPasswordChar = true; tbPass2.UseSystemPasswordChar = true;
            Note((cfg.Locked ? "Leave both boxes empty to keep the current passphrase. " : "") + "A small Windows service (the guardian) restarts Grudge if it is stopped and reverses changes made without the passphrase; tampering trips the kill switch. There is no recovery if you forget the passphrase, short of removing it by hand as an administrator.", 54);
            Add(cbRestore, "Create a Windows restore point first (turns on System Protection for the Windows drive if it is off)", 44, 700, 24, true); cbRestore.Checked = !wasInstalled || !cfg.Locked;
            Note("Recommended the first time you install or lock Grudge. If the passphrase is ever forgotten, restoring Windows to that point removes Grudge's service and scheduled task. Anyone with administrator rights could do the same, so keep it only if that trade suits you.", 54);
            Add(new Label(), "The guardian service's name and description, as they appear in Task Manager and services.msc (your own words):", 44, 700, 22, true);
            Add(new Label(), "Name:", 44, 50, 24, false); Add(tbGName, Guardian.DisplayName(cfg), 98, 320, 24, false);
            Button em = Ui.Btn("Emoji", 70, delegate { Random r = new Random(); tbGName.Text = Emoji[r.Next(Emoji.Length)] + " " + Emoji[r.Next(Emoji.Length)] + " " + Emoji[r.Next(Emoji.Length)]; }); em.SetBounds(426, y, 70, 24); current.Controls.Add(em);
            Button rnd = Ui.Btn("Random", 80, delegate { tbGName.Text = Guid.NewGuid().ToString("N").Substring(0, 8); }); rnd.SetBounds(500, y, 80, 24); current.Controls.Add(rnd);
            Button def = Ui.Btn("Default", 80, delegate { tbGName.Text = "Grudge Guardian"; tbGDesc.Text = ""; }); def.SetBounds(584, y, 80, 24); current.Controls.Add(def); y += 30;
            Add(new Label(), "Description:", 44, 80, 24, false); Add(tbGDesc, cfg.GuardianDescription ?? "", 128, 536, 24, true);
            Add(cbRotate, "Rotate the internal service name now (give it a fresh random id; the old one is removed)", 44, 700, 24, true);
            Note("Your choice is recorded in Grudge's settings and log, and the add-on can report it, so you can always find the guardian again. It must not pretend to be Windows or another company's software. However you name it, Grudge always finds and removes it by its program path.", 54);
        }

        void BuildDecoys()
        {
            Start(1);
            int have = Canary.Files(cfg).Count + Canary.Folders(cfg).Count;
            Note("Decoys are fake files with tempting names (bank logins, card numbers). Nobody has a reason to open them, so anything that does is an alert. Each install gets its own random names and contents." + (have > 0 ? "  This PC already has " + have + " decoy item(s); they are kept." : ""), 56);
            Add(new Label(), "Plant a new set of decoys in these folders:", 20, 400, 22, true);
            Add(lbFolders, null, 20, 590, 82, false);
            Button add = Ui.Btn("Add folder...", 120, delegate { using (FolderBrowserDialog d = new FolderBrowserDialog()) if (d.ShowDialog() == DialogResult.OK && !lbFolders.Items.Contains(d.SelectedPath)) lbFolders.Items.Add(d.SelectedPath); }); add.SetBounds(620, y, 120, 32); current.Controls.Add(add);
            Button rem = Ui.Btn("Remove", 120, delegate { if (lbFolders.SelectedIndex >= 0) lbFolders.Items.RemoveAt(lbFolders.SelectedIndex); }); rem.SetBounds(620, y + 38, 120, 32); current.Controls.Add(rem);
            y += 90;
            if (have == 0) lbFolders.Items.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            Add(new Label(), "Kinds of decoy to make in each folder:", 20, 400, 22, true);
            Add(clbTypes, null, 20, 590, 96, true); clbTypes.CheckOnClick = true; clbTypes.BorderStyle = BorderStyle.None;
            foreach (string[] t in Decoys.Types) clbTypes.Items.Add(t[2], true);
            Add(cbFolder, "Also make a decoy folder there (alerts when anything looks inside it)", 20, 720, 24, true); cbFolder.Checked = true;
            Add(new Label(), "Replace generated decoys with new ones every (days, 0 = never):", 20, 420, 24, false); Add(numRotate, null, 450, 70, 24, true); Num(numRotate, 0, 365, cfg.RotateDays);
            y += 6; Add(new Label(), "Optional: make them Canarytokens that email this address when opened on ANY computer:", 20, 720, 22, true);
            string savedMail = ""; try { string why; if (!string.IsNullOrEmpty(cfg.DecoyEmail)) savedMail = Secrets.Resolve(cfg, cfg.DecoyEmail, out why) ?? ""; } catch { }
            Add(tbEmail, savedMail, 20, 400, 24, true);
            Note("Leave empty to keep everything on this PC. If you fill it in, the address is sent to canarytokens.org (a free service run by Thinkst) to create the alerts. Those decoys are not rotated. The address is remembered (encrypted, administrators only) for the next time you plant decoys; clear the box to forget it. Decoys already made keep reporting to the address they were made with either way.", 74);
        }

        void BuildLogs()
        {
            Start(2);
            Add(new Label(), "Folder for the log, alerts and evidence (only administrators will be able to change it):", 20, 720, 22, true);
            Add(tbData, cfg.DataDir, 20, 590, 24, false);
            Button browse = Ui.Btn("Browse...", 120, delegate { using (FolderBrowserDialog d = new FolderBrowserDialog()) if (d.ShowDialog() == DialogResult.OK) tbData.Text = d.SelectedPath; }); browse.SetBounds(620, y - 4, 120, 32); current.Controls.Add(browse); y += 34;
            Add(new Label(), "Delete Grudge's old logs, evidence and closed alerts after (days; 0 = keep forever, minimum 2):", 20, 590, 24, false); Add(numCleanup, null, 620, 70, 24, true); Num(numCleanup, 0, 3650, cfg.LogCleanupDays);
            Note("Whatever you choose: the log is rotated at 5 MB; if the disk reaches 90% full Grudge purges its files older than two days; at 95% it purges to one day and writes only alerts and errors until space is freed. Open alerts are never deleted.", 54);
            y += 4; Add(cbRemoteWatch, "Install RemoteWatch too (ends remote-control tools at startup, sign-in and unlock) and watch its log", 20, 740, 24, true); cbRemoteWatch.Checked = cfg.RemoteWatchInstalled;
            Add(new Label(), "Other log files to watch (a new line containing ALERT raises a red flag):", 20, 720, 22, true);
            Add(lbLogs, null, 20, 590, 62, false); foreach (WatchedLog w in cfg.WatchLogs) lbLogs.Items.Add(w.Path);
            Button addLog = Ui.Btn("Add log file...", 120, delegate { using (OpenFileDialog d = new OpenFileDialog()) { d.CheckFileExists = false; if (d.ShowDialog() == DialogResult.OK && !lbLogs.Items.Contains(d.FileName)) lbLogs.Items.Add(d.FileName); } }); addLog.SetBounds(620, y, 120, 30); current.Controls.Add(addLog);
            Button remLog = Ui.Btn("Remove", 120, delegate { if (lbLogs.SelectedIndex >= 0) lbLogs.Items.RemoveAt(lbLogs.SelectedIndex); }); remLog.SetBounds(620, y + 34, 120, 30); current.Controls.Add(remLog);
            y += 72;
            Add(new Label(), "Programs allowed to open decoys without an alert (one path per line, * allowed). Add your antivirus or backup tool here:", 20, 740, 22, true);
            Add(tbSafe, string.Join("\r\n", cfg.SafeReaders.ToArray()), 20, 720, 110, true); tbSafe.Multiline = true; tbSafe.ScrollBars = ScrollBars.Vertical; tbSafe.WordWrap = false;
            Add(new Label(), "AI assistant add-on (optional):", 20, 200, 24, false); Add(cbMcp, null, 225, 430, 24, true); cbMcp.DropDownStyle = ComboBoxStyle.DropDownList;
            cbMcp.Items.AddRange(new object[] { "Off (default)", "Read-only: an assistant can review alerts and logs", "Experimental: read, and ask you to approve changes", "EXPERIMENTAL AUTO: may act on alerts without asking" });
            cbMcp.SelectedIndex = cfg.McpMode == "Auto" ? 3 : cfg.McpMode == "Write" ? 2 : cfg.McpMode == "ReadOnly" ? 1 : 0;
            Add(cbDefender, "Only if your antivirus has blocked Grudge: tell Microsoft Defender not to scan Grudge's own program folder", 20, 740, 24, true); cbDefender.Checked = cfg.DefenderExclusion;
            Add(cbTests, "Test it after installing (a decoy tripwire test and a containment drill; nothing real is touched)", 20, 720, 24, true); cbTests.Checked = true;
        }

        void BuildInstall()
        {
            Start(InstallPage);
            tbOut.Multiline = true; tbOut.ReadOnly = true; tbOut.ScrollBars = ScrollBars.Vertical; tbOut.Dock = DockStyle.Fill; tbOut.BackColor = Ui.Panel; tbOut.ForeColor = Ui.Text; tbOut.Font = new Font("Consolas", 9.5f); tbOut.BorderStyle = BorderStyle.None;
            pages[InstallPage].Padding = new Padding(16, 10, 16, 10); pages[InstallPage].Controls.Add(tbOut);
        }

        // Locked preferences: how often the passphrase is asked for while working through alerts. The page can only be changed when locked mode is on
        // with a passphrase (the one already in force, or one being set on page 1), and like everything here it is saved by Apply, which a locked
        // Grudge only lets you reach after entering the passphrase.
        void BuildLocked()
        {
            Start(LockedPage);
            Note("These settings only matter in locked mode. Opening Grudge always asks for the passphrase once; what happens after that is set here. Ending a lockdown, putting Grudge to sleep, closing it, this setup and removing Grudge always ask, whatever is chosen below.", 54);
            lockedHint.SetBounds(20, y, 720, 22); lockedHint.ForeColor = Ui.Amber; current.Controls.Add(lockedHint); y += 28;
            lockedPanel.SetBounds(0, y, 760, 380); lockedPanel.BackColor = Ui.Panel; current.Controls.Add(lockedPanel);
            current = lockedPanel; y = 0;
            Add(cbReauth, "Ask for the passphrase again before a protected action when it was last entered more than (minutes) ago:", 20, 640, 24, false); cbReauth.Checked = cfg.ReauthEnabled;
            Add(numReauth, null, 670, 60, 24, true); Num(numReauth, 1, 120, cfg.ReauthMinutes);
            Note("On: after entering the passphrase you have that many minutes in which protected actions go straight through; after that the next one asks again. Off: once the Grudge window is open, protected actions do not ask again until it is closed.", 40);
            y += 4; Add(cbIdle, "Close the Grudge window by itself when it has not been used for (minutes):", 20, 640, 24, false); cbIdle.Checked = cfg.IdleCloseEnabled;
            Add(numIdle, null, 670, 60, 24, true); Num(numIdle, 1, 240, cfg.IdleCloseMinutes);
            Note("An unlocked window left open on an unattended PC is what this is for. Closing it forgets the passphrase; opening Grudge again asks for it.", 22);
            y += 8; Add(new Label(), "Protected actions (ticked = needs the passphrase):", 20, 500, 22, true);
            Add(new Label(), "On a red flag:", 44, 110, 24, false);
            Add(cbRedResolve, "Mark as dealt with", 160, 160, 24, false); Add(cbRedUndo, "Undo what Grudge did", 330, 180, 24, false); Add(cbRedIgnore, "Ignore alerts like this", 520, 200, 24, true);
            Add(new Label(), "On an amber alert:", 44, 116, 24, false);
            Add(cbAmberResolve, "Mark as dealt with", 160, 160, 24, false); Add(cbAmberUndo, "Undo what Grudge did", 330, 180, 24, false); Add(cbAmberIgnore, "Ignore alerts like this", 520, 200, 24, true);
            cbRedResolve.Checked = cfg.PassRedResolve; cbRedUndo.Checked = cfg.PassRedUndo; cbRedIgnore.Checked = cfg.PassRedIgnore;
            cbAmberResolve.Checked = cfg.PassAmberResolve; cbAmberUndo.Checked = cfg.PassAmberUndo; cbAmberIgnore.Checked = cfg.PassAmberIgnore;
            Note("An unticked action never asks inside the Grudge window. \"Undo everything\" counts as a red-flag action.", 22);
            Note("From an alert pop-up there is no open window to remember the passphrase, so a ticked action asks each time there. \"Ignore alerts like this\" from a pop-up always asks: it changes the settings, and the guardian only accepts that with the passphrase.", 40);
            Note("Un-ticking the red-flag boxes means anyone who gets past the opening prompt (or finds the window left open) can dismiss or undo red flags without being asked again.", 40);
            y += 8; Add(cbDataGuard, "Protect Grudge's own data files: put back and report a deleted or cut-down decoy list, alert list or baseline", 20, 720, 24, true); cbDataGuard.Checked = cfg.DataGuard;
            Note("Without this, deleting a file in Grudge's data folder can switch part of it off without a word (for example the list that says which files are decoys). With it, the guardian keeps its own copies, puts the file back and raises a tamper alert, which fires the kill switch like any other tampering. Turn it off only if it gets in your way. The settings file is always protected in locked mode, whatever is chosen here.", 74);
            lockedPanel.Height = y + 10;
            numReauth.Enabled = cbReauth.Checked; cbReauth.CheckedChanged += delegate { numReauth.Enabled = cbReauth.Checked; };
            numIdle.Enabled = cbIdle.Checked; cbIdle.CheckedChanged += delegate { numIdle.Enabled = cbIdle.Checked; };
        }

        void BuildExtras()
        {
            Start(5);
            Add(cbSound, "Play a sound with alerts (mute it any time: right-click the eye near the clock)", 20, 740, 24, true); cbSound.Checked = cfg.SoundOn;
            EventHandler pick = delegate(object s, EventArgs e) { TextBox box = (TextBox)((Button)s).Tag; using (OpenFileDialog d = new OpenFileDialog()) { d.Filter = "Sound files (*.wav;*.mp3;*.ogg)|*.wav;*.mp3;*.ogg"; if (d.ShowDialog() == DialogResult.OK) box.Text = d.FileName; } };
            Add(new Label(), "Red flag sound:", 44, 110, 24, false); Add(tbSoundRed, cfg.SoundRed, 160, 450, 24, false); Button b1 = Ui.Btn("Browse...", 100, pick); b1.Tag = tbSoundRed; b1.SetBounds(620, y - 2, 100, 28); current.Controls.Add(b1); y += 32;
            Add(new Label(), "Amber sound:", 44, 110, 24, false); Add(tbSoundAmber, cfg.SoundAmber, 160, 450, 24, false); Button b2 = Ui.Btn("Browse...", 100, pick); b2.Tag = tbSoundAmber; b2.SetBounds(620, y - 2, 100, 28); current.Controls.Add(b2); y += 32;
            Note("Optional .wav, .mp3 or .ogg files on this PC (the first 20 seconds are played). Leave a box empty, or point it at a file that is missing or that Windows cannot play, and Grudge uses the ordinary Windows alert sounds instead. OGG needs an Ogg decoder installed in Windows.", 54);

            y += 8; Add(cbUpload, "Watch for an unusual amount of data leaving this PC", 20, 740, 24, true); cbUpload.Checked = cfg.UploadWatch;
            Add(new Label(), "Amber at (MB):", 44, 100, 24, false); Add(numUpAmber, null, 148, 80, 24, false); Num(numUpAmber, 10, 1000000, cfg.UploadAmberMB);
            Add(new Label(), "Red flag at (MB):", 250, 115, 24, false); Add(numUpRed, null, 368, 80, 24, false); Num(numUpRed, 20, 2000000, cfg.UploadRedMB);
            Add(new Label(), "measured over (minutes):", 470, 160, 24, false); Add(numUpWin, null, 634, 60, 24, true); Num(numUpWin, 1, 720, cfg.UploadWindowMinutes);
            Note("It counts everything sent over your network adapters, so your own backups, cloud sync, game or video uploads count too. Raise the numbers if those are normal for you. Windows does not say which program sent the data; the alert lists the programs that were online.", 54);

            y += 8; Add(cbLang, "Would a new language appearing on this PC be suspicious to you? Tick to have Grudge treat it as a red flag", 20, 740, 24, true); cbLang.Checked = cfg.LanguageWatch;
            Add(new Label(), "Which languages do you (and anyone sharing this account) use?", 44, 420, 24, false);
            List<string> langs = cfg.AllowedLanguages.Count > 0 ? cfg.AllowedLanguages : Engine.AccountLanguages();
            Add(tbLangs, string.Join(", ", langs.ToArray()), 470, 250, 24, true); tbLangs.Enabled = cbLang.Checked;
            cbLang.CheckedChanged += delegate { tbLangs.Enabled = cbLang.Checked; };
            Note("Codes separated by commas, for example  en, en-AU  or  en, fr, vi. The box starts with what is set up right now (" + string.Join(", ", Engine.AccountLanguages().ToArray()) + "). If a display language or keyboard layout outside your list is added to the account, Grudge raises a red flag. Leave this off on a PC where languages change often.", 54);
        }

        System.Security.Cryptography.X509Certificates.X509Certificate2 pickedCert;
        readonly Dictionary<string, byte[]> pendingCerts = new Dictionary<string, byte[]>();
        void PickCertificate(System.Security.Cryptography.X509Certificates.X509Certificate2 c)
        {
            // Only RSA certificates can receive this kind of message; say so now rather than at 3 a.m. when an alert fails to send.
            if (c.PublicKey.Oid.Value != "1.2.840.113549.1.1.1") { Ui.Box("That certificate does not have an RSA key, so messages cannot be encrypted to it. Choose an RSA certificate.", "Grudge"); return; }
            pickedCert = c;
            lbNCert.Text = CertText(c);
            if (cbNProtect.SelectedIndex != 3) cbNProtect.SelectedIndex = 3;       // picking a certificate chooses certificate protection
        }
        static string CertText(System.Security.Cryptography.X509Certificates.X509Certificate2 c)
        {
            return "Chosen: " + c.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false) + "   expires " + c.NotAfter.ToString("d MMM yyyy") + (c.NotAfter < DateTime.Now ? "  (EXPIRED)" : "") + "   " + c.Thumbprint.Substring(0, 12) + "...";
        }

        static string Describe(NotifyTarget t)
        {
            string url = t.Type == "Syslog" ? (t.Url ?? "") : Secrets.IsReference(t.Url) ? Secrets.Describe(t.Url) : "(will be stored encrypted when you apply)";
            if (!string.IsNullOrEmpty(t.Key)) url += t.Key.StartsWith("cert:", StringComparison.OrdinalIgnoreCase) ? "  [encrypted to a certificate]" : t.Encrypt ? "  [signed + encrypted]" : "  [signed]";
            if (!string.IsNullOrEmpty(t.Key) && t.NoticeOnFail) url += " [notice if it fails]";
            return t.Type.PadRight(12) + (t.When == "All" ? "every alert" : t.When == "Decoys" ? "decoy alerts only" : t.When == "Health" ? "Grudge problems" : "red flags only").PadRight(20) + (t.Details ? "full detail   " : "summary only  ") + url;
        }

        void BuildNotify()
        {
            Start(4);
            Note("On-screen alerts always appear. Here you can also send them somewhere else. Nothing leaves this PC unless you add a destination below; each one receives the alert type, a one-line summary and this PC's name, plus the full detail if you tick that.", 54);
            Add(cbNotifyOn, "Send alerts to the destinations listed below", 20, 740, 24, true); cbNotifyOn.Checked = cfg.NotifyEnabled; cbNotifyOn.Font = new Font(Font, FontStyle.Bold);
            Note("Untick to keep everything on this PC for now, for example while you have no working address. The list is kept, nothing is sent to it, and Grudge stops raising \"could not be delivered\" alerts. The test button below still works either way.", 38);
            Add(cbKey1, "KEY 1 of 2 - Allow an AI assistant (through the add-on) to ASK to see the addresses stored on this page  (KEY 2 is at the bottom of this page; both are needed)", 20, 760, 24, true); cbKey1.Checked = cfg.AgentSecretsKey1; cbKey1.ForeColor = Ui.Amber;
            y += 4; Add(cbScrub, "Remove anything that looks like a password, token or key from alerts before they are sent (best effort)", 20, 740, 24, true); cbScrub.Checked = cfg.ScrubSecrets;
            Add(cbEventLog, "Write every alert to the Windows Event Log (Application log, source \"Grudge\"), for monitoring tools that collect it", 20, 740, 24, true); cbEventLog.Checked = cfg.NotifyEventLog;
            y += 6; Add(new Label(), "Destinations:", 20, 200, 22, true);
            Add(lbNotify, null, 20, 720, 100, true); lbNotify.Font = new Font("Consolas", 9f);
            foreach (NotifyTarget t in cfg.Notify) { notifyTargets.Add(t); lbNotify.Items.Add(Describe(t)); }
            if (!string.IsNullOrEmpty(cfg.AlertPingUrl)) { NotifyTarget legacy = new NotifyTarget(); legacy.Type = "Canarytoken"; legacy.Url = cfg.AlertPingUrl; legacy.When = "All"; notifyTargets.Add(legacy); lbNotify.Items.Add(Describe(legacy)); }
            Add(new Label(), "Add:", 20, 40, 24, false); Add(cbNType, null, 62, 150, 24, false); cbNType.DropDownStyle = ComboBoxStyle.DropDownList;
            cbNType.Items.AddRange(new object[] { "Slack", "Teams", "Discord", "Webhook", "Syslog", "Canarytoken" }); cbNType.SelectedIndex = 0;
            Add(cbNWhen, null, 222, 170, 24, false); cbNWhen.DropDownStyle = ComboBoxStyle.DropDownList; cbNWhen.Items.AddRange(new object[] { "Red flags only", "Every alert", "Decoy alerts only", "Problems with Grudge itself" }); cbNWhen.SelectedIndex = 0;
            Add(cbNDetails, "Include full detail", 404, 160, 24, true); cbNDetails.Checked = true;
            Add(new Label(), "Protect contents (Webhook):", 20, 190, 24, false); Add(cbNProtect, null, 214, 330, 24, true); cbNProtect.DropDownStyle = ComboBoxStyle.DropDownList;
            cbNProtect.Items.AddRange(new object[] { "No extra protection (HTTPS only)", "Sign with a shared key", "Sign and encrypt with a shared key", "Encrypt to the receiver's certificate" }); cbNProtect.SelectedIndex = 0;
            Add(lbNKey, "Shared key:", 44, 90, 24, false); Add(tbNKey, null, 138, 300, 24, false);
            Button fromStore = Ui.Btn("From certificate store...", 190, delegate
            {
                try
                {
                    System.Security.Cryptography.X509Certificates.X509Certificate2Collection all = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection();
                    foreach (System.Security.Cryptography.X509Certificates.StoreLocation loc in new System.Security.Cryptography.X509Certificates.StoreLocation[] { System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine, System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser })
                        foreach (System.Security.Cryptography.X509Certificates.StoreName sn in new System.Security.Cryptography.X509Certificates.StoreName[] { System.Security.Cryptography.X509Certificates.StoreName.TrustedPeople, System.Security.Cryptography.X509Certificates.StoreName.My, System.Security.Cryptography.X509Certificates.StoreName.AddressBook })
                        {
                            System.Security.Cryptography.X509Certificates.X509Store st = new System.Security.Cryptography.X509Certificates.X509Store(sn, loc);
                            try { st.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly); all.AddRange(st.Certificates); } catch { } finally { st.Close(); }
                        }
                    System.Security.Cryptography.X509Certificates.X509Certificate2Collection picked = System.Security.Cryptography.X509Certificates.X509Certificate2UI.SelectFromCollection(all, "Grudge", "Choose the certificate of whoever will receive these alerts. Only its public part is used.", System.Security.Cryptography.X509Certificates.X509SelectionFlag.SingleSelection, Handle);
                    if (picked.Count > 0) PickCertificate(picked[0]);
                }
                catch (Exception ex) { Ui.Box("Could not open the certificate store: " + ex.Message, "Grudge"); }
            }); fromStore.SetBounds(138, y - 2, 190, 28); current.Controls.Add(fromStore);
            Button fromFile = Ui.Btn("From a file...", 120, delegate
            {
                using (OpenFileDialog d = new OpenFileDialog())
                {
                    d.Filter = "Certificates (*.cer;*.crt;*.pem;*.der)|*.cer;*.crt;*.pem;*.der|All files|*.*";
                    if (d.ShowDialog() != DialogResult.OK) return;
                    try { PickCertificate(new System.Security.Cryptography.X509Certificates.X509Certificate2(d.FileName)); } catch (Exception ex) { Ui.Box("That file is not a certificate Windows can read: " + ex.Message, "Grudge"); }
                }
            }); fromFile.SetBounds(334, y - 2, 120, 28); current.Controls.Add(fromFile); y += 30;
            Add(lbNCert, "", 138, 600, 22, true); lbNCert.ForeColor = Color.FromArgb(190, 190, 190);
            Add(cbNNotice, "If an alert cannot be protected, send this destination a short notice with no details (otherwise: nothing)", 44, 700, 24, true);
            EventHandler mode = delegate
            {
                int m = cbNProtect.SelectedIndex; bool hook = Convert.ToString(cbNType.SelectedItem) == "Webhook";
                cbNProtect.Enabled = hook; if (!hook && m != 0) { cbNProtect.SelectedIndex = 0; return; }
                // The certificate buttons are always on show (they share a row with the shared-key box, so they step aside only for that); greyed out unless the type is Webhook.
                bool keyRow = m == 1 || m == 2;
                lbNKey.Visible = tbNKey.Visible = keyRow; fromStore.Visible = fromFile.Visible = lbNCert.Visible = !keyRow; fromStore.Enabled = fromFile.Enabled = hook; cbNNotice.Visible = m != 0;
                lbNCert.Text = !hook ? "Encrypting to a certificate is available for the Webhook type. Choose Webhook above to use these buttons."
                    : pickedCert == null ? "Encrypt alerts to a certificate: pick the receiver's certificate with one of these buttons. Only its public part is used." : CertText(pickedCert);
            };
            cbNProtect.SelectedIndexChanged += mode; cbNType.SelectedIndexChanged += mode; mode(null, EventArgs.Empty);
            Add(new Label(), "Address:", 20, 60, 24, false); Add(tbNUrl, null, 84, 440, 24, false);
            Button add = Ui.Btn("Add", 70, delegate
            {
                string url = tbNUrl.Text.Trim(); string type = Convert.ToString(cbNType.SelectedItem);
                bool ok = System.Text.RegularExpressions.Regex.IsMatch(url, @"^(env|cred|cmd):.+") || (type == "Syslog" ? System.Text.RegularExpressions.Regex.IsMatch(url, @"^[A-Za-z0-9\.\-]+(:\d+)?$") : System.Text.RegularExpressions.Regex.IsMatch(url, @"^https?://\S+$"));
                if (!ok) { Ui.Box(type == "Syslog" ? "For Syslog enter a host name or address, optionally with :port (default 514)." : "Enter the full web address starting with https://, or a reference: env:NAME, cred:Name or cmd:command.", "Grudge"); return; }
                NotifyTarget t = new NotifyTarget(); t.Type = type; t.Url = url; t.Details = cbNDetails.Checked; t.When = cbNWhen.SelectedIndex == 1 ? "All" : cbNWhen.SelectedIndex == 2 ? "Decoys" : cbNWhen.SelectedIndex == 3 ? "Health" : "Red";
                t.NoticeOnFail = cbNNotice.Checked;
                int protect = type == "Webhook" ? cbNProtect.SelectedIndex : 0;
                if (protect == 1 || protect == 2)
                {
                    string k = tbNKey.Text.Trim();
                    if (k.StartsWith("cert:", StringComparison.OrdinalIgnoreCase) || (!Secrets.IsReference(k) && k.Length < 16)) { Ui.Box("Enter a shared key of at least 16 characters, or a reference to one (env:NAME, cred:Name, cmd:command).", "Grudge"); return; }
                    t.Key = k; t.Encrypt = protect == 2;
                }
                else if (protect == 3)
                {
                    if (pickedCert == null) { Ui.Box("Choose the receiver's certificate first (from the certificate store or from a file).", "Grudge"); return; }
                    if (pickedCert.NotAfter < DateTime.Now && Ui.Box("That certificate expired on " + pickedCert.NotAfter.ToString("d MMM yyyy") + ". Use it anyway?", "Grudge", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                    t.Key = "cert:" + pickedCert.Thumbprint; pendingCerts[pickedCert.Thumbprint] = pickedCert.RawData;
                }
                notifyTargets.Add(t); lbNotify.Items.Add(Describe(t)); tbNUrl.Text = ""; tbNKey.Text = "";
            }); add.SetBounds(534, y - 2, 70, 28); current.Controls.Add(add);
            Button rem = Ui.Btn("Remove", 80, delegate { int i = lbNotify.SelectedIndex; if (i >= 0) { notifyTargets.RemoveAt(i); lbNotify.Items.RemoveAt(i); } }); rem.SetBounds(610, y - 2, 80, 28); current.Controls.Add(rem); y += 34;
            Button test = Ui.Btn("Send a test message to everything listed", 300, delegate
            {
                Config probe = Config.Load(); probe.Notify = notifyTargets.Select(t => { NotifyTarget c = new NotifyTarget(); c.Type = t.Type; c.Url = t.Url; c.Details = t.Details; c.When = "All"; c.Key = t.Key; c.Encrypt = t.Encrypt; return c; }).ToList(); probe.NotifyEventLog = cbEventLog.Checked; probe.ScrubSecrets = cbScrub.Checked;
                try { if (cbEventLog.Checked && !EventLog.SourceExists("Grudge")) EventLog.CreateEventSource("Grudge", "Application"); } catch { }
                List<string> results = Notifier.Send(probe, "AMBER", "test", "This is a test message from Grudge setup. Nothing is wrong.", new List<string> { "If you can read this, alerts will reach this destination." });
                Ui.Box(results.Count == 0 ? "Nothing is listed yet." : string.Join("\r\n", results.ToArray()), "Grudge - test results");
            }); test.SetBounds(20, y, 300, 30); current.Controls.Add(test); y += 40;
            Note("Slack, Teams, Discord: paste an \"incoming webhook\" address made in that app.   Webhook: any service that accepts a JSON POST (for example a Jira automation rule that opens a ticket, or your own script).   Syslog: host:port of a log collector.   Canarytoken: a \"web bug\" address from canarytokens.org, which emails you when it is touched (it carries no detail).", 74);
            Note("Addresses are secrets. One typed here is encrypted with Windows data protection and kept in a folder only administrators can read; the settings file holds just a reference. Or have Grudge fetch it when needed by entering a reference instead:   env:NAME (environment variable)   cred:Name (Windows Credential Manager)   cmd:command (any vault tool that prints it, e.g.  cmd:op read \"op://Security/Grudge/webhook\").", 74);
            Note("Protecting a webhook's contents: a shared key signs the message (and can encrypt it); a certificate encrypts it so only the holder of the matching private key can read it (CMS, AES-256). With a certificate, nothing secret is kept on this PC, and Grudge keeps its own copy of the public certificate in its program folder.", 54);
            Note("A protected destination never receives an alert unprotected. If the key or certificate is missing or unusable, nothing is sent there: Grudge shows an alert on this PC and tells any destination set to \"Problems with Grudge itself\" (use that for an administrator's channel). An expired certificate still encrypts, so the alert goes out with a warning. Alerts that fail for network reasons are retried for about a day.", 74);
            y += 8; Add(cbKey2, "KEY 2 of 2 (KEY 1 is at the top of this page) - I understand: an address shown to an assistant is sent to that AI service and may be kept in its records", 20, 740, 24, true); cbKey2.Checked = cfg.AgentSecretsKey2; cbKey2.ForeColor = Ui.Red;
            Note("Both keys must be on, and the add-on must be switched on, before an assistant can even ask. Every request still shows a prompt on this screen that you must approve (with the passphrase in locked mode), and is recorded as an alert. Leave both off unless you have a reason.", 54);
        }

        void Go(int p)
        {
            page = Math.Max(0, Math.Min(InstallPage, p));
            for (int i = 0; i < pages.Length; i++) pages[i].Visible = i == page;
            pages[page].BringToFront(); stepLabel.Text = Titles[page];
            for (int i = 0; i < tabBar.Controls.Count; i++) tabBar.Controls[i].BackColor = i == page ? Ui.Red : Ui.Panel;
            back.Visible = page > 0 && page < InstallPage; next.Text = page == LockedPage ? (wasInstalled ? "Apply" : "Install") : page == InstallPage ? "Close" : "Next";
            if (page == LockedPage)
            {
                // open for changes only when locked mode is on with a passphrase: the one already in force, or one being set on page 1
                bool can = cbDemon.Checked && (cfg.Locked || (tbPass1.Text.Length >= 8 && tbPass1.Text == tbPass2.Text));
                lockedPanel.Enabled = can;
                lockedHint.Text = can ? "Locked mode is on. Changes here are saved when you press " + (wasInstalled ? "Apply" : "Install") + "."
                    : !cbDemon.Checked ? "Locked mode is off (page 1), so these are not in use. Turn it on and set a passphrase there to change them."
                    : "Set the passphrase on page 1 (both boxes, at least 8 characters) to change these.";
            }
        }

        void Install()
        {
            if (cbDemon.Checked)
            {
                if (tbPass1.Text != tbPass2.Text) { Ui.Box("The two passphrase boxes do not match.", "Grudge"); Go(0); return; }
                if (tbPass1.Text.Length == 0 && string.IsNullOrEmpty(cfg.PassVerifier)) { Ui.Box("Locked mode needs a passphrase.", "Grudge"); Go(0); return; }
                if (tbPass1.Text.Length > 0 && tbPass1.Text.Length < 8) { Ui.Box("Use a passphrase of at least 8 characters.", "Grudge"); Go(0); return; }
                string gerr; if (!Guardian.ValidLabel(tbGName.Text, tbGDesc.Text, out gerr)) { Ui.Box(gerr, "Grudge"); Go(0); return; }
                // Switching the experimental auto mode on is the one moment the owner agrees to it (locked mode has already asked for the passphrase to open setup).
                if (cbMcp.SelectedIndex == 3 && cfg.McpMode != "Auto" && Ui.Box("Switch on the EXPERIMENTAL AUTO mode for AI assistants?\r\n\r\nAn assistant connected to Grudge will be able to do these WITHOUT asking you each time:\r\n  - mark alerts as dealt with, or move them back\r\n  - release (undo) what Grudge contained for an alert it judges a false alarm\r\n  - contain a program, end one Grudge has suspended, or cut this PC off from the network\r\n  - rotate the decoys and run the drill\r\n\r\nIt can never change settings, add ignore rules, end a lockdown, put Grudge to sleep or remove it. It cannot release tampering, remote-control, command-shell, hidden-desktop, unsigned-program or Defender-exclusion alerts: those stay yours.\r\n\r\nThe risk: any program running under your account could use the same door to release a contained program. Everything done this way is logged and shown as an amber alert.\r\n\r\nSwitch it back to read-only here at any time.", "Grudge - experimental auto mode", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) { Go(2); return; }
            }
            cfg.GuardianDisplay = tbGName.Text.Trim(); cfg.GuardianDescription = tbGDesc.Text.Trim();
            if (cbRotate.Checked || string.IsNullOrEmpty(cfg.GuardianKey)) cfg.GuardianKey = "g" + Guid.NewGuid().ToString("N").Substring(0, 8);
            cfg.Mode = rbEnforce.Checked ? "Enforce" : "LogOnly"; cfg.KillSwitchEnabled = cbKill.Checked; cfg.KillNetwork = cbNet.Checked; cfg.KillBluetooth = cbBt.Checked;
            cfg.KillSwitchRedFlagsNeeded = (int)numFlags.Value; cfg.KillSwitchWindowMinutes = (int)numWindow.Value; cfg.VengeanceThreshold = (int)numVengeance.Value;
            cfg.EjectUsbOnDecoyCopy = cbUsb.Checked; cfg.RotateDays = (int)numRotate.Value; cfg.DemonKing = cbDemon.Checked;
            cfg.KillFirewallLockdown = cbLock.Checked; cfg.VengeanceShutdownAt = (int)numShutdown.Value; cfg.DefenderExclusion = cbDefender.Checked;
            cfg.McpMode = cbMcp.SelectedIndex == 3 ? "Auto" : cbMcp.SelectedIndex == 2 ? "Write" : cbMcp.SelectedIndex == 1 ? "ReadOnly" : "Off";
            cfg.DownloadWatch = cbDownloads.Checked; cfg.AgentWatch = cbAgent.Checked; cfg.LogCleanupDays = numCleanup.Value == 1 ? 2 : (int)numCleanup.Value;
            cfg.RunWatch = cbRun.Checked; cfg.RunEnforce = cbRunEnforce.Checked; cfg.RunNewMinutes = (int)numRunNew.Value;
            cfg.DownloadFolders = lbDlFolders.Items.Cast<object>().Select(o => Convert.ToString(o)).ToList();
            cfg.DownloadExceptions = tbDlExcept.Lines.Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
            cfg.ShellWatch = cbShell.Checked; cfg.ShellEnforce = cbShellEnforce.Checked; cfg.ShellBurstThreshold = (int)numShell.Value; cfg.ShellBurstWindowSeconds = (int)numShellWin.Value;
            if (cbDemon.Checked && tbPass1.Text.Length > 0) { cfg.PassSalt = Pass.NewSalt(); cfg.PassVerifier = Pass.Verifier(Pass.Key(tbPass1.Text, cfg.PassSalt)); }
            if (!cbDemon.Checked) { cfg.PassSalt = ""; cfg.PassVerifier = ""; }
            cfg.DataDir = tbData.Text.Trim().Length > 0 ? tbData.Text.Trim() : Config.Defaults().DataDir; cfg.AlertPingUrl = "";
            if (lockedPanel.Enabled)
            {
                // Apply is pressed on the locked-preferences page, so this is its state as shown: read only when the page was open for changes.
                // A page that was greyed out keeps whatever is already saved.
                cfg.ReauthEnabled = cbReauth.Checked; cfg.ReauthMinutes = (int)numReauth.Value; cfg.IdleCloseEnabled = cbIdle.Checked; cfg.IdleCloseMinutes = (int)numIdle.Value;
                cfg.PassRedResolve = cbRedResolve.Checked; cfg.PassRedUndo = cbRedUndo.Checked; cfg.PassRedIgnore = cbRedIgnore.Checked;
                cfg.PassAmberResolve = cbAmberResolve.Checked; cfg.PassAmberUndo = cbAmberUndo.Checked; cfg.PassAmberIgnore = cbAmberIgnore.Checked;
                cfg.DataGuard = cbDataGuard.Checked;
            }
            // Secrets never go into the settings file: anything typed in is moved to the encrypted store and replaced by a reference.
            try
            {
                Config before = Config.Load(); List<NotifyTarget> stored = new List<NotifyTarget>();
                // the Canarytoken address for decoys is remembered the same way, so it does not have to be typed again at every setup
                string decoyMail = tbEmail.Text.Trim(); cfg.DecoyEmail = decoyMail.Length == 0 ? "" : Secrets.Store(cfg, decoyMail);
                foreach (NotifyTarget src in notifyTargets)
                {
                    NotifyTarget s = new NotifyTarget(); s.Type = src.Type; s.When = src.When; s.Details = src.Details; s.Url = src.Url; s.Encrypt = src.Encrypt; s.Key = src.Key; s.NoticeOnFail = src.NoticeOnFail;
                    if (!string.IsNullOrEmpty(src.Key))
                    {
                        string kwhy; string kplain = src.Key.StartsWith("secret:", StringComparison.OrdinalIgnoreCase) ? Secrets.Resolve(before, src.Key, out kwhy) : Secrets.IsReference(src.Key) ? null : src.Key;
                        if (kplain != null) s.Key = Secrets.Store(cfg, kplain);
                    }
                    if (src.Type != "Syslog" || Secrets.IsReference(src.Url))
                    {
                        string why; string plain = (src.Url ?? "").StartsWith("secret:", StringComparison.OrdinalIgnoreCase) ? Secrets.Resolve(before, src.Url, out why) : Secrets.IsReference(src.Url) ? null : src.Url;
                        if (plain != null) s.Url = Secrets.Store(cfg, plain);            // (re)encrypt under the log folder now chosen
                    }
                    stored.Add(s);
                }
                cfg.Notify = stored; Secrets.Prune(cfg, stored.Select(x => x.Url).Concat(stored.Select(x => x.Key)).Concat(new string[] { cfg.DecoyEmail }));
            }
            catch (Exception ex) { Ui.Box("Could not store the notification addresses securely: " + ex.Message, "Grudge"); return; }
            cfg.ScrubSecrets = cbScrub.Checked; cfg.NotifyEnabled = cbNotifyOn.Checked;
            cfg.SoundOn = cbSound.Checked; cfg.SoundRed = tbSoundRed.Text.Trim(); cfg.SoundAmber = tbSoundAmber.Text.Trim();
            cfg.UploadWatch = cbUpload.Checked; cfg.UploadAmberMB = (int)numUpAmber.Value; cfg.UploadRedMB = Math.Max((int)numUpRed.Value, (int)numUpAmber.Value + 1); cfg.UploadWindowMinutes = (int)numUpWin.Value;
            cfg.DismissLimit = (int)numDismiss.Value;
            cfg.LanguageWatch = cbLang.Checked; cfg.LockdownEnabled = cbLockdown.Checked; cfg.LockdownMinutes = (int)numLockdown.Value;
            cfg.AllowedLanguages = tbLangs.Text.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries).Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
            cfg.NotifyEventLog = cbEventLog.Checked; cfg.AgentSecretsKey1 = cbKey1.Checked; cfg.AgentSecretsKey2 = cbKey2.Checked;
            List<string> safe = tbSafe.Lines.Select(l => l.Trim()).Where(l => l.Length > 0).ToList(); if (safe.Count > 0) cfg.SafeReaders = safe;
            List<WatchedLog> logs = new List<WatchedLog>();
            foreach (object o in lbLogs.Items)
            {
                string p = Convert.ToString(o); WatchedLog w = cfg.WatchLogs.FirstOrDefault(x => string.Equals(x.Path, p, StringComparison.OrdinalIgnoreCase));
                if (w == null) { w = new WatchedLog(); w.Path = p; w.Label = Path.GetFileNameWithoutExtension(p); w.Pattern = "ALERT"; w.Level = "Red"; }
                logs.Add(w);
            }
            cfg.WatchLogs = logs;
            InstallOptions opt = new InstallOptions(); opt.UnlockKey = unlockKey; opt.RunTests = cbTests.Checked; opt.InstallRemoteWatch = cbRemoteWatch.Checked; opt.RestorePoint = cbRestore.Checked;
            foreach (KeyValuePair<string, byte[]> pc in pendingCerts) if (cfg.Notify.Any(n => string.Equals(n.Key, "cert:" + pc.Key, StringComparison.OrdinalIgnoreCase))) opt.Certificates[pc.Key] = pc.Value; opt.MakeDecoyFolder = cbFolder.Checked; opt.Email = tbEmail.Text.Trim();
            foreach (object o in lbFolders.Items) opt.PlantFolders.Add(Convert.ToString(o));
            for (int i = 0; i < Decoys.Types.Length; i++) if (clbTypes.GetItemChecked(i)) opt.DecoyTypes.Add(Decoys.Types[i][0]);
            installing = true; Go(InstallPage); next.Enabled = false;
            Thread t = new Thread(delegate()
            {
                int code = 1;
                try { code = Installer.Run(cfg, opt, Report); } catch (Exception ex) { Report("ERROR: " + ex.Message); }
                try { BeginInvoke((Action)delegate { next.Enabled = true; if (code == 0) tbOut.AppendText("\r\nAll good. Grudge is in the tray near the clock; double-click the eye to open it.\r\n"); }); } catch { }
            });
            t.IsBackground = true; t.Start();
        }

        void Report(string line)
        {
            Log.Write("SETUP", line);
            try { BeginInvoke((Action)delegate { tbOut.AppendText(line + "\r\n"); }); } catch { }
        }
    }
}
