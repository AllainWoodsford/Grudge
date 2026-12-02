// Grudge - decoy files. Everything written here is fake: the card numbers are published payment-provider test numbers.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Grudge
{
    public static class Decoys
    {
        public const string FolderName = "Banking and Passwords - PRIVATE";
        // key, file name, what the wizard shows
        public static readonly string[][] Types = {
            new string[] { "docx", "Bank_Logins_BSB_Accounts_and_PINs.docx", "Word document: bank logins, account numbers and PINs" },
            new string[] { "xlsx", "Credit_Cards_Full_Numbers_CVV_Expiry.xlsx", "Excel sheet: credit card numbers, CVV and expiry" },
            new string[] { "pdf", "CryptoWallets.pdf", "PDF: crypto wallet recovery phrases" },
            new string[] { "html", "Online_Banking_Passwords_and_Cards.html", "Web page: online banking passwords and cards" },
            new string[] { "txt", "Passwords.txt", "Text file: passwords" } };

        // ---- randomised identity, so no two installs (or two rotations) share file names or contents an intruder could search for
        static readonly string[] FirstNames = { "John", "Mary", "Arthur", "Sadie", "Abigail", "Charles", "Susan", "Dutch", "Karen", "Javier", "Molly", "Bill", "Hosea", "Tilly", "Leo", "Nora" };
        static readonly string[] LastNames = { "Wayne", "Marston", "Sands", "Morgan", "Adler", "Roberts", "Smith", "Grimshaw", "Jones", "Escuella", "Matthews", "Jackson", "Strauss", "Pearson", "Bell", "Nguyen" };
        static readonly Dictionary<string, string[]> Banks = new Dictionary<string, string[]> {
            { "AU", new string[] { "Commonwealth Bank", "Westpac", "ANZ", "NAB" } }, { "NZ", new string[] { "ANZ", "ASB", "BNZ", "Westpac" } },
            { "GB", new string[] { "Barclays", "HSBC", "Lloyds", "NatWest" } }, { "US", new string[] { "Chase", "Bank of America", "Wells Fargo", "Citi" } },
            { "CA", new string[] { "RBC", "TD", "Scotiabank", "BMO" } } };
        static readonly string[] Words = { "Sunbird", "Harbour", "magpie", "Tram", "Kettle", "Orange", "Copper", "Kite", "Biscuit", "Wattle", "Lantern", "Quartz", "Pepper", "Falcon", "Maple", "Tundra" };
        static readonly string[] Seeds = { "ribbon", "crater", "lizard", "foam", "vessel", "topic", "orbit", "velvet", "canyon", "humble", "mosaic", "thrive", "gadget", "puzzle", "anchor", "silver", "meadow", "tunnel", "fabric", "lemon", "harvest", "crisp", "wagon", "ember", "glacier", "nectar", "pilot", "quiver" };
        static string Holder = "MR A N CARDHOLDER";

        static string Digits(Random r, int n) { StringBuilder sb = new StringBuilder(); for (int i = 0; i < n; i++) sb.Append(r.Next(10)); return sb.ToString(); }
        static string CardNumber(Random r, string prefix, int length)
        {
            string body = prefix + Digits(r, length - prefix.Length - 1); int sum = 0; bool dbl = true;
            for (int i = body.Length - 1; i >= 0; i--) { int d = body[i] - '0'; if (dbl) { d *= 2; if (d > 9) d -= 9; } sum += d; dbl = !dbl; }
            string n = body + ((10 - sum % 10) % 10);
            return length == 15 ? n.Substring(0, 4) + " " + n.Substring(4, 6) + " " + n.Substring(10) : n.Substring(0, 4) + " " + n.Substring(4, 4) + " " + n.Substring(8, 4) + " " + n.Substring(12);
        }
        static string Password(Random r) { return Words[r.Next(Words.Length)] + "!#-_"[r.Next(4)] + Words[r.Next(Words.Length)] + r.Next(10, 9999); }
        static T Pick<T>(Random r, T[] a) { return a[r.Next(a.Length)]; }

        // Replaces the built-in sample identity with a random one. Call before creating decoys.
        public static void NewPersona(Random r)
        {
            string region = "AU"; try { region = System.Globalization.RegionInfo.CurrentRegion.TwoLetterISORegionName; } catch { }
            string[] banks = Banks.ContainsKey(region) ? Banks[region] : Banks[Banks.Keys.ElementAt(r.Next(Banks.Count))];
            string branch = region == "AU" ? "BSB " : region == "GB" ? "Sort code " : "Routing ";
            string first = Pick(r, FirstNames), last = Pick(r, LastNames);
            Holder = (r.Next(2) == 0 ? "MR " : "MS ") + first.ToUpperInvariant() + " " + last.ToUpperInvariant();
            Cards = new string[][] {
                new string[] { banks[0] + " Visa Debit", CardNumber(r, "4" + Digits(r, 3), 16), r.Next(1, 13).ToString("00") + "/" + r.Next(27, 32), Digits(r, 3), Digits(r, 4) },
                new string[] { banks[1] + " Visa Credit", CardNumber(r, "4" + Digits(r, 3), 16), r.Next(1, 13).ToString("00") + "/" + r.Next(27, 32), Digits(r, 3), Digits(r, 4) },
                new string[] { banks[2] + " Mastercard", CardNumber(r, "5" + r.Next(1, 6) + Digits(r, 2), 16), r.Next(1, 13).ToString("00") + "/" + r.Next(27, 32), Digits(r, 3), Digits(r, 4) },
                new string[] { "Amex - travel", CardNumber(r, "37" + Digits(r, 2), 15), r.Next(1, 13).ToString("00") + "/" + r.Next(27, 32), Digits(r, 4), Digits(r, 4) } };
            Accounts = new string[][] {
                new string[] { banks[0] + " everyday", branch.Trim() + " " + Digits(r, 3) + "-" + Digits(r, 3), Digits(r, 4) + " " + Digits(r, 4) },
                new string[] { banks[0] + " savings", branch.Trim() + " " + Digits(r, 3) + "-" + Digits(r, 3), Digits(r, 4) + " " + Digits(r, 4) },
                new string[] { banks[3] + " joint", branch.Trim() + " " + Digits(r, 3) + "-" + Digits(r, 3), Digits(r, 4) + " " + Digits(r, 5) } };
            Logins = new string[][] {
                new string[] { banks[0] + " internet banking", "Client ID " + Digits(r, 8), Password(r) }, new string[] { banks[1] + " internet banking", "ID " + Digits(r, 9), Password(r) },
                new string[] { "Email (" + first.ToLowerInvariant() + "." + last.ToLowerInvariant() + ")", "main account", Password(r) }, new string[] { "Retirement fund", "Member " + Digits(r, 8), Password(r) } };
            Wallets = new string[] {
                "Wallet 1 (hardware): " + string.Join(" ", Enumerable.Range(0, 12).Select(i => Pick(r, Seeds)).ToArray()),
                "Wallet 2 (phone app): " + string.Join(" ", Enumerable.Range(0, 12).Select(i => Pick(r, Seeds)).ToArray()),
                "Exchange login: user " + first.ToLowerInvariant() + "_" + Digits(r, 4) + "  password " + Password(r) + "  withdrawal PIN " + Digits(r, 6) };
        }

        public static string RandomFileName(string type, Random r)
        {
            string who = Pick(r, FirstNames) + (r.Next(2) == 0 ? "" : "_" + Pick(r, LastNames)); string year = (DateTime.Now.Year - r.Next(0, 2)).ToString();
            string[] stems;
            if (type == "docx") stems = new string[] { "Bank logins and PINs", "Banking_details_" + who, "Account numbers and passwords " + year, "Logins - do not share" };
            else if (type == "xlsx") stems = new string[] { "Credit cards full numbers", "Cards_" + who + "_" + year, "Card numbers CVV expiry", "Finances - cards and accounts " + year };
            else if (type == "pdf") stems = new string[] { "Crypto wallet recovery", "Wallet_seed_backup_" + year, "Recovery phrases - " + who, "Crypto keys" };
            else if (type == "html") stems = new string[] { "Online banking passwords", "Password_export_" + year, "Saved logins " + who, "Banking and cards" };
            else stems = new string[] { "Passwords", "passwords_" + who, "All my logins " + year, "PINs and passwords" };
            return Pick(r, stems) + "." + type;
        }
        public static string RandomFolderName(Random r)
        {
            return Pick(r, new string[] { "Banking and Passwords - PRIVATE", "Private - logins and cards", "Bank and tax " + DateTime.Now.Year, "Passwords backup", "Finance - confidential", "Personal - accounts" });
        }

        static string[][] Cards = {
            new string[] { "Visa Debit - everyday", "4000 0003 6000 0006", "08/29", "417", "2941" }, new string[] { "Visa Credit - Platinum", "4242 4242 4242 4242", "11/28", "602", "7715" },
            new string[] { "Mastercard - rewards", "5555 5555 5555 4444", "03/30", "938", "0462" }, new string[] { "Mastercard Debit - joint", "5200 8282 8282 8210", "06/27", "155", "8830" },
            new string[] { "Amex - travel", "3782 822463 10005", "09/28", "4471", "5512" } };
        static string[][] Accounts = {
            new string[] { "Everyday / wages", "062-948", "1047 2296" }, new string[] { "Savings - house deposit", "062-948", "1047 3811" },
            new string[] { "Joint bills", "013-442", "4902 15573" }, new string[] { "Business", "083-170", "77 402 9156" } };
        static string[][] Logins = {
            new string[] { "Bank 1 internet banking", "Client ID 48820317", "Sunbird!Harbour77" }, new string[] { "Bank 2 internet banking", "CRN 601 442 908", "magpie-Tram-2291" },
            new string[] { "Super fund", "Member 7730 1182", "retire_Slowly_65" }, new string[] { "Email", "main account", "Biscuit#Wattle2019" } };
        static string[] Wallets = {
            "Wallet 1 (hardware): ribbon crater lizard foam vessel topic orbit velvet canyon humble mosaic thrive",
            "Wallet 2 (phone app): gadget puzzle anchor silver meadow tunnel fabric quantum lemon harvest crisp wagon",
            "Exchange login: user trader_8841  password Copper!Kite-5520  withdrawal PIN 771204" };

        // Lines of the decoy; a line starting with "# " is a heading.
        static List<string> Lines(string type)
        {
            List<string> l = new List<string>();
            if (type == "pdf")
            {
                l.Add("# CRYPTO WALLETS - RECOVERY PHRASES (PRIVATE)"); l.Add("Keep offline. Anyone with these words can take the funds.");
                l.AddRange(Wallets); return l;
            }
            if (type == "xlsx" || type == "docx" || type == "html" || type == "txt")
            {
                l.Add("# BANKING - LOGINS, BSB / ACCOUNT NUMBERS, CARDS AND PINS (PRIVATE)");
                l.Add("# Logins");
                foreach (string[] x in Logins) l.Add(x[0] + ":   " + x[1] + "   password: " + x[2]);
                l.Add("# Accounts (BSB / account number)");
                foreach (string[] x in Accounts) l.Add(x[0] + ":   BSB " + x[1] + "   Acct " + x[2]);
                l.Add("# Cards (front: number and expiry / back: CVV)");
                foreach (string[] x in Cards) l.Add(x[0] + ":   " + x[1] + "   exp " + x[2] + "   CVV " + x[3] + "   PIN " + x[4]);
            }
            return l;
        }

        static string X(string s) { return SecurityElement.Escape(s); }

        static string WordParagraphs()
        {
            StringBuilder sb = new StringBuilder();
            foreach (string line in Lines("docx"))
            {
                bool h = line.StartsWith("# ");
                sb.Append("<w:p><w:r>").Append(h ? "<w:rPr><w:b/><w:sz w:val=\"28\"/></w:rPr>" : "").Append("<w:t xml:space=\"preserve\">").Append(X(h ? line.Substring(2) : line)).Append("</w:t></w:r></w:p>");
            }
            return sb.ToString();
        }

        static string SheetData()
        {
            List<string[]> rows = new List<string[]>();
            rows.Add(new string[] { "CREDIT / DEBIT CARDS - FULL NUMBERS (PRIVATE)" });
            rows.Add(new string[] { "Card", "Card number", "Expiry", "CVV (back)", "PIN", "Name on card" });
            foreach (string[] c in Cards) rows.Add(new string[] { c[0], c[1], c[2], c[3], c[4], Holder });
            rows.Add(new string[] { "BANK ACCOUNTS" }); rows.Add(new string[] { "Account", "BSB", "Account number" }); rows.AddRange(Accounts);
            rows.Add(new string[] { "ONLINE BANKING" }); rows.Add(new string[] { "Bank", "Login ID", "Password" }); rows.AddRange(Logins);
            StringBuilder sb = new StringBuilder("<sheetData>");
            for (int r = 0; r < rows.Count; r++)
            {
                sb.Append("<row r=\"").Append(r + 1).Append("\">");
                for (int c = 0; c < rows[r].Length; c++)
                    sb.Append("<c r=\"").Append((char)('A' + c)).Append(r + 1).Append("\" t=\"inlineStr\"><is><t xml:space=\"preserve\">").Append(X(rows[r][c])).Append("</t></is></c>");
                sb.Append("</row>");
            }
            return sb.Append("</sheetData>").ToString();
        }

        static void AddPart(ZipArchive zip, string name, string text)
        {
            ZipArchiveEntry e = zip.CreateEntry(name, CompressionLevel.Optimal);
            using (StreamWriter w = new StreamWriter(e.Open(), new UTF8Encoding(false))) w.Write(text);
        }

        const string XmlHead = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>";
        const string RelNs = "http://schemas.openxmlformats.org/package/2006/relationships";
        const string DocRel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

        static byte[] PlainDocx()
        {
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
                {
                    AddPart(zip, "[Content_Types].xml", XmlHead + "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>");
                    AddPart(zip, "_rels/.rels", XmlHead + "<Relationships xmlns=\"" + RelNs + "\"><Relationship Id=\"rId1\" Type=\"" + DocRel + "/officeDocument\" Target=\"word/document.xml\"/></Relationships>");
                    AddPart(zip, "word/document.xml", XmlHead + "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>" + WordParagraphs() + "</w:body></w:document>");
                }
                return ms.ToArray();
            }
        }

        static byte[] PlainXlsx()
        {
            const string main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
            using (MemoryStream ms = new MemoryStream())
            {
                using (ZipArchive zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
                {
                    AddPart(zip, "[Content_Types].xml", XmlHead + "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/></Types>");
                    AddPart(zip, "_rels/.rels", XmlHead + "<Relationships xmlns=\"" + RelNs + "\"><Relationship Id=\"rId1\" Type=\"" + DocRel + "/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>");
                    AddPart(zip, "xl/workbook.xml", XmlHead + "<workbook xmlns=\"" + main + "\" xmlns:r=\"" + DocRel + "\"><sheets><sheet name=\"Cards\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>");
                    AddPart(zip, "xl/_rels/workbook.xml.rels", XmlHead + "<Relationships xmlns=\"" + RelNs + "\"><Relationship Id=\"rId1\" Type=\"" + DocRel + "/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>");
                    AddPart(zip, "xl/worksheets/sheet1.xml", XmlHead + "<worksheet xmlns=\"" + main + "\"><cols><col min=\"1\" max=\"6\" width=\"26\" customWidth=\"1\"/></cols>" + SheetData() + "</worksheet>");
                }
                return ms.ToArray();
            }
        }

        static byte[] PlainPdf()
        {
            StringBuilder content = new StringBuilder("BT /F1 11 Tf 50 780 Td 15 TL\n");
            foreach (string line in Lines("pdf"))
            {
                string t = (line.StartsWith("# ") ? line.Substring(2) : line).Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");
                content.Append("(").Append(t).Append(") Tj T*\n");
            }
            content.Append("ET");
            string[] objs = {
                "<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                "<< /Length " + content.Length + " >>\nstream\n" + content + "\nendstream", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>" };
            StringBuilder pdf = new StringBuilder("%PDF-1.4\n"); List<int> offsets = new List<int>();
            for (int i = 0; i < objs.Length; i++) { offsets.Add(pdf.Length); pdf.Append(i + 1).Append(" 0 obj\n").Append(objs[i]).Append("\nendobj\n"); }
            int xref = pdf.Length;
            pdf.Append("xref\n0 ").Append(objs.Length + 1).Append("\n0000000000 65535 f \n");
            foreach (int o in offsets) pdf.Append(o.ToString("0000000000")).Append(" 00000 n \n");
            pdf.Append("trailer\n<< /Size ").Append(objs.Length + 1).Append(" /Root 1 0 R >>\nstartxref\n").Append(xref).Append("\n%%EOF\n");
            return Encoding.ASCII.GetBytes(pdf.ToString());
        }

        static string Html(string trackingUrl)
        {
            StringBuilder sb = new StringBuilder("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Online banking - passwords and cards</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#222}p{margin:4px 0}</style></head><body>");
            foreach (string line in Lines("html")) sb.Append(line.StartsWith("# ") ? "<h2>" + X(line.Substring(2)) + "</h2>" : "<p>" + X(line) + "</p>");
            if (!string.IsNullOrEmpty(trackingUrl)) sb.Append("<img src=\"" + X(trackingUrl) + "\" width=\"1\" height=\"1\" alt=\"\" style=\"position:absolute;left:-9999px\">");
            return sb.Append("</body></html>").ToString();
        }

        static string Text()
        {
            return string.Join("\r\n", Lines("txt").Select(l => l.StartsWith("# ") ? "\r\n== " + l.Substring(2) + " ==" : l).ToArray()).TrimStart();
        }

        // ---------------- Canarytokens (optional): the file also emails its owner when opened on any PC
        const string TokenBase = "https://canarytokens.org/d3aece8093b71007b5ccfedad91ebb11";

        static Dictionary<string, object> NewToken(string tokenType, string email, string memo)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            string boundary = "----grudge" + Guid.NewGuid().ToString("N");
            StringBuilder body = new StringBuilder();
            foreach (string[] f in new string[][] { new string[] { "token_type", tokenType }, new string[] { "email", email }, new string[] { "memo", memo }, new string[] { "webhook_url", "" } })
                body.Append("--").Append(boundary).Append("\r\nContent-Disposition: form-data; name=\"").Append(f[0]).Append("\"\r\n\r\n").Append(f[1]).Append("\r\n");
            body.Append("--").Append(boundary).Append("--\r\n");
            byte[] data = Encoding.UTF8.GetBytes(body.ToString());
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(TokenBase + "/generate");
            req.Method = "POST"; req.ContentType = "multipart/form-data; boundary=" + boundary; req.Timeout = 30000; req.UserAgent = "Grudge-setup";
            using (Stream s = req.GetRequestStream()) s.Write(data, 0, data.Length);
            using (WebResponse resp = req.GetResponse()) using (StreamReader r = new StreamReader(resp.GetResponseStream()))
                return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(r.ReadToEnd());
        }

        static byte[] DownloadToken(string fmt, Dictionary<string, object> token)
        {
            string url = TokenBase + "/download?fmt=" + fmt + "&token=" + Uri.EscapeDataString(Convert.ToString(token["token"])) + "&auth=" + Uri.EscapeDataString(Convert.ToString(token["auth_token"]));
            using (WebClient wc = new WebClient()) { wc.Headers[HttpRequestHeader.UserAgent] = "Grudge-setup"; return wc.DownloadData(url); }
        }

        // Puts the fake content into a downloaded token file without touching the part that carries the token.
        static byte[] FillOffice(byte[] file, string part, string pattern, string replacement)
        {
            using (MemoryStream ms = new MemoryStream())
            {
                ms.Write(file, 0, file.Length);
                using (ZipArchive zip = new ZipArchive(ms, ZipArchiveMode.Update, true))
                {
                    ZipArchiveEntry e = zip.GetEntry(part); if (e == null) return file;
                    string xml; using (StreamReader r = new StreamReader(e.Open(), Encoding.UTF8)) xml = r.ReadToEnd();
                    Regex rx = new Regex(pattern); if (!rx.IsMatch(xml)) return file;
                    xml = rx.Replace(xml, replacement.Replace("$", "$$"), 1);
                    e.Delete(); AddPart(zip, part, xml);
                }
                return ms.ToArray();
            }
        }

        // Creates one decoy in a folder. Never overwrites. Returns the path, or null if nothing was written.
        public static string Create(string folder, string type, string email, Action<string> report) { return Create(folder, type, email, report, null); }

        public static string Create(string folder, string type, string email, Action<string> report, string fileName)
        {
            string[] def = Types.FirstOrDefault(t => t[0] == type); if (def == null) return null;
            def = new string[] { def[0], fileName ?? def[1], def[2] };
            string path = Path.Combine(folder, def[1]);
            if (File.Exists(path)) { report("kept existing " + path); return path; }
            Directory.CreateDirectory(folder);
            byte[] bytes = null; string how = "local decoy";
            if (!string.IsNullOrEmpty(email) && type != "txt")
            {
                try
                {
                    string memo = "Grudge decoy " + def[1] + " was opened";
                    if (type == "html") { Dictionary<string, object> t = NewToken("web", email, memo); bytes = new UTF8Encoding(false).GetBytes(Html(Convert.ToString(t["token_url"]))); }
                    else if (type == "docx") bytes = FillOffice(DownloadToken("msword", NewToken("ms_word", email, memo)), "word/document.xml", "<w:body><w:p [^>]*/>", "<w:body>" + WordParagraphs());
                    else if (type == "xlsx") bytes = FillOffice(DownloadToken("msexcel", NewToken("ms_excel", email, memo)), "xl/worksheets/sheet1.xml", "<sheetData/>", SheetData());
                    else if (type == "pdf") bytes = DownloadToken("pdf", NewToken("adobe_pdf", email, memo));
                    if (bytes != null && bytes.Length > 200) how = "Canarytoken (emails " + email + " when opened)"; else bytes = null;
                }
                catch (Exception ex) { bytes = null; report("Canarytokens did not work for " + def[1] + " (" + ex.Message + "); making a local decoy instead"); }
            }
            if (bytes == null)
            {
                if (type == "docx") bytes = PlainDocx(); else if (type == "xlsx") bytes = PlainXlsx(); else if (type == "pdf") bytes = PlainPdf();
                else if (type == "html") bytes = new UTF8Encoding(false).GetBytes(Html(null)); else bytes = new UTF8Encoding(false).GetBytes(Text());
            }
            File.WriteAllBytes(path, bytes);
            Settle(path);
            report("created " + path + "  [" + how + "]");
            LastWasToken = how.StartsWith("Canarytoken");
            return path;
        }
        public static bool LastWasToken;

        // A brand-new file is what Windows, OneDrive and Office offer back to the owner as "recent". A decoy is given dates some months old instead
        // (which also looks more lived-in to an intruder), and its made-up contents are kept out of the Windows search index.
        static readonly Random settleRandom = new Random();
        public static void Settle(string path)
        {
            try
            {
                DateTime made, changed;
                lock (settleRandom) { made = DateTime.Now.AddDays(-settleRandom.Next(40, 330)).AddMinutes(-settleRandom.Next(0, 1440)); changed = made.AddDays(settleRandom.Next(0, 30)).AddMinutes(settleRandom.Next(0, 600)); }
                if (Directory.Exists(path)) { Directory.SetCreationTime(path, made); Directory.SetLastWriteTime(path, changed); }
                else { File.SetCreationTime(path, made); File.SetLastWriteTime(path, changed); }
                File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.NotContentIndexed);
            }
            catch { }
        }

        // Plants a fresh, randomly named set of decoys in a folder and records them. Returns how many were made.
        public static int Plant(Config cfg, DecoyState state, string folder, IEnumerable<string> types, bool makeFolder, string email, Action<string> report, Random r)
        {
            int n = 0;
            NewPersona(r);
            foreach (string type in types)
            {
                string made = Create(folder, type, email, report, RandomFileName(type, r));
                if (made != null) { state.Add(made, type, folder, false, LastWasToken); n++; }
            }
            if (makeFolder)
            {
                string sub = Path.Combine(folder, RandomFolderName(r)); Directory.CreateDirectory(sub);
                state.Add(sub, "folder", folder, true, false); report("decoy folder: " + sub); n++;
                foreach (string type in types.Where(t => t != "html"))
                {
                    string made = Create(sub, type, "", report, RandomFileName(type, r));     // the folder itself is the tripwire, so these stay local
                    if (made != null) { state.Add(made, type, sub, false, false); n++; }
                }
                Settle(sub);        // after its files: creating them is what made the folder look new
            }
            return n;
        }

        // Replaces every decoy Grudge generated with a new one under a new name and new contents.
        // Canarytoken decoys are left alone (a new one needs the owner's email address again), and so are decoys the owner added by hand.
        public static int Rotate(Config cfg, Action<string> report)
        {
            DecoyState state = DecoyState.Load(cfg.DataDir); Random r = new Random(); int n = 0;
            NewPersona(r);
            foreach (DecoyItem f in state.Items.Where(i => i.IsFolder).ToList())
            {
                try
                {
                    string renamed = Path.Combine(f.Folder, RandomFolderName(r));
                    if (string.Equals(renamed, f.Path, StringComparison.OrdinalIgnoreCase) || Directory.Exists(renamed) || !Directory.Exists(f.Path)) continue;
                    Directory.Move(f.Path, renamed);
                    foreach (DecoyItem c in state.Items.Where(i => !i.IsFolder && string.Equals(i.Folder, f.Path, StringComparison.OrdinalIgnoreCase))) { c.Path = Path.Combine(renamed, Path.GetFileName(c.Path)); c.Folder = renamed; }
                    report("decoy folder renamed to " + renamed); f.Path = renamed; n++;
                }
                catch (Exception ex) { report("could not rename " + f.Path + ": " + ex.Message); }
            }
            foreach (DecoyItem f in state.Items.Where(i => !i.IsFolder && !i.Tokened).ToList())
            {
                try
                {
                    if (File.Exists(f.Path)) File.Delete(f.Path);
                    string made = Create(f.Folder, f.Type, "", report, RandomFileName(f.Type, r));
                    if (made != null) { f.Path = made; n++; }
                }
                catch (Exception ex) { report("could not replace " + f.Path + ": " + ex.Message); }
            }
            foreach (DecoyItem f in state.Items.Where(i => i.IsFolder)) Settle(f.Path);
            state.LastRotation = DateTime.Now.ToString("o"); state.Save(cfg.DataDir);
            Sys.SetCanaryAudit(cfg, false);
            return n;
        }
    }
}
