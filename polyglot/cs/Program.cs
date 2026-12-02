// CipherVault - C# host (WinForms, Copper Spice)
// Generated shell; reads project.json one level up from the exe.
// Build: csc /nologo /target:exe /out:cs/app.exe /r:System.Windows.Forms.dll ^
//            /r:System.Drawing.dll cs/Program.cs
using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

static class Program
{
    [DllImport("kernel32.dll")]
    static extern bool FreeConsole();

    static string TryPath(string p)
    {
        try { return Path.GetFullPath(p); }
        catch (Exception) { return p; }
    }

    static string Manifest()
    {
        string beside = TryPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
                                             "..", "project.json"));
        if (File.Exists(beside)) return beside;
        return TryPath("../project.json");
    }

    static string Grab(string t, string key)
    {
        string k = "\"" + key + "\"";
        int i = t.IndexOf(k, StringComparison.Ordinal);
        if (i < 0) return null;
        int c = t.IndexOf(':', i + k.Length);
        if (c < 0) return null;
        int q1 = t.IndexOf('"', c);
        if (q1 < 0) return null;
        int q2 = t.IndexOf('"', q1 + 1);
        if (q2 < 0) return null;
        return t.Substring(q1 + 1, q2 - q1 - 1);
    }

    static int Selftest()
    {
        string path = Manifest();
        Console.WriteLine("selftest: manifest = " + path);
        string text;
        try { text = File.ReadAllText(path); }
        catch (Exception e)
        {
            Console.WriteLine("  FAILED " + e.GetType().Name + ": " + e.Message);
            return 1;
        }
        string name = Grab(text, "name");
        string version = Grab(text, "version");
        Console.WriteLine("  name    = " + name);
        Console.WriteLine("  version = " + version);
        bool ok = name != null && version != null;
        Console.WriteLine(ok ? "  OK" : "  FAILED");
        return ok ? 0 : 1;
    }

    static int Gui()
    {
        FreeConsole();
        string name = "CipherVault";
        string version = "?";
        try
        {
            string t = File.ReadAllText(Manifest());
            string n = Grab(t, "name");
            string v = Grab(t, "version");
            if (n != null) name = n;
            if (v != null) version = v;
        }
        catch (Exception) { }

        Application.EnableVisualStyles();
        Form f = new Form();
        f.Text = name + " - " + version;
        f.ClientSize = new Size(760, 520);
        f.StartPosition = FormStartPosition.CenterScreen;
        f.BackColor = Color.FromArgb(20, 16, 12);
        f.FormBorderStyle = FormBorderStyle.FixedSingle;

        Label title = new Label();
        title.Text = name;
        title.Font = new Font("Segoe UI", 24f, FontStyle.Bold);
        title.ForeColor = Color.FromArgb(232, 163, 61);
        title.BackColor = Color.Transparent;
        title.AutoSize = true;
        title.Location = new Point(28, 24);

        Label sub = new Label();
        sub.Text = "version " + version + " - C# host - Copper Spice";
        sub.Font = new Font("Segoe UI", 9f);
        sub.ForeColor = Color.FromArgb(168, 147, 131);
        sub.BackColor = Color.Transparent;
        sub.AutoSize = true;
        sub.Location = new Point(30, 80);

        Label body = new Label();
        body.Text = "Generated shell. Replace this panel with the real UI for this project.";
        body.Font = new Font("Segoe UI", 10.5f);
        body.ForeColor = Color.FromArgb(242, 232, 218);
        body.BackColor = Color.Transparent;
        body.AutoSize = true;
        body.Location = new Point(30, 124);

        f.Controls.Add(title);
        f.Controls.Add(sub);
        f.Controls.Add(body);
        Application.Run(f);
        return 0;
    }

    [STAThread]
    static int Main(string[] args)
    {
        foreach (string a in args)
        {
            if (a == "--selftest") return Selftest();
        }
        return Gui();
    }
}
