// CipherVault — Java/Swing host (Copper Spice)
// Generated shell; reads project.json one level up from the compiled classes.
// Build: javac -d java java/App.java     Run: java -cp java App [--selftest]
import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class App {
    static File classesDir() {
        try {
            File self = new File(App.class.getProtectionDomain().getCodeSource()
                    .getLocation().toURI());
            return self.isDirectory() ? self : self.getParentFile();
        } catch (Exception e) {
            return new File(".");
        }
    }

    static File manifest() {
        File up = classesDir().getParentFile();
        File beside = (up == null) ? null : new File(up, "project.json");
        if (beside != null && beside.exists()) return beside;
        return new File("../project.json");
    }

    static String grab(String t, String key) {
        String k = "\"" + key + "\"";
        int i = t.indexOf(k);
        if (i < 0) return null;
        int c = t.indexOf(':', i + k.length());
        if (c < 0) return null;
        int q1 = t.indexOf('"', c);
        if (q1 < 0) return null;
        int q2 = t.indexOf('"', q1 + 1);
        if (q2 < 0) return null;
        return t.substring(q1 + 1, q2);
    }

    static String read(File f) throws IOException {
        return new String(Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
    }

    static int selftest() {
        File f = manifest();
        System.out.println("selftest: manifest = " + f.getAbsolutePath());
        String text;
        try {
            text = read(f);
        } catch (IOException e) {
            System.out.println("  FAILED " + e.getClass().getSimpleName() + ": " + e.getMessage());
            return 1;
        }
        String name = grab(text, "name");
        String version = grab(text, "version");
        System.out.println("  name    = " + name);
        System.out.println("  version = " + version);
        boolean ok = name != null && version != null;
        System.out.println(ok ? "  OK" : "  FAILED");
        return ok ? 0 : 1;
    }

    static void gui() {
        String name = "CipherVault";
        String version = "?";
        try {
            String t = read(manifest());
            String n = grab(t, "name");
            String v = grab(t, "version");
            if (n != null) name = n;
            if (v != null) version = v;
        } catch (IOException e) {
            // keep the generated defaults
        }
        JFrame frame = new JFrame(name + " - " + version);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setSize(760, 520);
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBackground(new Color(20, 16, 12));
        p.setBorder(BorderFactory.createEmptyBorder(26, 28, 26, 28));

        JLabel title = new JLabel(name);
        title.setFont(new Font("Segoe UI", Font.BOLD, 24));
        title.setForeground(new Color(232, 163, 61));
        JLabel sub = new JLabel("version " + version + " - Java/Swing host - Copper Spice");
        sub.setFont(new Font("Segoe UI", Font.PLAIN, 12));
        sub.setForeground(new Color(168, 147, 131));
        JLabel body = new JLabel("<html>Generated shell. Replace this panel with the real UI "
                + "for this project.</html>");
        body.setFont(new Font("Segoe UI", Font.PLAIN, 14));
        body.setForeground(new Color(242, 232, 218));

        p.add(title);
        p.add(Box.createVerticalStrut(6));
        p.add(sub);
        p.add(Box.createVerticalStrut(18));
        p.add(body);
        frame.setContentPane(p);
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    public static void main(String[] args) {
        for (String a : args) {
            if ("--selftest".equals(a)) System.exit(selftest());
        }
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception e) {
            // system LAF is optional
        }
        SwingUtilities.invokeLater(new Runnable() {
            public void run() { gui(); }
        });
    }
}
