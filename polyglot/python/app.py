#!/usr/bin/env python
"""CipherVault — PyQt5 host (Copper Spice).

Generated shell. Reads ../project.json so it cannot drift from the other four
implementations. Selftest proves the packaged build can read its manifest.
"""
import json, sys
from pathlib import Path

from gc_qt_theme import apply_theme  # gc-theme
HERE = Path(__file__).resolve().parent
MANIFEST = HERE.parent / "project.json"

T = {"bg": "#14100c", "surface": "#1d1712", "raised": "#262019", "raised2": "#2f2721", "line": "#3a3029", "text": "#f2e8da", "muted": "#a89383", "dim": "#7a6959", "accent": "#c87f3f", "accent2": "#e8a33d", "warn": "#e2803a", "bad": "#cf4a4a"}

QSS = """
QWidget {
    background: #14100c;
    color: #f2e8da;
    font-family: "Segoe UI", sans-serif;
    font-size: 10pt;
}
QLabel#title { font-size: 19pt; font-weight: 600; color: #e8a33d; }
QLabel#sub   { color: #a89383; font-size: 9pt; }
QLabel#body  { color: #f2e8da; font-size: 11pt; }
"""


def load():
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def selftest():
    m = load()
    print(f"selftest: manifest = {MANIFEST}")
    print(f"  name    = {m.get('name')}")
    print(f"  version = {m.get('version')}")
    print(f"  langs   = {','.join(m.get('languages', []))}")
    ok = bool(m.get("name")) and bool(m.get("version"))
    print("  OK" if ok else "  FAILED")
    return 0 if ok else 1


def gui():
    from PyQt5.QtWidgets import QApplication, QLabel, QVBoxLayout, QWidget
    m = load()
    app = QApplication(sys.argv)
    apply_theme(app, 'dark')  # gc-theme
    app.setStyleSheet(gc_compose(QSS))  # gc-theme
    w = QWidget()
    w.setWindowTitle(f"{m['name']} — {m['version']}")
    w.resize(760, 520)
    v = QVBoxLayout(w)
    t = QLabel(m["name"]); t.setObjectName("title")
    s = QLabel(f"version {m['version']} · PyQt5 host · Copper Spice"); s.setObjectName("sub")
    b = QLabel("Generated shell. Replace this panel with the real UI for this project.")
    b.setObjectName("body"); b.setWordWrap(True)
    v.addWidget(t); v.addWidget(s); v.addWidget(b); v.addStretch(1)
    w.show()
    return app.exec_()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(selftest())
    raise SystemExit(gui())

# gc-theme: shim used by the wrapped setStyleSheet call above
def gc_compose(own_qss, widget=None):  # gc-theme
    """Prepend the shared theme to a widget's own stylesheet."""
    from gc_qt_theme import stylesheet
    return stylesheet('dark') + "\n" + (own_qss or "")
