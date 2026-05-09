"""
PASSWD::STRENGTH — Security Console
=====================================
A password strength analyser with a dark security-console themed GUI.
Built with customtkinter + tkinter.

Requirements:
    pip install customtkinter

Run:
    python password_strength.py
"""

import tkinter as tk
import customtkinter as ctk
import math
import re
from typing import Tuple

# ── Theme ─────────────────────────────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("green")

# ── Palette ───────────────────────────────────────────────────────────────────
BG      = "#050508"
PANEL   = "#0a0a10"
CARD    = "#0f0f18"
BORDER  = "#1a1a2e"
DIM     = "#2a2a3a"
MUTED   = "#4a5568"
TEXT    = "#c8d0e0"
GREEN   = "#00ff9d"
GREEN2  = "#00cc7a"
RED     = "#ff2d55"
AMBER   = "#ffb300"
BLUE    = "#00b4ff"
CHARTREUSE = "#7fff00"
CODEBG  = "#0c0a09"

# ── Common password list ──────────────────────────────────────────────────────
COMMON_PASSWORDS = {
    'password', '123456', 'qwerty', 'abc123', 'letmein', 'monkey',
    'dragon', 'master', 'sunshine', 'princess', 'welcome', 'shadow',
    'superman', 'iloveyou', 'trustno1', 'football', 'baseball',
    'passw0rd', '12345678', '1234567890', 'admin', 'root', 'login',
    'pass', 'test', 'hello', 'ninja', 'mustang', 'starwars', 'batman',
}

# ── Strength levels ───────────────────────────────────────────────────────────
LEVELS = [
    (0.00, "AWAITING INPUT", "#4a5568", 0),
    (0.01, "CRITICAL",       RED,       1),
    (0.26, "VERY WEAK",      RED,       2),
    (0.41, "WEAK",           AMBER,     3),
    (0.56, "MODERATE",       CHARTREUSE,4),
    (0.71, "STRONG",         GREEN,     5),
    (0.88, "FORTRESS",       BLUE,      6),
]
SCORES = ["—", "01/10", "02/10", "04/10", "06/10", "08/10", "10/10"]


# ══════════════════════════════════════════════════════════════════════════════
# Analyser logic
# ══════════════════════════════════════════════════════════════════════════════

def get_pool(pw: str) -> int:
    pool = 0
    if re.search(r'[a-z]', pw):           pool += 26
    if re.search(r'[A-Z]', pw):           pool += 26
    if re.search(r'[0-9]', pw):           pool += 10
    if re.search(r'[^a-zA-Z0-9]', pw):   pool += 32
    return pool


def calc_entropy(pw: str) -> int:
    pool = get_pool(pw)
    return round(len(pw) * math.log2(pool)) if pool and pw else 0


def crack_time_str(bits: int) -> Tuple[str, str]:
    """Return (human-readable time, color)."""
    guesses = 2 ** bits
    rate    = 1e10
    secs    = guesses / rate
    if secs < 1:          return "< 1 second",         RED
    if secs < 60:         return f"{secs:.0f} seconds", RED
    if secs < 3600:       return f"{secs/60:.0f} minutes", AMBER
    if secs < 86400:      return f"{secs/3600:.1f} hours",  AMBER
    if secs < 2_592_000:  return f"{secs/86400:.0f} days",  CHARTREUSE
    if secs < 31_536_000: return f"{secs/2_592_000:.0f} months", GREEN
    if secs < 3.15e9:     return f"{secs/31_536_000:.0f} years", GREEN
    if secs < 3.15e12:    return f"{secs/3.15e9:.0f} millennia", BLUE
    return "Heat death of universe", BLUE


CRITERIA = [
    ("len8",   "Min. length",    "8+ characters",          lambda p: len(p) >= 8),
    ("len12",  "Strong length",  "12+ characters",          lambda p: len(p) >= 12),
    ("upper",  "Uppercase",      "Contains A–Z",            lambda p: bool(re.search(r'[A-Z]', p))),
    ("lower",  "Lowercase",      "Contains a–z",            lambda p: bool(re.search(r'[a-z]', p))),
    ("digit",  "Digits",         "Contains 0–9",            lambda p: bool(re.search(r'[0-9]', p))),
    ("spec",   "Symbols",        "!@#$%^&* etc.",           lambda p: bool(re.search(r'[^a-zA-Z0-9]', p))),
    ("norep",  "No repeats",     "No 3+ chars in a row",    lambda p: not bool(re.search(r'(.)\1{2,}', p))),
    ("nocom",  "Not common",     "Not in breach list",      lambda p: p.lower() not in COMMON_PASSWORDS),
]

SUGGESTIONS = {
    "len8":  "Use at least 8 characters to meet minimum requirements.",
    "len12": "Extend to 12+ characters for significantly stronger protection.",
    "upper": "Add at least one uppercase letter (A–Z).",
    "lower": "Include at least one lowercase letter (a–z).",
    "digit": "Add at least one digit (0–9).",
    "spec":  "Include special characters like ! @ # $ % ^ & *",
    "norep": "Avoid repeating the same character 3+ times in a row.",
    "nocom": "This password appears in known breach lists — choose another.",
}


def analyse(pw: str) -> dict:
    crits  = [(cid, label, sub, fn(pw)) for cid, label, sub, fn in CRITERIA]
    passed = sum(1 for *_, ok in crits if ok)
    pct    = passed / len(CRITERIA) if pw else 0

    level_idx = 0
    for i, (threshold, *_) in enumerate(LEVELS):
        if pct >= threshold:
            level_idx = i

    _, word, color, segs = LEVELS[level_idx]
    score  = SCORES[level_idx]
    bits   = calc_entropy(pw)
    pool   = get_pool(pw)
    ct, cc = crack_time_str(bits)
    fails  = [(cid, label) for cid, label, sub, ok in crits if not ok]

    return {
        "word":    word,   "color":  color,  "segs":  segs,
        "score":   score,  "bits":   bits,   "pool":  pool,
        "crack":   ct,     "crackc": cc,
        "crits":   crits,  "fails":  fails,
        "passed":  passed, "total":  len(CRITERIA),
    }


# ══════════════════════════════════════════════════════════════════════════════
# GUI
# ══════════════════════════════════════════════════════════════════════════════

class PasswordStrengthApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PASSWD::STRENGTH — Security Console")
        self.geometry("660x820")
        self.minsize(580, 720)
        self.resizable(True, True)
        self.configure(fg_color=BG)

        self._visible = False
        self._crit_widgets = []

        self._build_ui()

    # ── Build UI ──────────────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Top bar ───────────────────────────────────────────────────────────
        topbar = tk.Frame(self, bg=PANEL, bd=0)
        topbar.pack(fill="x", padx=16, pady=(16, 0))

        # Traffic lights
        dots_f = tk.Frame(topbar, bg=PANEL)
        dots_f.pack(side="left", padx=10, pady=8)
        for color in ["#ff5f57", "#ffbd2e", GREEN]:
            tk.Label(dots_f, text="●", font=("Courier", 10),
                     fg=color, bg=PANEL).pack(side="left", padx=3)

        tk.Label(topbar, text="PASSWD::STRENGTH — SECURITY CONSOLE v2.1",
                 font=("Courier", 8, "bold"), fg=MUTED,
                 bg=PANEL).pack(side="left", padx=20, pady=8)

        tk.Label(topbar, text="■ ONLINE",
                 font=("Courier", 8, "bold"), fg=GREEN,
                 bg="#0a1a12", padx=8, pady=4).pack(side="right", padx=10, pady=6)

        # ── Main panel ────────────────────────────────────────────────────────
        main = tk.Frame(self, bg=PANEL, bd=0)
        main.pack(fill="both", expand=True, padx=16, pady=(0, 16))

        inner = tk.Frame(main, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=20, pady=20)

        # ── Input row ─────────────────────────────────────────────────────────
        prompt_f = tk.Frame(inner, bg=PANEL)
        prompt_f.pack(fill="x", pady=(0, 18))

        tk.Label(prompt_f, text="root@sec:~$",
                 font=("Courier", 13, "bold"), fg=GREEN,
                 bg=PANEL).pack(side="left", padx=(0, 10))

        self.pw_var = tk.StringVar()
        self.pw_var.trace_add("write", lambda *_: self._analyse())

        self.pw_entry = tk.Entry(prompt_f, textvariable=self.pw_var,
                                 show="•",
                                 font=("Courier", 13), fg=GREEN,
                                 bg="#0a120e",
                                 insertbackground=GREEN,
                                 relief="flat", bd=0,
                                 highlightthickness=1,
                                 highlightbackground=BORDER,
                                 highlightcolor=GREEN)
        self.pw_entry.pack(side="left", fill="x", expand=True, ipady=8, ipadx=8)
        self.pw_entry.focus_set()

        self.eye_btn = tk.Button(prompt_f, text="◉",
                                  font=("Courier", 12),
                                  fg=MUTED, bg=PANEL,
                                  activeforeground=GREEN,
                                  activebackground=PANEL,
                                  relief="flat", bd=0,
                                  cursor="hand2",
                                  command=self._toggle_vis)
        self.eye_btn.pack(side="left", padx=(6, 0))

        # ── Strength label ────────────────────────────────────────────────────
        meter_hdr = tk.Frame(inner, bg=PANEL)
        meter_hdr.pack(fill="x", pady=(0, 6))

        tk.Label(meter_hdr, text="// THREAT RESISTANCE LEVEL",
                 font=("Courier", 8), fg=MUTED, bg=PANEL).pack(side="left")

        score_f = tk.Frame(meter_hdr, bg=PANEL)
        score_f.pack(side="right")

        self.strength_lbl = tk.Label(score_f, text="AWAITING INPUT",
                                      font=("Courier", 13, "bold"),
                                      fg=MUTED, bg=PANEL)
        self.strength_lbl.pack(side="left")

        self.score_lbl = tk.Label(score_f, text="",
                                   font=("Courier", 11),
                                   fg=MUTED, bg=PANEL)
        self.score_lbl.pack(side="left", padx=(10, 0))

        # ── Segmented bar ─────────────────────────────────────────────────────
        bar_f = tk.Frame(inner, bg=PANEL, height=8)
        bar_f.pack(fill="x", pady=(0, 18))
        bar_f.pack_propagate(False)

        self._seg_frames = []
        for i in range(6):
            seg = tk.Frame(bar_f, bg=DIM, height=8)
            seg.pack(side="left", fill="x", expand=True,
                     padx=(0, 3 if i < 5 else 0))
            self._seg_frames.append(seg)

        # ── Empty state ───────────────────────────────────────────────────────
        self.empty_f = tk.Frame(inner, bg=PANEL)
        self.empty_f.pack(fill="x", pady=20)

        tk.Label(self.empty_f,
                 text="▋ TYPE A PASSWORD ABOVE TO BEGIN ANALYSIS ▋",
                 font=("Courier", 10), fg=DIM, bg=PANEL,
                 wraplength=580, justify="center").pack()
        tk.Label(self.empty_f,
                 text="ALL PROCESSING IS LOCAL — NOTHING IS TRANSMITTED",
                 font=("Courier", 8), fg=MUTED, bg=PANEL).pack(pady=(4, 0))

        # ── Results section ───────────────────────────────────────────────────
        self.results_f = tk.Frame(inner, bg=PANEL)

        # Criteria label
        tk.Label(self.results_f, text="// SECURITY CRITERIA CHECK",
                 font=("Courier", 8), fg=MUTED, bg=PANEL,
                 anchor="w").pack(fill="x", pady=(0, 8))

        # Criteria grid
        self.crit_grid = tk.Frame(self.results_f, bg=PANEL)
        self.crit_grid.pack(fill="x", pady=(0, 14))
        self.crit_grid.columnconfigure(0, weight=1)
        self.crit_grid.columnconfigure(1, weight=1)

        # Build 8 criterion cards
        for i, (cid, label, sub, _) in enumerate(CRITERIA):
            row, col = divmod(i, 2)
            f = tk.Frame(self.crit_grid, bg=CARD,
                         highlightthickness=1,
                         highlightbackground=DIM)
            f.grid(row=row, column=col, padx=(0 if col else 0, 4 if col==0 else 0),
                   pady=3, sticky="ew", ipadx=6, ipady=6)

            ico = tk.Label(f, text="[ ]", font=("Courier", 9, "bold"),
                           fg=MUTED, bg=CARD, width=4)
            ico.pack(side="left", padx=(8, 0))

            tf = tk.Frame(f, bg=CARD)
            tf.pack(side="left", fill="x", expand=True, padx=(6, 8))

            name_lbl = tk.Label(tf, text=label, font=("Courier", 9, "bold"),
                                 fg=TEXT, bg=CARD, anchor="w")
            name_lbl.pack(fill="x")
            sub_lbl = tk.Label(tf, text=sub, font=("Courier", 7),
                                fg=MUTED, bg=CARD, anchor="w")
            sub_lbl.pack(fill="x")

            self._crit_widgets.append((f, ico, name_lbl, sub_lbl))

        # ── Stats row ─────────────────────────────────────────────────────────
        stats_f = tk.Frame(self.results_f, bg=PANEL)
        stats_f.pack(fill="x", pady=(0, 14))
        for i in range(3):
            stats_f.columnconfigure(i, weight=1)

        self.stat_len  = self._stat_box(stats_f, "—", "CHAR LENGTH",  0)
        self.stat_pool = self._stat_box(stats_f, "—", "SYMBOL POOL",  1)
        self.stat_ent  = self._stat_box(stats_f, "—", "ENTROPY BITS", 2)

        # ── Feedback ──────────────────────────────────────────────────────────
        self.feedback_f = tk.Frame(self.results_f, bg=PANEL)
        self.feedback_f.pack(fill="x", pady=(0, 14))

        self.fb_title = tk.Label(self.feedback_f,
                                  text="", font=("Courier", 8, "bold"),
                                  fg=RED, bg=PANEL, anchor="w")
        self.fb_title.pack(fill="x")

        self.fb_list_f = tk.Frame(self.feedback_f, bg=PANEL)
        self.fb_list_f.pack(fill="x")

        # ── Crack time ────────────────────────────────────────────────────────
        crack_f = tk.Frame(self.results_f, bg=DIM, height=1)
        crack_f.pack(fill="x", pady=(0, 10))

        crack_row = tk.Frame(self.results_f, bg=PANEL)
        crack_row.pack(fill="x")

        tk.Label(crack_row,
                 text="// EST. BRUTE-FORCE CRACK TIME (10B guesses/sec)",
                 font=("Courier", 7), fg=MUTED, bg=PANEL).pack(side="left")

        self.crack_lbl = tk.Label(crack_row, text="—",
                                   font=("Courier", 11, "bold"),
                                   fg=MUTED, bg=PANEL)
        self.crack_lbl.pack(side="right")

    # ── Stat box helper ───────────────────────────────────────────────────────

    def _stat_box(self, parent, value, label, col):
        f = tk.Frame(parent, bg=CARD,
                     highlightthickness=1, highlightbackground=DIM)
        f.grid(row=0, column=col,
               padx=(0 if col==0 else 4, 4 if col<2 else 0),
               pady=2, sticky="ew", ipady=8)

        val_lbl = tk.Label(f, text=value,
                            font=("Courier", 18, "bold"),
                            fg=BLUE, bg=CARD)
        val_lbl.pack()
        tk.Label(f, text=label,
                 font=("Courier", 7), fg=MUTED, bg=CARD).pack()
        return val_lbl

    # ── Toggle visibility ─────────────────────────────────────────────────────

    def _toggle_vis(self):
        self._visible = not self._visible
        self.pw_entry.config(show="" if self._visible else "•")
        self.eye_btn.config(text="◎" if self._visible else "◉")

    # ── Analyse ───────────────────────────────────────────────────────────────

    def _analyse(self):
        pw = self.pw_var.get()

        if not pw:
            self._reset_ui()
            return

        r = analyse(pw)
        self.empty_f.pack_forget()
        self.results_f.pack(fill="x")

        # Strength label + score
        self.strength_lbl.config(text=r["word"], fg=r["color"])
        self.score_lbl.config(text=r["score"], fg=r["color"])

        # Segmented bar
        for i, seg in enumerate(self._seg_frames):
            if i < r["segs"]:
                seg.config(bg=r["color"])
            else:
                seg.config(bg=DIM)

        # Criteria cards
        for i, (cid, label, sub, ok) in enumerate(r["crits"]):
            f, ico, name_lbl, sub_lbl = self._crit_widgets[i]
            if ok:
                f.config(highlightbackground=GREEN2,
                         bg="#091510")
                ico.config(text="[✓]", fg=GREEN, bg="#091510")
                name_lbl.config(fg=TEXT, bg="#091510")
                sub_lbl.config(fg=GREEN2, bg="#091510")
            else:
                f.config(highlightbackground=DIM, bg=CARD)
                ico.config(text="[ ]", fg=MUTED, bg=CARD)
                name_lbl.config(fg=MUTED, bg=CARD)
                sub_lbl.config(fg=MUTED, bg=CARD)

        # Stats
        self.stat_len.config(text=str(len(pw)))
        self.stat_pool.config(text=str(r["pool"]))
        self.stat_ent.config(text=str(r["bits"]))

        # Crack time
        self.crack_lbl.config(text=r["crack"], fg=r["crackc"])

        # Feedback
        self._render_feedback(r)

    def _render_feedback(self, r):
        for w in self.fb_list_f.winfo_children():
            w.destroy()

        if not r["fails"]:
            self.fb_title.config(
                text="■ ACCESS GRANTED — All security criteria met.",
                fg=GREEN)
        else:
            self.fb_title.config(
                text=f"// VULNERABILITIES DETECTED ({len(r['fails'])})",
                fg=RED)
            for cid, _ in r["fails"]:
                row = tk.Frame(self.fb_list_f, bg=PANEL)
                row.pack(fill="x", pady=1)
                tk.Label(row, text="⚠", font=("Courier", 9),
                         fg=RED, bg=PANEL).pack(side="left", padx=(0, 6))
                tk.Label(row, text=SUGGESTIONS[cid],
                         font=("Courier", 8), fg="#ff6080",
                         bg=PANEL, anchor="w",
                         wraplength=560, justify="left").pack(side="left", fill="x")

    # ── Reset ─────────────────────────────────────────────────────────────────

    def _reset_ui(self):
        self.results_f.pack_forget()
        self.empty_f.pack(fill="x", pady=20)
        self.strength_lbl.config(text="AWAITING INPUT", fg=MUTED)
        self.score_lbl.config(text="")
        for seg in self._seg_frames:
            seg.config(bg=DIM)
        self.crack_lbl.config(text="—", fg=MUTED)


# ══════════════════════════════════════════════════════════════════════════════
# Entry point
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = PasswordStrengthApp()
    app.mainloop()
