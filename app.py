"""ElderGuard desktop app - paste a link, see whether it looks safe."""

import threading
import tkinter as tk
from tkinter import ttk

from elderguard import analyze

COLORS = {"pass": "#2e7d32", "warn": "#ef6c00", "fail": "#c62828", "skip": "#757575"}
LABELS = {"pass": "PASS", "warn": "CHECK", "fail": "FAIL", "skip": "SKIP"}
VERDICT_COLOR = {"Safe": "#2e7d32", "Suspicious": "#ef6c00", "Dangerous": "#c62828"}


class App:
    def __init__(self, root):
        root.title("ElderGuard")
        root.geometry("640x620")
        root.configure(bg="#f4f5f7")

        tk.Label(root, text="ElderGuard", font=("Helvetica", 22, "bold"),
                 bg="#f4f5f7", fg="#1f2933").pack(pady=(18, 0))
        tk.Label(root, text="Check a link before you click it.",
                 bg="#f4f5f7", fg="#52606d").pack()

        row = tk.Frame(root, bg="#f4f5f7")
        row.pack(fill="x", padx=20, pady=16)
        self.entry = tk.Entry(row, font=("Helvetica", 13))
        self.entry.pack(side="left", fill="x", expand=True, ipady=6)
        self.entry.bind("<Return>", lambda e: self.start())
        tk.Button(row, text="Analyze", command=self.start,
                  bg="#2563eb", fg="white", font=("Helvetica", 12, "bold"),
                  relief="flat", padx=18).pack(side="left", padx=(10, 0))

        self.online = tk.BooleanVar()
        tk.Checkbutton(root, text="Also query online databases (needs API keys)",
                       variable=self.online, bg="#f4f5f7", fg="#52606d").pack()

        self.banner = tk.Label(root, text="", font=("Helvetica", 16, "bold"),
                               bg="#f4f5f7")
        self.banner.pack(pady=10)

        self.results = tk.Frame(root, bg="#f4f5f7")
        self.results.pack(fill="both", expand=True, padx=20, pady=(0, 16))

    def start(self):
        url = self.entry.get().strip()
        if not url:
            return
        self.banner.config(text="Analyzing...", fg="#52606d")
        self._clear()
        threading.Thread(target=self._work, args=(url,), daemon=True).start()

    def _work(self, url):
        result = analyze(url, online=self.online.get())
        self.banner.after(0, lambda: self._show(result))

    def _show(self, result):
        self.banner.config(text=result.verdict, fg=VERDICT_COLOR[result.verdict])
        for c in result.checks:
            self._row(c)

    def _row(self, check):
        frame = tk.Frame(self.results, bg="white", highlightbackground="#e1e4e8",
                         highlightthickness=1)
        frame.pack(fill="x", pady=3)
        tk.Label(frame, text=LABELS[check.status], width=7, fg="white",
                 bg=COLORS[check.status], font=("Helvetica", 9, "bold")).pack(side="left", ipady=6)
        text = tk.Frame(frame, bg="white")
        text.pack(side="left", fill="x", expand=True, padx=10, pady=4)
        tk.Label(text, text=check.name, bg="white", fg="#1f2933",
                 font=("Helvetica", 11, "bold"), anchor="w").pack(fill="x")
        tk.Label(text, text=check.detail, bg="white", fg="#52606d",
                 anchor="w", wraplength=480, justify="left").pack(fill="x")

    def _clear(self):
        for w in self.results.winfo_children():
            w.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
