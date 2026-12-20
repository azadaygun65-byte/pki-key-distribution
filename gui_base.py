"""
Üç programın ortak Tkinter iskeleti: başlık, ayar alanları, bilgi satırları,
renkli işlem günlüğü.

Ağ işlemleri arka plan thread'lerinde çalışır. Tkinter yalnızca ana thread'den
güncellenebildiği için, arka plandan gelen her şey bir kuyruğa (queue) konur
ve ana thread bunu 100 ms'de bir boşaltır.
"""

import queue
import textwrap
import threading
import time
import tkinter as tk
from tkinter import ttk

MONO = ("Menlo", 11)
LOG_COLORS = {"send": "#1f5fbf",   # ↑ gönderilen
              "recv": "#0b7a3e",   # ↓ alınan
              "ok": "#0b7a3e",     # doğrulama başarılı
              "err": "#c0262d",    # hata / saldırı
              "key": "#7a2fb5",    # anahtar bilgisi
              "info": "#444444"}


class BaseApp:
    def __init__(self, title, subtitle, accent):
        self.root = tk.Tk()
        self.root.title(f"BIM 437 · {title}")
        self.root.geometry("860x760")
        self.root.minsize(720, 600)
        self._q = queue.Queue()
        self._handlers = {}   # update() anahtarı -> ana thread'de çalışacak fonksiyon
        self._busy = False

        header = tk.Frame(self.root, bg=accent, padx=16, pady=10)
        header.pack(fill="x")
        tk.Label(header, text=title, bg=accent, fg="white",
                 font=("Helvetica", 20, "bold")).pack(anchor="w")
        tk.Label(header, text=subtitle, bg=accent, fg="white",
                 font=("Helvetica", 12)).pack(anchor="w")

        self.body = ttk.Frame(self.root, padding=(12, 8))
        self.body.pack(fill="x")

        # Not: macOS'un hazır Tk 8.5 sürümünde Text kutusu boşta bile işlemciyi
        # %50+ kullanıyor. Bu yüzden günlük için satır satır renklenebilen Listbox kullanıyoruz.
        log_frame = ttk.LabelFrame(self.root, text="İşlem günlüğü", padding=6)
        log_frame.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        scroll = ttk.Scrollbar(log_frame, orient="vertical")
        self.log_box = tk.Listbox(log_frame, font=MONO, bg="#fbfbfb", activestyle="none",
                                  highlightthickness=0, selectbackground="#dde8f5",
                                  selectforeground="black", yscrollcommand=scroll.set)
        scroll.configure(command=self.log_box.yview)
        scroll.pack(side="right", fill="y")
        self.log_box.pack(side="left", fill="both", expand=True)

        self.root.after(100, self._drain)

    # ------------------------------------------------ thread-güvenli arayüz

    def log(self, text, tag="info"):
        self._q.put(("log", text, tag))

    def update(self, key, value):
        self._q.put(("update", key, value))

    def on_update(self, key, fn):
        self._handlers[key] = fn

    def _drain(self):
        try:
            while True:
                item = self._q.get_nowait()
                if item[0] == "log":
                    _, text, tag = item
                    self._append_log(time.strftime("%H:%M:%S  ") + text, tag)
                elif item[0] == "update":
                    _, key, value = item
                    if key in self._handlers:
                        self._handlers[key](value)
        except queue.Empty:
            pass
        self.root.after(100, self._drain)

    def _append_log(self, line, tag):
        # Kutunun genişliğine göre uzun satırları böl (Listbox kendisi satır kaydırmaz)
        char_w = max(40, self.log_box.winfo_width() // 8 - 2)
        parts = textwrap.wrap(line, char_w, subsequent_indent=" " * 10) or [""]
        for part in parts:
            self.log_box.insert("end", part)
            self.log_box.itemconfig("end", foreground=LOG_COLORS.get(tag, "#444444"))
        self.log_box.see("end")

    def run_bg(self, fn):
        """Bir işi arka planda çalıştırır; aynı anda yalnızca bir iş."""
        if self._busy:
            self.log("Önceki işlem devam ediyor, bekleyin...", "err")
            return
        self._busy = True

        def wrapper():
            try:
                fn()
            except Exception as e:
                self.log(f"HATA: {e}", "err")
            finally:
                self._busy = False
        threading.Thread(target=wrapper, daemon=True).start()

    # ------------------------------------------------ yerleşim yardımcıları

    def section(self, parent, title, side=None):
        frame = ttk.LabelFrame(parent, text=title, padding=8)
        if side:
            frame.pack(side=side, fill="both", expand=True, padx=4, pady=4)
        else:
            frame.pack(fill="x", padx=4, pady=4)
        frame._row = 0
        return frame

    def field(self, parent, label, default="", width=18):
        var = tk.StringVar(value=default)
        ttk.Label(parent, text=label).grid(row=parent._row, column=0, sticky="w", pady=2)
        ttk.Entry(parent, textvariable=var, width=width).grid(
            row=parent._row, column=1, sticky="we", pady=2, padx=(6, 0))
        parent.columnconfigure(1, weight=1)
        parent._row += 1
        return var

    def info(self, parent, key, label, default="—"):
        """Etiket + değer satırı; update(key, değer) ile güncellenir."""
        var = tk.StringVar(value=default)
        ttk.Label(parent, text=label).grid(row=parent._row, column=0, sticky="nw", pady=2)
        ttk.Label(parent, textvariable=var, font=MONO, wraplength=380, justify="left").grid(
            row=parent._row, column=1, sticky="w", pady=2, padx=(6, 0))
        parent._row += 1
        self.on_update(key, var.set)
        return var

    def buttons(self, parent, items):
        row = ttk.Frame(parent)
        row.grid(row=parent._row, column=0, columnspan=2, sticky="we", pady=(6, 0))
        parent._row += 1
        for text, cmd in items:
            ttk.Button(row, text=text, command=cmd).pack(side="left", padx=(0, 6), pady=2)
        return row

    def run(self):
        self.root.mainloop()
