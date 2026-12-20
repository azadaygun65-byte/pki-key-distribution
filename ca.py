"""CA programı (1. laptop).   Çalıştır:  python ca.py"""

from tkinter import ttk

from ca_core import CA_ID, CertificateAuthority
from gui_base import BaseApp
from net import local_ip


class CAWindow(BaseApp):
    def __init__(self):
        super().__init__("Sertifika Yetkilisi (CA)",
                         "İstemcilerin açık anahtarlarını imzalayıp X.509 sertifikası verir",
                         "#8a1c2b")
        top = ttk.Frame(self.body)
        top.pack(fill="x")

        settings = self.section(top, "Ayarlar", side="left")
        self.port = self.field(settings, "Dinlenecek port", "9000", width=8)
        self.buttons(settings, [("CA'yı başlat", self.on_start)])

        info = self.section(top, "CA bilgileri", side="left")
        self.info(info, "ca_id", "CA kimliği", CA_ID)
        self.info(info, "algo", "Algoritma", "RSA-2048 · imza RSA-PSS/SHA-256")
        self.info(info, "address", "Adres", f"{local_ip()} (başlatılmadı)")
        self.info(info, "fingerprint", "PU_auth izi")

        table_box = self.section(self.body, "Verilen sertifikalar")
        self.table = ttk.Treeview(table_box, columns=("serial", "subject", "until"),
                                  show="headings", height=4)
        for col, title, w in (("serial", "Seri numarası", 220),
                              ("subject", "Subject ID", 140),
                              ("until", "Geçerlilik bitişi", 200)):
            self.table.heading(col, text=title)
            self.table.column(col, width=w, anchor="w")
        self.table.grid(row=0, column=0, columnspan=2, sticky="we")
        table_box.columnconfigure(0, weight=1)

        self.on_update("issued", lambda row: self.table.insert("", "end", values=row))
        self.ca = CertificateAuthority(self.log, self.update)
        self.started = False

    def on_start(self):
        if self.started:
            self.log("CA zaten çalışıyor", "err")
            return
        port = int(self.port.get())

        def job():
            self.ca.start(port)
            self.started = True
            self.update("address", f"{local_ip()} : {port}")
        self.run_bg(job)


if __name__ == "__main__":
    CAWindow().run()
