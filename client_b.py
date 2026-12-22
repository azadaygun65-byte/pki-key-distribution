"""İstemci B – Responder (3. laptop).   Çalıştır:  python client_b.py"""

import threading
from tkinter import ttk

from client_core import Responder
from gui_base import BaseApp
from net import local_ip


class ClientBWindow(BaseApp):
    def __init__(self):
        super().__init__("İstemci B · Responder",
                         "CA'dan sertifika alır, A'nın bağlanmasını bekler ve protokole cevap verir",
                         "#1d5c8a")
        top = ttk.Frame(self.body)
        top.pack(fill="x")

        settings = self.section(top, "Ayarlar", side="left")
        self.my_id = self.field(settings, "Kimliğim (ID_B)", "B")
        self.ca_host = self.field(settings, "CA IP adresi", "127.0.0.1")
        self.ca_port = self.field(settings, "CA portu", "9000")
        self.listen_port = self.field(settings, "Dinleme portu", "9001")
        self.buttons(settings, [("1 · Sertifika al", self.on_cert),
                                ("2 · A'yı dinle", self.on_listen)])

        status = self.section(top, "Durum", side="left")
        self.info(status, "ip", "Bu bilgisayarın IP'si", local_ip())
        self.info(status, "my_cert", "Sertifikam")
        self.info(status, "peer_cert", "A'nın sertifikası")
        self.info(status, "km", "Km özeti")
        self.info(status, "ks", "Ks özeti")
        self.info(status, "message", "Son çözülen mesaj")

        self.core = None
        self.listening = False

    def on_cert(self):
        # Dinleyen thread self.core'u kullanır. Sertifika yenilenirken yeni nesne
        # oluşturulursa B eski sertifikayla dinlemeye devam ederdi.
        if self.core is None:
            self.core = Responder(self.my_id.get().strip(), self.log, self.update)
        self.run_bg(lambda: self.core.obtain_certificate(self.ca_host.get().strip(),
                                                         int(self.ca_port.get()),
                                                         self.my_id.get().strip()))

    def on_listen(self):
        if not self.core or not self.core.cert:
            self.log("Önce CA'dan sertifika alın (1. adım)", "err")
            return
        if self.listening:
            self.log("Zaten dinleniyor", "err")
            return
        self.listening = True
        port = int(self.listen_port.get())

        def job():
            try:
                self.core.serve(port)
            except Exception as e:
                self.log(f"Dinleme hatası: {e}", "err")
                self.listening = False
        threading.Thread(target=job, daemon=True).start()


if __name__ == "__main__":
    ClientBWindow().run()
