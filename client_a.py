"""İstemci A – Initiator (2. laptop).   Çalıştır:  python client_a.py"""

from tkinter import ttk

from client_core import Initiator
from gui_base import BaseApp
from net import local_ip


class ClientAWindow(BaseApp):
    def __init__(self):
        super().__init__("İstemci A · Initiator",
                         "CA'dan sertifika alır, B ile sertifika değiş tokuş eder, Km ve Ks'yi başlatır",
                         "#0f6b4f")
        top = ttk.Frame(self.body)
        top.pack(fill="x")

        settings = self.section(top, "Ayarlar", side="left")
        self.my_id = self.field(settings, "Kimliğim (ID_A)", "A")
        self.ca_host = self.field(settings, "CA IP adresi", "127.0.0.1")
        self.ca_port = self.field(settings, "CA portu", "9000")
        self.b_host = self.field(settings, "B IP adresi", "127.0.0.1")
        self.b_port = self.field(settings, "B portu", "9001")
        self.message = self.field(settings, "Gönderilecek mesaj", "Merhaba B, bu mesaj Ks ile şifreli!")

        status = self.section(top, "Durum", side="left")
        self.info(status, "ip", "Bu bilgisayarın IP'si", local_ip())
        self.info(status, "my_cert", "Sertifikam")
        self.info(status, "peer_cert", "B'nin sertifikası")
        self.info(status, "km", "Km özeti")
        self.info(status, "ks", "Ks özeti")

        steps = self.section(self.body, "Protokol adımları")
        self.buttons(steps, [
            ("1 · Sertifika al", lambda: self.run_bg(self.step_cert)),
            ("2 · B ile sertifika değiş", lambda: self.run_bg(self.step_exchange)),
            ("3 · Km üret", lambda: self.run_bg(self.step_km)),
            ("4 · Ks üret", lambda: self.run_bg(self.step_ks)),
            ("5 · Mesaj gönder", lambda: self.run_bg(self.step_msg)),
        ])
        self.buttons(steps, [("▶ Hepsini sırayla çalıştır", lambda: self.run_bg(self.run_all))])

        self.core = None

    # Her adım client_core.Initiator'daki ilgili fonksiyonu çağırır
    def step_cert(self):
        self.log("─── 1. AŞAMA · CA'dan sertifika alma ───", "info")
        self.core = Initiator(self.my_id.get().strip(), self.log, self.update)
        self.core.obtain_certificate(self.ca_host.get().strip(), int(self.ca_port.get()))

    def step_exchange(self):
        self.require_core()
        self.log("─── 1. AŞAMA · Sertifika değişimi ───", "info")
        self.core.connect(self.b_host.get().strip(), int(self.b_port.get()))
        self.core.exchange_certificates()

    def step_km(self):
        self.require_core()
        self.log("─── 2. AŞAMA · Master key Km ───", "info")
        self.core.derive_master_key()

    def step_ks(self):
        self.require_core()
        self.log("─── 3. AŞAMA · Session key Ks ───", "info")
        self.core.derive_session_key()

    def step_msg(self):
        self.require_core()
        self.log("─── EKSTRA · Ks ile şifreli mesaj ───", "info")
        self.core.send_secure_message(self.message.get())

    def run_all(self):
        for step in (self.step_cert, self.step_exchange, self.step_km, self.step_ks, self.step_msg):
            step()
        self.log("Tüm adımlar başarıyla tamamlandı ✓", "ok")

    def require_core(self):
        if not self.core:
            raise RuntimeError("Önce CA'dan sertifika alın (1. adım)")


if __name__ == "__main__":
    ClientAWindow().run()
