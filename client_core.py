"""
İstemci mantığı – GUI'den bağımsız.

  ClientCore : iki istemcinin ortak işleri (anahtar üretme, CA'dan sertifika alma,
               karşı tarafın sertifikasını doğrulama)
  Initiator  : İstemci A – protokolü başlatan taraf
  Responder  : İstemci B – cevap veren taraf

Mesaj tipleri (PDF'teki numaralarla):
  certificate            : (1) C_A  /  (2) C_B
  km_1 .. km_4           : 2. aşama, master key Km
  ks_1 .. ks_3           : 3. aşama, session key Ks
  data / ack             : ekstra – Ks ile şifreli mesaj ve teslim onayı
"""

import hashlib
import socket

from certificate import public_key_pem_of, summary, verify_certificate
from crypto_utils import (aes_decrypt, aes_encrypt, b64d, b64e, f, fingerprint,
                          generate_rsa_keypair, jdump, jload, new_nonce,
                          new_symmetric_key, pem_to_public_key, public_key_to_pem,
                          rsa_decrypt, rsa_encrypt, sign, verify)
from net import recv_msg, send_msg


class ProtocolError(Exception):
    pass


class ClientCore:
    def __init__(self, my_id, log, update):
        self.my_id = my_id
        self.log = log
        self.update = update
        self.private_key = None   # PR_a / PR_b
        self.public_pem = None    # PU_a / PU_b
        self.cert = None          # CA'dan aldığımız sertifika
        self.ca_public_key = None # PU_auth
        self.sock = None
        self.reset_session()

    def reset_session(self, clear_display=True):
        self.peer_id = None
        self.peer_cert = None
        self.peer_public_key = None
        self.km = None
        self.ks = None
        if clear_display:
            self.clear_display()

    def clear_display(self):
        for key in ("peer_cert", "km", "ks"):
            self.update(key, "—")

    # ------------------------------------------------ mesaj gönder / al (günlükle)

    def send(self, obj, label):
        n = send_msg(self.sock, obj)
        self.log(f"↑ {label} · {n} B", "send")

    def recv(self, expected_type, label):
        msg, n = recv_msg(self.sock)
        if msg.get("type") == "error":
            raise ProtocolError(f"Karşı taraf hata bildirdi: {msg.get('reason')}")
        if msg.get("type") != expected_type:
            raise ProtocolError(f"'{expected_type}' bekleniyordu, '{msg.get('type')}' geldi")
        self.log(f"↓ {label} · {n} B", "recv")
        return msg

    # ------------------------------------------------ 1. aşama: sertifika

    def obtain_certificate(self, ca_host, ca_port, my_id=None):
        """
        Yeni anahtar çifti üretir ve CA'dan sertifika alır. Sertifika yenilenirken de
        kullanılır: yeni bilgiler ancak hepsi doğrulandıktan sonra eskilerin yerine
        geçer, yani CA'ya ulaşılamazsa mevcut sertifika çalışmaya devam eder.
        """
        my_id = my_id or self.my_id
        self.log(f"RSA-2048 anahtar çifti üretiliyor (PU_{my_id}, PR_{my_id})...")
        private_key = generate_rsa_keypair()
        public_pem = public_key_to_pem(private_key.public_key())
        self.log(f"Kendi PU parmak izim: {fingerprint(public_pem, 16)}", "key")

        with socket.create_connection((ca_host, ca_port), timeout=15) as s:
            n = send_msg(s, {"type": "cert_request", "subject_id": my_id,
                             "public_key": public_pem})
            self.log(f"↑ Sertifika isteği → CA ({ca_host}:{ca_port}) · {n} B", "send")
            msg, n = recv_msg(s)
        if msg.get("type") != "certificate":
            raise ProtocolError(f"CA isteği reddetti: {msg.get('reason')}")
        self.log(f"↓ X.509 sertifikası ← CA · {n} B", "recv")

        ca_public_key = pem_to_public_key(msg["ca_public_key"])
        self.log(f"PU_auth parmak izi: {fingerprint(msg['ca_public_key'])} "
                 "(CA ekranındakiyle aynı olmalı)", "key")

        cert = msg["certificate"]
        ok, reason = verify_certificate(cert, ca_public_key, expected_subject=my_id)
        if not ok:
            raise ProtocolError(f"Kendi sertifikam doğrulanamadı: {reason}")
        if public_key_pem_of(cert) != public_pem:
            raise ProtocolError("Sertifikadaki açık anahtar benim anahtarım değil")

        self.my_id = my_id
        self.private_key, self.public_pem = private_key, public_pem
        self.ca_public_key, self.cert = ca_public_key, cert
        self.log(f"Sertifikam alındı ve doğrulandı · {summary(cert)}", "ok")
        self.update("my_cert", f"seri {cert['serial_number']} ✓")

    def accept_peer_certificate(self, cert):
        """Karşı tarafın sertifikasını PU_auth ile doğrula; geçerliyse açık anahtarını al."""
        ok, reason = verify_certificate(cert, self.ca_public_key)
        if not ok:
            raise ProtocolError(f"Karşı tarafın sertifikası REDDEDİLDİ: {reason}")
        if cert["subject_id"] == self.my_id:
            raise ProtocolError("Karşı taraf benim kimliğimi kullanıyor")
        self.peer_cert = cert
        self.peer_id = cert["subject_id"]
        self.peer_public_key = pem_to_public_key(public_key_pem_of(cert))
        self.log(f"{self.peer_id} sertifikası doğrulandı (CA imzası ✓, tarih ✓) · "
                 f"{summary(cert)}", "ok")
        self.update("peer_cert", f"{self.peer_id} · seri {cert['serial_number']} ✓")

    def require(self, condition, message):
        if not condition:
            raise ProtocolError(message)

    def set_km(self, km):
        self.km = km
        self.log(f"Km hazır · SHA-256 özeti {fingerprint(km)}", "key")
        self.update("km", fingerprint(km))

    def set_ks(self, ks):
        self.ks = ks
        self.log(f"Ks hazır · SHA-256 özeti {fingerprint(ks)}", "key")
        self.update("ks", fingerprint(ks))


# ======================================================================
#  İstemci A – Initiator
# ======================================================================

class Initiator(ClientCore):

    def connect(self, host, port):
        self.close()
        self.reset_session()
        self.sock = socket.create_connection((host, port), timeout=30)
        self.log(f"B'ye bağlanıldı ({host}:{port})", "ok")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None

    # ---------------- 1. aşama (devam): sertifika değişimi
    def exchange_certificates(self):
        self.require(self.cert, "Önce CA'dan sertifika alın")
        self.require(self.sock, "Önce B'ye bağlanın")
        self.send({"type": "certificate", "certificate": self.cert}, "(1) C_A · kendi sertifikam")
        msg = self.recv("certificate", "(2) C_B · B'nin sertifikası")
        self.accept_peer_certificate(msg["certificate"])

    # ---------------- 2. aşama: master key Km
    def derive_master_key(self):
        self.require(self.peer_public_key, "Önce sertifikaları değiş tokuş edin")

        # (1) A -> B : E(PU_b, [N1 || ID_A])
        n1 = new_nonce()
        self.log(f"N1 üretildi = {n1}")
        m1 = rsa_encrypt(self.peer_public_key, jdump({"n1": n1, "id_a": self.my_id}))
        self.send({"type": "km_1", "data": b64e(m1)}, "M1 · E(PU_b, [N1 ‖ ID_A])")

        # (2) B -> A : E(PU_a, [N1 || N2])
        msg = self.recv("km_2", "M2 · E(PU_a, [N1 ‖ N2])")
        p = jload(rsa_decrypt(self.private_key, b64d(msg["data"])))
        self.require(p["n1"] == n1, "M2'deki N1 benim gönderdiğim değil! (sahte B / replay)")
        n2 = p["n2"]
        self.log(f"N1 geri geldi ✓ → karşıdaki gerçekten {self.peer_id} (PR_b ona ait) · N2 = {n2}", "ok")

        # (3) A -> B : E(PU_b, N2)
        m3 = rsa_encrypt(self.peer_public_key, jdump({"n2": n2}))
        self.send({"type": "km_3", "data": b64e(m3)}, "M3 · E(PU_b, N2)")

        # (4) A -> B : E(PU_b, E(PR_a, Km))
        #   İç kısım  E(PR_a, Km): Km'yi kendi özel anahtarımla imzalıyorum (kimden geldiği belli olsun)
        #   Dış kısım E(PU_b, ...): sadece B açabilsin diye B'nin açık anahtarıyla şifreliyorum
        km = new_symmetric_key()
        inner = jdump({"km": b64e(km), "sig": b64e(sign(self.private_key, km))})
        m4 = rsa_encrypt(self.peer_public_key, inner)
        self.send({"type": "km_4", "data": b64e(m4)}, "M4 · E(PU_b, E(PR_a, Km))")
        self.set_km(km)

    # ---------------- 3. aşama: session key Ks
    def derive_session_key(self):
        self.require(self.km, "Önce master key (Km) üretin")

        # (1) A -> B : ID_A || N1   (şifresiz)
        n1 = new_nonce()
        self.log(f"Yeni N1 = {n1}")
        self.send({"type": "ks_1", "id_a": self.my_id, "n1": n1}, "S1 · ID_A ‖ N1")

        # (2) B -> A : E(Km, [Ks || ID_A || ID_B || f(N1) || N2])
        msg = self.recv("ks_2", "S2 · E(Km, [Ks ‖ ID_A ‖ ID_B ‖ f(N1) ‖ N2])")
        try:
            p = jload(aes_decrypt(self.km, b64d(msg["data"])))
        except Exception:
            raise ProtocolError("S2 Km ile çözülemedi (Km farklı ya da mesaj değiştirilmiş)")
        self.require(p["id_a"] == self.my_id, "S2'deki ID_A yanlış")
        self.require(p["id_b"] == self.peer_id, "S2'deki ID_B yanlış")
        self.require(p["f_n1"] == f(n1), "S2'deki f(N1) yanlış (replay olabilir)")
        self.log(f"S2 çözüldü: ID'ler ✓  f(N1) = N1+1 ✓  · N2 = {p['n2']}", "ok")
        ks = b64d(p["ks"])

        # (3) A -> B : E(Ks, f(N2))
        m3 = aes_encrypt(ks, jdump({"f_n2": f(p["n2"])}))
        self.send({"type": "ks_3", "data": b64e(m3)}, "S3 · E(Ks, f(N2))")
        self.set_ks(ks)

    # ---------------- Ekstra: Ks ile şifreli mesaj
    def send_secure_message(self, text):
        self.require(self.ks, "Önce session key (Ks) üretin")
        self.send({"type": "data", "data": b64e(aes_encrypt(self.ks, text.encode()))},
                  f"Şifreli mesaj · E(Ks, \"{text[:30]}\")")
        msg = self.recv("ack", "Teslim onayı")
        p = jload(aes_decrypt(self.ks, b64d(msg["data"])))
        self.require(p["sha256"] == hashlib.sha256(text.encode()).hexdigest(),
                     "Onaydaki özet gönderdiğim mesajla uyuşmuyor")
        self.log(f"Teslim doğrulandı · B mesajı doğru çözdü: \"{text}\"", "ok")


# ======================================================================
#  İstemci B – Responder
# ======================================================================

class Responder(ClientCore):

    def serve(self, port):
        """Bağlantıları sırayla kabul eder (her bağlantı yeni bir oturum)."""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen()
        self.log(f"TCP {port} portu dinleniyor, A'nın bağlanması bekleniyor", "ok")
        while True:
            conn, addr = server.accept()
            self.handle_connection(conn, addr)

    def handle_connection(self, conn, addr):
        self.sock = conn
        # Ekrandaki eski oturum bilgisi, yeni gelenin sertifikası doğrulanana kadar kalır
        # (sahte bir bağlantı ekranı silemesin).
        self.reset_session(clear_display=False)
        self.state = "wait_cert"
        self._n2 = None
        self.log(f"Yeni bağlantı: {addr[0]}:{addr[1]}", "ok")
        try:
            while True:
                msg, n = recv_msg(conn)
                self.log(f"↓ {msg.get('type')} · {n} B", "recv")
                self.dispatch(msg)
        except ProtocolError as e:
            self.log(f"PROTOKOL HATASI: {e}", "err")
            try:
                send_msg(conn, {"type": "error", "reason": str(e)})
            except Exception:
                pass
        except ConnectionError:
            self.log("A bağlantıyı kapattı", "info")
        except Exception as e:
            self.log(f"HATA: {e}", "err")
        finally:
            conn.close()
            self.sock = None

    def dispatch(self, msg):
        t = msg.get("type")
        expected = {
            "certificate": ["wait_cert"],
            "km_1": ["wait_km1"], "km_3": ["wait_km3"], "km_4": ["wait_km4"],
            "ks_1": ["wait_ks1", "established"],      # yeni Ks her zaman istenebilir
            "ks_3": ["wait_ks3"],
            "data": ["established"],
        }
        self.require(t in expected, f"Bilinmeyen mesaj tipi: {t}")
        self.require(self.state in expected[t], f"'{t}' şu an beklenmiyor (durum: {self.state})")
        getattr(self, "on_" + t)(msg)

    # ---------------- 1. aşama
    def on_certificate(self, msg):
        self.require(self.cert, "B henüz CA'dan sertifika almadı")
        self.accept_peer_certificate(msg["certificate"])   # geçersizse burada hata fırlar
        self.update("km", "—")
        self.update("ks", "—")
        self.send({"type": "certificate", "certificate": self.cert}, "(2) C_B · kendi sertifikam")
        self.state = "wait_km1"

    # ---------------- 2. aşama
    def on_km_1(self, msg):
        p = jload(rsa_decrypt(self.private_key, b64d(msg["data"])))
        self.require(p["id_a"] == self.peer_id,
                     f"M1'deki kimlik ({p['id_a']}) sertifikadaki ({self.peer_id}) ile aynı değil")
        self.log(f"M1 çözüldü: N1 = {p['n1']}, ID_A = {p['id_a']}", "info")
        self._n2 = new_nonce()
        self.log(f"N2 üretildi = {self._n2}")
        m2 = rsa_encrypt(self.peer_public_key, jdump({"n1": p["n1"], "n2": self._n2}))
        self.send({"type": "km_2", "data": b64e(m2)}, "M2 · E(PU_a, [N1 ‖ N2])")
        self.state = "wait_km3"

    def on_km_3(self, msg):
        p = jload(rsa_decrypt(self.private_key, b64d(msg["data"])))
        self.require(p["n2"] == self._n2, "M3'teki N2 benim gönderdiğim değil! (sahte A / replay)")
        self.log(f"N2 geri geldi ✓ → karşıdaki gerçekten {self.peer_id} (PR_a ona ait)", "ok")
        self.state = "wait_km4"

    def on_km_4(self, msg):
        inner = jload(rsa_decrypt(self.private_key, b64d(msg["data"])))   # dış katman: PR_b ile aç
        km, sig = b64d(inner["km"]), b64d(inner["sig"])
        self.require(verify(self.peer_public_key, sig, km),                # iç katman: PU_a ile doğrula
                     "Km'nin imzası A'ya ait değil!")
        self.log("M4 çözüldü: dış katman PR_b ile açıldı, Km imzası PU_a ile doğrulandı ✓", "ok")
        self.set_km(km)
        self.state = "wait_ks1"

    # ---------------- 3. aşama
    def on_ks_1(self, msg):
        self.require(msg["id_a"] == self.peer_id, "S1'deki ID_A tanınmıyor")
        n1 = msg["n1"]
        self.log(f"S1: ID_A = {msg['id_a']}, N1 = {n1}", "info")
        ks = new_symmetric_key()
        self._n2 = new_nonce()
        self.log(f"Yeni Ks üretildi, N2 = {self._n2}")
        payload = {"ks": b64e(ks), "id_a": self.peer_id, "id_b": self.my_id,
                   "f_n1": f(n1), "n2": self._n2}
        self.send({"type": "ks_2", "data": b64e(aes_encrypt(self.km, jdump(payload)))},
                  "S2 · E(Km, [Ks ‖ ID_A ‖ ID_B ‖ f(N1) ‖ N2])")
        self._pending_ks = ks
        self.state = "wait_ks3"

    def on_ks_3(self, msg):
        try:
            p = jload(aes_decrypt(self._pending_ks, b64d(msg["data"])))
        except Exception:
            raise ProtocolError("S3 Ks ile çözülemedi")
        self.require(p["f_n2"] == f(self._n2), "S3'teki f(N2) yanlış")
        self.log("S3 çözüldü: f(N2) = N2+1 ✓ → A da aynı Ks'ye sahip", "ok")
        self.set_ks(self._pending_ks)
        self.state = "established"
        self.log("Güvenli oturum kuruldu", "ok")

    # ---------------- Ekstra
    def on_data(self, msg):
        text = aes_decrypt(self.ks, b64d(msg["data"])).decode()
        self.log(f"Çözülen mesaj: \"{text}\"", "ok")
        self.update("message", text)
        ack = jdump({"sha256": hashlib.sha256(text.encode()).hexdigest()})
        self.send({"type": "ack", "data": b64e(aes_encrypt(self.ks, ack))}, "Teslim onayı")
