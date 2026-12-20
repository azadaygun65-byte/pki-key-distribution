"""
Sertifika Yetkilisi (CA) – GUI'den bağımsız mantık.

Görevi: istemciden gelen (ID, açık anahtar) çiftini alır, basitleştirilmiş
X.509 sertifikası oluşturur ve kendi özel anahtarı PR_auth ile imzalar:

        C_A = E(PR_auth, [T1 || ID_A || PU_a])
"""

import secrets
import socket
import threading

from certificate import build_tbs, sign_certificate, tbs_bytes
from crypto_utils import fingerprint, generate_rsa_keypair, pem_to_public_key, public_key_to_pem
from net import recv_msg, send_msg

CA_ID = "BIM437-CA"


class CertificateAuthority:
    def __init__(self, log, update, valid_days=365):
        self.log = log            # log(metin, etiket)
        self.update = update      # update(anahtar, değer) -> ekrandaki alanı günceller
        self.valid_days = valid_days
        self.private_key = None   # PR_auth
        self.public_pem = None    # PU_auth
        self.issued = {}          # seri no -> sertifika
        self.server = None

    def start(self, port):
        self.log("CA anahtar çifti üretiliyor (RSA-2048)...")
        self.private_key = generate_rsa_keypair()
        self.public_pem = public_key_to_pem(self.private_key.public_key())
        self.update("fingerprint", fingerprint(self.public_pem))
        self.log(f"PU_auth parmak izi: {fingerprint(self.public_pem)}", "key")

        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("0.0.0.0", port))
        self.server.listen()
        self.log(f"TCP {port} portu dinleniyor, sertifika istekleri bekleniyor", "ok")
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while True:
            conn, addr = self.server.accept()
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn, addr):
        with conn:
            try:
                msg, n = recv_msg(conn)
                if msg.get("type") != "cert_request":
                    send_msg(conn, {"type": "error", "reason": "Bilinmeyen istek"})
                    return
                self.log(f"↓ Sertifika isteği · {msg['subject_id']} · {addr[0]} · {n} B", "recv")
                cert = self.issue(msg["subject_id"], msg["public_key"])
                n = send_msg(conn, {
                    "type": "certificate",
                    "certificate": cert,
                    # Gerçek hayatta PU_auth istemcilerde önceden kuruludur (tarayıcıdaki
                    # kök sertifikalar gibi). Burada sertifikayla birlikte gönderiyoruz;
                    # istemci ekranındaki parmak izi CA ekranındakiyle karşılaştırılabilir.
                    "ca_public_key": self.public_pem,
                })
                self.log(f"↑ X.509 sertifikası → {msg['subject_id']} · {n} B", "send")
            except Exception as e:
                self.log(f"İstek işlenemedi ({addr[0]}): {e}", "err")
                try:
                    send_msg(conn, {"type": "error", "reason": str(e)})
                except Exception:
                    pass

    def issue(self, subject_id, public_key_pem):
        """Sertifikayı oluşturur ve imzalar."""
        pem_to_public_key(public_key_pem)          # geçerli bir RSA anahtarı mı?
        serial = secrets.token_hex(8).upper()      # tahmin edilemez seri numarası
        tbs = build_tbs(serial, CA_ID, subject_id, public_key_pem, self.valid_days)
        self.log(f"  H(TBS) SHA-256 = {fingerprint(tbs_bytes(tbs), 32)}", "info")
        cert = sign_certificate(tbs, self.private_key)
        self.log(f"  {subject_id} imzalandı · seri {serial}", "ok")
        self.issued[serial] = cert
        self.update("issued", (serial, subject_id, cert["validity"]["not_after"]))
        return cert
