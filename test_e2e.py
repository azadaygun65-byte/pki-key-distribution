"""
GUI'siz uçtan uca test:  python test_e2e.py

CA, B ve A'yı aynı bilgisayarda (localhost) çalıştırır, tüm protokolü yürütür
ve birkaç saldırı senaryosunun reddedildiğini kontrol eder.
"""

import copy
import threading
import time

from ca_core import CertificateAuthority
from certificate import build_tbs, sign_certificate, verify_certificate
from client_core import Initiator, ProtocolError, Responder
from cryptography.exceptions import InvalidTag

from crypto_utils import aes_decrypt, aes_encrypt, generate_rsa_keypair, public_key_to_pem

CA_PORT, B_PORT = 9100, 9101


def make_logger(name, verbose=True):
    def log(text, tag="info"):
        if verbose:
            print(f"[{name}] {text}")
    return log


def noop(*_):
    pass


def main():
    ca = CertificateAuthority(make_logger("CA"), noop)
    ca.start(CA_PORT)

    b = Responder("B", make_logger("B "), noop)
    b.obtain_certificate("127.0.0.1", CA_PORT)
    threading.Thread(target=b.serve, args=(B_PORT,), daemon=True).start()
    time.sleep(0.3)

    a = Initiator("A", make_logger("A "), noop)
    a.obtain_certificate("127.0.0.1", CA_PORT)
    a.connect("127.0.0.1", B_PORT)
    a.exchange_certificates()
    a.derive_master_key()
    a.derive_session_key()
    a.send_secure_message("Merhaba B!")
    time.sleep(0.3)

    assert a.km == b.km, "Km farklı!"
    assert a.ks == b.ks, "Ks farklı!"
    assert a.km != a.ks
    print("\n✅ Normal akış: Km ve Ks iki tarafta da aynı")

    # Yeni Ks istenebilmeli (aynı Km ile)
    old_ks = a.ks
    a.derive_session_key()
    time.sleep(0.2)
    assert a.ks == b.ks and a.ks != old_ks
    print("✅ Aynı Km ile yeni Ks üretilebiliyor")
    a.close()

    # --- Saldırı 1: sertifikada açık anahtar değiştirilmiş (MITM)
    forged = copy.deepcopy(a.cert)
    forged["subject_public_key_info"]["public_key"] = public_key_to_pem(
        generate_rsa_keypair().public_key())
    ok, reason = verify_certificate(forged, a.ca_public_key)
    assert not ok
    print(f"✅ Değiştirilmiş sertifika reddedildi: {reason}")

    # --- Saldırı 2: sahte CA'nın imzaladığı sertifika
    fake_ca = generate_rsa_keypair()
    fake = sign_certificate(build_tbs("DEADBEEF", "FAKE-CA", "A", a.public_pem), fake_ca)
    ok, reason = verify_certificate(fake, a.ca_public_key)
    assert not ok
    print(f"✅ Sahte CA sertifikası reddedildi: {reason}")

    # --- Saldırı 3: saldırgan B'ye sahte sertifikayla bağlanıyor
    eve = Initiator("A", make_logger("EVE", verbose=False), noop)
    eve.private_key = generate_rsa_keypair()
    eve.public_pem = public_key_to_pem(eve.private_key.public_key())
    eve.cert = fake
    eve.connect("127.0.0.1", B_PORT)
    try:
        eve.exchange_certificates()
        raise AssertionError("Sahte sertifika kabul edildi!")
    except ProtocolError as e:
        print(f"✅ B, sahte sertifikalı bağlantıyı reddetti: {e}")
    eve.close()

    # --- Saldırı 4: sırayı atlamak (sertifika olmadan Km)
    sneaky = Initiator("A", make_logger("X", verbose=False), noop)
    sneaky.obtain_certificate("127.0.0.1", CA_PORT)
    sneaky.connect("127.0.0.1", B_PORT)
    sneaky.peer_public_key = b.private_key.public_key()   # B'nin anahtarını biliyor olsa bile
    sneaky.peer_id = "B"
    try:
        sneaky.derive_master_key()
        raise AssertionError("Sıra dışı mesaj kabul edildi!")
    except ProtocolError as e:
        print(f"✅ Sertifika değişimi atlanınca B reddetti: {e}")
    sneaky.close()

    # --- Saldırı 5: süresi dolmuş sertifika
    expired = build_tbs("0000000000000001", "BIM437-CA", "A", a.public_pem, valid_days=1)
    expired["validity"] = {"not_before": "2020-01-01T00:00:00Z", "not_after": "2021-01-01T00:00:00Z"}
    expired = sign_certificate(expired, ca.private_key)        # imza gerçek CA'dan, ama süresi dolmuş
    ok, reason = verify_certificate(expired, a.ca_public_key)
    assert not ok
    print(f"✅ Süresi dolmuş sertifika reddedildi: {reason}")

    # --- Saldırı 6: Ks ile şifrelenmiş verinin bir baytını değiştirmek
    blob = bytearray(aes_encrypt(a.ks, b"gizli mesaj"))
    blob[20] ^= 0x01
    try:
        aes_decrypt(a.ks, bytes(blob))
        raise AssertionError("Değiştirilmiş şifreli veri çözüldü!")
    except InvalidTag:
        print("✅ Değiştirilmiş şifreli veri reddedildi (AES-GCM etiketi geçersiz)")

    # --- CA yeniden başlatıldı: B dinlerken sertifikasını yeniliyor
    old_cert = b.cert
    try:
        b.obtain_certificate("127.0.0.1", 1)      # CA'ya ulaşılamıyor
        raise AssertionError("Kapalı CA'dan sertifika alındı!")
    except OSError:
        assert b.cert is old_cert
    print("✅ CA'ya ulaşılamayınca B'nin mevcut sertifikası korunuyor")

    new_ca = CertificateAuthority(make_logger("CA2", verbose=False), noop)
    new_ca.start(CA_PORT + 2)
    b.obtain_certificate("127.0.0.1", CA_PORT + 2)
    a2 = Initiator("A", make_logger("A2", verbose=False), noop)
    a2.obtain_certificate("127.0.0.1", CA_PORT + 2)
    a2.connect("127.0.0.1", B_PORT)
    a2.exchange_certificates()
    a2.derive_master_key()
    a2.derive_session_key()
    a2.send_secure_message("Yeni CA ile merhaba!")
    a2.close()
    print("✅ B, dinlemeyi durdurmadan yeni CA'nın sertifikasına geçiyor")

    print("\nTüm testler geçti.")


if __name__ == "__main__":
    main()
