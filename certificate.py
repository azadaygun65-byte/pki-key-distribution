"""
Basitleştirilmiş X.509 sertifikası.

PDF'in zorunlu tuttuğu alanlar:
  Subject ID, Subject Public Key Info (Algorithm ID + Public Key),
  Validity Period, Serial Number, CA Digital Signature
Ek olarak: Version, Signature Algorithm ID, Issuer.

Sertifika bir JSON sözlüğüdür. "ca_signature" dışındaki her şey
"imzalanacak kısım"dır (TBS = to-be-signed).
"""

from datetime import datetime, timedelta, timezone

from crypto_utils import b64d, b64e, jdump, sign, verify, fingerprint

TIME_FMT = "%Y-%m-%dT%H:%M:%SZ"


def build_tbs(serial, issuer, subject_id, public_key_pem, valid_days=365):
    """İmzasız sertifika gövdesini oluşturur."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "version": "v3 (basitleştirilmiş)",
        "serial_number": serial,
        "signature_algorithm": "RSA-PSS with SHA-256",
        "issuer": issuer,
        "validity": {
            "not_before": now.strftime(TIME_FMT),
            "not_after": (now + timedelta(days=valid_days)).strftime(TIME_FMT),
        },
        "subject_id": subject_id,
        "subject_public_key_info": {
            "algorithm": "RSA-2048",
            "public_key": public_key_pem,
        },
    }


def tbs_bytes(cert):
    """İmzanın kapsadığı byte dizisi: imza alanı hariç tüm sertifika."""
    body = {k: v for k, v in cert.items() if k != "ca_signature"}
    return jdump(body)


def sign_certificate(tbs, ca_private_key):
    """
    CA tarafı:  H(sertifika) -> CA'nın özel anahtarıyla imzala -> sertifikaya ekle.
    (sign() fonksiyonu SHA-256 özetini kendi içinde alır.)
    """
    cert = dict(tbs)
    cert["ca_signature"] = b64e(sign(ca_private_key, tbs_bytes(tbs)))
    return cert


def verify_certificate(cert, ca_public_key, expected_subject=None):
    """
    Alıcı tarafı: imzayı CA'nın açık anahtarıyla doğrula, tarihleri ve
    (istenirse) sahibini kontrol et.  (True, "") ya da (False, sebep) döner.
    """
    try:
        signature = b64d(cert["ca_signature"])
    except Exception:
        return False, "Sertifikada CA imzası yok"

    if not verify(ca_public_key, signature, tbs_bytes(cert)):
        return False, "CA imzası geçersiz (sertifika değiştirilmiş ya da başka CA'dan)"

    now = datetime.now(timezone.utc)
    nb = datetime.strptime(cert["validity"]["not_before"], TIME_FMT).replace(tzinfo=timezone.utc)
    na = datetime.strptime(cert["validity"]["not_after"], TIME_FMT).replace(tzinfo=timezone.utc)
    if not (nb - timedelta(minutes=5) <= now <= na):   # 5 dk saat farkı toleransı
        return False, "Sertifika geçerlilik süresi dışında"

    if expected_subject is not None and cert["subject_id"] != expected_subject:
        return False, f"Sertifika '{cert['subject_id']}' adına, '{expected_subject}' bekleniyordu"

    return True, ""


def public_key_pem_of(cert):
    return cert["subject_public_key_info"]["public_key"]


def summary(cert):
    """Günlükte göstermek için kısa özet."""
    return (f"Subject={cert['subject_id']} · Seri={cert['serial_number']} · "
            f"Geçerli→{cert['validity']['not_after'][:10]} · "
            f"PU parmak izi={fingerprint(public_key_pem_of(cert), 16)}")
