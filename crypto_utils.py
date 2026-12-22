"""
Kriptografi yardımcıları – projedeki tüm şifreleme işlemleri buradan geçer.

Kararlarımız:
  * Açık anahtar sistemi : RSA-2048 (CA ve istemciler)
  * İmza                 : RSA-PSS + SHA-256      ->  "E(PR, x)"  = imzalama
  * Açık anahtarla şifre : RSA-OAEP + SHA-256     ->  "E(PU, x)"  = şifreleme
  * Simetrik şifre       : AES-256-GCM            ->  "E(Km, x)", "E(Ks, x)"
  * Nonce                : 64 bit rastgele tam sayı
  * f(N)                 : N + 1
"""

import base64
import hashlib
import json
import os
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_BITS = 2048
SYM_KEY_BYTES = 32  # 256 bit AES anahtarı


# ---------------------------------------------------------------- RSA anahtarları

def generate_rsa_keypair(bits=RSA_BITS):
    """Yeni bir RSA özel anahtarı üretir (açık anahtar bunun içinden çıkar)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_key_to_pem(public_key):
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


def pem_to_public_key(pem):
    return serialization.load_pem_public_key(pem.encode())


# ---------------------------------------------------------------- İmza  E(PR, x)

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sign(private_key, data):
    """Veriyi SHA-256 ile özetler, özeti özel anahtarla imzalar."""
    return private_key.sign(data, _PSS, hashes.SHA256())


def verify(public_key, signature, data):
    """İmza bu açık anahtarın sahibine aitse True döner."""
    try:
        public_key.verify(signature, data, _PSS, hashes.SHA256())
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- RSA şifreleme  E(PU, x)

_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _oaep_max_chunk(key):
    # OAEP-SHA256 ile tek blokta şifrelenebilecek en büyük veri: k - 2*32 - 2
    return key.key_size // 8 - 2 * 32 - 2   # 2048 bit için 190 byte


def rsa_encrypt(public_key, data):
    """
    Açık anahtarla şifreler. RSA tek seferde en fazla 190 byte şifreleyebildiği
    için veri parçalara bölünür, her parça ayrı şifrelenip uç uca eklenir.
    (M4'te Km + imza JSON olarak 406 byte olduğu için buna ihtiyaç var.)
    """
    step = _oaep_max_chunk(public_key)
    out = b""
    for i in range(0, len(data), step):
        out += public_key.encrypt(data[i:i + step], _OAEP)
    return out


def rsa_decrypt(private_key, data):
    block = private_key.key_size // 8   # her şifreli blok 256 byte
    out = b""
    for i in range(0, len(data), block):
        out += private_key.decrypt(data[i:i + block], _OAEP)
    return out


# ---------------------------------------------------------------- AES-GCM  E(K, x)

def new_symmetric_key():
    return os.urandom(SYM_KEY_BYTES)


def aes_encrypt(key, plaintext):
    """AES-256-GCM: [12 byte IV][şifreli metin + 16 byte doğrulama etiketi]."""
    iv = os.urandom(12)
    return iv + AESGCM(key).encrypt(iv, plaintext, None)


def aes_decrypt(key, blob):
    """Yanlış anahtar ya da değiştirilmiş veri varsa hata fırlatır."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


# ---------------------------------------------------------------- Nonce ve f(N)

def new_nonce():
    return secrets.randbits(64)


def f(n):
    """Protokoldeki f fonksiyonu: nonce'u bir artırır."""
    return n + 1


# ---------------------------------------------------------------- Küçük yardımcılar

def b64e(data):
    return base64.b64encode(data).decode()


def b64d(text):
    return base64.b64decode(text)


def jdump(obj):
    """Sözlüğü sabit sıralı JSON byte'larına çevirir (imza/şifre için)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def jload(data):
    return json.loads(data.decode())


def fingerprint(data, length=24):
    """Anahtarı ekranda göstermek için SHA-256 özetinin ilk karakterleri."""
    if not isinstance(data, bytes):
        data = data.encode()
    return hashlib.sha256(data).hexdigest().upper()[:length]
