<p align="center">
  <img src="docs/banner.svg" alt="PKI Key Distribution: sertifika tabanlı kimlik doğrulama ve güvenli anahtar dağıtımı" width="100%">
</p>

<p align="center">
  <a href="https://github.com/azadaygun65-byte/pki-key-distribution/actions/workflows/tests.yml"><img src="https://github.com/azadaygun65-byte/pki-key-distribution/actions/workflows/tests.yml/badge.svg" alt="Testler"></a>
  <img src="https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white" alt="Python 3.11">
  <img src="https://img.shields.io/badge/RSA--2048-AES--256--GCM-8a1c2b" alt="RSA-2048 ve AES-256-GCM">
  <img src="https://img.shields.io/badge/GUI-Tkinter-0f6b4f" alt="Tkinter">
</p>

<p align="center">
  <a href="#ekran-görüntüleri">Ekran görüntüleri</a> ·
  <a href="#nasıl-çalışır">Nasıl çalışır</a> ·
  <a href="#kurulum">Kurulum</a> ·
  <a href="#güvenlik">Güvenlik</a> ·
  <a href="#testler">Testler</a>
</p>

İki istemcinin, güvenilen bir sertifika yetkilisi (CA) üzerinden birbirini doğrulayıp ortak bir oturum anahtarında buluşmasını sağlayan masaüstü uygulaması. CA, İstemci A ve İstemci B ayrı programlardır, TCP üzerinden haberleşir ve farklı bilgisayarlarda çalışabilir.

- **Sertifikalar:** CA, istemcilerin açık anahtarlarını basitleştirilmiş X.509 sertifikalarıyla imzalar.
- **Karşılıklı doğrulama:** Taraflar, sertifikadaki anahtarın gerçek sahibi olduklarını nonce'larla kanıtlar.
- **Anahtar dağıtımı:** Önce RSA ile ana anahtar (Km), ardından Km ile oturum anahtarı (Ks) paylaşılır.
- **Şifreli mesajlaşma:** Mesajlar Ks ile, AES-256-GCM kullanılarak gönderilir.

## Ekran görüntüleri

<p align="center">
  <img src="docs/screenshots/client_a.jpg" alt="İstemci A: protokolün bütün adımları tamamlanmış" width="760"><br>
  <sub><b>İstemci A.</b> Sertifika değişiminden şifreli mesajın teslim onayına kadar bütün adımlar.</sub>
</p>

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/ca.jpg" alt="CA: verilen sertifikalar"></td>
    <td width="50%"><img src="docs/screenshots/client_b.jpg" alt="İstemci B: sahte sertifika reddediliyor"></td>
  </tr>
  <tr>
    <td valign="top"><b>Sertifika yetkilisi.</b> İki istemciye verilen sertifikalar ve seri numaraları.</td>
    <td valign="top"><b>İstemci B.</b> Mesajı çözüyor, sonra sahte sertifikayla gelen bağlantıyı reddediyor (kırmızı satır).</td>
  </tr>
</table>

## Nasıl çalışır

### 1. Sertifika alma ve değişimi

Her istemci açık anahtarını CA'ya imzalatır. Karşı taraftan gelen sertifika, CA'nın açık anahtarıyla doğrulanmadan kullanılmaz.

```mermaid
sequenceDiagram
    participant A as İstemci A
    participant CA as CA
    participant B as İstemci B
    A->>CA: ID_A, PU_a
    CA-->>A: Sertifika C_A
    B->>CA: ID_B, PU_b
    CA-->>B: Sertifika C_B
    A->>B: C_A
    B->>A: C_B
```

### 2. Ana anahtar (Km)

N1 ve N2'nin doğru dönmesi, iki tarafın da kendi özel anahtarına sahip olduğunu kanıtlar. Km, A tarafından imzalanır ve yalnızca B'nin açabileceği şekilde şifrelenir.

```mermaid
sequenceDiagram
    participant A as İstemci A
    participant B as İstemci B
    A->>B: M1: E(PU_b, [N1 ‖ ID_A])
    B->>A: M2: E(PU_a, [N1 ‖ N2])
    A->>B: M3: E(PU_b, N2)
    A->>B: M4: E(PU_b, E(PR_a, Km))
```

### 3. Oturum anahtarı (Ks)

B yeni bir Ks üretip Km ile şifreler. A'nın `f(N2)` yanıtı, iki tarafın da aynı Ks'ye sahip olduğunu gösterir. Burada `f(N) = N + 1`.

```mermaid
sequenceDiagram
    participant A as İstemci A
    participant B as İstemci B
    A->>B: S1: ID_A ‖ N1
    B->>A: S2: E(Km, [Ks ‖ ID_A ‖ ID_B ‖ f(N1) ‖ N2])
    A->>B: S3: E(Ks, f(N2))
```

<details>
<summary><b>Notasyon</b></summary>

| Simge | Anlamı |
|---|---|
| `PU_x`, `PR_x` | x'in açık ve özel anahtarı |
| `E(PU_x, m)` | m'nin x'in açık anahtarıyla şifrelenmesi |
| `E(PR_x, m)` | m'nin x tarafından imzalanması |
| `E(K, m)` | m'nin simetrik K anahtarıyla şifrelenmesi |
| `N1`, `N2` | Tek kullanımlık rastgele sayılar (nonce) |
| `‖` | Birleştirme |

</details>

<details>
<summary><b>Örnek sertifika</b></summary>

```json
{
  "version": "v3 (basitleştirilmiş)",
  "serial_number": "C904A632C48057D8",
  "signature_algorithm": "RSA-PSS with SHA-256",
  "issuer": "BIM437-CA",
  "validity": {
    "not_before": "2026-12-20T18:54:21Z",
    "not_after": "2027-12-20T18:54:21Z"
  },
  "subject_id": "A",
  "subject_public_key_info": {
    "algorithm": "RSA-2048",
    "public_key": "-----BEGIN PUBLIC KEY-----..."
  },
  "ca_signature": "..."
}
```

</details>

## Kurulum

Python 3.11 ve Tk 8.6 gerekir. macOS'ta sistemle gelen Python yerine Homebrew sürümünü kullanın; sistemdeki Tk 8.5 pencereleri boş gösterebiliyor.

```bash
brew install python@3.11 python-tk@3.11   # yalnızca macOS

git clone https://github.com/azadaygun65-byte/pki-key-distribution.git
cd pki-key-distribution
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### Çalıştırma

Programları ayrı terminallerde, bu sırayla açın:

| Sıra | Komut | Pencerede |
|:---:|---|---|
| 1 | `.venv/bin/python ca.py` | **CA'yı başlat** |
| 2 | `.venv/bin/python client_b.py` | **Sertifika al**, ardından **A'yı dinle** |
| 3 | `.venv/bin/python client_a.py` | **Hepsini sırayla çalıştır** |

<details>
<summary><b>Farklı bilgisayarlarda çalıştırma</b></summary>

Bilgisayarlar aynı ağda olmalıdır. Her bilgisayarın IP adresi kendi penceresinde görünür.

| Program | Girilecek adresler | Dinlediği port |
|---|---|---|
| CA | Yok | 9000 |
| İstemci B | CA'nın IP adresi | 9001 |
| İstemci A | CA'nın ve B'nin IP adresleri | Yok |

Bağlantı kurulamazsa güvenlik duvarında Python'a izin verin. Bazı kampüs ağları cihazlar arası trafiği engeller; bu durumda mobil erişim noktası kullanılabilir.

</details>

## Güvenlik

| Amaç | Yöntem |
|---|---|
| İmza | RSA-2048, PSS, SHA-256 |
| Anahtar şifreleme | RSA-2048, OAEP, SHA-256 |
| Mesaj şifreleme | AES-256-GCM |
| Nonce | 64 bit, `secrets` modülü |

| Tehdit | Önlem | Otomatik test |
|---|---|:---:|
| Değiştirilmiş sertifika | CA imzası geçersiz olur | ✓ |
| Sahte CA | Yalnızca bilinen CA anahtarı kabul edilir | ✓ |
| Süresi dolmuş sertifika | Geçerlilik tarihleri kontrol edilir | ✓ |
| Atlanan protokol adımı | B beklemediği mesajı reddeder | ✓ |
| Değiştirilmiş şifreli mesaj | AES-GCM etiketi doğrulanmaz | ✓ |
| Eski mesajın tekrar gönderilmesi | Her çalıştırmada yeni nonce kullanılır | – |
| Km'nin başkası tarafından üretilmesi | B, Km üzerindeki A imzasını doğrular | – |

**Sınırlar.** Proje eğitim amaçlıdır. CA'nın açık anahtarı istemcilere ağ üzerinden gönderilir; bu yüzden istemci günlüğündeki parmak izi CA ekranındakiyle elle karşılaştırılmalıdır. CA ayrıca sertifika isteyen kişinin kimliğini doğrulamaz. Gerçek sistemlerde TLS 1.3 gibi standart protokoller kullanılmalıdır.

## Testler

```bash
.venv/bin/python test_e2e.py
```

Test, üç rolü arayüz olmadan çalıştırır; normal akışı ve yukarıda işaretli saldırıları dener. Her push'ta GitHub Actions üzerinde de çalışır.

## Proje yapısı

```text
ca.py, client_a.py, client_b.py   Uygulama pencereleri
ca_core.py                        Sertifika verme
client_core.py                    A ve B'nin protokol adımları
certificate.py                    Sertifika oluşturma ve doğrulama
crypto_utils.py                   RSA, AES-GCM ve nonce işlemleri
net.py                            TCP mesajlaşması
gui_base.py                       Ortak arayüz bileşenleri
test_e2e.py                       Uçtan uca testler
```

---

**Azad Aygün** · İstanbul Sabahattin Zaim Üniversitesi, Bilgisayar ve Ağ Güvenliği dersi dönem projesi
