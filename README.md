<div align="center">

# 🔐 CA Tabanlı Sertifika ve Anahtar Dağıtım Sistemi

**Basitleştirilmiş X.509 sertifikaları, karşılıklı kimlik doğrulama ve hibrit (RSA + AES) anahtar dağıtımı**

[![Testler](https://github.com/azadaygun65-byte/bim437-ca-key-distribution/actions/workflows/tests.yml/badge.svg)](https://github.com/azadaygun65-byte/bim437-ca-key-distribution/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![GUI](https://img.shields.io/badge/GUI-Tkinter-2E7D32)
![Kripto](https://img.shields.io/badge/cryptography-RSA--2048%20%7C%20AES--256--GCM-8A1C2B)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-555)

*İstanbul Sabahattin Zaim Üniversitesi · BIM 437 Bilgisayar ve Ağ Güvenliği · Dönem Projesi*

</div>

---

## 📖 Proje Hakkında

Üç bağımsız programdan oluşan, TCP soketleri üzerinden haberleşen bir açık anahtar altyapısı (PKI) uygulaması:

| Varlık | Rol |
|---|---|
| 🏛️ **Sertifika Yetkilisi (CA)** | İstemcilerin açık anahtarlarını imzalayarak X.509 sertifikası verir |
| 🟢 **İstemci A (Initiator)** | Sertifika alır, B ile sertifika değiş tokuş eder, master key ve session key protokollerini başlatır |
| 🔵 **İstemci B (Responder)** | Sertifika alır, A'yı doğrular ve protokollere cevap verir |

Sonuçta iki istemci, **hiçbir anahtarı ağda açık hâlde göndermeden** aynı simetrik **master key (Km)** ve **session key (Ks)** değerine ulaşır ve Ks ile şifreli haberleşir. Her program kendi grafik arayüzüne sahiptir ve ayrı bilgisayarlarda çalışacak şekilde tasarlanmıştır.

---

## 📸 Ekran Görüntüleri

<table>
  <tr>
    <td align="center"><b>Sertifika Yetkilisi (CA)</b></td>
    <td align="center"><b>İstemci A · Initiator</b></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/ca.jpg" alt="CA penceresi"></td>
    <td><img src="docs/screenshots/client_a.jpg" alt="İstemci A penceresi"></td>
  </tr>
  <tr>
    <td>İki istemciye sertifika verildi: seri numaraları, geçerlilik süreleri ve imzalanan verinin SHA-256 özeti görünüyor.</td>
    <td>Beş adımın tamamı: sertifika değişimi, M1–M4 ile Km, S1–S3 ile Ks ve Ks ile şifreli mesajın teslim onayı.</td>
  </tr>
</table>

<p align="center">
  <b>İstemci B · Responder</b><br>
  <img src="docs/screenshots/client_b.jpg" alt="İstemci B penceresi" width="640"><br>
  <sub>B, A ile güvenli oturumu kuruyor ve şifreli mesajı çözüyor. Hemen ardından <b>sahte bir CA tarafından imzalanmış sertifikayla</b> gelen bağlantıyı (kırmızı satır) reddediyor.</sub>
</p>

> Km ve Ks değerlerinin SHA-256 özetleri her iki istemcinin "Durum" panelinde görünür. Anahtarların kendisi hiçbir zaman ekrana yazılmaz.

---

## 🏗️ Mimari

```mermaid
flowchart LR
    CA["🏛️ CA<br/>TCP :9000<br/>PU_auth / PR_auth"]
    A["🟢 İstemci A<br/>Initiator<br/>PU_a / PR_a"]
    B["🔵 İstemci B<br/>Responder · TCP :9001<br/>PU_b / PR_b"]

    A -- "sertifika isteği (ID_A, PU_a)" --> CA
    CA -- "C_A = imza(PR_auth, ...)" --> A
    B -- "sertifika isteği (ID_B, PU_b)" --> CA
    CA -- "C_B" --> B
    A <== "C_A ⇄ C_B · Km · Ks · şifreli veri" ==> B
```

Protokol mantığı (`*_core.py`) arayüzden (`ca.py`, `client_*.py`) tamamen ayrıdır. Bu sayede tüm protokol GUI olmadan da test edilebilir.

---

## 🔄 Protokol

### 1️⃣ Sertifika alma ve değişimi

```mermaid
sequenceDiagram
    participant A as İstemci A
    participant CA as CA
    participant B as İstemci B
    A->>CA: ID_A, PU_a
    CA-->>A: C_A = E(PR_auth, [T1 ‖ ID_A ‖ PU_a])
    B->>CA: ID_B, PU_b
    CA-->>B: C_B = E(PR_auth, [T2 ‖ ID_B ‖ PU_b])
    A->>B: (1) C_A
    Note right of B: PU_auth ile imza,<br/>tarih ve kimlik kontrolü
    B->>A: (2) C_B
    Note left of A: PU_auth ile doğrulama
```

**İmzalama:** CA, sertifika gövdesinin (TBS) SHA-256 özetini alır ve kendi özel anahtarıyla imzalar.
**Doğrulama:** alıcı, imzayı CA'nın açık anahtarıyla kontrol eder. Sertifikada tek bir bit değişse imza geçersiz olur.

### 2️⃣ Master key (Km) – karşılıklı kimlik doğrulamalı açık anahtar dağıtımı

```mermaid
sequenceDiagram
    participant A as İstemci A
    participant B as İstemci B
    A->>B: M1 · E(PU_b, [N1 ‖ ID_A])
    B->>A: M2 · E(PU_a, [N1 ‖ N2])
    Note left of A: N1 doğru döndü → karşıdaki gerçekten B
    A->>B: M3 · E(PU_b, N2)
    Note right of B: N2 doğru döndü → karşıdaki gerçekten A
    A->>B: M4 · E(PU_b, E(PR_a, Km))
    Note right of B: Dış katman PR_b ile açılır,<br/>Km'nin imzası PU_a ile doğrulanır
```

### 3️⃣ Session key (Ks) – Km ile anahtar dağıtımı

```mermaid
sequenceDiagram
    participant A as İstemci A
    participant B as İstemci B
    A->>B: S1 · ID_A ‖ N1
    B->>A: S2 · E(Km, [Ks ‖ ID_A ‖ ID_B ‖ f(N1) ‖ N2])
    Note left of A: Kimlikler ve f(N1) = N1 + 1 kontrol edilir
    A->>B: S3 · E(Ks, f(N2))
    Note right of B: f(N2) doğru → A da aynı Ks'ye sahip
    A->>B: E(Ks, mesaj)
    B-->>A: E(Ks, teslim onayı)
```

---

## 🔑 Kriptografik Tasarım Kararları

| Bileşen | Seçim | Gerekçe |
|---|---|---|
| Açık anahtar sistemi (CA ve istemciler) | **RSA-2048** | Yaygın, hem imza hem şifreleme destekliyor |
| İmza · `E(PR, x)` | **RSA-PSS + SHA-256** | Olasılıksal dolgu, PKCS#1 v1.5'ten daha güvenli |
| Açık anahtarla şifreleme · `E(PU, x)` | **RSA-OAEP + SHA-256** | Seçilmiş şifreli metin saldırılarına dayanıklı |
| Simetrik şifreleme · `E(Km, x)`, `E(Ks, x)` | **AES-256-GCM** | Gizlilik ve bütünlük aynı anda (AEAD) |
| Nonce | 64 bit, `secrets` modülü | Kriptografik olarak güvenli rastgelelik |
| `f(N)` | `N + 1` | Yansıtma (reflection) saldırısını önler |
| Sertifika seri numarası | 64 bit rastgele | Tahmin edilemez seri numarası |

**M4 için not:** `E(PR_a, Km)` adımı Km ve A'nın Km üzerindeki imzası olarak gerçeklenmiştir (~290 bayt). RSA-OAEP tek blokta en fazla 190 bayt şifreleyebildiği için bu veri `E(PU_b, ·)` adımında 190 baytlık bloklara bölünerek şifrelenir.

### Sertifika yapısı (basitleştirilmiş X.509)

```json
{
  "version": "v3 (basitleştirilmiş)",
  "serial_number": "C904A632C48057D8",
  "signature_algorithm": "RSA-PSS with SHA-256",
  "issuer": "BIM437-CA",
  "validity": { "not_before": "2026-12-20T18:54:21Z", "not_after": "2027-12-20T18:54:21Z" },
  "subject_id": "A",
  "subject_public_key_info": { "algorithm": "RSA-2048", "public_key": "-----BEGIN PUBLIC KEY-----..." },
  "ca_signature": "base64(RSA-PSS(PR_auth, SHA-256(TBS)))"
}
```

---

## 🛡️ Güvenlik Analizi

| Saldırı | Nasıl engelleniyor | Doğrulama |
|---|---|---|
| **Ortadaki adam (MITM):** sertifikadaki açık anahtarı değiştirmek | Sertifikadaki herhangi bir değişiklik CA imzasını geçersiz kılar | ✅ Otomatik test |
| **Sahte CA** | Sertifika yalnızca güvenilen `PU_auth` ile doğrulanır | ✅ Otomatik test |
| **Sahte sertifikayla bağlanan istemci** | B, CA imzası geçersiz sertifikayı reddedip bağlantıyı kapatır | ✅ Otomatik test |
| **Protokol sırasını atlamak** | B bir durum makinesi işletir, beklenmeyen mesajı reddeder | ✅ Otomatik test |
| **Süresi dolmuş sertifika** | `not_before` / `not_after` kontrolü | ✅ Otomatik test |
| **Şifreli verinin değiştirilmesi** | AES-GCM doğrulama etiketi bozulur ve çözme başarısız olur | ✅ Otomatik test |
| **Başkasının kimliğine bürünme** | M1/M2/M3'teki nonce'lar yalnızca ilgili özel anahtarın sahibi tarafından çözülebilir | 🧩 Tasarım gereği |
| **Replay (tekrar oynatma)** | Her oturumda yeni N1/N2. Eski mesajlar nonce kontrolünden geçemez | 🧩 Tasarım gereği |
| **Yansıtma (reflection)** | Nonce'lar aynen değil `f(N) = N + 1` olarak geri gönderilir | 🧩 Tasarım gereği |
| **Km'nin kaynağının taklidi** | Km, A'nın özel anahtarıyla imzalıdır, B bunu `PU_a` ile doğrular | 🧩 Tasarım gereği |

---

## 🚀 Kurulum

> **macOS notu:** macOS ile gelen Python'un Tk 8.5 sürümü Tkinter pencerelerini boş çiziyor. Homebrew veya [python.org](https://www.python.org/downloads/) Python'u (Tk 8.6) kullanın.

```bash
brew install python@3.11 python-tk@3.11        # yalnızca macOS
git clone https://github.com/azadaygun65-byte/bim437-ca-key-distribution.git
cd bim437-ca-key-distribution
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## ▶️ Çalıştırma

Üç programı ayrı terminallerde, **bu sırayla** başlatın:

```bash
.venv/bin/python ca.py          # 1. "CA'yı başlat"
.venv/bin/python client_b.py    # 2. "Sertifika al" → "A'yı dinle"
.venv/bin/python client_a.py    # 3. 1'den 5'e kadar butonlar ya da "Hepsini sırayla çalıştır"
```

### Birden fazla bilgisayarda

| Bilgisayar | Program | Ayar |
|---|---|---|
| 1 | `ca.py` | port 9000 |
| 2 | `client_a.py` | CA IP = 1. bilgisayar, B IP = 3. bilgisayar |
| 3 | `client_b.py` | CA IP = 1. bilgisayar, port 9001 |

Her pencerede "Bu bilgisayarın IP'si" satırı görünür. Bilgisayarlar aynı ağda olmalı. Kampüs Wi-Fi'ı cihazlar arası trafiği engelliyorsa mobil hotspot kullanın.

---

## 🧪 Testler

Protokolün tamamı ve saldırı senaryoları GUI olmadan test edilir. Testler her push'ta GitHub Actions'ta otomatik çalışır.

```bash
.venv/bin/python test_e2e.py
```

```text
✅ Normal akış: Km ve Ks iki tarafta da aynı
✅ Aynı Km ile yeni Ks üretilebiliyor
✅ Değiştirilmiş sertifika reddedildi
✅ Sahte CA sertifikası reddedildi
✅ B, sahte sertifikalı bağlantıyı reddetti
✅ Sertifika değişimi atlanınca B reddetti
✅ Süresi dolmuş sertifika reddedildi
✅ Değiştirilmiş şifreli veri reddedildi (AES-GCM etiketi geçersiz)
Tüm testler geçti.
```

---

## 📁 Proje Yapısı

```
.
├── ca.py               # CA arayüzü
├── client_a.py         # İstemci A arayüzü (Initiator)
├── client_b.py         # İstemci B arayüzü (Responder)
├── ca_core.py          # CA mantığı: sertifika oluşturma ve imzalama
├── client_core.py      # Protokoller: Initiator ve Responder (durum makinesi)
├── certificate.py      # Basitleştirilmiş X.509: oluşturma, imzalama, doğrulama
├── crypto_utils.py     # RSA-PSS, RSA-OAEP, AES-GCM, nonce, f(N)
├── net.py              # Uzunluk önekli JSON mesajlaşma (TCP)
├── gui_base.py         # Ortak Tkinter iskeleti ve thread-güvenli günlük
├── test_e2e.py         # Uçtan uca ve saldırı testleri
└── docs/screenshots/   # Ekran görüntüleri
```

---

## 📝 Notlar

- Ödev metnindeki 2. diyagramın 4. mesajında `Ks` yazmaktadır (diyagram Stallings'in kitabından alınmıştır). Bu projenin bağlamında o adımın ürettiği anahtar **Km**'dir.
- Gerçek bir PKI'da `PU_auth` istemcilere önceden yüklenir (tarayıcılardaki kök sertifikalar gibi). Bu projede sertifikayla birlikte gönderilir ve parmak izi CA ekranında ve istemci günlüklerinde gösterilir, böylece elle karşılaştırılabilir.
- Proje eğitim amaçlıdır. Üretim ortamı için TLS 1.3 gibi standart protokoller tercih edilmelidir.

---

<div align="center">

**Azad Aygün**
Bilgisayar Mühendisliği · İstanbul Sabahattin Zaim Üniversitesi

</div>
