<p align="center"><a href="https://github.com/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Banner.png" width="250"></a></p>
<h2 align="center"><b>Hashgener v4.4.0</b></h2>
<p align="center">
  <a href="https://github.com/TheDarkRoot/Hashgener/actions/workflows/ci.yml"><img src="https://github.com/TheDarkRoot/Hashgener/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <a href="https://github.com/TheDarkRoot/Hashgener/releases/latest"><img src="https://img.shields.io/github/v/release/TheDarkRoot/Hashgener?label=release" alt="release"></a>
  <img src="https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue" alt="python">
  <img src="https://img.shields.io/badge/hash%20t%C3%BCrleri-45%20%2B%20JWT%20%2F%20NTLMv2%20%2F%20Kerberos%20%2F%20WPA-brightgreen" alt="hash türleri">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/TheDarkRoot/Hashgener" alt="license"></a>
</p>
<h4 align="center">Birleşik bir hash araç seti — 45 hash türü üret, çevrimiçi ve çevrimdışı kır, parola gücünü denetle; hepsi tek bir komut satırından.</h4>
<p align="center">
  <a href="https://t.me/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Telegram.png" width="30"></a>&nbsp;&nbsp;&nbsp;
  <a href="https://instagram.com/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Instagram.png" width="30"></a>&nbsp;&nbsp;&nbsp;
  <a href="https://twitter.com/TDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Twitter.png" width="30"></a>&nbsp;&nbsp;&nbsp;
  <a href="https://github.com/TheDarkRoot"><img src="https://raw.githubusercontent.com/TheDarkRoot/FileStore/master/Images/TheDarkRoot/Github.png" width="30"></a>
</p>
<hr>
<p align="center"><a href="#aciklama">Açıklama</a> &bull; <a href="#ozellikler">Özellikler</a> &bull; <a href="#hash-turleri">Hash Türleri</a> &bull; <a href="#gereksinimler">Gereksinimler</a> &bull; <a href="#kurulum">Kurulum</a> &bull; <a href="#kullanim">Kullanım</a> &bull; <a href="#guncelleme">Güncelleme</a> &bull; <a href="#gelistirme">Geliştirme</a> &bull; <a href="#guvenlik">Güvenlik</a> &bull; <a href="#lisans">Lisans</a></p>
<p align="center"><a href="README.md">English</a> &bull; <b>🌐 Türkçe</b></p>
<hr>

<a id="aciklama"></a>
# Açıklama

- **Hashgener**, üç aracı tek bir giriş noktası altında toplayan birleşik bir komut satırı hash araç setidir: bir **üretici** (Hashgen), bir **kırıcı** (Hasher) ve ikisini birlikte çalıştırıp birleşik iş akışları ekleyen bir **orkestratör** (Hashgener).
- **Python 3** ile, küçük ve net bir bağımlılık kümesiyle (`passlib`, `bcrypt`, `argon2-cffi`, `cryptography`) yazılmıştır; bu paketler **ilk çalıştırmada otomatik kurulur** — "paket eksik / pip install X" uyarısını hiç görmezsiniz ve bir paket kurulamazsa araç çalışmaya devam eder, yalnızca ilgili algoritma temiz şekilde devre dışı kalır.
- **45 hash türü** üretir (ham özetler, veritabanı ve crypt/parola şemaları), hepsini kırar (tuzlu bcrypt / Argon2 / scrypt / crypt dahil, doğrulama yöntemiyle) ve ayrıca dört **yapılandırılmış biçimi** işler: **JWT**, **NetNTLMv2**, **Kerberos** (RC4 + AES) ve **WPA/WPA2** (PMKID + 4'lü el sıkışma). `.pcap` / `.pcapng` / `.hccapx` yakalamalarından el sıkışmaları çıkarabilir ve ağır işleri **GPU hashcat**'e devredebilir.
- Ham hash'lemenin ötesinde: **HMAC**, parametreli crypt çıktısı (tur/salt), iç içe özetler, base64 çıktı, akışlı **dosya & dizin checksum**'ları (`sha256sum` uyumlu doğrulama ile), **JWT imzalama**, HTML raporlu bir **parola-gücü denetimi**, bir saldırı **benchmark**'ı ve canlı bir terminal **panosu** sunar.
- Bu yazılımın geliştiricisi: **[@TheDarkRoot](https://github.com/TheDarkRoot)**
- Resmî sosyal medya hesapları: [@Telegram](https://t.me/TheDarkRoot) &bull; [@Instagram](https://instagram.com/TheDarkRoot) &bull; [@Twitter](https://twitter.com/TDarkRoot) &bull; [@Github](https://github.com/TheDarkRoot)

> ***Uyarı: Bu araç yalnızca yetkili kullanım içindir. Yalnızca size ait olan ya da test etmek için açık yazılı izniniz bulunan hash'ler, parolalar ve yakalamalar üzerinde kullanın. İzinsiz parola kırma çoğu ülkede yasa dışıdır. Yazar, kötüye kullanımdan sorumlu değildir.***

<a id="ozellikler"></a>
# Özellikler

- [x] **Tek giriş noktası, üç araç:** `hashgener` interaktif bir menü açar ya da işi üreticiye, kırıcıya veya birleşik iş akışlarına (round-trip, audit, auto, benchmark, dashboard) yönlendirir.
- [x] **Tam otomatik kurulum:** bağımlılıklar ilk çalıştırmada sessizce kurulur; ikinci çalıştırma ek yük getirmez. Çevrimdışı çalışır ve zarif şekilde devre dışı kalır.
- [x] **Gerçek Python paketi**; `hashgener`, `hashgen` ve `hasher` konsol komutları (`pip install .`) ve geriye dönük uyumlu `Hashgener.py` / `Hashgen/Hashgen.py` / `Hasher/Hasher.py` başlatıcıları.
- [x] **Gerçek verilere karşı doğrulandı:** Kerberos RC4/AES ve WPA uygulamaları hashcat'in kendi örnek hash'lerine karşı test edilir; **115 otomatik test** CI'da Python 3.10-3.14 üzerinde çalışır, `ruff` bloklayıcı lint kapısıyla.
- [x] **Çapraz platform terminal arayüzü:** hız ve ETA'lı canlı ilerleme çubukları, renge duyarlı hizalı tablolar ve kenarlıklı paneller — Linux/macOS'un yanı sıra Windows PowerShell / VS Code'da da çalışır, `NO_COLOR` / `FORCE_COLOR` değişkenlerine uyar.
- [x] **Yerleşik başlangıç wordlist'i:** yeni ya da tamamen çevrimdışı bir kurulum, uzak depo veya çevrimiçi sorgu olmadan yaygın ve bölgesel parolaları hemen yerelde kırabilir.

### 🔑 Üretici (Hashgen)

| Özellik | Ne yapar |
|---|---|
| **45 hash türü** | Ham özetler, veritabanı hash'leri ve crypt/parola şemaları; kategoriye göre gruplu, ya da `-a` ile bir alt küme. |
| **HMAC** | Herhangi bir ham özet için anahtarlı hash (`--hmac --key`) (HMAC-MD5/SHA1/SHA256/SHA512…). |
| **Parametreli crypt** | bcrypt, sha256/512-crypt, Argon2, PBKDF2… için `--rounds`/`--cost` ve `--salt`. |
| **İç içe & kodlu** | `md5(md5(x))` tarzı zincir için `--iterations N`; `--base64` çıktı; `--upper`. |
| **Dosyalar & checksum** | Büyük dosyaları kaldıran akışlı dosya/klasör hash'leme (`-f`, `-r`), `sha256sum` uyumlu çıktı ve `--check` ile doğrulama. |
| **JWT imzalama** | `--jwt --key <gizli> [--payload … --alg HS256]` imzalı bir token üretir. |
| **Tanıma & doğrulama** | `-I` bir hash'in türünü tahmin eder; `--verify <hash>` bir metnin hangi algoritmayla eşleştiğini söyler. |
| **Çıktı** | `--json`, `--csv`, `-q` (sessiz), `-o` dosyaya; çok girdi için `--batch` ve stdin. |

### 🔓 Kırıcı (Hasher)

| Özellik | Ne yapar |
|---|---|
| **45 türün hepsi yerel** | Ham özetler **ve** tuzlu şemalar (bcrypt, Argon2, scrypt, md5/sha256/sha512-crypt, PHPASS, PBKDF2…) doğrulamayla kırılır — köprüye gerek yok. |
| **Hibrit saldırı zinciri** | potfile → çevrimiçi veritabanları → önbellekli uzak depolar (SecLists + bölgesel TR listesi) → yerel wordlist, ardından isteğe bağlı mask / hybrid / combinator / brute-force. |
| **Kurallar** | Adlandırılmış seviyeler (`--rules light/standard/full`) ve **hashcat tarzı kural dosyaları** (`--rules-file`). |
| **Maskeler ve fazlası** | `--mask`, `--hybrid`, `--combinator`, `--stdin`, çoklu wordlist ve tüm dizinler, `user:hash` dosyaları. |
| **Oturumlar** | Periyodik otomatik checkpoint ile `--session` / `--restore`; mask/brute için saldırı öncesi **süre tahmini**. |
| **Potfile** | `--show` ve hashcat / john / plain / csv biçimlerinde `--export-pot` / `--import-pot`. |
| **Çıktı** | `--json`, `--csv`, `-o`, `-q`, çok-hash dosyaları için sonunda özet. |

### 🧩 Modern / yapılandırılmış biçimler

| Biçim | `-t` adı | hashcat modları |
|---|---|---|
| **JWT** (HS256/384/512) | `jwt` | — |
| **NetNTLMv2** | `netntlmv2` | 5600 |
| **Kerberos RC4** (AS-REP / TGS) | `krb5` | 18200 / 13100 |
| **Kerberos AES128/256** | `krb5` | 19600 / 19700 / 32100 / 32200 |
| **WPA/WPA2 PMKID** | `wpa` | 22000 (`WPA*01`) |
| **WPA/WPA2 el sıkışma** | `wpa` | 22000 (`WPA*02`) |

### 📡 Yakalamalar & GPU devretme

| Özellik | Ne yapar |
|---|---|
| **Yakalama ayrıştırma** | `--extract` / `--cap`; `.pcap`, `.cap`, `.pcapng` ve `.hccapx` okur, 4'lü el sıkışmayı çıkarır ve kırmaya hazır `WPA*02` satırları üretir. |
| **GPU hashcat** | `--hashcat` işi yerel kurulu hashcat'e devreder (doğru `-m` modunu otomatik seçerek); `--emit-hashcat` yalnızca komutu basar. |

### 🎛️ Orkestratör (Hashgener)

| Komut | Ne yapar |
|---|---|
| **round-trip** | Bir metnin 45 hash'ini üretir, birini seçersiniz, anında kırar. |
| **audit** | Gücü ölçmek için bir parola listesini hash'ler ve kırar; zxcvbn tarzı skor ve isteğe bağlı **HTML rapor**. |
| **auto** | Girdinin hash mi (→ kır) yoksa düz metin mi (→ üret) olduğunu algılar ve yönlendirir. |
| **benchmark** | Hash türü başına aday/sn (md5-bcrypt hız farkını gösterir). |
| **dashboard** | Canlı, bağımlılıksız bir terminal durum panosu (potfile, tür sayıları, hız). |
| **--mode** | Kır tabanlı iş akışları için `fast` / `standard` / `deep` akıllı profiller. |

<a id="hash-turleri"></a>
# Hash Türleri

**Ham özetler:** MD4, MD5, SHA1, SHA224, SHA256, SHA384, SHA512, SHA3-256, SHA3-512, BLAKE2b, BLAKE2s, RIPEMD160, CRC32, ADLER32, NTLM
**Veritabanı:** MySQL 3.2.3 / 4.1, MSSQL 2000 / 2005, LanManager, Windows NT-Hash, Oracle11, Cisco Type 7
**Crypt / parola:** DES / BSDi / BIG / Crypt16, MD5/SHA1/SHA256/SHA512 crypt, Sun MD5, Apr MD5, PHPASS, PBKDF2 (CTA / Dlitz / Atlassian / Django ×2 / Grub), SCRAM, BSD nthash, FSHP, **bcrypt, Argon2, scrypt**
**Yapılandırılmış:** JWT, NetNTLMv2, Kerberos (RC4 + AES), WPA/WPA2 (PMKID + el sıkışma)

> Tuzlu KDF'ler (bcrypt / Argon2 / Kerberos-AES / WPA) kasıtlı olarak yavaştır ve doğrulamayla kırılır — brute-force değil wordlist kullanın; büyük işler için `--hashcat`.

<a id="gereksinimler"></a>
# Gereksinimler

- **Python 3.10+** (3.10-3.14'de test edildi).
- `passlib`, `bcrypt`, `argon2-cffi` ve `cryptography` bağımlılıkları — **ilk çalıştırmada otomatik kurulur** ya da önceden `pip install -r requirements.txt` ile.
- İsteğe bağlı: `--hashcat` GPU devretme için yerel bir **hashcat** kurulumu.

<a id="kurulum"></a>
# Kurulum

```sh
git clone https://github.com/TheDarkRoot/Hashgener.git
cd Hashgener
python3 Hashgener.py          # ilk çalıştırma bağımlılıkları otomatik kurar
```

Paket olarak kurulum (`hashgener`, `hashgen`, `hasher` komutlarını ekler):

```sh
pip install .
hashgener --help
```

Şu eşdeğer yolların herhangi biriyle çalıştırabilirsiniz:

```sh
python3 Hashgener.py ...       # başlatıcı (klasör düzenini korur)
python3 -m hashgener ...        # modül biçimi
hashgener ...                   # konsol komutu (pip install sonrası)
```

Proje düzeni:

```
Hashgener/
├─ hashgener/              # paket (esas kod)
│  ├─ core/               # renkler, arayüz widget'ları, bağımlılık bootstrap, yardımcılar
│  ├─ modern/             # JWT, NetNTLMv2, Kerberos, WPA, yakalama ayrıştırma
│  ├─ data/               # yerleşik başlangıç wordlist'i
│  ├─ generator.py        # hash üretici (45 tür)
│  ├─ cracker.py          # hash kırıcı (çevrimiçi + çevrimdışı)
│  ├─ orchestrator.py     # birleşik giriş noktası
│  └─ tui.py              # canlı pano
├─ Hashgener.py           # başlatıcı
├─ Hashgen/Hashgen.py     # başlatıcı (geriye dönük uyumlu)
├─ Hasher/Hasher.py       # başlatıcı (geriye dönük uyumlu)
└─ tests/                 # 115 otomatik test
```

<a id="kullanim"></a>
# Kullanım

### Orkestratör

```sh
hashgener                               # interaktif menü
hashgener gen -s "password123"          # 45 hash üret
hashgener crack -H <hash>               # kır (tür otomatik algılanır)
hashgener auto <hash|metin>             # algıla ve yönlendir
hashgener round-trip "monkey" --mode fast
hashgener audit --batch parolalar.txt --type md5 --report rapor.html
hashgener benchmark md5 sha256 bcrypt
hashgener dashboard
```

### Üretici (Hashgen)

```sh
hashgen -s "secret"                      # 45 hash
hashgen -s "secret" -a md5,sha256,bcrypt # algoritma seç
hashgen -s "msg" -a sha256 --hmac --key "k"   # HMAC
hashgen -s "pw" -a bcrypt --rounds 12         # tur / maliyet
hashgen -s "x" -a md5 --iterations 2          # md5(md5(x))
hashgen -f big.iso -a sha256 -q               # -> "hash  yol" (sha256sum gibi)
hashgen -f ./dizin -r -a sha256 -q > sums.sha256
hashgen --check sums.sha256                    # dosyaları doğrula (OK / FAILED)
hashgen --jwt --key "secret" --payload '{"user":"admin"}'
hashgen -I 5f4dcc3b5aa765d61d8327deb882cf99    # bir hash'i tanı
```

### Kırıcı (Hasher)

```sh
hasher -H <hash>                               # otomatik algıla + kır
hasher -H <hash> -t sha256 --rules full        # kural mutasyonu
hasher -H <hash> -t md5 --mask '?l?l?l?d?d'    # maske + ETA
hasher -f hashes.txt --username                # user:hash dosyaları
hasher --cap capture.pcapng -w rockyou.txt     # Wi-Fi el sıkışması çıkar + kır
hasher --cap capture.pcapng --hashcat -w rockyou.txt   # GPU hashcat'e devret
hasher --show                                  # kırılanları listele (potfile)
hasher --export-pot out.txt --export-format hashcat
hasher -i                                      # tam tür & seçenek referansı
```

Her araç kendi `--help` / `-i` çıktısında tüm bayrak listesini basar.

<a id="guncelleme"></a>
# Güncelleme

- **Git checkout:** repo klasöründe `git pull`.
- **Kurulu paket:** `pip install -U .` (ya da `pip install -U hashgener`).
- Her sürümde ne değişti: [CHANGELOG.md](CHANGELOG.md).

<a id="gelistirme"></a>
# Geliştirme

```sh
pip install -r requirements.txt
pip install pytest ruff
pytest -q          # 115 test
ruff check .
```

GitHub Actions her push, pull request ve etiket için: byte-derleme, bir import kontrolü, **ruff** ve **pytest** paketini Python 3.10 / 3.11 / 3.12 / 3.13 / 3.14 üzerinde çalıştırır. [CONTRIBUTING.md](CONTRIBUTING.md) düzeni ve bir hash türünün, modern bir kırıcının ya da dokümanların bir dilinin nasıl ekleneceğini anlatır.

<a id="guvenlik"></a>
# Güvenlik

- Bu bir güvenlik aracıdır; yalnızca yetkili olduğunuz yerde kullanın. Yukarıdaki etik uyarısına ve [SECURITY.md](SECURITY.md)'ye bakın.
- Kırıcı **üçüncü taraf çevrimiçi veritabanlarını** sorgulayabilir; bu, hash'i (asla düz metni değil) dış servislere gönderir. Kabul edilemez olduğunda `--no-online` ile kapatın.
- Komut satırında verilen gizli bilgiler (anahtarlar, API anahtarları) kabuk geçmişinizde görünür — desteklendiği yerde ortam değişkenlerini tercih edin (`HASHES_API_KEY`, `MD5DECRYPT_EMAIL`/`MD5DECRYPT_CODE`).
- Güvenlik açığı nasıl bildirilir: [SECURITY.md](SECURITY.md).

<a id="lisans"></a>
# Lisans

[GNU Genel Kamu Lisansı v3.0](LICENSE) altında yayımlandı © 2026 TheDarkRoot.
