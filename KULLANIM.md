# n8n yanıt alamadığında yinelenen CRM kaydını önleme

[English README](README.md) · [Docker komutları](run.sh) · [Çevrimdışı testler](tests/test_lab.py)

İlk örnekte CRM kaydı ve kanıtı yazıldıktan sonra köprü durur. n8n yanıt alamaz. Aynı işlem yeniden iletildiğinde Gateway sonucu belirsiz tutar ve sonraki iş adımını engeller. İkinci örnek ret, değişiklik, kanıt sahipliği, bağımsız başvurular ve süre sonunu sınar.

## Ön sürümün amacı

**Bağımsız bir geliştiricinin yalnızca bu yönergelerle, yardım almadan kurulumu tamamlayabildiği henüz doğrulanmadı.** P1.7-rc.1 bu ilk dış denemeyi mümkün kılmak için hazırlandı. İki referans deneyi, gerekli imajın zaten bulunduğu tek bir Linux makinesinde yapıldı. Bir adımda takılırsan adım numarasını ve hassas bilgilerden arındırılmış kısa bir açıklamayı paylaş. Güvenlik konularında [özel bildirim yolunu](SECURITY.md) kullan.

Hakan Demirci / Leonardo Tales Dev · [Apache-2.0](LICENSE) · [Üçüncü taraf bildirimleri](THIRD_PARTY.md)

## Kaynak arşivinden başlama

Yalnız sentetik veri kullan. Kurulum ve yeniden üretim için `p1.7-rc.1` ön sürümünden 1. adımda adı verilen iki dosyayı indir. Etiket kabul edilen kaynağı gösterir. Bu sayfanın `main` sürümünde sonraki belge güncellemeleri bulunur. Paketi `main` üzerinden yeniden üretme. Otomatik kaynak indirmelerini dağıtım arşivinin yerine kullanma. [Paket değişiklik günlüğü](CHANGELOG.md) önceki deneyleri anlatır. Kullanımdan önce [güncel güvenlik politikasını](SECURITY.md) oku.

Yayın notlarındaki tam kaynak commit kimliğini ve arşiv SHA-256 değerini bakımcının GitHub dışında, güvenilir bir kanaldan ilettiği kayıtla karşılaştır. Özet eşleşmesi tek başına kaynağın kimliğini kanıtlamaz. İki dosyayı ve güvenilir özeti aldıktan sonra ilk adım Docker ve ağ erişimi gerektirmez.

Yerel Linux hesabının UID ve birincil GID değerleri sıfırdan büyük olmalı. Bash, GNU coreutils, GNU tar, gzip, Python 3.11 veya üzeri, SQLite `deserialize` desteği, bağlı `/proc` ve yazılabilir `/tmp` gerekir. Sana ait, yazılabilir, fiziksel bir dizin kullan. Üst dizinden grup mirası veya setgid gelmemeli. Koşum dizinleri kendi kullanıcına ve birincil grubuna ait, `0700` izinli olmalı. Yol boşluk içerebilir. Virgül, çift tırnak, iki nokta, ters eğik çizgi veya satır sonundan kaçın.

### 1. Arşivi doğrula ve aç

**lt-n8n-crm-p1.7-rc.1.tar.gz** ve **lt-n8n-crm-p1.7-rc.1.tar.gz.sha256** dosyalarının olduğu yeni dizinde başla. İstendiğinde güvenilir sağlayıcıdan ayrı bir kanalla aldığın 64 karakterli küçük harfli onaltılık özeti gir. Arşivle gelen özet tek başına kaynağın kimliğini doğrulamaz. Güvenilir özet yoksa dur. Önceki kurulum dizini varsa, özetler farklıysa veya bir denetim başarısız olursa blok durur.

```bash
(
  set -euo pipefail
  umask 077
  archive=lt-n8n-crm-p1.7-rc.1.tar.gz
  read -r -p 'SHA-256 > ' expected
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid SHA-256' >&2; exit 1; }
  [[ "$(cat -- "$archive.sha256")" == "$expected  $archive" ]] || { echo 'Checksum mismatch' >&2; exit 1; }
  printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
  mkdir -m 700 lt-n8n-crm-example
  tar --no-same-owner --no-same-permissions -xzf "$archive"
  cd lt-n8n-crm-example
  sha256sum -c --quiet SHA256SUMS
  python3 -I -S -B lab.py check
  python3 -I -S -B tests/test_lab.py
  python3 -I -S -B tests/test_cancel.py
  cat run.sh
  echo OFFLINE_OK
)
```

10 paket ve 8 giriş testinin ardından `OFFLINE_OK` bekle. Hata varsa dizini koru. Nedeni araştırdıktan sonra yeni dizinde başla. Başarı halinde aynı Bash terminalinde aşağıdaki komutla bir kez örnek dizinine geç ve kalan adımları orada çalıştır. Zaten doğrulanmış bir kaynak ağacın varsa kökünde `sha256sum -c --quiet SHA256SUMS` satırından `cat run.sh` satırına kadar kontrolleri uygula.

```bash
cd lt-n8n-crm-example
```

### 2. Yerel imajı doğrula

Yerel Docker Engine, standart bağlamalar, `/usr/bin/docker`, `/usr/bin/sudo`, `/run/docker.sock` ve gösterilen komutlar için izin gerekir. Host ve operatör hesabı güvenilir kabul edilir. Ağ dosya sistemleri, eşlenmiş kimlikler, rootless Docker, Docker Desktop ve Linux dışı sistemler sınanmadı.

Güvenilir imaj deposunun operatöründen `docker.io/n8nio/n8n:3.4.4` imajını onaylı kaynaktan veya doğrulanmış çevrimdışı aktarım yoluyla aynı Engine üzerinde hazırlamasını iste. İmaj arşive dahil değildir. Etiket tek başına yeterli olmaz. Aşağıdaki **yerel imaj kimliği** referans makinede ölçüldü. Registry manifest özeti sağlanmıyor. Yerel kimliği registry özeti olarak kullanma. Tam eşleşme sağlanamıyorsa çevrimdışı kontrollerde dur. Sabitleri değiştirme.

İsteğe bağlı bu operatör kontrolü yalnız yerel imaj sorgusu için bir kez sudo kullanır. Başarıda yalnız kimliği gösterir. Kapsayıcı başlatmaz. `lab.py check` ve `preflight` yerel dosyaları denetler. Devam etmeden önce burada `IMAGE_OK` gör veya operatörden eşdeğer doğrulamayı al.

```bash
(
  set -euo pipefail
  umask 077
  image=sha256:239af82b5092901ccf086942e1312a535faf6e329053ba653dad310eba119d19
  cfg=$(mktemp -d /tmp/lt-image-check.XXXXXXXX)
  trap 'rmdir -- "$cfg"' EXIT
  actual=$(/usr/bin/sudo -k -- /usr/bin/docker --host=unix:///run/docker.sock \
    --config="$cfg" image inspect --format '{{.Id}}' "$image")
  [[ "$actual" == "$image" ]]
  printf 'IMAGE_OK %s\n' "$actual"
)
```

İmaj Node 26.13.0 ve n8n 3.4.4 içerir. Örnekte Action Gateway 0.3.0-rc.1 bulunur. Başlatıcı indirme, build veya kurulum yapmaz. Hostta Node, npm, çalışan bir n8n sunucusu ve dış hesap gerekmez.

### 3. Kısa kurtarma deneyi

[Komutları](run.sh) inceledikten sonra etkileşimli Bash terminalinde aşağıdaki bloğu çalıştır. Betiği normal kullanıcıyla başlat. Yalnız iki kapsayıcı başlatma ve iki sınırlı kimlik sorgusu Docker CLI üzerinden sudo kullanır. Parolanı yalnız terminale gir.

```bash
(
  set -eu
  run=$(python3 -I -S -B lab.py prepare recovery)
  echo "$run"
  python3 -I -S -B lab.py preflight "$run"
  bash run.sh "$run"
)
```

İki profilde de her kartı oku. Terminalde o karta ait tam ifadeyi yaz. Onay için `ONAY <kod>`, ret için `RET <kod>` kullan. Tek boşluktan sonra karttaki sekiz karakteri aynen yaz. Açılı ayraçları yazma ve fazladan boşluk bırakma. Boş satır, `IPTAL`, üç hatalı giriş veya süre aşımı deneyi durdurur. Yalnız uygun bulduğun işlemi onayla. Kurtarma için pilot-301 ve pilot-302 ayrı onay gerektirir. Bu örnekte ret, CRM'e kayıt eklenmeden deneyi durdurur. Karar ve denetim dosyaları oluşabilir. 300 saniyelik süre istek oluşturulduğunda başlar ve başlangıç süresini içerir.

| Yürütme | Gözlem | CRM satırı |
|---|---|---:|
| 1 · pilot-301 | CRM ve proof aynı transaction içinde yazılır. COMMIT sonrasındaki kesinti beklenen bağlantı hatasını üretir. | 1 |
| 2 · pilot-301 | Aynı anahtar ve girdiyle tekrarda UNKNOWN ve yalnız review. Ek handler veya yazım yoktur. | 1 |
| 3 · pilot-302 | Ayrı başvuru EXECUTED olur ve tek next çalışır. | 2 |

İlk n8n hatası kasıtlıdır ve yalnız koşum günlüğünde görülebilir. Otomatik tekrar kapalıdır. Deney sürücüsü ayrı bir yürütme başlatır. Dış komutun başarıyla bitmesi beklenir. İki satır, iki proof, iki handler, iki COMMIT, bir review ve bir next aranır. Bir kapasite birimi açık, biri tamamlanmıştır. Otomatik uzlaştırma yapılmaz. Operatör sonucu `gateway/evidence/operator.html` altında bulunur.

### 4. Genişletilmiş kanıt deneyi

Yeni koşum kimliği kullan. Terminali en az beş dakika açık bırak. Her kartın kararını kendin ver. Aşağıdaki seçimler beş senaryoyu gözlemek içindir.

```bash
(
  set -eu
  run=$(python3 -I -S -B lab.py prepare evidence)
  echo "$run"
  python3 -I -S -B lab.py preflight "$run"
  bash run.sh "$run"
)
```

| Kart sırası | Planlanan seçim | Beklenti |
|---|---|---|
| T11 | ONAY | İlk karar, son yürütme. Gerçek süre dolunca BLOCKED. |
| T02 | RET | Tam kodlu ret ifadesini kullan. İki denemede de CRM satırı eklenmez. |
| T05 | ONAY | Yalnız adet 1 onaylanır. Adet 9 gönderilince CONFLICT. |
| T09-A | ONAY | Yazmadan önce kesinti. Tekrar UNKNOWN. |
| T09-B | ONAY | Girdide p14-t09a görülmesi kasıtlıdır. Aynı hedefe yalnız B kendi kanıtıyla yazar. |
| T10-A | ONAY | Aynı müşterinin teslimat talebi. |
| T10-B | ONAY | Aynı müşterinin ayrı eğitim talebi. |

T02 tekrarı, ilk T09-A kesintisi ve iki T10 tekrarı güvenilir süreçte, yedi n8n yürütmesinin dışında gerçekleşir. Yedi n8n yürütmesi sonunda üç CRM satırı, üç proof, dört handler, üç COMMIT, üç next ve dört review beklenir. T09-A için bir birim açık kalır. T05 ve T11'in yerel onayları yürütme yetkisine dönüşmez. Plan dışı seçim durdurur. Önceden tamamlanan etkiler kalır.

## Doğrulama ve tekrar

Betik yürütme sonunda kontrolleri yapar. Ayrı bir salt okunur kontrol için daha önce yazdırılan kimliği yol eklemeden gir.

```bash
read -r -p 'Koşum kimliği: ' run
python3 -I -S -B lab.py verify "$run"
```

Kimliği, sayıları ve ilgili tam durumu doğrula. Kurtarma için `RECOVERY_CHECKS_OK_PENDING_HUMAN_ATTESTATION_AND_REVIEW`, geniş deney için `EVIDENCE_CHECKS_OK_PENDING_HUMAN_ATTESTATION_AND_REVIEW` beklenir. İnsan beyanı ve bağımsız kabul ayrıca gerekir. Doğrulayıcı çalışma zamanını, n8n dallarını, makbuzları, ölçüm ve audit zincirini, kapanış özetlerini ve fiziksel kayıtları karşılaştırır. SQLite, görünür yazıcılar ve yan dosyalar kontrol edildikten sonra yalnız bellekte incelenir.

- [Bağlama tablosunda](README.md#how-the-boundary-works) tüm erişimler gösterilir. Gateway kendi verisine ve IPC dizinine yazar. n8n yalnız kendi alanına yazabilir. CRM dosyası n8n için salt okunurdur, içeriği okunabilir. İki rol ayrı ağ alanlarında, ek yetkisiz ve salt okunur kökle çalışır. Port, kullanıcının ev dizini ve Docker soketi bağlanmaz.
- `runs/<kimlik>/` altında iki rolün `gateway.json` ve `n8n.json` kayıtlarını, `operator/submitted/`, `gateway/data/`, `gateway/evidence/` ve `n8n/evidence/` dizinlerini bulabilirsin. Neden araştırırken `stopped.json` veya `failed.json` işaretlerini kontrol et.
- Eksik imaj, değişen dosya, süre sonu veya hata durumunda eski koşumu koru. Aynı kimliği tekrar başlatma. Yeni bir başlangıç için ilgili bloğu baştan uygula. Sabitleri ve yetki sınırlarını gevşetme.
- Profil, parola veya ham log paylaşma. Dağıtım için yalnız temiz kaynak arşivini kullan. Aynı kullanıcı ve host güvenilir varsayılır. Bu deney imzalı kimlik veya üretim garantisi sunmaz.
- Doğrulamadan önce diğer SQLite görüntüleyicilerini kapat. Görünür açık dosya veya yan dosya incelemeyi engelleyebilir. İlk boş hedef mesajı n8n ölçümlerinden önce gelir. Sonuçta sırasıyla 4 ve 8 doğrudan yazma engeli ile 7 ve 9 IPC reddini denetle.
- Referans imajda Python görev çalıştırıcısı uyarısı görüldü. Bu akışlar yalnız Manual Trigger, HTTP Request ve IF düğümlerini kullanır. Hostta Python gereksinimi sürer. Başka hataları ayrıca incele.

Özgün kod ve belgeler [Apache-2.0](LICENSE) kapsamındadır. [Bileşenler ve lisans kapsamı](THIRD_PARTY.md) · [Katkı rehberi](CONTRIBUTING.md) · [Sürüm notları](CHANGELOG.md)
