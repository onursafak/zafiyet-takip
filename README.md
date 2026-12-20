# Zafiyet Takip

Şirket BT ekipleri için zafiyet takip ve yama kılavuzu uygulaması. Sunucu gerektirmez, ücretsizdir.

```
GitHub Actions (saatte bir)                 GitHub Pages                 iPhone
┌──────────────────────────────┐   JSON   ┌──────────────────┐  indir  ┌────────────────────┐
│ agent/main.py                │ ───────► │ data/vulns.json  │ ◄────── │ SwiftUI uygulaması │
│ NVD · CISA KEV · GitHub Adv. │          │ data/meta.json   │         │ akış · Ürünlerim   │
│ MSRC · Fortinet/Cisco/PAN RSS│          │ index.html       │         │ kılavuz · durum    │
│ birleştir + Türkçe kılavuz   │          └──────────────────┘         │ yerel bildirim     │
└──────────────────────────────┘                                       └────────────────────┘
```

## Klasörler

| Yol | İçerik |
|---|---|
| `agent/` | Python ajanı (yalnızca standart kütüphane, ek paket yok) |
| `agent/sources/` | Her kaynak için okuyucu: `nvd`, `kev`, `ghsa`, `msrc`, `rss` |
| `agent/guide.py` | Şablon tabanlı Türkçe özet ve adım adım yama kılavuzu |
| `agent/config.json` | Tarama süreleri, saklama süresi, RSS bülten listesi |
| `agent/tests/` | Örnek verilerle çevrimdışı testler |
| `.github/workflows/zafiyet-ajani.yml` | Saatlik çalışma ve Pages yayını |
| `ios/ZafiyetTakip/` | SwiftUI uygulamasının kaynak kodu (iOS 17+) |

---

## Kurulum rehberi

### 1. GitHub deposu (5 dk)

1. GitHub'da **yeni depo** oluşturun, ör. `zafiyet-takip`. **Public** seçin.
   - Ücretsiz hesapta GitHub Pages yalnızca açık depolarda çalışır. Depoda yalnızca kod ve herkese açık CVE verisi bulunur, gizli bilgi yoktur.
   - Açık depolarda Actions dakikaları ücretsizdir.
2. Bu klasörün tüm içeriğini depoya yükleyin (gizli `.github` klasörü dahil):
   ```bash
   cd zafiyet-takip
   git init && git add . && git commit -m "İlk sürüm"
   git branch -M main
   git remote add origin https://github.com/KULLANICI_ADINIZ/zafiyet-takip.git
   git push -u origin main
   ```

### 2. GitHub Pages

Depo > **Settings > Pages > Build and deployment > Source: "GitHub Actions"** seçin.

### 3. GitHub Actions

1. Depo > **Actions** sekmesi. İş akışları kapalıysa "I understand… enable" ile açın.
2. **Zafiyet ajanı** > **Run workflow** ile ilk çalıştırmayı elle başlatın (2-5 dk sürer; ilk çalıştırma son 14 günü tarar).
3. Bittiğinde `https://KULLANICI_ADINIZ.github.io/zafiyet-takip/` adresinde kaynak durum tablosunu görürsünüz. Uygulamanın kullanacağı adres:
   `https://KULLANICI_ADINIZ.github.io/zafiyet-takip/data/vulns.json`
4. İsteğe bağlı ama önerilir: ücretsiz **NVD API anahtarı** alın (https://nvd.nist.gov/developers/request-an-api-key) ve depoya **Settings > Secrets and variables > Actions > New repository secret** ile `NVD_API_KEY` adıyla ekleyin. Anahtar NVD hız sınırını 10 kat artırır.

Sonrasında ajan her saat kendiliğinden çalışır.

> **Not:** GitHub, açık depolarda 60 gün boyunca hiç commit olmazsa zamanlanmış iş akışlarını durdurur ve e-posta ile haber verir. Actions sekmesinden tek tıkla yeniden açabilirsiniz.

### 4. iOS uygulaması (Xcode)

Gereken: Mac, Xcode 15 veya üzeri, iOS 17+ iPhone.

1. Xcode > **File > New > Project > iOS > App**
   - Product Name: `ZafiyetTakip`, Interface: **SwiftUI**, Language: **Swift**, Storage: **None**
2. Xcode'un oluşturduğu `ContentView.swift` ve `ZafiyetTakipApp.swift` dosyalarını silin (Move to Trash).
3. `ios/ZafiyetTakip/` içindeki tüm `.swift` dosyalarını ve `Views` klasörünü Xcode'daki proje klasörüne sürükleyin ("Copy items if needed" işaretli, hedef `ZafiyetTakip` seçili).
4. Proje > Target **ZafiyetTakip** > **General**: Minimum Deployments **iOS 17.0**.
5. **Signing & Capabilities**:
   - Team: Apple kimliğiniz.
   - **+ Capability > Background Modes** > **Background fetch** kutusunu işaretleyin.
6. **Info** sekmesi: yeni satır ekleyin
   - Key: `Permitted background task scheduler identifiers` (`BGTaskSchedulerPermittedIdentifiers`)
   - Item 0: `com.zafiyettakip.refresh`
7. iPhone'u bağlayın, Çalıştır (⌘R). Uygulamada **Ayarlar** sekmesine Pages adresini (`…/data/vulns.json`) girin, **Bildirimlere izin ver**'e dokunun, **Ürünlerim** sekmesinden kullandığınız ürünleri ekleyin.

Alternatif: `brew install xcodegen && cd ios && xcodegen` komutu 4-6. adımları içeren projeyi `ios/project.yml` dosyasından otomatik oluşturur (bundle ID'yi değiştirin).

**Dağıtım:** Ücretsiz Apple kimliğiyle kendi iPhone'unuza kurabilirsiniz (7 günde bir Xcode'dan yeniden yüklemek gerekir). Ekibe dağıtmak için Apple Developer Program (yıllık ücretli) ile TestFlight kullanılır.

**Arka plan yenilemesini simülatörde denemek:** Uygulama çalışırken Xcode'da duraklatın (⏸) ve lldb'ye yazın:
```
e -l objc -- (void)[[BGTaskScheduler sharedScheduler] _simulateLaunchForTaskWithIdentifier:@"com.zafiyettakip.refresh"]
```

---

## Nasıl çalışır?

**Ajan (her saat):**
1. Önceki yayındaki `vulns.json` okunur (geçmiş kaybolmaz).
2. Kaynaklar taranır: NVD (son 3 günde yayımlananlar), CISA KEV (son 365 gün), GitHub Advisory (son 3 gün), MSRC (son 2 aylık bülten), Fortinet / Cisco / Palo Alto RSS. Bir kaynak hata verirse diğerleri etkilenmez; durum `meta.json`'a yazılır.
3. Kayıtlar CVE numarasıyla birleştirilir: KEV işareti ve son tarih, NVD CVSS puanı ve etkilenen sürümler, GitHub Advisory düzeltilmiş paket sürümü, MSRC KB numaraları, üretici bülteni bağlantısı. CVE'si olmayan üretici bültenleri bülten numarasıyla (ör. `FG-IR-26-101`) tutulur.
4. Her kayıt için Türkçe özet ve 7-8 adımlı yama kılavuzu üretilir: etkilenen sürümler → öncelik (KEV ise "Acil") → geçici önlem → yama/paket komutu → test ve yedek → üreticiye özel uygulama talimatı → doğrulama komutu → kayıt.
5. Son 21 günün kayıtları + son 365 günün KEV kayıtları yayımlanır.

**Uygulama:**
- *Tüm Zafiyetler:* arama, önem derecesi, yalnızca KEV, yamalananları gizle filtreleri.
- *Ürünlerim:* eklediğiniz üretici/ürünlerle eşleşen zafiyetler (kısmi ve harf duyarsız eşleşme).
- *Detay:* Türkçe özet, yama kılavuzu, bülten/yama bağlantıları, etkilenen ve düzeltilmiş sürümler, yama durumu (Yeni / İnceleniyor / Planlandı / Yamalandı / Etkilenmiyoruz) ve not. Bu bilgiler yalnızca telefonda saklanır.
- *Bildirim:* iOS arka plan yenilemesiyle (genellikle birkaç saatte bir) yeni eşleşmeler için yerel bildirim.

## Ayarlar (`agent/config.json`)

- `retention_days`, `kev_retention_days`: ne kadar geriye dönük kayıt yayımlanacağı.
- `rss_feeds`: üretici bülteni ekleyip çıkarın. Her kayıt `name`, `vendor`, `url` alanı alır (RSS veya Atom).
- Kaynağı kapatmak için ilgili `enabled` değerini `false` yapın.

## Testler

```bash
python -m unittest discover -s agent/tests -v
```

## Sınırlamalar (v1)

- Bildirimler anlık değildir; zamanlamayı iOS belirler. Anlık bildirim için ileride APNs + küçük bir sunucusuz servis (ör. Cloudflare Workers) eklenebilir.
- Kılavuzlar şablonla üretilir; açıklamalar kaynak dilinde (İngilizce) gösterilir.
- Cisco ve Fortinet RSS akışları her zaman CVE numarası içermez. Bu durumda kayıt bülten numarasıyla listelenir ve NVD eşleşmesi gelince ayrıca görünür.
- Yama durumları cihazda tutulur, ekip içinde paylaşılmaz.

---

## Bülten ve yapay zekâ (v2)

Ajan her çalıştırmada `data/bulletin.json` da yayımlar. Uygulamadaki **Bülten** sekmesi bunu okur:

| Bölüm | Kaynak |
|---|---|
| Bugün bilmen gereken 5 şey | Yapay zekâ özeti (anahtar yoksa şablon) |
| Acil | Son 7 günde CISA KEV'e eklenen / istismar edilen açıklar + son 3 günün kritik açıkları |
| Gündem | BleepingComputer, The Hacker News, SecurityWeek, Dark Reading |
| Tehdit | CISA Advisories, USOM, ransomware.live (Türkiye mağdurları ayrı), isteğe bağlı ThreatFox ve AlienVault OTX |

Türkiye ile ilgili öğeler ve `config.json > bulletin.focus_vendors` ile uygulamadaki **Ürünlerim** listesine uyanlar öne çıkar.

### İsteğe bağlı GitHub Secrets

| Secret | Ne işe yarar |
|---|---|
| `ANTHROPIC_API_KEY` | Claude ile Türkçe özet, 1-5 öncelik, açığa özel yama kılavuzu ve günün özeti. Yoksa şablon kullanılır. |
| `ABUSECH_AUTH_KEY` | abuse.ch ThreatFox göstergeleri (ücretsiz anahtar: auth.abuse.ch) |
| `OTX_API_KEY` | AlienVault OTX tehdit raporları (ücretsiz hesap) |

Maliyet sınırları `config.json > ai` altında: çalıştırma başına en fazla 40 özet ve 8 kılavuz; her sonuç `data/ai-cache.json` içinde saklanır, aynı öğe tekrar özetlenmez. Varsayılan model `claude-haiku-5-5`.
Pages ana sayfasında (index.html) her kaynağın ve yapay zekânın durumu, harcanan token sayısıyla birlikte görünür.
