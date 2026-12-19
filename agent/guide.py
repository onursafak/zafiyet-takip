"""Şablon tabanlı Türkçe özet ve adım adım yama kılavuzu üretimi (yapay zekâ kullanılmaz)."""

SEV_TR = {
    "CRITICAL": "Kritik",
    "HIGH": "Yüksek",
    "MEDIUM": "Orta",
    "LOW": "Düşük",
    "NONE": "Yok",
    "UNKNOWN": "Henüz belirlenmemiş",
}

CWE_TR = {
    "CWE-20": "hatalı girdi doğrulama",
    "CWE-22": "dizin geçişi (path traversal)",
    "CWE-77": "komut enjeksiyonu",
    "CWE-78": "işletim sistemi komut enjeksiyonu",
    "CWE-79": "siteler arası betik çalıştırma (XSS)",
    "CWE-89": "SQL enjeksiyonu",
    "CWE-94": "kod enjeksiyonu",
    "CWE-119": "bellek sınırı aşımı",
    "CWE-120": "arabellek taşması",
    "CWE-121": "yığın tabanlı arabellek taşması",
    "CWE-122": "heap tabanlı arabellek taşması",
    "CWE-125": "sınır dışı okuma",
    "CWE-190": "tamsayı taşması",
    "CWE-200": "hassas bilgi ifşası",
    "CWE-269": "hatalı yetki yönetimi",
    "CWE-276": "hatalı varsayılan izinler",
    "CWE-284": "hatalı erişim kontrolü",
    "CWE-285": "hatalı yetkilendirme",
    "CWE-287": "hatalı kimlik doğrulama",
    "CWE-288": "alternatif yolla kimlik doğrulama atlatma",
    "CWE-306": "kritik işlev için kimlik doğrulama eksikliği",
    "CWE-352": "siteler arası istek sahteciliği (CSRF)",
    "CWE-362": "yarış durumu (race condition)",
    "CWE-400": "kontrolsüz kaynak tüketimi (DoS)",
    "CWE-416": "serbest bırakılmış belleğin kullanımı (use-after-free)",
    "CWE-434": "tehlikeli dosya türü yükleme",
    "CWE-476": "NULL işaretçi başvurusu",
    "CWE-502": "güvenilmeyen verinin serileştirmeden çıkarılması",
    "CWE-601": "açık yönlendirme",
    "CWE-611": "XML harici varlık (XXE)",
    "CWE-639": "kullanıcı kontrollü anahtarla yetki atlatma (IDOR)",
    "CWE-787": "sınır dışı yazma",
    "CWE-798": "sabit kodlanmış kimlik bilgisi",
    "CWE-862": "yetkilendirme eksikliği",
    "CWE-863": "hatalı yetkilendirme",
    "CWE-918": "sunucu taraflı istek sahteciliği (SSRF)",
    "CWE-1321": "prototip kirliliği",
}

# Ekosisteme göre güncelleme komutu şablonları (GitHub Advisory)
ECOSYSTEM_CMD = {
    "npm": "npm install {pkg}@{ver}",
    "pip": "pip install --upgrade \"{pkg}>={ver}\"",
    "rubygems": "bundle update {pkg}  (Gemfile: gem '{pkg}', '>= {ver}')",
    "maven": "pom.xml içinde {pkg} sürümünü {ver} veya üzerine yükseltin",
    "nuget": "dotnet add package {pkg} --version {ver}",
    "go": "go get {pkg}@v{ver_nov} && go mod tidy",
    "composer": "composer require \"{pkg}:^{ver}\"",
    "rust": "Cargo.toml içinde {pkg} = \"{ver}\" yapıp cargo update -p {pkg}",
    "pub": "pubspec.yaml içinde {pkg}: ^{ver} yapıp dart pub upgrade",
    "swift": "Package.swift içinde {pkg} bağımlılığını {ver} sürümüne yükseltin",
    "actions": "Workflow dosyalarında {pkg} eylemini {ver} sürümüne sabitleyin",
}

# Üreticiye özel uygulama ve doğrulama ipuçları
VENDOR_TIPS = {
    "Microsoft": {
        "apply": "Güncellemeyi Windows Update, WSUS, Microsoft Intune veya Configuration Manager üzerinden dağıtın. Çevrimdışı kurulum için KB paketini Microsoft Update Catalog'dan (catalog.update.microsoft.com) indirin.",
        "verify": "PowerShell'de `Get-HotFix -Id KBxxxxxxx` veya `winver` ile derleme numarasını kontrol edin; Intune/WSUS uyumluluk raporunu inceleyin.",
    },
    "Cisco": {
        "apply": "Bültendeki 'Fixed Software' tablosundan cihaz sürümünüze uygun düzeltilmiş sürümü belirleyin, Cisco Software Center'dan indirip bakım penceresinde yükleyin.",
        "verify": "`show version` komutuyla çalışan sürümü doğrulayın; Cisco Software Checker aracıyla kalan zafiyet olup olmadığını kontrol edin.",
    },
    "Fortinet": {
        "apply": "Fortinet Upgrade Path Tool ile önerilen yükseltme yolunu çıkarın, yapılandırma yedeği aldıktan sonra firmware'i FortiManager veya cihaz arayüzünden yükleyin.",
        "verify": "CLI'da `get system status` ile sürümü doğrulayın; bültendeki IoC'lere (gösterge) göre günlükleri inceleyin.",
    },
    "Palo Alto Networks": {
        "apply": "PAN-OS için Device > Software menüsünden ya da Panorama üzerinden bültende belirtilen düzeltilmiş sürüme (hotfix dahil) yükseltin.",
        "verify": "`show system info` ile sw-version değerini kontrol edin; varsa Threat Prevention imza güncellemelerini doğrulayın.",
    },
    "VMware": {
        "apply": "Broadcom destek portalındaki VMSA bülteninde 'Response Matrix' tablosundan düzeltilmiş sürümü belirleyip vSphere Lifecycle Manager ile uygulayın.",
        "verify": "vCenter/ESXi sürüm ve build numarasını bültendeki düzeltilmiş build ile karşılaştırın.",
    },
    "Ivanti": {
        "apply": "Ivanti müşteri portalından düzeltilmiş sürümü indirin; Ivanti'nin yayımladığı bütünlük denetleme aracını (ICT) yükseltmeden önce ve sonra çalıştırın.",
        "verify": "Yönetim arayüzünde sürümü doğrulayın ve ICT çıktısında bulgu olmadığını kontrol edin.",
    },
    "Citrix": {
        "apply": "NetScaler/Citrix bültenindeki düzeltilmiş build'e yükseltin; bültende önerilen oturum sonlandırma komutlarını uygulayın.",
        "verify": "`show version` ile build numarasını kontrol edin.",
    },
    "Apple": {
        "apply": "Cihaz yönetim sisteminizden (MDM) zorunlu yazılım güncellemesi atayın veya Ayarlar > Genel > Yazılım Güncelleme ile güncelleyin.",
        "verify": "MDM envanterinde işletim sistemi sürümünün düzeltilmiş sürüme eşit veya yüksek olduğunu doğrulayın.",
    },
    "Google": {
        "apply": "Chrome için yönetim konsolundan veya grup ilkesiyle otomatik güncellemeyi zorlayın ve tarayıcının yeniden başlatılmasını sağlayın.",
        "verify": "chrome://settings/help sayfasında veya envanter aracında sürümü kontrol edin.",
    },
}

DEFAULT_TIPS = {
    "apply": "Üreticinin bülteninde belirtilen düzeltilmiş sürümü indirip değişiklik yönetimi sürecinize uygun bir bakım penceresinde uygulayın.",
    "verify": "Ürünün yönetim arayüzünden veya komut satırından çalışan sürümü kontrol edip bültendeki düzeltilmiş sürümle karşılaştırın.",
}


def _main_vendor(item):
    for v in item.get("vendors", []):
        if v in VENDOR_TIPS:
            return v
    return item["vendors"][0] if item.get("vendors") else None


def summary_tr(item):
    vendor = _main_vendor(item)
    products = [p for p in item.get("products", []) if p][:3]
    target = " / ".join(products) if products else "ilgili ürün"
    if vendor and vendor not in target:
        target = f"{vendor} {target}"
    kind = None
    for c in item.get("cwes", []):
        if c in CWE_TR:
            kind = CWE_TR[c]
            break
    sev = SEV_TR.get(item.get("severity"), "Henüz belirlenmemiş")
    score = f", CVSS {item['cvss']}" if item.get("cvss") is not None else ""
    text = f"{target} ürününde"
    text += f" {kind} türünde" if kind else ""
    text += f" bir güvenlik açığı bulunuyor. Önem derecesi: {sev}{score}."
    if item.get("kev"):
        text += " CISA tarafından aktif olarak istismar edildiği doğrulanmıştır."
        if item.get("ransomware"):
            text += " Fidye yazılımı kampanyalarında kullanıldığı biliniyor."
    elif item.get("exploited"):
        text += " Üretici, zafiyetin istismar edildiğini bildiriyor."
    return text


def _priority(item):
    sev = item.get("severity")
    if item.get("kev") or item.get("exploited"):
        due = f" CISA'nın federal kurumlar için belirlediği son tarih: {item['kev_due_date']}." if item.get("kev_due_date") else ""
        return "Acil", "Zafiyet aktif olarak istismar ediliyor. İnternete açık sistemlerden başlayarak 24-72 saat içinde yamalayın veya geçici önlem uygulayın." + due
    if sev == "CRITICAL":
        return "Çok yüksek", "Kritik önem derecesi. 7 gün içinde yamalamayı hedefleyin; internete açık sistemlere öncelik verin."
    if sev == "HIGH":
        return "Yüksek", "Yüksek önem derecesi. 14-30 gün içinde planlı bakımda yamalayın."
    if sev == "MEDIUM":
        return "Orta", "Orta önem derecesi. Bir sonraki rutin yama döngüsünde uygulayın."
    if sev == "LOW":
        return "Düşük", "Düşük önem derecesi. Rutin bakım döngüsünde değerlendirin."
    return "Belirsiz", "Önem derecesi henüz yayımlanmadı. Etkilenen ürünü kullanıyorsanız bülteni izleyin ve güncelleme yayımlandığında uygulayın."


def build_guide(item):
    vendor = _main_vendor(item)
    tips = VENDOR_TIPS.get(vendor, DEFAULT_TIPS)
    steps = []

    # 1. Etkilenen varlıkları belirle
    lines = []
    for a in item.get("affected", [])[:8]:
        name = " ".join(x for x in (a.get("vendor"), a.get("product")) if x)
        lines.append(f"• {name}" + (f" (etkilenen sürümler: {a['versions']})" if a.get("versions") else ""))
    if len(item.get("affected", [])) > 8:
        lines.append(f"• … ve {len(item['affected']) - 8} ürün/sürüm daha (bültene bakın)")
    detail = "Envanterinizde aşağıdaki ürünleri ve sürümleri arayın:\n" + "\n".join(lines) if lines else \
        "Bültendeki ürün listesini envanterinizle karşılaştırarak etkilenen sistemleri belirleyin."
    steps.append({"title": "Etkilenen sistemleri belirleyin", "detail": detail})

    # 2. Önceliklendir
    level, text = _priority(item)
    steps.append({"title": f"Önceliği belirleyin: {level}", "detail": text})

    # 3. Geçici önlem (varsa)
    mitig = []
    if item.get("kev_required_action"):
        mitig.append("CISA'nın önerdiği eylem: " + item["kev_required_action"])
    mitig.extend(item.get("workarounds", [])[:3])
    mitig_links = [p for p in item.get("patches", []) if p["type"] == "mitigation"]
    for p in mitig_links[:3]:
        mitig.append("Azaltıcı önlem kaynağı: " + p["url"])
    if mitig:
        steps.append({"title": "Yama uygulanana kadar geçici önlem alın", "detail": "\n".join(mitig)})

    # 4. Yamayı edin
    get_lines = []
    for f in item.get("fixed_versions", [])[:8]:
        if f.get("ecosystem") or f.get("package"):
            eco = (f.get("ecosystem") or "").lower()
            tmpl = ECOSYSTEM_CMD.get(eco)
            ver = f.get("version", "")
            cmd = tmpl.format(pkg=f.get("package"), ver=ver, ver_nov=ver.lstrip("v")) if tmpl else None
            get_lines.append(f"• {f.get('package')} ({f.get('ecosystem')}): {ver} veya üzeri" + (f"\n   Komut: {cmd}" if cmd else ""))
        else:
            get_lines.append(f"• {f.get('product')}: {f.get('version')}")
    kbs = [p["title"] for p in item.get("patches", []) if p["type"] == "kb"]
    if kbs and not get_lines:
        get_lines.append("• Güncelleme paketleri: " + ", ".join(kbs[:10]))
    primary = [p for p in item.get("patches", []) if p["type"] in ("patch", "advisory", "kb")]
    if primary:
        get_lines.append("Üretici bülteni / yama bağlantısı: " + primary[0]["url"])
    if not get_lines:
        get_lines.append("Henüz bir yama bağlantısı yayımlanmadı. Üretici bültenini takip edin; bu kayıt yama yayımlandığında güncellenecektir.")
    steps.append({"title": "Düzeltilmiş sürümü veya yamayı edinin", "detail": "\n".join(get_lines)})

    # 5. Test ve yedek
    steps.append({
        "title": "Test edin ve yedek alın",
        "detail": "Yamayı önce test/ön üretim ortamında deneyin. Uygulamadan önce yapılandırma yedeği veya anlık görüntü (snapshot) alın ve geri dönüş planını hazırlayın.",
    })

    # 6. Uygula
    steps.append({"title": "Yamayı uygulayın", "detail": tips["apply"]})

    # 7. Doğrula
    verify = tips["verify"]
    if item.get("kev") or item.get("exploited"):
        verify += " Aktif istismar bildirildiği için yama öncesi döneme ait günlükleri olası ihlal göstergeleri açısından inceleyin."
    steps.append({"title": "Doğrulayın", "detail": verify})

    # 8. Kayıt
    steps.append({
        "title": "Kaydedin ve kapatın",
        "detail": "Yamalanan sistemleri, tarihi ve sorumluyu değişiklik kaydınıza işleyin. Uygulamadaki yama durumunu 'Yamalandı' olarak güncelleyin.",
    })
    return {"priority": level, "steps": steps}


def enrich(item):
    item["summary_tr"] = summary_tr(item)
    item["guide"] = build_guide(item)
    if not item.get("title"):
        prods = ", ".join(item.get("products", [])[:2])
        item["title"] = f"{item['id']}" + (f" — {prods}" if prods else "")
    return item
