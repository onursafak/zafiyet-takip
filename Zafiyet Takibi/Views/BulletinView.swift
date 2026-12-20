import SwiftUI

/// Bülten sekmesi: günün özeti + Acil · Gündem · Tehdit istihbaratı.
struct BulletinView: View {
    @Environment(AppStore.self) private var store
    @State private var bulletinStore = BulletinStore.shared
    @State private var section: BulletinSection = .urgent
    @State private var onlyTurkey = false
    @State private var onlyMine = false
    @State private var query = ""
    @State private var briefExpanded = true

    enum BulletinSection: String, CaseIterable, Identifiable {
        case urgent, news, threats
        var id: String { rawValue }
        var title: String {
            switch self {
            case .urgent: "Acil"
            case .news: "Gündem"
            case .threats: "Tehdit"
            }
        }
    }

    private var bulletin: Bulletin? { bulletinStore.bulletin }

    var body: some View {
        NavigationStack {
            List {
                if let error = bulletinStore.errorMessage, store.isConfigured {
                    Section {
                        Label(error, systemImage: "wifi.exclamationmark")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                    }
                }

                if let brief = bulletin?.brief, !brief.points.isEmpty, query.isEmpty {
                    Section { briefCard(brief) }
                }

                if bulletin != nil {
                    Section {
                        Picker("Bölüm", selection: $section) {
                            ForEach(BulletinSection.allCases) { s in
                                Text("\(s.title) (\(count(for: s)))").tag(s)
                            }
                        }
                        .pickerStyle(.segmented)
                        .listRowSeparator(.hidden)
                    }

                    switch section {
                    case .urgent: urgentSection
                    case .news: itemsSection(bulletin?.news ?? [], emptyText: "Bu filtrelere uyan haber yok")
                    case .threats: itemsSection(bulletin?.threats ?? [], emptyText: "Bu filtrelere uyan tehdit kaydı yok")
                    }

                    Section { footer }
                        .listRowSeparator(.hidden)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Bülten")
            .navigationDestination(for: String.self) { id in
                VulnDetailView(vulnID: id)
            }
            .navigationDestination(for: BulletinItem.self) { item in
                BulletinItemDetailView(item: item)
            }
            .searchable(text: $query, prompt: "Haber, CVE veya üretici ara")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Toggle("Yalnızca Türkiye ile ilgili", isOn: $onlyTurkey)
                        Toggle("Yalnızca ürünlerimle ilgili", isOn: $onlyMine)
                    } label: {
                        Image(systemName: onlyTurkey || onlyMine
                              ? "line.3.horizontal.decrease.circle.fill"
                              : "line.3.horizontal.decrease.circle")
                    }
                    .accessibilityLabel("Filtrele")
                }
            }
            .refreshable {
                await bulletinStore.refresh()
                await store.refresh()
            }
            .overlay {
                if bulletin == nil {
                    if !store.isConfigured {
                        ContentUnavailableView("Veri adresi girilmedi", systemImage: "link",
                                               description: Text("Ayarlar sekmesine GitHub Pages adresini girin."))
                    } else if bulletinStore.isLoading {
                        ProgressView("Bülten yükleniyor…")
                    } else {
                        ContentUnavailableView("Bülten yok", systemImage: "newspaper",
                                               description: Text("Aşağı çekerek yenileyin."))
                    }
                }
            }
            .task { await bulletinStore.refreshIfStale() }
        }
    }

    // MARK: Günün özeti

    private func briefCard(_ brief: Brief) -> some View {
        DisclosureGroup(isExpanded: $briefExpanded) {
            VStack(alignment: .leading, spacing: 12) {
                if let headline = brief.headline {
                    Text(headline).font(.subheadline).foregroundStyle(.secondary)
                }
                ForEach(Array(brief.points.enumerated()), id: \.offset) { index, point in
                    HStack(alignment: .top, spacing: 10) {
                        Text("\(index + 1)")
                            .font(.caption.weight(.bold))
                            .frame(width: 22, height: 22)
                            .background(Color.accentColor.opacity(0.15), in: Circle())
                        VStack(alignment: .leading, spacing: 2) {
                            Text(point.title).font(.subheadline.weight(.semibold))
                            Text(point.detail).font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }
                if brief.ai == true {
                    Label("Yapay zekâ ile özetlendi. Önemli kararlardan önce kaynağı kontrol edin.", systemImage: "sparkles")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.top, 6)
        } label: {
            Label("Bugün bilmen gereken 5 şey", systemImage: "list.star")
                .font(.headline)
        }
    }

    // MARK: Acil

    private var watchedIDs: Set<String> { Set(store.watchedItems.map(\.id)) }

    private var filteredUrgent: [UrgentItem] {
        let mine = watchedIDs
        let q = query.normalizedForSearch
        let list = (bulletin?.urgent ?? []).filter { u in
            if onlyMine && !(mine.contains(u.id) || u.focus) { return false }
            if onlyTurkey { return false }  // acil açıklar ülkeye özgü değildir
            if !q.isEmpty && !([u.id, u.title ?? ""] + u.vendors + u.products).joined(separator: " ").normalizedForSearch.contains(q) { return false }
            return true
        }
        // Ürünlerimle eşleşenler en üstte, sonra ajanın sıralaması
        return list.enumerated().sorted { a, b in
            let am = mine.contains(a.element.id) || a.element.focus
            let bm = mine.contains(b.element.id) || b.element.focus
            return am != bm ? am : a.offset < b.offset
        }.map(\.element)
    }

    @ViewBuilder
    private var urgentSection: some View {
        let list = filteredUrgent
        let mine = watchedIDs
        Section {
            if list.isEmpty {
                Text(onlyTurkey ? "Acil açıklar ülkeye göre filtrelenmez; Türkiye filtresini kapatın." : "Son günlerde acil bir açık yok.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(list) { u in
                if store.items.contains(where: { $0.id == u.id }) {
                    NavigationLink(value: u.id) { UrgentRow(item: u, isMine: mine.contains(u.id) || u.focus) }
                } else if let link = u.link.flatMap(URL.init(string:)) {
                    Link(destination: link) { UrgentRow(item: u, isMine: mine.contains(u.id) || u.focus) }
                        .foregroundStyle(.primary)
                } else {
                    UrgentRow(item: u, isMine: mine.contains(u.id) || u.focus)
                }
            }
        } header: {
            Text("Aktif istismar edilen ve kritik açıklar")
        } footer: {
            Text("Son 7 günde CISA KEV'e eklenen veya istismar edildiği bildirilen açıklar ile son 3 günün kritik açıkları.")
        }
    }

    // MARK: Gündem ve Tehdit

    private func filtered(_ items: [BulletinItem]) -> [BulletinItem] {
        let q = query.normalizedForSearch
        let list = items.filter { i in
            if onlyTurkey && !i.turkey { return false }
            if onlyMine && !(i.focus || i.matches(store.watched)) { return false }
            if !q.isEmpty && !i.searchBlob.contains(q) { return false }
            return true
        }
        return list.enumerated().sorted { a, b in
            let am = a.element.turkey || a.element.focus || a.element.matches(store.watched)
            let bm = b.element.turkey || b.element.focus || b.element.matches(store.watched)
            return am != bm ? am : a.offset < b.offset
        }.map(\.element)
    }

    @ViewBuilder
    private func itemsSection(_ items: [BulletinItem], emptyText: String) -> some View {
        let list = filtered(items)
        Section {
            if list.isEmpty {
                Text(emptyText).font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(list) { item in
                NavigationLink(value: item) {
                    BulletinRow(item: item, isMine: item.focus || item.matches(store.watched))
                }
            }
        } footer: {
            if section == .threats {
                Text("Kaynaklar: CISA, USOM, ransomware.live; anahtar eklenirse abuse.ch ThreatFox ve AlienVault OTX.")
            }
        }
    }

    private func count(for s: BulletinSection) -> Int {
        switch s {
        case .urgent: bulletin?.urgent.count ?? 0
        case .news: bulletin?.news.count ?? 0
        case .threats: bulletin?.threats.count ?? 0
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let date = DateParser.parse(bulletin?.generatedAt) {
                Text("Güncellendi: \(date.formatted(.relative(presentation: .named)))")
            }
            if let ai = bulletin?.ai {
                Text(ai.enabled ? "Özetler yapay zekâ ile hazırlanıyor." : "Yapay zekâ kapalı; özetler şablonla hazırlanıyor.")
            }
        }
        .font(.caption2)
        .foregroundStyle(.secondary)
    }
}

// MARK: - Satırlar

struct PriorityDot: View {
    let level: Int

    var color: Color {
        switch level {
        case 5: .red
        case 4: .orange
        case 3: .yellow
        default: .gray
        }
    }

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: 10, height: 10)
            .padding(.top, 5)
            .accessibilityLabel("Öncelik \(level) / 5")
    }
}

struct UrgentRow: View {
    let item: UrgentItem
    let isMine: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            SeverityBadge(severity: item.severity, score: item.cvss)
            VStack(alignment: .leading, spacing: 4) {
                Text(item.displayTitle)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(2)
                if let summary = item.summaryTr {
                    Text(summary).font(.footnote).foregroundStyle(.secondary).lineLimit(3)
                }
                HStack(spacing: 6) {
                    if item.kev {
                        TagBadge(text: "KEV", systemImage: "flame.fill", color: .red)
                    } else if item.exploited {
                        TagBadge(text: "İstismar", systemImage: "exclamationmark.triangle.fill", color: .orange)
                    }
                    if isMine { TagBadge(text: "Ürünüm", systemImage: "star.fill", color: .blue) }
                    if item.aiGuide { TagBadge(text: "AI kılavuz", systemImage: "sparkles", color: .indigo) }
                    Spacer(minLength: 0)
                    if let date = item.date {
                        Text(date, format: .relative(presentation: .named))
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
                if let due = item.kevDueDate {
                    Text("CISA son tarih: \(due)").font(.caption2).foregroundStyle(.red)
                }
            }
        }
        .padding(.vertical, 2)
    }
}

struct BulletinRow: View {
    let item: BulletinItem
    let isMine: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            PriorityDot(level: item.level)
            VStack(alignment: .leading, spacing: 4) {
                Text(item.displayTitle)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(3)
                if let summary = item.summaryTr ?? item.description {
                    Text(summary).font(.footnote).foregroundStyle(.secondary).lineLimit(3)
                }
                HStack(spacing: 6) {
                    Label(item.source, systemImage: item.kindSymbol)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    if item.turkey { TagBadge(text: "Türkiye", systemImage: "mappin.and.ellipse", color: .red) }
                    if isMine { TagBadge(text: "Ürünüm", systemImage: "star.fill", color: .blue) }
                    Spacer(minLength: 0)
                    if let date = item.date {
                        Text(date, format: .relative(presentation: .named))
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .padding(.vertical, 2)
    }
}

// MARK: - Ayrıntı

struct BulletinItemDetailView: View {
    @Environment(AppStore.self) private var store
    let item: BulletinItem

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        PriorityDot(level: item.level).padding(.top, -5)
                        Text("Öncelik \(item.level)/5").font(.caption.weight(.semibold))
                        Spacer()
                        Label(item.kindTitle, systemImage: item.kindSymbol).font(.caption)
                    }
                    Text(item.displayTitle).font(.headline)
                    if item.titleTr != nil {
                        Text(item.title).font(.footnote).foregroundStyle(.secondary)
                    }
                    HStack(spacing: 6) {
                        Text(item.source).font(.caption)
                        if let date = item.date {
                            Text("· \(date.formatted(date: .abbreviated, time: .shortened))").font(.caption)
                        }
                    }
                    .foregroundStyle(.secondary)
                }
            }

            if let summary = item.summaryTr {
                Section {
                    Text(summary).textSelection(.enabled)
                    if let why = item.whyTr {
                        Text(why).font(.footnote).foregroundStyle(.secondary)
                    }
                } header: {
                    Text("Özet")
                } footer: {
                    if item.ai { Label("Yapay zekâ ile özetlendi; ayrıntılar için kaynağı okuyun.", systemImage: "sparkles") }
                }
            }

            if let desc = item.description, !desc.isEmpty {
                Section("Kaynaktaki metin") {
                    Text(desc).font(.footnote).textSelection(.enabled)
                }
            }

            if !item.cves.isEmpty {
                Section("İlgili zafiyetler") {
                    ForEach(item.cves, id: \.self) { cve in
                        if store.items.contains(where: { $0.id == cve }) {
                            NavigationLink(value: cve) { Text(cve).font(.body.monospaced()) }
                        } else if let url = URL(string: "https://nvd.nist.gov/vuln/detail/\(cve)") {
                            Link(cve, destination: url).font(.body.monospaced())
                        }
                    }
                }
            }

            if !item.tags.isEmpty || !item.vendors.isEmpty || item.count != nil {
                Section("Etiketler") {
                    if !item.vendors.isEmpty { LabeledContent("Üretici", value: item.vendors.joined(separator: ", ")) }
                    if !item.tags.isEmpty { LabeledContent("Etiket", value: item.tags.joined(separator: ", ")) }
                    if let count = item.count { LabeledContent("Sayı", value: "\(count)") }
                }
            }

            if let url = item.url {
                Section {
                    Link(destination: url) {
                        Label("Kaynağı aç", systemImage: "safari")
                    }
                }
            }
        }
        .navigationTitle(item.kindTitle)
        .navigationBarTitleDisplayMode(.inline)
    }
}
