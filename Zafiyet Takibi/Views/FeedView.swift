import SwiftUI

/// Liste için önceden hesaplanmış görünüm: bölümler ve özet sayıları.
/// Görünüm gövdesinde filtreleme yapılmaz; filtre veya veri değişince bir kez kurulur.
struct FeedSnapshot {
    struct FeedSection: Identifiable {
        let bucket: TimeBucket
        let items: [Vulnerability]
        var id: Int { bucket.rawValue }
    }

    var sections: [FeedSection] = []
    var shownCount = 0
    var exploitedCount = 0
    var criticalCount = 0
    var thisWeekCount = 0
    /// Önem eşiği yüzünden gizlenen kayıt sayısı ("tümünü göster" düğmesi için)
    var hiddenBySeverity = 0

    @MainActor
    static func build(items: [Vulnerability], filter: VulnFilter, store: AppStore) -> FeedSnapshot {
        let bounds = TimeBoundaries()
        let q = filter.query.normalizedForSearch
        var snap = FeedSnapshot()
        var buckets: [[Vulnerability]] = Array(repeating: [], count: TimeBucket.allCases.count)

        for v in items where filter.matchesBase(v, store: store, q: q) {
            let bucket = bounds.bucket(for: v.publishedDate)
            let exploited = v.kev || v.exploited
            if exploited { snap.exploitedCount += 1 }
            if v.severity == .critical { snap.criticalCount += 1 }
            if bucket != .older { snap.thisWeekCount += 1 }

            if filter.kevOnly && !exploited { continue }
            if filter.thisWeekOnly && bucket == .older { continue }
            guard filter.passesSeverity(v) else {
                snap.hiddenBySeverity += 1
                continue
            }
            buckets[bucket.rawValue].append(v)
            snap.shownCount += 1
        }
        snap.sections = TimeBucket.allCases.compactMap { b in
            buckets[b.rawValue].isEmpty ? nil : FeedSection(bucket: b, items: buckets[b.rawValue])
        }
        return snap
    }
}

struct FeedView: View {
    @Environment(AppStore.self) private var store

    /// Varsayılan görünüm: yalnızca Kritik ve Yüksek (+ aktif istismar edilenler)
    private static let defaultFilter = VulnFilter(minSeverity: .high)

    @State private var filter = FeedView.defaultFilter
    @State private var snapshot = FeedSnapshot()

    private struct RebuildKey: Equatable {
        var filter: VulnFilter
        var revision: Int
    }

    var body: some View {
        NavigationStack {
            List {
                if let error = store.errorMessage, store.isConfigured {
                    Section {
                        Label(error, systemImage: "wifi.exclamationmark")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                    }
                }

                if !store.items.isEmpty {
                    Section {
                        summaryStrip
                        if !store.topVendors.isEmpty { vendorRow }
                    }
                    .listRowSeparator(.hidden)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
                }

                ForEach(snapshot.sections) { section in
                    Section {
                        ForEach(section.items) { v in
                            NavigationLink(value: v.id) { VulnRow(vuln: v) }
                        }
                    } header: {
                        Text("\(section.bucket.title) · \(section.items.count)")
                    }
                }

                if !store.items.isEmpty && snapshot.shownCount == 0 {
                    // Overlay yerine liste içinde: özet kutuları dokunulabilir kalsın
                    Section {
                        Group {
                            if filter.query.isEmpty {
                                ContentUnavailableView("Bu filtrelere uyan kayıt yok",
                                                       systemImage: "line.3.horizontal.decrease.circle",
                                                       description: Text("Seçili kutuya tekrar dokunun veya filtre menüsünden sıfırlayın."))
                            } else {
                                ContentUnavailableView.search(text: filter.query)
                            }
                        }
                        .listRowSeparator(.hidden)
                    }
                }

                if !store.items.isEmpty {
                    Section { severityFooter }
                        .listRowSeparator(.hidden)
                }
            }
            .listStyle(.plain)
            .navigationTitle("Tüm Zafiyetler")
            .navigationDestination(for: String.self) { id in
                VulnDetailView(vulnID: id)
            }
            .searchable(text: $filter.query, prompt: "CVE, ürün veya üretici ara")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    FilterMenu(filter: $filter, baseline: Self.defaultFilter, vendors: store.topVendors)
                }
            }
            .refreshable { await store.refresh() }
            .onChange(of: RebuildKey(filter: filter, revision: store.revision), initial: true) {
                snapshot = FeedSnapshot.build(items: store.items, filter: filter, store: store)
            }
            .overlay { emptyState }
        }
    }

    // MARK: Parçalar

    private var summaryStrip: some View {
        HStack(spacing: 8) {
            SummaryChip(title: "Sömürülen", count: snapshot.exploitedCount,
                        systemImage: "flame.fill", color: .red, isOn: filter.kevOnly) {
                filter.kevOnly.toggle()
            }
            SummaryChip(title: "Kritik", count: snapshot.criticalCount,
                        systemImage: "exclamationmark.octagon.fill", color: .purple,
                        isOn: filter.minSeverity == .critical) {
                filter.minSeverity = filter.minSeverity == .critical ? Self.defaultFilter.minSeverity : Severity.critical
            }
            SummaryChip(title: "Bu hafta", count: snapshot.thisWeekCount,
                        systemImage: "calendar", color: .blue, isOn: filter.thisWeekOnly) {
                filter.thisWeekOnly.toggle()
            }
        }
    }

    private var vendorRow: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                FilterChip(title: "Tüm üreticiler", isOn: filter.vendor == nil) {
                    filter.vendor = nil
                }
                ForEach(store.topVendors, id: \.self) { name in
                    FilterChip(title: name, isOn: filter.vendor == name) {
                        filter.vendor = filter.vendor == name ? nil : name
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var severityFooter: some View {
        if snapshot.hiddenBySeverity > 0 {
            Button {
                filter.minSeverity = nil
            } label: {
                Label("Daha düşük önemdeki \(snapshot.hiddenBySeverity) kaydı da göster", systemImage: "eye")
                    .font(.footnote)
            }
        } else if filter.minSeverity == nil {
            Button {
                filter.minSeverity = Self.defaultFilter.minSeverity
            } label: {
                Label("Yalnızca Kritik ve Yüksek'i göster", systemImage: "eye.slash")
                    .font(.footnote)
            }
        }
    }

    @ViewBuilder
    private var emptyState: some View {
        if !store.isConfigured {
            ContentUnavailableView {
                Label("Veri adresi girilmedi", systemImage: "link.badge.plus")
            } description: {
                Text("Ayarlar sekmesine GitHub Pages adresinizi (…/data/vulns.json) girin.")
            }
        } else if store.items.isEmpty && store.isLoading {
            ProgressView("Zafiyetler yükleniyor…")
        } else if store.items.isEmpty {
            ContentUnavailableView("Henüz veri yok", systemImage: "tray",
                                   description: Text(store.errorMessage ?? "Aşağı çekerek yenileyin."))
        }
    }
}
