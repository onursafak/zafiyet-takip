import SwiftUI

/// Ürünlerim ekranındaki gezinme hedefi. productID nil ise tüm ürünlerin birleşik listesi.
struct ProductRoute: Hashable {
    var productID: UUID?
}

struct ProductsView: View {
    @Environment(AppStore.self) private var store
    @State private var showAdd = false

    var body: some View {
        NavigationStack {
            List {
                if !store.watched.isEmpty {
                    if store.watched.count > 1 {
                        Section {
                            NavigationLink(value: ProductRoute(productID: nil)) {
                                ProductCard(title: "Tüm ürünlerim", systemImage: "square.stack.3d.up",
                                            stats: store.allWatchedStats)
                            }
                        }
                    }
                    Section {
                        ForEach(store.watched) { product in
                            NavigationLink(value: ProductRoute(productID: product.id)) {
                                ProductCard(title: product.displayName, systemImage: "shippingbox",
                                            stats: store.stats(for: product))
                            }
                        }
                        .onDelete { offsets in
                            store.watched.remove(atOffsets: offsets)
                        }
                        .onMove { from, to in
                            store.watched.move(fromOffsets: from, toOffset: to)
                        }
                    } header: {
                        Text("Takip ettiğim ürünler")
                    } footer: {
                        Text("Sayılar yalnızca yaması bekleyen kayıtları gösterir (Yamalandı veya Etkilenmiyoruz olarak işaretlenenler düşülür).")
                    }
                }
                Section {
                    Button {
                        showAdd = true
                    } label: {
                        Label("Ürün veya üretici ekle", systemImage: "plus.circle")
                    }
                }
            }
            .navigationTitle("Ürünlerim")
            .navigationDestination(for: ProductRoute.self) { route in
                ProductVulnsView(productID: route.productID)
            }
            .navigationDestination(for: String.self) { id in
                VulnDetailView(vulnID: id)
            }
            .toolbar {
                if !store.watched.isEmpty {
                    ToolbarItem(placement: .topBarTrailing) { EditButton() }
                }
            }
            .refreshable { await store.refresh() }
            .sheet(isPresented: $showAdd) { AddProductView() }
            .overlay {
                if store.watched.isEmpty {
                    ContentUnavailableView {
                        Label("Henüz ürün eklemediniz", systemImage: "star")
                    } description: {
                        Text("Kullandığınız üreticileri ve ürünleri ekleyin (ör. Fortinet FortiOS, Microsoft Exchange). Her ürün ayrı bir kartta, kendi zafiyet sayılarıyla görünür.")
                    } actions: {
                        Button("Ürün ekle") { showAdd = true }
                            .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
    }
}

/// Bir ürünün özet kartı: yama bekleyen, kritik/yüksek ve aktif sömürülen sayıları.
struct ProductCard: View {
    let title: String
    let systemImage: String
    let stats: ProductStats

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                Label(title, systemImage: systemImage)
                    .font(.headline)
                    .lineLimit(1)
                Spacer()
                if stats.open > 0 {
                    Text("\(stats.open) açık")
                        .font(.subheadline.weight(.semibold))
                        .monospacedDigit()
                        .foregroundStyle(stats.openExploited > 0 ? .red : .primary)
                } else if stats.total > 0 {
                    Label("Tamam", systemImage: "checkmark.seal.fill")
                        .font(.subheadline)
                        .foregroundStyle(.green)
                }
            }
            HStack(spacing: 6) {
                CountPill(count: stats.openExploited, text: "Sömürülen", systemImage: "flame.fill", color: .red)
                CountPill(count: stats.openCriticalHigh, text: "Kritik/Yüksek", systemImage: "exclamationmark.octagon.fill", color: .purple)
            }
            Text(footerText)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }

    private var footerText: String {
        if stats.total == 0 { return "Akışta eşleşen kayıt yok" }
        var parts = ["Toplam \(stats.total)"]
        if stats.closed > 0 { parts.append("\(stats.closed) kapatıldı") }
        if let latest = stats.latest {
            parts.append("son: " + latest.formatted(.relative(presentation: .named)))
        }
        return parts.joined(separator: " · ")
    }
}

private struct CountPill: View {
    let count: Int
    let text: String
    let systemImage: String
    let color: Color

    var body: some View {
        let active = count > 0
        Label("\(count) \(text)", systemImage: systemImage)
            .font(.caption.weight(.semibold))
            .monospacedDigit()
            .padding(.vertical, 3)
            .padding(.horizontal, 8)
            .foregroundStyle(active ? color : .secondary)
            .background((active ? color : Color.secondary).opacity(0.12), in: Capsule())
    }
}

// MARK: - Tek ürünün zafiyetleri

/// Öncelik grupları: önce aktif sömürülenler, sonra önem derecesine göre.
enum PriorityGroup: Int, CaseIterable, Identifiable {
    case exploited, critical, high, other

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .exploited: "Aktif sömürülen — önce bunlar"
        case .critical: "Kritik"
        case .high: "Yüksek"
        case .other: "Orta, düşük ve belirsiz"
        }
    }

    static func of(_ v: Vulnerability) -> PriorityGroup {
        if v.kev || v.exploited { return .exploited }
        switch v.severity {
        case .critical: return .critical
        case .high: return .high
        default: return .other
        }
    }
}

struct ProductVulnsView: View {
    @Environment(AppStore.self) private var store
    let productID: UUID?

    @State private var filter = VulnFilter(hideClosed: true)
    @State private var groups: [GroupEntry] = []
    @State private var shownCount = 0

    private struct RebuildKey: Equatable {
        var filter: VulnFilter
        var revision: Int
    }

    struct GroupEntry: Identifiable {
        let group: PriorityGroup
        let items: [Vulnerability]
        var id: Int { group.rawValue }
    }

    private var title: String {
        guard let productID else { return "Tüm ürünlerim" }
        return store.watched.first(where: { $0.id == productID })?.displayName ?? "Ürün"
    }

    var body: some View {
        List {
            ForEach(groups) { entry in
                Section {
                    ForEach(entry.items) { v in
                        NavigationLink(value: v.id) { VulnRow(vuln: v) }
                    }
                } header: {
                    Text("\(entry.group.title) · \(entry.items.count)")
                }
            }
            if shownCount == 0 {
                Section {
                    if !filter.query.isEmpty {
                        ContentUnavailableView.search(text: filter.query)
                    } else if filter.hideClosed {
                        ContentUnavailableView("Açık zafiyet yok", systemImage: "checkmark.seal",
                                               description: Text("Bu ürün için yaması bekleyen kayıt kalmadı. Kapatılanları görmek için filtre menüsünden \"Yamalananları gizle\"yi kapatın."))
                    } else {
                        ContentUnavailableView("Eşleşen zafiyet yok", systemImage: "tray")
                    }
                }
                .listRowSeparator(.hidden)
            }
        }
        .listStyle(.plain)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $filter.query, prompt: "Bu üründe ara")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                FilterMenu(filter: $filter, baseline: VulnFilter(hideClosed: true))
            }
        }
        .refreshable { await store.refresh() }
        .onChange(of: RebuildKey(filter: filter, revision: store.revision), initial: true) {
            rebuild()
        }
    }

    private func rebuild() {
        let source = productID.map { store.productItems[$0] ?? [] } ?? store.watchedItems
        let bounds = TimeBoundaries()
        let q = filter.query.normalizedForSearch
        var buckets: [[Vulnerability]] = Array(repeating: [], count: PriorityGroup.allCases.count)
        var count = 0
        for v in source where filter.matchesBase(v, store: store, q: q) {
            if filter.kevOnly && !(v.kev || v.exploited) { continue }
            if filter.thisWeekOnly && bounds.bucket(for: v.publishedDate) == .older { continue }
            guard filter.passesSeverity(v) else { continue }
            buckets[PriorityGroup.of(v).rawValue].append(v)
            count += 1
        }
        groups = PriorityGroup.allCases.compactMap { g in
            buckets[g.rawValue].isEmpty ? nil : GroupEntry(group: g, items: buckets[g.rawValue])
        }
        shownCount = count
    }
}

struct AddProductView: View {
    @Environment(AppStore.self) private var store
    @Environment(\.dismiss) private var dismiss
    @State private var vendor = ""
    @State private var product = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Üretici (ör. Fortinet)", text: $vendor)
                        .textInputAutocapitalization(.words)
                        .autocorrectionDisabled()
                    TextField("Ürün — isteğe bağlı (ör. FortiOS)", text: $product)
                        .autocorrectionDisabled()
                } footer: {
                    Text("Ürün boş bırakılırsa üreticinin tüm ürünleri takip edilir. Eşleştirme büyük/küçük harfe duyarsızdır ve kısmi eşleşmeyi kabul eder.")
                }

                let productSuggestions = store.products(forVendor: vendor)
                if !productSuggestions.isEmpty {
                    Section("Bu üreticinin akıştaki ürünleri") {
                        suggestionGrid(productSuggestions) { product = $0 }
                    }
                }
                if !store.topVendors.isEmpty {
                    Section("Akışta sık geçen üreticiler") {
                        suggestionGrid(store.topVendors) { vendor = $0; product = "" }
                    }
                }
            }
            .navigationTitle("Ürün ekle")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Vazgeç") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Ekle") {
                        store.addWatched(vendor: vendor, product: product)
                        dismiss()
                    }
                    .disabled(vendor.trimmingCharacters(in: .whitespaces).isEmpty && product.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
    }

    private func suggestionGrid(_ values: [String], onTap: @escaping (String) -> Void) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack {
                ForEach(values, id: \.self) { value in
                    Button(value) { onTap(value) }
                        .buttonStyle(.bordered)
                        .font(.caption)
                }
            }
            .padding(.vertical, 4)
        }
    }
}
