import SwiftUI

struct FeedView: View {
    @Environment(AppStore.self) private var store
    @State private var filter = VulnFilter()

    var body: some View {
        let list = filter.apply(store.items, store: store)
        NavigationStack {
            List {
                if let error = store.errorMessage, store.isConfigured {
                    Section {
                        Label(error, systemImage: "wifi.exclamationmark")
                            .font(.footnote)
                            .foregroundStyle(.orange)
                    }
                }
                Section {
                    ForEach(list) { v in
                        NavigationLink(value: v.id) { VulnRow(vuln: v) }
                    }
                } header: {
                    if !store.items.isEmpty {
                        Text("\(list.count) kayıt")
                    }
                }
            }
            .listStyle(.plain)
            .navigationTitle("Tüm Zafiyetler")
            .navigationDestination(for: String.self) { id in
                VulnDetailView(vulnID: id)
            }
            .searchable(text: $filter.query, prompt: "CVE, ürün veya üretici ara")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) { FilterMenu(filter: $filter) }
            }
            .refreshable { await store.refresh() }
            .overlay {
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
                } else if list.isEmpty {
                    ContentUnavailableView.search(text: filter.query)
                }
            }
        }
    }
}
