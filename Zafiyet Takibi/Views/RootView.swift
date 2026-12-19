import SwiftUI

struct RootView: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        TabView {
            FeedView()
                .tabItem { Label("Tüm Zafiyetler", systemImage: "shield.lefthalf.filled") }
            ProductsView()
                .tabItem { Label("Ürünlerim", systemImage: "star") }
            SettingsView()
                .tabItem { Label("Ayarlar", systemImage: "gearshape") }
        }
        .task {
            await store.refreshIfStale()
        }
    }
}

/// Liste filtreleri (Tüm Zafiyetler ve Ürünlerim ekranlarında ortak)
struct VulnFilter: Equatable {
    var query = ""
    var minSeverity: Severity? = nil
    var kevOnly = false
    var hideClosed = false

    @MainActor
    func apply(_ items: [Vulnerability], store: AppStore) -> [Vulnerability] {
        let q = query.normalizedForSearch
        return items.filter { v in
            if kevOnly && !(v.kev || v.exploited) { return false }
            if let minSeverity, v.severity < minSeverity { return false }
            if hideClosed && store.status(for: v.id).isClosed { return false }
            if !q.isEmpty && !v.searchBlob.contains(q) { return false }
            return true
        }
    }

    var isActive: Bool { minSeverity != nil || kevOnly || hideClosed }
}

struct FilterMenu: View {
    @Binding var filter: VulnFilter

    var body: some View {
        Menu {
            Picker("En düşük önem derecesi", selection: $filter.minSeverity) {
                Text("Tümü").tag(Severity?.none)
                ForEach([Severity.critical, .high, .medium, .low], id: \.self) { s in
                    Text(s == .critical ? "Yalnızca Kritik" : "\(s.title) ve üzeri").tag(Optional(s))
                }
            }
            Toggle("Yalnızca istismar edilenler (KEV)", isOn: $filter.kevOnly)
            Toggle("Yamalananları gizle", isOn: $filter.hideClosed)
            if filter.isActive {
                Button("Filtreleri temizle", role: .destructive) {
                    filter = VulnFilter(query: filter.query)
                }
            }
        } label: {
            Image(systemName: filter.isActive ? "line.3.horizontal.decrease.circle.fill" : "line.3.horizontal.decrease.circle")
        }
        .accessibilityLabel("Filtrele")
    }
}
