import SwiftUI

struct RootView: View {
    @Environment(AppStore.self) private var store

    var body: some View {
        TabView {
            BulletinView()
                .tabItem { Label("Bülten", systemImage: "newspaper") }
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

// MARK: - Filtreler (Tüm Zafiyetler ve Ürünlerim ekranlarında ortak)

struct VulnFilter: Equatable {
    var query = ""
    var minSeverity: Severity? = nil
    var kevOnly = false
    var hideClosed = false
    var vendor: String? = nil
    var thisWeekOnly = false

    /// Önem/istismar/tarih dışındaki filtreler: arama, üretici, yamalananları gizle.
    /// Özet şeridindeki sayılar bu temel küme üzerinden hesaplanır.
    func matchesBase(_ v: Vulnerability, store: AppStore, q: String) -> Bool {
        if let vendor, !v.vendors.contains(vendor) { return false }
        if hideClosed && store.status(for: v.id).isClosed { return false }
        if !q.isEmpty && !v.searchBlob.contains(q) { return false }
        return true
    }

    /// Önem eşiği. Aktif istismar edilenler (KEV) eşiğin altında kalsa da gösterilir;
    /// yalnızca "Yalnızca Kritik" seçiliyken onlar da gizlenir.
    func passesSeverity(_ v: Vulnerability) -> Bool {
        guard let minSeverity else { return true }
        if v.severity >= minSeverity { return true }
        return minSeverity != .critical && (v.kev || v.exploited)
    }

    /// Arama metni hariç karşılaştırma (filtre simgesinin dolu görünmesi için)
    func differsIgnoringQuery(from other: VulnFilter) -> Bool {
        var a = self, b = other
        a.query = ""; b.query = ""
        return a != b
    }
}

struct FilterMenu: View {
    @Binding var filter: VulnFilter
    /// "Filtreleri temizle" bu değere döner (ör. Tüm Zafiyetler'de Kritik + Yüksek)
    var baseline = VulnFilter()
    var vendors: [String] = []

    var body: some View {
        Menu {
            Picker("Önem derecesi", selection: $filter.minSeverity) {
                Text("Tümü").tag(Severity?.none)
                ForEach([Severity.critical, .high, .medium, .low], id: \.self) { s in
                    Text(s == .critical ? "Yalnızca Kritik" : "\(s.title) ve üzeri").tag(Optional(s))
                }
            }
            if !vendors.isEmpty {
                Picker("Üretici", selection: $filter.vendor) {
                    Text("Tüm üreticiler").tag(String?.none)
                    ForEach(vendors, id: \.self) { Text($0).tag(Optional($0)) }
                }
                .pickerStyle(.menu)
            }
            Toggle("Yalnızca istismar edilenler (KEV)", isOn: $filter.kevOnly)
            Toggle("Yamalananları gizle", isOn: $filter.hideClosed)
            if filter.differsIgnoringQuery(from: baseline) {
                Button("Filtreleri sıfırla", role: .destructive) {
                    var reset = baseline
                    reset.query = filter.query
                    filter = reset
                }
            }
        } label: {
            Image(systemName: filter.differsIgnoringQuery(from: baseline)
                  ? "line.3.horizontal.decrease.circle.fill"
                  : "line.3.horizontal.decrease.circle")
        }
        .accessibilityLabel("Filtrele")
    }
}

// MARK: - Zaman bölümleri

enum TimeBucket: Int, CaseIterable, Identifiable {
    case today, thisWeek, older

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .today: "Bugün"
        case .thisWeek: "Bu hafta"
        case .older: "Daha eski"
        }
    }
}

/// "Bugün" = bugün 00:00'dan sonra, "Bu hafta" = son 7 gün. Bir kez hesaplanır, tüm liste için kullanılır.
struct TimeBoundaries {
    let startOfToday: Date
    let startOfWeek: Date

    init(now: Date = Date(), calendar: Calendar = .current) {
        startOfToday = calendar.startOfDay(for: now)
        startOfWeek = calendar.date(byAdding: .day, value: -6, to: startOfToday) ?? startOfToday
    }

    func bucket(for date: Date?) -> TimeBucket {
        guard let date else { return .older }
        if date >= startOfToday { return .today }
        if date >= startOfWeek { return .thisWeek }
        return .older
    }
}

// MARK: - Özet şeridi düğmesi

struct SummaryChip: View {
    let title: String
    let count: Int
    let systemImage: String
    let color: Color
    let isOn: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 2) {
                Label(title, systemImage: systemImage)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                Text("\(count)")
                    .font(.title3.weight(.bold))
                    .monospacedDigit()
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 8)
            .padding(.horizontal, 10)
            .foregroundStyle(isOn ? .white : color)
            .background(isOn ? color : color.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(title): \(count)")
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

struct FilterChip: View {
    let title: String
    let isOn: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(.medium))
                .lineLimit(1)
                .padding(.vertical, 6)
                .padding(.horizontal, 10)
                .foregroundStyle(isOn ? Color.white : Color.primary)
                .background(isOn ? Color.accentColor : Color.secondary.opacity(0.12), in: Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}
