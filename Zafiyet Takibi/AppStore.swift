import Foundation
import Observation

/// Uygulamanın tek veri deposu: akışı indirir, önbelleğe alır, yerel takip verilerini saklar.
@MainActor
@Observable
final class AppStore {
    static let shared = AppStore()

    // MARK: Ayarlar (UserDefaults)
    var feedURLString: String {
        didSet { defaults.set(feedURLString, forKey: Keys.feedURL) }
    }
    var notifyWatched: Bool {
        didSet { defaults.set(notifyWatched, forKey: Keys.notifyWatched) }
    }
    var notifyKEV: Bool {
        didSet { defaults.set(notifyKEV, forKey: Keys.notifyKEV) }
    }
    var notifyCritical: Bool {
        didSet { defaults.set(notifyCritical, forKey: Keys.notifyCritical) }
    }

    // MARK: Veriler
    private(set) var items: [Vulnerability] = []
    private(set) var generatedAt: Date?
    private(set) var lastRefresh: Date?
    private(set) var isLoading = false
    var errorMessage: String?

    var watched: [WatchedProduct] = [] {
        didSet {
            save(watched, to: "watched.json")
            rebuildIndexes()
        }
    }

    // Görünümlerin her çizimde yeniden hesaplamaması için önbellek
    private(set) var watchedItems: [Vulnerability] = []
    private(set) var topVendors: [String] = []
    private(set) var kevCount = 0
    private var watchedIDs: Set<String> = []
    private var matchCounts: [UUID: Int] = [:]
    /// Ürün başına eşleşen zafiyetler ve kart sayıları (Ürünlerim ekranı)
    private(set) var productItems: [UUID: [Vulnerability]] = [:]
    private(set) var productStats: [UUID: ProductStats] = [:]
    private(set) var allWatchedStats = ProductStats()
    /// Veri, ürün listesi veya yama durumu değişince artar; ekranlar önbelleklerini buna göre yeniler.
    private(set) var revision = 0
    private(set) var statuses: [String: PatchStatus] = [:]
    private(set) var notes: [String: String] = [:]
    private var seenIDs: Set<String> = []

    private let defaults = UserDefaults.standard

    private enum Keys {
        static let feedURL = "feedURL"
        static let notifyWatched = "notifyWatched"
        static let notifyKEV = "notifyKEV"
        static let notifyCritical = "notifyCritical"
        static let lastRefresh = "lastRefresh"
    }

    init() {
        feedURLString = defaults.string(forKey: Keys.feedURL) ?? ""
        notifyWatched = defaults.object(forKey: Keys.notifyWatched) as? Bool ?? true
        notifyKEV = defaults.object(forKey: Keys.notifyKEV) as? Bool ?? true
        notifyCritical = defaults.object(forKey: Keys.notifyCritical) as? Bool ?? false
        lastRefresh = defaults.object(forKey: Keys.lastRefresh) as? Date
        watched = load([WatchedProduct].self, from: "watched.json") ?? []
        statuses = load([String: PatchStatus].self, from: "statuses.json") ?? [:]
        notes = load([String: String].self, from: "notes.json") ?? [:]
        seenIDs = load(Set<String>.self, from: "seen.json") ?? []
        if let data = try? Data(contentsOf: Self.fileURL("feed-cache.json")), let feed = try? Self.decode(data) {
            apply(feed)
        }
    }

    var feedURL: URL? {
        let trimmed = feedURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), url.scheme?.hasPrefix("http") == true else { return nil }
        return url
    }

    var isConfigured: Bool { feedURL != nil }

    // MARK: Yenileme

    /// Son yenilemeden bu yana 15 dk geçtiyse yeniler.
    func refreshIfStale() async {
        if let lastRefresh, Date().timeIntervalSince(lastRefresh) < 15 * 60, !items.isEmpty { return }
        _ = await refresh()
    }

    /// Akışı indirir. Bildirim gönderilmesi gereken yeni kayıtları döndürür.
    @discardableResult
    func refresh() async -> [Vulnerability] {
        guard let url = feedURL else {
            errorMessage = "Ayarlar sekmesinden veri adresini girin."
            return []
        }
        isLoading = true
        defer { isLoading = false }
        do {
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            let (data, response) = try await URLSession.shared.data(for: request)
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "Sunucu \(http.statusCode) döndürdü. Adresi ve GitHub Pages yayınını kontrol edin."])
            }
            let feed = try Self.decode(data)
            try? data.write(to: Self.fileURL("feed-cache.json"), options: .atomic)
            apply(feed)
            errorMessage = nil
            lastRefresh = Date()
            defaults.set(lastRefresh, forKey: Keys.lastRefresh)
            return collectNewForNotification()
        } catch let error as DecodingError {
            errorMessage = "Veri biçimi okunamadı: \(error.localizedDescription)"
        } catch {
            errorMessage = error.localizedDescription
        }
        return []
    }

    private static func decode(_ data: Data) throws -> Feed {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Feed.self, from: data)
    }

    private func apply(_ feed: Feed) {
        items = feed.items.sorted { ($0.publishedDate ?? .distantPast) > ($1.publishedDate ?? .distantPast) }
        generatedAt = DateParser.parse(feed.generatedAt)
        kevCount = items.reduce(0) { $0 + ($1.kev ? 1 : 0) }
        var counts: [String: Int] = [:]
        for v in items { for name in v.vendors { counts[name, default: 0] += 1 } }
        topVendors = counts.sorted { $0.value > $1.value }.prefix(40).map(\.key)
        rebuildIndexes()
    }

    /// Ürünlerim eşleşmelerini yalnızca veri veya ürün listesi değişince hesaplar.
    private func rebuildIndexes() {
        var ids: Set<String> = []
        var counts: [UUID: Int] = [:]
        var matched: [Vulnerability] = []
        var perProduct: [UUID: [Vulnerability]] = [:]
        for v in items {
            var hit = false
            for p in watched where p.matches(v) {
                counts[p.id, default: 0] += 1
                perProduct[p.id, default: []].append(v)
                hit = true
            }
            if hit { ids.insert(v.id); matched.append(v) }
        }
        watchedIDs = ids
        matchCounts = counts
        watchedItems = matched
        productItems = perProduct
        recomputeProductStats()
    }

    /// Kart sayıları yama durumuna bağlı olduğu için durum değişince de yeniden hesaplanır.
    private func recomputeProductStats() {
        var stats: [UUID: ProductStats] = [:]
        for (id, list) in productItems {
            stats[id] = ProductStats(list, status: status(for:))
        }
        productStats = stats
        allWatchedStats = ProductStats(watchedItems, status: status(for:))
        revision &+= 1
    }

    func stats(for product: WatchedProduct) -> ProductStats {
        productStats[product.id] ?? ProductStats()
    }

    /// Daha önce görülmemiş ve bildirim kurallarına uyan kayıtlar.
    private func collectNewForNotification() -> [Vulnerability] {
        let firstLoad = seenIDs.isEmpty
        let fresh = items.filter { !seenIDs.contains($0.id) }
        seenIDs = Set(items.map(\.id))
        save(seenIDs, to: "seen.json")
        if firstLoad { return [] }  // ilk yüklemede yüzlerce bildirim gönderme
        return fresh.filter { v in
            (notifyWatched && isWatched(v)) || (notifyKEV && v.kev) || (notifyCritical && v.severity == .critical)
        }
    }

    // MARK: Ürünlerim

    func isWatched(_ v: Vulnerability) -> Bool {
        watchedIDs.contains(v.id)
    }

    func matchCount(for product: WatchedProduct) -> Int {
        matchCounts[product.id] ?? 0
    }

    func products(forVendor vendor: String) -> [String] {
        let vq = vendor.normalizedForSearch
        guard !vq.isEmpty else { return [] }
        var counts: [String: Int] = [:]
        for v in items where v.normVendors.contains(where: { $0.contains(vq) }) {
            for p in v.products { counts[p, default: 0] += 1 }
        }
        return counts.sorted { $0.value > $1.value }.prefix(30).map(\.key)
    }

    func addWatched(vendor: String, product: String) {
        let item = WatchedProduct(vendor: vendor.trimmingCharacters(in: .whitespaces),
                                  product: product.trimmingCharacters(in: .whitespaces))
        guard !(item.vendor.isEmpty && item.product.isEmpty) else { return }
        if !watched.contains(where: { $0.vendor.normalizedForSearch == item.vendor.normalizedForSearch && $0.product.normalizedForSearch == item.product.normalizedForSearch }) {
            watched.append(item)
        }
    }

    // MARK: Yama durumu

    func status(for id: String) -> PatchStatus { statuses[id] ?? .new }

    func setStatus(_ status: PatchStatus, for id: String) {
        statuses[id] = status == .new ? nil : status
        save(statuses, to: "statuses.json")
        recomputeProductStats()
    }

    func note(for id: String) -> String { notes[id] ?? "" }

    func setNote(_ text: String, for id: String) {
        notes[id] = text.isEmpty ? nil : text
        save(notes, to: "notes.json")
    }

    // MARK: Dosya kalıcılığı

    private static func fileURL(_ name: String) -> URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent(name)
    }

    private func save<T: Encodable>(_ value: T, to name: String) {
        if let data = try? JSONEncoder().encode(value) {
            try? data.write(to: Self.fileURL(name), options: .atomic)
        }
    }

    private func load<T: Decodable>(_ type: T.Type, from name: String) -> T? {
        guard let data = try? Data(contentsOf: Self.fileURL(name)) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }
}

/// Bir ürün kartında gösterilen sayılar. "Açık" = Yamalandı / Etkilenmiyoruz olarak işaretlenmemiş.
struct ProductStats: Equatable {
    var total = 0
    var open = 0
    var openCriticalHigh = 0
    var openExploited = 0
    var latest: Date? = nil

    init() {}

    init(_ list: [Vulnerability], status: (String) -> PatchStatus) {
        total = list.count
        for v in list {
            if let d = v.publishedDate, d > (latest ?? .distantPast) { latest = d }
            guard !status(v.id).isClosed else { continue }
            open += 1
            if v.severity >= .high { openCriticalHigh += 1 }
            if v.kev || v.exploited { openExploited += 1 }
        }
    }

    var closed: Int { total - open }
}
