import Foundation
import Observation

// MARK: - Ajanın yayımladığı data/bulletin.json modelleri

struct Bulletin: Decodable {
    var generatedAt: String?
    var brief: Brief?
    var urgent: [UrgentItem]
    var news: [BulletinItem]
    var threats: [BulletinItem]
    var ai: AIInfo?

    enum CodingKeys: String, CodingKey { case generatedAt, brief, urgent, news, threats, ai }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        generatedAt = try c.decodeIfPresent(String.self, forKey: .generatedAt)
        brief = try? c.decodeIfPresent(Brief.self, forKey: .brief)
        urgent = (try? c.decodeIfPresent([UrgentItem].self, forKey: .urgent)) ?? []
        news = (try? c.decodeIfPresent([BulletinItem].self, forKey: .news)) ?? []
        threats = (try? c.decodeIfPresent([BulletinItem].self, forKey: .threats)) ?? []
        ai = try? c.decodeIfPresent(AIInfo.self, forKey: .ai)
    }
}

struct Brief: Decodable, Hashable {
    var headline: String?
    var points: [BriefPoint]
    var ai: Bool?
    var generatedAt: String?
}

struct BriefPoint: Decodable, Hashable {
    var title: String
    var detail: String
    var refIds: [String]?
}

struct AIInfo: Decodable, Hashable {
    var enabled: Bool
    var model: String?
    var reason: String?
}

/// Acil bölümü: son günlerde CISA KEV'e eklenen, istismar edilen veya kritik zafiyetler.
struct UrgentItem: Decodable, Identifiable, Hashable {
    var id: String
    var title: String?
    var summaryTr: String?
    var severity: Severity
    var cvss: Double?
    var kev: Bool
    var exploited: Bool
    var ransomware: Bool
    var vendors: [String]
    var products: [String]
    var published: String?
    var kevDateAdded: String?
    var kevDueDate: String?
    var link: String?
    var priorityTr: String?
    var aiGuide: Bool
    var focus: Bool

    enum CodingKeys: String, CodingKey {
        case id, title, summaryTr, severity, cvss, kev, exploited, ransomware, vendors, products
        case published, kevDateAdded, kevDueDate, link, priorityTr, aiGuide, focus
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        title = try c.decodeIfPresent(String.self, forKey: .title)
        summaryTr = try c.decodeIfPresent(String.self, forKey: .summaryTr)
        severity = (try? c.decodeIfPresent(Severity.self, forKey: .severity)) ?? .unknown
        cvss = try? c.decodeIfPresent(Double.self, forKey: .cvss)
        kev = (try? c.decodeIfPresent(Bool.self, forKey: .kev)) ?? false
        exploited = (try? c.decodeIfPresent(Bool.self, forKey: .exploited)) ?? false
        ransomware = (try? c.decodeIfPresent(Bool.self, forKey: .ransomware)) ?? false
        vendors = ((try? c.decodeIfPresent([String?].self, forKey: .vendors)) ?? []).compactMap { $0 }
        products = ((try? c.decodeIfPresent([String?].self, forKey: .products)) ?? []).compactMap { $0 }
        published = try c.decodeIfPresent(String.self, forKey: .published)
        kevDateAdded = try c.decodeIfPresent(String.self, forKey: .kevDateAdded)
        kevDueDate = try c.decodeIfPresent(String.self, forKey: .kevDueDate)
        link = try c.decodeIfPresent(String.self, forKey: .link)
        priorityTr = try c.decodeIfPresent(String.self, forKey: .priorityTr)
        aiGuide = (try? c.decodeIfPresent(Bool.self, forKey: .aiGuide)) ?? false
        focus = (try? c.decodeIfPresent(Bool.self, forKey: .focus)) ?? false
    }

    var displayTitle: String { title ?? id }
    var date: Date? { DateParser.parse(kevDateAdded ?? published) }
}

/// Gündem (haber) ve Tehdit istihbaratı öğeleri.
struct BulletinItem: Decodable, Identifiable, Hashable {
    var id: String
    var kind: String
    var source: String
    var title: String
    var description: String?
    var link: String?
    var published: String?
    var cves: [String]
    var vendors: [String]
    var turkey: Bool
    var tags: [String]
    var count: Int?
    var titleTr: String?
    var summaryTr: String?
    var priority: Int?
    var whyTr: String?
    var score: Int?
    var focus: Bool
    var ai: Bool

    enum CodingKeys: String, CodingKey {
        case id, kind, source, title, description, link, published, cves, vendors, turkey, tags, count
        case titleTr, summaryTr, priority, whyTr, score, focus, ai
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        kind = (try? c.decodeIfPresent(String.self, forKey: .kind)) ?? "news"
        source = (try? c.decodeIfPresent(String.self, forKey: .source)) ?? ""
        title = (try? c.decodeIfPresent(String.self, forKey: .title)) ?? id
        description = try? c.decodeIfPresent(String.self, forKey: .description)
        link = try? c.decodeIfPresent(String.self, forKey: .link)
        published = try? c.decodeIfPresent(String.self, forKey: .published)
        cves = (try? c.decodeIfPresent([String].self, forKey: .cves)) ?? []
        vendors = (try? c.decodeIfPresent([String].self, forKey: .vendors)) ?? []
        turkey = (try? c.decodeIfPresent(Bool.self, forKey: .turkey)) ?? false
        tags = ((try? c.decodeIfPresent([String?].self, forKey: .tags)) ?? []).compactMap { $0 }.filter { !$0.isEmpty }
        count = try? c.decodeIfPresent(Int.self, forKey: .count)
        titleTr = try? c.decodeIfPresent(String.self, forKey: .titleTr)
        summaryTr = try? c.decodeIfPresent(String.self, forKey: .summaryTr)
        priority = try? c.decodeIfPresent(Int.self, forKey: .priority)
        whyTr = try? c.decodeIfPresent(String.self, forKey: .whyTr)
        score = try? c.decodeIfPresent(Int.self, forKey: .score)
        focus = (try? c.decodeIfPresent(Bool.self, forKey: .focus)) ?? false
        ai = (try? c.decodeIfPresent(Bool.self, forKey: .ai)) ?? false
        date = DateParser.parse(published)
        searchBlob = ([title, titleTr ?? "", summaryTr ?? "", description ?? ""] + vendors + cves).joined(separator: " ").normalizedForSearch
    }

    // Türetilmiş alanlar
    var date: Date? = nil
    var searchBlob: String = ""

    var displayTitle: String { titleTr ?? title }
    /// 1-5; yapay zekâ önceliği yoksa ajanın basit puanı
    var level: Int { priority ?? score ?? 2 }
    var url: URL? { link.flatMap(URL.init(string:)) }

    var kindTitle: String {
        switch kind {
        case "advisory": "Resmî uyarı"
        case "ransomware": "Fidye yazılımı"
        case "ioc": "Zararlı gösterge"
        case "pulse": "Tehdit raporu"
        default: "Haber"
        }
    }

    var kindSymbol: String {
        switch kind {
        case "advisory": "megaphone.fill"
        case "ransomware": "lock.trianglebadge.exclamationmark"
        case "ioc": "ant.fill"
        case "pulse": "antenna.radiowaves.left.and.right"
        default: "newspaper"
        }
    }

    /// Ürünlerim listesindeki bir üretici/ürün haberde geçiyor mu?
    func matches(_ watched: [WatchedProduct]) -> Bool {
        watched.contains { p in
            let vq = p.vendor.normalizedForSearch
            let pq = p.product.normalizedForSearch
            if !pq.isEmpty, pq.count >= 3, searchBlob.contains(pq) { return true }
            return pq.isEmpty && vq.count >= 3 && searchBlob.contains(vq)
        }
    }
}

// MARK: - Bülten deposu

@MainActor
@Observable
final class BulletinStore {
    static let shared = BulletinStore()

    private(set) var bulletin: Bulletin?
    private(set) var isLoading = false
    private(set) var lastRefresh: Date?
    var errorMessage: String?

    init() {
        if let data = try? Data(contentsOf: Self.cacheURL), let b = try? Self.decode(data) {
            bulletin = b
        }
    }

    /// Ayarlardaki .../data/vulns.json adresinden .../data/bulletin.json türetilir.
    var url: URL? {
        guard let feed = AppStore.shared.feedURL else { return nil }
        return feed.deletingLastPathComponent().appendingPathComponent("bulletin.json")
    }

    func refreshIfStale() async {
        if let lastRefresh, Date().timeIntervalSince(lastRefresh) < 15 * 60, bulletin != nil { return }
        await refresh()
    }

    func refresh() async {
        guard let url else {
            errorMessage = "Ayarlar sekmesinden veri adresini girin."
            return
        }
        isLoading = true
        defer { isLoading = false }
        do {
            let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
            let (data, response) = try await URLSession.shared.data(for: request)
            if let http = response as? HTTPURLResponse, http.statusCode == 404 {
                throw URLError(.fileDoesNotExist, userInfo: [NSLocalizedDescriptionKey: "Bülten henüz yayımlanmadı. Ajanın yeni sürümü GitHub'da bir kez çalıştıktan sonra görünecek."])
            }
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "Sunucu \(http.statusCode) döndürdü."])
            }
            bulletin = try Self.decode(data)
            try? data.write(to: Self.cacheURL, options: .atomic)
            errorMessage = nil
            lastRefresh = Date()
        } catch let error as DecodingError {
            errorMessage = "Bülten biçimi okunamadı: \(error.localizedDescription)"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private static func decode(_ data: Data) throws -> Bulletin {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(Bulletin.self, from: data)
    }

    private static var cacheURL: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("bulletin-cache.json")
    }
}
