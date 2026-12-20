import Foundation

// MARK: - Ajanın yayımladığı JSON ile birebir modeller

enum Severity: String, Codable, CaseIterable, Comparable, Hashable {
    case critical = "CRITICAL"
    case high = "HIGH"
    case medium = "MEDIUM"
    case low = "LOW"
    case informational = "NONE"
    case unknown = "UNKNOWN"

    init(from decoder: Decoder) throws {
        let raw = try decoder.singleValueContainer().decode(String.self)
        self = Severity(rawValue: raw.uppercased()) ?? .unknown
    }

    var rank: Int {
        switch self {
        case .critical: 4
        case .high: 3
        case .medium: 2
        case .low: 1
        case .informational: 0
        case .unknown: -1
        }
    }

    var title: String {
        switch self {
        case .critical: "Kritik"
        case .high: "Yüksek"
        case .medium: "Orta"
        case .low: "Düşük"
        case .informational: "Bilgi"
        case .unknown: "Belirsiz"
        }
    }

    static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rank < rhs.rank }
}

struct AffectedProduct: Codable, Hashable {
    var vendor: String?
    var product: String?
    var versions: String?
}

struct PatchLink: Codable, Hashable {
    var title: String
    var url: String
    var type: String

    var typeTitle: String {
        switch type {
        case "patch": "Yama"
        case "advisory": "Bülten"
        case "kb": "Güncelleme paketi"
        case "mitigation": "Geçici önlem"
        default: "Bağlantı"
        }
    }
}

struct FixedVersion: Codable, Hashable {
    var ecosystem: String?
    var package: String?
    var product: String?
    var version: String?
}

struct GuideStep: Codable, Hashable {
    var title: String
    var detail: String
}

struct PatchGuide: Codable, Hashable {
    var priority: String?
    var steps: [GuideStep]
    /// "ai": kılavuz yapay zekâ ile bu açığa özel yazıldı; yoksa şablon
    var source: String?
}

struct Vulnerability: Codable, Identifiable, Hashable {
    var id: String
    var title: String?
    var description: String?
    var summaryTr: String?
    var published: String?
    var updated: String?
    var firstSeen: String?
    var severity: Severity
    var cvss: Double?
    var cvssVector: String?
    var kev: Bool
    var kevDateAdded: String?
    var kevDueDate: String?
    var kevRequiredAction: String?
    var ransomware: Bool
    var exploited: Bool
    var cwes: [String]
    var vendors: [String]
    var products: [String]
    var affected: [AffectedProduct]
    var patches: [PatchLink]
    var fixedVersions: [FixedVersion]
    var sources: [String]
    var workarounds: [String]
    var guide: PatchGuide?

    // Çözümleme sırasında bir kez hesaplanan alanlar (JSON'da yoktur).
    // Listeler her çizildiğinde tarih ayrıştırma ve metin normalleştirme yapılmasın diye saklanır.
    var publishedDate: Date? = nil
    var searchBlob: String = ""
    var normVendors: [String] = []
    var normProducts: [String] = []
    var normTitle: String = ""

    enum CodingKeys: String, CodingKey {
        case id, title, description, summaryTr, published, updated, firstSeen, severity, cvss, cvssVector
        case kev, kevDateAdded, kevDueDate, kevRequiredAction, ransomware, exploited, cwes, vendors, products
        case affected, patches, fixedVersions, sources, workarounds, guide
    }

    // Eksik alanlara karşı toleranslı çözümleme (eski/yeni ajan sürümleri)
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        title = try c.decodeIfPresent(String.self, forKey: .title)
        description = try c.decodeIfPresent(String.self, forKey: .description)
        summaryTr = try c.decodeIfPresent(String.self, forKey: .summaryTr)
        published = try c.decodeIfPresent(String.self, forKey: .published)
        updated = try c.decodeIfPresent(String.self, forKey: .updated)
        firstSeen = try c.decodeIfPresent(String.self, forKey: .firstSeen)
        severity = (try? c.decodeIfPresent(Severity.self, forKey: .severity)) ?? .unknown
        cvss = try c.decodeIfPresent(Double.self, forKey: .cvss)
        cvssVector = try c.decodeIfPresent(String.self, forKey: .cvssVector)
        kev = try c.decodeIfPresent(Bool.self, forKey: .kev) ?? false
        kevDateAdded = try c.decodeIfPresent(String.self, forKey: .kevDateAdded)
        kevDueDate = try c.decodeIfPresent(String.self, forKey: .kevDueDate)
        kevRequiredAction = try c.decodeIfPresent(String.self, forKey: .kevRequiredAction)
        ransomware = try c.decodeIfPresent(Bool.self, forKey: .ransomware) ?? false
        exploited = try c.decodeIfPresent(Bool.self, forKey: .exploited) ?? false
        cwes = try c.decodeIfPresent([String].self, forKey: .cwes) ?? []
        vendors = try c.decodeIfPresent([String].self, forKey: .vendors) ?? []
        products = (try c.decodeIfPresent([String?].self, forKey: .products) ?? []).compactMap { $0 }
        affected = try c.decodeIfPresent([AffectedProduct].self, forKey: .affected) ?? []
        patches = try c.decodeIfPresent([PatchLink].self, forKey: .patches) ?? []
        fixedVersions = try c.decodeIfPresent([FixedVersion].self, forKey: .fixedVersions) ?? []
        sources = try c.decodeIfPresent([String].self, forKey: .sources) ?? []
        workarounds = try c.decodeIfPresent([String].self, forKey: .workarounds) ?? []
        guide = try? c.decodeIfPresent(PatchGuide.self, forKey: .guide)

        publishedDate = DateParser.parse(published ?? updated ?? firstSeen)
        normVendors = (vendors + affected.compactMap(\.vendor)).map(\.normalizedForSearch)
        normProducts = products.map(\.normalizedForSearch)
        normTitle = (title ?? "").normalizedForSearch
        searchBlob = ([id, title ?? "", summaryTr ?? ""] + vendors + products).joined(separator: " ").normalizedForSearch
    }

    var displayTitle: String { title ?? id }
    var isCVE: Bool { id.hasPrefix("CVE-") }

    var nvdURL: URL? {
        isCVE ? URL(string: "https://nvd.nist.gov/vuln/detail/\(id)") : nil
    }

    var primaryLink: URL? {
        if let p = patches.first(where: { $0.type == "patch" || $0.type == "kb" }) ?? patches.first {
            return URL(string: p.url)
        }
        return nvdURL
    }
}

struct Feed: Codable {
    var generatedAt: String?
    var count: Int?
    var items: [Vulnerability]
}

// MARK: - Yerel veriler

struct WatchedProduct: Codable, Identifiable, Hashable {
    var id = UUID()
    var vendor: String
    var product: String

    var displayName: String {
        product.isEmpty ? vendor : (vendor.isEmpty ? product : "\(vendor) \(product)")
    }

    func matches(_ v: Vulnerability) -> Bool {
        let vq = vendor.normalizedForSearch
        let pq = product.normalizedForSearch
        if vq.isEmpty && pq.isEmpty { return false }
        if !vq.isEmpty {
            if !v.normVendors.contains(where: { $0.contains(vq) }) { return false }
        }
        if pq.isEmpty { return true }
        return v.normProducts.contains { $0.contains(pq) } || v.normTitle.contains(pq)
    }
}

enum PatchStatus: String, Codable, CaseIterable, Identifiable {
    case new, reviewing, planned, patched, notAffected

    var id: String { rawValue }

    var title: String {
        switch self {
        case .new: "Yeni"
        case .reviewing: "İnceleniyor"
        case .planned: "Planlandı"
        case .patched: "Yamalandı"
        case .notAffected: "Etkilenmiyoruz"
        }
    }

    var symbol: String {
        switch self {
        case .new: "circle"
        case .reviewing: "magnifyingglass.circle"
        case .planned: "calendar.circle"
        case .patched: "checkmark.circle.fill"
        case .notAffected: "minus.circle"
        }
    }

    var isClosed: Bool { self == .patched || self == .notAffected }
}

// MARK: - Yardımcılar

enum DateParser {
    private static let isoFull: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let iso: ISO8601DateFormatter = ISO8601DateFormatter()
    private static let day: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()

    static func parse(_ s: String?) -> Date? {
        guard let s, !s.isEmpty else { return nil }
        return iso.date(from: s) ?? isoFull.date(from: s) ?? day.date(from: String(s.prefix(10)))
    }
}

extension String {
    /// Büyük/küçük harf ve aksan duyarsız, yalnızca harf-rakam
    var normalizedForSearch: String {
        let folded = folding(options: [.caseInsensitive, .diacriticInsensitive], locale: SearchLocale.posix)
        var out = String.UnicodeScalarView()
        for scalar in folded.unicodeScalars where CharacterSet.alphanumerics.contains(scalar) {
            out.append(scalar)
        }
        return String(out)
    }
}

private enum SearchLocale {
    static let posix = Locale(identifier: "en_US_POSIX")
}
