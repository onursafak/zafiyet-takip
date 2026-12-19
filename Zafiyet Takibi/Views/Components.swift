import SwiftUI

extension Severity {
    var color: Color {
        switch self {
        case .critical: .purple
        case .high: .red
        case .medium: .orange
        case .low: .yellow
        case .informational, .unknown: .gray
        }
    }
}

struct SeverityBadge: View {
    let severity: Severity
    var score: Double? = nil

    var body: some View {
        Text(score.map { String(format: "%.1f", $0) } ?? severity.title)
            .font(.caption.weight(.bold))
            .monospacedDigit()
            .foregroundStyle(.white)
            .frame(minWidth: 44)
            .padding(.vertical, 4)
            .padding(.horizontal, 6)
            .background(severity.color, in: RoundedRectangle(cornerRadius: 6))
            .accessibilityLabel("Önem derecesi \(severity.title)")
    }
}

struct TagBadge: View {
    let text: String
    let systemImage: String
    let color: Color

    var body: some View {
        Label(text, systemImage: systemImage)
            .font(.caption2.weight(.semibold))
            .padding(.vertical, 3)
            .padding(.horizontal, 6)
            .foregroundStyle(color)
            .background(color.opacity(0.15), in: Capsule())
    }
}

struct VulnRow: View {
    @Environment(AppStore.self) private var store
    let vuln: Vulnerability

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            SeverityBadge(severity: vuln.severity, score: vuln.cvss)
            VStack(alignment: .leading, spacing: 4) {
                Text(vuln.displayTitle)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(2)
                HStack(spacing: 6) {
                    Text(vuln.id).font(.caption.monospaced())
                    if let vendor = vuln.vendors.first {
                        Text("· \(vendor)").font(.caption)
                    }
                }
                .foregroundStyle(.secondary)
                .lineLimit(1)
                HStack(spacing: 6) {
                    if vuln.kev {
                        TagBadge(text: "KEV", systemImage: "flame.fill", color: .red)
                    } else if vuln.exploited {
                        TagBadge(text: "İstismar", systemImage: "exclamationmark.triangle.fill", color: .orange)
                    }
                    if store.isWatched(vuln) {
                        TagBadge(text: "Ürünüm", systemImage: "star.fill", color: .blue)
                    }
                    let status = store.status(for: vuln.id)
                    if status != .new {
                        TagBadge(text: status.title, systemImage: status.symbol, color: status == .patched ? .green : .secondary)
                    }
                    Spacer(minLength: 0)
                    if let date = vuln.publishedDate {
                        Text(date, format: .relative(presentation: .named))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .padding(.vertical, 2)
    }
}
