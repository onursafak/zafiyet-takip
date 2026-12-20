import SwiftUI

struct VulnDetailView: View {
    @Environment(AppStore.self) private var store
    let vulnID: String
    @State private var noteText = ""

    var body: some View {
        if let v = store.items.first(where: { $0.id == vulnID }) {
            content(v)
        } else {
            ContentUnavailableView("Kayıt bulunamadı", systemImage: "questionmark.folder",
                                   description: Text("Bu kayıt artık akışta yer almıyor olabilir."))
        }
    }

    @ViewBuilder
    private func content(_ v: Vulnerability) -> some View {
        List {
            // Başlık
            Section {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        SeverityBadge(severity: v.severity, score: v.cvss)
                        Text(v.severity.title).font(.subheadline.weight(.semibold))
                        Spacer()
                        if v.kev { TagBadge(text: "CISA KEV", systemImage: "flame.fill", color: .red) }
                        if v.ransomware { TagBadge(text: "Fidye yazılımı", systemImage: "lock.trianglebadge.exclamationmark", color: .purple) }
                    }
                    Text(v.displayTitle).font(.headline)
                    if let summary = v.summaryTr {
                        Text(summary).font(.subheadline)
                    }
                    HStack {
                        if let date = v.publishedDate {
                            Label(date.formatted(date: .abbreviated, time: .shortened), systemImage: "calendar")
                        }
                        if let due = v.kevDueDate {
                            Label("Son tarih: \(due)", systemImage: "clock.badge.exclamationmark")
                                .foregroundStyle(.red)
                        }
                    }
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            }

            // Yama durumu
            Section("Yama durumu") {
                Picker("Durum", selection: Binding(
                    get: { store.status(for: v.id) },
                    set: { store.setStatus($0, for: v.id) }
                )) {
                    ForEach(PatchStatus.allCases) { s in
                        Label(s.title, systemImage: s.symbol).tag(s)
                    }
                }
                TextField("Not (ör. etkilenen sunucular, değişiklik no)", text: $noteText, axis: .vertical)
                    .lineLimit(1...4)
                    .onSubmit { store.setNote(noteText, for: v.id) }
                    .onChange(of: noteText) { _, new in store.setNote(new, for: v.id) }
            }

            // Kılavuz
            if let guide = v.guide, !guide.steps.isEmpty {
                Section {
                    ForEach(Array(guide.steps.enumerated()), id: \.offset) { index, step in
                        HStack(alignment: .top, spacing: 12) {
                            Text("\(index + 1)")
                                .font(.caption.weight(.bold))
                                .frame(width: 24, height: 24)
                                .background(Color.accentColor.opacity(0.15), in: Circle())
                            VStack(alignment: .leading, spacing: 4) {
                                Text(step.title).font(.subheadline.weight(.semibold))
                                Text(step.detail)
                                    .font(.footnote)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                } header: {
                    Text("Yama kılavuzu")
                } footer: {
                    if guide.source == "ai" {
                        Label("Bu kılavuz yapay zekâ ile bu açığa özel hazırlandı. Uygulamadan önce üretici bültenini mutlaka okuyun.", systemImage: "sparkles")
                    } else {
                        Text("Kılavuz, üretici bülteni ve kaynak verilerinden şablonla otomatik üretilir. Uygulamadan önce bülteni mutlaka okuyun.")
                    }
                }
            }

            // Bağlantılar
            Section("Yama ve bülten bağlantıları") {
                ForEach(v.patches, id: \.url) { p in
                    if let url = URL(string: p.url) {
                        Link(destination: url) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(p.typeTitle).font(.caption).foregroundStyle(.secondary)
                                Text(p.title == p.url ? (url.host() ?? p.url) : p.title).lineLimit(2)
                            }
                        }
                    }
                }
                if let nvd = v.nvdURL {
                    Link("NVD kaydı", destination: nvd)
                }
            }

            // Etkilenen ürünler
            if !v.affected.isEmpty {
                Section("Etkilenen ürünler") {
                    ForEach(Array(v.affected.prefix(30).enumerated()), id: \.offset) { _, a in
                        VStack(alignment: .leading, spacing: 2) {
                            Text([a.vendor, a.product].compactMap { $0 }.joined(separator: " "))
                            if let versions = a.versions {
                                Text(versions).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }

            if !v.fixedVersions.isEmpty {
                Section("Düzeltilmiş sürümler") {
                    ForEach(Array(v.fixedVersions.enumerated()), id: \.offset) { _, f in
                        LabeledContent(f.package ?? f.product ?? "-", value: f.version ?? "-")
                    }
                }
            }

            if let desc = v.description {
                Section("Açıklama (kaynak dilinde)") {
                    Text(desc).font(.footnote).textSelection(.enabled)
                }
            }

            Section("Ayrıntılar") {
                if let vector = v.cvssVector {
                    LabeledContent("CVSS vektörü") { Text(vector).font(.caption.monospaced()) }
                }
                if !v.cwes.isEmpty { LabeledContent("Zayıflık türü", value: v.cwes.joined(separator: ", ")) }
                LabeledContent("Kaynaklar", value: v.sources.joined(separator: ", "))
            }
        }
        .navigationTitle(v.id)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                ShareLink(item: v.primaryLink ?? URL(string: "https://nvd.nist.gov")!,
                          subject: Text(v.id),
                          message: Text("\(v.id) — \(v.summaryTr ?? v.displayTitle)"))
            }
        }
        .onAppear { noteText = store.note(for: v.id) }
    }
}
