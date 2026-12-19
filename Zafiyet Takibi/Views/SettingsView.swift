import SwiftUI

struct SettingsView: View {
    @Environment(AppStore.self) private var store
    @State private var notificationsAllowed = false

    var body: some View {
        @Bindable var store = store
        NavigationStack {
            Form {
                Section {
                    TextField("https://kullanici.github.io/zafiyet-takip/data/vulns.json", text: $store.feedURLString)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.footnote.monospaced())
                    Button {
                        Task { await store.refresh() }
                    } label: {
                        HStack {
                            Text("Şimdi yenile")
                            if store.isLoading { Spacer(); ProgressView() }
                        }
                    }
                    .disabled(!store.isConfigured || store.isLoading)
                    if let error = store.errorMessage {
                        Text(error).font(.footnote).foregroundStyle(.red)
                    }
                } header: {
                    Text("Veri adresi")
                } footer: {
                    Text("GitHub Actions ajanının yayımladığı JSON dosyasının adresi.")
                }

                Section("Durum") {
                    LabeledContent("Kayıt sayısı", value: "\(store.items.count)")
                    LabeledContent("Aktif istismar (KEV)", value: "\(store.kevCount)")
                    if let date = store.generatedAt {
                        LabeledContent("Ajanın son taraması", value: date.formatted(.relative(presentation: .named)))
                    }
                    if let date = store.lastRefresh {
                        LabeledContent("Uygulamanın son indirmesi", value: date.formatted(.relative(presentation: .named)))
                    }
                }

                Section {
                    if !notificationsAllowed {
                        Button("Bildirimlere izin ver") {
                            Task { notificationsAllowed = await Notifier.requestPermission() }
                        }
                    }
                    Toggle("Ürünlerimi etkileyen yeni zafiyetler", isOn: $store.notifyWatched)
                    Toggle("Aktif istismar edilen (KEV) tüm zafiyetler", isOn: $store.notifyKEV)
                    Toggle("Tüm kritik zafiyetler", isOn: $store.notifyCritical)
                } header: {
                    Text("Bildirimler")
                } footer: {
                    Text("Bildirimler, iOS'un arka plan yenileme zamanlamasına bağlıdır; genellikle birkaç saatte bir gelir, anlık değildir. Ayarlar > Genel > Arka Planda Uygulama Yenileme açık olmalıdır.")
                }

                Section("Hakkında") {
                    Text("Veriler NVD, CISA KEV, GitHub Advisory Database, Microsoft MSRC ve üretici güvenlik bültenlerinden saatlik olarak toplanır. Yama kılavuzları şablonla üretilir; yapay zekâ kullanılmaz.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Ayarlar")
            .task { notificationsAllowed = await Notifier.isAuthorized() }
        }
    }
}
