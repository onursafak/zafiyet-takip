import SwiftUI

struct ProductsView: View {
    @Environment(AppStore.self) private var store
    @State private var filter = VulnFilter(hideClosed: true)
    @State private var showAdd = false

    var body: some View {
        let matches = filter.apply(store.watchedItems, store: store)
        NavigationStack {
            List {
                Section("Takip ettiğim ürünler") {
                    ForEach(store.watched) { product in
                        HStack {
                            Text(product.displayName)
                            Spacer()
                            Text("\(store.matchCount(for: product))")
                                .foregroundStyle(.secondary)
                                .monospacedDigit()
                        }
                    }
                    .onDelete { offsets in
                        store.watched.remove(atOffsets: offsets)
                    }
                    Button {
                        showAdd = true
                    } label: {
                        Label("Ürün veya üretici ekle", systemImage: "plus.circle")
                    }
                }

                if !store.watched.isEmpty {
                    Section {
                        ForEach(matches) { v in
                            NavigationLink(value: v.id) { VulnRow(vuln: v) }
                        }
                        if matches.isEmpty {
                            Text(filter.hideClosed ? "Açık zafiyet yok. 🎉" : "Eşleşen zafiyet yok.")
                                .foregroundStyle(.secondary)
                        }
                    } header: {
                        Text("Ürünlerimi etkileyen zafiyetler (\(matches.count))")
                    }
                }
            }
            .navigationTitle("Ürünlerim")
            .navigationDestination(for: String.self) { id in
                VulnDetailView(vulnID: id)
            }
            .searchable(text: $filter.query, prompt: "Ara")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) { EditButton() }
                ToolbarItem(placement: .topBarTrailing) { FilterMenu(filter: $filter) }
            }
            .refreshable { await store.refresh() }
            .sheet(isPresented: $showAdd) { AddProductView() }
            .overlay {
                if store.watched.isEmpty {
                    ContentUnavailableView {
                        Label("Henüz ürün eklemediniz", systemImage: "star")
                    } description: {
                        Text("Kullandığınız üreticileri ve ürünleri ekleyin (ör. Fortinet FortiOS, Microsoft Exchange). Yalnızca bunları etkileyen zafiyetler burada listelenir ve bildirilir.")
                    } actions: {
                        Button("Ürün ekle") { showAdd = true }
                            .buttonStyle(.borderedProminent)
                    }
                }
            }
        }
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
