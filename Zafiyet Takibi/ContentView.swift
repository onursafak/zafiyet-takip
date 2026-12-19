import SwiftUI

/// Xcode şablonundan kalan giriş görünümü; uygulamanın asıl ekranı RootView'dur.
struct ContentView: View {
    var body: some View {
        RootView()
            .environment(AppStore.shared)
    }
}

#Preview {
    ContentView()
}
