import SwiftUI

@main
struct ZafiyetTakipApp: App {
    @State private var store = AppStore.shared
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(store)
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                BackgroundRefresh.schedule()
            }
        }
        .backgroundTask(.appRefresh(BackgroundRefresh.taskID)) {
            // Bir sonraki çalışmayı hemen planla, sonra veriyi indir ve gerekiyorsa bildir
            BackgroundRefresh.schedule()
            let newItems = await AppStore.shared.refresh()
            await BulletinStore.shared.refresh()
            await Notifier.notify(newItems)
        }
    }
}
