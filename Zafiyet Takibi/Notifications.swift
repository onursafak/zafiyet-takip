import Foundation
import UserNotifications
import BackgroundTasks

enum BackgroundRefresh {
    /// Info.plist > BGTaskSchedulerPermittedIdentifiers içine de bu değer eklenmelidir.
    static let taskID = "com.zafiyettakip.refresh"

    /// iOS'a en erken 1 saat sonra arka planda yenileme yapmasını önerir.
    /// Gerçek zamanlamayı iOS belirler (kullanım alışkanlığı, pil, ağ).
    static func schedule() {
        let request = BGAppRefreshTaskRequest(identifier: taskID)
        request.earliestBeginDate = Date(timeIntervalSinceNow: 60 * 60)
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            print("Arka plan yenilemesi planlanamadı: \(error)")
        }
    }
}

enum Notifier {
    static func requestPermission() async -> Bool {
        (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])) ?? false
    }

    static func isAuthorized() async -> Bool {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        return settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional
    }

    /// Yeni zafiyetler için yerel bildirim gönderir. 3'ten fazlaysa tek özet bildirim gönderir.
    static func notify(_ items: [Vulnerability]) async {
        guard !items.isEmpty, await isAuthorized() else { return }
        let center = UNUserNotificationCenter.current()
        let sorted = items.sorted { ($0.kev ? 1 : 0, $0.severity.rank) > ($1.kev ? 1 : 0, $1.severity.rank) }

        if sorted.count > 3 {
            let content = UNMutableNotificationContent()
            let kevCount = sorted.filter(\.kev).count
            content.title = "\(sorted.count) yeni zafiyet"
            content.body = (kevCount > 0 ? "\(kevCount) tanesi aktif istismar ediliyor. " : "")
                + sorted.prefix(3).map { "\($0.id) (\($0.severity.title))" }.joined(separator: ", ")
            content.sound = .default
            try? await center.add(UNNotificationRequest(identifier: "ozet-\(Date().timeIntervalSince1970)", content: content, trigger: nil))
            return
        }
        for v in sorted {
            let content = UNMutableNotificationContent()
            content.title = (v.kev ? "⚠️ Aktif istismar: " : "") + "\(v.id) · \(v.severity.title)"
            content.body = v.summaryTr ?? v.displayTitle
            content.sound = .default
            content.userInfo = ["id": v.id]
            try? await center.add(UNNotificationRequest(identifier: v.id, content: content, trigger: nil))
        }
    }
}
