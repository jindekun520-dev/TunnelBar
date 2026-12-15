import AppKit

// 启动台快捷方式的入口程序。
//
// TunnelBar 主程序设了 LSUIElement=true（纯菜单栏 App），macOS 不允许它出现在
// 启动台 / Dock。这个小工具是一个「普通」App（无 LSUIElement），因此会显示在
// 启动台里，图标与主程序一致。点击后它只做一件事：拉起 TunnelBar，然后退出。
//
// 已运行则直接激活菜单栏图标；未运行则启动。重复点击不会开出第二个实例。

let mainBundleID = "com.jindekun.tunnelbar"
let ws = NSWorkspace.shared

if let running = ws.runningApplications.first(where: { $0.bundleIdentifier == mainBundleID }) {
    running.activate(options: [.activateIgnoringOtherApps])
} else {
    let candidateURLs = [
        URL(fileURLWithPath: "/Applications/TunnelBar.app"),
        Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("TunnelBar.app"),
    ]
    for url in candidateURLs where FileManager.default.fileExists(atPath: url.path) {
        _ = try? ws.launchApplication(at: url, options: .default, configuration: [:])
        break
    }
}

exit(0)
