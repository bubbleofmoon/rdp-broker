import AppIntents

struct BrokerShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ToggleVPN(), phrases: ["切换 \(.applicationName)"], shortTitle: "切换 VPN", systemImageName: "power")
        AppShortcut(intent: StartVPN(), phrases: ["连接 \(.applicationName)"], shortTitle: "连接 VPN", systemImageName: "network")
        AppShortcut(intent: StopVPN(), phrases: ["断开 \(.applicationName)"], shortTitle: "断开 VPN", systemImageName: "pause.circle")
        AppShortcut(intent: VPNStatusIntent(), phrases: ["查询 \(.applicationName) 状态"], shortTitle: "VPN 状态", systemImageName: "waveform.path.ecg")
    }
}
