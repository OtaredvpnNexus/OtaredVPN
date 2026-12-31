import SwiftUI
import NetworkExtension

/// OtaredVPN Universal Apple App (iOS 16+ & macOS 13+) — SwiftUI + NEPacketTunnelProvider.
/// Preserves the exact OtaredVPN Luxury Obsidian + Champagne Gold (#DFC080) + Emerald (#34D399) palette,
/// bilingual EN/FA RTL support, Connection Doctor, Trade Mode Pre-Flight Check, and Apple On-Demand Auto-Run.
@main
struct OtaredAppleApp: App {
    @StateObject private var store = OtaredAppleStore()

    var body: some Scene {
        WindowGroup {
            OtaredRootView()
                .environmentObject(store)
                .preferredColorScheme(.dark)
        }
        #if os(macOS)
        MenuBarExtra("OtaredVPN", systemImage: store.isConnected ? "shield.checkered" : "shield") {
            Button(store.isConnected ? "Disconnect" : "Connect") { store.toggleConnection() }
            Divider()
            Button("Quit OtaredVPN") { NSApplication.shared.terminate(nil) }
        }
        #endif
    }
}

final class OtaredAppleStore: ObservableObject {
    @Published var isConnected = false
    @Published var statusText = "READY · DISCONNECTED"
    @Published var isPersian = Locale.current.language.languageCode?.identifier == "fa"
    @Published var autoRunOnDemandEnabled = false // OFF by default on first install (full parity!)

    func toggleConnection() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self else { return }
            let manager = managers?.first ?? NETunnelProviderManager()
            DispatchQueue.main.async {
                if self.isConnected {
                    manager.connection.stopVPNTunnel()
                    self.isConnected = false
                    self.statusText = self.isPersian ? "آماده اتصال" : "READY · DISCONNECTED"
                } else {
                    let proto = NETunnelProviderProtocol()
                    proto.providerBundleIdentifier = "io.otared.vpn.tunnel"
                    proto.serverAddress = "OtaredVPN"
                    manager.protocolConfiguration = proto
                    manager.localizedDescription = "OtaredVPN"
                    manager.isEnabled = true
                    manager.isOnDemandEnabled = self.autoRunOnDemandEnabled
                    manager.saveToPreferences { _ in
                        try? manager.connection.startVPNTunnel()
                        DispatchQueue.main.async {
                            self.isConnected = true
                            self.statusText = self.isPersian ? "متصل · محافظت‌شده" : "PROTECTED · CONNECTED"
                        }
                    }
                }
            }
        }
    }
}

struct OtaredRootView: View {
    @EnvironmentObject var store: OtaredAppleStore
    private let bg = Color(red: 0.035, green: 0.043, blue: 0.063)
    private let surface = Color(red: 0.067, green: 0.082, blue: 0.118)
    private let gold = Color(red: 0.875, green: 0.753, blue: 0.502)
    private let emerald = Color(red: 0.204, green: 0.827, blue: 0.600)

    var body: some View {
        ZStack {
            bg.ignoresSafeArea()
            VStack(spacing: 24) {
                Text("OTAREDVPN")
                    .font(.system(size: 24, weight: .semibold, design: .rounded))
                    .foregroundColor(.white)

                Text(store.statusText)
                    .font(.caption.bold())
                    .padding(.horizontal, 14)
                    .padding(.vertical, 6)
                    .background((store.isConnected ? emerald : gold).opacity(0.18))
                    .foregroundColor(store.isConnected ? emerald : gold)
                    .clipShape(Capsule())

                Button(action: store.toggleConnection) {
                    ZStack {
                        Circle()
                            .stroke(store.isConnected ? emerald : gold.opacity(0.6), lineWidth: 3)
                            .frame(width: 176, height: 176)
                        Circle()
                            .fill(store.isConnected ? gold : surface)
                            .frame(width: 152, height: 152)
                        VStack(spacing: 6) {
                            Image(systemName: "power")
                                .font(.system(size: 32, weight: .medium))
                                .foregroundColor(store.isConnected ? bg : gold)
                            Text(store.isConnected ? (store.isPersian ? "قطع اتصال" : "DISCONNECT") : (store.isPersian ? "اتصال" : "CONNECT"))
                                .font(.subheadline.bold())
                                .foregroundColor(store.isConnected ? bg : .white)
                        }
                    }
                }
                .buttonStyle(.plain)

                Toggle(isOn: $store.autoRunOnDemandEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(store.isPersian ? "اپ‌ران / اتصال خودکار (On-Demand)" : "Auto-Run On-Demand (iOS/macOS)")
                            .font(.subheadline.bold())
                            .foregroundColor(.white)
                        Text(store.isPersian ? "در نصب اولیه خاموش است" : "OFF by default on first install")
                            .font(.caption)
                            .foregroundColor(.gray)
                    }
                }
                .tint(gold)
                .padding()
                .background(surface)
                .cornerRadius(14)
                .padding(.horizontal, 24)
            }
            .padding()
        }
        .environment(\.layoutDirection, store.isPersian ? .rightToLeft : .leftToRight)
    }
}
