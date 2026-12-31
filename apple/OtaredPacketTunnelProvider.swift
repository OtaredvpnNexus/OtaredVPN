import Foundation
import NetworkExtension

/// OtaredVPN Apple NetworkExtension (iOS 16+ & macOS 13+) — NEPacketTunnelProvider blueprint.
/// Respects Apple's ~50 MB NetworkExtension Jetsam memory cap:
///  - Core runs via shared `libbox.xcframework` (sing-box 1.14.x) with memory limit / GC tuning.
///  - App Auto-Run on iOS is implemented via Apple's official Per-App VPN / NEOnDemandRuleConnect
///    (Apple iOS sandbox forbids third-party UsageStats foreground polling).
///  - Requires macOS + Xcode + Apple Developer Program (NetworkExtension entitlement) to compile & sign `.ipa`.
public final class OtaredPacketTunnelProvider: NEPacketTunnelProvider {

    private var isTunnelRunning = false

    public override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.mtu = 1400
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1"])

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                completionHandler(error)
                return
            }
            self?.isTunnelRunning = true
            // Attach libbox.xcframework CommandServer + TUN fd here during Xcode build
            completionHandler(nil)
        }
    }

    public override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        isTunnelRunning = false
        completionHandler()
    }
}
