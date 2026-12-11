import Foundation

#if DEBUG
/// Made-up network used for App Store screenshots. Enabled with the `-demo` launch argument (debug builds only).
enum DemoData {
    static var enabled: Bool { ProcessInfo.processInfo.arguments.contains("-demo") }
    /// Value following a launch argument, e.g. `-demoTab 1`.
    static func arg(_ name: String) -> String? {
        let a = ProcessInfo.processInfo.arguments
        guard enabled, let i = a.firstIndex(of: name), i + 1 < a.count else { return nil }
        return a[i + 1]
    }

    private static func ip(_ s: String) -> UInt32 { Net.parseIP(s)! }
    private static func svc(_ name: String, _ type: String, host: String, ip a: String, port: Int, txt: [String: String] = [:]) -> BonjourService {
        BonjourService(id: "\(name).\(type)", name: name, type: type, domain: "local.", hostName: host, addresses: [a], port: port, txt: txt)
    }

    static var records: [Device] {
        [
            Device(mac: "24:5a:4c:12:34:01", ipv4: [ip("192.168.1.1")], hostNames: ["gateway.lan"],
                   nameInfo: [.init(name: "gateway.lan", method: .dns), .init(name: "UniFi Gateway", method: .tls)],
                   openPorts: [22, 53, 80, 443], sources: [.scan]),
            Device(mac: "74:ac:b9:12:34:02", ipv4: [ip("192.168.1.2")], hostNames: ["unifi-switch.lan"],
                   nameInfo: [.init(name: "unifi-switch.lan", method: .dns)], openPorts: [22, 443], sources: [.scan]),
            Device(mac: "00:11:32:ab:cd:10", ipv4: [ip("192.168.1.10")],
                   services: [svc("Storage", "_smb._tcp.", host: "storage.local.", ip: "192.168.1.10", port: 445),
                              svc("Storage", "_http._tcp.", host: "storage.local.", ip: "192.168.1.10", port: 5000)],
                   openPorts: [22, 80, 443, 445, 5000, 5001], sources: [.scan, .bonjour]),
            Device(mac: "a4:83:e7:11:22:20", ipv4: [ip("192.168.1.20")],
                   services: [svc("Studio MacBook Pro", "_companion-link._tcp.", host: "Studio-MacBook-Pro.local.", ip: "192.168.1.20", port: 49152, txt: ["model": "MacBookPro18,3"]),
                              svc("Studio MacBook Pro", "_ssh._tcp.", host: "Studio-MacBook-Pro.local.", ip: "192.168.1.20", port: 22)],
                   openPorts: [22], sources: [.scan, .bonjour]),
            Device(mac: "a4:83:e7:11:22:21", ipv4: [ip("192.168.1.21")],
                   services: [svc("Living Room", "_airplay._tcp.", host: "Living-Room.local.", ip: "192.168.1.21", port: 7000, txt: ["model": "AppleTV14,1"])],
                   openPorts: [7000], sources: [.bonjour]),
            Device(mac: "5a:12:9c:44:55:22", ipv4: [ip("192.168.1.22")],
                   services: [svc("Alex's iPhone", "_companion-link._tcp.", host: "Alexs-iPhone.local.", ip: "192.168.1.22", port: 49153, txt: ["model": "iPhone17,1"])],
                   sources: [.bonjour]),
            Device(mac: "3c:2a:f4:77:88:30", ipv4: [ip("192.168.1.30")],
                   services: [svc("Brother HL-L3270CDW", "_ipp._tcp.", host: "BRN3C2AF4.local.", ip: "192.168.1.30", port: 631, txt: ["ty": "Brother HL-L3270CDW series"])],
                   openPorts: [80, 443, 631, 9100], sources: [.scan, .bonjour]),
            Device(mac: "00:04:3c:aa:bb:31", ipv4: [ip("192.168.1.31")],
                   services: [svc("Kitchen", "_sonos._tcp.", host: "Sonos-Kitchen.local.", ip: "192.168.1.31", port: 1443)],
                   openPorts: [1400], sources: [.scan, .bonjour]),
            Device(mac: "f4:f5:d8:01:02:32", ipv4: [ip("192.168.1.32")],
                   services: [svc("Chromecast-Bedroom", "_googlecast._tcp.", host: "chromecast-bedroom.local.", ip: "192.168.1.32", port: 8009, txt: ["fn": "Bedroom TV", "md": "Chromecast"])],
                   openPorts: [8008, 8009], sources: [.scan, .bonjour]),
            Device(mac: "00:17:88:65:43:33", ipv4: [ip("192.168.1.33")],
                   services: [svc("Hue Bridge - 6543", "_hue._tcp.", host: "hue-bridge.local.", ip: "192.168.1.33", port: 443),
                              svc("Hue Bridge - 6543", "_hap._tcp.", host: "hue-bridge.local.", ip: "192.168.1.33", port: 8080)],
                   openPorts: [80, 443], sources: [.scan, .bonjour]),
            Device(mac: "dc:a6:32:9a:8b:40", ipv4: [ip("192.168.1.40")], hostNames: ["homeassistant.lan"],
                   nameInfo: [.init(name: "homeassistant.lan", method: .dns), .init(name: "Home Assistant", method: .http)],
                   openPorts: [22, 8123], sources: [.scan]),
            Device(mac: "00:12:f0:5e:6f:50", ipv4: [ip("192.168.1.50")],
                   nameInfo: [.init(name: "WORKSTATION-03", method: .netbios)],
                   openPorts: [135, 139, 445, 3389], sources: [.scan]),
            Device(mac: "00:09:bf:21:43:60", ipv4: [ip("192.168.1.60")], sources: [.scan]),
            Device(mac: "00:4b:12:0f:1e:61", ipv4: [ip("192.168.1.61")], openPorts: [80], sources: [.scan]),
        ]
    }
}
#endif
