import Foundation

struct BonjourService: Identifiable, Hashable {
    let id: String
    let name: String
    let type: String
    let domain: String
    var hostName: String?
    var addresses: [String] = []
    var port: Int = 0
    var txt: [String: String] = [:]
}

/// Discovers mDNS / DNS-SD services. Uses the `_services._dns-sd._udp` meta-query to find
/// every advertised service type (works on macOS; on iOS only the types listed in
/// NSBonjourServices can be browsed), plus a list of well-known types.
final class BonjourBrowser: NSObject, ObservableObject {
    @Published private(set) var services: [String: BonjourService] = [:]
    @Published private(set) var types: Set<String> = []
    @Published private(set) var isRunning = false

    static let commonTypes: [String] = {
        // Keep in sync with NSBonjourServices in Config/Info.plist
        guard let list = Bundle.main.object(forInfoDictionaryKey: "NSBonjourServices") as? [String] else { return ["_http._tcp."] }
        return list.filter { $0 != "_services._dns-sd._udp" }.map { $0 + "." }
    }()

    private var metaBrowser: NetServiceBrowser?
    private var browsers: [String: NetServiceBrowser] = [:]
    private var pending: [String: NetService] = [:]

    func start() {
        stop()
        services = [:]
        types = []
        isRunning = true
        let meta = NetServiceBrowser()
        meta.delegate = self
        meta.searchForServices(ofType: "_services._dns-sd._udp.", inDomain: "local.")
        metaBrowser = meta
        Self.commonTypes.forEach(browse(type:))
    }

    func stop() {
        metaBrowser?.stop()
        metaBrowser = nil
        browsers.values.forEach { $0.stop() }
        browsers = [:]
        pending.values.forEach { $0.stop() }
        pending = [:]
        isRunning = false
    }

    private func browse(type: String) {
        guard browsers[type] == nil else { return }
        let b = NetServiceBrowser()
        b.delegate = self
        b.searchForServices(ofType: type, inDomain: "local.")
        browsers[type] = b
    }

    /// Parses DNS-SD TXT data (length-prefixed "key=value" strings). NetService.dictionary(fromTXTRecord:)
    /// crashes in Swift when a key has no value (it returns NSNull), so we parse it ourselves.
    static func parseTXT(_ data: Data) -> [String: String] {
        var result: [String: String] = [:]
        let bytes = [UInt8](data)
        var i = 0
        while i < bytes.count {
            let len = Int(bytes[i]); i += 1
            guard len > 0, i + len <= bytes.count else { i += len; continue }
            let entry = String(decoding: bytes[i..<(i + len)], as: UTF8.self)
            i += len
            if let eq = entry.firstIndex(of: "=") {
                result[String(entry[..<eq])] = String(entry[entry.index(after: eq)...])
            } else {
                result[entry] = ""
            }
        }
        return result
    }

    private static func key(_ s: NetService) -> String { "\(s.name)|\(s.type)|\(s.domain)" }

    fileprivate func update(from s: NetService) {
        let k = Self.key(s)
        var svc = services[k] ?? BonjourService(id: k, name: s.name, type: s.type, domain: s.domain)
        svc.hostName = s.hostName ?? svc.hostName
        if s.port > 0 { svc.port = s.port }
        let addrs = (s.addresses ?? []).compactMap(Net.ipString(fromSockaddr:))
        if !addrs.isEmpty { svc.addresses = Array(Set(addrs)).sorted() }
        if let data = s.txtRecordData() {
            svc.txt = Self.parseTXT(data)
        }
        services[k] = svc
    }
}

extension BonjourBrowser: NetServiceBrowserDelegate, NetServiceDelegate {
    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        if browser === metaBrowser {
            // name = "_http", type = "_tcp.local."
            let proto = service.type.split(separator: ".").first.map(String.init) ?? "_tcp"
            let type = "\(service.name).\(proto)."
            types.insert(type)
            browse(type: type)
            return
        }
        types.insert(service.type)
        let k = Self.key(service)
        services[k] = services[k] ?? BonjourService(id: k, name: service.name, type: service.type, domain: service.domain)
        service.delegate = self
        pending[k] = service
        service.resolve(withTimeout: 10)
        service.startMonitoring() // TXT updates
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        guard browser !== metaBrowser else { return }
        let k = Self.key(service)
        services[k] = nil
        pending[k]?.stop()
        pending[k] = nil
    }

    func netServiceDidResolveAddress(_ sender: NetService) { update(from: sender) }
    func netService(_ sender: NetService, didUpdateTXTRecord data: Data) { update(from: sender) }
    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) { }
}
