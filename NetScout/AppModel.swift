import Foundation
import Combine

enum DeviceSource: String, CaseIterable {
    case bonjour = "Bonjour", arpCache = "ARP cache", arpLive = "ARP live", scan = "Port scan"
    var symbol: String {
        switch self {
        case .bonjour: "dot.radiowaves.left.and.right"
        case .arpCache: "tablecells"
        case .arpLive: "waveform.path.ecg"
        case .scan: "network"
        }
    }
}

/// One physical device, merged from every source that saw it.
struct Device: Identifiable {
    var id: String = ""
    var mac: String?
    var ipv4: [UInt32] = []
    var ipv6: [String] = []
    var hostNames: [String] = []
    var nameInfo: [ResolvedName] = []      // names from DNS / mDNS / NetBIOS / TLS, with method
    var services: [BonjourService] = []
    var openPorts: Set<UInt16> = []
    var interface: String?
    var sources: Set<DeviceSource> = []
    var arpCount = 0
    var arpLastOp: String?
    var lastSeen: Date?
    var guess = DeviceGuess()
    var name = ""

    var primaryIP: String? { ipv4.first.map(Net.ipString) ?? ipv6.first }
    var sortKey: UInt64 { ipv4.first.map(UInt64.init) ?? UInt64.max }

    mutating func merge(_ o: Device) {
        mac = mac ?? o.mac
        ipv4 = Array(Set(ipv4 + o.ipv4)).sorted()
        ipv6 = Array(Set(ipv6 + o.ipv6)).sorted()
        for n in o.nameInfo where !nameInfo.contains(n) { nameInfo.append(n) }
        for h in o.hostNames where !hostNames.contains(where: { $0.caseInsensitiveCompare(h) == .orderedSame }) { hostNames.append(h) }
        services += o.services.filter { s in !services.contains { $0.id == s.id } }
        openPorts.formUnion(o.openPorts)
        interface = interface ?? o.interface
        sources.formUnion(o.sources)
        arpCount += o.arpCount
        arpLastOp = arpLastOp ?? o.arpLastOp
        if let d = o.lastSeen, d > (lastSeen ?? .distantPast) { lastSeen = d }
    }

    /// Identity tokens used to merge records that describe the same device.
    var tokens: [String] {
        var t = ipv4.map { "ip:\($0)" }
        if let mac { t.append("mac:\(mac)") }
        t += hostNames.map { "host:\(Device.normalizeHost($0))" }
        return t
    }

    static func normalizeHost(_ h: String) -> String {
        var s = h.lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        return s
    }
}

@MainActor
final class AppModel: ObservableObject {
    let bonjour = BonjourBrowser()
    let scanner = PortScanner()
    #if os(macOS)
    let sniffer = ARPSniffer()
    @Published private(set) var arpCache: [ARPEntry] = []
    #endif
    @Published var lookup = NameLookupOptions()
    /// Merged device list, rebuilt at most ~3×/s when any source changes.
    @Published private(set) var devices: [Device] = []
    private(set) var devicesByID: [String: Device] = [:]
    private(set) var devicesByMAC: [String: Device] = [:]
    private var rebuildScheduled = false
    private var resolved: [UInt32: [ResolvedName]] = [:]
    private var netbiosMAC: [UInt32: String] = [:]
    private var attempted: Set<UInt32> = []
    private var tlsAttempted: Set<UInt32> = []
    private var httpAttempted: Set<UInt32> = []
    private var bag = Set<AnyCancellable>()

    init() {
        bonjour.objectWillChange.sink { [weak self] _ in self?.scheduleRebuild() }.store(in: &bag)
        #if os(macOS)
        sniffer.$observations.sink { [weak self] _ in self?.scheduleRebuild() }.store(in: &bag)
        #endif
        scanner.$hosts.sink { [weak self] hosts in
            guard let self else { return }
            self.scheduleRebuild()
            for h in hosts.values {
                self.resolveName(h.ip)
                if h.openPorts.contains(443) { self.resolveTLS(h.ip) }
                if h.openPorts.contains(80) { self.resolveHTTP(h.ip) }
            }
        }.store(in: &bag)
        Timer.publish(every: 3, on: .main, in: .common).autoconnect()
            .sink { [weak self] _ in self?.refreshARP() }.store(in: &bag)
    }

    func start() {
        #if DEBUG
        if DemoData.enabled { scheduleRebuild(); return }
        #endif
        if !bonjour.isRunning { bonjour.start() }
        refreshARP()
    }

    func refreshARP() {
        #if DEBUG
        if DemoData.enabled { return }
        #endif
        #if os(macOS)
        let table = ARPTable.read()
        if table != arpCache { arpCache = table; scheduleRebuild() }
        table.forEach { resolveName($0.ip) }
        #endif
    }

    /// Starts a scan; names for the targets are looked up again with the current options.
    func scan(targets: [UInt32], ports: [UInt16], timeout: Double) {
        for ip in targets { attempted.remove(ip); tlsAttempted.remove(ip); httpAttempted.remove(ip) }
        scanner.start(targets: targets, ports: ports, timeout: timeout)
    }

    func resolveName(_ ip: UInt32) {
        guard !attempted.contains(ip) else { return }
        attempted.insert(ip)
        let o = lookup
        let server = Net.parseIP(o.dnsServer)
        Task { [weak self] in
            async let sys = o.systemDNS ? NameResolver.systemPTR(ip) : nil
            async let srv = server != nil ? NameResolver.ptr(ip, server: server!) : nil
            async let md = o.mdns ? NameResolver.ptr(ip, server: ip, port: 5353, timeout: 1.0, mdns: true) : nil
            async let nb = o.netbios ? NameResolver.netbios(ip) : nil
            let (a, b, c, d) = await (sys, srv, md, nb)
            var found: [ResolvedName] = []
            if let a { found.append(.init(name: a, method: .dns)) }
            if let b { found.append(.init(name: b, method: .dnsServer)) }
            if let c { found.append(.init(name: c, method: .mdns)) }
            if let d { found.append(.init(name: d.name, method: .netbios)) }
            self?.addNames(found, ip, mac: d?.mac)
        }
    }

    private func resolveTLS(_ ip: UInt32) {
        guard lookup.tls, !tlsAttempted.contains(ip) else { return }
        tlsAttempted.insert(ip)
        Task { [weak self] in
            if let n = await NameResolver.tlsName(ip) { self?.addNames([.init(name: n, method: .tls)], ip, mac: nil) }
        }
    }

    private func resolveHTTP(_ ip: UInt32) {
        guard lookup.http, !httpAttempted.contains(ip) else { return }
        httpAttempted.insert(ip)
        Task { [weak self] in
            if let n = await NameResolver.httpTitle(ip) { self?.addNames([.init(name: n, method: .http)], ip, mac: nil) }
        }
    }

    private func addNames(_ found: [ResolvedName], _ ip: UInt32, mac: String?) {
        var list = resolved[ip] ?? []
        for n in found where !list.contains(where: { $0.name.caseInsensitiveCompare(n.name) == .orderedSame && $0.method == n.method }) { list.append(n) }
        if list != resolved[ip] ?? [] || resolved[ip] == nil { resolved[ip] = list; scheduleRebuild() }
        if let mac, netbiosMAC[ip] != mac { netbiosMAC[ip] = mac; scheduleRebuild() }
    }

    /// Scan one device with a broad set of common ports.
    func rescan(_ d: Device) {
        guard !d.ipv4.isEmpty else { return }
        scanner.start(targets: d.ipv4, ports: Self.devicePorts, timeout: 1.5, keepExisting: true)
    }
    static let devicePorts: [UInt16] = Array(Set([21, 22, 23, 53, 80, 139, 443, 445, 515, 548, 554, 631, 1400, 1883,
        3000, 3389, 5000, 5001, 5900, 7000, 8000, 8008, 8009, 8080, 8123, 8443, 9000, 9100, 32400, 62078])).sorted()

    func device(withID id: String) -> Device? { devicesByID[id] }

    // MARK: Merge everything into devices

    private func scheduleRebuild() {
        guard !rebuildScheduled else { return }
        rebuildScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
            guard let self else { return }
            self.rebuildScheduled = false
            let list = self.buildDevices()
            self.devicesByID = Dictionary(list.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
            self.devicesByMAC = Dictionary(list.compactMap { d in d.mac.map { ($0, d) } }, uniquingKeysWith: { a, _ in a })
            self.devices = list
        }
    }

    private func buildDevices() -> [Device] {
        var records: [Device] = []
        #if DEBUG
        if DemoData.enabled { records = DemoData.records }
        #endif
        var macByIP: [UInt32: String] = [:]
        #if os(macOS)
        for e in arpCache {
            macByIP[e.ip] = e.mac
            records.append(Device(mac: e.mac, ipv4: [e.ip], interface: e.interface, sources: [.arpCache]))
        }
        for o in sniffer.observations.values {
            records.append(Device(mac: o.mac, ipv4: o.ip.map { [$0] } ?? [], sources: [.arpLive],
                                  arpCount: o.count, arpLastOp: o.arpSummary, lastSeen: o.lastSeen))
        }
        #endif
        // Bonjour: one record per host
        let byHost = Dictionary(grouping: bonjour.services.values) { Device.normalizeHost($0.hostName ?? $0.name) }
        for (_, svcs) in byHost {
            let addrs = Set(svcs.flatMap(\.addresses))
            let v4 = addrs.compactMap(Net.parseIP)
            var r = Device(ipv4: v4, ipv6: addrs.filter { $0.contains(":") }.sorted(),
                           hostNames: Array(Set(svcs.compactMap(\.hostName))), services: svcs, sources: [.bonjour])
            r.mac = v4.lazy.compactMap { macByIP[$0] }.first
            records.append(r)
        }
        for h in scanner.hosts.values {
            records.append(Device(mac: h.mac ?? macByIP[h.ip] ?? netbiosMAC[h.ip], ipv4: [h.ip], openPorts: h.openPorts, sources: [.scan]))
        }
        for i in records.indices {
            if records[i].mac == nil { records[i].mac = records[i].ipv4.lazy.compactMap { macByIP[$0] }.first }
            for ip in records[i].ipv4 {
                for n in resolved[ip] ?? [] {
                    if !records[i].nameInfo.contains(n) { records[i].nameInfo.append(n) }
                    // Only DNS-style names identify a device; NetBIOS/TLS names can be shared defaults.
                    let isDNS = n.method == .dns || n.method == .dnsServer || n.method == .mdns
                    if isDNS, !records[i].hostNames.contains(where: { Device.normalizeHost($0) == Device.normalizeHost(n.name) }) {
                        records[i].hostNames.append(n.name)
                    }
                }
            }
        }

        // Union-find on shared tokens
        var parent = Array(records.indices)
        func find(_ x: Int) -> Int { var x = x; while parent[x] != x { parent[x] = parent[parent[x]]; x = parent[x] }; return x }
        var owner: [String: Int] = [:]
        for (i, r) in records.enumerated() {
            for t in r.tokens {
                if let j = owner[t] { parent[find(i)] = find(j) } else { owner[t] = i }
            }
        }
        var merged: [Int: Device] = [:]
        for (i, r) in records.enumerated() {
            let root = find(i)
            if merged[root] == nil { merged[root] = r } else { merged[root]!.merge(r) }
        }

        return merged.values.map(finalize).sorted { ($0.sortKey, $0.name) < ($1.sortKey, $1.name) }
    }

    private func finalize(_ d: Device) -> Device {
        var d = d
        d.id = d.mac.map { "mac:\($0)" } ?? d.ipv4.first.map { "ip:\($0)" } ?? "host:\(d.hostNames.first.map(Device.normalizeHost) ?? UUID().uuidString)"
        var input = GuessInput(mac: d.mac)
        input.names = d.hostNames + d.nameInfo.map(\.name) + d.services.map(\.name)
        input.serviceTypes = Set(d.services.map(\.type))
        input.txt = d.services.map(\.txt)
        input.openPorts = d.openPorts
        d.guess = DeviceGuesser.guess(input)
        d.name = Self.displayName(d)
        return d
    }

    private static func displayName(_ d: Device) -> String {
        if let fn = d.services.lazy.compactMap({ $0.txt["fn"] }).first, !fn.isEmpty { return fn }
        let friendly = ["_airplay._tcp.", "_ipp._tcp.", "_printer._tcp.", "_companion-link._tcp.", "_sonos._tcp.", "_hap._tcp.", "_raop._tcp.", "_smb._tcp."]
        for t in friendly {
            if let s = d.services.first(where: { $0.type == t }) {
                return t == "_raop._tcp." ? String(s.name.split(separator: "@").last ?? Substring(s.name)) : s.name
            }
        }
        if let h = d.hostNames.first {
            let label = h.split(separator: ".").first.map(String.init) ?? h
            if !label.isEmpty { return label }
        }
        for m in [ResolvedName.Method.netbios, .tls, .http] {
            if let n = d.nameInfo.first(where: { $0.method == m }) { return n.name }
        }
        if let model = d.guess.model { return model }
        if let v = d.guess.vendor { return d.guess.kind == .unknown ? v : "\(v) \(d.guess.kind.rawValue)" }
        return d.primaryIP ?? "Unknown device"
    }
}
