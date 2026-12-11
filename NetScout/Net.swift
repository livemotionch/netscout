import Foundation
import Darwin

/// An IPv4 network interface found via getifaddrs.
struct NetInterface: Identifiable, Hashable {
    let name: String
    let address: UInt32   // host byte order
    let netmask: UInt32   // host byte order

    var id: String { "\(name)-\(address)" }
    var prefixLength: Int { netmask.nonzeroBitCount }
    var network: UInt32 { address & netmask }
    var cidr: String { "\(Net.ipString(network))/\(prefixLength)" }
    var label: String { "\(name) – \(Net.ipString(address))/\(prefixLength)" }
}

enum Net {
    static func interfaces() -> [NetInterface] {
        var result: [NetInterface] = []
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = p.pointee
            let flags = Int32(ifa.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0,
                  let addr = ifa.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET),
                  let mask = ifa.ifa_netmask else { continue }
            let a = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            let m = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            // Skip link-local 169.254/16
            if a & 0xFFFF0000 == 0xA9FE0000 { continue }
            result.append(NetInterface(name: String(cString: ifa.ifa_name), address: a, netmask: m))
        }
        // Prefer en* interfaces first
        return result.sorted { ($0.name.hasPrefix("en") ? 0 : 1, $0.name) < ($1.name.hasPrefix("en") ? 0 : 1, $1.name) }
    }

    static func ipString(_ v: UInt32) -> String {
        "\(v >> 24 & 0xFF).\(v >> 16 & 0xFF).\(v >> 8 & 0xFF).\(v & 0xFF)"
    }

    static func parseIP(_ s: String) -> UInt32? {
        let parts = s.trimmingCharacters(in: .whitespaces).split(separator: ".")
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard let b = UInt32(p), b <= 255 else { return nil }
            v = v << 8 | b
        }
        return v
    }

    /// Parses targets like "192.168.1.0/24", "10.0.0.1-10.0.0.50", "10.0.0.1-50", "10.0.0.5", comma separated.
    static func parseTargets(_ s: String) -> [UInt32]? {
        var hosts: [UInt32] = []
        for raw in s.split(whereSeparator: { $0 == "," || $0 == " " }) {
            let token = String(raw)
            if token.contains("/") {
                let parts = token.split(separator: "/")
                guard parts.count == 2, let ip = parseIP(String(parts[0])), let prefix = Int(parts[1]), (8...32).contains(prefix) else { return nil }
                hosts += hostsIn(address: ip, prefix: prefix)
            } else if token.contains("-") {
                let parts = token.split(separator: "-")
                guard parts.count == 2, let start = parseIP(String(parts[0])) else { return nil }
                let end: UInt32
                if let e = parseIP(String(parts[1])) { end = e }
                else if let last = UInt32(parts[1]), last <= 255 { end = (start & 0xFFFFFF00) | last }
                else { return nil }
                guard end >= start, end - start < 65536 else { return nil }
                hosts += Array(start...end)
            } else {
                guard let ip = parseIP(token) else { return nil }
                hosts.append(ip)
            }
        }
        return hosts.isEmpty ? nil : hosts
    }

    static func hostsIn(address: UInt32, prefix: Int) -> [UInt32] {
        if prefix >= 31 { return prefix == 32 ? [address] : [address & ~1, address | 1] }
        let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << UInt32(32 - prefix)
        let network = address & mask
        let broadcast = network | ~mask
        return Array((network + 1)..<broadcast)
    }

    /// Parses "22, 80, 8000-8010"
    static func parsePorts(_ s: String) -> [UInt16] {
        var ports: [UInt16] = []
        for raw in s.split(whereSeparator: { $0 == "," || $0 == " " }) {
            let parts = raw.split(separator: "-")
            if parts.count == 2, let a = UInt16(parts[0]), let b = UInt16(parts[1]), a > 0, a <= b {
                ports += Array(a...b)
            } else if parts.count == 1, let p = UInt16(parts[0]), p > 0 {
                ports.append(p)
            }
        }
        return ports
    }

    static func ipString(fromSockaddr data: Data) -> String? {
        data.withUnsafeBytes { buf -> String? in
            guard let base = buf.baseAddress else { return nil }
            let sa = base.assumingMemoryBound(to: sockaddr.self)
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(data.count), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
            return String(cString: host)
        }
    }

    /// Reverse DNS (uses mDNS for .local names where available). Blocking — call off the main thread.
    static func reverseLookup(_ ip: UInt32) -> String? {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_addr.s_addr = ip.bigEndian
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let rc = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
            }
        }
        return rc == 0 ? String(cString: host) : nil
    }
}
