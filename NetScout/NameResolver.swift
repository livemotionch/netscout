import Foundation
import Network
import Security
import Darwin

/// A name found for an IP, and how it was found.
struct ResolvedName: Hashable {
    enum Method: String { case dns = "DNS", dnsServer = "DNS server", mdns = "mDNS", netbios = "NetBIOS", tls = "TLS certificate", http = "Web page title" }
    let name: String
    let method: Method
}

struct NameLookupOptions: Equatable {
    var systemDNS = true
    var dnsServer = ""          // optional, e.g. 10.0.0.1
    var mdns = true
    var netbios = true
    var tls = true
    var http = true
}

/// Hostname discovery that also works for routed (non-local) subnets.
enum NameResolver {
    private static let limiter = DispatchSemaphore(value: 48)

    /// Runs a blocking lookup on a GCD thread, max 48 at a time.
    private static func blocking<T>(_ work: @escaping () -> T) async -> T {
        await withCheckedContinuation { cont in
            DispatchQueue.global(qos: .utility).async {
                limiter.wait(); defer { limiter.signal() }
                cont.resume(returning: work())
            }
        }
    }

    // MARK: Reverse DNS

    static func systemPTR(_ ip: UInt32) async -> String? { await blocking { Net.reverseLookup(ip) } }

    static func ptr(_ ip: UInt32, server: UInt32, port: UInt16 = 53, timeout: Double = 1.5, mdns: Bool = false) async -> String? {
        await blocking {
            let b = [ip & 0xFF, ip >> 8 & 0xFF, ip >> 16 & 0xFF, ip >> 24].map(String.init)
            let qname = b.joined(separator: ".") + ".in-addr.arpa"
            let query = dnsQuery(name: qname, type: 12, recursionDesired: !mdns)
            guard let resp = udpExchange(query, to: server, port: port, timeout: timeout) else { return nil }
            return parsePTR(resp)
        }
    }

    private static func dnsQuery(name: String, type: UInt16, recursionDesired: Bool) -> [UInt8] {
        let id = UInt16.random(in: 1...0xFFFF)
        var q: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), recursionDesired ? 0x01 : 0x00, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            q.append(UInt8(bytes.count)); q += bytes
        }
        q += [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
        return q
    }

    private static func parsePTR(_ r: [UInt8]) -> String? {
        guard r.count >= 12 else { return nil }
        let qd = Int(r[4]) << 8 | Int(r[5]), an = Int(r[6]) << 8 | Int(r[7])
        var off = 12
        for _ in 0..<qd { guard let (_, next) = readName(r, off) else { return nil }; off = next + 4 }
        for _ in 0..<an {
            guard let (_, next) = readName(r, off), next + 10 <= r.count else { return nil }
            let type = Int(r[next]) << 8 | Int(r[next + 1])
            let rdlen = Int(r[next + 8]) << 8 | Int(r[next + 9])
            let rdata = next + 10
            if type == 12, let (name, _) = readName(r, rdata) { return name }
            off = rdata + rdlen
        }
        return nil
    }

    /// Reads a (possibly compressed) DNS name. Returns the name and the offset after it.
    private static func readName(_ r: [UInt8], _ start: Int) -> (String, Int)? {
        var labels: [String] = []
        var off = start, end: Int?, jumps = 0
        while off < r.count {
            let len = Int(r[off])
            if len == 0 { off += 1; break }
            if len & 0xC0 == 0xC0 {
                guard off + 1 < r.count, jumps < 16 else { return nil }
                if end == nil { end = off + 2 }
                off = (len & 0x3F) << 8 | Int(r[off + 1]); jumps += 1
                continue
            }
            guard off + 1 + len <= r.count else { return nil }
            labels.append(String(decoding: r[(off + 1)..<(off + 1 + len)], as: UTF8.self))
            off += 1 + len
        }
        return labels.isEmpty ? nil : (labels.joined(separator: "."), end ?? off)
    }

    // MARK: NetBIOS node status (UDP 137) – Windows, Samba, many NAS

    static func netbios(_ ip: UInt32, timeout: Double = 1.0) async -> (name: String, mac: String?)? {
        await blocking {
            var q: [UInt8] = [UInt8.random(in: 0...255), UInt8.random(in: 0...255), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]
            // "*" padded with NULs, first-level encoded
            let raw: [UInt8] = [0x2A] + [UInt8](repeating: 0, count: 15)
            for b in raw { q.append(0x41 + (b >> 4)); q.append(0x41 + (b & 0x0F)) }
            q += [0, 0x00, 0x21, 0x00, 0x01]
            guard let r = udpExchange(q, to: ip, port: 137, timeout: timeout), r.count > 57 else { return nil }
            // header(12) + name(34) + type/class/ttl(8) + rdlength(2) = 56
            let count = Int(r[56])
            var off = 57
            var name: String?
            for _ in 0..<count {
                guard off + 18 <= r.count else { break }
                let n = String(decoding: r[off..<(off + 15)], as: UTF8.self).trimmingCharacters(in: .whitespaces.union(.controlCharacters))
                let suffix = r[off + 15], group = r[off + 16] & 0x80 != 0
                if name == nil, suffix == 0x00, !group, !n.isEmpty { name = n }
                off += 18
            }
            var mac: String?
            if off + 6 <= r.count {
                let m = r[off..<(off + 6)]
                if !m.allSatisfy({ $0 == 0 }) { mac = m.map { String(format: "%02x", $0) }.joined(separator: ":") }
            }
            return name.map { ($0, mac) }
        }
    }

    // MARK: TLS certificate subject (port 443)

    static func tlsName(_ ip: UInt32, port: UInt16 = 443, timeout: Double = 3) async -> String? {
        await withCheckedContinuation { cont in
            let tls = NWProtocolTLS.Options()
            let once = OnceBox()
            let queue = DispatchQueue.global(qos: .utility)
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
                let t = sec_trust_copy_ref(trust).takeRetainedValue()
                if let chain = SecTrustCopyCertificateChain(t) as? [SecCertificate], let leaf = chain.first {
                    once.subject = SecCertificateCopySubjectSummary(leaf) as String?
                }
                complete(true) // we only want the name; accept any certificate
            }, queue)
            let conn = NWConnection(host: .ipv4(IPv4Address(Net.ipString(ip))!), port: NWEndpoint.Port(rawValue: port)!,
                                    using: NWParameters(tls: tls))
            @Sendable func finish() {
                guard once.claim() else { return }
                conn.cancel()
                cont.resume(returning: once.subject.flatMap(cleanCertName))
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready, .failed, .cancelled: finish()
                default: break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { finish() }
        }
    }

    private static func cleanCertName(_ s: String) -> String? {
        let n = s.trimmingCharacters(in: .whitespaces)
        let generic = ["localhost", "localhost.localdomain", "default", "self-signed", "router", "", "unifi"]
        if generic.contains(n.lowercased()) || n.hasPrefix("*.") || Net.parseIP(n) != nil { return nil }
        return n
    }

    // MARK: HTTP page title (port 80)

    private static let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = 3
        c.timeoutIntervalForResource = 5
        return URLSession(configuration: c)
    }()

    static func httpTitle(_ ip: UInt32, port: UInt16 = 80) async -> String? {
        guard let url = URL(string: "http://\(Net.ipString(ip)):\(port)/"),
              let (data, _) = try? await session.data(from: url) else { return nil }
        let html = String(decoding: data.prefix(65_536), as: UTF8.self)
        guard let r = html.range(of: "<title[^>]*>([^<]{1,120})</title>", options: [.regularExpression, .caseInsensitive]) else { return nil }
        let title = html[r].replacingOccurrences(of: "<[^>]+>", with: "", options: .regularExpression)
            .replacingOccurrences(of: "&amp;", with: "&").trimmingCharacters(in: .whitespacesAndNewlines)
        let cleaned = title.replacingOccurrences(of: "\\s*[-|–]\\s*(login|log in|sign in)\\s*$", with: "", options: [.regularExpression, .caseInsensitive])
            .replacingOccurrences(of: "^(login|log in|sign in)\\s*[-|–:]\\s*", with: "", options: [.regularExpression, .caseInsensitive])
        let generic = ["登录", "登入", "anmelden", "connexion", "login", "log in", "index", "home", "document", "untitled", "redirect", "welcome", "web ui", "loading", "loading...", "404 not found", "403 forbidden", "error", "nginx", "apache2 ubuntu default page: it works", "it works!", "welcome to nginx!"]
        return cleaned.isEmpty || generic.contains(cleaned.lowercased()) ? nil : cleaned
    }

    // MARK: UDP helper

    private static func udpExchange(_ payload: [UInt8], to ip: UInt32, port: UInt16, timeout: Double) -> [UInt8]? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - floor(timeout)) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = ip.bigEndian
        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard sent == payload.count else { return nil }
        var buf = [UInt8](repeating: 0, count: 2048)
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            let n = recv(fd, &buf, buf.count, 0)
            if n <= 0 { return nil }
            // Ignore replies whose transaction id doesn't match
            if n >= 2, buf[0] == payload[0], buf[1] == payload[1] { return Array(buf[0..<n]) }
        }
        return nil
    }
}

private final class OnceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    private var _subject: String?
    var subject: String? {
        get { lock.lock(); defer { lock.unlock() }; return _subject }
        set { lock.lock(); _subject = newValue; lock.unlock() }
    }
    func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
}
