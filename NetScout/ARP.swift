#if os(macOS)
import Foundation
import Darwin

struct ARPEntry: Identifiable, Hashable {
    let ip: UInt32
    let mac: String
    let interface: String
    var id: String { "\(ip)-\(interface)" }
}

/// Reads the kernel ARP cache via sysctl (same data as `arp -an`).
enum ARPTable {
    static func read() -> [ARPEntry] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO]
        var len = 0
        guard sysctl(&mib, 6, nil, &len, nil, 0) == 0, len > 0 else { return [] }
        var buf = [UInt8](repeating: 0, count: len)
        guard sysctl(&mib, 6, &buf, &len, nil, 0) == 0 else { return [] }

        var entries: [ARPEntry] = []
        let hdr = MemoryLayout<rt_msghdr>.size
        var off = 0
        while off + hdr <= len {
            let msgLen = Int(UInt16(buf[off]) | UInt16(buf[off + 1]) << 8)
            guard msgLen > 0 else { break }
            defer { off += msgLen }
            let sin = off + hdr
            guard sin + 8 <= off + msgLen else { continue }
            let saLen = Int(buf[sin])
            let ip = UInt32(buf[sin + 4]) << 24 | UInt32(buf[sin + 5]) << 16 | UInt32(buf[sin + 6]) << 8 | UInt32(buf[sin + 7])
            let sdl = sin + (saLen > 0 ? 1 + ((saLen - 1) | 3) : 4)
            guard sdl + 8 <= off + msgLen else { continue }
            let index = UInt32(buf[sdl + 2]) | UInt32(buf[sdl + 3]) << 8
            let nlen = Int(buf[sdl + 5]), alen = Int(buf[sdl + 6])
            guard alen == 6, sdl + 8 + nlen + 6 <= off + msgLen else { continue }
            let macBytes = buf[(sdl + 8 + nlen)..<(sdl + 8 + nlen + 6)]
            if macBytes.allSatisfy({ $0 == 0xFF }) || ip >= 0xE000_0000 { continue } // broadcast / multicast
            var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
            let ifname = if_indextoname(index, &name) != nil ? String(cString: name) : "?"
            entries.append(ARPEntry(ip: ip, mac: macString(macBytes), interface: ifname))
        }
        return entries.sorted { $0.ip < $1.ip }
    }

    static func macString<C: Collection>(_ bytes: C) -> String where C.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
    }
}

/// A device seen sending ARP packets.
struct ARPObservation: Identifiable {
    let mac: String
    var id: String { mac }
    var ip: UInt32?
    var lastOp: String
    var lastTarget: UInt32?
    var count: Int
    var firstSeen: Date
    var lastSeen: Date
    var arpSummary: String { lastTarget.map { "\(lastOp) → who-has \(Net.ipString($0))" } ?? lastOp }
}

/// Passive ARP sniffer using BPF. Needs read access to /dev/bpf* —
/// run as root, or install Wireshark's "ChmodBPF" (adds your user to access_bpf group).
final class ARPSniffer: ObservableObject {
    @Published private(set) var observations: [String: ARPObservation] = [:]
    @Published private(set) var isRunning = false
    @Published private(set) var error: String?

    private var fd: Int32 = -1
    private var stopFlag = false
    private let lock = NSLock()

    // ioctl request codes (from <net/bpf.h> macros, which Swift doesn't import)
    private static func iow(_ group: Character, _ num: UInt, _ size: Int) -> UInt {
        0x8000_0000 | (UInt(size & 0x1FFF) << 16) | (UInt(group.asciiValue!) << 8) | num
    }
    private static func ior(_ group: Character, _ num: UInt, _ size: Int) -> UInt {
        0x4000_0000 | (UInt(size & 0x1FFF) << 16) | (UInt(group.asciiValue!) << 8) | num
    }
    private static let BIOCGBLEN = ior("B", 102, 4)
    private static let BIOCSETF = iow("B", 103, MemoryLayout<bpf_program>.size)
    private static let BIOCSETIF = iow("B", 108, MemoryLayout<ifreq>.size)
    private static let BIOCSRTIMEOUT = iow("B", 109, MemoryLayout<timeval>.size)
    private static let BIOCIMMEDIATE = iow("B", 112, 4)

    func start(interface: String) {
        stop()
        error = nil
        var fd: Int32 = -1
        var lastErrno: Int32 = 0
        for i in 0..<256 {
            fd = open("/dev/bpf\(i)", O_RDONLY)
            if fd >= 0 { break }
            lastErrno = errno
            if lastErrno == ENOENT { break }
        }
        guard fd >= 0 else {
            error = lastErrno == EACCES
                ? "No permission to open /dev/bpf*. Live ARP sniffing needs BPF access: install Wireshark's ChmodBPF, or run `sudo chmod o+r /dev/bpf*` (resets on reboot). The ARP cache below works without it."
                : "Could not open BPF device: \(String(cString: strerror(lastErrno)))"
            return
        }

        var bufLen: UInt32 = 0
        _ = ioctl(fd, Self.BIOCGBLEN, &bufLen)
        var ifr = ifreq()
        withUnsafeMutableBytes(of: &ifr.ifr_name) { raw in
            let bytes = Array(interface.utf8.prefix(Int(IF_NAMESIZE) - 1))
            raw.copyBytes(from: bytes)
        }
        guard ioctl(fd, Self.BIOCSETIF, &ifr) == 0 else {
            error = "Cannot attach to \(interface): \(String(cString: strerror(errno)))"
            close(fd); return
        }
        var one: UInt32 = 1
        _ = ioctl(fd, Self.BIOCIMMEDIATE, &one)
        var tv = timeval(tv_sec: 1, tv_usec: 0)
        _ = ioctl(fd, Self.BIOCSRTIMEOUT, &tv)

        // Kernel filter: ether type == 0x0806 (ARP)
        var insns: [bpf_insn] = [
            bpf_insn(code: 0x28, jt: 0, jf: 0, k: 12),      // ldh [12]
            bpf_insn(code: 0x15, jt: 0, jf: 1, k: 0x0806),  // jeq #0x806
            bpf_insn(code: 0x06, jt: 0, jf: 0, k: 0xFFFF),  // ret #65535
            bpf_insn(code: 0x06, jt: 0, jf: 0, k: 0),       // ret #0
        ]
        insns.withUnsafeMutableBufferPointer { p in
            var prog = bpf_program(bf_len: UInt32(p.count), bf_insns: p.baseAddress)
            _ = ioctl(fd, Self.BIOCSETF, &prog)
        }

        self.fd = fd
        lock.lock(); stopFlag = false; lock.unlock()
        isRunning = true
        let size = Int(bufLen > 0 ? bufLen : 4096)
        Thread.detachNewThread { [weak self] in self?.readLoop(fd: fd, bufferSize: size) }
    }

    func stop() {
        lock.lock(); stopFlag = true; lock.unlock()
        isRunning = false
    }

    func clear() { observations = [:] }

    private func shouldStop() -> Bool { lock.lock(); defer { lock.unlock() }; return stopFlag }

    private func readLoop(fd: Int32, bufferSize: Int) {
        var buf = [UInt8](repeating: 0, count: bufferSize)
        defer { close(fd) }
        while !shouldStop() {
            let n = buf.withUnsafeMutableBytes { read(fd, $0.baseAddress, bufferSize) }
            if n < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                let msg = String(cString: strerror(errno))
                DispatchQueue.main.async { self.error = "BPF read failed: \(msg)"; self.isRunning = false }
                return
            }
            var off = 0
            var packets: [(mac: String, ip: UInt32, op: String, target: UInt32)] = []
            while off + 18 <= n {
                let caplen = Int(u32(buf, off + 8))
                let hdrlen = Int(UInt16(buf[off + 16]) | UInt16(buf[off + 17]) << 8)
                let p = off + hdrlen
                if caplen >= 42, p + 42 <= n, buf[p + 12] == 0x08, buf[p + 13] == 0x06 {
                    let a = p + 14
                    let op = UInt16(buf[a + 6]) << 8 | UInt16(buf[a + 7])
                    let sha = ARPTable.macString(buf[(a + 8)..<(a + 14)])
                    let spa = be32(buf, a + 14)
                    let tpa = be32(buf, a + 24)
                    let kind: String
                    if op == 1 { kind = spa == 0 ? "probe" : (spa == tpa ? "announce" : "request") }
                    else if op == 2 { kind = "reply" } else { kind = "op \(op)" }
                    packets.append((sha, spa, kind, tpa))
                }
                off += (hdrlen + caplen + 3) & ~3
            }
            if !packets.isEmpty {
                DispatchQueue.main.async { self.record(packets) }
            }
        }
    }

    private func record(_ packets: [(mac: String, ip: UInt32, op: String, target: UInt32)]) {
        let now = Date()
        for p in packets {
            var o = observations[p.mac] ?? ARPObservation(mac: p.mac, ip: nil, lastOp: p.op, lastTarget: nil, count: 0, firstSeen: now, lastSeen: now)
            if p.ip != 0 { o.ip = p.ip }
            o.lastOp = p.op
            o.lastTarget = p.op == "reply" ? nil : p.target
            o.count += 1
            o.lastSeen = now
            observations[p.mac] = o
        }
    }

    private func u32(_ b: [UInt8], _ i: Int) -> UInt32 {
        UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
    }
    private func be32(_ b: [UInt8], _ i: Int) -> UInt32 {
        UInt32(b[i]) << 24 | UInt32(b[i + 1]) << 16 | UInt32(b[i + 2]) << 8 | UInt32(b[i + 3])
    }
}
#endif
