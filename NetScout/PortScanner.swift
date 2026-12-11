import Foundation
import Network

struct ScanHost: Identifiable, Equatable {
    let ip: UInt32
    var id: UInt32 { ip }
    var ipString: String { Net.ipString(ip) }
    var openPorts: Set<UInt16> = []
    var hostName: String?
    var mac: String?
}

enum ProbeResult { case open, refused, noResponse }

private final class Once: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
}

@MainActor
final class PortScanner: ObservableObject {
    @Published private(set) var hosts: [UInt32: ScanHost] = [:]
    @Published private(set) var isRunning = false
    @Published private(set) var progress: Double = 0
    @Published private(set) var completed = 0
    @Published private(set) var total = 0
    /// Every IP probed (responding or not), with the ports tried.
    @Published private(set) var scannedPorts: [UInt32: Set<UInt16>] = [:]

    private var task: Task<Void, Never>?
    let maxConcurrent = 256

    /// keepExisting: merge into previous results (used for single-device rescans).
    func start(targets: [UInt32], ports: [UInt16], timeout: Double, keepExisting: Bool = false) {
        stop()
        if !keepExisting { hosts = [:]; scannedPorts = [:] }
        for ip in targets { scannedPorts[ip, default: []].formUnion(ports) }
        completed = 0
        total = targets.count * ports.count
        progress = 0
        isRunning = true

        let initial = hosts
        let total = self.total
        let maxConcurrent = self.maxConcurrent
        let gen = UUID()
        generation = gen

        // The scan loop runs off the main thread; results are pushed to the UI in batches.
        task = Task.detached(priority: .userInitiated) { [weak self] in
            var local = initial
            var done = 0
            var lastFlush = Date.distantPast
            func record(_ r: (UInt32, UInt16, ProbeResult)) {
                done += 1
                let (ip, port, result) = r
                guard result != .noResponse else { return }
                var h = local[ip] ?? ScanHost(ip: ip)
                if result == .open { h.openPorts.insert(port) }
                local[ip] = h
            }
            await withTaskGroup(of: (UInt32, UInt16, ProbeResult).self) { group in
                var inFlight = 0
                outer: for port in ports {
                    for ip in targets {
                        if Task.isCancelled { break outer }
                        if inFlight >= maxConcurrent, let r = await group.next() {
                            inFlight -= 1
                            record(r)
                            if Date().timeIntervalSince(lastFlush) > 0.25 {
                                lastFlush = Date()
                                let snapshot = local, d = done
                                await self?.apply(snapshot, done: d, total: total, gen: gen)
                            }
                        }
                        group.addTask { (ip, port, await PortScanner.probe(ip: ip, port: port, timeout: timeout)) }
                        inFlight += 1
                    }
                }
                for await r in group {
                    record(r)
                    if Date().timeIntervalSince(lastFlush) > 0.25 {
                        lastFlush = Date()
                        let snapshot = local, d = done
                        await self?.apply(snapshot, done: d, total: total, gen: gen)
                    }
                }
            }
            let snapshot = local, d = done
            await self?.apply(snapshot, done: d, total: total, gen: gen)
            await self?.finish(gen: gen)
        }
    }

    private var generation: UUID?

    private func apply(_ snapshot: [UInt32: ScanHost], done: Int, total: Int, gen: UUID) {
        guard gen == generation else { return }
        if snapshot != hosts { hosts = snapshot }
        completed = done
        progress = total > 0 ? Double(done) / Double(total) : 1
    }

    func stop() {
        task?.cancel()
        task = nil
        isRunning = false
    }

    private func finish(gen: UUID) {
        guard gen == generation else { return }
        completed = total
        progress = 1
        isRunning = false
        #if os(macOS)
        let table = Dictionary(ARPTable.read().map { ($0.ip, $0.mac) }, uniquingKeysWith: { a, _ in a })
        for ip in hosts.keys { hosts[ip]?.mac = table[ip] }
        #endif
    }


    /// TCP connect probe. Open = handshake completed. Refused = RST received (host is alive, port closed).
    nonisolated static func probe(ip: UInt32, port: UInt16, timeout: Double) async -> ProbeResult {
        await withCheckedContinuation { cont in
            let tcp = NWProtocolTCP.Options()
            tcp.connectionTimeout = max(1, Int(timeout.rounded(.up)))
            let params = NWParameters(tls: nil, tcp: tcp)
            let conn = NWConnection(host: .ipv4(IPv4Address(Net.ipString(ip))!), port: NWEndpoint.Port(rawValue: port)!, using: params)
            let once = Once()
            let queue = DispatchQueue.global(qos: .userInitiated)
            @Sendable func finish(_ r: ProbeResult) {
                guard once.claim() else { return }
                conn.stateUpdateHandler = nil
                conn.cancel()
                cont.resume(returning: r)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(.open)
                case .waiting(let e), .failed(let e):
                    if case .posix(let code) = e, code == .ECONNREFUSED { finish(.refused) } else { finish(.noResponse) }
                case .cancelled: finish(.noResponse)
                default: break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { finish(.noResponse) }
        }
    }
}
