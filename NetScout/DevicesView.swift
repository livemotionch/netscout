import SwiftUI

struct DevicesView: View {
    @EnvironmentObject private var model: AppModel
    @State private var search = ""
    @State private var path: [String] = []
    @State private var showAbout = false

    private var filtered: [Device] {
        let all = model.devices
        guard !search.isEmpty else { return all }
        return all.filter { d in
            d.name.localizedCaseInsensitiveContains(search)
            || d.guess.title.localizedCaseInsensitiveContains(search)
            || d.ipv4.contains { Net.ipString($0).contains(search) }
            || (d.mac?.localizedCaseInsensitiveContains(search) ?? false)
            || d.hostNames.contains { $0.localizedCaseInsensitiveContains(search) }
        }
    }

    var body: some View {
        NavigationStack(path: $path) {
            List {
                if filtered.isEmpty {
                    ContentUnavailableView("Looking for devices…", systemImage: "dot.radiowaves.left.and.right",
                                           description: Text("Devices found via Bonjour, ARP and port scans appear here. Run a port scan to find devices that don't advertise themselves."))
                }
                ForEach(filtered) { d in
                    NavigationLink(value: d.id) { DeviceRow(device: d) }
                }
            }
            #if os(macOS)
            .safeAreaInset(edge: .bottom) {
                PoweredByView()
                    .frame(maxWidth: .infinity)
                    .background(.bar)
            }
            #endif
            .searchable(text: $search, prompt: "Name, IP, MAC, vendor…")
            .navigationTitle("Devices")
            .deviceDestination()
            .sheet(isPresented: $showAbout) { AboutView() }
            #if DEBUG
            .task {
                if DemoData.arg("-demoAbout") != nil { showAbout = true }
            }
            .task {
                if let id = DemoData.arg("-demoDevice") {
                    try? await Task.sleep(for: .seconds(1))
                    path = [id]
                }
            }
            #endif
            .toolbar {
                #if os(iOS)
                ToolbarItem(placement: .topBarLeading) {
                    Button { showAbout = true } label: { Label("About", systemImage: "info.circle") }
                }
                #endif
                ToolbarItem {
                    Text("\(model.devices.count) devices").font(.caption).foregroundStyle(.secondary)
                }
                ToolbarItem {
                    Button { model.bonjour.start(); model.refreshARP() } label: { Label("Refresh", systemImage: "arrow.clockwise") }
                }
            }
        }
    }
}

extension View {
    /// Navigates from a device id to its detail page.
    func deviceDestination() -> some View {
        navigationDestination(for: String.self) { DeviceDetailView(deviceID: $0) }
    }
}

struct DeviceRow: View {
    let device: Device

    private var subtitle: String {
        let g = device.guess
        if g.title.hasPrefix(device.name) || g.model == device.name {
            return [g.kind.rawValue, g.vendor].compactMap { $0 }.joined(separator: " · ")
        }
        return g.title
    }

    /// A few open ports; "+N" when there are more, so the row stays on one line.
    private var portSummary: String {
        #if os(iOS)
        let maxShown = 3
        #else
        let maxShown = 5
        #endif
        let ports = device.openPorts.sorted()
        var s = ports.prefix(maxShown).map(String.init).joined(separator: " ")
        if ports.count > maxShown { s += " +\(ports.count - maxShown)" }
        return s
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: device.guess.kind.symbol)
                .font(.title2)
                .foregroundStyle(device.guess.kind == .unknown ? Color.secondary : Color.accentColor)
                .frame(width: 32)
            VStack(alignment: .leading, spacing: 2) {
                Text(device.name).lineLimit(1)
                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text(device.primaryIP ?? "")
                    .font(.subheadline.monospacedDigit())
                    .lineLimit(1)
                    .fixedSize()
                HStack(spacing: 4) {
                    if !device.openPorts.isEmpty {
                        Text(portSummary)
                            .font(.caption.monospacedDigit()).foregroundStyle(.green)
                            .lineLimit(1)
                    }
                    #if os(macOS)
                    ForEach(DeviceSource.allCases.filter(device.sources.contains), id: \.self) {
                        Image(systemName: $0.symbol).help($0.rawValue)
                    }
                    .font(.caption2).foregroundStyle(.secondary)
                    #endif
                }
                .fixedSize()
            }
            .layoutPriority(1)   // name and subtitle truncate first
        }
        .padding(.vertical, 2)
    }
}

struct DeviceDetailView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var scanner: PortScanner
    let deviceID: String

    var body: some View {
        if let d = model.device(withID: deviceID) {
            Form {
                Section {
                    HStack(spacing: 16) {
                        Image(systemName: d.guess.kind.symbol).font(.system(size: 40)).foregroundStyle(Color.accentColor)
                        VStack(alignment: .leading) {
                            Text(d.name).font(.title2.bold()).textSelection(.enabled)
                            Text(d.guess.kind.rawValue).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                    if let v = d.guess.vendor { row("Vendor", v) }
                    if let m = d.guess.model { row("Model", m) }
                    if let mac = d.mac { row("MAC", mac + (d.guess.randomizedMAC ? "  (private / randomized)" : "")) }
                    if let i = d.interface { row("Interface", i) }
                    row("Seen via", DeviceSource.allCases.filter(d.sources.contains).map(\.rawValue).joined(separator: ", "))
                }

                Section("Addresses") {
                    ForEach(d.ipv4, id: \.self) { row("IPv4", Net.ipString($0)) }
                    ForEach(d.ipv6, id: \.self) { row("IPv6", $0) }
                    ForEach(Array(Set(d.services.compactMap(\.hostName))).sorted(), id: \.self) { row("Bonjour name", $0) }
                    ForEach(d.nameInfo, id: \.self) { row("\($0.method.rawValue) name", $0.name) }
                }

                Section {
                    if d.openPorts.isEmpty {
                        let tried = d.ipv4.reduce(into: Set<UInt16>()) { $0.formUnion(scanner.scannedPorts[$1] ?? []) }
                        if scanner.isRunning && !tried.isEmpty {
                            ProgressView(value: scanner.progress) { Text("Scanning \(tried.count) ports…").font(.caption) }
                        } else if tried.isEmpty {
                            Text("Not scanned yet").foregroundStyle(.secondary)
                        } else if d.sources.contains(.scan) {
                            Text("Host answered, but none of the \(tried.count) scanned ports is open").foregroundStyle(.secondary)
                        } else {
                            Text("No response on \(tried.count) scanned ports (offline, asleep or firewalled)").foregroundStyle(.secondary)
                        }
                    }
                    ForEach(d.openPorts.sorted(), id: \.self) { port in
                        HStack {
                            Text(verbatim: "\(port)").font(.body.monospaced().bold()).foregroundStyle(.green)
                            Text(Self.portName(port)).foregroundStyle(.secondary)
                            Spacer()
                            if let ip = d.primaryIP, let url = Self.url(ip: ip, port: port) {
                                Link("Open", destination: url)
                            }
                        }
                    }
                    if !d.ipv4.isEmpty {
                        Button {
                            model.rescan(d)
                        } label: {
                            Label(scanner.isRunning ? "Scanning… \(Int(scanner.progress * 100))%" : "Scan common ports",
                                  systemImage: "bolt.horizontal")
                        }
                        .disabled(scanner.isRunning)
                    }
                } header: { Text("Open ports") }

                if !d.services.isEmpty {
                    Section("Bonjour services (\(d.services.count))") {
                        ForEach(d.services.sorted { ($0.type, $0.name) < ($1.type, $1.name) }) { ServiceRow(service: $0) }
                    }
                }

                if d.arpCount > 0 {
                    Section("ARP activity") {
                        row("Packets seen", "\(d.arpCount)")
                        if let op = d.arpLastOp { row("Last", op) }
                        if let t = d.lastSeen { LabeledContent("Last seen") { Text(t, style: .relative) } }
                    }
                }

                Section("Why this guess") {
                    if d.guess.reasons.isEmpty { Text("No clues yet – try scanning ports.").foregroundStyle(.secondary) }
                    ForEach(d.guess.reasons, id: \.self) { Text($0).font(.callout) }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(d.name)
        } else {
            ContentUnavailableView("Device no longer visible", systemImage: "questionmark.circle")
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        LabeledContent(k) { Text(v).font(.body.monospaced()).textSelection(.enabled).multilineTextAlignment(.trailing) }
    }

    static func url(ip: String, port: UInt16) -> URL? {
        switch port {
        case 80: URL(string: "http://\(ip)")
        case 443: URL(string: "https://\(ip)")
        case 22: URL(string: "ssh://\(ip)")
        case 5900: URL(string: "vnc://\(ip)")
        case 548: URL(string: "afp://\(ip)")
        case 445: URL(string: "smb://\(ip)")
        case 8443, 5001: URL(string: "https://\(ip):\(port)")
        case 3000, 5000, 8000, 8008, 8080, 8123, 9000, 32400: URL(string: "http://\(ip):\(port)")
        default: nil
        }
    }

    static func portName(_ p: UInt16) -> String {
        [21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB",
         515: "LPD", 548: "AFP", 554: "RTSP", 631: "IPP", 1400: "Sonos", 1883: "MQTT", 3389: "RDP", 5000: "UPnP / DSM",
         5001: "DSM HTTPS", 5900: "VNC", 7000: "AirPlay", 8008: "HTTP alt", 8009: "Cast", 8080: "HTTP alt",
         8123: "Home Assistant", 8443: "HTTPS alt", 9100: "Raw printing", 32400: "Plex", 62078: "iOS lockdown"][p] ?? ""
    }
}

struct ServiceRow: View {
    let service: BonjourService
    @State private var expanded = false

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 4) {
                if let host = service.hostName { kv("Host", host) }
                if !service.addresses.isEmpty { kv("Addresses", service.addresses.joined(separator: ", ")) }
                ForEach(service.txt.keys.sorted(), id: \.self) { k in kv(k, service.txt[k] ?? "") }
            }
            .font(.caption.monospaced())
            .textSelection(.enabled)
        } label: {
            HStack {
                VStack(alignment: .leading) {
                    Text(service.name)
                    Text(service.type.trimmingCharacters(in: CharacterSet(charactersIn: ".")))
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if service.port > 0 { Text(verbatim: ":\(service.port)").font(.callout.monospaced()).foregroundStyle(.secondary) }
            }
        }
    }

    private func kv(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top) {
            Text(k).foregroundStyle(.secondary).frame(minWidth: 80, alignment: .leading)
            Text(v)
        }
    }
}
