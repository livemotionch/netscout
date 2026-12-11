import SwiftUI

struct PortScanView: View {
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var scanner: PortScanner
    @State private var interfaces: [NetInterface] = Net.interfaces()
    @State private var selection: String = Net.interfaces().first?.id ?? "custom"
    @State private var customTarget = ""
    @State private var p22 = true
    @State private var p80 = true
    @State private var p443 = true
    @State private var customPorts = ""
    @State private var fingerprint = true
    @State private var timeout = 1.0
    @State private var showAlive = true
    @State private var error: String?

    private var targetString: String {
        if selection == "custom" { return customTarget }
        return interfaces.first { $0.id == selection }?.cidr ?? ""
    }

    private var ports: [UInt16] {
        var p: [UInt16] = []
        if p22 { p.append(22) }
        if p80 { p.append(80) }
        if p443 { p.append(443) }
        p += Net.parsePorts(customPorts)
        if fingerprint { p += DeviceGuesser.fingerprintPorts }
        return Array(Set(p)).sorted()
    }

    private var rows: [Device] {
        model.devices.filter { $0.sources.contains(.scan) && (showAlive || !$0.openPorts.isEmpty) }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Target") {
                    Picker("Network", selection: $selection) {
                        ForEach(interfaces) { Text($0.label).tag($0.id) }
                        Text("Custom…").tag("custom")
                    }
                    if selection == "custom" {
                        TextField("e.g. 192.168.1.0/24, 10.0.0.1-50", text: $customTarget)
                            .font(.body.monospaced())
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.numbersAndPunctuation)
                            #endif
                    } else {
                        LabeledContent("Range", value: targetString).font(.body.monospaced())
                    }
                }
                Section("Ports") {
                    HStack {
                        Toggle("22 SSH", isOn: $p22)
                        Toggle("80 HTTP", isOn: $p80)
                        Toggle("443 HTTPS", isOn: $p443)
                    }
                    #if os(iOS)
                    .toggleStyle(.button)
                    #else
                    .toggleStyle(.checkbox)
                    #endif
                    TextField("Custom ports, e.g. 8080, 5000-5010", text: $customPorts)
                        .font(.body.monospaced())
                        #if os(iOS)
                        .keyboardType(.numbersAndPunctuation)
                        #endif
                    Toggle("Also probe identification ports (\(DeviceGuesser.fingerprintPorts.map(String.init).joined(separator: ", ")))", isOn: $fingerprint)
                        .font(.caption)
                    LabeledContent("Timeout") {
                        Stepper(String(format: "%.1f s", timeout), value: $timeout, in: 0.3...5, step: 0.1)
                    }
                }
                Section {
                    Toggle("Reverse DNS (system resolver)", isOn: $model.lookup.systemDNS)
                    LabeledContent("Extra DNS server") {
                        TextField("optional, e.g. 10.0.0.1", text: $model.lookup.dnsServer)
                            .font(.body.monospaced()).multilineTextAlignment(.trailing)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .keyboardType(.numbersAndPunctuation)
                            #endif
                    }
                    Toggle("Unicast mDNS (Apple, Linux/Avahi – works across subnets)", isOn: $model.lookup.mdns)
                    Toggle("NetBIOS (Windows, Samba, NAS)", isOn: $model.lookup.netbios)
                    Toggle("TLS certificate name (port 443)", isOn: $model.lookup.tls)
                    Toggle("Web page title (port 80)", isOn: $model.lookup.http)
                } header: {
                    Text("Name lookup")
                } footer: {
                    Text("For a routed network (e.g. over VPN) the system DNS often has no names for it – enter that network's DNS server or router.")
                }
                Section {
                    HStack {
                        if scanner.isRunning {
                            Button("Stop", role: .destructive) { scanner.stop() }
                        } else {
                            Button("Start Scan", action: start).keyboardShortcut(.defaultAction)
                        }
                        Spacer()
                        Button { interfaces = Net.interfaces() } label: { Image(systemName: "arrow.clockwise") }
                            .help("Reload interfaces")
                    }
                    if scanner.isRunning || scanner.total > 0 {
                        ProgressView(value: scanner.progress) {
                            Text("\(scanner.completed) / \(scanner.total) probes · \(scanner.hosts.count) hosts up")
                                .font(.caption)
                        }
                    }
                    if let error { Text(error).foregroundStyle(.red).font(.caption) }
                }
                Section {
                    Toggle("Show hosts that responded with closed ports only", isOn: $showAlive)
                        .font(.caption)
                    ForEach(rows) { d in NavigationLink(value: d.id) { DeviceRow(device: d) } }
                } header: {
                    Text("Results (\(rows.count))")
                } footer: {
                    PoweredByView().frame(maxWidth: .infinity).padding(.top, 8)
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Port Scan")
            #if DEBUG
            .onAppear {
                if DemoData.enabled { selection = "custom"; customTarget = "192.168.1.0/24"; customPorts = "8080, 8123" }
            }
            #endif
            .deviceDestination()
        }
    }

    private func start() {
        error = nil
        guard let targets = Net.parseTargets(targetString) else {
            error = "Invalid target. Use CIDR (192.168.1.0/24), a range (10.0.0.1-10.0.0.50) or IPs."
            return
        }
        guard targets.count <= 65536 else { error = "Range too large (max 65536 hosts)."; return }
        guard !ports.isEmpty else { error = "Pick at least one port."; return }
        model.scan(targets: targets, ports: ports, timeout: timeout)
    }
}
