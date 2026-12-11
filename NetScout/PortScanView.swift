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
                }

                #if os(macOS)
                advancedSections
                #endif

                Section {
                    scanControls
                }
                #if os(iOS)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())
                #endif

                #if os(iOS)
                Section {
                    NavigationLink {
                        Form { advancedSections }
                            .navigationTitle("Advanced")
                            .navigationBarTitleDisplayMode(.inline)
                    } label: {
                        LabeledContent {
                            Text(advancedSummary).lineLimit(1)
                        } label: {
                            Label("Advanced", systemImage: "slider.horizontal.3")
                        }
                    }
                }
                #endif

                if !rows.isEmpty || scanner.total > 0 {
                    Section("Results (\(rows.count))") {
                        ForEach(rows) { d in NavigationLink(value: d.id) { DeviceRow(device: d) } }
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Port Scan")
            .toolbar {
                ToolbarItem {
                    Button { interfaces = Net.interfaces() } label: { Label("Reload networks", systemImage: "arrow.clockwise") }
                        .help("Reload network interfaces")
                }
            }
            #if os(macOS)
            .safeAreaInset(edge: .bottom) {
                PoweredByView().frame(maxWidth: .infinity).background(.bar)
            }
            #endif
            #if DEBUG
            .onAppear {
                if DemoData.enabled { selection = "custom"; customTarget = "192.168.1.0/24" }
            }
            #endif
            .deviceDestination()
        }
    }

    /// Big start/stop button with progress.
    @ViewBuilder private var scanControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            Button {
                if scanner.isRunning { scanner.stop() } else { start() }
            } label: {
                Label(scanner.isRunning ? "Stop Scan" : "Start Scan",
                      systemImage: scanner.isRunning ? "stop.fill" : "dot.radiowaves.left.and.right")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 4)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .tint(scanner.isRunning ? .red : .accentColor)
            .keyboardShortcut(.defaultAction)

            if scanner.isRunning || scanner.total > 0 {
                ProgressView(value: scanner.progress) {
                    Text("\(scanner.completed) / \(scanner.total) probes · \(scanner.hosts.count) hosts up")
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else if let n = Net.parseTargets(targetString)?.count {
                Text("\(n) addresses × \(ports.count) ports")
                    .font(.caption).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
            }
            if let error { Text(error).foregroundStyle(.red).font(.caption) }
        }
    }

    private var advancedSummary: String {
        let names = [model.lookup.systemDNS, model.lookup.mdns, model.lookup.netbios, model.lookup.tls, model.lookup.http].filter { $0 }.count
        return String(format: "%.1f s · %d name lookups", timeout, names + (model.lookup.dnsServer.isEmpty ? 0 : 1))
    }

    /// Settings most people never need to touch.
    @ViewBuilder private var advancedSections: some View {
        Section {
            Toggle("Identification ports", isOn: $fingerprint)
            LabeledContent("Timeout") {
                Stepper(String(format: "%.1f s", timeout), value: $timeout, in: 0.3...5, step: 0.1)
            }
            Toggle("Show hosts with only closed ports", isOn: $showAlive)
        } header: {
            Text("Scan")
        } footer: {
            Text("Identification ports help guess the device type: \(DeviceGuesser.fingerprintPorts.map(String.init).joined(separator: ", ")). A host that refuses a connection is still shown as alive.")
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
            Toggle("Unicast mDNS (Apple, Linux)", isOn: $model.lookup.mdns)
            Toggle("NetBIOS (Windows, Samba, NAS)", isOn: $model.lookup.netbios)
            Toggle("TLS certificate name (443)", isOn: $model.lookup.tls)
            Toggle("Web page title (80)", isOn: $model.lookup.http)
        } header: {
            Text("Name lookup")
        } footer: {
            Text("For a routed network (e.g. over VPN) the system DNS often has no names for it – enter that network's DNS server or router. Unicast mDNS also works across subnets.")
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
