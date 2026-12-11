#if os(macOS)
import SwiftUI

/// Raw ARP data: live sniffer controls + kernel ARP cache. Merged per-device info lives in the Devices tab.
struct ARPView: View {
    @EnvironmentObject private var model: AppModel
    @State private var iface = Net.interfaces().first?.name ?? "en0"
    @State private var selection: String?

    @EnvironmentObject private var sniffer: ARPSniffer
    private var live: [ARPObservation] { sniffer.observations.values.sorted { $0.lastSeen > $1.lastSeen } }

    private func deviceID(mac: String) -> String? { model.devicesByMAC[mac]?.id }
    private func device(mac: String) -> Device? { model.devicesByMAC[mac] }

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Picker("Interface", selection: $iface) {
                        ForEach(Array(Set(Net.interfaces().map(\.name))).sorted(), id: \.self) { Text($0).tag($0) }
                    }
                    .frame(maxWidth: 220)
                    if sniffer.isRunning {
                        Button("Stop Sniffing") { sniffer.stop() }
                        ProgressView().controlSize(.small)
                    } else {
                        Button("Start Live ARP Sniffing") { sniffer.start(interface: iface) }
                    }
                    Button("Clear") { sniffer.clear() }
                    Spacer()
                }
                .padding()
                if let error = sniffer.error {
                    Text(error).font(.caption).foregroundStyle(.orange).padding(.horizontal).padding(.bottom, 8)
                        .textSelection(.enabled)
                }

                Text("Live ARP traffic (\(live.count))").font(.headline).padding(.horizontal)
                Table(live, selection: $selection) {
                    TableColumn("Device") { o in Text(device(mac: o.mac)?.name ?? "—") }
                    TableColumn("IP") { Text($0.ip.map(Net.ipString) ?? "—").monospaced() }
                    TableColumn("MAC") { Text($0.mac).monospaced() }
                    TableColumn("Last") { Text($0.arpSummary) }
                    TableColumn("Count") { Text("\($0.count)") }.width(50)
                    TableColumn("Last seen") { Text($0.lastSeen, style: .relative) }.width(90)
                }
                .contextMenu(forSelectionType: String.self) { _ in } primaryAction: { ids in
                    if let mac = ids.first { open(mac) }
                }
                .frame(minHeight: 160)

                Text("ARP cache (\(model.arpCache.count)) – double-click a row for details").font(.headline).padding([.horizontal, .top])
                Table(model.arpCache, selection: $selection) {
                    TableColumn("Device") { e in Text(device(mac: e.mac)?.name ?? "") }
                    TableColumn("IP") { Text(Net.ipString($0.ip)).monospaced() }
                    TableColumn("MAC") { Text($0.mac).monospaced() }
                    TableColumn("Guess") { e in Text(device(mac: e.mac)?.guess.title ?? "") }
                    TableColumn("Interface") { Text($0.interface) }.width(70)
                }
                .contextMenu(forSelectionType: String.self) { _ in } primaryAction: { ids in
                    if let id = ids.first, let e = model.arpCache.first(where: { $0.id == id }) { open(e.mac) }
                }
                .frame(minHeight: 160)
            }
            .navigationTitle("ARP")
            .navigationDestination(item: $detail) { DeviceDetailView(deviceID: $0) }
        }
    }

    @State private var detail: String?
    private func open(_ mac: String) { detail = deviceID(mac: mac) }
}
#endif
