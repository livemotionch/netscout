import SwiftUI

@main
struct NetScoutApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                #if os(macOS)
                .frame(minWidth: 720, minHeight: 480)
                #endif
        }
    }
}

struct ContentView: View {
    @StateObject private var model = AppModel()

    var body: some View {
        TabView {
            DevicesView()
                .tabItem { Label("Devices", systemImage: "list.bullet.rectangle") }
            PortScanView()
                .tabItem { Label("Port Scan", systemImage: "network") }
            #if os(macOS)
            ARPView()
                .tabItem { Label("ARP", systemImage: "point.3.connected.trianglepath.dotted") }
            #endif
        }
        .environmentObject(model)
        .environmentObject(model.scanner)
        #if os(macOS)
        .environmentObject(model.sniffer)
        #endif
        .onAppear { model.start() }
    }
}
