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
    @State private var tab = 0

    var body: some View {
        TabView(selection: $tab) {
            DevicesView()
                .tabItem { Label("Devices", systemImage: "list.bullet.rectangle") }
                .tag(0)
            PortScanView()
                .tabItem { Label("Port Scan", systemImage: "network") }
                .tag(1)
            #if os(macOS)
            ARPView()
                .tabItem { Label("ARP", systemImage: "point.3.connected.trianglepath.dotted") }
                .tag(2)
            #endif
        }
        .environmentObject(model)
        .environmentObject(model.scanner)
        #if os(macOS)
        .environmentObject(model.sniffer)
        #endif
        .onAppear {
            #if DEBUG
            if let t = DemoData.arg("-demoTab").flatMap(Int.init) { tab = t }
            #endif
            model.start()
        }
    }
}
