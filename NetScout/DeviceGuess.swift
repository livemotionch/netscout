import Foundation

enum DeviceKind: String {
    case router = "Router / Gateway", network = "Network Equipment", computer = "Computer", laptop = "Laptop",
         phone = "Phone", tablet = "Tablet", watch = "Watch", tv = "TV / Media Player", speaker = "Speaker",
         printer = "Printer / Scanner", camera = "IP Camera", smartHome = "Smart Home", nas = "NAS / File Server",
         console = "Game Console", server = "Server / Linux", vm = "Virtual Machine", sbc = "Single-Board Computer",
         audio = "Pro Audio (Dante)", video = "Video Device", avControl = "AV Control", appliance = "Appliance",
         apple = "Apple Device", unknown = "Unknown"

    var symbol: String {
        switch self {
        case .router: "wifi.router"
        case .network: "network"
        case .computer: "desktopcomputer"
        case .laptop: "laptopcomputer"
        case .phone: "iphone"
        case .tablet: "ipad"
        case .watch: "applewatch"
        case .tv: "tv"
        case .speaker: "hifispeaker"
        case .printer: "printer"
        case .camera: "web.camera"
        case .smartHome: "lightbulb"
        case .nas: "externaldrive.connected.to.line.below"
        case .console: "gamecontroller"
        case .server: "server.rack"
        case .vm: "shippingbox"
        case .sbc: "cpu"
        case .audio: "waveform"
        case .video: "video"
        case .avControl: "slider.horizontal.3"
        case .appliance: "washer"
        case .apple: "apple.logo"
        case .unknown: "questionmark.circle"
        }
    }
}

struct DeviceGuess {
    var kind: DeviceKind = .unknown
    var vendor: String?
    var model: String?
    var randomizedMAC = false
    var reasons: [String] = []

    /// e.g. "Printer / Scanner · Seiko Epson"
    var title: String {
        var parts: [String] = []
        if let model { parts.append(model) } else { parts.append(kind.rawValue) }
        if let vendor, !(model?.localizedCaseInsensitiveContains(vendor) ?? false) { parts.append(vendor) }
        else if randomizedMAC { parts.append("private MAC") }
        return parts.joined(separator: " · ")
    }
}

struct GuessInput {
    var mac: String?
    var names: [String] = []              // hostnames, Bonjour instance names
    var serviceTypes: Set<String> = []    // "_ipp._tcp"
    var txt: [[String: String]] = []
    var openPorts: Set<UInt16> = []
}

enum DeviceGuesser {
    // MARK: OUI database (Wireshark manuf, bundled as oui.tsv: HEXPREFIX \t Vendor)

    private static let oui: [String: String] = {
        guard let url = Bundle.main.url(forResource: "oui", withExtension: "tsv"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return [:] }
        var d: [String: String] = [:]
        d.reserveCapacity(60_000)
        text.enumerateLines { line, _ in
            guard let tab = line.firstIndex(of: "\t") else { return }
            d[String(line[..<tab])] = String(line[line.index(after: tab)...])
        }
        return d
    }()

    private static let aliases = [
        "AVM Audiovisuelles Marketing und Computersysteme": "AVM (FRITZ!)",
        "Raspberry Pi Foundation": "Raspberry Pi", "Raspberry Pi Trading": "Raspberry Pi",
        "Hon Hai Precision Ind": "Foxconn", "Intel Corporate": "Intel", "ASUSTek COMPUTER": "ASUS",
        "Samsung Electronics": "Samsung", "Sonos": "Sonos", "Seiko Epson": "Epson",
    ]

    static func vendor(forMAC mac: String) -> String? {
        let hex = mac.split(separator: ":").map { $0.count == 1 ? "0" + $0 : String($0) }.joined().uppercased()
        guard hex.count == 12 else { return nil }
        for len in [9, 7, 6] {   // MA-S (/36), MA-M (/28), MA-L (/24)
            if let v = oui[String(hex.prefix(len))], v != "Private" { return v }
        }
        return nil
    }

    /// Locally administered bit set → usually a randomized "Private Wi‑Fi Address" (phones, laptops).
    static func isRandomized(_ mac: String) -> Bool {
        guard let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }

    // MARK: Guessing

    static func guess(_ input: GuessInput) -> DeviceGuess {
        var g = DeviceGuess()
        var score: [DeviceKind: Int] = [:]
        func add(_ k: DeviceKind, _ w: Int, _ why: String) {
            guard !g.reasons.contains(why) else { return }   // same clue from two sources counts once
            score[k, default: 0] += w
            g.reasons.append(why)
        }

        if let mac = input.mac {
            if isRandomized(mac) {
                g.randomizedMAC = true
                add(.phone, 1, "Randomized MAC (private Wi‑Fi address) – typical for phones/tablets/laptops")
            } else if let v = vendor(forMAC: mac) {
                g.vendor = aliases[v] ?? v
                vendorRules(v, add)
            }
        }

        // Model strings from TXT records (_device-info, _airplay, _raop, _googlecast, printers)
        for txt in input.txt {
            if let m = txt["model"] ?? txt["am"] ?? txt["md"] ?? txt["ty"] ?? txt["product"]?.trimmingCharacters(in: CharacterSet(charactersIn: "()")) ?? txt["usb_MDL"] {
                if let (kind, nice) = modelRules(m) {
                    add(kind, 10, "Model “\(m)”")
                    if g.model == nil { g.model = nice }
                } else if g.model == nil, m.count > 2 {
                    g.model = m
                }
            }
            if g.vendor == nil, let mfg = txt["usb_MFG"] ?? txt["manufacturer"] { g.vendor = mfg }
        }

        serviceRules(input.serviceTypes, add)
        for n in input.names { nameRules(n.lowercased(), add) }
        portRules(input.openPorts, add)

        if let best = score.max(by: { $0.value < $1.value }), best.value > 0 { g.kind = best.key }
        return g
    }

    private typealias Add = (DeviceKind, Int, String) -> Void

    private static func vendorRules(_ vendor: String, _ add: Add) {
        let v = vendor.lowercased()
        let rules: [([String], DeviceKind, Int)] = [
            (["avm audiovisuelles", "ubiquiti", "tp-link", "netgear", "mikrotik", "routerboard", "zyxel", "draytek", "sagemcom", "arcadyan", "technicolor", "compal broadband", "eero", "linksys", "fortinet", "sophos", "lancom", "peplink", "gl technologies"], .router, 4),
            (["miele", "bsh hausger", "dreame", "roborock", "ecovacs", "irobot", "vorwerk", "electrolux", "v-zug", "liebherr", "whirlpool"], .appliance, 4),
            (["zlan", "moxa", "lantronix", "digi international", "wiznet"], .network, 3),
            (["cisco", "juniper", "aruba", "hewlett packard enterprise", "extreme networks", "ruckus", "netgear", "d-link", "edgecore", "allied telesis", "meraki"], .network, 3),
            (["seiko epson", "brother", "canon", "lexmark", "kyocera", "ricoh", "xerox", "konica minolta", "sharp", "oki electric", "zebra"], .printer, 4),
            (["sonos", "bose", "denon", "bang & olufsen", "harman", "bluesound", "libratone", "devialet"], .speaker, 4),
            (["raspberry pi"], .sbc, 5),
            (["espressif", "tuya", "allterco", "shelly", "signify", "philips lighting", "nanoleaf", "ecobee", "lifx", "eq-3", "tado", "netatmo", "ikea of sweden", "silicon labs", "wiz connected", "belkin", "meross", "aqara", "lumi united", "ring", "nest labs"], .smartHome, 4),
            (["synology", "qnap", "western digital", "buffalo", "asustor", "terramaster"], .nas, 5),
            (["hikvision", "dahua", "axis communications", "reolink", "amcrest", "hanwha", "vivotek", "mobotix", "uniview", "wyze"], .camera, 5),
            (["sony interactive", "nintendo", "valve"], .console, 5),
            (["roku", "nvidia", "tivo"], .tv, 3),
            (["vmware", "parallels", "xensource", "qemu", "microsoft corporation hyper"], .vm, 6),
            (["audinate", "focusrite", "yamaha", "shure", "allen & heath", "riedel"], .audio, 4),
            (["blackmagic", "aja video", "newtek", "birddog", "panasonic connect", "magewell", "atem"], .video, 4),
            (["crestron", "extron", "amx", "q-sys", "qsc", "biamp", "barco"], .avControl, 4),
            (["intel", "realtek", "liteon", "lite-on", "azurewave", "dell", "lenovo", "hon hai", "foxconn", "micro-star", "gigabyte", "asustek", "asus", "framework", "super micro"], .computer, 2),
            (["oneplus", "xiaomi", "oppo", "vivo mobile", "motorola mobility", "huawei device", "honor device", "fairphone", "nothing technology"], .phone, 3),
        ]
        for (keys, kind, w) in rules where keys.contains(where: { v.contains($0) }) {
            add(kind, w, "MAC vendor: \(vendor)")
            return
        }
        if v.contains("apple") { add(.apple, 1, "MAC vendor: Apple") }
        if v.contains("amazon") { add(.speaker, 2, "MAC vendor: Amazon (Echo / Fire TV / Kindle)") }
        if v.contains("google") { add(.speaker, 1, "MAC vendor: Google (Nest / Chromecast / Pixel)") }
        if v.contains("samsung") || v.contains("lg electronics") { add(.tv, 1, "MAC vendor: \(vendor) (TV or phone)") }
    }

    /// Returns a kind and a friendly name for a model identifier.
    private static func modelRules(_ model: String) -> (DeviceKind, String)? {
        let m = model.lowercased()
        let appleIDs: [(String, DeviceKind, String)] = [
            ("macbook", .laptop, "MacBook"), ("imac", .computer, "iMac"), ("macmini", .computer, "Mac mini"),
            ("macpro", .computer, "Mac Pro"), ("mac1", .computer, "Mac"), ("iphone", .phone, "iPhone"),
            ("ipad", .tablet, "iPad"), ("appletv", .tv, "Apple TV"), ("audioaccessory", .speaker, "HomePod"),
            ("airport", .router, "AirPort"), ("watch", .watch, "Apple Watch"),
        ]
        for (key, kind, name) in appleIDs where m.hasPrefix(key) { return (kind, "\(name) (\(model))") }
        let generic: [([String], DeviceKind)] = [
            (["chromecast", "google tv", "shield", "fire tv", "roku", "bravia", "tv"], .tv),
            (["nest mini", "nest audio", "home mini", "google home", "nest hub", "sonos", "echo", "homepod", "speaker"], .speaker),
            (["laserjet", "officejet", "deskjet", "envy", "epson", "brother", "pixma", "imageclass", "printer", "mfc-", "ecotank"], .printer),
            (["diskstation", "rackstation", "ds2", "ds9", "ts-", "nas"], .nas),
            (["playstation", "xbox"], .console),
            (["raspberry"], .sbc),
        ]
        for (keys, kind) in generic where keys.contains(where: { m.contains($0) }) { return (kind, model) }
        return nil
    }

    private static func serviceRules(_ types: Set<String>, _ add: Add) {
        let t = Set(types.map { $0.trimmingCharacters(in: CharacterSet(charactersIn: ".")).replacingOccurrences(of: ".local", with: "") })
        func has(_ s: String...) -> Bool { s.contains { t.contains($0) } }
        if has("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp") { add(.printer, 8, "Advertises printing (IPP/LPD)") }
        if has("_uscan._tcp", "_scanner._tcp") { add(.printer, 3, "Advertises scanning") }
        if has("_googlecast._tcp") { add(.tv, 6, "Google Cast receiver") }
        if has("_airplay._tcp") && !has("_companion-link._tcp") { add(.tv, 4, "AirPlay receiver") }
        if has("_raop._tcp") && !has("_airplay._tcp") { add(.speaker, 4, "AirPlay audio receiver") }
        if has("_sonos._tcp") { add(.speaker, 4, "Sonos speaker") }
        if has("_spotify-connect._tcp") { add(.speaker, 1, "Spotify Connect (speaker, or a computer running Spotify)") }
        if has("_hap._tcp", "_hap._udp", "_matter._tcp", "_hue._tcp", "_esphomelib._tcp", "_meshcop._udp") { add(.smartHome, 6, "HomeKit / Matter / smart-home service") }
        if has("_home-assistant._tcp") { add(.server, 5, "Home Assistant") }
        if has("_companion-link._tcp") { add(.phone, 2, "Apple Continuity (iPhone/iPad/Mac)") }
        if has("_rfb._tcp", "_workstation._tcp") { add(.computer, 4, "Screen sharing / workstation") }
        if has("_smb._tcp", "_afpovertcp._tcp", "_nfs._tcp") { add(.nas, 2, "File sharing") ; add(.computer, 1, "File sharing") }
        if has("_ssh._tcp", "_sftp-ssh._tcp") { add(.server, 2, "SSH service") }
        if has("_netaudio-arc._udp", "_netaudio-cmc._udp", "_netaudio-chan._udp") { add(.audio, 8, "Dante audio") }
        if has("_ndi._tcp") { add(.video, 6, "NDI video source") }
        if has("_octoprint._tcp") { add(.sbc, 4, "OctoPrint (3D printer)") }
    }

    private static func nameRules(_ full: String, _ add: Add) {
        // Only look at the first label: "alices-mbp.fritz.box" → "alices-mbp"
        let n = full.hasSuffix(".") ? String(full.dropLast()) : full
        let label = n.split(separator: ".").first.map(String.init) ?? n
        let tokens = label.split(whereSeparator: { !$0.isLetter }).map(String.init)
        if tokens.contains(where: { $0 == "mbp" || $0 == "mba" || $0.hasSuffix("mbp") || $0.hasSuffix("mba") }) {
            add(.laptop, 6, "Name “\(label)” (MacBook)"); return
        }
        if tokens.contains(where: { $0.hasSuffix("mac") && $0 != "imac" }) { add(.computer, 6, "Name “\(label)” (Mac)"); return }
        if label.hasSuffix("phone") && !label.contains("headphone") { add(.phone, 6, "Name “\(label)”"); return }
        let n2 = label
        let rules: [([String], DeviceKind)] = [
            (["iphone"], .phone), (["ipad"], .tablet), (["macbook"], .laptop),
            (["imac", "mac-mini", "macmini", "mac-studio", "mac-pro"], .computer),
            (["android", "galaxy", "pixel", "oneplus", "redmi", "huawei"], .phone),
            (["playstation", "ps4", "ps5", "xbox", "nintendo"], .console),
            (["switch", "usw-", "edgeswitch", "uap-", "access-point", "accesspoint"], .network),
            (["fritz", "router", "gateway", "speedport", "unifi", "openwrt", "pfsense", "opnsense", "edgerouter", "rt-ax", "rt-ac", "gt-ax", "zenwifi", "archer", "deco", "nighthawk", "orbi", "ubnt", "udm", "mikrotik"], .router),
            (["printer", "epson", "laserjet", "officejet", "brother", "canon", "kyocera"], .printer),
            (["sonos", "homepod", "echo", "nest-mini", "speaker"], .speaker),
            (["chromecast", "appletv", "apple-tv", "-tv", "tv-", "bravia", "roku", "firetv", "shield"], .tv),
            (["raspberrypi", "raspberry"], .sbc),
            (["nas", "synology", "diskstation", "qnap", "truenas", "unraid"], .nas),
            (["camera", "ipcam", "-cam", "doorbell"], .camera),
            (["desktop-", "laptop-", "-pc", "workstation"], .computer),
            (["shelly", "tasmota", "esphome", "esp-", "hue", "tradfri"], .smartHome),
            (["watch"], .watch),
            (["atem", "hyperdeck", "videohub", "teranex", "ultimatte", "blackmagic", "birddog", "ndi", "tricaster", "kiloview", "decklink", "encode", "decoder", "magewell", "teradek", "haivision", "open broadcast", "obe c-", "vmix", "streamdeck", "panasonic aw-", "ptz"], .video),
            (["ipmi", "idrac", "ilo ", "bmc", "proxmox", "esxi", "vcenter"], .server),
            (["vacuum", "roborock", "miele", "dishwasher", "washer", "dryer", "oven", "fridge"], .appliance),
        ]
        for (keys, kind) in rules where keys.contains(where: { n2.contains($0) }) {
            add(kind, 7, "Name “\(label)”")
            return
        }
    }

    private static func portRules(_ p: Set<UInt16>, _ add: Add) {
        if p.contains(62078) { add(.phone, 8, "Port 62078 (iOS lockdown) → iPhone/iPad") }
        if p.contains(631) || (p.contains(9100) && p.contains(515)) { add(.printer, 5, "Printer ports open (IPP / LPD / raw)") }
        else if p.contains(515) { add(.printer, 2, "LPD (515) open – printer or router print server") }
        else if p.contains(9100) { add(.printer, 1, "Port 9100 open – raw printing, or Prometheus node_exporter") ; add(.server, 1, "Port 9100 open – Prometheus node_exporter?") }
        if p.contains(554) { add(.camera, 5, "RTSP (554) open") }
        if p.contains(8009) { add(.tv, 5, "Cast port 8009 open") }
        if p.contains(3389) { add(.computer, 5, "RDP (3389) → Windows PC") }
        if p.contains(53) { add(.router, 2, "DNS (53) open") }
        if p.contains(5000) && p.contains(5001) { add(.nas, 3, "Ports 5000/5001 (Synology DSM?)") }
        if p.contains(1400) { add(.speaker, 5, "Port 1400 (Sonos)") }
        if p.contains(22) && !p.contains(62078) { add(.server, 1, "SSH (22) open") }
        if p.contains(445) { add(.computer, 1, "SMB (445) open") }
        if p.contains(7000) { add(.tv, 1, "AirPlay port 7000 open") }
    }

    /// Extra ports that help identify devices.
    static let fingerprintPorts: [UInt16] = [53, 445, 515, 554, 631, 1400, 3389, 5000, 5001, 7000, 8009, 9100, 62078]
}
