<p align="center"><img src="Design/icon-1024.png" width="128" alt="NetScout icon"></p>

# NetScout

A small SwiftUI app for **macOS and iOS** that finds devices on your network and guesses what they are.

## Features

- **One list of devices.** Bonjour/mDNS, the ARP cache, live ARP traffic and port-scan results are merged into one entry per device (matched by MAC, IP or hostname), with a detail page for each.
- **Bonjour / mDNS discovery.** All advertised service types on macOS, a curated list on iOS, with TXT records.
- **Port scan.** Any interface's subnet by default, or a custom target (`192.168.1.0/24`, `10.0.0.1-50`, lists). Ports 22/80/443, custom ports, plus optional identification ports. Hosts that refuse the connection are reported as alive.
- **Device guessing.** MAC vendor (bundled OUI database), randomized-MAC detection, Bonjour model strings (`MacBookPro18,3`, `AppleTV6,2`, …), service types, hostnames and open ports. Each guess lists the clues behind it.
- **Hostnames, also on routed networks** (e.g. over VPN):
  - reverse DNS (system resolver, or a DNS server you specify)
  - unicast mDNS (asks the host on UDP 5353)
  - NetBIOS (Windows/Samba, also gives their MAC)
  - TLS certificate name (port 443)
  - web page title (port 80)
- **ARP (macOS only).** The kernel ARP cache, plus live ARP sniffing via BPF.

## Building

Open `NetScout.xcodeproj` in Xcode 26 (or later), pick the *NetScout* scheme and run on *My Mac* or an iOS device/simulator.
To run on a device or upload to TestFlight, set your own team under *Signing & Capabilities*.

The macOS build is **not sandboxed**, because live ARP sniffing reads `/dev/bpf*`. That needs BPF access, e.g. Wireshark's *ChmodBPF* or `sudo chmod o+r /dev/bpf*` (reset on reboot). Without it, everything else still works.

On iOS, Bonjour can only browse the service types listed under `NSBonjourServices` in `Config/Info.plist`, and MAC addresses are not available to apps.

## Credits

- MAC vendor data: generated from Wireshark's [`manuf`](https://www.wireshark.org/download/automated/data/manuf) file (based on the IEEE OUI registry).

Powered by [livematrix.io](https://livematrix.io).
