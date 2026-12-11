# App Store Connect – NetScout 0.1.0

## App information
- **Name:** NetScout
- **Subtitle (30):** Find devices on your network
- **Primary category:** Utilities · **Secondary:** Developer Tools
- **Content rights:** No third-party content
- **Age rating:** answer "None" to everything → 4+

## Pricing & privacy
- **Price:** Free
- **Privacy policy URL:** https://github.com/livemotionch/netscout/blob/main/PRIVACY.md
- **App Privacy:** "Data Not Collected"

## Version 0.1.0
- **Support URL:** https://github.com/livemotionch/netscout/issues
- **Marketing URL:** https://github.com/livemotionch/netscout
- **Copyright:** 2026 livemotion gmbh
- **Promotional text (170):**
  See what's on your network: Bonjour devices, open ports, host names and a best guess of what each device is.

- **Keywords (100):**
  network,scanner,lan,wifi,ip,port scan,bonjour,mdns,devices,ssh,dns,netbios,mac,vendor,discovery

- **Description:**
  NetScout shows the devices on your network in one list, with a detail page for each device.

  DISCOVER
  • Bonjour / mDNS: printers, AirPlay and Apple devices, Chromecasts, speakers, smart home hubs, NAS and more
  • Port scan of your current network or any range you enter (CIDR, ranges or lists), including routed networks
  • Ports 22, 80 and 443 by default, or any ports you choose

  IDENTIFY
  • Device type guessed from the MAC vendor, Bonjour model, host name and open ports, with an explanation of why
  • Host names via reverse DNS, a DNS server of your choice, unicast mDNS, NetBIOS, TLS certificates and web page titles, so names show up even on other subnets
  • Results from all sources merged into one entry per device

  PRIVATE
  • No account, no tracking, no data leaves your device except the scans you start

  NetScout is open source (MIT): github.com/livemotionch/netscout

## What's new
First release.

## App Review information
- **Sign-in required:** No
- **Notes:**
  NetScout is a local network discovery tool. On first launch iOS asks for Local Network permission; please allow it.
  The Devices tab lists devices that advertise themselves via Bonjour. The Port Scan tab scans the selected network
  (default: the Wi-Fi subnet) for ports 22/80/443 by making ordinary TCP connections, and looks up host names.
  Tap any device for details. The app has no account, no server and collects no data.
  On a network with few devices the list may be short; running a port scan shows more.

## Export compliance
ITSAppUsesNonExemptEncryption = NO is set in the build (TLS only via system APIs; no proprietary encryption).

## Screenshots
- iPhone 6.3" (medium, Dynamic Island): AppStore/screenshots/iphone63/*.png (1206×2622)
- iPhone 6.9": AppStore/screenshots/iphone69/*.png (1320×2868)
- iPad 13": AppStore/screenshots/ipad13/*.png (2064×2752)
Generated with the `-demo` launch argument (debug builds only) using a made-up network.
