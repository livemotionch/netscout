import SwiftUI

/// App info, links, licences and the livematrix credit.
struct AboutView: View {
    @Environment(\.dismiss) private var dismiss

    private var version: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let b = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return "Version \(v) (\(b))"
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(spacing: 10) {
                        Image("AboutIcon")
                            .resizable().scaledToFit()
                            .frame(width: 96, height: 96)
                            .clipShape(RoundedRectangle(cornerRadius: 22, style: .continuous))
                            .shadow(color: .black.opacity(0.15), radius: 6, y: 3)
                        Text("NetScout").font(.title.bold())
                        Text(version).font(.subheadline).foregroundStyle(.secondary)
                        Text("Find and identify the devices on your network with Bonjour, port scans and name lookups.")
                            .font(.callout).multilineTextAlignment(.center).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                Section {
                    Link(destination: URL(string: "https://livematrix.io")!) {
                        VStack(spacing: 8) {
                            Text("Powered by").font(.caption).foregroundStyle(.secondary)
                            Image("LivematrixLockup")
                                .resizable().scaledToFit()
                                .frame(height: 28)
                                .accessibilityLabel("livematrix")
                            Text("livematrix.io").font(.caption).foregroundStyle(Color.accentColor)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    }
                    .buttonStyle(.plain)
                }

                Section("Links") {
                    link("Source code on GitHub", "chevron.left.forwardslash.chevron.right", "https://github.com/livemotionch/netscout")
                    link("Report a problem", "exclamationmark.bubble", "https://github.com/livemotionch/netscout/issues")
                    link("Privacy policy", "hand.raised", "https://github.com/livemotionch/netscout/blob/main/PRIVACY.md")
                }

                Section {
                    LabeledContent("License", value: "MIT")
                    LabeledContent("Copyright", value: "© 2026 livemotion gmbh")
                } header: {
                    Text("Legal")
                } footer: {
                    Text("NetScout collects no data. MAC vendor names come from the IEEE Registration Authority public listings. livematrix and its logo are trademarks of their owner.")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("About")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
        #if os(macOS)
        .frame(minWidth: 420, minHeight: 560)
        #endif
    }

    private func link(_ title: String, _ symbol: String, _ url: String) -> some View {
        Link(destination: URL(string: url)!) {
            Label(title, systemImage: symbol)
        }
    }
}

#Preview { AboutView() }
