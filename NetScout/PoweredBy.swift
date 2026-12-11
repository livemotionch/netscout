import SwiftUI

/// "Powered by livematrix" badge linking to livematrix.io.
struct PoweredByView: View {
    var body: some View {
        Link(destination: URL(string: "https://livematrix.io")!) {
            HStack(spacing: 6) {
                Text("Powered by")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Image("LivematrixLockup")
                    .resizable()
                    .scaledToFit()
                    .frame(height: 15)
                    .accessibilityLabel("livematrix.io")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("livematrix.io")
    }
}

#Preview { PoweredByView().padding() }
