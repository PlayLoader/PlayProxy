import Foundation
import SwiftUI
import Network
import EMProxy

struct ContentView: View {
    @State private var wireGuardOK: Bool?
    @State private var emproxyOK: Bool?

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            StatusRow(ok: wireGuardOK, okText: "WireGuard (SideStore) is working", badText: "WireGuard isn't on")
            StatusRow(ok: emproxyOK, okText: "emproxy is working", badText: "emproxy is not working / isn't on")
        }
        .padding()
        .task {
            var code = start_emotional_damage("127.0.0.1:51820")
            var failingSince: Date?
            while !Task.isCancelled {
                if code != 0 {
                    code = start_emotional_damage("127.0.0.1:51820")
                }
                wireGuardOK = Self.wireGuardConnected()
                if await Self.lockdowndReachable() {
                    failingSince = nil
                    emproxyOK = true
                } else {
                    let since = failingSince ?? Date()
                    failingSince = since
                    emproxyOK = Date().timeIntervalSince(since) >= 30 ? false : nil
                }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    static func wireGuardConnected() -> Bool {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return false }
        defer { freeifaddrs(list) }
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            guard let addr = entry.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET),
                  String(cString: entry.ifa_name).hasPrefix("utun") else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = host.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
            if ip.hasPrefix("10.7.0.") { return true }
        }
        return false
    }

    static func lockdowndReachable() async -> Bool {
        await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "lockdownd")
            let connection = NWConnection(host: "10.7.0.1", port: 62078, using: .tcp)
            var finished = false

            func finish(_ ok: Bool) {
                guard !finished else { return }
                finished = true
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: ok)
            }

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    finish(true)
                case .failed(let error), .waiting(let error):
                    if case NWError.posix(let code) = error, code == .ECONNREFUSED {
                        finish(true)
                    } else {
                        finish(false)
                    }
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 1.5) { finish(false) }
        }
    }
}

struct StatusRow: View {
    let ok: Bool?
    let okText: String
    let badText: String

    var body: some View {
        HStack(spacing: 10) {
            switch ok {
            case .some(true):
                Image(systemName: "checkmark.circle.fill").foregroundColor(.green)
                Text(okText)
            case .some(false):
                Image(systemName: "xmark.circle.fill").foregroundColor(.red)
                Text(badText)
            case .none:
                ProgressView()
                Text("Checking…").foregroundColor(.secondary)
            }
        }
        .font(.title3)
    }
}
