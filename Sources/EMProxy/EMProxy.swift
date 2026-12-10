// Jackson Coxson

import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Callback signature for custom logging.
/// Return true if the log was consumed by the caller, false to fall back to internal logging.
/// level: 0 = DEBUG, 1 = INFO, 2 = WARN, 3 = ERROR
public typealias EMProxyLogCallback = @convention(c) (Int32, UnsafePointer<CChar>?) -> Bool

/// Sets a custom logging callback function.
public func set_log_callback(_ cb: EMProxyLogCallback?) {
    EMProxyLog.shared.setCallback(cb)
}

/// Starts your emotional damage
/// # Arguments
/// * `bind_addr` - The UDP socket to listen to
/// # Returns
/// 0 on success, -1 if null address, -2 if UTF-8 error, -3 if invalid socket address, -4 if socket bind failed, -5 if crypto init failed
/// # Safety
/// Don't be stupid
public func start_emotional_damage(_ bind_addr: UnsafePointer<CChar>?) -> Int32 {
    EMProxyController.shared.start(bind_addr)
}

/// Stops further emotional damage
/// # Returns
/// 0 on success, -1 if no server running, -2 if failed to send stop signal, -3 if thread join failed
/// # Safety
/// Don't be stupid
public func stop_emotional_damage() -> Int32 {
    EMProxyController.shared.stop()
}

final class EMProxyLog: @unchecked Sendable {
    static let shared = EMProxyLog()

    private let lock = NSLock()
    private var callback: EMProxyLogCallback?

    func setCallback(_ cb: EMProxyLogCallback?) {
        lock.lock()
        callback = cb
        lock.unlock()
    }

    func log(_ level: Int32, _ message: String) {
        lock.lock()
        let cb = callback
        lock.unlock()

        if let cb, message.withCString({ cb(level, $0) }) {
            return
        }
        switch level {
        case 0: print("[DEBUG] \(message)")
        case 1: print("[INFO] \(message)")
        case 2: print("[WARN] \(message)")
        default: print("[ERROR] \(message)")
        }
    }
}

private func log(_ level: Int32, _ message: String) {
    EMProxyLog.shared.log(level, message)
}

private func errnoDescription(_ code: Int32) -> String {
    "\(String(cString: strerror(code))) (os error \(code))"
}

final class EMProxyController: @unchecked Sendable {
    static let shared = EMProxyController()

    private let lock = NSLock()
    private var server: EMProxyServer?

    func start(_ pointer: UnsafePointer<CChar>?) -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        if server != nil {
            log(1, "Proxy already exists, skipping")
            return 0
        }
        guard let pointer else { return -1 }
        let bytes = UnsafeBufferPointer(
            start: UnsafeRawPointer(pointer).assumingMemoryBound(to: UInt8.self),
            count: strlen(pointer)
        )
        guard let string = String(bytes: bytes, encoding: .utf8) else { return -2 }
        guard let address = Self.parseSocketAddressV4(string) else { return -3 }

        let keys: EMProxyKeys
        let responder: WireGuardResponder
        switch EMProxyKeys.load() {
        case .success(let loaded):
            keys = loaded
        case .failure(let error):
            log(3, "Failed to parse keys: \(error)")
            return -5
        }
        do {
            responder = try WireGuardResponder(keys: keys)
        } catch {
            log(3, "Failed to initialize crypto: \(error)")
            return -5
        }

        // Synchronously bind socket before returning to caller
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            log(3, "EMP socket bind error: \(errnoDescription(errno))")
            return -4
        }
        var addr = address
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let code = errno
            close(fd)
            log(3, "EMP socket bind error: \(errnoDescription(code))")
            return -4
        }

        let newServer = EMProxyServer(socket: fd, responder: responder)
        newServer.start()
        server = newServer
        return 0
    }

    func stop() -> Int32 {
        lock.lock()
        defer { lock.unlock() }

        guard let running = server else { return -1 }
        server = nil
        running.stopAndWait()
        return 0
    }

    static func parseSocketAddressV4(_ string: String) -> sockaddr_in? {
        guard let colon = string.lastIndex(of: ":") else { return nil }
        let host = String(string[..<colon])
        let portText = string[string.index(after: colon)...]
        guard !portText.isEmpty, portText.allSatisfy({ $0.isASCII && $0.isNumber }),
              let port = UInt16(portText) else {
            return nil
        }
        var ip = in_addr()
        guard inet_pton(AF_INET, host, &ip) == 1 else { return nil }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = ip
        return addr
    }
}

final class EMProxyServer: @unchecked Sendable {
    private let fd: Int32
    private let responder: WireGuardResponder
    private let lock = NSLock()
    private var stopRequested = false
    private let finished = DispatchSemaphore(value: 0)

    init(socket fd: Int32, responder: WireGuardResponder) {
        self.fd = fd
        self.responder = responder
    }

    func start() {
        let thread = Thread { [self] in
            run()
        }
        thread.name = "EMProxy"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    func stopAndWait() {
        lock.lock()
        stopRequested = true
        lock.unlock()
        finished.wait()
    }

    private var shouldStop: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopRequested
    }

    private func run() {
        defer {
            close(fd)
            finished.signal()
        }

        var buffer = [UInt8](repeating: 0, count: 4096)
        var ready = false

        while !shouldStop {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let polled = poll(&pfd, 1, 50)
            if polled == 0 { continue }
            if polled < 0 {
                let code = errno
                if code == EINTR { continue }
                log(3, "Error receiving: \(errnoDescription(code))")
                usleep(10_000)
                continue
            }

            var from = sockaddr_storage()
            var fromLength = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = buffer.withUnsafeMutableBytes { buf in
                withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, buf.baseAddress, buf.count, Int32(MSG_DONTWAIT), $0, &fromLength)
                    }
                }
            }
            if received < 0 {
                let code = errno
                if code == EAGAIN || code == EWOULDBLOCK || code == EINTR { continue }
                log(3, "Error receiving: \(errnoDescription(code))")
                usleep(10_000)
                continue
            }

            switch responder.decapsulate(Array(buffer[0..<received])) {
            case .done:
                if !ready {
                    ready = true
                    log(1, "Ready!!")
                }
            case .error(let reason):
                log(2, "Decapsulation error: \(reason)")
            case .writeToNetwork(let reply):
                send(reply, to: &from, length: fromLength)
            case .writeToTunnelV4(var packet, let session):
                // Swap bytes 12-15 with 16-19
                for i in 12..<16 { packet.swapAt(i, i + 4) }
                if let reply = responder.encapsulate(packet, session: session) {
                    send(reply, to: &from, length: fromLength)
                } else {
                    log(2, "Unexpected result")
                }
            case .writeToTunnelV6:
                log(2, "IPv6 packet ignored")
            }
        }
        log(1, "EMP instructed to die")
    }

    private func send(_ bytes: [UInt8], to address: inout sockaddr_storage, length: socklen_t) {
        let sent = bytes.withUnsafeBytes { buf in
            withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, buf.baseAddress, buf.count, 0, $0, length)
                }
            }
        }
        if sent < 0 {
            log(3, "Error sending UDP packet: \(errnoDescription(errno))")
        }
    }
}
