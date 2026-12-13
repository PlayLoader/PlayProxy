// Original implementation by Jackson Coxson (em_proxy, https://github.com/jkcoxson/em_proxy)
// Ported to Swift and modified by the PlayLoader Team (c) 2026
// SPDX-License-Identifier: AGPL-3.0

import Foundation
import Network

public actor PlayProxy {
    public static let shared = PlayProxy(bindPort: 51820)

    private let bindPort: UInt16
    private let listenerQueue = DispatchQueue(label: "com.playproxy.listener")
    private var listener: NWListener?
    private var responder: WireGuardResponder?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var startContinuation: CheckedContinuation<Void, Error>?
    private var isStarting = false
    private var generation = 0

    public init(bindPort: UInt16 = 51820) {
        self.bindPort = bindPort
    }

    public func startLoopback() async throws {
        guard !isStarting else { throw PlayProxyError.listenerAlreadyStarting }
        guard listener == nil else { return }
        guard let port = NWEndpoint.Port(rawValue: bindPort) else {
            throw PlayProxyError.invalidBindPort(bindPort)
        }

        isStarting = true
        let startGeneration = generation
        defer {
            if generation == startGeneration {
                isStarting = false
            }
        }

        let responder: WireGuardResponder
        do {
            responder = try WireGuardResponder()
        } catch {
            let reason = String(describing: error)
            await PlayProxyLogger.shared.log(.error, "Failed to initialize WireGuard responder: \(reason)")
            throw PlayProxyError.responderInitializationFailed(reason)
        }
        guard generation == startGeneration else { throw CancellationError() }

        let parameters = NWParameters.udp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: port)

        let listener: NWListener
        do {
            listener = try NWListener(using: parameters)
        } catch {
            let reason = String(describing: error)
            await PlayProxyLogger.shared.log(.error, "Failed to create UDP listener: \(reason)")
            throw PlayProxyError.listenerFailed(reason)
        }

        self.responder = responder
        self.listener = listener
        listener.newConnectionHandler = { [weak self] connection in
            Task { await self?.accept(connection) }
        }

        let listenerID = ObjectIdentifier(listener)
        do {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                startContinuation = continuation
                listener.stateUpdateHandler = { [weak self] state in
                    Task { await self?.listenerStateChanged(state, listenerID: listenerID) }
                }
                listener.start(queue: listenerQueue)
            }
        } catch {
            if generation == startGeneration {
                self.listener = nil
                self.responder = nil
            }
            listener.cancel()
            if error is CancellationError {
                throw error
            }
            throw PlayProxyError.listenerFailed(String(describing: error))
        }
        guard generation == startGeneration else { throw CancellationError() }
    }

    public func stopLoopback() {
        generation += 1
        isStarting = false

        if let startContinuation {
            self.startContinuation = nil
            startContinuation.resume(throwing: CancellationError())
        }
        if let listener {
            listener.stateUpdateHandler = nil
            listener.newConnectionHandler = nil
            listener.cancel()
        }
        listener = nil
        responder = nil

        cancelConnections()
    }

    private func listenerStateChanged(_ state: NWListener.State, listenerID: ObjectIdentifier) async {
        guard let listener, ObjectIdentifier(listener) == listenerID else { return }

        switch state {
        case .ready:
            guard let startContinuation else { return }
            self.startContinuation = nil
            startContinuation.resume()
        case .failed(let error):
            if let startContinuation {
                self.startContinuation = nil
                listener.stateUpdateHandler = nil
                listener.newConnectionHandler = nil
                listener.cancel()
                self.listener = nil
                responder = nil
                startContinuation.resume(throwing: error)
                await PlayProxyLogger.shared.log(
                    .error,
                    "UDP listener failed during startup: \(error.localizedDescription)"
                )
            } else {
                await listenerDidFail(error.localizedDescription, listenerID: listenerID)
            }
        case .cancelled:
            guard let startContinuation else { return }
            self.startContinuation = nil
            startContinuation.resume(throwing: CancellationError())
        default:
            break
        }
    }

    private func cancelConnections() {
        let activeConnections = connections.values
        connections.removeAll()
        for connection in activeConnections {
            connection.cancel()
        }
    }

    private func accept(_ connection: NWConnection) {
        let id = ObjectIdentifier(connection)
        connections[id] = connection
        connection.start(queue: listenerQueue)
        receiveMessage(from: connection, id: id)
    }

    nonisolated private func receiveMessage(from connection: NWConnection, id: ObjectIdentifier) {
        connection.receiveMessage { [weak self] data, _, _, error in
            let errorMessage = error?.localizedDescription
            
            if error == nil {
                self?.receiveMessage(from: connection, id: id)
            }
            Task {
                await self?.handleMessage(data, error: errorMessage, from: connection, id: id)
            }
        }
    }

    private func handleMessage(
        _ data: Data?,
        error: String?,
        from connection: NWConnection,
        id: ObjectIdentifier
    ) async {
        guard connections[id] != nil else { return }

        if let error {
            await PlayProxyLogger.shared.log(.error, "UDP receive failed: \(error)")
            close(connection, id: id)
            return
        }

        if let data, !data.isEmpty, let responder {
            switch responder.decapsulate(Array(data)) {
            case .done:
                break
            case .error(let reason):
                await PlayProxyLogger.shared.log(.warn, "Packet rejected: \(reason)")
            case .writeToNetwork(let reply):
                send(reply, over: connection, id: id)
            case .writeToTunnelV4(var packet, let session):
                for index in 12..<16 {
                    packet.swapAt(index, index + 4)
                }
                if let reply = responder.encapsulate(packet, session: session) {
                    send(reply, over: connection, id: id)
                } else {
                    await PlayProxyLogger.shared.log(.error, "Failed to encapsulate IPv4 reply")
                }
            case .writeToTunnelV6:
                await PlayProxyLogger.shared.log(.debug, "Ignored an IPv6 packet")
            }
        }
    }

    private func send(_ bytes: [UInt8], over connection: NWConnection, id: ObjectIdentifier) {
        connection.send(content: Data(bytes), completion: .contentProcessed { [weak self] error in
            guard let error else { return }
            let message = error.localizedDescription
            Task { await self?.connectionDidFail(message, id: id) }
        })
    }

    private func close(_ connection: NWConnection, id: ObjectIdentifier) {
        guard connections.removeValue(forKey: id) != nil else { return }
        connection.cancel()
    }

    private func connectionDidFail(_ message: String, id: ObjectIdentifier) async {
        guard let connection = connections[id] else { return }
        await PlayProxyLogger.shared.log(.error, "UDP send failed: \(message)")
        close(connection, id: id)
    }

    private func listenerDidFail(_ message: String, listenerID: ObjectIdentifier) async {
        guard let listener, ObjectIdentifier(listener) == listenerID else { return }
        generation += 1
        isStarting = false
        listener.stateUpdateHandler = nil
        listener.newConnectionHandler = nil
        listener.cancel()
        self.listener = nil
        responder = nil
        cancelConnections()
        await PlayProxyLogger.shared.log(.error, "UDP listener failed: \(message)")
    }
}

public enum PlayProxyError: LocalizedError, Sendable {
    case invalidBindPort(UInt16)
    case listenerAlreadyStarting
    case listenerFailed(String)
    case responderInitializationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidBindPort(let port):
            "Invalid UDP bind port: \(port)"
        case .listenerAlreadyStarting:
            "The UDP listener is already starting"
        case .listenerFailed(let reason):
            "UDP listener failed: \(reason)"
        case .responderInitializationFailed(let reason):
            "Failed to initialize the WireGuard responder: \(reason)"
        }
    }
}