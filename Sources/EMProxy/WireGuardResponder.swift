import Foundation
import CryptoKit

struct EMProxyKeys {
    static let serverPrivateKeyBase64 = "UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA="
    static let clientPublicKeyBase64 = "ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM="

    let serverPrivate: Curve25519.KeyAgreement.PrivateKey
    let serverPublic: [UInt8]
    let peerPublic: [UInt8]

    static func load() -> Result<EMProxyKeys, EMProxyKeyError> {
        guard let privateBytes = Data(base64Encoded: serverPrivateKeyBase64), privateBytes.count == 32,
              let serverPrivate = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateBytes) else {
            return .failure(.serverPrivateKey)
        }
        guard let peerBytes = Data(base64Encoded: clientPublicKeyBase64), peerBytes.count == 32,
              (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerBytes)) != nil else {
            return .failure(.clientPublicKey)
        }
        return .success(EMProxyKeys(
            serverPrivate: serverPrivate,
            serverPublic: Array(serverPrivate.publicKey.rawRepresentation),
            peerPublic: Array(peerBytes)
        ))
    }
}

enum EMProxyKeyError: Error {
    case serverPrivateKey
    case clientPublicKey
}

final class WireGuardResponder {
    enum Output {
        case writeToNetwork([UInt8])
        case writeToTunnelV4([UInt8], session: UInt32)
        case writeToTunnelV6
        case done
        case error(String)
    }

    private struct Session {
        let localIndex: UInt32
        let remoteIndex: UInt32
        let receiveKey: SymmetricKey
        let sendKey: SymmetricKey
        let created: TimeInterval
        var sendCounter: UInt64 = 0
        var replay = ReplayWindow()
    }

    private static let construction = Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private static let labelMac1 = Array("mac1----".utf8)
    private static let initialChainKey = BLAKE2s.hash(construction)
    private static let initialHash = BLAKE2s.hash(initialChainKey, identifier)
    private static let presharedKey = [UInt8](repeating: 0, count: 32)

    private static let rejectAfterTime: TimeInterval = 180
    private static let rejectAfterMessages: UInt64 = UInt64.max - (1 << 13)
    private static let maxSessions = 3

    private static let initiationSize = 148
    private static let responseSize = 92
    private static let dataHeaderSize = 16
    private static let minDataSize = 32

    private let keys: EMProxyKeys
    private let ourMac1Key: [UInt8]
    private let peerMac1Key: [UInt8]
    private let staticStatic: [UInt8]
    private var sessions: [UInt32: Session] = [:]
    private var lastTimestamp = [UInt8](repeating: 0, count: 12)

    init(keys: EMProxyKeys) throws {
        self.keys = keys
        ourMac1Key = BLAKE2s.hash(Self.labelMac1, keys.serverPublic)
        peerMac1Key = BLAKE2s.hash(Self.labelMac1, keys.peerPublic)
        staticStatic = try Self.dh(keys.serverPrivate, keys.peerPublic)
    }

    func decapsulate(_ packet: [UInt8]) -> Output {
        guard packet.count >= 4, packet[1] == 0, packet[2] == 0, packet[3] == 0 else {
            return .error("InvalidPacket")
        }
        switch packet[0] {
        case 1 where packet.count == Self.initiationSize:
            return handleInitiation(packet)
        case 4 where packet.count >= Self.minDataSize:
            return handleData(packet)
        case 2, 3:
            return .error("UnexpectedPacket")
        default:
            return .error("InvalidPacket")
        }
    }

    private func handleInitiation(_ packet: [UInt8]) -> Output {
        let mac1 = BLAKE2s.mac(key: ourMac1Key, message: Array(packet[0..<116]))
        guard Self.constantTimeEqual(mac1, Array(packet[116..<132])) else {
            return .error("InvalidMac")
        }

        let senderIndex = Self.readLE32(packet, at: 4)
        let initiatorEphemeral = Array(packet[8..<40])
        let encryptedStatic = Array(packet[40..<88])
        let encryptedTimestamp = Array(packet[88..<116])

        do {
            var chain = Self.initialChainKey
            var hash = BLAKE2s.hash(Self.initialHash, keys.serverPublic)
            chain = Self.kdf(chain, initiatorEphemeral, count: 1)[0]
            hash = BLAKE2s.hash(hash, initiatorEphemeral)

            var derived = Self.kdf(chain, try Self.dh(keys.serverPrivate, initiatorEphemeral), count: 2)
            chain = derived[0]
            guard let peerStatic = try? Self.open(derived[1], counter: 0, encryptedStatic, aad: hash) else {
                return .error("InvalidAeadTag")
            }
            guard Self.constantTimeEqual(peerStatic, keys.peerPublic) else {
                return .error("WrongKey")
            }
            hash = BLAKE2s.hash(hash, encryptedStatic)

            derived = Self.kdf(chain, staticStatic, count: 2)
            chain = derived[0]
            guard let timestamp = try? Self.open(derived[1], counter: 0, encryptedTimestamp, aad: hash) else {
                return .error("InvalidAeadTag")
            }
            hash = BLAKE2s.hash(hash, encryptedTimestamp)

            guard lastTimestamp.lexicographicallyPrecedes(timestamp) else {
                return .error("WrongTai64nTimestamp")
            }
            lastTimestamp = timestamp

            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            let ephemeralPublic = Array(ephemeral.publicKey.rawRepresentation)
            chain = Self.kdf(chain, ephemeralPublic, count: 1)[0]
            hash = BLAKE2s.hash(hash, ephemeralPublic)
            chain = Self.kdf(chain, try Self.dh(ephemeral, initiatorEphemeral), count: 1)[0]
            chain = Self.kdf(chain, try Self.dh(ephemeral, keys.peerPublic), count: 1)[0]
            derived = Self.kdf(chain, Self.presharedKey, count: 3)
            chain = derived[0]
            hash = BLAKE2s.hash(hash, derived[1])
            let encryptedNothing = try Self.seal(derived[2], counter: 0, [], aad: hash)

            let localIndex = newLocalIndex()
            var response: [UInt8] = [2, 0, 0, 0]
            response.reserveCapacity(Self.responseSize)
            response += Self.le32(localIndex)
            response += Self.le32(senderIndex)
            response += ephemeralPublic
            response += encryptedNothing
            response += BLAKE2s.mac(key: peerMac1Key, message: response)
            response += [UInt8](repeating: 0, count: 16)

            let transport = Self.kdf(chain, [], count: 2)
            addSession(Session(
                localIndex: localIndex,
                remoteIndex: senderIndex,
                receiveKey: SymmetricKey(data: transport[0]),
                sendKey: SymmetricKey(data: transport[1]),
                created: Self.now()
            ))
            return .writeToNetwork(response)
        } catch {
            return .error("Handshake failed: \(error)")
        }
    }

    private func handleData(_ packet: [UInt8]) -> Output {
        let index = Self.readLE32(packet, at: 4)
        guard var session = sessions[index] else {
            return .error("NoCurrentSession")
        }
        guard Self.now() - session.created < Self.rejectAfterTime else {
            sessions[index] = nil
            return .error("ConnectionExpired")
        }
        let counter = Self.readLE64(packet, at: 8)
        guard counter < Self.rejectAfterMessages, session.replay.wouldAccept(counter) else {
            return .error("DuplicateCounter")
        }
        guard let plaintext = try? Self.open(
            session.receiveKey, counter: counter, Array(packet[Self.dataHeaderSize...]), aad: []
        ) else {
            return .error("InvalidAeadTag")
        }
        session.replay.commit(counter)
        sessions[index] = session

        guard let first = plaintext.first else { return .done }
        switch first >> 4 {
        case 4:
            guard plaintext.count >= 20 else { return .error("InvalidPacket") }
            let totalLength = Int(plaintext[2]) << 8 | Int(plaintext[3])
            guard totalLength >= 20, totalLength <= plaintext.count else { return .error("InvalidPacket") }
            return .writeToTunnelV4(Array(plaintext[0..<totalLength]), session: index)
        case 6:
            return .writeToTunnelV6
        default:
            return .error("InvalidPacket")
        }
    }

    func encapsulate(_ packet: [UInt8], session index: UInt32) -> [UInt8]? {
        guard var session = sessions[index], session.sendCounter < Self.rejectAfterMessages else {
            return nil
        }
        let counter = session.sendCounter
        session.sendCounter += 1
        sessions[index] = session

        let padding = (16 - packet.count % 16) % 16
        let padded = packet + [UInt8](repeating: 0, count: padding)
        guard let ciphertext = try? Self.seal(session.sendKey, counter: counter, padded, aad: []) else {
            return nil
        }
        var out: [UInt8] = [4, 0, 0, 0]
        out.reserveCapacity(Self.dataHeaderSize + ciphertext.count)
        out += Self.le32(session.remoteIndex)
        out += Self.le64(counter)
        out += ciphertext
        return out
    }

    private func newLocalIndex() -> UInt32 {
        var index = UInt32.random(in: .min ... .max)
        while sessions[index] != nil { index = UInt32.random(in: .min ... .max) }
        return index
    }

    private func addSession(_ session: Session) {
        let now = Self.now()
        sessions = sessions.filter { now - $0.value.created < Self.rejectAfterTime }
        sessions[session.localIndex] = session
        if sessions.count > Self.maxSessions {
            let oldest = sessions.values.sorted { $0.created > $1.created }.dropFirst(Self.maxSessions)
            for stale in oldest { sessions[stale.localIndex] = nil }
        }
    }

    private static func now() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    private static func kdf(_ key: [UInt8], _ input: [UInt8], count: Int) -> [[UInt8]] {
        let secret = BLAKE2s.hmac(key: key, message: input)
        var outputs: [[UInt8]] = []
        var previous: [UInt8] = []
        for i in 1...count {
            previous = BLAKE2s.hmac(key: secret, message: previous + [UInt8(i)])
            outputs.append(previous)
        }
        return outputs
    }

    private static func dh(_ privateKey: Curve25519.KeyAgreement.PrivateKey, _ publicKey: [UInt8]) throws -> [UInt8] {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        return shared.withUnsafeBytes { Array($0) }
    }

    private static func nonce(_ counter: UInt64) throws -> ChaChaPoly.Nonce {
        try ChaChaPoly.Nonce(data: [0, 0, 0, 0] + le64(counter))
    }

    private static func seal(_ key: [UInt8], counter: UInt64, _ plaintext: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        try seal(SymmetricKey(data: key), counter: counter, plaintext, aad: aad)
    }

    private static func seal(_ key: SymmetricKey, counter: UInt64, _ plaintext: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        let box = try ChaChaPoly.seal(plaintext, using: key, nonce: nonce(counter), authenticating: aad)
        return Array(box.ciphertext) + Array(box.tag)
    }

    private static func open(_ key: [UInt8], counter: UInt64, _ ciphertext: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        try open(SymmetricKey(data: key), counter: counter, ciphertext, aad: aad)
    }

    private static func open(_ key: SymmetricKey, counter: UInt64, _ ciphertext: [UInt8], aad: [UInt8]) throws -> [UInt8] {
        guard ciphertext.count >= 16 else { throw CryptoKitError.incorrectParameterSize }
        let box = try ChaChaPoly.SealedBox(
            nonce: nonce(counter),
            ciphertext: ciphertext[..<(ciphertext.count - 16)],
            tag: ciphertext[(ciphertext.count - 16)...]
        )
        return Array(try ChaChaPoly.open(box, using: key, authenticating: aad))
    }

    private static func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    private static func readLE32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (0..<4).reduce(UInt32(0)) { $0 | UInt32(bytes[offset + $1]) << (8 * UInt32($1)) }
    }

    private static func readLE64(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        (0..<8).reduce(UInt64(0)) { $0 | UInt64(bytes[offset + $1]) << (8 * UInt64($1)) }
    }

    private static func le32(_ value: UInt32) -> [UInt8] {
        (0..<4).map { UInt8(truncatingIfNeeded: value >> (8 * UInt32($0))) }
    }

    private static func le64(_ value: UInt64) -> [UInt8] {
        (0..<8).map { UInt8(truncatingIfNeeded: value >> (8 * UInt64($0))) }
    }
}

struct ReplayWindow {
    private static let size: UInt64 = 2048
    private var greatest: UInt64 = 0
    private var bitmap = [UInt64](repeating: 0, count: Int(size / 64))

    func wouldAccept(_ counter: UInt64) -> Bool {
        if counter > greatest { return true }
        if greatest - counter >= Self.size { return false }
        return !isSet(counter)
    }

    mutating func commit(_ counter: UInt64) {
        if counter > greatest {
            let advance = counter - greatest
            if advance >= Self.size {
                for i in bitmap.indices { bitmap[i] = 0 }
            } else {
                var n = greatest + 1
                while n < counter { clear(n); n += 1 }
            }
            greatest = counter
        }
        set(counter)
    }

    private func isSet(_ n: UInt64) -> Bool {
        let bit = n % Self.size
        return bitmap[Int(bit / 64)] & (1 << (bit % 64)) != 0
    }

    private mutating func set(_ n: UInt64) {
        let bit = n % Self.size
        bitmap[Int(bit / 64)] |= 1 << (bit % 64)
    }

    private mutating func clear(_ n: UInt64) {
        let bit = n % Self.size
        bitmap[Int(bit / 64)] &= ~(1 << (bit % 64))
    }
}
