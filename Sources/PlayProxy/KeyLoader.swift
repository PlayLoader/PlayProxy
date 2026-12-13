import Foundation
import CryptoKit

// for the purpose of convenience
internal typealias PrivateKey = Curve25519.KeyAgreement.PrivateKey
internal typealias PublicKey = Curve25519.KeyAgreement.PublicKey

enum KeyLoader {
    // "Yes, I am aware that there are private keys in this [file]. You can't do anything with them, so go ahead and steal them or whatever."
    // - quoted from jkcoxson https://github.com/jkcoxson/em_proxy/blob/master/keys/README.md
    private static let clientPublicData = base64Data("ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM=")!
    private static let serverPrivateData = base64Data("UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=")!

    static func clientPublicKey() throws -> PublicKey {
        try PublicKey(rawRepresentation: clientPublicData)
    }

    static func serverPrivateKey() throws -> PrivateKey {
        try PrivateKey(rawRepresentation: serverPrivateData)
    }
}