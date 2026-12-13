import Foundation
import CryptoKit

// for the purpose of convenience
internal typealias PrivateKey = Curve25519.KeyAgreement.PrivateKey
internal typealias PublicKey = Curve25519.KeyAgreement.PublicKey

actor KeyLoader {
    // "Yes, I am aware that there are private keys in this [file]. You can't do anything with them, so go ahead and steal them or whatever."
    // - quoted from jkcoxson https://github.com/jkcoxson/em_proxy/blob/master/keys/README.md
    private var clientPublic = base64Data("ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM=")!
    private var serverPrivate = base64Data("UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=")!
    
    private init() {}
    
    static let shared = KeyLoader()

    func clientPublicKey() throws -> PublicKey {
        try PublicKey(rawRepresentation: self.clientPublic)
    }

    func serverPrivateKey() throws -> PrivateKey {
        try PrivateKey(rawRepresentation: self.serverPrivate)
    }
    
    func setServerPrivateKey(_ privateKey: Data) {
        self.serverPrivate = privateKey
    }
    
    func setClientPublicKey(_ publicKey: Data) {
        self.clientPublic = publicKey
    }
}