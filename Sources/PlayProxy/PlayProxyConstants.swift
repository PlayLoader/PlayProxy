import Foundation

struct PlayProxyConstants {
    private init() {}
    
    static let mac1Label = binaryString("mac1----")
    static let construction = binaryString("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s")
    static let identifier = binaryString("WireGuard v1 zx2c4 Jason@zx2c4.com")
}