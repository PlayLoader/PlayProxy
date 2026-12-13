import Foundation

@inline(__always) func binaryString(_ string: String) -> Data {
    return Data(string.utf8)
}

@inline(__always) func base64Data(_ b64String: String) -> Data? {
    return Data(base64Encoded: b64String)
}