<p align="center">
  <img src="Icon/PlayProxy.svg" width="128" height="128" style="border-radius: 22%;" alt="PlayProxy">
</p>

<h1 align="center">PlayProxy</h1>
<p align="center">EMProxy rewritten in pure Swift, small enough to run inside Swift Playgrounds!</p>


## What is this?

PlayProxy is a Swift port of SideStore's [em_proxy](https://github.com/SideStore/em_proxy). It's a tiny WireGuard server that runs inside an app on the device and sends traffic straight back to that same device. This lets apps like [SideStore](https://sidestore.io) reach the device's own services (lockdownd on `10.7.0.1:62078`) through the WireGuard app.

The original is written in Rust and ships as a prebuilt framework, which Swift Playgrounds can't build or link. PlayProxy uses only Foundation, Network and CryptoKit, with no other dependencies, so it builds right inside Swift Playgrounds.

## How it works

1. The WireGuard app connects to `127.0.0.1:51820` using SideStore's WireGuard config.
2. PlayProxy answers the WireGuard handshake using the same keys as em_proxy, so existing configs keep working.
3. Every IPv4 packet it decrypts gets its source and destination addresses swapped (bytes 12–15 with 16–19), is encrypted again and sent back.
4. A packet sent to `10.7.0.1` therefore comes back into the device as if it came from `10.7.0.1`, and lockdownd answers it.

Swapping the two addresses doesn't change the IP, TCP or UDP checksums, so nothing else in the packet needs touching.

## The code

| File | What it does |
| --- | --- |
| `PlayProxy.swift` | The `PlayProxy` actor: the UDP listener on `127.0.0.1:51820`, the connections, and the loop that receives packets, swaps the addresses and replies |
| `WireGuardResponder.swift` | The WireGuard side: answers handshakes (Noise_IKpsk2), keeps sessions, decrypts and encrypts packets, and blocks replayed packets. Uses CryptoKit for Curve25519 and ChaCha20-Poly1305 |
| `BLAKE2s.swift` | The BLAKE2s hash, MAC and HMAC WireGuard needs, written in plain Swift because CryptoKit doesn't include BLAKE2 |
| `KeyLoader.swift` | em_proxy's public WireGuard keys, so SideStore's config works as is |
| `PlayProxyLogger.swift` | Log levels and an optional log callback |
| `PlayProxyConstants.swift`, `Utils.swift` | WireGuard's protocol labels and small helpers |

## Usage

Add the package to your app. Swift Playgrounds needs a pinned revision:

```swift
.package(url: "https://github.com/PlayLoader/PlayProxy", revision: "<commit>")
```

```swift
.product(name: "PlayProxy", package: "PlayProxy")
```

Then start it once the app is running:

```swift
import PlayProxy

try await PlayProxy.shared.startLoopback()   // listens on 127.0.0.1:51820
await PlayProxy.shared.stopLoopback()
```

Calling `startLoopback()` again while it's running does nothing. For another port, make your own instance with `PlayProxy(bindPort:)`.

`startLoopback()` throws a `PlayProxyError`:

| Error | Meaning |
| --- | --- |
| `invalidBindPort` | The port isn't valid |
| `listenerAlreadyStarting` | Another `startLoopback()` call is still starting |
| `listenerFailed` | Couldn't open the UDP listener, usually because the port is already in use |
| `responderInitializationFailed` | Couldn't set up the keys |

Logs go to `print` at `warn` and above by default. To change that:

```swift
await PlayProxyLogger.shared.setMinimumLevel(to: .debug)
await PlayProxyLogger.shared.setCallback { level, message in
    print("[\(level)] \(message)")
}
```

## Differences from em_proxy

- A Swift async API replaces em_proxy's C functions (`start_emotional_damage`, `stop_emotional_damage`, `set_log_callback`).
- `test_emotional_damage` isn't included. It was removed from em_proxy too.
- Like the original, PlayProxy only replies to what it receives: it never starts handshakes or sends its own keepalives, and IPv6 packets are ignored.

## Credits

- [em_proxy](https://github.com/SideStore/em_proxy) by Jackson Coxson, the original Rust EMProxy this project ports
- [SideStore](https://sidestore.io) the app store PlayProxy helps run
- [WireGuard](https://www.wireguard.com) the VPN protocol PlayProxy speaks
- [Swift Playgrounds](https://www.apple.com/swift/playgrounds/)  Apple's Swift compiler PlayProxy runs in

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE).

PlayProxy is a modified version of [em_proxy](https://github.com/SideStore/em_proxy), ported from Rust to Swift in December 2026.
