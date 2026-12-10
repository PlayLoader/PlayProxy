<p align="center">
  <img src="Icon/PlayProxy.svg" width="128" height="128" style="border-radius: 22%;" alt="PlayProxy">
</p>

<h1 align="center">PlayProxy</h1>
<p align="center">EMProxy rewritten in pure Swift, compatible with Swift Playgrounds!</p>


## What is this?

PlayProxy is a Swift port of SideStore's [EM_Proxy](https://github.com/SideStore/em_proxy), a WireGuard loopback server that runs inside an app on the device and sends that same traffic back to the device, which is what [SideStore](https://sidestore.io) uses to reach the device's own services (lockdownd on `10.7.0.1:62078`) through WireGuard

Original EM Proxy is written in Rust and ships as a prebuilt framework (which Swift Playgrounds doesn't support and therefore can not build or link), however PlayProxy uses **ONLY** Foundation, CryptoKit and plain BSD sockets with NO dependencies.

## How it works

1. WireGuard connects to `127.0.0.1:51820` using the SideStore WG config.
2. PlayProxy answers the handshake using the same keys as EMProxy.
3. Every IPv4 packet it decrypts gets its source and destination addresses swapped (bytes 12–15 with 16–19), is encrypted again and sent back (loopback)
4. A packet sent to `10.7.0.1` therefore comes back into the device as if it came from `10.7.0.1`, and lockdownd answers it as if it's a foreign packet!

## Code

| File | What it does |
| --- | --- |
| `EMProxy.swift` | The public functions and the UDP socket on `127.0.0.1:51820`, and the loopback session |
| `WireGuardResponder.swift` | WG conf answers handshakes (Noise_IKpsk2), keeps sessions, decrypts and encrypts packets, and blocks replayed packets. Uses CryptoKit for Curve25519 and ChaCha20-Poly1305 |
| `BLAKE2s.swift` | BLAKE2s hash MAC and HMAC WireGuard needs, written in plain Swift because CryptoKit doesn't include BLAKE2 |

## API

PlayProxy keeps em_proxy's function names and return codes so it's as similar as possible to the original Rust build (guys its memory safe)

```swift
set_log_callback { level, message in
    print(String(cString: message!))
    return true
}

start_emotional_damage("127.0.0.1:51820")
stop_emotional_damage()
```

| `start_emotional_damage` | Meaning |
| --- | --- |
| `0` | Started, or already running |
| `-1` | Address is null |
| `-2` | Address isn't valid UTF-8 |
| `-3` | Address isn't a valid IPv4 `host:port` |
| `-4` | Couldn't bind the socket (port already in use) |
| `-5` | Couldn't set up the keys |

`stop_emotional_damage` returns `0` once stopped, or `-1` if nothing was running

## Differences from em_proxy

- `test_emotional_damage` isn't included (It was removed from emproxy anyway)
- Like the original, PlayProxy only replies to what it receives: it never starts handshakes or sends its own keepalives and ignores iPV6

## Credits

- [em_proxy](https://github.com/SideStore/em_proxy) by Jackson Coxson, the original Rust EMProxy this project ports
- [SideStore](https://sidestore.io) the app store PlayProxy helps run
- [WireGuard](https://www.wireguard.com) the VPN protocol PlayProxy speaks
- [Swift Playgrounds](https://www.apple.com/swift/playgrounds/)  Apple's Swift compiler PlayProxy runs in

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE).

PlayProxy is a modified version of [em_proxy](https://github.com/SideStore/em_proxy), ported from Rust to Swift.
