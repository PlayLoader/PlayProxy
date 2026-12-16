<p align="center">
  <img src="Icon/PlayProxy.svg" width="128" height="128" style="border-radius: 22%;" alt="PlayProxy">
</p>

<h1 align="center">PlayProxy</h1>
<p align="center">EMProxy rewritten in pure Swift, small enough to run inside Swift Playgrounds!</p>

## What is this?

PlayProxy is a Swift rewrite of SideStore's [em_proxy](https://github.com/SideStore/em_proxy), a tiny WireGuard server that sends traffic straight back to the same device. This lets apps like [SideStore](https://sidestore.io) talk to the device's own services without a computer.

The original is Rust and ships as a prebuilt framework, which Swift Playgrounds can't use. PlayProxy only needs Foundation, Network and CryptoKit, so it builds right in Swift Playgrounds!

## How it works

WireGuard connects to `127.0.0.1:51820` with SideStore's normal config. PlayProxy swaps the source and destination of every packet and sends it back, so traffic to `10.7.0.1` loops back into the device.

## Usage

```swift
.package(url: "https://github.com/PlayLoader/PlayProxy", revision: "<commit>")
.product(name: "PlayProxy", package: "PlayProxy")
```

```swift
import PlayProxy

try await PlayProxy.shared.startLoopback()
await PlayProxy.shared.stopLoopback()
```

Swift Playgrounds needs a pinned revision. Call `startLoopback()` once your app is running. It throws a `PlayProxyError` if it can't start, usually because the port is already taken.

## Credits

- [em_proxy](https://github.com/SideStore/em_proxy) by Jackson Coxson, the original this is ported from
- [SideStore](https://sidestore.io) the app store PlayProxy helps run
- [Swift Playgrounds](https://www.apple.com/swift/playgrounds/) Apple's Swift compiler PlayProxy runs in

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE).

PlayProxy is a modified version of em_proxy, ported from Rust to Swift in December 2026.
