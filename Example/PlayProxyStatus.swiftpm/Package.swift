// swift-tools-version: 5.9

import PackageDescription
import AppleProductTypes

let package = Package(
    name: "PlayProxyStatus",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .iOSApplication(
            name: "PlayProxyStatus",
            targets: ["PlayProxyStatus"],
            bundleIdentifier: "com.alolaxd.PlayProxyStatus",
            displayVersion: "1.0",
            bundleVersion: "1",
            appIcon: .asset("AppIcon"),
            accentColor: .presetColor(.blue),
            supportedDeviceFamilies: [
                .pad,
                .phone
            ],
            supportedInterfaceOrientations: [
                .portrait,
                .landscapeRight,
                .landscapeLeft,
                .portraitUpsideDown(.when(deviceFamilies: [.pad]))
            ],
            capabilities: [
                .localNetwork(purposeString: "Connects to this device's lockdownd through WireGuard.")
            ]
        )
    ],
    dependencies: [
        .package(url: "https://github.com/PlayLoader/PlayProxy.git", branch: "main")
    ],
    targets: [
        .executableTarget(
            name: "PlayProxyStatus",
            dependencies: [
                .product(name: "EMProxy", package: "PlayProxy")
            ],
            path: "Sources"
        )
    ]
)
