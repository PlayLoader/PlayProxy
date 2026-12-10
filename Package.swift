// swift-tools-version: 5.9

import PackageDescription
import AppleProductTypes

let package = Package(
    name: "EMProxy",
    platforms: [
        .iOS(.v16)
    ],
    products: [
        .iOSApplication(
            name: "EMProxy",
            targets: ["EMProxy"],
            bundleIdentifier: "com.alolaxd.EMProxy",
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
    targets: [
        .executableTarget(
            name: "EMProxy",
            path: "Sources"
        )
    ]
)
