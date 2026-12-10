// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "PlayProxy",
    platforms: [
        .iOS(.v16),
        .macOS(.v13)
    ],
    products: [
        .library(name: "EMProxy", targets: ["EMProxy"])
    ],
    targets: [
        .target(name: "EMProxy")
    ]
)
