// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "PlayProxy",
    platforms: [
        .iOS(.v16),
        .macOS(.v13)
    ],
    products: [
        .library(name: "PlayProxy", targets: ["PlayProxy"])
    ],
    targets: [
        .target(name: "PlayProxy")
    ]
)
