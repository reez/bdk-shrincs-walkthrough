// swift-tools-version:5.5

// DEMOWARE. NEVER for real funds. The walkthrough's shrincsnet signer as a Swift package.
// `build-xcframework.sh` makes the two things this file points at and git does not keep: the
// xcframework, and the Swift file in Sources.

import PackageDescription

let package = Package(
    name: "shrincsnet-signer-swift",
    platforms: [
        .macOS(.v12),
        .iOS(.v15),
    ],
    products: [
        .library(name: "ShrincsnetSigning", targets: ["ShrincsnetSigningFFI", "ShrincsnetSigning"])
    ],
    targets: [
        .binaryTarget(name: "ShrincsnetSigningFFI", path: "./ShrincsnetSigningFFI.xcframework"),
        .target(name: "ShrincsnetSigning", dependencies: ["ShrincsnetSigningFFI"]),
    ]
)
