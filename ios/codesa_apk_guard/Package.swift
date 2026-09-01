// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "codesa_apk_guard",
    platforms: [
        .iOS("13.0")
    ],
    products: [
        .library(
            name: "codesa-apk-guard",
            targets: ["codesa_apk_guard"]
        )
    ],
    dependencies: [
        .package(
            name: "FlutterFramework",
            path: "../FlutterFramework"
        )
    ],
    targets: [
        .target(
            name: "codesa_apk_guard",
            dependencies: [
                .product(
                    name: "FlutterFramework",
                    package: "FlutterFramework"
                )
            ],
            path: "Sources/codesa_apk_guard",
            resources: [
                .process("PrivacyInfo.xcprivacy")
            ]
        )
    ]
)
