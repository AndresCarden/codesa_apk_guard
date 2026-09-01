import Foundation

struct JailbreakDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum JailbreakDetector {

    private static let suspiciousPaths: [String] = [
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/usr/lib/libsubstrate.dylib",
        "/usr/lib/libhooker.dylib",
        "/usr/sbin/sshd",
        "/usr/bin/ssh",
        "/bin/bash",
        "/bin/sh",
        "/etc/apt",
        "/private/var/lib/apt",
        "/private/var/lib/cydia",
        "/var/jb"
    ]

    static func detect() -> JailbreakDetectionResult {

#if targetEnvironment(simulator)

        // El simulador tiene una estructura de filesystem distinta
        // a un dispositivo iOS real y puede contener rutas que
        // producirían falsos positivos.
        return JailbreakDetectionResult(
            detected: false,
            confidence: 0,
            evidence: [
                "La detección de jailbreak no se evalúa como positiva en el simulador."
            ]
        )

#else

        var evidence: [String] = []

        for path in suspiciousPaths {
            if FileManager.default.fileExists(atPath: path) {
                evidence.append(
                    "Ruta asociada a jailbreak encontrada: \(path)"
                )
            }
        }

        let writeTestPath =
            "/private/codesa_apk_guard_jailbreak_test_\(UUID().uuidString)"

        do {
            try "codesa_apk_guard"
                .write(
                    toFile: writeTestPath,
                    atomically: true,
                    encoding: .utf8
                )

            evidence.append(
                "Fue posible escribir fuera del sandbox de la aplicación."
            )

            try? FileManager.default.removeItem(
                atPath: writeTestPath
            )

        } catch {
            // En un dispositivo normal esta escritura debe fallar.
        }

        let uniqueEvidence = Array(Set(evidence)).sorted()

        return JailbreakDetectionResult(
            detected: !uniqueEvidence.isEmpty,
            confidence: uniqueEvidence.isEmpty ? 90 : 95,
            evidence: uniqueEvidence
        )

#endif
    }
}
