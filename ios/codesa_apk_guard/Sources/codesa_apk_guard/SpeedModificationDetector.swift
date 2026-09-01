import Foundation

struct SpeedModificationDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum SpeedModificationDetector {

    private static let measurementInterval: TimeInterval = 0.20

    // Tolerancia amplia para evitar falsos positivos ocasionados
    // por carga del sistema o planificación de threads.
    private static let maximumDifference: TimeInterval = 0.10

    static func detect() -> SpeedModificationDetectionResult {

        let wallStart = Date().timeIntervalSince1970
        let monotonicStart = ProcessInfo.processInfo.systemUptime

        Thread.sleep(forTimeInterval: measurementInterval)

        let wallEnd = Date().timeIntervalSince1970
        let monotonicEnd = ProcessInfo.processInfo.systemUptime

        let wallElapsed = wallEnd - wallStart
        let monotonicElapsed = monotonicEnd - monotonicStart

        let difference = abs(wallElapsed - monotonicElapsed)

        if difference > maximumDifference {

            return SpeedModificationDetectionResult(
                detected: true,
                confidence: 90,
                evidence: [
                    String(
                        format:
                            "Se detectó una diferencia anormal entre el reloj de pared y el reloj monotónico. wall=%.4fs monotonic=%.4fs difference=%.4fs",
                        wallElapsed,
                        monotonicElapsed,
                        difference
                    )
                ]
            )
        }

        return SpeedModificationDetectionResult(
            detected: false,
            confidence: 85,
            evidence: [
                String(
                    format:
                        "Los relojes avanzan de forma consistente. wall=%.4fs monotonic=%.4fs difference=%.4fs",
                    wallElapsed,
                    monotonicElapsed,
                    difference
                )
            ]
        )
    }
}
