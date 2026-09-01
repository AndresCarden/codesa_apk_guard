import Foundation

struct EmulatorDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum EmulatorDetector {

    static func detect() -> EmulatorDetectionResult {

#if targetEnvironment(simulator)

        return EmulatorDetectionResult(
            detected: true,
            confidence: 100,
            evidence: [
                "La aplicación se está ejecutando en iOS Simulator."
            ]
        )

#else

        return EmulatorDetectionResult(
            detected: false,
            confidence: 100,
            evidence: [
                "La aplicación se está ejecutando en un dispositivo iOS físico."
            ]
        )

#endif
    }
}
