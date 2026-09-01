import Foundation

struct ApplicationRepackagingDetectionResult {
    let detected: Bool
    let confidence: Int
    let bundleIdentifier: String?
    let evidence: [String]
}

enum ApplicationRepackagingDetector {

    static func detect(
        expectedBundleIdentifiers: [String]
    ) -> ApplicationRepackagingDetectionResult {

        let currentBundleIdentifier = Bundle.main.bundleIdentifier

        guard let currentBundleIdentifier else {
            return ApplicationRepackagingDetectionResult(
                detected: false,
                confidence: 0,
                bundleIdentifier: nil,
                evidence: [
                    "No fue posible obtener el bundle identifier de la aplicación."
                ]
            )
        }

        let normalizedExpected = Set(
            expectedBundleIdentifiers
                .map {
                    $0.trimmingCharacters(in: .whitespacesAndNewlines)
                }
                .filter { !$0.isEmpty }
        )

        // Sin baseline no afirmamos repackaging.
        if normalizedExpected.isEmpty {
            return ApplicationRepackagingDetectionResult(
                detected: false,
                confidence: 0,
                bundleIdentifier: currentBundleIdentifier,
                evidence: [
                    "Bundle identifier actual: \(currentBundleIdentifier). No se configuró un bundle identifier esperado."
                ]
            )
        }

        if normalizedExpected.contains(currentBundleIdentifier) {
            return ApplicationRepackagingDetectionResult(
                detected: false,
                confidence: 100,
                bundleIdentifier: currentBundleIdentifier,
                evidence: [
                    "El bundle identifier coincide con un valor esperado."
                ]
            )
        }

        return ApplicationRepackagingDetectionResult(
            detected: true,
            confidence: 100,
            bundleIdentifier: currentBundleIdentifier,
            evidence: [
                "El bundle identifier \(currentBundleIdentifier) no coincide con ninguno de los valores esperados."
            ]
        )
    }
}
