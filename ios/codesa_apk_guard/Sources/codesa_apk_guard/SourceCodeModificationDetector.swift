import Foundation
import CryptoKit

struct SourceCodeModificationDetectionResult {
    let detected: Bool
    let confidence: Int
    let currentSha256: String?
    let evidence: [String]
}

enum SourceCodeModificationDetector {

    static func detect(
        expectedSha256: [String]
    ) -> SourceCodeModificationDetectionResult {

        guard let executableURL = Bundle.main.executableURL else {
            return SourceCodeModificationDetectionResult(
                detected: false,
                confidence: 0,
                currentSha256: nil,
                evidence: [
                    "No fue posible localizar el ejecutable principal de la aplicación."
                ]
            )
        }

        guard let executableData = try? Data(
            contentsOf: executableURL,
            options: [.mappedIfSafe]
        ) else {
            return SourceCodeModificationDetectionResult(
                detected: false,
                confidence: 0,
                currentSha256: nil,
                evidence: [
                    "No fue posible leer el ejecutable principal de la aplicación."
                ]
            )
        }

        let digest = SHA256.hash(data: executableData)

        let currentHash = digest
            .map { String(format: "%02x", $0) }
            .joined()

        let normalizedExpected = Set(
            expectedSha256.map {
                $0
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
            }
            .filter { !$0.isEmpty }
        )

        // Sin un hash esperado no afirmamos que exista manipulación.
        if normalizedExpected.isEmpty {
            return SourceCodeModificationDetectionResult(
                detected: false,
                confidence: 0,
                currentSha256: currentHash,
                evidence: [
                    "SHA-256 calculado correctamente; no se configuró un hash esperado para comparar."
                ]
            )
        }

        let matches = normalizedExpected.contains(currentHash)

        if matches {
            return SourceCodeModificationDetectionResult(
                detected: false,
                confidence: 100,
                currentSha256: currentHash,
                evidence: [
                    "El SHA-256 del ejecutable coincide con un valor esperado."
                ]
            )
        }

        return SourceCodeModificationDetectionResult(
            detected: true,
            confidence: 100,
            currentSha256: currentHash,
            evidence: [
                "El SHA-256 del ejecutable no coincide con ninguno de los valores esperados."
            ]
        )
    }
}
