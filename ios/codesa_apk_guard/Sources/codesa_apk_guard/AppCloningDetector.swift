import Foundation

struct AppCloningDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum AppCloningDetector {

    static func detect() -> AppCloningDetectionResult {

        var evidence: [String] = []

        guard let bundleIdentifier = Bundle.main.bundleIdentifier else {
            return AppCloningDetectionResult(
                detected: false,
                confidence: 0,
                evidence: [
                    "No fue posible obtener el bundle identifier."
                ]
            )
        }

        let bundlePath = Bundle.main.bundlePath
        let homePath = NSHomeDirectory()

        // Una aplicación iOS normal debe ejecutarse desde un bundle .app.
        if !bundlePath.hasSuffix(".app") {
            evidence.append(
                "La aplicación no se está ejecutando desde un bundle .app válido."
            )
        }

        // El contenedor HOME debe estar disponible y ser absoluto.
        if homePath.isEmpty || !homePath.hasPrefix("/") {
            evidence.append(
                "La ruta del sandbox de la aplicación es inconsistente."
            )
        }

        // Verificamos que la identidad del bundle pueda recuperarse
        // también desde su Info.plist.
        if let infoBundleIdentifier =
            Bundle.main.object(
                forInfoDictionaryKey: "CFBundleIdentifier"
            ) as? String {

            if infoBundleIdentifier != bundleIdentifier {
                evidence.append(
                    "Existe una inconsistencia en la identidad del bundle."
                )
            }

        } else {
            evidence.append(
                "No fue posible obtener CFBundleIdentifier desde Info.plist."
            )
        }

        let uniqueEvidence = Array(Set(evidence)).sorted()

        if !uniqueEvidence.isEmpty {
            return AppCloningDetectionResult(
                detected: true,
                confidence: 80,
                evidence: uniqueEvidence
            )
        }

        return AppCloningDetectionResult(
            detected: false,
            confidence: 80,
            evidence: [
                "No se detectaron inconsistencias asociadas a un entorno de clonación."
            ]
        )
    }
}
