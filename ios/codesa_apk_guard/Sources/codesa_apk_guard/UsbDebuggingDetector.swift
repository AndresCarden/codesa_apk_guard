import Foundation

struct UsbDebuggingDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum UsbDebuggingDetector {

    static func detect() -> UsbDebuggingDetectionResult {

        // iOS no expone una API pública equivalente a Android
        // Settings.Global.ADB_ENABLED.
        //
        // No se utilizan APIs privadas ni heurísticas que puedan
        // confundir una conexión USB normal con una amenaza.
        //
        // La presencia efectiva de un debugger se evalúa por separado
        // mediante APPLICATION_DEBUGGING.

        return UsbDebuggingDetectionResult(
            detected: false,
            confidence: 0,
            evidence: [
                "iOS no expone una API pública equivalente a ADB para determinar si la depuración USB está habilitada. La detección de debugger se realiza mediante Application Debugging."
            ]
        )
    }
}
