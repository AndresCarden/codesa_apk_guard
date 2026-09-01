import Flutter
import UIKit

public class CodesaApkGuardPlugin: NSObject, FlutterPlugin {

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(
            name: "codesa_apk_guard",
            binaryMessenger: registrar.messenger()
        )

        let instance = CodesaApkGuardPlugin()

        registrar.addMethodCallDelegate(
            instance,
            channel: channel
        )
    }

    public func handle(
        _ call: FlutterMethodCall,
        result: @escaping FlutterResult
    ) {
        switch call.method {

        case "check":
            result(handleCheck(call))

        case "enforce":
            result(handleCheck(call))

        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func handleCheck(
        _ call: FlutterMethodCall
    ) -> [String: Any] {

        let requestedChecks = parseRequestedChecks(call.arguments)

        var findings: [[String: Any]] = []

        if requestedChecks.contains("CODE_HOOKING") {

            let detection = CodeHookingDetector.detect()

            if detection.detected {

                let evidenceText = detection.evidence.isEmpty
                    ? "Se detectaron indicadores de code hooking."
                    : "Librerías sospechosas cargadas: \(detection.evidence.joined(separator: ", "))"

                findings.append([
                    "type": "CODE_HOOKING",
                    "detected": true,
                    "confidence": 95,
                    "severity": "CRITICAL",
                    "details": evidenceText
                ])

            } else {

                findings.append([
                    "type": "CODE_HOOKING",
                    "detected": false,
                    "confidence": 90,
                    "severity": "INFO",
                    "details": "No se detectaron frameworks conocidos de code hooking en las imágenes cargadas del proceso."
                ])
            }
        }

        if requestedChecks.contains("SECURITY_CONFIG_MANIPULATION") {

            let detection = SecurityConfigDetector.detect()

            if detection.detected {

                let evidenceText = detection.evidence.isEmpty
                    ? "Se detectó una configuración de seguridad insegura."
                    : "Configuración insegura detectada: \(detection.evidence.joined(separator: ", "))"

                findings.append([
                    "type": "SECURITY_CONFIG_MANIPULATION",
                    "detected": true,
                    "confidence": detection.confidence,
                    "severity": "HIGH",
                    "details": evidenceText
                ])

            } else {

                findings.append([
                    "type": "SECURITY_CONFIG_MANIPULATION",
                    "detected": false,
                    "confidence": detection.confidence,
                    "severity": "INFO",
                    "details": "No se detectaron excepciones ATS inseguras en la configuración de la aplicación."
                ])
            }
        }


        if requestedChecks.contains("SOURCE_CODE_MODIFICATION") {

            let expectedHashes = parseStringArray(
                call.arguments,
                key: "expectedExecutableSha256"
            )

            let detection = SourceCodeModificationDetector.detect(
                expectedSha256: expectedHashes
            )

            if detection.detected {

                findings.append([
                    "type": "SOURCE_CODE_MODIFICATION",
                    "detected": true,
                    "confidence": detection.confidence,
                    "severity": "CRITICAL",
                    "details": detection.evidence.joined(separator: " ")
                ])

            } else {

                findings.append([
                    "type": "SOURCE_CODE_MODIFICATION",
                    "detected": false,
                    "confidence": detection.confidence,
                    "severity": "INFO",
                    "details": detection.evidence.joined(separator: " ")
                ])
            }
        }


        if requestedChecks.contains("APPLICATION_REPACKAGING") {

            let expectedBundleIdentifiers = parseStringArray(
                call.arguments,
                key: "expectedBundleIdentifiers"
            )

            let detection = ApplicationRepackagingDetector.detect(
                expectedBundleIdentifiers: expectedBundleIdentifiers
            )

            findings.append([
                "type": "APPLICATION_REPACKAGING",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "HIGH" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("APPLICATION_DEBUGGING") {

            let detection = ApplicationDebuggingDetector.detect()

            findings.append([
                "type": "APPLICATION_DEBUGGING",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "HIGH" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("ROOTED_DEVICE") {

            let detection = JailbreakDetector.detect()

            findings.append([
                "type": "ROOTED_DEVICE",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "CRITICAL" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("APP_CLONING_ENVIRONMENT") {

            let detection = AppCloningDetector.detect()

            findings.append([
                "type": "APP_CLONING_ENVIRONMENT",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "HIGH" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("MALWARE_CHEAT_TOOL") {

            let detection = MalwareCheatToolDetector.detect()

            findings.append([
                "type": "MALWARE_CHEAT_TOOL",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "HIGH" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("EMULATOR") {

            let detection = EmulatorDetector.detect()

            findings.append([
                "type": "EMULATOR",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "MEDIUM" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("USB_DEBUGGING") {

            let detection = UsbDebuggingDetector.detect()

            findings.append([
                "type": "USB_DEBUGGING",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        if requestedChecks.contains("SPEED_MODIFICATION") {

            let detection = SpeedModificationDetector.detect()

            findings.append([
                "type": "SPEED_MODIFICATION",
                "detected": detection.detected,
                "confidence": detection.confidence,
                "severity": detection.detected ? "HIGH" : "INFO",
                "details": detection.evidence.joined(separator: " ")
            ])
        }


        let unsafe = findings.contains { finding in
            (finding["detected"] as? Bool) == true
        }

        return [
            "safe": !unsafe,
            "findings": findings
        ]
    }

    private func parseStringArray(
        _ arguments: Any?,
        key: String
    ) -> [String] {

        guard
            let arguments = arguments as? [String: Any],
            let values = arguments[key] as? [String]
        else {
            return []
        }

        return values
    }


    private func parseRequestedChecks(
        _ arguments: Any?
    ) -> Set<String> {

        guard
            let arguments = arguments as? [String: Any],
            let checks = arguments["checks"] as? [String]
        else {
            return ["CODE_HOOKING"]
        }

        return Set(checks)
    }
}
