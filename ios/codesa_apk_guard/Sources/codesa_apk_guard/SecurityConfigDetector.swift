import Foundation

struct SecurityConfigDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum SecurityConfigDetector {

    static func detect() -> SecurityConfigDetectionResult {
        var evidence: [String] = []

        guard
            let infoDictionary = Bundle.main.infoDictionary
        else {
            return SecurityConfigDetectionResult(
                detected: false,
                confidence: 60,
                evidence: []
            )
        }

        if let ats = infoDictionary["NSAppTransportSecurity"]
            as? [String: Any] {

            if ats["NSAllowsArbitraryLoads"] as? Bool == true {
                evidence.append(
                    "NSAppTransportSecurity.NSAllowsArbitraryLoads=true"
                )
            }

            if ats["NSAllowsArbitraryLoadsForMedia"] as? Bool == true {
                evidence.append(
                    "NSAppTransportSecurity.NSAllowsArbitraryLoadsForMedia=true"
                )
            }

            if ats["NSAllowsArbitraryLoadsInWebContent"] as? Bool == true {
                evidence.append(
                    "NSAppTransportSecurity.NSAllowsArbitraryLoadsInWebContent=true"
                )
            }
        }

        return SecurityConfigDetectionResult(
            detected: !evidence.isEmpty,
            confidence: evidence.isEmpty ? 90 : 95,
            evidence: evidence
        )
    }
}
