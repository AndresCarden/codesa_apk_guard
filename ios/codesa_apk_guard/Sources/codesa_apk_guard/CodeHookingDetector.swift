import Foundation
import MachO

struct CodeHookingDetectionResult {
    let detected: Bool
    let evidence: [String]
}

enum CodeHookingDetector {

    private static let suspiciousImageFragments: [String] = [
        "frida",
        "fridagadget",
        "substrate",
        "mobilesubstrate",
        "substitute",
        "libhooker",
        "ellekit",
        "rocketbootstrap"
    ]

    static func detect() -> CodeHookingDetectionResult {
        var evidence: [String] = []

        let imageCount = _dyld_image_count()

        for index in 0..<imageCount {
            guard let imageNamePointer = _dyld_get_image_name(index) else {
                continue
            }

            let imageName = String(cString: imageNamePointer)
            let lowercaseImageName = imageName.lowercased()

            for fragment in suspiciousImageFragments {
                if lowercaseImageName.contains(fragment) {
                    evidence.append(imageName)
                    break
                }
            }
        }

        let uniqueEvidence = Array(Set(evidence)).sorted()

        return CodeHookingDetectionResult(
            detected: !uniqueEvidence.isEmpty,
            evidence: uniqueEvidence
        )
    }
}
