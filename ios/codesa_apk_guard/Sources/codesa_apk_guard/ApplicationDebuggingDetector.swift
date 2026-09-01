import Foundation
import Darwin

struct ApplicationDebuggingDetectionResult {
    let detected: Bool
    let confidence: Int
    let evidence: [String]
}

enum ApplicationDebuggingDetector {

    static func detect() -> ApplicationDebuggingDetectionResult {

        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride

        var mib: [Int32] = [
            CTL_KERN,
            KERN_PROC,
            KERN_PROC_PID,
            getpid()
        ]

        let result = mib.withUnsafeMutableBufferPointer { pointer in
            sysctl(
                pointer.baseAddress,
                u_int(pointer.count),
                &info,
                &size,
                nil,
                0
            )
        }

        guard result == 0 else {
            return ApplicationDebuggingDetectionResult(
                detected: false,
                confidence: 0,
                evidence: [
                    "No fue posible consultar el estado de depuración del proceso."
                ]
            )
        }

        let isTraced =
            (info.kp_proc.p_flag & P_TRACED) != 0

        if isTraced {
            return ApplicationDebuggingDetectionResult(
                detected: true,
                confidence: 100,
                evidence: [
                    "El proceso está siendo trazado por un debugger."
                ]
            )
        }

        return ApplicationDebuggingDetectionResult(
            detected: false,
            confidence: 100,
            evidence: [
                "No se detectó un debugger adjunto al proceso."
            ]
        )
    }
}
