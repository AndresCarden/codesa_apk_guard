package com.codesa.apkguard

enum class ThreatType {
    CODE_HOOKING,
    SECURITY_CONFIG_MANIPULATION,
    SOURCE_CODE_MODIFICATION,
    APPLICATION_REPACKAGING,
    APPLICATION_DEBUGGING,
    ROOTED_DEVICE,
    APP_CLONING_ENVIRONMENT,
    MALWARE_CHEAT_TOOL,
    EMULATOR,
    USB_DEBUGGING,
    SPEED_MODIFICATION,
    OTHER
}

enum class ThreatSeverity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
}

data class ThreatFinding(
    val type: ThreatType,
    val detected: Boolean,
    val confidence: Int,
    val severity: ThreatSeverity,
    val details: String
)

data class GuardReport(
    val safe: Boolean,
    val findings: List<ThreatFinding>
)

data class ApkGuardConfig(
    val blockOnDetection: Boolean = false,
    val checks: Set<ThreatType> = ThreatType.entries.toSet(),
    val expectedSigningSha256: Set<String> = emptySet(),
    val expectedDexSha256: Set<String> = emptySet(),
    val expectedInstallerPackages: Set<String> = setOf(
        "com.android.vending",
        "com.google.android.packageinstaller",
        "com.samsung.android.packageinstaller"
    )
)
