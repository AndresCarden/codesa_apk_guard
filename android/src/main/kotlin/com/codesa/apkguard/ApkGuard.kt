package com.codesa.apkguard

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Debug
import android.provider.Settings
import java.io.File
import java.security.MessageDigest
import kotlin.math.abs

object ApkGuard {

    private val hookingIndicators = listOf(
        "frida", "frida-agent", "frida-gadget", "gum-js-loop",
        "xposed", "lsposed", "edxposed", "substrate", "riru", "zygisk"
    )

    private val hookingClasses = listOf(
        "de.robv.android.xposed.XposedBridge",
        "org.lsposed.lspd"
    )

    private val cloningIndicators = listOf(
        "virtualapp",
        "virtualxposed",
        "parallelspace",
        "dualspace",
        "dual space",
        "vmos",
        "f1vm",
        "x8sandbox",
        "x8 sandbox"
    )

    private val rootPaths = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/su/bin/su", "/data/adb/magisk", "/sbin/.magisk"
    )

    private val cheatPackages = setOf(
        "com.cih.game_cih",
        "org.sbtools.gamehack",
        "com.chelpus.lackypatch"
    )

    fun check(
        context: Context,
        config: ApkGuardConfig = ApkGuardConfig()
    ): GuardReport {
        val findings = mutableListOf<ThreatFinding>()

        fun add(type: ThreatType, finding: ThreatFinding) {
            if (type in config.checks) findings += finding
        }

        add(ThreatType.CODE_HOOKING, detectHooking(context))
        add(ThreatType.SECURITY_CONFIG_MANIPULATION, detectSecurityConfig(context))
        add(ThreatType.SOURCE_CODE_MODIFICATION, detectSourceModification(context, config))
        add(ThreatType.APPLICATION_REPACKAGING, detectRepackaging(context, config))
        add(ThreatType.APPLICATION_DEBUGGING, detectDebugging(context))
        add(ThreatType.ROOTED_DEVICE, detectRoot())
        add(ThreatType.APP_CLONING_ENVIRONMENT, detectCloning(context))
        add(ThreatType.MALWARE_CHEAT_TOOL, detectCheatTools(context))
        add(ThreatType.EMULATOR, detectEmulator())
        add(ThreatType.USB_DEBUGGING, detectUsbDebugging(context))
        add(ThreatType.SPEED_MODIFICATION, detectSpeedModification())
        add(
            ThreatType.OTHER,
            ThreatFinding(
                ThreatType.OTHER, false, 0, ThreatSeverity.INFO,
                "No additional checks triggered"
            )
        )

        return GuardReport(
            safe = findings.none { it.detected },
            findings = findings
        )
    }

    private fun detectHooking(context: Context): ThreatFinding {
        val evidence = linkedSetOf<String>()

        try {
            val maps = File("/proc/self/maps")
                .takeIf { it.canRead() }
                ?.readText()
                ?.lowercase()
                .orEmpty()

            hookingIndicators.forEach {
                if (maps.contains(it)) evidence += "memory:$it"
            }
        } catch (_: Throwable) {}

        try {
            val stack = Throwable().stackTraceToString().lowercase()
            hookingIndicators
                .filter { it != "zygisk" && it != "riru" }
                .forEach {
                    if (stack.contains(it)) evidence += "stack:$it"
                }
        } catch (_: Throwable) {}

        hookingClasses.forEach { className ->
            try {
                Class.forName(className, false, context.classLoader)
                evidence += "class:$className"
            } catch (_: Throwable) {}
        }

        val detected = evidence.isNotEmpty()
        val confidence = when {
            evidence.any { it.startsWith("class:") } -> 98
            evidence.count { it.startsWith("memory:") } >= 2 -> 95
            evidence.any { it.startsWith("memory:") } -> 90
            evidence.any { it.startsWith("stack:") } -> 85
            else -> 0
        }

        return ThreatFinding(
            ThreatType.CODE_HOOKING,
            detected,
            confidence,
            if (detected) ThreatSeverity.CRITICAL else ThreatSeverity.INFO,
            if (detected) {
                "Hooking indicators: ${evidence.joinToString(", ")}"
            } else {
                "No common code hooking indicators detected"
            }
        )
    }

    private fun detectSecurityConfig(context: Context): ThreatFinding {
        val evidence = linkedSetOf<String>()

        // ----------------------------------------------------
        // 1. Cleartext traffic
        //
        // Para aplicaciones modernas esperamos que el tráfico
        // HTTP sin TLS esté deshabilitado.
        // ----------------------------------------------------
        val cleartextPermitted =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                try {
                    android.security.NetworkSecurityPolicy
                        .getInstance()
                        .isCleartextTrafficPermitted
                } catch (_: Throwable) {
                    false
                }
            } else {
                false
            }

        if (cleartextPermitted) {
            evidence += "Cleartext network traffic is permitted"
        }

        // ----------------------------------------------------
        // 2. testOnly
        //
        // Una APK marcada como testOnly no corresponde a una
        // distribución productiva normal.
        // ----------------------------------------------------
        val testOnly =
            (context.applicationInfo.flags and
                ApplicationInfo.FLAG_TEST_ONLY) != 0

        if (testOnly) {
            evidence += "Application is marked testOnly"
        }

        // ----------------------------------------------------
        // 3. allowBackup
        //
        // Para la baseline endurecida de APK Guard esperamos
        // que el backup de datos de aplicación esté desactivado.
        // ----------------------------------------------------
        val allowBackup =
            (context.applicationInfo.flags and
                ApplicationInfo.FLAG_ALLOW_BACKUP) != 0

        if (allowBackup) {
            evidence += "Application data backup is permitted"
        }

        val detected = evidence.isNotEmpty()

        val confidence = when {
            cleartextPermitted && testOnly -> 95
            cleartextPermitted -> 90
            testOnly -> 90
            allowBackup -> 80
            else -> 0
        }

        return ThreatFinding(
            ThreatType.SECURITY_CONFIG_MANIPULATION,
            detected,
            confidence,
            if (detected) {
                ThreatSeverity.HIGH
            } else {
                ThreatSeverity.INFO
            },
            if (detected) {
                "Security configuration weakened: " +
                    evidence.joinToString(", ")
            } else {
                "Runtime security configuration matches hardened baseline"
            }
        )
    }

    private fun detectSourceModification(
        context: Context,
        config: ApkGuardConfig
    ): ThreatFinding {
        if (config.expectedDexSha256.isEmpty()) {
            return ThreatFinding(
                ThreatType.SOURCE_CODE_MODIFICATION,
                false,
                0,
                ThreatSeverity.INFO,
                "Expected DEX hashes are not configured"
            )
        }

        val currentDexHashes = dexSha256(context)

        if (currentDexHashes.isEmpty()) {
            return ThreatFinding(
                ThreatType.SOURCE_CODE_MODIFICATION,
                true,
                85,
                ThreatSeverity.HIGH,
                "Unable to read DEX integrity information from installed APK"
            )
        }

        val unexpectedHashes =
            currentDexHashes.filterNot { it in config.expectedDexSha256 }

        val expectedMissing =
            config.expectedDexSha256.filterNot { it in currentDexHashes }

        val detected =
            unexpectedHashes.isNotEmpty() ||
                expectedMissing.isNotEmpty()

        val details = if (detected) {
            buildList {
                if (unexpectedHashes.isNotEmpty()) {
                    add(
                        "Unexpected DEX hash(es): " +
                            unexpectedHashes.joinToString(", ")
                    )
                }

                if (expectedMissing.isNotEmpty()) {
                    add(
                        "Expected DEX hash(es) missing: " +
                            expectedMissing.joinToString(", ")
                    )
                }
            }.joinToString(" | ")
        } else {
            "DEX integrity matches trusted baseline"
        }

        return ThreatFinding(
            ThreatType.SOURCE_CODE_MODIFICATION,
            detected,
            if (detected) 98 else 0,
            if (detected) {
                ThreatSeverity.CRITICAL
            } else {
                ThreatSeverity.INFO
            },
            details
        )
    }

    private fun dexSha256(context: Context): Set<String> {
        return try {
            val apkPath = context.applicationInfo.sourceDir
            val apkFile = File(apkPath)

            if (!apkFile.exists() || !apkFile.canRead()) {
                return emptySet()
            }

            java.util.zip.ZipFile(apkFile).use { zip ->
                zip.entries()
                    .asSequence()
                    .filter { entry ->
                        !entry.isDirectory &&
                            Regex("""classes\d*\.dex""")
                                .matches(entry.name)
                    }
                    .sortedBy { it.name }
                    .map { entry ->
                        zip.getInputStream(entry).use { input ->
                            val digest =
                                MessageDigest.getInstance("SHA-256")

                            val buffer = ByteArray(8192)

                            while (true) {
                                val read = input.read(buffer)

                                if (read <= 0) {
                                    break
                                }

                                digest.update(buffer, 0, read)
                            }

                            digest.digest()
                                .joinToString("") { byte ->
                                    "%02X".format(byte)
                                }
                        }
                    }
                    .toSet()
            }
        } catch (_: Throwable) {
            emptySet()
        }
    }

    private fun detectRepackaging(
        context: Context,
        config: ApkGuardConfig
    ): ThreatFinding {
        val currentSignatures = signingSha256(context)

        val signatureConfigured =
            config.expectedSigningSha256.isNotEmpty()

        val signatureUnavailable =
            signatureConfigured && currentSignatures.isEmpty()

        val signatureMismatch =
            signatureConfigured &&
                currentSignatures.isNotEmpty() &&
                currentSignatures.none {
                    it in config.expectedSigningSha256
                }

        val installer = try {
            if (Build.VERSION.SDK_INT >= 30) {
                context.packageManager
                    .getInstallSourceInfo(context.packageName)
                    .installingPackageName
            } else {
                @Suppress("DEPRECATION")
                context.packageManager
                    .getInstallerPackageName(context.packageName)
            }
        } catch (_: Throwable) {
            null
        }

        val installerUnexpected =
            installer != null &&
                config.expectedInstallerPackages.isNotEmpty() &&
                installer !in config.expectedInstallerPackages

        val detected =
            signatureMismatch || installerUnexpected

        val confidence = when {
            signatureMismatch -> 99
            installerUnexpected -> 60
            else -> 0
        }

        val severity = when {
            signatureMismatch -> ThreatSeverity.CRITICAL
            installerUnexpected -> ThreatSeverity.HIGH
            else -> ThreatSeverity.INFO
        }

        val details = buildList {
            if (signatureMismatch) {
                add("Untrusted signing certificate")
            }

            if (installerUnexpected) {
                add("Unexpected installer=$installer")
            }

            if (!detected && signatureUnavailable) {
                add("Unable to read application signing certificate")
            }

            if (!detected &&
                !signatureUnavailable &&
                signatureConfigured
            ) {
                add("Signing certificate matches trusted build")
            }

            if (!detected &&
                installer != null &&
                config.expectedInstallerPackages.isNotEmpty()
            ) {
                add("Installer source is trusted: $installer")
            }

            if (isEmpty()) {
                add("No repackaging indicator detected")
            }
        }.joinToString(", ")

        return ThreatFinding(
            ThreatType.APPLICATION_REPACKAGING,
            detected,
            confidence,
            severity,
            details
        )
    }

    private fun detectDebugging(context: Context): ThreatFinding {
        val appDebuggable =
            (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val debugger = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val detected = appDebuggable || debugger

        return ThreatFinding(
            ThreatType.APPLICATION_DEBUGGING,
            detected,
            when {
                debugger -> 100
                appDebuggable -> 75
                else -> 0
            },
            if (detected) ThreatSeverity.HIGH else ThreatSeverity.INFO,
            if (detected) "Debugger/debuggable state detected" else "Debugger not detected"
        )
    }

    private fun detectRoot(): ThreatFinding {
        val evidence = linkedSetOf<String>()

        // ---------------------------------------------------------
        // 1. Root artifacts visible from the application sandbox
        // ---------------------------------------------------------

        rootPaths.forEach { path ->
            try {
                if (File(path).exists()) {
                    evidence += "path:$path"
                }
            } catch (_: Throwable) {}
        }

        // ---------------------------------------------------------
        // 2. Build security indicators
        // ---------------------------------------------------------

        val tags = Build.TAGS.orEmpty()
        val buildType = Build.TYPE.orEmpty()

        val testKeys =
            tags.contains(
                "test-keys",
                ignoreCase = true
            )

        val devKeys =
            tags.contains(
                "dev-keys",
                ignoreCase = true
            )

        val userDebug =
            buildType.equals(
                "userdebug",
                ignoreCase = true
            )

        if (testKeys) {
            evidence += "build:test-keys"
        }

        // userdebug + dev-keys is treated as a weaker
        // root-capable/development environment indicator.
        if (userDebug && devKeys) {
            evidence += "build:userdebug+dev-keys"
        }

        // ---------------------------------------------------------
        // 3. Try resolving su through application's PATH
        // ---------------------------------------------------------

        try {
            val process = Runtime.getRuntime().exec(
                arrayOf("which", "su")
            )

            val suPath = process.inputStream
                .bufferedReader()
                .use { it.readLine() }
                ?.trim()
                .orEmpty()

            if (suPath.isNotEmpty()) {
                evidence += "which:su=$suPath"
            }

            process.destroy()
        } catch (_: Throwable) {}

        // ---------------------------------------------------------
        // 4. Strongest check: can THIS application obtain UID 0?
        // ---------------------------------------------------------

        val suCandidates = listOf(
            "/system/xbin/su",
            "/system/bin/su",
            "/sbin/su",
            "/su/bin/su",
            "su"
        )

        for (candidate in suCandidates) {
            try {
                val process = ProcessBuilder(
                    candidate,
                    "0",
                    "id"
                )
                    .redirectErrorStream(true)
                    .start()

                val finished = process.waitFor(
                    2,
                    java.util.concurrent.TimeUnit.SECONDS
                )

                if (!finished) {
                    process.destroyForcibly()
                    continue
                }

                val output = process.inputStream
                    .bufferedReader()
                    .use { it.readText() }
                    .trim()

                if (
                    output.contains("uid=0(") ||
                    output.contains("uid=0 ")
                ) {
                    evidence += "root-shell:$candidate"
                    break
                }
            } catch (_: Throwable) {}
        }

        // ---------------------------------------------------------
        // 5. Classification
        // ---------------------------------------------------------

        val rootShell =
            evidence.any {
                it.startsWith("root-shell:")
            }

        val magisk =
            evidence.any {
                it.contains(
                    "magisk",
                    ignoreCase = true
                )
            }

        val suVisible =
            evidence.any {
                it.startsWith("path:") ||
                    it.startsWith("which:su=")
            }

        val developmentRootEnvironment =
            evidence.contains(
                "build:userdebug+dev-keys"
            )

        val detected =
            rootShell ||
                magisk ||
                suVisible ||
                testKeys ||
                developmentRootEnvironment

        val confidence = when {
            rootShell -> 100
            magisk -> 98
            suVisible -> 95
            testKeys -> 75
            developmentRootEnvironment -> 65
            else -> 0
        }

        val severity = when {
            rootShell -> ThreatSeverity.CRITICAL
            magisk || suVisible -> ThreatSeverity.HIGH
            testKeys ||
                developmentRootEnvironment ->
                ThreatSeverity.MEDIUM
            else -> ThreatSeverity.INFO
        }

        val details = when {
            rootShell -> {
                "Confirmed root capability: " +
                    evidence.joinToString(", ")
            }

            detected -> {
                "Root-risk environment indicators: " +
                    evidence.joinToString(", ")
            }

            else -> {
                "No common root indicator detected"
            }
        }

        return ThreatFinding(
            ThreatType.ROOTED_DEVICE,
            detected,
            confidence,
            severity,
            details
        )
    }

    private fun detectCloning(
        context: Context
    ): ThreatFinding {
        val evidence = linkedSetOf<String>()

        val packageName = context.packageName
        val appInfo = context.applicationInfo

        // ---------------------------------------------------------
        // 1. Package identity consistency
        // ---------------------------------------------------------

        if (
            appInfo.packageName.isNotEmpty() &&
            appInfo.packageName != packageName
        ) {
            evidence +=
                "package-mismatch:" +
                    "${appInfo.packageName}!=$packageName"
        }

        // ---------------------------------------------------------
        // 2. UID consistency
        // ---------------------------------------------------------

        try {
            val packageInfo =
                context.packageManager.getApplicationInfo(
                    packageName,
                    0
                )

            val runtimeUid = android.os.Process.myUid()

            if (packageInfo.uid != runtimeUid) {
                evidence +=
                    "uid-mismatch:" +
                        "${packageInfo.uid}!=$runtimeUid"
            }
        } catch (_: Throwable) {
            evidence += "package-manager-identity-unavailable"
        }

        // ---------------------------------------------------------
        // 3. Sandbox path consistency
        // ---------------------------------------------------------

        val dataDir = appInfo.dataDir.orEmpty()

        if (
            dataDir.isNotEmpty() &&
            !dataDir.contains(packageName)
        ) {
            evidence += "unexpected-data-dir:$dataDir"
        }

        val sandboxPaths = listOf(
            context.filesDir?.absolutePath,
            context.cacheDir?.absolutePath,
            context.noBackupFilesDir?.absolutePath
        )
            .filterNotNull()
            .filter { it.isNotEmpty() }

        if (dataDir.isNotEmpty()) {
            sandboxPaths.forEach { path ->
                if (!path.startsWith(dataDir)) {
                    evidence +=
                        "sandbox-path-outside-data-dir:$path"
                }
            }
        }

        // ---------------------------------------------------------
        // 4. Virtualization framework traces in this process
        // ---------------------------------------------------------

        try {
            val mapsFile = File("/proc/self/maps")

            val maps = if (mapsFile.canRead()) {
                mapsFile.readText().lowercase()
            } else {
                ""
            }

            cloningIndicators.forEach { indicator ->
                if (maps.contains(indicator)) {
                    evidence +=
                        "virtualization-memory:$indicator"
                }
            }
        } catch (_: Throwable) {}

        // ---------------------------------------------------------
        // 5. Classification
        // ---------------------------------------------------------

        val virtualizationEvidence =
            evidence.any {
                it.startsWith(
                    "virtualization-memory:"
                )
            }

        val identityMismatch =
            evidence.any {
                it.startsWith("package-mismatch:") ||
                    it.startsWith("uid-mismatch:")
            }

        val sandboxMismatch =
            evidence.any {
                it.startsWith("unexpected-data-dir:") ||
                    it.startsWith(
                        "sandbox-path-outside-data-dir:"
                    )
            }

        val detected =
            virtualizationEvidence ||
                identityMismatch ||
                sandboxMismatch

        val confidence = when {
            virtualizationEvidence &&
                identityMismatch -> 98

            virtualizationEvidence -> 95

            identityMismatch -> 90

            sandboxMismatch -> 75

            else -> 0
        }

        val severity = when {
            virtualizationEvidence ||
                identityMismatch ->
                ThreatSeverity.HIGH

            sandboxMismatch ->
                ThreatSeverity.MEDIUM

            else ->
                ThreatSeverity.INFO
        }

        val details = if (detected) {
            "App cloning/virtualization indicators: " +
                evidence.joinToString(", ")
        } else {
            "No common app cloning indicator detected"
        }

        return ThreatFinding(
            ThreatType.APP_CLONING_ENVIRONMENT,
            detected,
            confidence,
            severity,
            details
        )
    }

    private fun detectCheatTools(
        context: Context
    ): ThreatFinding {
        val evidence = linkedSetOf<String>()

        cheatPackages.forEach { packageName ->
            try {
                context.packageManager.getPackageInfo(
                    packageName,
                    0
                )

                evidence += "package:$packageName"
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                // Package not installed or not visible.
            } catch (_: Throwable) {
                // Do not convert an unavailable package query
                // into a malware detection.
            }
        }

        val detected = evidence.isNotEmpty()

        val confidence = when {
            evidence.size >= 2 -> 95
            evidence.size == 1 -> 90
            else -> 0
        }

        return ThreatFinding(
            ThreatType.MALWARE_CHEAT_TOOL,
            detected,
            confidence,
            if (detected) {
                ThreatSeverity.HIGH
            } else {
                ThreatSeverity.INFO
            },
            if (detected) {
                "Known cheat/tamper tool package detected: " +
                    evidence.joinToString(", ")
            } else {
                "No listed cheat/tamper tool package detected"
            }
        )
    }

    private fun getSystemProperty(key: String): String {
        return try {
            val process = ProcessBuilder("getprop", key)
                .redirectErrorStream(true)
                .start()

            val finished = process.waitFor(
                500,
                java.util.concurrent.TimeUnit.MILLISECONDS
            )

            if (!finished) {
                process.destroyForcibly()
                ""
            } else {
                process.inputStream
                    .bufferedReader()
                    .use { it.readText().trim() }
            }
        } catch (_: Throwable) {
            ""
        }
    }

    private fun detectEmulator(): ThreatFinding {
        val evidence = linkedSetOf<String>()

        // Standard Android emulator / Genymotion indicators.
        if (
            Build.FINGERPRINT.startsWith("generic") ||
            Build.FINGERPRINT.contains("emulator", true)
        ) {
            evidence += "build:fingerprint"
        }

        if (
            Build.MODEL.contains("google_sdk", true) ||
            Build.MODEL.contains("Emulator", true) ||
            Build.MODEL.contains("Android SDK built for", true)
        ) {
            evidence += "build:model"
        }

        if (Build.MANUFACTURER.contains("Genymotion", true)) {
            evidence += "build:genymotion"
        }

        if (
            Build.HARDWARE.contains("goldfish", true) ||
            Build.HARDWARE.contains("ranchu", true)
        ) {
            evidence += "build:hardware"
        }

        if (
            Build.PRODUCT.contains("sdk", true) ||
            Build.PRODUCT.contains("emulator", true)
        ) {
            evidence += "build:product"
        }

        // BlueStacks-specific/runtime indicators.
        val bstImePort = getSystemProperty("ro.bst.ime_listener_port")
        val eglHardware = getSystemProperty("ro.hardware.egl")
        val mountSfBoot = getSystemProperty("ro.boottime.mountsf")

        val blueStacksSpecific = bstImePort.isNotBlank()

        if (blueStacksSpecific) {
            evidence += "bluestacks:ro.bst.ime_listener_port"
        }

        if (eglHardware.equals("emulation", ignoreCase = true)) {
            evidence += "runtime:egl-emulation"
        }

        if (mountSfBoot.isNotBlank()) {
            evidence += "runtime:mountsf"
        }

        val buildIndicators = evidence.count { it.startsWith("build:") }

        val detected =
            blueStacksSpecific ||
            buildIndicators >= 2 ||
            (
                evidence.contains("runtime:egl-emulation") &&
                evidence.contains("runtime:mountsf")
            )

        val confidence = when {
            blueStacksSpecific -> 99
            evidence.contains("runtime:egl-emulation") &&
                evidence.contains("runtime:mountsf") -> 95
            buildIndicators >= 3 -> 90
            buildIndicators >= 2 -> 80
            else -> 0
        }

        return ThreatFinding(
            ThreatType.EMULATOR,
            detected,
            confidence,
            if (detected) ThreatSeverity.MEDIUM else ThreatSeverity.INFO,
            if (detected) {
                "Emulator indicators detected: ${evidence.joinToString(", ")}"
            } else {
                "No strong emulator fingerprint detected"
            }
        )
    }

    private fun detectUsbDebugging(context: Context): ThreatFinding {
        val adb = try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.ADB_ENABLED,
                0
            ) == 1
        } catch (_: Throwable) {
            false
        }

        return ThreatFinding(
            ThreatType.USB_DEBUGGING,
            adb,
            if (adb) 80 else 0,
            if (adb) ThreatSeverity.MEDIUM else ThreatSeverity.INFO,
            if (adb) "ADB/USB debugging is enabled" else "ADB is disabled"
        )
    }

    private fun detectSpeedModification(): ThreatFinding {
        return try {
            val wallStart = System.currentTimeMillis()
            val monoStart = android.os.SystemClock.elapsedRealtime()
            Thread.sleep(40)
            val drift = abs(
                (System.currentTimeMillis() - wallStart) -
                    (android.os.SystemClock.elapsedRealtime() - monoStart)
            )

            val detected = drift > 250

            ThreatFinding(
                ThreatType.SPEED_MODIFICATION,
                detected,
                if (detected) 40 else 0,
                if (detected) ThreatSeverity.MEDIUM else ThreatSeverity.INFO,
                if (detected) {
                    "Abnormal clock drift detected ($drift ms)"
                } else {
                    "No timing anomaly detected"
                }
            )
        } catch (error: Throwable) {
            ThreatFinding(
                ThreatType.SPEED_MODIFICATION,
                false,
                0,
                ThreatSeverity.INFO,
                "Timing check unavailable: ${error.javaClass.simpleName}"
            )
        }
    }

    @Suppress("DEPRECATION")
    private fun signingSha256(context: Context): Set<String> {
        return try {
            val pm = context.packageManager
            val signatures = if (Build.VERSION.SDK_INT >= 28) {
                val info = pm.getPackageInfo(
                    context.packageName,
                    android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signingInfo = info.signingInfo
                if (signingInfo == null) {
                    emptyList()
                } else if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners?.toList().orEmpty()
                } else {
                    signingInfo.signingCertificateHistory?.toList().orEmpty()
                }
            } else {
                pm.getPackageInfo(
                    context.packageName,
                    android.content.pm.PackageManager.GET_SIGNATURES
                ).signatures?.toList().orEmpty()
            }

            signatures.map {
                MessageDigest.getInstance("SHA-256")
                    .digest(it.toByteArray())
                    .joinToString("") { byte -> "%02X".format(byte) }
            }.toSet()
        } catch (_: Throwable) {
            emptySet()
        }
    }
}
