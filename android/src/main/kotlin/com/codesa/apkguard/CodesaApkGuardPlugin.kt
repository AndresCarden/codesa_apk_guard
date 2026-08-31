package com.codesa.apkguard

import android.app.Activity
import android.content.Context
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

class CodesaApkGuardPlugin :
    FlutterPlugin,
    MethodChannel.MethodCallHandler,
    ActivityAware {

    private lateinit var channel: MethodChannel
    private lateinit var context: Context

    private var activity: Activity? = null

    override fun onAttachedToEngine(
        binding: FlutterPlugin.FlutterPluginBinding
    ) {
        context = binding.applicationContext

        channel = MethodChannel(
            binding.binaryMessenger,
            "codesa_apk_guard"
        )

        channel.setMethodCallHandler(this)
    }

    override fun onMethodCall(
        call: MethodCall,
        result: MethodChannel.Result
    ) {
        when (call.method) {

            "check" -> {
                val config = parseConfig(call.arguments)

                result.success(
                    reportToMap(
                        ApkGuard.check(
                            context,
                            config
                        )
                    )
                )
            }

            "enforce" -> {
                val config = parseConfig(call.arguments)

                val currentActivity = activity

                val report = if (currentActivity != null) {
                    GuardEnforcer.enforce(
                        currentActivity,
                        config
                    )
                } else {
                    ApkGuard.check(
                        context,
                        config
                    )
                }

                result.success(
                    reportToMap(report)
                )
            }

            else -> result.notImplemented()
        }
    }

    private fun parseConfig(
        arguments: Any?
    ): ApkGuardConfig {

        val map =
            arguments as? Map<*, *>
                ?: emptyMap<String, Any?>()

        val checks =
            (map["checks"] as? List<*>)
                ?.mapNotNull { value ->
                    (value as? String)?.let {
                        runCatching {
                            ThreatType.valueOf(it)
                        }.getOrNull()
                    }
                }
                ?.toSet()
                ?: ThreatType.entries.toSet()

        val signing =
            (map["expectedSigningSha256"] as? List<*>)
                ?.filterIsInstance<String>()
                ?.map { it.uppercase() }
                ?.toSet()
                ?: emptySet()

        val dexHashes =
            (map["expectedDexSha256"] as? List<*>)
                ?.filterIsInstance<String>()
                ?.map { it.uppercase() }
                ?.toSet()
                ?: emptySet()

        val installers =
            (map["expectedInstallerPackages"] as? List<*>)
                ?.filterIsInstance<String>()
                ?.toSet()
                ?: ApkGuardConfig().expectedInstallerPackages

        return ApkGuardConfig(
            blockOnDetection =
                map["blockOnDetection"] == true,

            checks = checks,

            expectedSigningSha256 = signing,

            expectedDexSha256 = dexHashes,

            expectedInstallerPackages = installers
        )
    }

    private fun reportToMap(
        report: GuardReport
    ): Map<String, Any> {

        return mapOf(
            "safe" to report.safe,
            "findings" to report.findings.map {
                mapOf(
                    "type" to it.type.name,
                    "detected" to it.detected,
                    "confidence" to it.confidence,
                    "severity" to it.severity.name,
                    "details" to it.details
                )
            }
        )
    }

    // ---------------------------------------------------------
    // ActivityAware
    // ---------------------------------------------------------

    override fun onAttachedToActivity(
        binding: ActivityPluginBinding
    ) {
        activity = binding.activity
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(
        binding: ActivityPluginBinding
    ) {
        activity = binding.activity
    }

    override fun onDetachedFromActivity() {
        activity = null
    }

    // ---------------------------------------------------------
    // FlutterPlugin
    // ---------------------------------------------------------

    override fun onDetachedFromEngine(
        binding: FlutterPlugin.FlutterPluginBinding
    ) {
        channel.setMethodCallHandler(null)
        activity = null
    }
}
