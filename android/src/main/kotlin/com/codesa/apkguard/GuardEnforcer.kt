package com.codesa.apkguard

import android.app.Activity
import android.content.Context

object GuardEnforcer {
    fun enforce(
        context: Context,
        config: ApkGuardConfig
    ): GuardReport {
        val report = ApkGuard.check(context, config)

        if (!report.safe && config.blockOnDetection && context is Activity) {
            context.finishAffinity()
        }

        return report
    }
}
