package dev.bloodstone.av.scan

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import dev.bloodstone.av.MainActivity
import dev.bloodstone.av.R
import dev.bloodstone.av.data.Prefs
import dev.bloodstone.av.data.ScanStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

/** Runs a scan (installed apps + chosen folders, or all shared storage for a full scan) for manual and scheduled scans. */
class ScanWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val scheduled = inputData.getBoolean(KEY_SCHEDULED, false)
        var last = 0L
        val full = inputData.getBoolean(KEY_FULL, false)
        val result = DeviceScanner(applicationContext).scanAll(scheduled, full) { text ->
            val now = System.currentTimeMillis()
            if (now - last > 250) { last = now; setProgressAsync(workDataOf(KEY_PROGRESS to text)) }
        }
        ScanStore(storeFile(applicationContext)).save(result)
        if (scheduled && (result.threats > 0 || result.toReview > 0 || result.quarantined > 0)) notify(applicationContext, result.threats + result.toReview, result.quarantined)
        Result.success()
    }

    companion object {
        const val KEY_PROGRESS = "progress"
        const val KEY_SCHEDULED = "scheduled"
        const val KEY_FULL = "full"
        const val MANUAL = "manual_scan"
        const val PERIODIC = "scheduled_scan"
        private const val CHANNEL = "scan_results"

        fun storeFile(ctx: Context) = File(ctx.filesDir, "last_scan.json")

        fun scanNow(ctx: Context, full: Boolean = false) {
            val req = OneTimeWorkRequestBuilder<ScanWorker>().setInputData(workDataOf(KEY_FULL to full)).build()
            WorkManager.getInstance(ctx).enqueueUniqueWork(MANUAL, ExistingWorkPolicy.KEEP, req)
        }

        /**
         * Applies the scheduled-scan setting. When on, the first scan runs right away and then
         * repeats every interval (re-enqueued so a new interval also starts with a fresh scan).
         */
        fun applySchedule(ctx: Context) {
            val p = Prefs(ctx)
            val wm = WorkManager.getInstance(ctx)
            if (!p.scheduleEnabled) {
                wm.cancelUniqueWork(PERIODIC)
                return
            }
            val req = PeriodicWorkRequestBuilder<ScanWorker>(p.intervalMinutes.toLong(), TimeUnit.MINUTES)
                .setInputData(workDataOf(KEY_SCHEDULED to true))
                .build()
            wm.enqueueUniquePeriodicWork(PERIODIC, ExistingPeriodicWorkPolicy.CANCEL_AND_REENQUEUE, req)
        }

        private fun notify(ctx: Context, needAttention: Int, quarantined: Int) {
            if (Build.VERSION.SDK_INT >= 33 &&
                ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) return
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "Scan results", NotificationManager.IMPORTANCE_DEFAULT))
            val text = buildList {
                if (needAttention > 0) add("$needAttention ${if (needAttention == 1) "item needs" else "items need"} your review")
                if (quarantined > 0) add("$quarantined moved to quarantine")
            }.joinToString(" · ")
            val open = PendingIntent.getActivity(
                ctx, 0, Intent(ctx, MainActivity::class.java).putExtra(MainActivity.EXTRA_TAB, "scan").addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            val n = NotificationCompat.Builder(ctx, CHANNEL)
                .setSmallIcon(R.drawable.ic_stat_bloodstone)
                .setContentTitle("Scheduled scan finished")
                .setContentText(text)
                .setContentIntent(open)
                .setAutoCancel(true)
                .build()
            runCatching { NotificationManagerCompat.from(ctx).notify(1, n) }
        }
    }
}
