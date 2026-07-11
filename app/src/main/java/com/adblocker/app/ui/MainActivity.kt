package com.adblocker.app.ui

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.Manifest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.adblocker.app.data.AppDatabase
import com.adblocker.app.databinding.ActivityMainBinding
import com.adblocker.app.vpn.AdBlockVpnService
import com.adblocker.app.worker.BlocklistUpdateWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Constraints
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var vpnActive = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* no-op, la app funciona igual sin la notificación */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        requestNotificationPermissionIfNeeded()
        schedulePeriodicBlocklistUpdate()
        observeStats()

        binding.switchVpn.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) requestVpnPermissionAndStart() else stopVpnService()
        }
    }

    private fun requestVpnPermissionAndStart() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, AdBlockVpnService::class.java)
        ContextCompat.startForegroundService(this, intent)
        vpnActive = true
        binding.statusText.text = getString(com.adblocker.app.R.string.status_active)
    }

    private fun stopVpnService() {
        val intent = Intent(this, AdBlockVpnService::class.java).apply {
            action = AdBlockVpnService.ACTION_STOP
        }
        startService(intent)
        vpnActive = false
        binding.statusText.text = getString(com.adblocker.app.R.string.status_inactive)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun schedulePeriodicBlocklistUpdate() {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.UNMETERED)
            .build()

        val request = PeriodicWorkRequestBuilder<BlocklistUpdateWorker>(1, TimeUnit.DAYS)
            .setConstraints(constraints)
            .build()

        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            BlocklistUpdateWorker.WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            request
        )
    }

    private fun observeStats() {
        val dao = AppDatabase.getInstance(this).blockedDomainDao()
        lifecycleScope.launch {
            dao.getDomainCount().collect { count ->
                binding.domainCountText.text = getString(com.adblocker.app.R.string.domains_in_list, count)
            }
        }
        lifecycleScope.launch {
            val since = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(1)
            dao.getBlockCountSince(since).collect { count ->
                binding.blockedTodayText.text = getString(com.adblocker.app.R.string.blocked_today, count)
            }
        }
    }
}
