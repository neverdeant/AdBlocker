package com.adblocker.app.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "blocked_domains")
data class BlockedDomainEntity(
    @PrimaryKey val domain: String,
    val source: String = "default", // "default" | "custom" | nombre de la lista importada
    val addedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "block_events")
data class BlockEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val domain: String,
    val timestamp: Long = System.currentTimeMillis()
)
