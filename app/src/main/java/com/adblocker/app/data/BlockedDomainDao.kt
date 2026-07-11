package com.adblocker.app.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface BlockedDomainDao {

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(domains: List<BlockedDomainEntity>)

    @Query("DELETE FROM blocked_domains WHERE source = :source")
    suspend fun clearBySource(source: String)

    @Query("SELECT domain FROM blocked_domains")
    suspend fun getAllDomains(): List<String>

    @Query("SELECT COUNT(*) FROM blocked_domains")
    fun getDomainCount(): Flow<Int>

    @Insert
    suspend fun logBlockEvent(event: BlockEventEntity)

    @Query("SELECT COUNT(*) FROM block_events WHERE timestamp >= :since")
    fun getBlockCountSince(since: Long): Flow<Int>

    @Query("SELECT domain, COUNT(*) as count FROM block_events GROUP BY domain ORDER BY count DESC LIMIT 20")
    fun getTopBlockedDomains(): Flow<List<DomainCount>>
}

data class DomainCount(val domain: String, val count: Int)
