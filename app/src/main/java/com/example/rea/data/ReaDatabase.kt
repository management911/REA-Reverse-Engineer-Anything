package com.example.rea.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "target_sessions")
data class TargetSessionEntity(
    @PrimaryKey val sessionId: String,
    val targetName: String,
    val formatName: String,
    val formatBadge: String,
    val sizeBytes: Long,
    val sha256: String,
    val entropy: Double,
    val architecture: String,
    val cacheFilePath: String,
    val analyzedAtMillis: Long
)

@Entity(tableName = "pinned_evidence")
data class PinnedEvidenceEntity(
    @PrimaryKey val id: String,
    val sessionSha256: String,
    val targetName: String,
    val title: String,
    val detail: String,
    val provenance: String,
    val createdAtMillis: Long
)

@Dao
interface ReaDao {
    @Query("SELECT * FROM target_sessions ORDER BY analyzedAtMillis DESC LIMIT 30")
    fun observeRecentSessions(): Flow<List<TargetSessionEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertSession(session: TargetSessionEntity)

    @Query("DELETE FROM target_sessions WHERE sessionId = :sessionId")
    suspend fun deleteSession(sessionId: String)

    @Query("DELETE FROM target_sessions")
    suspend fun clearAllSessions()

    @Query("SELECT * FROM pinned_evidence ORDER BY createdAtMillis DESC")
    fun observePinnedEvidence(): Flow<List<PinnedEvidenceEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertPinnedEvidence(item: PinnedEvidenceEntity)

    @Query("DELETE FROM pinned_evidence WHERE id = :id")
    suspend fun deletePinnedEvidence(id: String)
}

@Database(
    entities = [TargetSessionEntity::class, PinnedEvidenceEntity::class],
    version = 1,
    exportSchema = false
)
abstract class ReaDatabase : RoomDatabase() {
    abstract fun reaDao(): ReaDao

    companion object {
        @Volatile
        private var INSTANCE: ReaDatabase? = null

        fun getInstance(context: Context): ReaDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    ReaDatabase::class.java,
                    "rea_inspector.db"
                ).build().also { INSTANCE = it }
            }
        }
    }
}
