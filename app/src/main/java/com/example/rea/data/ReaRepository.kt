package com.example.rea.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.rea.engine.BinaryDiffAndPatchEngine
import com.example.rea.engine.BinaryUtils
import com.example.rea.engine.DiffReport
import com.example.rea.engine.ReaAnalysisResult
import com.example.rea.engine.ReverseEngineeringService
import com.example.rea.engine.SqliteAndWebInspectorProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

class ReaRepository(
    private val context: Context,
    private val dao: ReaDao
) {
    private val cacheDir: File by lazy {
        File(context.cacheDir, "rea_targets").apply { mkdirs() }
    }

    val recentSessions: Flow<List<TargetSessionEntity>> = dao.observeRecentSessions()
    val pinnedEvidence: Flow<List<PinnedEvidenceEntity>> = dao.observePinnedEvidence()

    suspend fun inspectUri(uri: Uri): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            val fileName = resolveFileName(uri) ?: "target.bin"
            val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                val maxRead = 48 * 1024 * 1024
                val data = stream.readBytes()
                if (data.size > maxRead) data.copyOf(maxRead) else data
            } ?: error("Unable to open selected file stream.")

            val result = ReverseEngineeringService.analyzeTarget(
                targetName = fileName,
                sourceUriOrPath = uri.toString(),
                bytes = bytes,
                tempDir = cacheDir
            )
            persistSession(result)
            result
        }
    }

    suspend fun inspectHostApk(): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            val apkFile = File(context.packageCodePath)
            val bytes = apkFile.readBytes()
            val result = ReverseEngineeringService.analyzeTarget(
                targetName = "REA-Inspector-Host.apk",
                sourceUriOrPath = apkFile.absolutePath,
                bytes = bytes,
                tempDir = cacheDir
            )
            persistSession(result)
            result
        }
    }

    suspend fun inspectRawInput(targetName: String, rawText: String): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanName = targetName.trim().ifEmpty { "snippet.txt" }
            val parsedHex = BinaryUtils.parseHexStringOrNull(rawText)
            val bytes = parsedHex ?: rawText.toByteArray(Charsets.UTF_8)
            val result = ReverseEngineeringService.analyzeTarget(
                targetName = cleanName,
                sourceUriOrPath = if (parsedHex != null) "hex://inline" else "text://inline",
                bytes = bytes,
                tempDir = cacheDir
            )
            persistSession(result)
            result
        }
    }

    suspend fun inspectWebUrl(rawUrl: String): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            val fetched = SqliteAndWebInspectorProvider.fetchWebTarget(rawUrl)
            val result = ReverseEngineeringService.analyzeTarget(
                targetName = "${fetched.targetName}.web.js",
                sourceUriOrPath = fetched.normalizedUrl,
                bytes = fetched.payloadBytes,
                tempDir = cacheDir
            )
            persistSession(result)
            result
        }
    }

    suspend fun inspectContainerEntry(
        parentResult: ReaAnalysisResult,
        entryPath: String,
        entryBytes: ByteArray
    ): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            val shortName = entryPath.substringAfterLast('/')
            ReverseEngineeringService.analyzeTarget(
                targetName = shortName.ifEmpty { entryPath },
                sourceUriOrPath = "${parentResult.targetName}!/$entryPath",
                bytes = entryBytes,
                parentSessionName = parentResult.targetName,
                tempDir = cacheDir
            )
        }
    }

    suspend fun analyzePatchedBytes(
        original: ReaAnalysisResult,
        patchedBytes: ByteArray
    ): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            ReverseEngineeringService.analyzeTarget(
                targetName = if (original.targetName.startsWith("[Patched]")) original.targetName else "[Patched] ${original.targetName}",
                sourceUriOrPath = original.sourceUriOrPath,
                bytes = patchedBytes,
                parentSessionName = original.parentSessionName,
                tempDir = cacheDir,
                isPatched = true
            )
        }
    }

    suspend fun exportBytesToUri(uri: Uri, bytes: ByteArray): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(bytes)
                out.flush()
            } ?: error("Cannot open output stream.")
        }
    }

    suspend fun diffSessions(left: TargetSessionEntity, right: TargetSessionEntity): Result<DiffReport> = withContext(Dispatchers.IO) {
        runCatching {
            val leftRes = reopenSession(left).getOrThrow()
            val rightRes = reopenSession(right).getOrThrow()
            BinaryDiffAndPatchEngine.diff(leftRes, rightRes)
        }
    }

    suspend fun reopenSession(session: TargetSessionEntity): Result<ReaAnalysisResult> = withContext(Dispatchers.IO) {
        runCatching {
            val file = File(session.cacheFilePath)
            if (!file.exists()) error("Cached binary no longer exists on device.")
            val bytes = file.readBytes()
            ReverseEngineeringService.analyzeTarget(
                targetName = session.targetName,
                sourceUriOrPath = file.absolutePath,
                bytes = bytes,
                tempDir = cacheDir
            )
        }
    }

    suspend fun deleteSession(session: TargetSessionEntity) = withContext(Dispatchers.IO) {
        runCatching { File(session.cacheFilePath).delete() }
        dao.deleteSession(session.sessionId)
    }

    suspend fun clearAllSessions() = withContext(Dispatchers.IO) {
        cacheDir.listFiles()?.forEach { it.delete() }
        dao.clearAllSessions()
    }

    suspend fun pinFinding(
        sessionSha256: String,
        targetName: String,
        title: String,
        detail: String,
        provenance: String
    ) = withContext(Dispatchers.IO) {
        dao.insertPinnedEvidence(
            PinnedEvidenceEntity(
                id = UUID.randomUUID().toString(),
                sessionSha256 = sessionSha256,
                targetName = targetName,
                title = title,
                detail = detail,
                provenance = provenance,
                createdAtMillis = System.currentTimeMillis()
            )
        )
    }

    suspend fun deletePinnedFinding(id: String) = withContext(Dispatchers.IO) {
        dao.deletePinnedEvidence(id)
    }

    private suspend fun persistSession(result: ReaAnalysisResult) {
        val cacheFile = File(cacheDir, "${result.sha256.take(16)}.bin")
        if (!cacheFile.exists() && result.rawBytes.size <= 32 * 1024 * 1024) {
            cacheFile.writeBytes(result.rawBytes)
        }
        dao.upsertSession(
            TargetSessionEntity(
                sessionId = result.sha256.take(24),
                targetName = result.targetName,
                formatName = result.format.label,
                formatBadge = result.format.badge,
                sizeBytes = result.sizeBytes,
                sha256 = result.sha256,
                entropy = result.entropy,
                architecture = result.headerMetadata.architecture,
                cacheFilePath = cacheFile.absolutePath,
                analyzedAtMillis = result.analyzedAtMillis
            )
        )
    }

    private fun resolveFileName(uri: Uri): String? {
        if (uri.scheme == "content") {
            context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) return cursor.getString(idx)
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')
    }

    fun exportMarkdownReport(
        result: ReaAnalysisResult?,
        pinned: List<PinnedEvidenceEntity>
    ): String {
        val sb = StringBuilder()
        sb.appendLine("# REA Evidence Report")
        if (result != null) {
            sb.appendLine("- **Target:** `${result.targetName}`")
            sb.appendLine("- **Format:** ${result.format.label} (${result.headerMetadata.architecture})")
            sb.appendLine("- **Size:** ${BinaryUtils.formatByteSize(result.sizeBytes)}")
            sb.appendLine("- **SHA-256:** `${result.sha256}`")
            sb.appendLine("- **Entropy:** ${result.entropy} / 8.0")
            sb.appendLine("- **Procedures / Xrefs:** ${result.procedures.size} disassembled / ${result.xrefs.size} xrefs")
            sb.appendLine()
            sb.appendLine("## Observed Evidence")
            if (result.evidence.isEmpty()) {
                sb.appendLine("_No automated signals raised._")
            } else {
                result.evidence.forEach { ev ->
                    sb.appendLine("### [${ev.severity}] ${ev.title}")
                    sb.appendLine("- Provenance: `${ev.provenance}`")
                    sb.appendLine("- Detail: ${ev.detail}")
                    sb.appendLine()
                }
            }
            if (result.limitations.isNotEmpty() || result.unknowns.isNotEmpty()) {
                sb.appendLine("## Limitations & Unknowns")
                result.limitations.forEach { sb.appendLine("- Limitation: $it") }
                result.unknowns.forEach { sb.appendLine("- Unknown: $it") }
                sb.appendLine()
            }
        }
        if (pinned.isNotEmpty()) {
            sb.appendLine("## Pinned Artifacts")
            pinned.forEach { item ->
                sb.appendLine("- **${item.title}** (`${item.targetName}` • ${item.provenance}): `${item.detail}`")
            }
        }
        return sb.toString().trim()
    }

    fun exportJsonReport(
        result: ReaAnalysisResult?,
        pinned: List<PinnedEvidenceEntity>
    ): String {
        val root = JSONObject()
        if (result != null) {
            val targetObj = JSONObject().apply {
                put("name", result.targetName)
                put("format", result.format.badge)
                put("architecture", result.headerMetadata.architecture)
                put("sizeBytes", result.sizeBytes)
                put("sha256", result.sha256)
                put("entropy", result.entropy)
                put("entryPoint", result.headerMetadata.entryPointHex)
                put("disassembledProcedures", result.procedures.size)
                put("xrefCount", result.xrefs.size)
            }
            root.put("target", targetObj)

            val evArr = JSONArray()
            result.evidence.forEach { ev ->
                evArr.put(JSONObject().apply {
                    put("title", ev.title)
                    put("severity", ev.severity.name)
                    put("provenance", ev.provenance)
                    put("detail", ev.detail)
                })
            }
            root.put("evidence", evArr)

            val limArr = JSONArray()
            result.limitations.forEach { limArr.put(it) }
            result.unknowns.forEach { limArr.put(it) }
            root.put("limitationsAndUnknowns", limArr)
        }

        val pinArr = JSONArray()
        pinned.forEach { p ->
            pinArr.put(JSONObject().apply {
                put("target", p.targetName)
                put("title", p.title)
                put("detail", p.detail)
                put("provenance", p.provenance)
            })
        }
        root.put("pinnedArtifacts", pinArr)
        return root.toString(2)
    }
}
