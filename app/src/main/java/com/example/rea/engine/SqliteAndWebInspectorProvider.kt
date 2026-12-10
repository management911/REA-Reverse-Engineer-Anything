package com.example.rea.engine

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

object SqliteAndWebInspectorProvider {

    data class SqliteOutput(
        val metadata: TargetHeaderMetadata,
        val tables: List<SqliteTableInfo>,
        val symbols: List<SymbolEntry>,
        val summaryText: String
    )

    fun inspectSqlite(bytes: ByteArray, tempDir: File): SqliteOutput {
        val pageSize = if (bytes.size >= 18) BinaryUtils.u16be(bytes, 16) else 0
        val realPageSize = if (pageSize == 1) 65536 else pageSize
        val userVersion = if (bytes.size >= 64) BinaryUtils.u32be(bytes, 60) else 0L
        val encodingCode = if (bytes.size >= 60) BinaryUtils.u32be(bytes, 56).toInt() else 1
        val encoding = when (encodingCode) { 1 -> "UTF-8"; 2 -> "UTF-16LE"; 3 -> "UTF-16BE"; else -> "Unknown" }

        val tables = mutableListOf<SqliteTableInfo>()
        val symbols = mutableListOf<SymbolEntry>()
        val tempFile = File(tempDir, "inspect_${System.nanoTime()}.sqlite")

        runCatching {
            tempFile.writeBytes(bytes)
            SQLiteDatabase.openDatabase(tempFile.absolutePath, null, SQLiteDatabase.OPEN_READONLY).use { db ->
                db.rawQuery("SELECT name, type, sql FROM sqlite_master WHERE type IN ('table','view','trigger') ORDER BY type, name", null).use { c ->
                    while (c.moveToNext() && tables.size < 100) {
                        val name = c.getString(0) ?: continue
                        val type = c.getString(1) ?: "table"
                        val sql = c.getString(2) ?: ""
                        var count = 0L
                        val samples = mutableListOf<String>()
                        if (type == "table" && !name.startsWith("sqlite_")) {
                            runCatching {
                                db.rawQuery("SELECT COUNT(*) FROM \"$name\"", null).use { cntCur ->
                                    if (cntCur.moveToFirst()) count = cntCur.getLong(0)
                                }
                                db.rawQuery("SELECT * FROM \"$name\" LIMIT 5", null).use { rowCur ->
                                    val cols = rowCur.columnNames
                                    while (rowCur.moveToNext()) {
                                        val rowStr = cols.indices.joinToString(", ") { idx ->
                                            val v = runCatching { rowCur.getString(idx) }.getOrNull() ?: "<blob>"
                                            "${cols[idx]}=$v"
                                        }
                                        samples.add(rowStr.take(200))
                                    }
                                }
                            }
                        }
                        tables.add(SqliteTableInfo(name, type, count, sql, samples))
                        symbols.add(SymbolEntry(name, "SQLite $type ($count rows)", 0L, count, SymbolKind.CLASS))
                    }
                }
            }
        }
        runCatching { tempFile.delete() }

        val summary = buildString {
            appendLine("// SQLite 3 Database")
            appendLine("Page Size: $realPageSize bytes | Encoding: $encoding | User Version: $userVersion")
            appendLine("Schema Objects (${tables.size}):")
            tables.forEach { t ->
                appendLine("- [${t.type}] ${t.name} (${t.rowCount} rows)")
                if (t.ddlSql.isNotBlank()) appendLine("  ${t.ddlSql}")
            }
        }.trim()

        return SqliteOutput(
            metadata = TargetHeaderMetadata(
                architecture = "SQLite Format 3 ($encoding)",
                entryPointHex = "pageSize=$realPageSize",
                subsystemOrVersion = "user_version=$userVersion",
                extraFacts = mapOf(
                    "Page Size" to "$realPageSize B",
                    "Text Encoding" to encoding,
                    "User Version" to userVersion.toString(),
                    "Tables / Views" to tables.size.toString()
                )
            ),
            tables = tables,
            symbols = symbols,
            summaryText = summary
        )
    }

    data class WebFetchOutput(
        val targetName: String,
        val normalizedUrl: String,
        val payloadBytes: ByteArray,
        val statusCode: Int,
        val contentType: String,
        val headersText: String,
        val scriptLinks: List<String>,
        val endpoints: List<String>
    )

    fun fetchWebTarget(rawUrl: String): WebFetchOutput {
        val normalized = if (rawUrl.startsWith("http://") || rawUrl.startsWith("https://")) {
            rawUrl.trim()
        } else {
            "https://${rawUrl.trim()}"
        }
        val url = URL(normalized)
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 12_000
            setRequestProperty("User-Agent", "REA-Inspector-Android/1.0")
        }

        val status = conn.responseCode
        val contentType = conn.contentType ?: "text/html"
        val headerLines = conn.headerFields.entries.joinToString("\n") { (k, v) ->
            "${k ?: "Status"}: ${v.joinToString("; ")}"
        }
        val stream = if (status in 200..399) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val bodyBytes = stream.use { it.readBytes() }.let { if (it.size > 2_000_000) it.copyOf(2_000_000) else it }
        conn.disconnect()

        val text = String(bodyBytes, Charsets.UTF_8)
        val scriptLinks = Regex("""<script[^>]+src=['"]([^'"]+)['"]""", RegexOption.IGNORE_CASE)
            .findAll(text).map { it.groupValues[1] }.distinct().take(60).toList()
        val endpoints = Regex("""https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+""")
            .findAll(text).map { it.value }.distinct().take(100).toList()

        val combined = buildString {
            appendLine("// HTTP $status $normalized")
            appendLine("// Content-Type: $contentType")
            appendLine(headerLines)
            if (scriptLinks.isNotEmpty()) {
                appendLine("\n// Referenced Scripts (${scriptLinks.size}):")
                scriptLinks.forEach { appendLine("// - $it") }
            }
            appendLine("\n// Response Body Preview:")
            appendLine(text.take(20_000))
        }.toByteArray(Charsets.UTF_8)

        return WebFetchOutput(
            targetName = url.host ?: "web_target",
            normalizedUrl = normalized,
            payloadBytes = combined,
            statusCode = status,
            contentType = contentType,
            headersText = headerLines,
            scriptLinks = scriptLinks,
            endpoints = endpoints
        )
    }
}
