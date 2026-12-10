package com.example.rea.engine

import org.json.JSONObject

object JsHarInspectorProvider {

    data class JsHarOutput(
        val metadata: TargetHeaderMetadata,
        val symbols: List<SymbolEntry>,
        val entries: List<ContainerEntry> = emptyList(),
        val harRequests: List<HarRequestSummary>,
        val evidence: List<EvidenceItem>,
        val formattedText: String
    )

    private val fnRegex = Regex("""(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(""")
    private val classRegex = Regex("""class\s+([A-Za-z_$][A-Za-z0-9_$]*)""")
    private val arrowExportRegex = Regex("""(?:const|let|var|export\s+const)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>""")
    private val importRegex = Regex("""(?:import\s+.*?\s+from\s+|require\s*\()\s*['"]([^'"]+)['"]""")
    private val urlRegex = Regex("""https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+""")
    private val sinkRegex = Regex("""\b(eval|Function|innerHTML|outerHTML|document\.write|child_process|execSync|spawn)\b""")

    fun inspectJavaScript(bytes: ByteArray): JsHarOutput {
        val text = String(bytes, Charsets.UTF_8)
        val capped = if (text.length > 300_000) text.substring(0, 300_000) else text
        val symbols = mutableListOf<SymbolEntry>()
        val evidence = mutableListOf<EvidenceItem>()

        fnRegex.findAll(capped).take(400).forEach { m ->
            symbols.add(SymbolEntry(m.groupValues[1], "JS Function Declaration", m.range.first.toLong(), 0L, SymbolKind.FUNCTION))
        }
        arrowExportRegex.findAll(capped).take(300).forEach { m ->
            symbols.add(SymbolEntry(m.groupValues[1], "Arrow Function Binding", m.range.first.toLong(), 0L, SymbolKind.FUNCTION))
        }
        classRegex.findAll(capped).take(200).forEach { m ->
            symbols.add(SymbolEntry(m.groupValues[1], "JS Class", m.range.first.toLong(), 0L, SymbolKind.CLASS))
        }
        val imports = importRegex.findAll(capped).map { it.groupValues[1] }.distinct().take(200).toList()
        imports.forEach { mod ->
            symbols.add(SymbolEntry(mod, "Module Import / Require", 0L, 0L, SymbolKind.IMPORTED))
        }

        val endpoints = urlRegex.findAll(capped).map { it.value }.distinct().take(150).toList()
        endpoints.forEach { url ->
            symbols.add(SymbolEntry(url, "Embedded HTTP Endpoint", 0L, 0L, SymbolKind.ENDPOINT))
        }

        val sinks = sinkRegex.findAll(capped).map { it.groupValues[1] }.groupingBy { it }.eachCount()
        if (sinks.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "js_sinks",
                    title = "Dynamic Execution / DOM Sinks Detected",
                    detail = sinks.entries.joinToString { "${it.key} (${it.value}x)" },
                    provenance = "JS AST / Regex Scanner",
                    severity = EvidenceSeverity.WARNING
                )
            )
        }
        if (text.contains("sourceMappingURL=")) {
            evidence.add(
                EvidenceItem(
                    id = "js_sourcemap",
                    title = "SourceMap Reference Present",
                    detail = "Bundle references an external or inline sourceMappingURL.",
                    provenance = "JS Footer Directive",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }
        if (endpoints.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "js_endpoints",
                    title = "${endpoints.size} Network Endpoints Extracted",
                    detail = endpoints.take(5).joinToString("\n"),
                    provenance = "String / URL Pattern Scan",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }

        val beautified = if (text.lines().size < 10 && text.length > 180) {
            beautifyMinifiedJs(text.take(24_000))
        } else {
            text.take(24_000)
        }

        return JsHarOutput(
            metadata = TargetHeaderMetadata(
                architecture = "ECMAScript / JavaScript",
                entryPointHex = "offset 0x0",
                subsystemOrVersion = "${text.lines().size} lines",
                extraFacts = linkedMapOf(
                    "Functions & Classes" to symbols.count { it.kind == SymbolKind.FUNCTION || it.kind == SymbolKind.CLASS }.toString(),
                    "Imports / Requires" to imports.size.toString(),
                    "Embedded URLs" to endpoints.size.toString(),
                    "Dynamic Sinks" to sinks.values.sum().toString()
                )
            ),
            symbols = symbols.distinctBy { "${it.name}:${it.kind}" },
            harRequests = emptyList(),
            evidence = evidence,
            formattedText = beautified
        )
    }

    fun inspectSourceMap(bytes: ByteArray): JsHarOutput {
        val text = String(bytes, Charsets.UTF_8)
        val entries = mutableListOf<ContainerEntry>()
        val symbols = mutableListOf<SymbolEntry>()
        val evidence = mutableListOf<EvidenceItem>()
        var version = 3

        runCatching {
            val root = JSONObject(text)
            version = root.optInt("version", 3)
            val sources = root.optJSONArray("sources")
            val contents = root.optJSONArray("sourcesContent")
            val names = root.optJSONArray("names")

            if (sources != null) {
                for (i in 0 until minOf(sources.length(), 2000)) {
                    val path = sources.optString(i, "source_$i.js")
                    val bodyLen = contents?.optString(i, "")?.length?.toLong() ?: 0L
                    entries.add(
                        ContainerEntry(
                            path = path,
                            compressedSize = bodyLen,
                            uncompressedSize = bodyLen,
                            crc32 = i.toLong(),
                            category = EntryCategory.SOURCE,
                            isInspectable = contents != null && bodyLen > 0L
                        )
                    )
                }
            }
            if (names != null) {
                for (i in 0 until minOf(names.length(), 500)) {
                    val sym = names.optString(i)
                    if (sym.isNotBlank()) {
                        symbols.add(SymbolEntry(sym, "SourceMap Symbol #$i", i.toLong(), 0L, SymbolKind.FUNCTION))
                    }
                }
            }
            evidence.add(
                EvidenceItem(
                    id = "sourcemap_sources",
                    title = "SourceMap v$version Recovered ${entries.size} Original Files",
                    detail = "Tap any entry in Structure to inspect its original unminified source code.",
                    provenance = "SourceMap v3 Parser",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }

        return JsHarOutput(
            metadata = TargetHeaderMetadata(
                architecture = "JS Source Map v$version",
                entryPointHex = "${entries.size} sources",
                subsystemOrVersion = "${symbols.size} mapped names",
                extraFacts = mapOf(
                    "SourceMap Version" to version.toString(),
                    "Original Files" to entries.size.toString(),
                    "Mapped Identifiers" to symbols.size.toString()
                )
            ),
            symbols = symbols,
            entries = entries,
            harRequests = emptyList(),
            evidence = evidence,
            formattedText = text.take(24_000)
        )
    }

    fun extractSourceMapEntry(bytes: ByteArray, index: Int): ByteArray? {
        return runCatching {
            val root = JSONObject(String(bytes, Charsets.UTF_8))
            val contents = root.optJSONArray("sourcesContent") ?: return null
            contents.optString(index, null)?.toByteArray(Charsets.UTF_8)
        }.getOrNull()
    }

    fun inspectHar(bytes: ByteArray): JsHarOutput {
        val text = String(bytes, Charsets.UTF_8)
        val requests = mutableListOf<HarRequestSummary>()
        val symbols = mutableListOf<SymbolEntry>()
        val evidence = mutableListOf<EvidenceItem>()

        var creatorName = "Unknown Capture"
        runCatching {
            val root = JSONObject(text)
            val log = root.getJSONObject("log")
            val creator = log.optJSONObject("creator")
            if (creator != null) {
                creatorName = "${creator.optString("name")} ${creator.optString("version")}".trim()
            }
            val entries = log.optJSONArray("entries")
            if (entries != null) {
                for (i in 0 until minOf(entries.length(), 500)) {
                    val item = entries.getJSONObject(i)
                    val req = item.optJSONObject("request") ?: continue
                    val res = item.optJSONObject("response")
                    val method = req.optString("method", "GET")
                    val url = req.optString("url", "")
                    val status = res?.optInt("status", 0) ?: 0
                    val content = res?.optJSONObject("content")
                    val mime = content?.optString("mimeType", "-") ?: "-"
                    val size = content?.optLong("size", 0L) ?: 0L
                    val time = item.optDouble("time", 0.0)
                    requests.add(HarRequestSummary(method, url, status, mime, size, time))
                    symbols.add(SymbolEntry("$method $url", "HTTP $status • $mime", i.toLong(), size, SymbolKind.ENDPOINT))
                }
            }
        }.onFailure { err ->
            evidence.add(
                EvidenceItem(
                    id = "har_parse_err",
                    title = "HAR JSON Parse Warning",
                    detail = err.message ?: "Malformed HAR JSON",
                    provenance = "HAR Parser",
                    severity = EvidenceSeverity.WARNING
                )
            )
        }

        val domains = requests.mapNotNull { runCatching { java.net.URI(it.url).host }.getOrNull() }.distinct()
        if (domains.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "har_domains",
                    title = "${domains.size} Unique Hosts Observed",
                    detail = domains.take(10).joinToString(", "),
                    provenance = "HAR log.entries",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }

        return JsHarOutput(
            metadata = TargetHeaderMetadata(
                architecture = "HTTP Archive (HAR 1.2)",
                entryPointHex = "${requests.size} requests",
                subsystemOrVersion = creatorName,
                extraFacts = mapOf(
                    "Creator" to creatorName,
                    "Total Requests" to requests.size.toString(),
                    "Unique Hosts" to domains.size.toString(),
                    "Auth/Error Statuses" to requests.count { it.status >= 400 }.toString()
                )
            ),
            symbols = symbols,
            harRequests = requests,
            evidence = evidence,
            formattedText = text.take(24_000)
        )
    }

    private fun beautifyMinifiedJs(src: String): String {
        val sb = StringBuilder()
        var indent = 0
        var inString: Char? = null
        var escaped = false
        for (ch in src) {
            if (escaped) {
                sb.append(ch); escaped = false; continue
            }
            if (ch == '\\' && inString != null) {
                sb.append(ch); escaped = true; continue
            }
            if ((ch == '"' || ch == '\'' || ch == '`')) {
                if (inString == null) inString = ch else if (inString == ch) inString = null
                sb.append(ch); continue
            }
            if (inString != null) {
                sb.append(ch); continue
            }
            when (ch) {
                '{' -> {
                    indent = (indent + 1).coerceAtMost(12)
                    sb.append(" {\n").append("  ".repeat(indent))
                }
                '}' -> {
                    indent = (indent - 1).coerceAtLeast(0)
                    sb.append('\n').append("  ".repeat(indent)).append("}\n").append("  ".repeat(indent))
                }
                ';' -> sb.append(";\n").append("  ".repeat(indent))
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }
}
