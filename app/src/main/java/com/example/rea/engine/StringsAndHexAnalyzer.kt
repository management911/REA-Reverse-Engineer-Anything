package com.example.rea.engine

object StringsAndHexAnalyzer {

    private val urlPattern = Regex("""https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}""")
    private val ipPattern = Regex("""\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b""")
    private val secretKeywords = listOf("api_key", "apikey", "secret", "token", "bearer ", "private_key", "password", "passwd", "x-api-key", "authorization", "-----begin ")

    fun extractStrings(bytes: ByteArray, minLength: Int = 5, maxResults: Int = 1500): List<StringArtifact> {
        val scanLimit = minOf(bytes.size, 1_500_000)
        val results = ArrayList<StringArtifact>(minOf(maxResults, 256))
        val seen = HashSet<String>()

        // 1. ASCII printable scan
        val sb = StringBuilder()
        var startOff = 0
        for (i in 0 until scanLimit) {
            val b = bytes[i].toInt() and 0xFF
            if (b in 0x20..0x7E) {
                if (sb.isEmpty()) startOff = i
                sb.append(b.toChar())
            } else {
                if (sb.length >= minLength) {
                    val str = sb.toString().trim()
                    if (str.length >= minLength && seen.add(str)) {
                        results.add(
                            StringArtifact(
                                value = str.take(300),
                                offset = startOff.toLong(),
                                encoding = "ASCII",
                                category = classify(str)
                            )
                        )
                        if (results.size >= maxResults) return sortByPriority(results)
                    }
                }
                sb.clear()
            }
        }
        if (sb.length >= minLength && results.size < maxResults) {
            val str = sb.toString().trim()
            if (str.length >= minLength && seen.add(str)) {
                results.add(StringArtifact(str.take(300), startOff.toLong(), "ASCII", classify(str)))
            }
        }

        // 2. UTF-16LE scan (common in PE / Windows / Android resources)
        val u16Limit = minOf(bytes.size, 512_000)
        val u16Sb = StringBuilder()
        var u16Start = 0
        var i = 0
        while (i + 1 < u16Limit && results.size < maxResults) {
            val lo = bytes[i].toInt() and 0xFF
            val hi = bytes[i + 1].toInt() and 0xFF
            if (hi == 0 && lo in 0x20..0x7E) {
                if (u16Sb.isEmpty()) u16Start = i
                u16Sb.append(lo.toChar())
            } else {
                if (u16Sb.length >= minLength + 1) {
                    val str = u16Sb.toString().trim()
                    if (str.length >= minLength + 1 && seen.add(str)) {
                        results.add(StringArtifact(str.take(300), u16Start.toLong(), "UTF-16LE", classify(str)))
                    }
                }
                u16Sb.clear()
            }
            i += 2
        }

        return sortByPriority(results)
    }

    private fun sortByPriority(list: List<StringArtifact>): List<StringArtifact> {
        return list.sortedWith(compareBy<StringArtifact> {
            when (it.category) {
                StringCategory.SECRET -> 0
                StringCategory.URL -> 1
                StringCategory.PERMISSION -> 2
                StringCategory.IP -> 3
                StringCategory.SYMBOL -> 4
                StringCategory.PATH -> 5
                StringCategory.GENERAL -> 6
            }
        }.thenBy { it.offset })
    }

    private fun classify(s: String): StringCategory {
        val lower = s.lowercase()
        if (urlPattern.containsMatchIn(s)) return StringCategory.URL
        if (secretKeywords.any { lower.contains(it) }) return StringCategory.SECRET
        if (s.startsWith("android.permission.") || s.startsWith("android.intent.action.")) return StringCategory.PERMISSION
        if (ipPattern.containsMatchIn(s)) return StringCategory.IP
        if (s.startsWith("Java_") || (s.startsWith("L") && s.contains("/") && s.endsWith(";")) || s.contains("::")) {
            return StringCategory.SYMBOL
        }
        if ((s.startsWith("/") || s.contains(".so") || s.contains(".dex") || s.contains(".json")) && s.length > 5) {
            return StringCategory.PATH
        }
        return StringCategory.GENERAL
    }

    fun readHexPage(bytes: ByteArray, startOffset: Long, pageSize: Int = 512, bytesPerRow: Int = 16): List<HexLine> {
        if (bytes.isEmpty()) return emptyList()
        val safeStart = startOffset.toInt().coerceIn(0, (bytes.size - 1).coerceAtLeast(0))
        val alignedStart = (safeStart / bytesPerRow) * bytesPerRow
        val end = minOf(bytes.size, alignedStart + pageSize)
        val lines = mutableListOf<HexLine>()

        var off = alignedStart
        while (off < end) {
            val rowEnd = minOf(end, off + bytesPerRow)
            val hexSb = StringBuilder()
            val asciiSb = StringBuilder()
            for (i in 0 until bytesPerRow) {
                if (off + i < rowEnd) {
                    val b = bytes[off + i].toInt() and 0xFF
                    hexSb.append("%02X ".format(b))
                    asciiSb.append(if (b in 0x20..0x7E) b.toChar() else '.')
                } else {
                    hexSb.append("   ")
                    asciiSb.append(' ')
                }
                if (i == (bytesPerRow / 2) - 1) hexSb.append(" ")
            }
            lines.add(
                HexLine(
                    offset = off.toLong(),
                    hexBytes = hexSb.toString().trimEnd(),
                    asciiText = asciiSb.toString()
                )
            )
            off += bytesPerRow
        }
        return lines
    }
}
