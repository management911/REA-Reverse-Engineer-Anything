package com.example.rea.engine

import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale

object ArscAndCertParser {

    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_SPEC_TYPE = 0x0202
    private const val RES_TABLE_TYPE_TYPE = 0x0201
    private const val UTF8_FLAG = 1 shl 8

    data class ArscParseOutput(
        val packageNames: List<String>,
        val resources: List<ArscResourceEntry>,
        val summaryText: String
    )

    fun parseArsc(bytes: ByteArray): ArscParseOutput {
        if (bytes.size < 12 || BinaryUtils.u16le(bytes, 0) != RES_TABLE_TYPE) {
            return ArscParseOutput(emptyList(), emptyList(), "Invalid resources.arsc header.")
        }

        var offset = BinaryUtils.u16le(bytes, 2)
        val packageCount = BinaryUtils.u32le(bytes, 8).toInt()
        var globalStrings: List<String> = emptyList()
        val packageNames = mutableListOf<String>()
        val resources = mutableListOf<ArscResourceEntry>()
        var guard = 0

        while (offset + 8 <= bytes.size && guard < 10_000) {
            guard++
            val chunkType = BinaryUtils.u16le(bytes, offset)
            val headerSize = BinaryUtils.u16le(bytes, offset + 2)
            val chunkSize = BinaryUtils.u32le(bytes, offset + 4).toInt()
            if (chunkSize < 8 || offset + chunkSize > bytes.size) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    if (globalStrings.isEmpty()) {
                        globalStrings = parseStringPool(bytes, offset, chunkSize)
                    }
                }
                RES_TABLE_PACKAGE_TYPE -> {
                    if (offset + 284 <= bytes.size) {
                        val pkgId = BinaryUtils.u32le(bytes, offset + 8).toInt()
                        val pkgName = readUtf16FixedName(bytes, offset + 12, 128)
                        packageNames.add(pkgName)
                        val typeStringsOff = BinaryUtils.u32le(bytes, offset + 268).toInt()
                        val keyStringsOff = BinaryUtils.u32le(bytes, offset + 276).toInt()

                        var typeStrings = emptyList<String>()
                        var keyStrings = emptyList<String>()
                        if (typeStringsOff > 0 && offset + typeStringsOff + 8 <= offset + chunkSize) {
                            val tsSize = BinaryUtils.u32le(bytes, offset + typeStringsOff + 4).toInt()
                            if (offset + typeStringsOff + tsSize <= offset + chunkSize) {
                                typeStrings = parseStringPool(bytes, offset + typeStringsOff, tsSize)
                            }
                        }
                        if (keyStringsOff > 0 && offset + keyStringsOff + 8 <= offset + chunkSize) {
                            val ksSize = BinaryUtils.u32le(bytes, offset + keyStringsOff + 4).toInt()
                            if (offset + keyStringsOff + ksSize <= offset + chunkSize) {
                                keyStrings = parseStringPool(bytes, offset + keyStringsOff, ksSize)
                            }
                        }

                        var subOff = offset + headerSize
                        val pkgEnd = offset + chunkSize
                        var subGuard = 0
                        while (subOff + 8 <= pkgEnd && subGuard < 5000 && resources.size < 2500) {
                            subGuard++
                            val subType = BinaryUtils.u16le(bytes, subOff)
                            val subHdr = BinaryUtils.u16le(bytes, subOff + 2)
                            val subSize = BinaryUtils.u32le(bytes, subOff + 4).toInt()
                            if (subSize < 8 || subOff + subSize > pkgEnd) break

                            if (subType == RES_TABLE_TYPE_TYPE && subOff + 20 <= pkgEnd) {
                                val typeId = BinaryUtils.u8(bytes, subOff + 8)
                                val entryCount = BinaryUtils.u32le(bytes, subOff + 12).toInt().coerceIn(0, 4096)
                                val entriesStart = BinaryUtils.u32le(bytes, subOff + 16).toInt()
                                val typeName = typeStrings.getOrNull(typeId - 1) ?: "type_$typeId"
                                val offsetsBase = subOff + subHdr
                                val entriesBase = subOff + entriesStart

                                for (e in 0 until entryCount) {
                                    if (offsetsBase + e * 4 + 4 > pkgEnd) break
                                    val entryRel = BinaryUtils.u32le(bytes, offsetsBase + e * 4).toInt()
                                    if (entryRel == -1 || entryRel == 0xFFFFFFFF.toInt()) continue
                                    val entryPos = entriesBase + entryRel
                                    if (entryPos + 8 > subOff + subSize) continue
                                    val keyIdx = BinaryUtils.u32le(bytes, entryPos + 4).toInt()
                                    val keyName = keyStrings.getOrNull(keyIdx) ?: "res_$e"
                                    val resId = (pkgId shl 24) or (typeId shl 16) or e
                                    resources.add(
                                        ArscResourceEntry(
                                            resourceIdHex = "0x%08x".format(resId),
                                            packageName = pkgName,
                                            typeName = typeName,
                                            entryName = keyName
                                        )
                                    )
                                    if (resources.size >= 2500) break
                                }
                            } else if (subType == RES_TABLE_TYPE_SPEC_TYPE) {
                                // TypeSpec chunk
                            }
                            subOff += subSize
                        }
                    }
                }
            }
            offset += chunkSize
        }

        val uniqueRes = resources.distinctBy { it.resourceIdHex }
        val summary = buildString {
            appendLine("// Android resources.arsc")
            appendLine("Packages ($packageCount): ${packageNames.joinToString(", ")}")
            appendLine("Global String Pool: ${globalStrings.size} strings")
            appendLine("Recovered Resource Entries: ${uniqueRes.size}")
            appendLine()
            uniqueRes.take(80).forEach { r ->
                appendLine("${r.resourceIdHex}  @${r.typeName}/${r.entryName}")
            }
        }.trim()

        return ArscParseOutput(packageNames, uniqueRes, summary)
    }

    fun parseCertificates(bytes: ByteArray): List<CertificateInfo> {
        val list = mutableListOf<CertificateInfo>()
        val sdf = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        runCatching {
            val cf = CertificateFactory.getInstance("X.509")
            val certs = cf.generateCertificates(ByteArrayInputStream(bytes))
            for (c in certs) {
                val x509 = c as? X509Certificate ?: continue
                val sha256 = MessageDigest.getInstance("SHA-256").digest(x509.encoded)
                    .joinToString(":") { "%02X".format(it) }
                list.add(
                    CertificateInfo(
                        subject = x509.subjectX500Principal.name,
                        issuer = x509.issuerX500Principal.name,
                        serialHex = x509.serialNumber.toString(16),
                        sigAlg = x509.sigAlgName,
                        sha256Fingerprint = sha256,
                        validFrom = sdf.format(x509.notBefore),
                        validUntil = sdf.format(x509.notAfter)
                    )
                )
            }
        }
        return list
    }

    private fun readUtf16FixedName(bytes: ByteArray, offset: Int, maxChars: Int): String {
        val sb = StringBuilder()
        for (i in 0 until maxChars) {
            val pos = offset + i * 2
            if (pos + 2 > bytes.size) break
            val ch = BinaryUtils.u16le(bytes, pos)
            if (ch == 0) break
            sb.append(ch.toChar())
        }
        return sb.toString()
    }

    private fun parseStringPool(bytes: ByteArray, chunkOffset: Int, chunkSize: Int): List<String> {
        if (chunkOffset + 28 > bytes.size) return emptyList()
        val stringCount = BinaryUtils.u32le(bytes, chunkOffset + 8).toInt().coerceIn(0, 50_000)
        val flags = BinaryUtils.u32le(bytes, chunkOffset + 16).toInt()
        val stringsStart = BinaryUtils.u32le(bytes, chunkOffset + 20).toInt()
        val isUtf8 = (flags and UTF8_FLAG) != 0
        val offsetsBase = chunkOffset + 28
        val dataBase = chunkOffset + stringsStart
        val chunkEnd = chunkOffset + chunkSize

        val out = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val offPos = offsetsBase + i * 4
            if (offPos + 4 > chunkEnd) break
            val rel = BinaryUtils.u32le(bytes, offPos).toInt()
            val pos = dataBase + rel
            if (pos < dataBase || pos >= chunkEnd) {
                out.add("")
                continue
            }
            if (isUtf8) {
                var p = pos
                if ((bytes[p].toInt() and 0x80) != 0) p += 2 else p += 1
                if (p >= chunkEnd) { out.add(""); continue }
                val len = if ((bytes[p].toInt() and 0x80) != 0 && p + 1 < chunkEnd) {
                    val v = ((bytes[p].toInt() and 0x7F) shl 8) or (bytes[p + 1].toInt() and 0xFF)
                    p += 2
                    v
                } else {
                    val v = bytes[p].toInt() and 0x7F
                    p += 1
                    v
                }
                val safe = len.coerceIn(0, (chunkEnd - p).coerceAtLeast(0))
                out.add(String(bytes, p, safe, Charsets.UTF_8))
            } else {
                if (pos + 2 > chunkEnd) { out.add(""); continue }
                val charLen = BinaryUtils.u16le(bytes, pos) and 0x7FFF
                val safe = (charLen * 2).coerceIn(0, (chunkEnd - pos - 2).coerceAtLeast(0))
                out.add(String(bytes, pos + 2, safe, Charsets.UTF_16LE))
            }
        }
        return out
    }
}
