package com.example.rea.engine

import java.security.MessageDigest
import kotlin.math.ln

object BinaryUtils {

    fun u8(bytes: ByteArray, offset: Int): Int {
        if (offset < 0 || offset >= bytes.size) return 0
        return bytes[offset].toInt() and 0xFF
    }

    fun u16le(bytes: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 1 >= bytes.size) return 0
        return (bytes[offset].toInt() and 0xFF) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 8)
    }

    fun u16be(bytes: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 1 >= bytes.size) return 0
        return ((bytes[offset].toInt() and 0xFF) shl 8) or
            (bytes[offset + 1].toInt() and 0xFF)
    }

    fun u32le(bytes: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 3 >= bytes.size) return 0L
        return (bytes[offset].toLong() and 0xFFL) or
            ((bytes[offset + 1].toLong() and 0xFFL) shl 8) or
            ((bytes[offset + 2].toLong() and 0xFFL) shl 16) or
            ((bytes[offset + 3].toLong() and 0xFFL) shl 24)
    }

    fun u32be(bytes: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 3 >= bytes.size) return 0L
        return ((bytes[offset].toLong() and 0xFFL) shl 24) or
            ((bytes[offset + 1].toLong() and 0xFFL) shl 16) or
            ((bytes[offset + 2].toLong() and 0xFFL) shl 8) or
            (bytes[offset + 3].toLong() and 0xFFL)
    }

    fun u64le(bytes: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 7 >= bytes.size) return 0L
        var value = 0L
        for (i in 0 until 8) {
            value = value or ((bytes[offset + i].toLong() and 0xFFL) shl (i * 8))
        }
        return value
    }

    fun u64be(bytes: ByteArray, offset: Int): Long {
        if (offset < 0 || offset + 7 >= bytes.size) return 0L
        var value = 0L
        for (i in 0 until 8) {
            value = (value shl 8) or (bytes[offset + i].toLong() and 0xFFL)
        }
        return value
    }

    fun readUleb128(bytes: ByteArray, startOffset: Int): Pair<Int, Int> {
        var result = 0
        var shift = 0
        var offset = startOffset
        while (offset < bytes.size && shift < 35) {
            val b = bytes[offset].toInt() and 0xFF
            offset++
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0) break
            shift += 7
        }
        return result to offset
    }

    fun readCString(bytes: ByteArray, offset: Int, maxLen: Int = 512): String {
        if (offset < 0 || offset >= bytes.size) return ""
        val end = minOf(bytes.size, offset + maxLen)
        var i = offset
        while (i < end && bytes[i] != 0.toByte()) {
            i++
        }
        return String(bytes, offset, i - offset, Charsets.UTF_8)
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun shannonEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val sampleLimit = minOf(bytes.size, 262_144)
        val counts = IntArray(256)
        for (i in 0 until sampleLimit) {
            counts[bytes[i].toInt() and 0xFF]++
        }
        var entropy = 0.0
        val total = sampleLimit.toDouble()
        for (c in counts) {
            if (c > 0) {
                val p = c / total
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return (entropy * 100.0).toInt() / 100.0
    }

    fun formatHexOffset(offset: Long): String = "0x%08X".format(offset)

    fun formatByteSize(bytes: Long): String {
        return when {
            bytes < 1024 -> "$bytes B"
            bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
            else -> "%.2f MB".format(bytes / (1024.0 * 1024.0))
        }
    }

    fun parseHexStringOrNull(input: String): ByteArray? {
        val cleaned = input.replace(Regex("0x|\\s+|[:,\\-]"), "")
        if (cleaned.length < 4 || cleaned.length % 2 != 0) return null
        if (!cleaned.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        return ByteArray(cleaned.length / 2) { idx ->
            cleaned.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
        }
    }
}
