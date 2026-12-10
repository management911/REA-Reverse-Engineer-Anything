package com.example.rea.engine

import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream

object TargetFormatDetector {

    fun detect(fileName: String, bytes: ByteArray): TargetFormat {
        val lowerName = fileName.lowercase()

        if (bytes.size >= 4) {
            // ELF: 0x7F 'E' 'L' 'F'
            if (bytes[0] == 0x7F.toByte() && bytes[1] == 'E'.code.toByte() &&
                bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte()
            ) {
                val elfClass = if (bytes.size > 4) bytes[4].toInt() and 0xFF else 0
                return if (elfClass == 2) TargetFormat.ELF64 else TargetFormat.ELF32
            }

            // DEX: "dex\n"
            if (bytes[0] == 'd'.code.toByte() && bytes[1] == 'e'.code.toByte() &&
                bytes[2] == 'x'.code.toByte() && bytes[3] == '\n'.code.toByte()
            ) {
                return TargetFormat.DEX
            }

            // WASM: 0x00 'a' 's' 'm'
            if (bytes[0] == 0x00.toByte() && bytes[1] == 'a'.code.toByte() &&
                bytes[2] == 's'.code.toByte() && bytes[3] == 'm'.code.toByte()
            ) {
                return TargetFormat.WASM
            }

            // PE / .NET CLR: 'M' 'Z'
            if (bytes[0] == 'M'.code.toByte() && bytes[1] == 'Z'.code.toByte() && bytes.size >= 0x40) {
                val peOffset = BinaryUtils.u32le(bytes, 0x3C).toInt()
                if (peOffset in 0x40..(bytes.size - 24) &&
                    bytes[peOffset] == 'P'.code.toByte() &&
                    bytes[peOffset + 1] == 'E'.code.toByte() &&
                    bytes[peOffset + 2] == 0.toByte() &&
                    bytes[peOffset + 3] == 0.toByte()
                ) {
                    if (isDotNetPe(bytes, peOffset)) return TargetFormat.DOTNET
                    return TargetFormat.PE
                }
            }

            // Mach-O magic
            val magicBe = BinaryUtils.u32be(bytes, 0)
            if (magicBe == 0xFEEDFACEL || magicBe == 0xFEEDFACFL ||
                magicBe == 0xCEFAEDFEL || magicBe == 0xCFFAEDFEL ||
                magicBe == 0xCAFEBABEL
            ) {
                return TargetFormat.MACHO
            }

            // Android Resource Table: RES_TABLE_TYPE (0x0002), headerSize (0x000C)
            if (BinaryUtils.u16le(bytes, 0) == 0x0002 && BinaryUtils.u16le(bytes, 2) == 0x000C) {
                return TargetFormat.ARSC
            }

            // AXML: type 0x0003, header 0x0008
            if (BinaryUtils.u16le(bytes, 0) == 0x0003 && BinaryUtils.u16le(bytes, 2) == 0x0008) {
                return TargetFormat.AXML
            }

            // SQLite: "SQLite format 3"
            if (bytes.size >= 16) {
                val head = String(bytes, 0, 15, Charsets.US_ASCII)
                if (head == "SQLite format 3") return TargetFormat.SQLITE
            }

            // ZIP / APK / JAR: PK\x03\x04
            if (bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte() &&
                bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte()
            ) {
                if (lowerName.endsWith(".apk")) return TargetFormat.APK
                runCatching {
                    ZipInputStream(ByteArrayInputStream(bytes)).use { zis ->
                        var count = 0
                        var hasManifest = false
                        var hasDex = false
                        var entry = zis.nextEntry
                        while (entry != null && count < 64) {
                            if (entry.name == "AndroidManifest.xml") hasManifest = true
                            if (entry.name.startsWith("classes") && entry.name.endsWith(".dex")) hasDex = true
                            if (hasManifest || hasDex) return TargetFormat.APK
                            count++
                            entry = zis.nextEntry
                        }
                    }
                }
                return TargetFormat.ZIP
            }

            // Electron ASAR
            if (lowerName.endsWith(".asar") || (bytes.size >= 24 && BinaryUtils.u32le(bytes, 0) == 4L)) {
                val probeEnd = minOf(bytes.size, 64)
                val probe = String(bytes, 0, probeEnd, Charsets.UTF_8)
                if (probe.contains("{\"files\":")) return TargetFormat.ASAR
            }
        }

        // Certificate files inside META-INF or standalone
        if (lowerName.endsWith(".rsa") || lowerName.endsWith(".dsa") || lowerName.endsWith(".ec") ||
            lowerName.endsWith(".pem") || lowerName.endsWith(".cer") || lowerName.endsWith(".crt")
        ) {
            return TargetFormat.CERT
        }

        // Text / structured heuristics
        val sampleLen = minOf(bytes.size, 4096)
        val textProbe = String(bytes, 0, sampleLen, Charsets.UTF_8).trimStart()
        if (lowerName.endsWith(".map") || (textProbe.startsWith("{") && textProbe.contains("\"mappings\"") && textProbe.contains("\"sources\""))) {
            return TargetFormat.SOURCEMAP
        }
        if (lowerName.endsWith(".har") || (textProbe.startsWith("{") && textProbe.contains("\"log\"") && textProbe.contains("\"entries\""))) {
            return TargetFormat.HAR
        }
        if (lowerName.endsWith(".js") || lowerName.endsWith(".mjs") || lowerName.endsWith(".cjs") ||
            textProbe.contains("function ") || textProbe.contains("import ") ||
            textProbe.contains("require(") || textProbe.contains("=>") || textProbe.contains("const ")
        ) {
            return TargetFormat.JAVASCRIPT
        }

        return TargetFormat.RAW_BINARY
    }

    private fun isDotNetPe(bytes: ByteArray, peOff: Int): Boolean {
        val optOff = peOff + 24
        if (optOff + 2 > bytes.size) return false
        val magic = BinaryUtils.u16le(bytes, optOff)
        val isPe32Plus = magic == 0x20B
        // DataDirectory[14] = CLR Runtime Header
        val clrDirOff = if (isPe32Plus) optOff + 112 + 14 * 8 else optOff + 96 + 14 * 8
        if (clrDirOff + 8 > bytes.size) return false
        val clrRva = BinaryUtils.u32le(bytes, clrDirOff)
        val clrSize = BinaryUtils.u32le(bytes, clrDirOff + 4)
        return clrRva > 0L && clrSize >= 72L
    }
}
