package com.example.rea.engine

import org.json.JSONObject

object PeWasmAsarInspectorProvider {

    data class GenericBinaryOutput(
        val metadata: TargetHeaderMetadata,
        val sections: List<BinarySection>,
        val symbols: List<SymbolEntry>,
        val entries: List<ContainerEntry> = emptyList(),
        val decodedText: String
    )

    fun inspectPe(bytes: ByteArray, parseDotNet: Boolean = false): GenericBinaryOutput {
        if (bytes.size < 0x40) {
            return GenericBinaryOutput(
                TargetHeaderMetadata("PE", "0x0", "Truncated", emptyMap()),
                emptyList(), emptyList(), decodedText = "PE header truncated."
            )
        }
        val peOff = BinaryUtils.u32le(bytes, 0x3C).toInt()
        if (peOff + 24 > bytes.size) {
            return GenericBinaryOutput(
                TargetHeaderMetadata("PE", "0x0", "Invalid Offset", emptyMap()),
                emptyList(), emptyList(), decodedText = "Invalid PE header offset."
            )
        }

        val machine = BinaryUtils.u16le(bytes, peOff + 4)
        val numSections = BinaryUtils.u16le(bytes, peOff + 6)
        val optHeaderSize = BinaryUtils.u16le(bytes, peOff + 20)
        val characteristics = BinaryUtils.u16le(bytes, peOff + 22)

        val optOff = peOff + 24
        val magicOpt = BinaryUtils.u16le(bytes, optOff)
        val isPe32Plus = magicOpt == 0x20B
        val entryRva = if (optOff + 20 <= bytes.size) BinaryUtils.u32le(bytes, optOff + 16) else 0L
        val subsystem = if (optOff + 70 <= bytes.size) BinaryUtils.u16le(bytes, optOff + 68) else 0

        val arch = when (machine) {
            0x014C -> "x86 (I386)"
            0x8664 -> "x86-64 (AMD64)"
            0xAA64 -> "ARM64"
            0x01C0 -> "ARM"
            else -> "Machine 0x%04x".format(machine)
        }
        val subName = when (subsystem) {
            1 -> "Native"; 2 -> "Windows GUI"; 3 -> "Windows CUI (Console)"; else -> "Subsystem #$subsystem"
        }

        val secTableOff = optOff + optHeaderSize
        data class RawPeSec(val name: String, val va: Long, val vsize: Long, val rawPtr: Long, val rawSize: Long)
        val rawSecs = mutableListOf<RawPeSec>()
        val sections = mutableListOf<BinarySection>()
        for (i in 0 until minOf(numSections, 128)) {
            val sOff = secTableOff + i * 40
            if (sOff + 40 > bytes.size) break
            val name = BinaryUtils.readCString(bytes, sOff, 8)
            val virtSize = BinaryUtils.u32le(bytes, sOff + 8)
            val virtAddr = BinaryUtils.u32le(bytes, sOff + 12)
            val rawSize = BinaryUtils.u32le(bytes, sOff + 16)
            val rawPtr = BinaryUtils.u32le(bytes, sOff + 20)
            val ch = BinaryUtils.u32le(bytes, sOff + 36)
            val flags = buildString {
                if ((ch and 0x40000000L) != 0L) append("R")
                if ((ch and 0x80000000L) != 0L) append("W")
                if ((ch and 0x20000000L) != 0L) append("X")
                if (isEmpty()) append("-")
            }
            rawSecs.add(RawPeSec(name, virtAddr, virtSize, rawPtr, rawSize))
            sections.add(
                BinarySection(
                    name = name.ifEmpty { "sec_$i" },
                    type = if ((ch and 0x20L) != 0L) "CODE" else "DATA",
                    virtualAddress = virtAddr,
                    fileOffset = rawPtr,
                    size = maxOf(rawSize, virtSize),
                    flags = flags
                )
            )
        }

        fun rvaToOff(rva: Long): Int {
            val sec = rawSecs.firstOrNull { rva >= it.va && rva < it.va + maxOf(it.vsize, it.rawSize) } ?: return -1
            return (sec.rawPtr + (rva - sec.va)).toInt()
        }

        val symbols = mutableListOf<SymbolEntry>()
        val dataDirStart = if (isPe32Plus) optOff + 112 else optOff + 96

        // DataDirectory[0] = Export Directory
        if (dataDirStart + 8 <= bytes.size) {
            val expRva = BinaryUtils.u32le(bytes, dataDirStart)
            if (expRva > 0L) {
                val expOff = rvaToOff(expRva)
                if (expOff in 0..(bytes.size - 40)) {
                    val numNames = BinaryUtils.u32le(bytes, expOff + 24).toInt().coerceIn(0, 1000)
                    val addrFuncsOff = rvaToOff(BinaryUtils.u32le(bytes, expOff + 28))
                    val addrNamesOff = rvaToOff(BinaryUtils.u32le(bytes, expOff + 32))
                    val addrOrdOff = rvaToOff(BinaryUtils.u32le(bytes, expOff + 36))
                    if (addrNamesOff >= 0 && addrOrdOff >= 0 && addrFuncsOff >= 0) {
                        for (i in 0 until numNames) {
                            if (addrNamesOff + i * 4 + 4 > bytes.size || addrOrdOff + i * 2 + 2 > bytes.size) break
                            val nameOff = rvaToOff(BinaryUtils.u32le(bytes, addrNamesOff + i * 4))
                            val ord = BinaryUtils.u16le(bytes, addrOrdOff + i * 2)
                            val funcRva = if (addrFuncsOff + ord * 4 + 4 <= bytes.size) {
                                BinaryUtils.u32le(bytes, addrFuncsOff + ord * 4)
                            } else 0L
                            if (nameOff in 0 until bytes.size) {
                                val fnName = BinaryUtils.readCString(bytes, nameOff, 200)
                                if (fnName.isNotBlank()) {
                                    symbols.add(
                                        SymbolEntry(fnName, "PE Export (#$ord)", funcRva, 0L, SymbolKind.EXPORTED)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // DataDirectory[1] = Import Directory
        if (dataDirStart + 16 <= bytes.size) {
            val impRva = BinaryUtils.u32le(bytes, dataDirStart + 8)
            if (impRva > 0L) {
                var impOff = rvaToOff(impRva)
                var dllGuard = 0
                while (impOff in 0..(bytes.size - 20) && dllGuard < 128) {
                    dllGuard++
                    val origFirstThunk = BinaryUtils.u32le(bytes, impOff)
                    val nameRva = BinaryUtils.u32le(bytes, impOff + 12)
                    val firstThunk = BinaryUtils.u32le(bytes, impOff + 16)
                    if (nameRva == 0L && firstThunk == 0L) break
                    val dllNameOff = rvaToOff(nameRva)
                    val dllName = if (dllNameOff in 0 until bytes.size) BinaryUtils.readCString(bytes, dllNameOff, 128) else "unknown.dll"
                    val thunkRva = if (origFirstThunk != 0L) origFirstThunk else firstThunk
                    var thunkOff = rvaToOff(thunkRva)
                    val step = if (isPe32Plus) 8 else 4
                    var fnGuard = 0
                    while (thunkOff in 0..(bytes.size - step) && fnGuard < 256) {
                        fnGuard++
                        val entryVal = if (isPe32Plus) BinaryUtils.u64le(bytes, thunkOff) else BinaryUtils.u32le(bytes, thunkOff)
                        if (entryVal == 0L) break
                        val ordinalFlag = if (isPe32Plus) (entryVal ushr 63) != 0L else (entryVal and 0x80000000L) != 0L
                        val fnName = if (ordinalFlag) {
                            "Ordinal#${entryVal and 0xFFFFL}"
                        } else {
                            val hintNameOff = rvaToOff(entryVal and 0x7FFFFFFFL)
                            if (hintNameOff in 0..(bytes.size - 3)) BinaryUtils.readCString(bytes, hintNameOff + 2, 160) else "imp"
                        }
                        symbols.add(SymbolEntry("$dllName!$fnName", "PE Import ($dllName)", entryVal, 0L, SymbolKind.IMPORTED))
                        thunkOff += step
                    }
                    impOff += 20
                }
            }
        }

        // .NET CLR Metadata (DataDirectory[14] -> BSJB)
        var clrSummary = ""
        if (parseDotNet && dataDirStart + 15 * 8 <= bytes.size) {
            val clrRva = BinaryUtils.u32le(bytes, dataDirStart + 14 * 8)
            val clrOff = rvaToOff(clrRva)
            if (clrOff in 0..(bytes.size - 72)) {
                val metaRva = BinaryUtils.u32le(bytes, clrOff + 8)
                val metaOff = rvaToOff(metaRva)
                if (metaOff in 0..(bytes.size - 32) && BinaryUtils.u32le(bytes, metaOff) == 0x424A5342L) { // "BSJB"
                    val verLen = BinaryUtils.u32le(bytes, metaOff + 12).toInt().coerceIn(0, 64)
                    val clrVersion = if (metaOff + 16 + verLen <= bytes.size) {
                        BinaryUtils.readCString(bytes, metaOff + 16, verLen)
                    } else "CLR"
                    val numStreamsOff = metaOff + 16 + ((verLen + 3) and -4) + 2
                    val streamCount = if (numStreamsOff + 2 <= bytes.size) BinaryUtils.u16le(bytes, numStreamsOff) else 0
                    var sPos = numStreamsOff + 2
                    val streamNames = mutableListOf<String>()
                    for (s in 0 until minOf(streamCount, 16)) {
                        if (sPos + 8 > bytes.size) break
                        val sRelOff = BinaryUtils.u32le(bytes, sPos).toInt()
                        val sSize = BinaryUtils.u32le(bytes, sPos + 4).toInt()
                        val sName = BinaryUtils.readCString(bytes, sPos + 8, 32)
                        streamNames.add(sName)
                        if (sName == "#Strings" && metaOff + sRelOff + sSize <= bytes.size) {
                            extractDotNetStrings(bytes, metaOff + sRelOff, sSize, symbols)
                        }
                        val alignedName = ((sName.length + 1 + 3) and -4)
                        sPos += 8 + alignedName
                    }
                    clrSummary = "\nCLR Runtime: $clrVersion\nMetadata Streams: ${streamNames.joinToString(", ")}"
                }
            }
        }

        val isDll = (characteristics and 0x2000) != 0
        val extra = linkedMapOf(
            "PE Format" to (if (parseDotNet) ".NET CLR Assembly" else if (isPe32Plus) "PE32+ (64-bit)" else "PE32 (32-bit)"),
            "Kind" to if (isDll) "DLL Library" else "Executable (.exe)",
            "Subsystem" to subName,
            "Sections" to sections.size.toString(),
            "Imports/Exports" to symbols.size.toString()
        )

        return GenericBinaryOutput(
            metadata = TargetHeaderMetadata(
                architecture = if (parseDotNet) ".NET CIL ($arch)" else arch,
                entryPointHex = BinaryUtils.formatHexOffset(entryRva),
                subsystemOrVersion = subName,
                extraFacts = extra
            ),
            sections = sections,
            symbols = symbols.distinctBy { "${it.name}:${it.kind}" },
            decodedText = "// PE/COFF Header\nArchitecture: $arch\nFormat: ${extra["PE Format"]}\nEntry RVA: ${BinaryUtils.formatHexOffset(entryRva)}\nSections: ${sections.joinToString { it.name }}$clrSummary"
        )
    }

    private fun extractDotNetStrings(bytes: ByteArray, start: Int, size: Int, out: MutableList<SymbolEntry>) {
        var pos = start + 1
        val end = minOf(bytes.size, start + size)
        while (pos < end && out.size < 600) {
            val s = BinaryUtils.readCString(bytes, pos, 128)
            if (s.length >= 3 && s.all { it in ' '..'~' }) {
                val kind = if (s.contains('.')) SymbolKind.CLASS else SymbolKind.METHOD
                out.add(SymbolEntry(s, ".NET #Strings Metadata", pos.toLong(), s.length.toLong(), kind))
            }
            pos += s.length + 1
        }
    }

    fun inspectMachO(bytes: ByteArray): GenericBinaryOutput {
        if (bytes.size < 32) {
            return GenericBinaryOutput(
                TargetHeaderMetadata("Mach-O", "0x0", "Truncated", emptyMap()),
                emptyList(), emptyList(), decodedText = "Mach-O header truncated."
            )
        }
        val magicBe = BinaryUtils.u32be(bytes, 0)
        if (magicBe == 0xCAFEBABEL) {
            val nfat = BinaryUtils.u32be(bytes, 4).toInt().coerceIn(0, 16)
            val slices = mutableListOf<String>()
            for (i in 0 until nfat) {
                val off = 8 + i * 20
                if (off + 20 > bytes.size) break
                val cpu = BinaryUtils.u32be(bytes, off).toInt()
                val sliceOff = BinaryUtils.u32be(bytes, off + 8)
                val sliceSize = BinaryUtils.u32be(bytes, off + 12)
                slices.add("${machCpuName(cpu)} @ ${BinaryUtils.formatHexOffset(sliceOff)} (${BinaryUtils.formatByteSize(sliceSize)})")
            }
            return GenericBinaryOutput(
                metadata = TargetHeaderMetadata("Mach-O Universal (FAT)", "0x0", "$nfat architectures", mapOf("Slices" to slices.joinToString("; "))),
                sections = emptyList(),
                symbols = emptyList(),
                decodedText = "// Mach-O FAT Binary ($nfat slices)\n" + slices.joinToString("\n")
            )
        }

        val isLe = magicBe == 0xCEFAEDFEL || magicBe == 0xCFFAEDFEL
        val is64 = magicBe == 0xFEEDFACFL || magicBe == 0xCFFAEDFEL
        fun r32(off: Int) = if (isLe) BinaryUtils.u32le(bytes, off) else BinaryUtils.u32be(bytes, off)
        fun r64(off: Int) = if (isLe) BinaryUtils.u64le(bytes, off) else BinaryUtils.u64be(bytes, off)

        val cpuType = r32(4).toInt()
        val fileType = r32(12).toInt()
        val ncmds = r32(16).toInt().coerceIn(0, 256)
        val arch = machCpuName(cpuType)
        val hdrSize = if (is64) 32 else 28

        val sections = mutableListOf<BinarySection>()
        val symbols = mutableListOf<SymbolEntry>()
        val dylibs = mutableListOf<String>()
        var lcOff = hdrSize

        for (i in 0 until ncmds) {
            if (lcOff + 8 > bytes.size) break
            val cmd = r32(lcOff).toInt()
            val cmdSize = r32(lcOff + 4).toInt()
            if (cmdSize < 8 || lcOff + cmdSize > bytes.size) break

            when (cmd) {
                0x19 -> { // LC_SEGMENT_64
                    if (lcOff + 72 <= bytes.size) {
                        val segName = BinaryUtils.readCString(bytes, lcOff + 8, 16)
                        val vmaddr = r64(lcOff + 24)
                        val fileoff = r64(lcOff + 40)
                        val filesize = r64(lcOff + 48)
                        sections.add(BinarySection(segName, "LC_SEGMENT_64", vmaddr, fileoff, filesize, "SEG"))
                    }
                }
                0x01 -> { // LC_SEGMENT
                    if (lcOff + 56 <= bytes.size) {
                        val segName = BinaryUtils.readCString(bytes, lcOff + 8, 16)
                        val vmaddr = r32(lcOff + 24)
                        val fileoff = r32(lcOff + 32)
                        val filesize = r32(lcOff + 36)
                        sections.add(BinarySection(segName, "LC_SEGMENT", vmaddr, fileoff, filesize, "SEG"))
                    }
                }
                0x0C, 0x80000018.toInt() -> { // LC_LOAD_DYLIB
                    if (lcOff + 16 <= bytes.size) {
                        val strOff = r32(lcOff + 8).toInt()
                        if (lcOff + strOff < lcOff + cmdSize) {
                            val dylib = BinaryUtils.readCString(bytes, lcOff + strOff, 256)
                            dylibs.add(dylib)
                            symbols.add(SymbolEntry(dylib, "LC_LOAD_DYLIB", lcOff.toLong(), 0L, SymbolKind.IMPORTED))
                        }
                    }
                }
                0x02 -> { // LC_SYMTAB
                    if (lcOff + 24 <= bytes.size) {
                        val symOff = r32(lcOff + 8).toInt()
                        val nsyms = r32(lcOff + 12).toInt().coerceIn(0, 1500)
                        val strOff = r32(lcOff + 16).toInt()
                        val nlistSize = if (is64) 16 else 12
                        for (s in 0 until nsyms) {
                            val nOff = symOff + s * nlistSize
                            if (nOff + nlistSize > bytes.size) break
                            val strIdx = r32(nOff).toInt()
                            val nType = BinaryUtils.u8(bytes, nOff + 4)
                            val nVal = if (is64) r64(nOff + 8) else r32(nOff + 8)
                            if (strOff + strIdx in 0 until bytes.size) {
                                val sName = BinaryUtils.readCString(bytes, strOff + strIdx, 200)
                                if (sName.isNotBlank()) {
                                    val kind = if ((nType and 0x0E) == 0) SymbolKind.IMPORTED else SymbolKind.EXPORTED
                                    symbols.add(SymbolEntry(sName, "LC_SYMTAB", nVal, 0L, kind))
                                }
                            }
                        }
                    }
                }
            }
            lcOff += cmdSize
        }

        return GenericBinaryOutput(
            metadata = TargetHeaderMetadata(
                architecture = "Mach-O $arch",
                entryPointHex = sections.firstOrNull { it.name == "__TEXT" }?.let { BinaryUtils.formatHexOffset(it.virtualAddress) } ?: "0x0",
                subsystemOrVersion = "Type #$fileType ($ncmds load cmds)",
                extraFacts = mapOf(
                    "Bit Width" to if (is64) "64-bit" else "32-bit",
                    "Segments" to sections.size.toString(),
                    "Loaded Dylibs" to dylibs.size.toString(),
                    "Symbols" to symbols.size.toString()
                )
            ),
            sections = sections,
            symbols = symbols,
            decodedText = "// Mach-O Header ($arch)\nSegments: ${sections.joinToString { it.name }}\nDylibs (${dylibs.size}):\n${dylibs.joinToString("\n")}"
        )
    }

    private fun machCpuName(cpu: Int): String = when (cpu) {
        0x0100000C -> "ARM64"
        0x01000007 -> "x86-64"
        12 -> "ARM"
        7 -> "x86"
        else -> "CPU 0x%x".format(cpu)
    }

    fun inspectWasm(bytes: ByteArray): GenericBinaryOutput {
        val version = if (bytes.size >= 8) BinaryUtils.u32le(bytes, 4) else 1L
        val sections = mutableListOf<BinarySection>()
        val symbols = mutableListOf<SymbolEntry>()
        var offset = 8

        while (offset < bytes.size) {
            val secId = BinaryUtils.u8(bytes, offset)
            offset++
            val (secSize, nextOff) = BinaryUtils.readUleb128(bytes, offset)
            offset = nextOff
            if (secSize < 0 || offset + secSize > bytes.size) break

            val secName = when (secId) {
                0 -> "custom"; 1 -> "Type"; 2 -> "Import"; 3 -> "Function"; 4 -> "Table"
                5 -> "Memory"; 6 -> "Global"; 7 -> "Export"; 8 -> "Start"; 9 -> "Element"
                10 -> "Code"; 11 -> "Data"; else -> "Section#$secId"
            }
            sections.add(
                BinarySection(secName, "WASM_SEC_$secId", 0L, offset.toLong(), secSize.toLong(), if (secId == 10) "X" else "R")
            )
            if (secId == 7) parseWasmExports(bytes, offset, offset + secSize, symbols)
            else if (secId == 2) parseWasmImports(bytes, offset, offset + secSize, symbols)
            offset += secSize
        }

        return GenericBinaryOutput(
            metadata = TargetHeaderMetadata(
                architecture = "WebAssembly (wasm32)",
                entryPointHex = "0x00000008",
                subsystemOrVersion = "WASM v$version",
                extraFacts = mapOf("WASM Version" to version.toString(), "Sections" to sections.size.toString(), "Symbols" to symbols.size.toString())
            ),
            sections = sections,
            symbols = symbols,
            decodedText = "// WebAssembly Module v$version\nSections: ${sections.size}\nExports/Imports: ${symbols.size}"
        )
    }

    private fun parseWasmExports(bytes: ByteArray, start: Int, end: Int, out: MutableList<SymbolEntry>) {
        var pos = start
        val (count, afterCount) = BinaryUtils.readUleb128(bytes, pos); pos = afterCount
        for (i in 0 until minOf(count, 1000)) {
            if (pos >= end) break
            val (nameLen, afterLen) = BinaryUtils.readUleb128(bytes, pos); pos = afterLen
            if (nameLen < 0 || pos + nameLen + 1 > end) break
            val name = String(bytes, pos, nameLen, Charsets.UTF_8); pos += nameLen
            val kind = BinaryUtils.u8(bytes, pos); pos++
            val (idx, afterIdx) = BinaryUtils.readUleb128(bytes, pos); pos = afterIdx
            val kindLabel = when (kind) { 0 -> "func"; 1 -> "table"; 2 -> "memory"; 3 -> "global"; else -> "kind#$kind" }
            out.add(SymbolEntry(name, "WASM Export ($kindLabel #$idx)", pos.toLong(), 0L, SymbolKind.EXPORTED))
        }
    }

    private fun parseWasmImports(bytes: ByteArray, start: Int, end: Int, out: MutableList<SymbolEntry>) {
        var pos = start
        val (count, afterCount) = BinaryUtils.readUleb128(bytes, pos); pos = afterCount
        for (i in 0 until minOf(count, 1000)) {
            if (pos >= end) break
            val (modLen, p1) = BinaryUtils.readUleb128(bytes, pos); pos = p1
            if (modLen < 0 || pos + modLen > end) break
            val modName = String(bytes, pos, modLen, Charsets.UTF_8); pos += modLen
            val (fieldLen, p2) = BinaryUtils.readUleb128(bytes, pos); pos = p2
            if (fieldLen < 0 || pos + fieldLen + 1 > end) break
            val fieldName = String(bytes, pos, fieldLen, Charsets.UTF_8); pos += fieldLen
            val kind = BinaryUtils.u8(bytes, pos); pos++
            if (kind == 0) { val (_, p3) = BinaryUtils.readUleb128(bytes, pos); pos = p3 } else break
            out.add(SymbolEntry("$modName.$fieldName", "WASM Import (func)", pos.toLong(), 0L, SymbolKind.IMPORTED))
        }
    }

    fun inspectAsar(bytes: ByteArray): GenericBinaryOutput {
        if (bytes.size < 16) {
            return GenericBinaryOutput(
                TargetHeaderMetadata("Electron ASAR", "0x0", "Truncated", emptyMap()),
                emptyList(), emptyList(), decodedText = "ASAR header truncated."
            )
        }
        val headerSize = BinaryUtils.u32le(bytes, 4).toInt()
        val jsonStrLen = BinaryUtils.u32le(bytes, 12).toInt()
        val jsonStart = 16
        val jsonEnd = (jsonStart + jsonStrLen).coerceAtMost(bytes.size)
        val headerJsonText = if (jsonEnd > jsonStart) String(bytes, jsonStart, jsonEnd - jsonStart, Charsets.UTF_8) else ""
        val entries = mutableListOf<ContainerEntry>()
        val dataBaseOffset = 8 + headerSize

        runCatching {
            val root = JSONObject(headerJsonText)
            fun walk(obj: JSONObject, prefix: String) {
                val filesObj = obj.optJSONObject("files") ?: return
                val keys = filesObj.keys()
                while (keys.hasNext() && entries.size < 5000) {
                    val key = keys.next()
                    val child = filesObj.optJSONObject(key) ?: continue
                    val fullPath = if (prefix.isEmpty()) key else "$prefix/$key"
                    if (child.has("files")) {
                        walk(child, fullPath)
                    } else {
                        val size = child.optLong("size", 0L)
                        val offset = child.optString("offset", "0").toLongOrNull() ?: 0L
                        val cat = when {
                            fullPath.endsWith(".js") || fullPath.endsWith(".mjs") || fullPath.endsWith(".json") -> EntryCategory.SOURCE
                            fullPath.endsWith(".node") -> EntryCategory.NATIVE_LIB
                            fullPath.endsWith(".db") || fullPath.endsWith(".sqlite") -> EntryCategory.DATABASE
                            else -> EntryCategory.ASSETS
                        }
                        entries.add(ContainerEntry(fullPath, size, size, dataBaseOffset + offset, cat, size in 1..4_000_000))
                    }
                }
            }
            walk(root, "")
        }

        return GenericBinaryOutput(
            metadata = TargetHeaderMetadata(
                architecture = "Electron ASAR Bundle",
                entryPointHex = BinaryUtils.formatHexOffset(dataBaseOffset.toLong()),
                subsystemOrVersion = "${entries.size} files",
                extraFacts = mapOf(
                    "Header Size" to BinaryUtils.formatByteSize(headerSize.toLong()),
                    "Data Base Offset" to BinaryUtils.formatHexOffset(dataBaseOffset.toLong()),
                    "Bundled Files" to entries.size.toString()
                )
            ),
            sections = emptyList(),
            symbols = emptyList(),
            entries = entries,
            decodedText = headerJsonText.take(8000)
        )
    }

    fun extractAsarEntry(bytes: ByteArray, entry: ContainerEntry): ByteArray? {
        val absOffset = entry.crc32.toInt()
        val size = entry.uncompressedSize.toInt()
        if (absOffset < 0 || size <= 0 || absOffset + size > bytes.size) return null
        return bytes.copyOfRange(absOffset, absOffset + size)
    }
}
