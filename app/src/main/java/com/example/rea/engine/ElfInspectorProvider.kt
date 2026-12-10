package com.example.rea.engine

object ElfInspectorProvider {

    data class ElfInspectOutput(
        val metadata: TargetHeaderMetadata,
        val sections: List<BinarySection>,
        val symbols: List<SymbolEntry>,
        val procedures: List<DisassembledProcedure>,
        val xrefs: List<XrefEntry>,
        val summaryText: String
    )

    fun inspect(bytes: ByteArray): ElfInspectOutput {
        if (bytes.size < 52) {
            return ElfInspectOutput(
                metadata = TargetHeaderMetadata("Unknown ELF", "0x0", "Truncated", emptyMap()),
                sections = emptyList(),
                symbols = emptyList(),
                procedures = emptyList(),
                xrefs = emptyList(),
                summaryText = "ELF header truncated."
            )
        }

        val elfClass = BinaryUtils.u8(bytes, 4)
        val dataEnc = BinaryUtils.u8(bytes, 5)
        val is64 = elfClass == 2
        val isLe = dataEnc != 2

        fun r16(off: Int) = if (isLe) BinaryUtils.u16le(bytes, off) else BinaryUtils.u16be(bytes, off)
        fun r32(off: Int) = if (isLe) BinaryUtils.u32le(bytes, off) else BinaryUtils.u32be(bytes, off)
        fun r64(off: Int) = if (isLe) BinaryUtils.u64le(bytes, off) else BinaryUtils.u64be(bytes, off)

        val eType = r16(16)
        val eMachine = r16(18)
        val eEntry = if (is64) r64(24) else r32(24)
        val ePhoff = if (is64) r64(32).toInt() else r32(28).toInt()
        val eShoff = if (is64) r64(40).toInt() else r32(32).toInt()
        val ePhentsize = if (is64) r16(54) else r16(42)
        val ePhnum = if (is64) r16(56) else r16(44)
        val eShentsize = if (is64) r16(58) else r16(46)
        val eShnum = if (is64) r16(60) else r16(48)
        val eShstrndx = if (is64) r16(62) else r16(50)

        val arch = when (eMachine) {
            3 -> "x86 (32-bit)"
            40 -> "ARM (32-bit)"
            62 -> "x86-64"
            183 -> "AArch64 (ARM64)"
            243 -> "RISC-V"
            else -> "Machine #$eMachine"
        }

        val typeLabel = when (eType) {
            1 -> "ET_REL (Relocatable)"
            2 -> "ET_EXEC (Executable)"
            3 -> "ET_DYN (Shared Object / PIE)"
            4 -> "ET_CORE (Core Dump)"
            else -> "Type #$eType"
        }

        var shstrtabOffset = -1
        if (eShoff > 0 && eShentsize >= (if (is64) 64 else 40) && eShstrndx in 0 until eShnum) {
            val shStrHdrOff = eShoff + eShstrndx * eShentsize
            if (shStrHdrOff + eShentsize <= bytes.size) {
                shstrtabOffset = if (is64) r64(shStrHdrOff + 24).toInt() else r32(shStrHdrOff + 16).toInt()
            }
        }

        data class RawSection(
            val name: String,
            val shType: Long,
            val flags: Long,
            val addr: Long,
            val offset: Long,
            val size: Long,
            val link: Int
        )

        val rawSections = mutableListOf<RawSection>()
        val sections = mutableListOf<BinarySection>()

        if (eShoff > 0 && eShentsize >= (if (is64) 64 else 40)) {
            for (i in 0 until minOf(eShnum, 512)) {
                val off = eShoff + i * eShentsize
                if (off + eShentsize > bytes.size) break
                val nameIdx = r32(off).toInt()
                val shType = r32(off + 4)
                val shFlags = if (is64) r64(off + 8) else r32(off + 8)
                val shAddr = if (is64) r64(off + 16) else r32(off + 12)
                val shOffset = if (is64) r64(off + 24) else r32(off + 16)
                val shSize = if (is64) r64(off + 32) else r32(off + 20)
                val shLink = if (is64) r32(off + 40).toInt() else r32(off + 24).toInt()

                val secName = if (shstrtabOffset >= 0 && nameIdx >= 0 && shstrtabOffset + nameIdx < bytes.size) {
                    BinaryUtils.readCString(bytes, shstrtabOffset + nameIdx, 128)
                } else "sec_$i"

                val flagStr = buildString {
                    if ((shFlags and 0x2L) != 0L) append("A")
                    if ((shFlags and 0x1L) != 0L) append("W")
                    if ((shFlags and 0x4L) != 0L) append("X")
                    if (isEmpty()) append("-")
                }

                rawSections.add(RawSection(secName, shType, shFlags, shAddr, shOffset, shSize, shLink))
                sections.add(
                    BinarySection(
                        name = secName.ifEmpty { "<null>" },
                        type = elfSectionTypeName(shType),
                        virtualAddress = shAddr,
                        fileOffset = shOffset,
                        size = shSize,
                        flags = flagStr
                    )
                )
            }
        }

        val textSection = rawSections.firstOrNull { it.name == ".text" }
            ?: rawSections.firstOrNull { (it.flags and 0x4L) != 0L && it.size > 0 }

        fun vaddrToFileOffset(va: Long): Long {
            val sec = rawSections.firstOrNull { va >= it.addr && va < it.addr + it.size && it.offset > 0 }
            return if (sec != null) sec.offset + (va - sec.addr) else va
        }

        val symbols = mutableListOf<SymbolEntry>()
        val symEntrySize = if (is64) 24 else 16
        for (sec in rawSections) {
            if (sec.shType != 2L && sec.shType != 11L) continue
            val strSec = rawSections.getOrNull(sec.link) ?: continue
            val symStart = sec.offset.toInt()
            val symCount = (sec.size / symEntrySize).toInt().coerceIn(0, 4000)
            val strBase = strSec.offset.toInt()

            for (i in 0 until symCount) {
                val sOff = symStart + i * symEntrySize
                if (sOff + symEntrySize > bytes.size) break
                val stName = r32(sOff).toInt()
                val stInfo: Int
                val stShndx: Int
                val stValue: Long
                val stSize: Long
                if (is64) {
                    stInfo = BinaryUtils.u8(bytes, sOff + 4)
                    stShndx = r16(sOff + 6)
                    stValue = r64(sOff + 8)
                    stSize = r64(sOff + 16)
                } else {
                    stValue = r32(sOff + 4)
                    stSize = r32(sOff + 8)
                    stInfo = BinaryUtils.u8(bytes, sOff + 12)
                    stShndx = r16(sOff + 14)
                }
                if (stName <= 0 || strBase + stName >= bytes.size) continue
                val symName = BinaryUtils.readCString(bytes, strBase + stName, 256)
                if (symName.isBlank()) continue

                val bind = (stInfo ushr 4) and 0xF
                val type = stInfo and 0xF
                val isImported = stShndx == 0
                val kind = if (isImported) SymbolKind.IMPORTED else SymbolKind.EXPORTED
                val bindStr = when (bind) { 0 -> "LOCAL"; 1 -> "GLOBAL"; 2 -> "WEAK"; else -> "BIND#$bind" }
                val typeStr = when (type) { 1 -> "OBJECT"; 2 -> "FUNC"; 3 -> "SECTION"; else -> "SYM" }

                val codeFileOff = if (!isImported && type == 2 && stValue > 0L) vaddrToFileOffset(stValue) else -1L
                symbols.add(
                    SymbolEntry(
                        name = symName,
                        detail = "${sec.name} • $bindStr $typeStr",
                        addressOrOffset = stValue,
                        size = stSize,
                        kind = kind,
                        codeOffset = codeFileOff,
                        codeSize = stSize.toInt().coerceIn(64, 512)
                    )
                )
            }
        }

        // Disassemble .text entry + top exported functions for AArch64 / x86-64
        val procedures = mutableListOf<DisassembledProcedure>()
        val xrefs = mutableListOf<XrefEntry>()

        if (textSection != null && (eMachine == 183 || eMachine == 62)) {
            val disasmText = if (eMachine == 183) {
                DisassemblerEngine.disassembleAArch64(
                    bytes, textSection.offset.toInt(), textSection.addr,
                    textSection.size.toInt().coerceAtMost(256), "${textSection.name} (entry)"
                )
            } else {
                DisassemblerEngine.disassembleX86_64(
                    bytes, textSection.offset.toInt(), textSection.addr,
                    textSection.size.toInt().coerceAtMost(256), "${textSection.name} (entry)"
                )
            }
            procedures.add(disasmText)
        }

        val exportedFuncs = symbols.filter { it.kind == SymbolKind.EXPORTED && it.codeOffset > 0L }.take(24)
        for (fn in exportedFuncs) {
            if (eMachine == 183) {
                val proc = DisassemblerEngine.disassembleAArch64(
                    bytes, fn.codeOffset.toInt(), fn.addressOrOffset, fn.codeSize, fn.name
                )
                procedures.add(proc)
                proc.callees.forEach { callee -> xrefs.add(XrefEntry(fn.name, callee, "BL", fn.addressOrOffset)) }
            } else if (eMachine == 62) {
                val proc = DisassemblerEngine.disassembleX86_64(
                    bytes, fn.codeOffset.toInt(), fn.addressOrOffset, fn.codeSize, fn.name
                )
                procedures.add(proc)
                proc.callees.forEach { callee -> xrefs.add(XrefEntry(fn.name, callee, "CALL", fn.addressOrOffset)) }
            }
        }

        var interpPath: String? = null
        var hasRelro = false
        if (ePhoff > 0 && ePhentsize >= (if (is64) 56 else 32)) {
            for (i in 0 until minOf(ePhnum, 64)) {
                val pOff = ePhoff + i * ePhentsize
                if (pOff + ePhentsize > bytes.size) break
                val pType = r32(pOff)
                if (pType == 3L) {
                    val off = if (is64) r64(pOff + 8).toInt() else r32(pOff + 4).toInt()
                    if (off in 0 until bytes.size) interpPath = BinaryUtils.readCString(bytes, off, 256)
                } else if (pType == 0x6474E552L) {
                    hasRelro = true
                }
            }
        }

        val summary = buildString {
            appendLine("// ELF Header Summary")
            appendLine("Class: ${if (is64) "ELF64" else "ELF32"} (${if (isLe) "Little Endian" else "Big Endian"})")
            appendLine("Architecture: $arch")
            appendLine("Type: $typeLabel")
            appendLine("Entry Point: ${BinaryUtils.formatHexOffset(eEntry)}")
            if (interpPath != null) appendLine("Interpreter: $interpPath")
            appendLine("RELRO Hardening: ${if (hasRelro) "Present" else "Absent"}")
            appendLine("Sections: ${sections.size} | Program Headers: $ePhnum | Symbols: ${symbols.size} | Disassembled Procs: ${procedures.size}")
        }.trim()

        val extra = linkedMapOf(
            "ELF Class" to if (is64) "64-bit" else "32-bit",
            "Endianness" to if (isLe) "Little Endian" else "Big Endian",
            "Object Type" to typeLabel,
            "Section Count" to sections.size.toString(),
            "Program Headers" to ePhnum.toString(),
            "RELRO" to if (hasRelro) "Yes" else "No",
            "Disassembled Procs" to procedures.size.toString()
        )
        if (interpPath != null) extra["Interpreter"] = interpPath

        return ElfInspectOutput(
            metadata = TargetHeaderMetadata(
                architecture = arch,
                entryPointHex = BinaryUtils.formatHexOffset(eEntry),
                subsystemOrVersion = typeLabel,
                extraFacts = extra
            ),
            sections = sections,
            symbols = symbols.distinctBy { "${it.name}:${it.kind}:${it.addressOrOffset}" },
            procedures = procedures,
            xrefs = xrefs.distinctBy { "${it.source}->${it.target}" },
            summaryText = summary
        )
    }

    private fun elfSectionTypeName(type: Long): String = when (type) {
        0L -> "NULL"; 1L -> "PROGBITS"; 2L -> "SYMTAB"; 3L -> "STRTAB"
        4L -> "RELA"; 5L -> "HASH"; 6L -> "DYNAMIC"; 7L -> "NOTE"
        8L -> "NOBITS"; 9L -> "REL"; 11L -> "DYNSYM"; 14L -> "INIT_ARRAY"
        15L -> "FINI_ARRAY"; else -> "0x%x".format(type)
    }
}
