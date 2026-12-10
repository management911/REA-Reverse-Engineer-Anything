package com.example.rea.engine

object DexInspectorProvider {

    data class DexInspectOutput(
        val metadata: TargetHeaderMetadata,
        val symbols: List<SymbolEntry>,
        val sections: List<BinarySection>,
        val procedures: List<DisassembledProcedure>,
        val xrefs: List<XrefEntry>,
        val summaryText: String
    )

    fun inspect(bytes: ByteArray): DexInspectOutput {
        if (bytes.size < 112) {
            return DexInspectOutput(
                metadata = TargetHeaderMetadata("Dalvik / ART", "0x0", "Invalid DEX", emptyMap()),
                symbols = emptyList(),
                sections = emptyList(),
                procedures = emptyList(),
                xrefs = emptyList(),
                summaryText = "DEX file truncated (< 112 byte header)."
            )
        }

        val version = String(bytes, 4, 3, Charsets.US_ASCII)
        val checksum = BinaryUtils.u32le(bytes, 8)
        val fileSize = BinaryUtils.u32le(bytes, 32)
        val stringIdsSize = BinaryUtils.u32le(bytes, 56).toInt()
        val stringIdsOff = BinaryUtils.u32le(bytes, 60).toInt()
        val typeIdsSize = BinaryUtils.u32le(bytes, 64).toInt()
        val typeIdsOff = BinaryUtils.u32le(bytes, 68).toInt()
        val protoIdsSize = BinaryUtils.u32le(bytes, 72).toInt()
        val protoIdsOff = BinaryUtils.u32le(bytes, 76).toInt()
        val fieldIdsSize = BinaryUtils.u32le(bytes, 80).toInt()
        val fieldIdsOff = BinaryUtils.u32le(bytes, 84).toInt()
        val methodIdsSize = BinaryUtils.u32le(bytes, 88).toInt()
        val methodIdsOff = BinaryUtils.u32le(bytes, 92).toInt()
        val classDefsSize = BinaryUtils.u32le(bytes, 96).toInt()
        val classDefsOff = BinaryUtils.u32le(bytes, 100).toInt()
        val dataSize = BinaryUtils.u32le(bytes, 104)
        val dataOff = BinaryUtils.u32le(bytes, 108)

        val sections = listOf(
            BinarySection("string_ids", "STRING_POOL_IDX", 0, stringIdsOff.toLong(), stringIdsSize * 4L, "R"),
            BinarySection("type_ids", "TYPE_DESC_IDX", 0, typeIdsOff.toLong(), typeIdsSize * 4L, "R"),
            BinarySection("proto_ids", "PROTO_IDX", 0, protoIdsOff.toLong(), protoIdsSize * 12L, "R"),
            BinarySection("field_ids", "FIELD_IDX", 0, fieldIdsOff.toLong(), fieldIdsSize * 8L, "R"),
            BinarySection("method_ids", "METHOD_IDX", 0, methodIdsOff.toLong(), methodIdsSize * 8L, "R"),
            BinarySection("class_defs", "CLASS_DEF", 0, classDefsOff.toLong(), classDefsSize * 32L, "R"),
            BinarySection("data", "DEX_DATA", 0, dataOff, dataSize, "R/X")
        )

        val maxStrings = minOf(stringIdsSize, 30_000)
        val stringTable = ArrayList<String>(maxStrings)
        for (i in 0 until maxStrings) {
            val idPos = stringIdsOff + i * 4
            if (idPos + 4 > bytes.size) break
            val dataOffset = BinaryUtils.u32le(bytes, idPos).toInt()
            if (dataOffset <= 0 || dataOffset >= bytes.size) {
                stringTable.add("")
                continue
            }
            val (utf16Len, strStart) = BinaryUtils.readUleb128(bytes, dataOffset)
            var end = strStart
            val maxScan = minOf(bytes.size, strStart + (utf16Len * 3).coerceIn(1, 2048))
            while (end < maxScan && bytes[end] != 0.toByte()) {
                end++
            }
            stringTable.add(String(bytes, strStart, end - strStart, Charsets.UTF_8))
        }

        fun resolveString(idx: Int): String = stringTable.getOrNull(idx) ?: "str#$idx"

        fun resolveType(typeIdx: Int): String {
            val off = typeIdsOff + typeIdx * 4
            if (typeIdx < 0 || off + 4 > bytes.size) return "type#$typeIdx"
            val strIdx = BinaryUtils.u32le(bytes, off).toInt()
            return formatDexDescriptor(resolveString(strIdx))
        }

        fun resolveMethod(methodIdx: Int): String {
            val mOff = methodIdsOff + methodIdx * 8
            if (methodIdx < 0 || mOff + 8 > bytes.size) return "method#$methodIdx"
            val ownerIdx = BinaryUtils.u16le(bytes, mOff)
            val nameIdx = BinaryUtils.u32le(bytes, mOff + 4).toInt()
            return "${resolveType(ownerIdx)}.${resolveString(nameIdx)}()"
        }

        fun resolveField(fieldIdx: Int): String {
            val fOff = fieldIdsOff + fieldIdx * 8
            if (fieldIdx < 0 || fOff + 8 > bytes.size) return "field#$fieldIdx"
            val ownerIdx = BinaryUtils.u16le(bytes, fOff)
            val nameIdx = BinaryUtils.u32le(bytes, fOff + 4).toInt()
            return "${resolveType(ownerIdx)}.${resolveString(nameIdx)}"
        }

        val symbols = mutableListOf<SymbolEntry>()
        val procedures = mutableListOf<DisassembledProcedure>()
        val xrefs = mutableListOf<XrefEntry>()
        val classReport = StringBuilder()
        classReport.append("// DEX v$version • $classDefsSize classes • $methodIdsSize methods • $fieldIdsSize fields\n\n")

        val maxClasses = minOf(classDefsSize, 1_200)
        for (i in 0 until maxClasses) {
            val defOff = classDefsOff + i * 32
            if (defOff + 32 > bytes.size) break
            val classIdx = BinaryUtils.u32le(bytes, defOff).toInt()
            val accessFlags = BinaryUtils.u32le(bytes, defOff + 4).toInt()
            val superIdx = BinaryUtils.u32le(bytes, defOff + 8).toInt()
            val classDataOff = BinaryUtils.u32le(bytes, defOff + 24).toInt()

            val className = resolveType(classIdx)
            val superName = if (superIdx != -1) resolveType(superIdx) else "Object"
            val flagsLabel = formatAccessFlags(accessFlags)
            symbols.add(
                SymbolEntry(
                    name = className,
                    detail = "$flagsLabel extends $superName",
                    addressOrOffset = defOff.toLong(),
                    size = 32L,
                    kind = SymbolKind.CLASS
                )
            )
            if (i < 100) {
                classReport.append("$flagsLabel class $className : $superName\n")
            }

            // Parse class_data_item to recover real methods + code_item bytecode disassembly
            if (classDataOff in 1 until bytes.size && procedures.size < 180) {
                parseClassDataAndMethods(
                    bytes = bytes,
                    classDataOff = classDataOff,
                    resolveMethod = ::resolveMethod,
                    resolveString = ::resolveString,
                    resolveField = ::resolveField,
                    resolveType = ::resolveType,
                    proceduresOut = procedures,
                    xrefsOut = xrefs,
                    symbolsOut = symbols
                )
            }
        }

        val maxMethods = minOf(methodIdsSize, 1_500)
        for (i in 0 until maxMethods) {
            val mOff = methodIdsOff + i * 8
            if (mOff + 8 > bytes.size) break
            val fullName = resolveMethod(i)
            if (symbols.none { it.kind == SymbolKind.METHOD && it.name == fullName }) {
                symbols.add(
                    SymbolEntry(
                        name = fullName,
                        detail = "DEX Method #$i",
                        addressOrOffset = mOff.toLong(),
                        size = 8L,
                        kind = SymbolKind.METHOD
                    )
                )
            }
        }

        val maxFields = minOf(fieldIdsSize, 800)
        for (i in 0 until maxFields) {
            val fOff = fieldIdsOff + i * 8
            if (fOff + 8 > bytes.size) break
            val ownerIdx = BinaryUtils.u16le(bytes, fOff)
            val typeIdx = BinaryUtils.u16le(bytes, fOff + 2)
            val nameIdx = BinaryUtils.u32le(bytes, fOff + 4).toInt()
            symbols.add(
                SymbolEntry(
                    name = "${resolveType(ownerIdx)}.${resolveString(nameIdx)}",
                    detail = resolveType(typeIdx),
                    addressOrOffset = fOff.toLong(),
                    size = 8L,
                    kind = SymbolKind.FIELD
                )
            )
        }

        val extra = linkedMapOf(
            "DEX Version" to version,
            "Adler32 Checksum" to "0x%08x".format(checksum),
            "Declared Size" to BinaryUtils.formatByteSize(fileSize),
            "String IDs" to stringIdsSize.toString(),
            "Method IDs" to methodIdsSize.toString(),
            "Class Defs" to classDefsSize.toString(),
            "Decoded Procedures" to procedures.size.toString(),
            "Recovered Xrefs" to xrefs.size.toString()
        )

        return DexInspectOutput(
            metadata = TargetHeaderMetadata(
                architecture = "Dalvik / ART Bytecode",
                entryPointHex = "0x%08x".format(dataOff),
                subsystemOrVersion = "DEX v$version",
                extraFacts = extra
            ),
            symbols = symbols.distinctBy { "${it.name}:${it.kind}:${it.codeOffset}" },
            sections = sections,
            procedures = procedures,
            xrefs = xrefs.distinctBy { "${it.source}->${it.target}" }.take(1000),
            summaryText = classReport.toString().trim()
        )
    }

    private fun parseClassDataAndMethods(
        bytes: ByteArray,
        classDataOff: Int,
        resolveMethod: (Int) -> String,
        resolveString: (Int) -> String,
        resolveField: (Int) -> String,
        resolveType: (Int) -> String,
        proceduresOut: MutableList<DisassembledProcedure>,
        xrefsOut: MutableList<XrefEntry>,
        symbolsOut: MutableList<SymbolEntry>
    ) {
        var pos = classDataOff
        val (staticFieldsSize, p1) = BinaryUtils.readUleb128(bytes, pos); pos = p1
        val (instanceFieldsSize, p2) = BinaryUtils.readUleb128(bytes, pos); pos = p2
        val (directMethodsSize, p3) = BinaryUtils.readUleb128(bytes, pos); pos = p3
        val (virtualMethodsSize, p4) = BinaryUtils.readUleb128(bytes, pos); pos = p4

        // Skip encoded_field entries (2 uleb128 per field)
        repeat((staticFieldsSize + instanceFieldsSize).coerceIn(0, 2000)) {
            if (pos >= bytes.size) return
            val (_, next1) = BinaryUtils.readUleb128(bytes, pos); pos = next1
            val (_, next2) = BinaryUtils.readUleb128(bytes, pos); pos = next2
        }

        fun readMethodBlock(count: Int) {
            var methodIdx = 0
            repeat(count.coerceIn(0, 500)) {
                if (pos >= bytes.size) return
                val (idxDiff, q1) = BinaryUtils.readUleb128(bytes, pos); pos = q1
                val (accFlags, q2) = BinaryUtils.readUleb128(bytes, pos); pos = q2
                val (codeOff, q3) = BinaryUtils.readUleb128(bytes, pos); pos = q3
                methodIdx += idxDiff
                val mName = resolveMethod(methodIdx)
                if (codeOff > 0 && codeOff < bytes.size) {
                    symbolsOut.add(
                        SymbolEntry(
                            name = mName,
                            detail = "${formatAccessFlags(accFlags)} • code@${BinaryUtils.formatHexOffset(codeOff.toLong())}",
                            addressOrOffset = codeOff.toLong(),
                            size = 0L,
                            kind = SymbolKind.METHOD,
                            codeOffset = codeOff.toLong(),
                            codeSize = BinaryUtils.u32le(bytes, codeOff + 12).toInt() * 2
                        )
                    )
                    if (proceduresOut.size < 160) {
                        val proc = DisassemblerEngine.disassembleDalvik(
                            bytes = bytes,
                            codeItemOffset = codeOff,
                            methodName = mName,
                            stringResolver = resolveString,
                            methodResolver = resolveMethod,
                            fieldResolver = resolveField,
                            typeResolver = resolveType
                        )
                        if (proc != null) {
                            proceduresOut.add(proc)
                            proc.callees.forEach { callee ->
                                if (xrefsOut.size < 1200) {
                                    xrefsOut.add(XrefEntry(mName, callee, "CALL", proc.address))
                                }
                            }
                            proc.instructions.forEach { insn ->
                                if (insn.mnemonic.startsWith("const-string") && xrefsOut.size < 1200) {
                                    xrefsOut.add(XrefEntry(mName, insn.operands, "STRING_REF", insn.address))
                                }
                            }
                        }
                    }
                }
            }
        }

        readMethodBlock(directMethodsSize)
        readMethodBlock(virtualMethodsSize)
    }

    private fun formatDexDescriptor(desc: String): String {
        if (desc.startsWith("L") && desc.endsWith(";")) {
            return desc.substring(1, desc.length - 1).replace('/', '.')
        }
        return when (desc) {
            "V" -> "void"
            "Z" -> "boolean"
            "B" -> "byte"
            "S" -> "short"
            "C" -> "char"
            "I" -> "int"
            "J" -> "long"
            "F" -> "float"
            "D" -> "double"
            else -> if (desc.startsWith("[")) "${formatDexDescriptor(desc.substring(1))}[]" else desc
        }
    }

    private fun formatAccessFlags(flags: Int): String {
        val parts = mutableListOf<String>()
        if ((flags and 0x1) != 0) parts.add("public")
        if ((flags and 0x2) != 0) parts.add("private")
        if ((flags and 0x4) != 0) parts.add("protected")
        if ((flags and 0x8) != 0) parts.add("static")
        if ((flags and 0x10) != 0) parts.add("final")
        if ((flags and 0x200) != 0) parts.add("interface")
        if ((flags and 0x400) != 0) parts.add("abstract")
        return if (parts.isEmpty()) "package" else parts.joinToString(" ")
    }
}
