package com.example.rea.engine

object DisassemblerEngine {

    fun disassembleDalvik(
        bytes: ByteArray,
        codeItemOffset: Int,
        methodName: String,
        stringResolver: (Int) -> String,
        methodResolver: (Int) -> String,
        fieldResolver: (Int) -> String,
        typeResolver: (Int) -> String
    ): DisassembledProcedure? {
        if (codeItemOffset < 0 || codeItemOffset + 16 > bytes.size) return null
        val registers = BinaryUtils.u16le(bytes, codeItemOffset)
        val ins = BinaryUtils.u16le(bytes, codeItemOffset + 2)
        val outs = BinaryUtils.u16le(bytes, codeItemOffset + 4)
        val insnsSizeWords = BinaryUtils.u32le(bytes, codeItemOffset + 12).toInt().coerceIn(0, 4096)
        val insnsStart = codeItemOffset + 16
        if (insnsStart + insnsSizeWords * 2 > bytes.size) return null

        val instructions = mutableListOf<DisassembledInstruction>()
        val callees = mutableSetOf<String>()
        val branchTargets = mutableSetOf<Long>()
        var w = 0

        while (w < insnsSizeWords && instructions.size < 350) {
            val addr = (insnsStart + w * 2).toLong()
            val unit = BinaryUtils.u16le(bytes, insnsStart + w * 2)
            val op = unit and 0xFF
            val hi = (unit ushr 8) and 0xFF
            var wordCount = 1
            var mnemonic = "op_0x%02x".format(op)
            var operands = ""
            var comment = ""

            fun wordAt(idx: Int): Int {
                val p = insnsStart + (w + idx) * 2
                return if (p + 2 <= bytes.size) BinaryUtils.u16le(bytes, p) else 0
            }

            when (op) {
                0x00 -> mnemonic = "nop"
                0x01 -> { mnemonic = "move"; operands = "v${hi and 0xF}, v${(hi ushr 4) and 0xF}" }
                0x0A -> { mnemonic = "move-result"; operands = "v$hi" }
                0x0B -> { mnemonic = "move-result-wide"; operands = "v$hi" }
                0x0C -> { mnemonic = "move-result-object"; operands = "v$hi" }
                0x0D -> { mnemonic = "move-exception"; operands = "v$hi" }
                0x0E -> mnemonic = "return-void"
                0x0F -> { mnemonic = "return"; operands = "v$hi" }
                0x10 -> { mnemonic = "return-wide"; operands = "v$hi" }
                0x11 -> { mnemonic = "return-object"; operands = "v$hi" }
                0x12 -> {
                    val lit = ((hi ushr 4) shl 28) shr 28
                    mnemonic = "const/4"
                    operands = "v${hi and 0xF}, #$lit"
                }
                0x13 -> {
                    wordCount = 2
                    mnemonic = "const/16"
                    operands = "v$hi, #${wordAt(1).toShort()}"
                }
                0x14 -> {
                    wordCount = 3
                    val val32 = (wordAt(1) and 0xFFFF) or (wordAt(2) shl 16)
                    mnemonic = "const"
                    operands = "v$hi, #0x%x".format(val32)
                }
                0x1A -> {
                    wordCount = 2
                    val strIdx = wordAt(1)
                    val s = stringResolver(strIdx).replace("\n", "\\n").take(64)
                    mnemonic = "const-string"
                    operands = "v$hi, \"$s\""
                }
                0x1B -> {
                    wordCount = 3
                    val strIdx = (wordAt(1) and 0xFFFF) or (wordAt(2) shl 16)
                    val s = stringResolver(strIdx).replace("\n", "\\n").take(64)
                    mnemonic = "const-string/jumbo"
                    operands = "v$hi, \"$s\""
                }
                0x1C -> {
                    wordCount = 2
                    mnemonic = "const-class"
                    operands = "v$hi, ${typeResolver(wordAt(1))}"
                }
                0x1F -> {
                    wordCount = 2
                    mnemonic = "check-cast"
                    operands = "v$hi, ${typeResolver(wordAt(1))}"
                }
                0x22 -> {
                    wordCount = 2
                    val typeName = typeResolver(wordAt(1))
                    mnemonic = "new-instance"
                    operands = "v$hi, $typeName"
                    callees.add("new $typeName")
                }
                0x27 -> { mnemonic = "throw"; operands = "v$hi" }
                0x28 -> {
                    val rel = hi.toByte().toInt()
                    val target = addr + rel * 2L
                    branchTargets.add(target)
                    mnemonic = "goto"
                    operands = BinaryUtils.formatHexOffset(target)
                }
                0x29 -> {
                    wordCount = 2
                    val rel = wordAt(1).toShort().toInt()
                    val target = addr + rel * 2L
                    branchTargets.add(target)
                    mnemonic = "goto/16"
                    operands = BinaryUtils.formatHexOffset(target)
                }
                in 0x32..0x37 -> {
                    wordCount = 2
                    val rel = wordAt(1).toShort().toInt()
                    val target = addr + rel * 2L
                    branchTargets.add(target)
                    val names = arrayOf("if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le")
                    mnemonic = names[op - 0x32]
                    operands = "v${hi and 0xF}, v${(hi ushr 4) and 0xF}, ${BinaryUtils.formatHexOffset(target)}"
                }
                in 0x38..0x3D -> {
                    wordCount = 2
                    val rel = wordAt(1).toShort().toInt()
                    val target = addr + rel * 2L
                    branchTargets.add(target)
                    val names = arrayOf("if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez")
                    mnemonic = names[op - 0x38]
                    operands = "v$hi, ${BinaryUtils.formatHexOffset(target)}"
                }
                in 0x52..0x5F -> {
                    wordCount = 2
                    val fName = fieldResolver(wordAt(1))
                    mnemonic = if (op <= 0x58) "iget" else "iput"
                    operands = "v${hi and 0xF}, v${(hi ushr 4) and 0xF}, $fName"
                }
                in 0x60..0x6D -> {
                    wordCount = 2
                    val fName = fieldResolver(wordAt(1))
                    mnemonic = if (op <= 0x66) "sget" else "sput"
                    operands = "v$hi, $fName"
                }
                in 0x6E..0x72 -> {
                    wordCount = 3
                    val mName = methodResolver(wordAt(1))
                    val argCount = (hi ushr 4) and 0xF
                    val regWord = wordAt(2)
                    val regs = (0 until minOf(argCount, 4)).map { "v${(regWord ushr (it * 4)) and 0xF}" }
                    val names = arrayOf("invoke-virtual", "invoke-super", "invoke-direct", "invoke-static", "invoke-interface")
                    mnemonic = names[op - 0x6E]
                    operands = "{${regs.joinToString(", ")}}, $mName"
                    callees.add(mName)
                }
                in 0x74..0x78 -> {
                    wordCount = 3
                    val mName = methodResolver(wordAt(1))
                    val startReg = wordAt(2)
                    val names = arrayOf("invoke-virtual/range", "invoke-super/range", "invoke-direct/range", "invoke-static/range", "invoke-interface/range")
                    mnemonic = names[op - 0x74]
                    operands = "{v$startReg..v${startReg + hi - 1}}, $mName"
                    callees.add(mName)
                }
            }

            val rawHex = (0 until wordCount).joinToString(" ") { "%04X".format(wordAt(it)) }
            instructions.add(DisassembledInstruction(addr, rawHex, mnemonic, operands, comment))
            w += wordCount
        }

        val cfg = buildList {
            add("Entry @ ${BinaryUtils.formatHexOffset(insnsStart.toLong())} (${instructions.size} decoded ops)")
            branchTargets.sorted().forEachIndexed { idx, target ->
                add("BasicBlock#${idx + 1} -> branch target ${BinaryUtils.formatHexOffset(target)}")
            }
            if (callees.isNotEmpty()) {
                add("Out-calls (${callees.size}): ${callees.take(6).joinToString(", ")}")
            }
        }

        return DisassembledProcedure(
            name = methodName,
            arch = "Dalvik Bytecode",
            address = insnsStart.toLong(),
            registersOrSize = "regs=$registers, ins=$ins, outs=$outs, words=$insnsSizeWords",
            instructions = instructions,
            callees = callees.toList(),
            cfgBlocks = cfg
        )
    }

    fun disassembleAArch64(
        bytes: ByteArray,
        fileOffset: Int,
        virtualAddress: Long,
        byteCount: Int,
        procName: String
    ): DisassembledProcedure {
        val safeStart = fileOffset.coerceIn(0, bytes.size)
        val limit = minOf(bytes.size, safeStart + byteCount.coerceIn(64, 512))
        val instructions = mutableListOf<DisassembledInstruction>()
        val callees = mutableSetOf<String>()
        val branches = mutableSetOf<Long>()

        var off = safeStart
        while (off + 4 <= limit) {
            val insn = BinaryUtils.u32le(bytes, off)
            val addr = virtualAddress + (off - safeStart)
            val rawHex = "%08X".format(insn)
            val (mnem, ops) = decodeAArch64Insn(insn, addr, branches, callees)
            instructions.add(DisassembledInstruction(addr, rawHex, mnem, ops))
            off += 4
        }

        val cfg = buildList {
            add("Entry @ ${BinaryUtils.formatHexOffset(virtualAddress)} (${instructions.size} AArch64 insns)")
            branches.sorted().take(12).forEachIndexed { idx, t ->
                add("BranchBlock#${idx + 1} -> ${BinaryUtils.formatHexOffset(t)}")
            }
        }

        return DisassembledProcedure(
            name = procName,
            arch = "AArch64 (ARMv8)",
            address = virtualAddress,
            registersOrSize = "${instructions.size * 4} bytes",
            instructions = instructions,
            callees = callees.toList(),
            cfgBlocks = cfg
        )
    }

    private fun decodeAArch64Insn(
        insn: Long,
        pc: Long,
        branches: MutableSet<Long>,
        callees: MutableSet<String>
    ): Pair<String, String> {
        val w = insn.toInt()
        if (w == 0xD65F03C0.toInt()) return "RET" to "x30"
        if (w == 0xD503201F.toInt()) return "NOP" to ""
        if ((w and 0xFC000000.toInt()) == 0x94000000.toInt()) {
            val imm26 = ((w and 0x03FFFFFF) shl 6) shr 6
            val target = pc + imm26 * 4L
            branches.add(target)
            val label = BinaryUtils.formatHexOffset(target)
            callees.add("sub_$label")
            return "BL" to label
        }
        if ((w and 0xFC000000.toInt()) == 0x14000000) {
            val imm26 = ((w and 0x03FFFFFF) shl 6) shr 6
            val target = pc + imm26 * 4L
            branches.add(target)
            return "B" to BinaryUtils.formatHexOffset(target)
        }
        if ((w and 0xFF000010.toInt()) == 0x54000000) {
            val cond = w and 0xF
            val condNames = arrayOf("EQ", "NE", "CS", "CC", "MI", "PL", "VS", "VC", "HI", "LS", "GE", "LT", "GT", "LE", "AL", "NV")
            val imm19 = (((w ushr 5) and 0x7FFFF) shl 13) shr 13
            val target = pc + imm19 * 4L
            branches.add(target)
            return "B.${condNames[cond]}" to BinaryUtils.formatHexOffset(target)
        }
        if ((w and 0x9F000000.toInt()) == 0x90000000.toInt()) {
            val rd = w and 0x1F
            val immhi = (w ushr 5) and 0x7FFFF
            val immlo = (w ushr 29) and 0x3
            val imm = (((immhi shl 2) or immlo) shl 11) shr 11
            val page = (pc and -4096L) + (imm.toLong() shl 12)
            return "ADRP" to "x$rd, ${BinaryUtils.formatHexOffset(page)}"
        }
        if ((w and 0xFFE0001F.toInt()) == 0xD4000001.toInt()) {
            val imm16 = (w ushr 5) and 0xFFFF
            return "SVC" to "#0x%x".format(imm16)
        }
        if ((w and 0x7F000000) == 0x11000000) {
            val sf = if ((w ushr 31) != 0) "x" else "w"
            val rd = w and 0x1F
            val rn = (w ushr 5) and 0x1F
            val imm12 = (w ushr 10) and 0xFFF
            return "ADD" to "$sf$rd, $sf$rn, #0x%x".format(imm12)
        }
        if ((w and 0x7F000000) == 0x51000000) {
            val sf = if ((w ushr 31) != 0) "x" else "w"
            val rd = w and 0x1F
            val rn = (w ushr 5) and 0x1F
            val imm12 = (w ushr 10) and 0xFFF
            return "SUB" to "$sf$rd, $sf$rn, #0x%x".format(imm12)
        }
        if ((w and 0xFFE0FC00.toInt()) == 0xAA0003E0.toInt()) {
            val rd = w and 0x1F
            val rm = (w ushr 16) and 0x1F
            return "MOV" to "x$rd, x$rm"
        }
        if ((w and 0xFFC00000.toInt()) == 0xA9400000.toInt() || (w and 0xFFC00000.toInt()) == 0xA9800000.toInt()) {
            val rt = w and 0x1F
            val rt2 = (w ushr 10) and 0x1F
            val rn = (w ushr 5) and 0x1F
            val isLoad = (w and 0x00400000) != 0
            return (if (isLoad) "LDP" else "STP") to "x$rt, x$rt2, [x$rn]"
        }
        if ((w and 0xFFC00000.toInt()) == 0xF9400000.toInt() || (w and 0xFFC00000.toInt()) == 0xF9000000.toInt()) {
            val rt = w and 0x1F
            val rn = (w ushr 5) and 0x1F
            val imm = ((w ushr 10) and 0xFFF) * 8
            val isLoad = (w and 0x00400000) != 0
            return (if (isLoad) "LDR" else "STR") to "x$rt, [x$rn, #0x%x]".format(imm)
        }
        return ".word" to "0x%08X".format(insn)
    }

    fun disassembleX86_64(
        bytes: ByteArray,
        fileOffset: Int,
        virtualAddress: Long,
        byteCount: Int,
        procName: String
    ): DisassembledProcedure {
        val safeStart = fileOffset.coerceIn(0, bytes.size)
        val limit = minOf(bytes.size, safeStart + byteCount.coerceIn(64, 384))
        val instructions = mutableListOf<DisassembledInstruction>()
        val callees = mutableSetOf<String>()
        var off = safeStart

        while (off < limit && instructions.size < 120) {
            val addr = virtualAddress + (off - safeStart)
            val b0 = BinaryUtils.u8(bytes, off)
            var len = 1
            var mnem = "db"
            var ops = "0x%02X".format(b0)

            when (b0) {
                0x90 -> { mnem = "nop"; ops = "" }
                0xC3 -> { mnem = "ret"; ops = "" }
                0xCC -> { mnem = "int3"; ops = "" }
                0x55 -> { mnem = "push"; ops = "rbp" }
                0x5D -> { mnem = "pop"; ops = "rbp" }
                0xE8 -> if (off + 5 <= limit) {
                    len = 5
                    val rel = BinaryUtils.u32le(bytes, off + 1).toInt()
                    val target = addr + 5L + rel
                    val label = BinaryUtils.formatHexOffset(target)
                    mnem = "call"
                    ops = label
                    callees.add("sub_$label")
                }
                0xE9 -> if (off + 5 <= limit) {
                    len = 5
                    val rel = BinaryUtils.u32le(bytes, off + 1).toInt()
                    mnem = "jmp"
                    ops = BinaryUtils.formatHexOffset(addr + 5L + rel)
                }
                0x48 -> if (off + 3 <= limit) {
                    val b1 = BinaryUtils.u8(bytes, off + 1)
                    if (b1 == 0x89 && BinaryUtils.u8(bytes, off + 2) == 0xE5) {
                        len = 3; mnem = "mov"; ops = "rbp, rsp"
                    } else if (b1 == 0x83 && off + 4 <= limit) {
                        len = 4; mnem = "sub/add"; ops = "rsp, #0x%x".format(BinaryUtils.u8(bytes, off + 3))
                    }
                }
                0x0F -> if (off + 2 <= limit && BinaryUtils.u8(bytes, off + 1) == 0x05) {
                    len = 2; mnem = "syscall"; ops = ""
                }
            }
            val hex = (0 until len).joinToString(" ") { "%02X".format(BinaryUtils.u8(bytes, off + it)) }
            instructions.add(DisassembledInstruction(addr, hex, mnem, ops))
            off += len
        }

        return DisassembledProcedure(
            name = procName,
            arch = "x86-64",
            address = virtualAddress,
            registersOrSize = "${limit - safeStart} bytes",
            instructions = instructions,
            callees = callees.toList(),
            cfgBlocks = listOf("Entry @ ${BinaryUtils.formatHexOffset(virtualAddress)} (${instructions.size} decoded x86-64 ops)")
        )
    }
}
