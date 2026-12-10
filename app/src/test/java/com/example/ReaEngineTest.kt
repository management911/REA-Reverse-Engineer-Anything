package com.example

import com.example.rea.engine.BinaryDiffAndPatchEngine
import com.example.rea.engine.BinaryUtils
import com.example.rea.engine.DisassemblerEngine
import com.example.rea.engine.JsHarInspectorProvider
import com.example.rea.engine.PeWasmAsarInspectorProvider
import com.example.rea.engine.ReaToolDispatcher
import com.example.rea.engine.ReverseEngineeringService
import com.example.rea.engine.StringCategory
import com.example.rea.engine.StringsAndHexAnalyzer
import com.example.rea.engine.SymbolKind
import com.example.rea.engine.TargetFormat
import com.example.rea.engine.TargetFormatDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.ByteBuffer
import java.nio.ByteOrder

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ReaEngineTest {

    @Test
    fun detects_elf64_and_parses_header() {
        val buf = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F).put('E'.code.toByte()).put('L'.code.toByte()).put('F'.code.toByte())
        buf.put(2) // ELFCLASS64
        buf.put(1) // Little endian
        buf.put(1) // EV_CURRENT
        buf.position(16)
        buf.putShort(3) // ET_DYN
        buf.putShort(183.toShort()) // EM_AARCH64
        buf.putInt(1)
        buf.putLong(0x1040L) // e_entry

        val result = ReverseEngineeringService.analyzeTarget("libnative.so", "file:///libnative.so", buf.array())
        assertEquals(TargetFormat.ELF64, result.format)
        assertTrue(result.headerMetadata.architecture.contains("AArch64"))
        assertEquals("0x00001040", result.headerMetadata.entryPointHex)
    }

    @Test
    fun disassembles_aarch64_instructions_and_branches() {
        val buf = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0xD503201F.toInt()) // NOP
        buf.putInt(0x94000002.toInt()) // BL +8
        buf.putInt(0xD65F03C0.toInt()) // RET

        val proc = DisassemblerEngine.disassembleAArch64(buf.array(), 0, 0x1000L, 64, "test_fn")
        assertEquals(3, proc.instructions.size)
        assertEquals("NOP", proc.instructions[0].mnemonic)
        assertEquals("BL", proc.instructions[1].mnemonic)
        assertEquals("RET", proc.instructions[2].mnemonic)
        assertTrue(proc.callees.isNotEmpty())
        assertTrue(proc.cfgBlocks.any { it.contains("BranchBlock") })
    }

    @Test
    fun disassembles_dalvik_bytecode_with_xrefs() {
        // code_item: regs=2, ins=0, outs=1, tries=0, debug=0, insns_size=4 words
        val buf = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(2) // registers
        buf.putShort(0) // ins
        buf.putShort(1) // outs
        buf.putShort(0) // tries
        buf.putInt(0)   // debug_info_off
        buf.putInt(5)   // insns_size_words
        // const-string v0, string#0 (0x1A, reg=0 -> 0x001A, idx=0)
        buf.putShort(0x001A)
        buf.putShort(0)
        // invoke-static {v0}, method#0 (op=0x71, count=1 -> 0x1071, method=0, regs=0)
        buf.putShort(0x1071)
        buf.putShort(0)
        buf.putShort(0)
        // return-void (0x0E) -> inside 5 words (wait: 2 + 3 = 5 words!)
        // Wait: 5 words already filled (2+3), let's set insns_size=6 and add 0x000E
        buf.putInt(12, 6)
        buf.putShort(0x000E)

        val proc = DisassemblerEngine.disassembleDalvik(
            bytes = buf.array(),
            codeItemOffset = 0,
            methodName = "com.example.Main.init()",
            stringResolver = { "https://rea.tools" },
            methodResolver = { "com.example.Net.connect()" },
            fieldResolver = { "field" },
            typeResolver = { "String" }
        )!!
        assertEquals(3, proc.instructions.size)
        assertEquals("const-string", proc.instructions[0].mnemonic)
        assertEquals("invoke-static", proc.instructions[1].mnemonic)
        assertEquals("return-void", proc.instructions[2].mnemonic)
        assertTrue(proc.callees.contains("com.example.Net.connect()"))
    }

    @Test
    fun analyzes_javascript_endpoints_and_sinks() {
        val js = """
            import axios from 'axios';
            async function fetchProfile(id) {
                const url = "https://api.example.org/v1/users/" + id;
                return eval("1+1");
            }
        """.trimIndent().toByteArray()

        val result = ReverseEngineeringService.analyzeTarget("bundle.js", "text://inline", js)
        assertEquals(TargetFormat.JAVASCRIPT, result.format)
        assertTrue(result.symbols.any { it.name == "fetchProfile" && it.kind == SymbolKind.FUNCTION })
        assertTrue(result.symbols.any { it.name == "axios" && it.kind == SymbolKind.IMPORTED })
        assertTrue(result.symbols.any { it.name.contains("https://api.example.org") && it.kind == SymbolKind.ENDPOINT })
        assertTrue(result.evidence.any { it.id == "js_sinks" })
    }

    @Test
    fun parses_sourcemap_and_extracts_original_source() {
        val mapJson = """{"version":3,"sources":["src/index.ts"],"sourcesContent":["export const hello = () => 42;"],"names":["hello"],"mappings":"AAAA"}""".toByteArray()
        val result = ReverseEngineeringService.analyzeTarget("app.js.map", "file:///app.js.map", mapJson)
        assertEquals(TargetFormat.SOURCEMAP, result.format)
        assertEquals(1, result.containerEntries.size)
        val extracted = JsHarInspectorProvider.extractSourceMapEntry(mapJson, 0)
        assertEquals("export const hello = () => 42;", extracted?.toString(Charsets.UTF_8))
    }

    @Test
    fun parses_asar_archive_and_extracts_entry() {
        val payload = "console.log('rea');".toByteArray()
        val json = """{"files":{"app.js":{"size":${payload.size},"offset":"0"}}}""".toByteArray()
        val headerSize = 4 + 4 + json.size
        val headerBuf = ByteBuffer.allocate(16 + json.size + payload.size).order(ByteOrder.LITTLE_ENDIAN)
        headerBuf.putInt(4)
        headerBuf.putInt(headerSize)
        headerBuf.putInt(json.size + 4)
        headerBuf.putInt(json.size)
        headerBuf.put(json)
        headerBuf.put(payload)

        val bytes = headerBuf.array()
        assertEquals(TargetFormat.ASAR, TargetFormatDetector.detect("app.asar", bytes))
        val result = ReverseEngineeringService.analyzeTarget("app.asar", "file:///app.asar", bytes)
        assertEquals(1, result.containerEntries.size)
        val entry = result.containerEntries.first()
        assertEquals("app.js", entry.path)
        val extracted = PeWasmAsarInspectorProvider.extractAsarEntry(bytes, entry)
        assertEquals("console.log('rea');", extracted?.toString(Charsets.UTF_8))
    }

    @Test
    fun parses_macho_64_header() {
        val buf = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0xFEEDFACF.toInt()) // MH_MAGIC_64 LE
        buf.putInt(0x0100000C) // CPU_TYPE_ARM64
        buf.putInt(0)
        buf.putInt(2) // MH_EXECUTE
        buf.putInt(0) // ncmds
        val result = ReverseEngineeringService.analyzeTarget("macho_bin", "file:///macho_bin", buf.array())
        assertEquals(TargetFormat.MACHO, result.format)
        assertTrue(result.headerMetadata.architecture.contains("ARM64"))
    }

    @Test
    fun patches_bytes_diffs_targets_and_runs_tool_console() {
        val original = "hello_rea_world".toByteArray()
        val patched = BinaryDiffAndPatchEngine.patchBytes(original, 6L, "41 42 43").getOrThrow()
        assertEquals("hello_ABC_world", String(patched))

        val leftRes = ReverseEngineeringService.analyzeTarget("a.bin", "file:///a", original)
        val rightRes = ReverseEngineeringService.analyzeTarget("b.bin", "file:///b", patched)
        val diff = BinaryDiffAndPatchEngine.diff(leftRes, rightRes)
        assertEquals(3, diff.changedByteOffsets.size)

        val doctor = ReverseEngineeringService.buildDoctorReport(2)
        val cmdRes = ReaToolDispatcher.execute("read_bytes 0x0 16", rightRes, doctor)
        assertTrue(cmdRes.statusOk)
        assertTrue(cmdRes.outputText.contains("hello_ABC_world"))
    }

    @Test
    fun extracts_categorized_strings_and_hex_lines() {
        val blob = "prefix\u0000https://rea.tools/api\u0000android.permission.INTERNET\u0000".toByteArray()
        val strings = StringsAndHexAnalyzer.extractStrings(blob)
        assertTrue(strings.any { it.category == StringCategory.URL && it.value == "https://rea.tools/api" })
        assertTrue(strings.any { it.category == StringCategory.PERMISSION && it.value == "android.permission.INTERNET" })

        val hex = StringsAndHexAnalyzer.readHexPage(blob, 0L)
        assertTrue(hex.isNotEmpty())
        assertEquals(0L, hex.first().offset)
    }

    @Test
    fun parses_hex_input_utility() {
        val parsed = BinaryUtils.parseHexStringOrNull("7F 45 4C 46 02 01")
        assertEquals(6, parsed?.size)
        assertEquals(0x7F.toByte(), parsed?.get(0))
    }
}
