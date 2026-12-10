package com.example.rea.engine

enum class TargetFormat(val label: String, val badge: String) {
    APK("Android Package (APK)", "APK"),
    DEX("Dalvik Executable (DEX)", "DEX"),
    AXML("Android Binary XML", "AXML"),
    ARSC("Android Resource Table", "ARSC"),
    ELF64("ELF 64-bit Binary", "ELF64"),
    ELF32("ELF 32-bit Binary", "ELF32"),
    PE("Windows PE/COFF", "PE"),
    DOTNET(".NET CLR Assembly", ".NET"),
    MACHO("Mach-O Binary", "MACHO"),
    WASM("WebAssembly Module", "WASM"),
    ASAR("Electron ASAR Archive", "ASAR"),
    HAR("HTTP Archive (HAR)", "HAR"),
    SOURCEMAP("JS Source Map", "MAP"),
    JAVASCRIPT("JavaScript / Web", "JS"),
    WEB_TARGET("Web URL Snapshot", "WEB"),
    CERT("X.509 Certificate / Signing", "CERT"),
    ZIP("ZIP / JAR Archive", "ZIP"),
    SQLITE("SQLite Database", "SQLITE"),
    RAW_BINARY("Raw Binary / Text", "BIN")
}

enum class EntryCategory(val label: String) {
    DEX("DEX Bytecode"),
    NATIVE_LIB("Native .so"),
    MANIFEST("Manifest"),
    RESOURCES("Resources"),
    ASSETS("Assets"),
    SIGNING("Signing / META-INF"),
    SOURCE("Script / Web"),
    DATABASE("Database"),
    OTHER("Other")
}

data class ContainerEntry(
    val path: String,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val crc32: Long,
    val category: EntryCategory,
    val isInspectable: Boolean
)

data class DecodedManifestInfo(
    val packageName: String?,
    val versionName: String?,
    val versionCode: String?,
    val minSdk: String?,
    val targetSdk: String?,
    val permissions: List<String>,
    val activities: List<String>,
    val services: List<String>,
    val receivers: List<String>,
    val providers: List<String>,
    val rawXml: String
)

data class BinarySection(
    val name: String,
    val type: String,
    val virtualAddress: Long,
    val fileOffset: Long,
    val size: Long,
    val flags: String
)

enum class SymbolKind {
    EXPORTED,
    IMPORTED,
    CLASS,
    METHOD,
    FIELD,
    FUNCTION,
    ENDPOINT
}

data class SymbolEntry(
    val name: String,
    val detail: String,
    val addressOrOffset: Long,
    val size: Long,
    val kind: SymbolKind,
    val codeOffset: Long = -1L,
    val codeSize: Int = 0
)

data class DisassembledInstruction(
    val address: Long,
    val rawBytesHex: String,
    val mnemonic: String,
    val operands: String,
    val comment: String = ""
)

data class DisassembledProcedure(
    val name: String,
    val arch: String,
    val address: Long,
    val registersOrSize: String,
    val instructions: List<DisassembledInstruction>,
    val callees: List<String>,
    val cfgBlocks: List<String>
)

data class XrefEntry(
    val source: String,
    val target: String,
    val kind: String,
    val offset: Long
)

data class ArscResourceEntry(
    val resourceIdHex: String,
    val packageName: String,
    val typeName: String,
    val entryName: String
)

data class CertificateInfo(
    val subject: String,
    val issuer: String,
    val serialHex: String,
    val sigAlg: String,
    val sha256Fingerprint: String,
    val validFrom: String,
    val validUntil: String
)

data class SqliteTableInfo(
    val name: String,
    val type: String,
    val rowCount: Long,
    val ddlSql: String,
    val sampleRows: List<String>
)

enum class StringCategory(val label: String) {
    URL("URL / Endpoint"),
    SECRET("Key / Auth / Token"),
    PATH("File Path"),
    SYMBOL("JNI / Class Symbol"),
    PERMISSION("Permission / Intent"),
    IP("IP Address"),
    GENERAL("General")
}

data class StringArtifact(
    val value: String,
    val offset: Long,
    val encoding: String,
    val category: StringCategory
)

data class EvidenceItem(
    val id: String,
    val title: String,
    val detail: String,
    val provenance: String,
    val severity: EvidenceSeverity = EvidenceSeverity.INFO,
    val userPinned: Boolean = false
)

enum class EvidenceSeverity {
    INFO,
    SIGNAL,
    WARNING
}

data class HexLine(
    val offset: Long,
    val hexBytes: String,
    val asciiText: String
)

data class HarRequestSummary(
    val method: String,
    val url: String,
    val status: Int,
    val mimeType: String,
    val sizeBytes: Long,
    val timeMs: Double
)

data class TargetHeaderMetadata(
    val architecture: String,
    val entryPointHex: String,
    val subsystemOrVersion: String,
    val extraFacts: Map<String, String>
)

data class DiffReport(
    val leftName: String,
    val rightName: String,
    val sizeDeltaBytes: Long,
    val entropyDelta: Double,
    val addedSymbols: List<String>,
    val removedSymbols: List<String>,
    val addedStrings: List<String>,
    val removedStrings: List<String>,
    val changedByteOffsets: List<String>,
    val summary: String
)

data class ToolCommandResult(
    val command: String,
    val statusOk: Boolean,
    val outputText: String,
    val jumpOffset: Long? = null
)

data class ReaAnalysisResult(
    val sessionId: String,
    val targetName: String,
    val sourceUriOrPath: String,
    val parentSessionName: String? = null,
    val format: TargetFormat,
    val sizeBytes: Long,
    val sha256: String,
    val entropy: Double,
    val analyzedAtMillis: Long,
    val headerMetadata: TargetHeaderMetadata,
    val containerEntries: List<ContainerEntry>,
    val decodedManifest: DecodedManifestInfo?,
    val decodedSourceText: String?,
    val sections: List<BinarySection>,
    val symbols: List<SymbolEntry>,
    val procedures: List<DisassembledProcedure> = emptyList(),
    val xrefs: List<XrefEntry> = emptyList(),
    val resources: List<ArscResourceEntry> = emptyList(),
    val certificates: List<CertificateInfo> = emptyList(),
    val sqliteTables: List<SqliteTableInfo> = emptyList(),
    val strings: List<StringArtifact>,
    val harRequests: List<HarRequestSummary>,
    val evidence: List<EvidenceItem>,
    val limitations: List<String>,
    val unknowns: List<String>,
    val rawBytes: ByteArray,
    val isPatched: Boolean = false
)

data class EngineCapability(
    val id: String,
    val name: String,
    val formats: String,
    val reaToolFamily: String,
    val available: Boolean,
    val notes: String
)

data class ToolMappingItem(
    val mcpToolPattern: String,
    val androidModule: String,
    val description: String
)

data class DoctorReport(
    val engines: List<EngineCapability>,
    val toolMappings: List<ToolMappingItem>,
    val androidSdkInt: Int,
    val androidRelease: String,
    val deviceModel: String,
    val supportedAbis: List<String>,
    val maxHeapMb: Long,
    val cachedSessionsCount: Int
)
