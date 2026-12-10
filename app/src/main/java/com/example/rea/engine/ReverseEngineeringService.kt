package com.example.rea.engine

import android.os.Build
import java.io.ByteArrayInputStream
import java.io.File
import java.util.UUID
import java.util.zip.ZipInputStream

object ReverseEngineeringService {

    fun analyzeTarget(
        targetName: String,
        sourceUriOrPath: String,
        bytes: ByteArray,
        parentSessionName: String? = null,
        tempDir: File? = null,
        isPatched: Boolean = false
    ): ReaAnalysisResult {
        val format = TargetFormatDetector.detect(targetName, bytes)
        val sha256 = BinaryUtils.sha256Hex(bytes)
        val entropy = BinaryUtils.shannonEntropy(bytes)
        val strings = StringsAndHexAnalyzer.extractStrings(bytes)

        var headerMetadata = TargetHeaderMetadata(
            architecture = format.label,
            entryPointHex = "0x00000000",
            subsystemOrVersion = BinaryUtils.formatByteSize(bytes.size.toLong()),
            extraFacts = emptyMap()
        )
        var entries: List<ContainerEntry> = emptyList()
        var decodedManifest: DecodedManifestInfo? = null
        var decodedSourceText: String? = null
        var sections: List<BinarySection> = emptyList()
        var symbols: List<SymbolEntry> = emptyList()
        var procedures: List<DisassembledProcedure> = emptyList()
        var xrefs: List<XrefEntry> = emptyList()
        var resources: List<ArscResourceEntry> = emptyList()
        var certificates: List<CertificateInfo> = emptyList()
        var sqliteTables: List<SqliteTableInfo> = emptyList()
        var harRequests: List<HarRequestSummary> = emptyList()
        val evidence = mutableListOf<EvidenceItem>()
        val limitations = mutableListOf<String>()
        val unknowns = mutableListOf<String>()

        when (format) {
            TargetFormat.APK, TargetFormat.ZIP -> {
                val apkOut = inspectZipOrApk(bytes, isApk = format == TargetFormat.APK)
                entries = apkOut.entries
                decodedManifest = apkOut.manifest
                decodedSourceText = apkOut.manifest?.rawXml ?: apkOut.arscSummary
                symbols = apkOut.dexPreviewSymbols
                procedures = apkOut.dexPreviewProcedures
                xrefs = apkOut.dexPreviewXrefs
                resources = apkOut.resources
                certificates = apkOut.certificates
                headerMetadata = apkOut.metadata
                evidence.addAll(apkOut.evidence)
                limitations.add("Full Java/Kotlin pseudocode recovery uses desktop JADX/JEB; on-device REA recovers AXML, resources.arsc, DEX classes, Dalvik bytecode, xrefs, certificates, and ELF .so disassembly.")
            }

            TargetFormat.AXML -> {
                val manifest = AxmlParser.parse(bytes)
                decodedManifest = manifest
                decodedSourceText = manifest.rawXml
                headerMetadata = TargetHeaderMetadata(
                    architecture = "Android Binary XML",
                    entryPointHex = "0x00000008",
                    subsystemOrVersion = manifest.packageName ?: "AXML",
                    extraFacts = linkedMapOf(
                        "Package" to (manifest.packageName ?: "N/A"),
                        "Version" to "${manifest.versionName ?: "?"} (${manifest.versionCode ?: "?"})",
                        "Permissions" to manifest.permissions.size.toString(),
                        "Activities" to manifest.activities.size.toString()
                    )
                )
                evidence.add(
                    EvidenceItem(
                        id = "axml_decoded",
                        title = "AndroidManifest Binary XML Decoded",
                        detail = "Extracted ${manifest.permissions.size} permissions and ${manifest.activities.size + manifest.services.size + manifest.receivers.size} components.",
                        provenance = "AxmlParser (RES_XML_TYPE)",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.ARSC -> {
                val arscOut = ArscAndCertParser.parseArsc(bytes)
                resources = arscOut.resources
                decodedSourceText = arscOut.summaryText
                headerMetadata = TargetHeaderMetadata(
                    architecture = "Android Resource Table",
                    entryPointHex = "0x0000000C",
                    subsystemOrVersion = "${arscOut.resources.size} resources",
                    extraFacts = mapOf(
                        "Packages" to arscOut.packageNames.joinToString(", ").ifEmpty { "None" },
                        "Resource Entries" to arscOut.resources.size.toString()
                    )
                )
                evidence.add(
                    EvidenceItem(
                        id = "arsc_parsed",
                        title = "Compiled resources.arsc Decoded",
                        detail = "Recovered ${arscOut.resources.size} resource IDs across ${arscOut.packageNames.size} package(s).",
                        provenance = "ArscAndCertParser",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.CERT -> {
                certificates = ArscAndCertParser.parseCertificates(bytes)
                decodedSourceText = if (certificates.isNotEmpty()) {
                    certificates.joinToString("\n\n") { c ->
                        "Subject: ${c.subject}\nIssuer: ${c.issuer}\nAlgorithm: ${c.sigAlg}\nSerial: ${c.serialHex}\nValid: ${c.validFrom} -> ${c.validUntil}\nSHA-256: ${c.sha256Fingerprint}"
                    }
                } else String(bytes, Charsets.UTF_8).take(4000)
                headerMetadata = TargetHeaderMetadata(
                    architecture = "X.509 / PKCS#7 Certificate",
                    entryPointHex = certificates.firstOrNull()?.serialHex ?: "0x0",
                    subsystemOrVersion = certificates.firstOrNull()?.sigAlg ?: "Cert",
                    extraFacts = mapOf("Certificates" to certificates.size.toString())
                )
            }

            TargetFormat.DEX -> {
                val dexOut = DexInspectorProvider.inspect(bytes)
                headerMetadata = dexOut.metadata
                sections = dexOut.sections
                symbols = dexOut.symbols
                procedures = dexOut.procedures
                xrefs = dexOut.xrefs
                decodedSourceText = dexOut.summaryText
                evidence.add(
                    EvidenceItem(
                        id = "dex_parsed",
                        title = "DEX Bytecode, CFG & Xrefs Recovered",
                        detail = "Parsed ${symbols.count { it.kind == SymbolKind.CLASS }} classes, ${procedures.size} disassembled methods, and ${xrefs.size} xrefs.",
                        provenance = "DexInspectorProvider + DisassemblerEngine",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.ELF32, TargetFormat.ELF64 -> {
                val elfOut = ElfInspectorProvider.inspect(bytes)
                headerMetadata = elfOut.metadata
                sections = elfOut.sections
                symbols = elfOut.symbols
                procedures = elfOut.procedures
                xrefs = elfOut.xrefs
                decodedSourceText = elfOut.summaryText
                evidence.add(
                    EvidenceItem(
                        id = "elf_parsed",
                        title = "ELF Sections, Symbols & Disassembly Parsed",
                        detail = "Recovered ${sections.size} sections (${elfOut.metadata.architecture}), ${symbols.size} symbols, and ${procedures.size} disassembled functions.",
                        provenance = "ElfInspectorProvider + DisassemblerEngine",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
                if (symbols.isEmpty()) {
                    unknowns.add("Binary appears stripped of .symtab/.dynsym symbol names; inspect Disassembly, Strings, and Hex offsets directly.")
                }
            }

            TargetFormat.PE, TargetFormat.DOTNET -> {
                val peOut = PeWasmAsarInspectorProvider.inspectPe(bytes, parseDotNet = format == TargetFormat.DOTNET)
                headerMetadata = peOut.metadata
                sections = peOut.sections
                symbols = peOut.symbols
                decodedSourceText = peOut.decodedText
                evidence.add(
                    EvidenceItem(
                        id = "pe_parsed",
                        title = "${format.label} Structure & Imports Recovered",
                        detail = "${peOut.metadata.architecture} • ${sections.size} sections • ${symbols.size} imports/exports • Entry ${peOut.metadata.entryPointHex}",
                        provenance = "PeWasmAsarInspectorProvider",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.MACHO -> {
                val machoOut = PeWasmAsarInspectorProvider.inspectMachO(bytes)
                headerMetadata = machoOut.metadata
                sections = machoOut.sections
                symbols = machoOut.symbols
                decodedSourceText = machoOut.decodedText
                evidence.add(
                    EvidenceItem(
                        id = "macho_parsed",
                        title = "Mach-O Load Commands & Symbols Parsed",
                        detail = "${machoOut.metadata.architecture} • ${sections.size} segments • ${symbols.size} dylibs/symbols.",
                        provenance = "Mach-O Parser",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.WASM -> {
                val wasmOut = PeWasmAsarInspectorProvider.inspectWasm(bytes)
                headerMetadata = wasmOut.metadata
                sections = wasmOut.sections
                symbols = wasmOut.symbols
                decodedSourceText = wasmOut.decodedText
                evidence.add(
                    EvidenceItem(
                        id = "wasm_parsed",
                        title = "WebAssembly Module Sections & Exports Parsed",
                        detail = "${sections.size} WASM sections, ${symbols.size} imported/exported bindings.",
                        provenance = "WASM Binary Parser",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.ASAR -> {
                val asarOut = PeWasmAsarInspectorProvider.inspectAsar(bytes)
                headerMetadata = asarOut.metadata
                entries = asarOut.entries
                decodedSourceText = asarOut.decodedText
                evidence.add(
                    EvidenceItem(
                        id = "asar_parsed",
                        title = "Electron ASAR File Tree Extracted",
                        detail = "Indexed ${entries.size} bundled files inside Electron archive. Tap any entry in Structure to inspect.",
                        provenance = "ASAR Pickle Header Parser",
                        severity = EvidenceSeverity.SIGNAL
                    )
                )
            }

            TargetFormat.SOURCEMAP -> {
                val mapOut = JsHarInspectorProvider.inspectSourceMap(bytes)
                headerMetadata = mapOut.metadata
                entries = mapOut.entries
                symbols = mapOut.symbols
                decodedSourceText = mapOut.formattedText
                evidence.addAll(mapOut.evidence)
            }

            TargetFormat.JAVASCRIPT, TargetFormat.WEB_TARGET -> {
                val jsOut = JsHarInspectorProvider.inspectJavaScript(bytes)
                headerMetadata = jsOut.metadata
                symbols = jsOut.symbols
                decodedSourceText = jsOut.formattedText
                evidence.addAll(jsOut.evidence)
            }

            TargetFormat.HAR -> {
                val harOut = JsHarInspectorProvider.inspectHar(bytes)
                headerMetadata = harOut.metadata
                symbols = harOut.symbols
                harRequests = harOut.harRequests
                decodedSourceText = harOut.formattedText
                evidence.addAll(harOut.evidence)
            }

            TargetFormat.SQLITE -> {
                if (tempDir != null) {
                    val sqlOut = SqliteAndWebInspectorProvider.inspectSqlite(bytes, tempDir)
                    headerMetadata = sqlOut.metadata
                    sqliteTables = sqlOut.tables
                    symbols = sqlOut.symbols
                    decodedSourceText = sqlOut.summaryText
                    evidence.add(
                        EvidenceItem(
                            id = "sqlite_parsed",
                            title = "SQLite Schema & Tables Extracted",
                            detail = "Recovered ${sqliteTables.size} tables/views and sample rows.",
                            provenance = "SqliteInspectorProvider",
                            severity = EvidenceSeverity.SIGNAL
                        )
                    )
                } else {
                    unknowns.add("SQLite live query skipped (no temp directory supplied).")
                }
            }

            TargetFormat.RAW_BINARY -> {
                val printableSample = if (bytes.size <= 64_000 && bytes.count { it in 9..13 || it in 32..126 } > bytes.size * 0.8) {
                    String(bytes, Charsets.UTF_8)
                } else null
                decodedSourceText = printableSample
                unknowns.add("Target parsed as raw binary/text; inspect Strings, Hex offsets, or run read_bytes/disassemble in Tools Console.")
            }
        }

        if (isPatched) {
            evidence.add(
                0,
                EvidenceItem(
                    id = "patched_buffer",
                    title = "Modified / Patched Binary Buffer",
                    detail = "Target bytes were patched in-session. Use Export Patched File in Hex tab to save.",
                    provenance = "BinaryDiffAndPatchEngine",
                    severity = EvidenceSeverity.WARNING
                )
            )
        }

        if (entropy >= 7.2) {
            evidence.add(
                EvidenceItem(
                    id = "high_entropy",
                    title = "High Byte Entropy Detected ($entropy / 8.0)",
                    detail = "Target contains compressed archives, encrypted payloads, or packed code sections.",
                    provenance = "Shannon Entropy Estimator",
                    severity = EvidenceSeverity.INFO
                )
            )
        }
        val secretStrings = strings.filter { it.category == StringCategory.SECRET }
        if (secretStrings.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "secret_strings",
                    title = "${secretStrings.size} Potential Token / Key Strings Found",
                    detail = secretStrings.take(3).joinToString("\n") { "${BinaryUtils.formatHexOffset(it.offset)}: ${it.value}" },
                    provenance = "StringsAndHexAnalyzer",
                    severity = EvidenceSeverity.WARNING
                )
            )
        }
        val urlStrings = strings.filter { it.category == StringCategory.URL }
        if (urlStrings.isNotEmpty() && format != TargetFormat.JAVASCRIPT && format != TargetFormat.HAR) {
            evidence.add(
                EvidenceItem(
                    id = "url_strings",
                    title = "${urlStrings.size} Embedded HTTP/HTTPS URLs",
                    detail = urlStrings.take(4).joinToString("\n") { it.value },
                    provenance = "StringsAndHexAnalyzer",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }

        return ReaAnalysisResult(
            sessionId = UUID.randomUUID().toString(),
            targetName = targetName,
            sourceUriOrPath = sourceUriOrPath,
            parentSessionName = parentSessionName,
            format = format,
            sizeBytes = bytes.size.toLong(),
            sha256 = sha256,
            entropy = entropy,
            analyzedAtMillis = System.currentTimeMillis(),
            headerMetadata = headerMetadata,
            containerEntries = entries,
            decodedManifest = decodedManifest,
            decodedSourceText = decodedSourceText,
            sections = sections,
            symbols = symbols,
            procedures = procedures,
            xrefs = xrefs,
            resources = resources,
            certificates = certificates,
            sqliteTables = sqliteTables,
            strings = strings,
            harRequests = harRequests,
            evidence = evidence,
            limitations = limitations,
            unknowns = unknowns,
            rawBytes = bytes,
            isPatched = isPatched
        )
    }

    fun extractZipEntry(containerBytes: ByteArray, entryPath: String): ByteArray? {
        runCatching {
            ZipInputStream(ByteArrayInputStream(containerBytes)).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    if (entry.name == entryPath) {
                        return zis.readBytes()
                    }
                    entry = zis.nextEntry
                }
            }
        }
        return null
    }

    private data class ApkInspectBundle(
        val metadata: TargetHeaderMetadata,
        val entries: List<ContainerEntry>,
        val manifest: DecodedManifestInfo?,
        val arscSummary: String?,
        val dexPreviewSymbols: List<SymbolEntry>,
        val dexPreviewProcedures: List<DisassembledProcedure>,
        val dexPreviewXrefs: List<XrefEntry>,
        val resources: List<ArscResourceEntry>,
        val certificates: List<CertificateInfo>,
        val evidence: List<EvidenceItem>
    )

    private fun inspectZipOrApk(bytes: ByteArray, isApk: Boolean): ApkInspectBundle {
        val entries = mutableListOf<ContainerEntry>()
        var manifestBytes: ByteArray? = null
        var arscBytes: ByteArray? = null
        var firstDexBytes: ByteArray? = null
        val certList = mutableListOf<CertificateInfo>()
        var dexCount = 0
        val abis = mutableSetOf<String>()
        var certFiles = 0

        runCatching {
            ZipInputStream(ByteArrayInputStream(bytes)).use { zis ->
                var entry = zis.nextEntry
                while (entry != null && entries.size < 6000) {
                    val name = entry.name
                    val cat = categorizeZipEntry(name)
                    var actualSize = if (entry.size >= 0) entry.size else 0L

                    if (name == "AndroidManifest.xml") {
                        manifestBytes = zis.readBytes()
                        actualSize = manifestBytes!!.size.toLong()
                    } else if (name == "resources.arsc") {
                        arscBytes = zis.readBytes()
                        actualSize = arscBytes!!.size.toLong()
                    } else if (name.startsWith("classes") && name.endsWith(".dex")) {
                        dexCount++
                        if (firstDexBytes == null && entry.size <= 16_000_000) {
                            firstDexBytes = zis.readBytes()
                            actualSize = firstDexBytes!!.size.toLong()
                        }
                    } else if (cat == EntryCategory.NATIVE_LIB) {
                        val parts = name.split("/")
                        if (parts.size >= 2 && parts[0] == "lib") abis.add(parts[1])
                    } else if (cat == EntryCategory.SIGNING) {
                        certFiles++
                        val lower = name.lowercase()
                        if (lower.endsWith(".rsa") || lower.endsWith(".dsa") || lower.endsWith(".ec")) {
                            val certBytes = zis.readBytes()
                            actualSize = certBytes.size.toLong()
                            certList.addAll(ArscAndCertParser.parseCertificates(certBytes))
                        }
                    }

                    entries.add(
                        ContainerEntry(
                            path = name,
                            compressedSize = entry.compressedSize.coerceAtLeast(0L),
                            uncompressedSize = actualSize,
                            crc32 = entry.crc.coerceAtLeast(0L),
                            category = cat,
                            isInspectable = !entry.isDirectory && actualSize <= 20_000_000
                        )
                    )
                    entry = zis.nextEntry
                }
            }
        }

        val manifest = manifestBytes?.let { AxmlParser.parse(it) }
        val arscOut = arscBytes?.let { ArscAndCertParser.parseArsc(it) }
        val dexOut = firstDexBytes?.let { DexInspectorProvider.inspect(it) }

        val evidence = mutableListOf<EvidenceItem>()
        if (manifest != null) {
            evidence.add(
                EvidenceItem(
                    id = "apk_manifest",
                    title = "APK Manifest Decoded: ${manifest.packageName ?: "Unknown"}",
                    detail = "Version ${manifest.versionName ?: "?"} (code ${manifest.versionCode ?: "?"}) • minSdk ${manifest.minSdk ?: "?"} / targetSdk ${manifest.targetSdk ?: "?"} • ${manifest.permissions.size} permissions",
                    provenance = "AndroidManifest.xml (AXML)",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }
        if (arscOut != null && arscOut.resources.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "apk_arsc",
                    title = "${arscOut.resources.size} Compiled Resources Indexed",
                    detail = "Decoded resources.arsc table across ${arscOut.packageNames.joinToString(", ")}.",
                    provenance = "ArscAndCertParser",
                    severity = EvidenceSeverity.INFO
                )
            )
        }
        if (dexCount > 0 && dexOut != null) {
            evidence.add(
                EvidenceItem(
                    id = "apk_dex",
                    title = "$dexCount DEX File(s) • ${dexOut.procedures.size} Disassembled Methods",
                    detail = "Recovered ${dexOut.symbols.count { it.kind == SymbolKind.CLASS }} classes and ${dexOut.xrefs.size} cross-references.",
                    provenance = "DexInspectorProvider + DisassemblerEngine",
                    severity = EvidenceSeverity.SIGNAL
                )
            )
        }
        if (certList.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "apk_cert",
                    title = "APK Signing Certificate Verified (${certList.first().sigAlg})",
                    detail = "${certList.first().subject}\nSHA-256: ${certList.first().sha256Fingerprint}",
                    provenance = "META-INF X.509 Parser",
                    severity = EvidenceSeverity.INFO
                )
            )
        }
        if (abis.isNotEmpty()) {
            evidence.add(
                EvidenceItem(
                    id = "apk_native_abis",
                    title = "Native Shared Libraries (${abis.joinToString(", ")})",
                    detail = "${entries.count { it.category == EntryCategory.NATIVE_LIB }} .so binaries bundled inside lib/.",
                    provenance = "APK Archive Layout",
                    severity = EvidenceSeverity.INFO
                )
            )
        }

        val extra = linkedMapOf(
            "Archive Entries" to entries.size.toString(),
            "Package ID" to (manifest?.packageName ?: if (isApk) "Unknown" else "N/A"),
            "DEX Files" to dexCount.toString(),
            "Compiled Resources" to (arscOut?.resources?.size?.toString() ?: "0"),
            "Native ABIs" to if (abis.isEmpty()) "Pure Dalvik/None" else abis.joinToString(", "),
            "Signing Certs" to certList.size.toString()
        )

        return ApkInspectBundle(
            metadata = TargetHeaderMetadata(
                architecture = if (isApk) "Android APK (${if (abis.isEmpty()) "Universal/DEX" else abis.joinToString("/")})" else "ZIP Archive",
                entryPointHex = manifest?.activities?.firstOrNull() ?: "${entries.size} entries",
                subsystemOrVersion = manifest?.versionName?.let { "v$it" } ?: "${entries.size} files",
                extraFacts = extra
            ),
            entries = entries.sortedWith(compareBy<ContainerEntry> { it.category.ordinal }.thenBy { it.path }),
            manifest = manifest,
            arscSummary = arscOut?.summaryText,
            dexPreviewSymbols = dexOut?.symbols?.take(600) ?: emptyList(),
            dexPreviewProcedures = dexOut?.procedures ?: emptyList(),
            dexPreviewXrefs = dexOut?.xrefs ?: emptyList(),
            resources = arscOut?.resources ?: emptyList(),
            certificates = certList,
            evidence = evidence
        )
    }

    private fun categorizeZipEntry(path: String): EntryCategory {
        val lower = path.lowercase()
        return when {
            lower == "androidmanifest.xml" -> EntryCategory.MANIFEST
            lower.startsWith("classes") && lower.endsWith(".dex") -> EntryCategory.DEX
            lower.startsWith("lib/") && lower.endsWith(".so") -> EntryCategory.NATIVE_LIB
            lower.startsWith("meta-inf/") -> EntryCategory.SIGNING
            lower.startsWith("res/") || lower == "resources.arsc" -> EntryCategory.RESOURCES
            lower.startsWith("assets/") -> EntryCategory.ASSETS
            lower.endsWith(".js") || lower.endsWith(".html") || lower.endsWith(".json") || lower.endsWith(".map") -> EntryCategory.SOURCE
            lower.endsWith(".db") || lower.endsWith(".sqlite") -> EntryCategory.DATABASE
            else -> EntryCategory.OTHER
        }
    }

    fun buildDoctorReport(cachedSessionsCount: Int): DoctorReport {
        val engines = listOf(
            EngineCapability("apk_zip", "APK / ZIP / Signing Cert Engine", ".apk, .jar, .zip, .rsa", "inspect_manifest / inspect_certificate", true, "ZipInputStream + X.509 CertificateFactory + nested entry drill-down"),
            EngineCapability("axml_arsc", "AXML & resources.arsc Decoder", "AndroidManifest.xml, resources.arsc", "inspect_manifest / inspect_resources", true, "Native chunk, string pool & resource ID resolver"),
            EngineCapability("dex_disasm", "DEX Parser & Dalvik Disassembler", "classes*.dex", "decompile_method / find_xrefs", true, "Header, ULEB128 strings, class_data_item, Dalvik opcodes, CFG & xrefs"),
            EngineCapability("elf_disasm", "ELF32/64 & AArch64/x86-64 Disassembler", ".so, ELF binaries", "list_procedures / disassemble", true, "Sections, .dynsym/.symtab, and instruction/branch decoding"),
            EngineCapability("pe_dotnet_macho", "PE / .NET CLR / Mach-O / WASM / ASAR", ".exe, .dll, .dylib, .wasm, .asar", "inspect_* / extract_*", true, "PE Import/Export dirs, .NET BSJB streams, Mach-O segments, WASM, ASAR"),
            EngineCapability("js_har_web", "JS Beautifier, SourceMap, HAR & Web URL", ".js, .map, .har, https://...", "inspect_url / read_network", true, "Live HTTP/TLS probe, SourceMap unminifier, AST endpoints & sinks"),
            EngineCapability("sqlite_diff", "SQLite Inspector, Binary Diff & Patcher", ".sqlite, .db, any target", "inspect_sqlite / diff / patch_bytes", true, "Read-only sqlite_master queries, cross-target diffing, hex byte patching")
        )

        val mappings = listOf(
            ToolMappingItem("inspect_manifest / inspect_resources / inspect_certificate", "AxmlParser + ArscAndCertParser", "Decodes binary AndroidManifest.xml, resources.arsc IDs, and APK X.509 signers."),
            ToolMappingItem("decompile_method / disassemble / find_xrefs", "DisassemblerEngine + Dex/ElfProviders", "Disassembles Dalvik bytecode, AArch64, and x86-64 with CFG blocks and xrefs."),
            ToolMappingItem("list_procedures / list_segments / inspect_sqlite", "PeWasmAsar + SqliteInspector", "Extracts PE imports/exports, .NET CLR streams, Mach-O segments, and SQLite tables."),
            ToolMappingItem("inspect_url / inspect_sourcemap / inspect_asar", "WebUrlInspector + JsHarInspector", "Fetches live web targets, unpacks SourceMaps/ASAR, and extracts JS endpoints."),
            ToolMappingItem("list_strings / read_bytes / diff_targets / patch_bytes", "StringsAndHexAnalyzer + BinaryDiffAndPatch", "Scans strings, views/patches hex bytes, exports patched files, and diffs targets.")
        )

        return DoctorReport(
            engines = engines,
            toolMappings = mappings,
            androidSdkInt = Build.VERSION.SDK_INT,
            androidRelease = Build.VERSION.RELEASE ?: "Unknown",
            deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
            supportedAbis = Build.SUPPORTED_ABIS?.toList() ?: emptyList(),
            maxHeapMb = Runtime.getRuntime().maxMemory() / (1024 * 1024),
            cachedSessionsCount = cachedSessionsCount
        )
    }
}
