package com.example.rea.engine

object ReaToolDispatcher {

    fun availableCommands(): List<String> = listOf(
        "help",
        "inspect_manifest",
        "inspect_resources",
        "inspect_certificate",
        "inspect_sqlite",
        "list_segments",
        "list_procedures",
        "decompile_method <name>",
        "disassemble <name|0xOffset>",
        "find_xrefs <query>",
        "list_strings <filter>",
        "read_bytes <0xOffset> <len>",
        "doctor"
    )

    fun execute(
        rawCommand: String,
        result: ReaAnalysisResult?,
        doctorReport: DoctorReport
    ): ToolCommandResult {
        val trimmed = rawCommand.trim()
        if (trimmed.isEmpty() || trimmed == "help") {
            return ToolCommandResult(
                command = trimmed.ifEmpty { "help" },
                statusOk = true,
                outputText = "REA On-Device Tool Console Commands:\n" + availableCommands().joinToString("\n") { "  • $it" }
            )
        }

        val parts = trimmed.split(Regex("\\s+"), limit = 3)
        val cmd = parts[0].lowercase()
        val arg1 = parts.getOrNull(1) ?: ""
        val arg2 = parts.getOrNull(2) ?: ""

        if (cmd == "doctor") {
            val out = buildString {
                appendLine("REA Doctor Report (Android API ${doctorReport.androidSdkInt})")
                appendLine("Device: ${doctorReport.deviceModel} | ABIs: ${doctorReport.supportedAbis.joinToString()}")
                appendLine("Max Heap: ${doctorReport.maxHeapMb} MB | Cached Sessions: ${doctorReport.cachedSessionsCount}")
                doctorReport.engines.forEach {
                    appendLine("[OK] ${it.name} (${it.reaToolFamily})")
                }
            }.trim()
            return ToolCommandResult(trimmed, true, out)
        }

        if (result == null) {
            return ToolCommandResult(trimmed, false, "No active target loaded. Open a file or Host APK from Workbench first.")
        }

        return when (cmd) {
            "inspect_manifest" -> {
                val m = result.decodedManifest
                if (m == null) {
                    ToolCommandResult(trimmed, false, "Target ${result.targetName} has no decoded AndroidManifest.")
                } else {
                    ToolCommandResult(
                        trimmed, true,
                        "Package: ${m.packageName}\nVersion: ${m.versionName} (${m.versionCode})\nSDK: min=${m.minSdk}, target=${m.targetSdk}\nPermissions (${m.permissions.size}):\n${m.permissions.joinToString("\n")}\n\n${m.rawXml.take(3000)}"
                    )
                }
            }

            "inspect_resources" -> {
                if (result.resources.isEmpty()) {
                    ToolCommandResult(trimmed, false, "No compiled resources.arsc entries in ${result.targetName}.")
                } else {
                    val q = arg1.lowercase()
                    val matched = result.resources.filter {
                        q.isEmpty() || it.entryName.lowercase().contains(q) || it.typeName.lowercase().contains(q)
                    }.take(80)
                    ToolCommandResult(
                        trimmed, true,
                        "Resources (${matched.size}/${result.resources.size}):\n" + matched.joinToString("\n") {
                            "${it.resourceIdHex} @${it.typeName}/${it.entryName}"
                        }
                    )
                }
            }

            "inspect_certificate" -> {
                if (result.certificates.isEmpty()) {
                    ToolCommandResult(trimmed, false, "No X.509 signing certificates parsed in ${result.targetName}.")
                } else {
                    val out = result.certificates.joinToString("\n\n") { c ->
                        "Subject: ${c.subject}\nIssuer: ${c.issuer}\nAlg: ${c.sigAlg} | Valid: ${c.validFrom} -> ${c.validUntil}\nSHA-256: ${c.sha256Fingerprint}"
                    }
                    ToolCommandResult(trimmed, true, out)
                }
            }

            "inspect_sqlite" -> {
                if (result.sqliteTables.isEmpty()) {
                    ToolCommandResult(trimmed, false, "No SQLite tables present in ${result.targetName}.")
                } else {
                    val out = result.sqliteTables.joinToString("\n\n") { t ->
                        "[${t.type}] ${t.name} (${t.rowCount} rows)\n${t.ddlSql}\nSamples:\n${t.sampleRows.joinToString("\n")}"
                    }
                    ToolCommandResult(trimmed, true, out)
                }
            }

            "list_segments" -> {
                if (result.sections.isEmpty() && result.containerEntries.isEmpty()) {
                    ToolCommandResult(trimmed, false, "No binary sections or container entries in ${result.targetName}.")
                } else if (result.sections.isNotEmpty()) {
                    val out = result.sections.joinToString("\n") { s ->
                        "${s.name.padEnd(18)} ${s.type.padEnd(12)} [${s.flags}] VA=${BinaryUtils.formatHexOffset(s.virtualAddress)} Off=${BinaryUtils.formatHexOffset(s.fileOffset)} Size=${s.size}"
                    }
                    ToolCommandResult(trimmed, true, out)
                } else {
                    val out = result.containerEntries.take(80).joinToString("\n") { e ->
                        "[${e.category.label}] ${e.path} (${BinaryUtils.formatByteSize(e.uncompressedSize)})"
                    }
                    ToolCommandResult(trimmed, true, out)
                }
            }

            "list_procedures" -> {
                val q = arg1.lowercase()
                val procs = result.procedures.filter { q.isEmpty() || it.name.lowercase().contains(q) }
                if (procs.isNotEmpty()) {
                    val out = procs.take(80).joinToString("\n") { p ->
                        "${BinaryUtils.formatHexOffset(p.address)} [${p.arch}] ${p.name} (${p.instructions.size} ops)"
                    }
                    ToolCommandResult(trimmed, true, out)
                } else {
                    val syms = result.symbols.filter { q.isEmpty() || it.name.lowercase().contains(q) }.take(80)
                    ToolCommandResult(
                        trimmed, syms.isNotEmpty(),
                        if (syms.isEmpty()) "No procedures or symbols matched '$arg1'." else syms.joinToString("\n") {
                            "${BinaryUtils.formatHexOffset(it.addressOrOffset)} [${it.kind.name}] ${it.name}"
                        }
                    )
                }
            }

            "decompile_method", "disassemble" -> {
                val q = arg1.lowercase()
                val proc = result.procedures.firstOrNull {
                    q.isEmpty() || it.name.lowercase().contains(q)
                }
                if (proc != null) {
                    val out = buildString {
                        appendLine("// ${proc.name} [${proc.arch}] (${proc.registersOrSize})")
                        appendLine("// CFG:")
                        proc.cfgBlocks.forEach { appendLine("//   $it") }
                        appendLine()
                        proc.instructions.take(80).forEach { insn ->
                            appendLine("${BinaryUtils.formatHexOffset(insn.address)}  ${insn.rawBytesHex.padEnd(16)}  ${insn.mnemonic} ${insn.operands}")
                        }
                    }.trim()
                    ToolCommandResult(trimmed, true, out, jumpOffset = proc.address)
                } else {
                    val hexOff = arg1.removePrefix("0x").removePrefix("0X").toLongOrNull(16)
                    if (hexOff != null && hexOff in 0 until result.rawBytes.size) {
                        val dis = DisassemblerEngine.disassembleAArch64(result.rawBytes, hexOff.toInt(), hexOff, 128, "sub_${BinaryUtils.formatHexOffset(hexOff)}")
                        val out = dis.instructions.joinToString("\n") {
                            "${BinaryUtils.formatHexOffset(it.address)}  ${it.rawBytesHex}  ${it.mnemonic} ${it.operands}"
                        }
                        ToolCommandResult(trimmed, true, out, jumpOffset = hexOff)
                    } else {
                        ToolCommandResult(trimmed, false, "No decoded procedure matched '$arg1'. Try list_procedures or provide a 0xOffset.")
                    }
                }
            }

            "find_xrefs" -> {
                val q = arg1.lowercase()
                if (q.isEmpty()) {
                    ToolCommandResult(trimmed, false, "Usage: find_xrefs <symbol_or_string>")
                } else {
                    val directXrefs = result.xrefs.filter {
                        it.source.lowercase().contains(q) || it.target.lowercase().contains(q)
                    }
                    val strHits = result.strings.filter { it.value.lowercase().contains(q) }.take(25)
                    val out = buildString {
                        appendLine("Xrefs matching '$arg1': ${directXrefs.size} code refs, ${strHits.size} string hits")
                        directXrefs.take(40).forEach {
                            appendLine("[${it.kind}] ${it.source} -> ${it.target} @ ${BinaryUtils.formatHexOffset(it.offset)}")
                        }
                        strHits.forEach {
                            appendLine("[STRING/${it.category.label}] ${BinaryUtils.formatHexOffset(it.offset)}: ${it.value}")
                        }
                    }.trim()
                    ToolCommandResult(trimmed, directXrefs.isNotEmpty() || strHits.isNotEmpty(), out, jumpOffset = strHits.firstOrNull()?.offset)
                }
            }

            "list_strings" -> {
                val q = arg1.lowercase()
                val matches = result.strings.filter {
                    q.isEmpty() || it.value.lowercase().contains(q) || it.category.label.lowercase().contains(q)
                }.take(80)
                ToolCommandResult(
                    trimmed, true,
                    matches.joinToString("\n") { "${BinaryUtils.formatHexOffset(it.offset)} [${it.category.label}] ${it.value}" }
                        .ifEmpty { "No strings matched '$arg1'." },
                    jumpOffset = matches.firstOrNull()?.offset
                )
            }

            "read_bytes" -> {
                val off = arg1.removePrefix("0x").removePrefix("0X").toLongOrNull(16)
                    ?: arg1.toLongOrNull() ?: 0L
                val len = arg2.toIntOrNull()?.coerceIn(16, 512) ?: 128
                val lines = StringsAndHexAnalyzer.readHexPage(result.rawBytes, off, len)
                val out = lines.joinToString("\n") { "${BinaryUtils.formatHexOffset(it.offset)}  ${it.hexBytes}  |${it.asciiText}|" }
                ToolCommandResult(trimmed, lines.isNotEmpty(), out.ifEmpty { "Offset out of range." }, jumpOffset = off)
            }

            else -> ToolCommandResult(trimmed, false, "Unknown tool '$cmd'. Type 'help' to list all REA tools.")
        }
    }
}
