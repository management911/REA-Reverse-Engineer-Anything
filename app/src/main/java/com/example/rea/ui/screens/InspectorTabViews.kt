package com.example.rea.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.BookmarkAdd
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DataObject
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.rea.engine.BinaryUtils
import com.example.rea.engine.ContainerEntry
import com.example.rea.engine.ReaAnalysisResult
import com.example.rea.engine.StringCategory
import com.example.rea.engine.SymbolKind
import com.example.rea.ui.ReaUiState
import com.example.rea.ui.components.EntropyMeterBar
import com.example.rea.ui.components.EvidenceCard
import com.example.ui.theme.JetBrainsMonoFont

@Composable
fun InspectorOverviewTab(
    result: ReaAnalysisResult,
    onPinEvidence: (String, String, String) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = result.headerMetadata.architecture,
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.primary
                    )
                    EntropyMeterBar(entropy = result.entropy)
                    KeyValueRow("Entry / Scope", result.headerMetadata.entryPointHex)
                    KeyValueRow(stringResource(R.string.label_size), BinaryUtils.formatByteSize(result.sizeBytes))
                    KeyValueRow("Version / Sub", result.headerMetadata.subsystemOrVersion)
                    KeyValueRow(stringResource(R.string.label_sha256), result.sha256)
                    result.headerMetadata.extraFacts.forEach { (k, v) ->
                        KeyValueRow(k, v)
                    }
                }
            }
        }

        if (result.evidence.isNotEmpty()) {
            item {
                Text(
                    text = stringResource(R.string.section_observed_evidence),
                    style = MaterialTheme.typography.titleMedium
                )
            }
            items(result.evidence, key = { it.id }) { ev ->
                EvidenceCard(
                    item = ev,
                    onPin = { onPinEvidence(ev.title, ev.detail, ev.provenance) }
                )
            }
        }
    }
}

@Composable
private fun KeyValueRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.4f)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            fontFamily = JetBrainsMonoFont,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(0.6f)
        )
    }
}

@Composable
fun InspectorStructureTab(
    result: ReaAnalysisResult,
    searchQuery: String,
    onSearchChange: (String) -> Unit,
    onDrillEntry: (ContainerEntry) -> Unit,
    onJumpToHex: (Long) -> Unit
) {
    val q = searchQuery.trim().lowercase()
    Column(modifier = Modifier.fillMaxSize()) {
        SearchFilterBar(
            query = searchQuery,
            onQueryChange = onSearchChange,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
        )
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (result.containerEntries.isNotEmpty()) {
                val filtered = result.containerEntries.filter {
                    q.isEmpty() || it.path.lowercase().contains(q) || it.category.label.lowercase().contains(q)
                }
                items(filtered.take(400), key = { it.path }) { entry ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(enabled = entry.isInspectable) { onDrillEntry(entry) }
                            .testTag("container_entry_${entry.path}"),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = entry.path,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = JetBrainsMonoFont,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = "${entry.category.label} • ${BinaryUtils.formatByteSize(entry.uncompressedSize)} • CRC 0x%08X".format(entry.crc32),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (entry.isInspectable) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                                    contentDescription = stringResource(R.string.drill_into_entry),
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }
                }
            } else if (result.sections.isNotEmpty()) {
                val filtered = result.sections.filter {
                    q.isEmpty() || it.name.lowercase().contains(q) || it.type.lowercase().contains(q)
                }
                items(filtered, key = { "${it.name}_${it.fileOffset}" }) { sec ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable { onJumpToHex(sec.fileOffset) },
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = sec.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontFamily = JetBrainsMonoFont,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = "${sec.type} [${sec.flags}]",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.secondary
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "VA: ${BinaryUtils.formatHexOffset(sec.virtualAddress)}  •  Off: ${BinaryUtils.formatHexOffset(sec.fileOffset)}  •  Size: ${BinaryUtils.formatByteSize(sec.size)}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = JetBrainsMonoFont,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else if (result.harRequests.isNotEmpty()) {
                val filtered = result.harRequests.filter {
                    q.isEmpty() || it.url.lowercase().contains(q) || it.method.lowercase().contains(q)
                }
                items(filtered) { req ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = "${req.method} [${req.status}]",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (req.status >= 400) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary
                                )
                                Text(
                                    text = "${req.timeMs.toInt()} ms • ${BinaryUtils.formatByteSize(req.sizeBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = req.url,
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = JetBrainsMonoFont,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            } else {
                item {
                    Text(
                        text = "No nested archive entries or section tables in this target. Check Disasm/CFG, Strings, or Hex tabs.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InspectorDecodedTab(
    state: ReaUiState,
    result: ReaAnalysisResult,
    onSelectProcedure: (Int) -> Unit,
    onJumpToHex: (Long) -> Unit,
    onPinEvidence: (String, String, String) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // 1. Disassembled Procedures & CFG
        if (result.procedures.isNotEmpty()) {
            val activeProc = result.procedures.getOrElse(state.selectedProcedureIndex) { result.procedures.first() }
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.secondary.copy(alpha = 0.35f))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Disassembly & CFG (${result.procedures.size} procedures)",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.secondary
                            )
                            IconButton(
                                onClick = {
                                    onPinEvidence(
                                        "Disassembled: ${activeProc.name}",
                                        activeProc.instructions.take(12).joinToString("\n") { "${BinaryUtils.formatHexOffset(it.address)} ${it.mnemonic} ${it.operands}" },
                                        "DisassemblerEngine (${activeProc.arch})"
                                    )
                                }
                            ) {
                                Icon(Icons.Filled.BookmarkAdd, contentDescription = stringResource(R.string.pin_evidence), tint = MaterialTheme.colorScheme.primary)
                            }
                        }

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            result.procedures.take(40).forEachIndexed { idx, proc ->
                                FilterChip(
                                    selected = idx == state.selectedProcedureIndex,
                                    onClick = { onSelectProcedure(idx) },
                                    label = { Text(proc.name.substringAfterLast('.'), maxLines = 1) }
                                )
                            }
                        }

                        Text(
                            text = "${activeProc.name} • ${activeProc.arch} (${activeProc.registersOrSize})",
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = JetBrainsMonoFont,
                            color = MaterialTheme.colorScheme.primary
                        )

                        activeProc.cfgBlocks.forEach { block ->
                            Text(
                                text = "CFG: $block",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = JetBrainsMonoFont,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        Card(
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState())
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(3.dp)
                            ) {
                                activeProc.instructions.take(100).forEach { insn ->
                                    Row(
                                        modifier = Modifier.clickable { onJumpToHex(insn.address) },
                                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        Text(
                                            text = BinaryUtils.formatHexOffset(insn.address),
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = JetBrainsMonoFont,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                        Text(
                                            text = insn.rawBytesHex.padEnd(14),
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = JetBrainsMonoFont,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Text(
                                            text = "${insn.mnemonic} ${insn.operands}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = JetBrainsMonoFont
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. AndroidManifest Decoded
        val manifest = result.decodedManifest
        if (manifest != null) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.3f))
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = manifest.packageName ?: "AndroidManifest.xml",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "Version ${manifest.versionName ?: "?"} (code ${manifest.versionCode ?: "?"}) • minSdk ${manifest.minSdk ?: "?"} / targetSdk ${manifest.targetSdk ?: "?"}",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        if (manifest.permissions.isNotEmpty()) {
                            Text("Permissions (${manifest.permissions.size})", style = MaterialTheme.typography.labelLarge)
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                manifest.permissions.forEach { perm ->
                                    Surface(
                                        shape = RoundedCornerShape(6.dp),
                                        color = MaterialTheme.colorScheme.secondaryContainer
                                    ) {
                                        Text(
                                            text = perm.substringAfterLast('.'),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Signing Certificates
        if (result.certificates.isNotEmpty()) {
            items(result.certificates) { cert ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("X.509 Signing Certificate (${cert.sigAlg})", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                        Text("Subject: ${cert.subject}", style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont)
                        Text("Issuer: ${cert.issuer}", style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont)
                        Text("Valid: ${cert.validFrom} -> ${cert.validUntil}", style = MaterialTheme.typography.labelSmall)
                        Text("SHA-256: ${cert.sha256Fingerprint}", style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont)
                    }
                }
            }
        }

        // 4. Compiled resources.arsc
        if (result.resources.isNotEmpty()) {
            item {
                Text("Compiled resources.arsc (${result.resources.size})", style = MaterialTheme.typography.titleMedium)
            }
            items(result.resources.take(80)) { res ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text("@${res.typeName}/${res.entryName}", style = MaterialTheme.typography.labelMedium, fontFamily = JetBrainsMonoFont)
                        Text(res.resourceIdHex, style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont, color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
        }

        // 5. SQLite Tables & Sample Rows
        if (result.sqliteTables.isNotEmpty()) {
            items(result.sqliteTables) { tbl ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("[${tbl.type}] ${tbl.name} (${tbl.rowCount} rows)", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
                        if (tbl.ddlSql.isNotBlank()) {
                            Text(tbl.ddlSql, style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont)
                        }
                        tbl.sampleRows.forEach { row ->
                            Text("→ $row", style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont, color = MaterialTheme.colorScheme.secondary)
                        }
                    }
                }
            }
        }

        // 6. Decoded Text / XML / JS
        val source = result.decodedSourceText
        if (!source.isNullOrBlank()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                ) {
                    Text(
                        text = source,
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = JetBrainsMonoFont,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(14.dp)
                    )
                }
            }
        }
    }
}

@Composable
fun InspectorSymbolsTab(
    state: ReaUiState,
    result: ReaAnalysisResult,
    onSearchChange: (String) -> Unit,
    onToggleFilter: (SymbolKind?) -> Unit,
    onToggleXrefsMode: (Boolean) -> Unit,
    onOpenSymbolInDisasm: (String, Long) -> Unit,
    onFindXrefs: (String) -> Unit,
    onPinEvidence: (String, String, String) -> Unit
) {
    val q = state.searchQuery.trim().lowercase()
    val filteredSymbols = remember(result.symbols, q, state.symbolKindFilter) {
        result.symbols.filter { sym ->
            (state.symbolKindFilter == null || sym.kind == state.symbolKindFilter) &&
                (q.isEmpty() || sym.name.lowercase().contains(q) || sym.detail.lowercase().contains(q))
        }
    }
    val filteredXrefs = remember(result.xrefs, q) {
        result.xrefs.filter { x ->
            q.isEmpty() || x.source.lowercase().contains(q) || x.target.lowercase().contains(q) || x.kind.lowercase().contains(q)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        SearchFilterBar(
            query = state.searchQuery,
            onQueryChange = onSearchChange,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = state.showXrefsOnly,
                onClick = { onToggleXrefsMode(!state.showXrefsOnly) },
                label = { Text("Xrefs (${result.xrefs.size})") }
            )
            SymbolKind.entries.forEach { kind ->
                val count = result.symbols.count { it.kind == kind }
                if (count > 0) {
                    FilterChip(
                        selected = !state.showXrefsOnly && state.symbolKindFilter == kind,
                        onClick = { onToggleFilter(kind) },
                        label = { Text("${kind.name} ($count)") }
                    )
                }
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (state.showXrefsOnly) {
                items(filteredXrefs.take(500)) { xref ->
                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onOpenSymbolInDisasm(xref.source, xref.offset) },
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text("[${xref.kind}] ${xref.source}", style = MaterialTheme.typography.labelMedium, fontFamily = JetBrainsMonoFont, color = MaterialTheme.colorScheme.primary)
                            Text("→ ${xref.target} @ ${BinaryUtils.formatHexOffset(xref.offset)}", style = MaterialTheme.typography.labelSmall, fontFamily = JetBrainsMonoFont)
                        }
                    }
                }
            } else {
                items(filteredSymbols.take(500)) { sym ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = sym.name,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = JetBrainsMonoFont,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${sym.kind.name} • ${sym.detail} • @${BinaryUtils.formatHexOffset(sym.addressOrOffset)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                AssistChip(
                                    onClick = { onOpenSymbolInDisasm(sym.name, if (sym.codeOffset > 0) sym.codeOffset else sym.addressOrOffset) },
                                    leadingIcon = { Icon(Icons.Filled.Code, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                    label = { Text("Disasm / Hex") }
                                )
                                AssistChip(
                                    onClick = { onFindXrefs(sym.name.substringAfterLast('.').removeSuffix("()")) },
                                    leadingIcon = { Icon(Icons.Filled.Hub, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                    label = { Text(stringResource(R.string.find_xrefs)) }
                                )
                                IconButton(
                                    onClick = {
                                        onPinEvidence(
                                            "Symbol: ${sym.name}",
                                            "${sym.kind.name} (${sym.detail}) at ${BinaryUtils.formatHexOffset(sym.addressOrOffset)}",
                                            "Symbol Table (${result.format.badge})"
                                        )
                                    }
                                ) {
                                    Icon(Icons.Filled.BookmarkAdd, contentDescription = stringResource(R.string.pin_evidence), tint = MaterialTheme.colorScheme.primary)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun InspectorStringsTab(
    state: ReaUiState,
    result: ReaAnalysisResult,
    onSearchChange: (String) -> Unit,
    onToggleCategory: (StringCategory?) -> Unit,
    onJumpToHex: (Long) -> Unit,
    onFindXrefs: (String) -> Unit,
    onPinEvidence: (String, String, String) -> Unit
) {
    val q = state.searchQuery.trim().lowercase()
    val filtered = remember(result.strings, q, state.stringCategoryFilter) {
        result.strings.filter { s ->
            (state.stringCategoryFilter == null || s.category == state.stringCategoryFilter) &&
                (q.isEmpty() || s.value.lowercase().contains(q))
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        SearchFilterBar(
            query = state.searchQuery,
            onQueryChange = onSearchChange,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StringCategory.entries.forEach { cat ->
                val count = result.strings.count { it.category == cat }
                if (count > 0) {
                    FilterChip(
                        selected = state.stringCategoryFilter == cat,
                        onClick = { onToggleCategory(cat) },
                        label = { Text("${cat.label} ($count)") }
                    )
                }
            }
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(filtered.take(500)) { str ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = str.value,
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = JetBrainsMonoFont,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "${BinaryUtils.formatHexOffset(str.offset)} • ${str.encoding} • ${str.category.label}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            AssistChip(
                                onClick = { onJumpToHex(str.offset) },
                                leadingIcon = { Icon(Icons.Filled.DataObject, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                label = { Text(stringResource(R.string.jump_to_hex)) }
                            )
                            AssistChip(
                                onClick = { onFindXrefs(str.value.take(24)) },
                                leadingIcon = { Icon(Icons.Filled.Hub, contentDescription = null, modifier = Modifier.size(14.dp)) },
                                label = { Text(stringResource(R.string.find_xrefs)) }
                            )
                            IconButton(
                                onClick = {
                                    onPinEvidence(
                                        "String (${str.category.label})",
                                        "${BinaryUtils.formatHexOffset(str.offset)}: ${str.value}",
                                        "StringsAndHexAnalyzer"
                                    )
                                }
                            ) {
                                Icon(Icons.Filled.BookmarkAdd, contentDescription = stringResource(R.string.pin_evidence), tint = MaterialTheme.colorScheme.primary)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SearchFilterBar(
    query: String,
    onQueryChange: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    OutlinedTextField(
        value = query,
        onValueChange = onQueryChange,
        placeholder = { Text(stringResource(R.string.search_placeholder)) },
        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
        singleLine = true,
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
            .fillMaxWidth()
            .testTag("inspector_search_input")
    )
}
