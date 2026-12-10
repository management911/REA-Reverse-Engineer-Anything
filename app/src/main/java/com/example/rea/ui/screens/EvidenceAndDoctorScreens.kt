package com.example.rea.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.rea.ui.ReaUiState
import com.example.rea.ui.components.EmptyStateCard
import com.example.rea.ui.components.EvidenceCard
import com.example.ui.theme.JetBrainsMonoFont

@Composable
fun EvidenceScreen(
    state: ReaUiState,
    onCopyMarkdown: () -> Unit,
    onCopyJson: () -> Unit,
    onShareReport: () -> Unit,
    onDeletePinned: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val active = state.activeResult

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.evidence_title),
                    style = MaterialTheme.typography.headlineSmall
                )
                Text(
                    text = stringResource(R.string.evidence_subtitle),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Export Actions
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = onCopyMarkdown,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("copy_markdown_button")
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("MD", maxLines = 1)
                }
                OutlinedButton(
                    onClick = onCopyJson,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("copy_json_button")
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("JSON", maxLines = 1)
                }
                Button(
                    onClick = onShareReport,
                    modifier = Modifier
                        .weight(1.2f)
                        .height(48.dp)
                        .testTag("share_report_button")
                ) {
                    Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(stringResource(R.string.action_share_report), maxLines = 1)
                }
            }
        }

        if (active == null && state.pinnedEvidence.isEmpty()) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.Shield,
                    title = stringResource(R.string.inspector_empty_title),
                    description = stringResource(R.string.evidence_subtitle)
                )
            }
        }

        if (active != null && active.evidence.isNotEmpty()) {
            item {
                Text(
                    text = "${stringResource(R.string.section_observed_evidence)} (${active.targetName})",
                    style = MaterialTheme.typography.titleMedium
                )
            }
            items(active.evidence, key = { it.id }) { ev ->
                EvidenceCard(item = ev)
            }
        }

        if (state.pinnedEvidence.isNotEmpty()) {
            item {
                Text(
                    text = "${stringResource(R.string.section_pinned_artifacts)} (${state.pinnedEvidence.size})",
                    style = MaterialTheme.typography.titleMedium
                )
            }
            items(state.pinnedEvidence, key = { it.id }) { pinned ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.25f))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Bookmark,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = pinned.title,
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = pinned.detail,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = JetBrainsMonoFont,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "${pinned.targetName} • ${pinned.provenance}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.secondary
                            )
                        }
                        IconButton(
                            onClick = { onDeletePinned(pinned.id) },
                            modifier = Modifier.testTag("delete_pinned_${pinned.id}")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.DeleteOutline,
                                contentDescription = stringResource(R.string.action_delete_session)
                            )
                        }
                    }
                }
            }
        }

        if (active != null && (active.limitations.isNotEmpty() || active.unknowns.isNotEmpty())) {
            item {
                Text(
                    text = stringResource(R.string.section_limitations),
                    style = MaterialTheme.typography.titleMedium
                )
            }
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        active.limitations.forEach { lim ->
                            Text("• Limitation: $lim", style = MaterialTheme.typography.bodyMedium)
                        }
                        active.unknowns.forEach { unk ->
                            Text(
                                "• Unknown: $unk",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun DoctorScreen(
    state: ReaUiState,
    modifier: Modifier = Modifier
) {
    val report = state.doctorReport

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.doctor_title),
                    style = MaterialTheme.typography.headlineSmall
                )
                Text(
                    text = stringResource(R.string.doctor_subtitle),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // Device Runtime Telemetry
        item {
            Text(
                text = stringResource(R.string.section_device_runtime),
                style = MaterialTheme.typography.titleMedium
            )
            Spacer(modifier = Modifier.height(8.dp))
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    DoctorInfoRow("Device", report.deviceModel)
                    DoctorInfoRow("Android OS", "Android ${report.androidRelease} (API ${report.androidSdkInt})")
                    DoctorInfoRow("Supported ABIs", report.supportedAbis.joinToString(", "))
                    DoctorInfoRow("VM Max Heap", "${report.maxHeapMb} MB")
                    DoctorInfoRow("Local Room Sessions", report.cachedSessionsCount.toString())
                }
            }
        }

        // Active Engines
        item {
            Text(
                text = stringResource(R.string.section_engines),
                style = MaterialTheme.typography.titleMedium
            )
        }
        items(report.engines, key = { it.id }) { engine ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Filled.CheckCircle,
                        contentDescription = stringResource(R.string.status_ready),
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = engine.name,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "${engine.formats} • ${engine.notes}",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.5f)
                        ) {
                            Text(
                                text = engine.reaToolFamily,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = JetBrainsMonoFont,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
                    }
                }
            }
        }

        // Tool Family Mappings
        item {
            Text(
                text = stringResource(R.string.section_tool_catalog),
                style = MaterialTheme.typography.titleMedium
            )
        }
        items(report.toolMappings, key = { it.mcpToolPattern }) { map ->
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = map.mcpToolPattern,
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = JetBrainsMonoFont,
                        color = MaterialTheme.colorScheme.secondary
                    )
                    Text(
                        text = "→ ${map.androidModule}",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = map.description,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun DoctorInfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            fontFamily = JetBrainsMonoFont,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}
