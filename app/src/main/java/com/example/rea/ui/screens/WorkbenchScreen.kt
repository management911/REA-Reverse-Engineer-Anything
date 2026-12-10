package com.example.rea.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.CompareArrows
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.rea.data.TargetSessionEntity
import com.example.rea.engine.BinaryUtils
import com.example.rea.ui.ReaUiState
import com.example.rea.ui.components.DiffPickerDialog
import com.example.rea.ui.components.DiffReportDialog
import com.example.rea.ui.components.EmptyStateCard
import com.example.rea.ui.components.FormatBadge
import com.example.rea.ui.components.PasteSourceDialog
import com.example.rea.ui.components.WebUrlDialog
import com.example.ui.theme.JetBrainsMonoFont
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WorkbenchScreen(
    state: ReaUiState,
    onPickFile: () -> Unit,
    onInspectHostApk: () -> Unit,
    onAnalyzeRaw: (name: String, content: String) -> Unit,
    onInspectWebUrl: (String) -> Unit,
    onRunDiff: (TargetSessionEntity, TargetSessionEntity) -> Unit,
    onDismissDiff: () -> Unit,
    onReopenSession: (TargetSessionEntity) -> Unit,
    onDeleteSession: (TargetSessionEntity) -> Unit,
    onClearHistory: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showPasteDialog by remember { mutableStateOf(false) }
    var showUrlDialog by remember { mutableStateOf(false) }
    var showDiffDialog by remember { mutableStateOf(false) }

    if (showPasteDialog) {
        PasteSourceDialog(
            onDismiss = { showPasteDialog = false },
            onAnalyze = { name, content ->
                showPasteDialog = false
                onAnalyzeRaw(name, content)
            }
        )
    }

    if (showUrlDialog) {
        WebUrlDialog(
            onDismiss = { showUrlDialog = false },
            onInspectUrl = { url ->
                showUrlDialog = false
                onInspectWebUrl(url)
            }
        )
    }

    if (showDiffDialog && state.recentSessions.size >= 2) {
        DiffPickerDialog(
            sessions = state.recentSessions,
            onDismiss = { showDiffDialog = false },
            onRunDiff = { left, right ->
                showDiffDialog = false
                onRunDiff(left, right)
            }
        )
    }

    if (state.diffReport != null) {
        DiffReportDialog(report = state.diffReport, onDismiss = onDismissDiff)
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(185.dp)
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.img_rea_hero_banner),
                        contentDescription = stringResource(R.string.workbench_hero_title),
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize()
                    )
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(
                                Brush.verticalGradient(
                                    colors = listOf(Color(0x660B1218), Color(0xEB0B1218))
                                )
                            )
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(18.dp),
                        verticalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.22f)
                            ) {
                                Text(
                                    text = "REA // ANDROID FULL SUITE",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                )
                            }
                            if (state.isAnalyzing) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                        Column {
                            Text(
                                text = stringResource(R.string.workbench_hero_title),
                                style = MaterialTheme.typography.headlineMedium,
                                color = Color(0xFFE8F1F8)
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = stringResource(R.string.workbench_hero_desc),
                                style = MaterialTheme.typography.bodyMedium,
                                color = Color(0xFFB5C7D6),
                                maxLines = 3
                            )
                        }
                    }
                }
            }
        }

        // Primary Target Acquisition Actions
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = onPickFile,
                    enabled = !state.isAnalyzing,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp)
                        .testTag("pick_file_button"),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Icon(Icons.Filled.FolderOpen, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = stringResource(R.string.action_pick_file),
                        style = MaterialTheme.typography.labelLarge
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilledTonalButton(
                        onClick = onInspectHostApk,
                        enabled = !state.isAnalyzing,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("inspect_host_apk_button"),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.filledTonalButtonColors(
                            containerColor = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                    ) {
                        Icon(Icons.Filled.Android, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.action_inspect_self), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }

                    OutlinedButton(
                        onClick = { showUrlDialog = true },
                        enabled = !state.isAnalyzing,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("inspect_web_url_button"),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Icon(Icons.Filled.Language, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.action_inspect_url), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = { showPasteDialog = true },
                        enabled = !state.isAnalyzing,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("paste_source_button"),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Icon(Icons.Filled.Code, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(stringResource(R.string.action_paste_source), maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }

                    if (state.recentSessions.size >= 2) {
                        FilledTonalButton(
                            onClick = { showDiffDialog = true },
                            enabled = !state.isAnalyzing,
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("diff_sessions_button"),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Icon(Icons.Filled.CompareArrows, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.action_diff_sessions), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }

        // Supported Target Formats Matrix
        item {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                listOf("APK", "DEX", "AXML", "ARSC", "ELF64", "PE", ".NET", "MACHO", "WASM", "ASAR", "SQLITE", "JS", "MAP", "HAR", "WEB").forEach { fmt ->
                    FormatBadge(badge = fmt)
                }
            }
        }

        // Recent Sessions Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Filled.Terminal,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = stringResource(R.string.section_recent_sessions),
                        style = MaterialTheme.typography.titleMedium
                    )
                }
                if (state.recentSessions.isNotEmpty()) {
                    TextButton(
                        onClick = onClearHistory,
                        modifier = Modifier.testTag("clear_history_button")
                    ) {
                        Text(stringResource(R.string.action_clear_history))
                    }
                }
            }
        }

        if (state.recentSessions.isEmpty()) {
            item {
                EmptyStateCard(
                    icon = Icons.Filled.Memory,
                    title = stringResource(R.string.empty_sessions_title),
                    description = stringResource(R.string.empty_sessions_desc)
                )
            }
        } else {
            items(state.recentSessions, key = { it.sessionId }) { session ->
                RecentSessionCard(
                    session = session,
                    onClick = { onReopenSession(session) },
                    onDelete = { onDeleteSession(session) }
                )
            }
        }
    }
}

@Composable
private fun RecentSessionCard(
    session: TargetSessionEntity,
    onClick: () -> Unit,
    onDelete: () -> Unit
) {
    val dateFormat = remember { SimpleDateFormat("MMM dd • HH:mm", Locale.getDefault()) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .testTag("session_card_${session.sessionId}"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            FormatBadge(badge = session.formatBadge)
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = session.targetName,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(3.dp))
                Text(
                    text = "${session.architecture} • ${BinaryUtils.formatByteSize(session.sizeBytes)} • H=${session.entropy}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "${session.sha256.take(16)}… • ${dateFormat.format(Date(session.analyzedAtMillis))}",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = JetBrainsMonoFont,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            IconButton(
                onClick = onDelete,
                modifier = Modifier.testTag("delete_session_${session.sessionId}")
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteOutline,
                    contentDescription = stringResource(R.string.action_delete_session),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
