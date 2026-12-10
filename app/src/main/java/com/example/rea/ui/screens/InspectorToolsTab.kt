package com.example.rea.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BookmarkAdd
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.rea.engine.BinaryUtils
import com.example.rea.engine.ReaToolDispatcher
import com.example.rea.ui.ReaUiState
import com.example.ui.theme.JetBrainsMonoFont

@Composable
fun InspectorConsoleTab(
    state: ReaUiState,
    onRunCommand: (String) -> Unit,
    onJumpToHex: (Long) -> Unit,
    onPinEvidence: (String, String, String) -> Unit
) {
    var cmdInput by remember { mutableStateOf("list_procedures") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = cmdInput,
                onValueChange = { cmdInput = it },
                label = { Text(stringResource(R.string.console_prompt_label)) },
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .testTag("console_command_input")
            )
            Button(
                onClick = { onRunCommand(cmdInput) },
                modifier = Modifier
                    .height(52.dp)
                    .testTag("console_run_button")
            ) {
                Icon(Icons.Filled.PlayArrow, contentDescription = null)
                Spacer(modifier = Modifier.width(4.dp))
                Text(stringResource(R.string.action_run_tool))
            }
        }

        // Quick Tool Chips
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ReaToolDispatcher.availableCommands().forEach { template ->
                AssistChip(
                    onClick = {
                        cmdInput = template.replace(" <name>", "").replace(" <name|0xOffset>", "").replace(" <query>", "").replace(" <filter>", "").replace(" <0xOffset> <len>", " 0x0 128")
                        if (!template.contains("<")) {
                            onRunCommand(template)
                        }
                    },
                    label = { Text(template.substringBefore(" "), fontFamily = JetBrainsMonoFont) }
                )
            }
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (state.toolHistory.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Text(
                            text = "Tap any REA command chip above or type commands like:\n• decompile_method onCreate\n• find_xrefs https\n• read_bytes 0x0 128\n• inspect_manifest / inspect_resources / inspect_sqlite",
                            style = MaterialTheme.typography.bodyMedium,
                            fontFamily = JetBrainsMonoFont,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            }
            items(state.toolHistory) { item ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
                    border = BorderStroke(
                        1.dp,
                        if (item.statusOk) MaterialTheme.colorScheme.primary.copy(alpha = 0.4f)
                        else MaterialTheme.colorScheme.tertiary.copy(alpha = 0.4f)
                    )
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "rea> ${item.command}",
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = JetBrainsMonoFont,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.weight(1f)
                            )
                            if (item.jumpOffset != null) {
                                OutlinedButton(
                                    onClick = { onJumpToHex(item.jumpOffset) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                                ) {
                                    Text(BinaryUtils.formatHexOffset(item.jumpOffset), style = MaterialTheme.typography.labelSmall)
                                }
                            }
                            IconButton(
                                onClick = {
                                    onPinEvidence(
                                        "Tool Output: ${item.command}",
                                        item.outputText.take(280),
                                        "REA Tools Console"
                                    )
                                }
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.BookmarkAdd,
                                    contentDescription = stringResource(R.string.pin_evidence),
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                        Text(
                            text = item.outputText,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = JetBrainsMonoFont,
                            modifier = Modifier.horizontalScroll(rememberScrollState())
                        )
                    }
                }
            }
        }
    }
}
