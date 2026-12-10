package com.example.rea.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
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
import com.example.rea.engine.ReaAnalysisResult
import com.example.rea.ui.ReaUiState
import com.example.ui.theme.JetBrainsMonoFont

@Composable
fun InspectorHexTab(
    state: ReaUiState,
    result: ReaAnalysisResult,
    onJumpOffset: (Long) -> Unit,
    onPrevPage: () -> Unit,
    onNextPage: () -> Unit,
    onApplyPatch: (String) -> Unit,
    onExportPatched: () -> Unit
) {
    var offsetInput by remember(state.hexOffset) {
        mutableStateOf("0x%X".format(state.hexOffset))
    }
    var patchInput by remember { mutableStateOf("") }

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
                value = offsetInput,
                onValueChange = { offsetInput = it },
                label = { Text(stringResource(R.string.hex_jump_offset)) },
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .testTag("hex_offset_input")
            )
            Button(
                onClick = {
                    val cleaned = offsetInput.trim().removePrefix("0x").removePrefix("0X")
                    val parsed = cleaned.toLongOrNull(16) ?: cleaned.toLongOrNull(10)
                    if (parsed != null) onJumpOffset(parsed)
                },
                modifier = Modifier
                    .height(52.dp)
                    .testTag("hex_jump_button")
            ) {
                Text(stringResource(R.string.hex_jump_btn))
            }
        }

        // Hex Patch & Export Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = patchInput,
                onValueChange = { patchInput = it },
                label = { Text(stringResource(R.string.patch_hex_label)) },
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .testTag("hex_patch_input")
            )
            FilledTonalButton(
                onClick = {
                    onApplyPatch(patchInput)
                    patchInput = ""
                },
                enabled = patchInput.isNotBlank(),
                modifier = Modifier
                    .height(52.dp)
                    .testTag("hex_apply_patch_button")
            ) {
                Icon(Icons.Filled.Build, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text(stringResource(R.string.action_apply_patch), maxLines = 1)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedButton(
                onClick = onPrevPage,
                enabled = state.hexOffset > 0L,
                modifier = Modifier.testTag("hex_prev_button")
            ) {
                Icon(Icons.Filled.ChevronLeft, contentDescription = null)
                Text(stringResource(R.string.hex_prev_page))
            }
            Text(
                text = "${BinaryUtils.formatHexOffset(state.hexOffset)} / ${BinaryUtils.formatByteSize(result.sizeBytes)}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = JetBrainsMonoFont
            )
            OutlinedButton(
                onClick = onNextPage,
                enabled = state.hexOffset + 512L < result.sizeBytes,
                modifier = Modifier.testTag("hex_next_button")
            ) {
                Text(stringResource(R.string.hex_next_page))
                Icon(Icons.Filled.ChevronRight, contentDescription = null)
            }
        }

        if (result.isPatched) {
            Button(
                onClick = onExportPatched,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("export_patched_button")
            ) {
                Icon(Icons.Filled.SaveAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(stringResource(R.string.action_export_patched))
            }
        }

        Card(
            modifier = Modifier.fillMaxSize(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
        ) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .horizontalScroll(rememberScrollState()),
                contentPadding = PaddingValues(12.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                items(state.hexLines, key = { it.offset }) { line ->
                    Row(
                        modifier = Modifier.clickable { onJumpOffset(line.offset) },
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Text(
                            text = "%08X".format(line.offset),
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = JetBrainsMonoFont,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = line.hexBytes,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = JetBrainsMonoFont,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "|${line.asciiText}|",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = JetBrainsMonoFont,
                            color = MaterialTheme.colorScheme.secondary
                        )
                    }
                }
            }
        }
    }
}
