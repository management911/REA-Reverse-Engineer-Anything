package com.example.rea.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.DataObject
import androidx.compose.material.icons.filled.Functions
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.TextFields
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.rea.engine.ContainerEntry
import com.example.rea.engine.StringCategory
import com.example.rea.engine.SymbolKind
import com.example.rea.ui.InspectorTab
import com.example.rea.ui.ReaUiState
import com.example.rea.ui.components.EmptyStateCard
import com.example.rea.ui.components.FormatBadge

@Composable
fun InspectorScreen(
    state: ReaUiState,
    onGoToWorkbench: () -> Unit,
    onPopParent: () -> Unit,
    onSelectTab: (InspectorTab) -> Unit,
    onSelectProcedure: (Int) -> Unit,
    onSearchChange: (String) -> Unit,
    onDrillEntry: (ContainerEntry) -> Unit,
    onToggleSymbolFilter: (SymbolKind?) -> Unit,
    onToggleXrefsMode: (Boolean) -> Unit,
    onToggleStringCategory: (StringCategory?) -> Unit,
    onOpenSymbolInDisasm: (String, Long) -> Unit,
    onJumpToHex: (Long) -> Unit,
    onFindXrefs: (String) -> Unit,
    onJumpHexOffset: (Long) -> Unit,
    onPrevHexPage: () -> Unit,
    onNextHexPage: () -> Unit,
    onApplyHexPatch: (String) -> Unit,
    onExportPatched: () -> Unit,
    onRunToolCommand: (String) -> Unit,
    onPinEvidence: (String, String, String) -> Unit,
    modifier: Modifier = Modifier
) {
    val active = state.activeResult
    if (active == null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.Center
        ) {
            EmptyStateCard(
                icon = Icons.Filled.Search,
                title = stringResource(R.string.inspector_empty_title),
                description = stringResource(R.string.inspector_empty_desc),
                actionLabel = stringResource(R.string.action_go_workbench),
                onAction = onGoToWorkbench
            )
        }
        return
    }

    Column(modifier = modifier.fillMaxSize()) {
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            tonalElevation = 2.dp
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                if (state.parentStack.isNotEmpty()) {
                    TextButton(
                        onClick = onPopParent,
                        modifier = Modifier.testTag("back_to_parent_button")
                    ) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "${stringResource(R.string.inspector_back_parent)} (${state.parentStack.last().targetName})",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    FormatBadge(badge = active.format.badge)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = active.targetName,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = active.sourceUriOrPath,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        val tabs = listOf(
            Triple(InspectorTab.OVERVIEW, stringResource(R.string.tab_overview), Icons.Filled.Memory),
            Triple(InspectorTab.STRUCTURE, stringResource(R.string.tab_structure), Icons.Filled.AccountTree),
            Triple(InspectorTab.DECODED, stringResource(R.string.tab_decompile), Icons.Filled.Code),
            Triple(InspectorTab.SYMBOLS, stringResource(R.string.tab_symbols), Icons.Filled.Functions),
            Triple(InspectorTab.STRINGS, stringResource(R.string.tab_strings), Icons.Filled.TextFields),
            Triple(InspectorTab.HEX, stringResource(R.string.tab_hex), Icons.Filled.DataObject),
            Triple(InspectorTab.CONSOLE, stringResource(R.string.tab_console), Icons.Filled.Terminal)
        )

        ScrollableTabRow(
            selectedTabIndex = tabs.indexOfFirst { it.first == state.activeTab }.coerceAtLeast(0),
            edgePadding = 12.dp
        ) {
            tabs.forEach { (tab, label, icon) ->
                Tab(
                    selected = state.activeTab == tab,
                    onClick = { onSelectTab(tab) },
                    modifier = Modifier.testTag("inspector_tab_${tab.name.lowercase()}"),
                    text = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(label)
                        }
                    }
                )
            }
        }

        when (state.activeTab) {
            InspectorTab.OVERVIEW -> InspectorOverviewTab(active, onPinEvidence)
            InspectorTab.STRUCTURE -> InspectorStructureTab(
                result = active,
                searchQuery = state.searchQuery,
                onSearchChange = onSearchChange,
                onDrillEntry = onDrillEntry,
                onJumpToHex = onJumpToHex
            )
            InspectorTab.DECODED -> InspectorDecodedTab(
                state = state,
                result = active,
                onSelectProcedure = onSelectProcedure,
                onJumpToHex = onJumpToHex,
                onPinEvidence = onPinEvidence
            )
            InspectorTab.SYMBOLS -> InspectorSymbolsTab(
                state = state,
                result = active,
                onSearchChange = onSearchChange,
                onToggleFilter = onToggleSymbolFilter,
                onToggleXrefsMode = onToggleXrefsMode,
                onOpenSymbolInDisasm = onOpenSymbolInDisasm,
                onFindXrefs = onFindXrefs,
                onPinEvidence = onPinEvidence
            )
            InspectorTab.STRINGS -> InspectorStringsTab(
                state = state,
                result = active,
                onSearchChange = onSearchChange,
                onToggleCategory = onToggleStringCategory,
                onJumpToHex = onJumpToHex,
                onFindXrefs = onFindXrefs,
                onPinEvidence = onPinEvidence
            )
            InspectorTab.HEX -> InspectorHexTab(
                state = state,
                result = active,
                onJumpOffset = onJumpHexOffset,
                onPrevPage = onPrevHexPage,
                onNextPage = onNextHexPage,
                onApplyPatch = onApplyHexPatch,
                onExportPatched = onExportPatched
            )
            InspectorTab.CONSOLE -> InspectorConsoleTab(
                state = state,
                onRunCommand = onRunToolCommand,
                onJumpToHex = onJumpToHex,
                onPinEvidence = onPinEvidence
            )
        }
    }
}
