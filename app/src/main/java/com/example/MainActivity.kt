package com.example

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.MedicalServices
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.rea.ui.ReaViewModel
import com.example.rea.ui.screens.DoctorScreen
import com.example.rea.ui.screens.EvidenceScreen
import com.example.rea.ui.screens.InspectorScreen
import com.example.rea.ui.screens.WorkbenchScreen
import com.example.ui.theme.ReaInspectorTheme
import kotlinx.coroutines.launch

private const val ROUTE_WORKBENCH = "workbench"
private const val ROUTE_INSPECTOR = "inspector"
private const val ROUTE_EVIDENCE = "evidence"
private const val ROUTE_DOCTOR = "doctor"

private data class ReaNavDestination(
    val route: String,
    val labelRes: Int,
    val icon: ImageVector
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            ReaInspectorTheme {
                ReaInspectorApp()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReaInspectorApp(
    viewModel: ReaViewModel = viewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: ROUTE_WORKBENCH
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    val pinnedMessage = stringResource(R.string.pinned_snackbar)
    val copiedMessage = stringResource(R.string.copied_snackbar)

    val navigateToTab: (String) -> Unit = { route ->
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    val openDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.inspectUri(uri) {
                navigateToTab(ROUTE_INSPECTOR)
            }
        }
    }

    val createPatchedLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            viewModel.exportPatchedToUri(uri)
        }
    }

    LaunchedEffect(state.errorMessage) {
        val err = state.errorMessage
        if (err != null) {
            snackbarHostState.showSnackbar(err)
            viewModel.clearError()
        }
    }

    LaunchedEffect(state.statusMessage) {
        val msg = state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatus()
        }
    }

    BackHandler(enabled = currentRoute == ROUTE_INSPECTOR && state.parentStack.isNotEmpty()) {
        viewModel.popToParent()
    }

    val destinations = remember {
        listOf(
            ReaNavDestination(ROUTE_WORKBENCH, R.string.nav_workbench, Icons.Filled.Build),
            ReaNavDestination(ROUTE_INSPECTOR, R.string.nav_inspector, Icons.Filled.Search),
            ReaNavDestination(ROUTE_EVIDENCE, R.string.nav_evidence, Icons.Filled.Shield),
            ReaNavDestination(ROUTE_DOCTOR, R.string.nav_doctor, Icons.Filled.MedicalServices)
        )
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = {
                        Text(
                            text = stringResource(R.string.app_name),
                            fontWeight = FontWeight.Bold
                        )
                    },
                    colors = TopAppBarDefaults.topAppBarColors()
                )
            },
            bottomBar = {
                if (!useRail) {
                    NavigationBar(windowInsets = WindowInsets.navigationBars) {
                        destinations.forEach { dest ->
                            val label = stringResource(dest.labelRes)
                            NavigationBarItem(
                                selected = currentRoute == dest.route,
                                onClick = { navigateToTab(dest.route) },
                                icon = { Icon(dest.icon, contentDescription = label) },
                                label = { Text(label, maxLines = 1) },
                                modifier = Modifier.testTag("nav_${dest.route}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail(
                        modifier = Modifier
                            .fillMaxHeight()
                            .windowInsetsPadding(WindowInsets.navigationBars)
                    ) {
                        destinations.forEach { dest ->
                            val label = stringResource(dest.labelRes)
                            NavigationRailItem(
                                selected = currentRoute == dest.route,
                                onClick = { navigateToTab(dest.route) },
                                icon = { Icon(dest.icon, contentDescription = label) },
                                label = { Text(label, maxLines = 1) },
                                modifier = Modifier.testTag("rail_${dest.route}")
                            )
                        }
                    }
                }

                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.TopCenter
                ) {
                    NavHost(
                        navController = navController,
                        startDestination = ROUTE_WORKBENCH,
                        modifier = Modifier
                            .fillMaxSize()
                            .widthIn(max = 920.dp)
                    ) {
                        composable(ROUTE_WORKBENCH) {
                            WorkbenchScreen(
                                state = state,
                                onPickFile = { openDocumentLauncher.launch(arrayOf("*/*")) },
                                onInspectHostApk = {
                                    viewModel.inspectHostApk { navigateToTab(ROUTE_INSPECTOR) }
                                },
                                onAnalyzeRaw = { name, content ->
                                    viewModel.inspectRawInput(name, content) {
                                        navigateToTab(ROUTE_INSPECTOR)
                                    }
                                },
                                onInspectWebUrl = { url ->
                                    viewModel.inspectWebUrl(url) {
                                        navigateToTab(ROUTE_INSPECTOR)
                                    }
                                },
                                onRunDiff = { left, right -> viewModel.runDiff(left, right) },
                                onDismissDiff = { viewModel.dismissDiffReport() },
                                onReopenSession = { session ->
                                    viewModel.reopenSession(session) {
                                        navigateToTab(ROUTE_INSPECTOR)
                                    }
                                },
                                onDeleteSession = { viewModel.deleteSession(it) },
                                onClearHistory = { viewModel.clearHistory() }
                            )
                        }
                        composable(ROUTE_INSPECTOR) {
                            InspectorScreen(
                                state = state,
                                onGoToWorkbench = { navigateToTab(ROUTE_WORKBENCH) },
                                onPopParent = { viewModel.popToParent() },
                                onSelectTab = { viewModel.selectTab(it) },
                                onSelectProcedure = { viewModel.selectProcedure(it) },
                                onSearchChange = { viewModel.updateSearchQuery(it) },
                                onDrillEntry = { viewModel.drillIntoEntry(it) },
                                onToggleSymbolFilter = { viewModel.toggleSymbolFilter(it) },
                                onToggleXrefsMode = { viewModel.toggleXrefsMode(it) },
                                onToggleStringCategory = { viewModel.toggleStringCategoryFilter(it) },
                                onOpenSymbolInDisasm = { name, off -> viewModel.openSymbolInDisasm(name, off) },
                                onJumpToHex = { off -> viewModel.jumpToHexTab(off) },
                                onFindXrefs = { q -> viewModel.findXrefsFor(q) },
                                onJumpHexOffset = { viewModel.jumpHexOffset(it) },
                                onPrevHexPage = { viewModel.prevHexPage() },
                                onNextHexPage = { viewModel.nextHexPage() },
                                onApplyHexPatch = { viewModel.applyHexPatch(it) },
                                onExportPatched = {
                                    val name = state.activeResult?.targetName?.removePrefix("[Patched] ") ?: "patched.bin"
                                    createPatchedLauncher.launch("patched_$name")
                                },
                                onRunToolCommand = { viewModel.runToolCommand(it) },
                                onPinEvidence = { title, detail, prov ->
                                    viewModel.pinFinding(title, detail, prov)
                                    scope.launch { snackbarHostState.showSnackbar(pinnedMessage) }
                                }
                            )
                        }
                        composable(ROUTE_EVIDENCE) {
                            EvidenceScreen(
                                state = state,
                                onCopyMarkdown = {
                                    copyToClipboard(context, "REA Report", viewModel.buildMarkdownReport())
                                    scope.launch { snackbarHostState.showSnackbar(copiedMessage) }
                                },
                                onCopyJson = {
                                    copyToClipboard(context, "REA JSON", viewModel.buildJsonReport())
                                    scope.launch { snackbarHostState.showSnackbar(copiedMessage) }
                                },
                                onShareReport = {
                                    val report = viewModel.buildMarkdownReport()
                                    val intent = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_SUBJECT, "REA Inspection Report")
                                        putExtra(Intent.EXTRA_TEXT, report)
                                    }
                                    context.startActivity(Intent.createChooser(intent, "Share Report"))
                                },
                                onDeletePinned = { viewModel.deletePinnedFinding(it) }
                            )
                        }
                        composable(ROUTE_DOCTOR) {
                            DoctorScreen(state = state)
                        }
                    }
                }
            }
        }
    }
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
}
