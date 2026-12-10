package com.example.rea.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.rea.data.PinnedEvidenceEntity
import com.example.rea.data.ReaDatabase
import com.example.rea.data.ReaRepository
import com.example.rea.data.TargetSessionEntity
import com.example.rea.engine.BinaryDiffAndPatchEngine
import com.example.rea.engine.ContainerEntry
import com.example.rea.engine.DiffReport
import com.example.rea.engine.DisassembledProcedure
import com.example.rea.engine.DoctorReport
import com.example.rea.engine.HexLine
import com.example.rea.engine.JsHarInspectorProvider
import com.example.rea.engine.PeWasmAsarInspectorProvider
import com.example.rea.engine.ReaAnalysisResult
import com.example.rea.engine.ReaToolDispatcher
import com.example.rea.engine.ReverseEngineeringService
import com.example.rea.engine.StringCategory
import com.example.rea.engine.StringsAndHexAnalyzer
import com.example.rea.engine.SymbolKind
import com.example.rea.engine.TargetFormat
import com.example.rea.engine.ToolCommandResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class InspectorTab {
    OVERVIEW,
    STRUCTURE,
    DECODED,
    SYMBOLS,
    STRINGS,
    HEX,
    CONSOLE
}

data class ReaUiState(
    val isAnalyzing: Boolean = false,
    val activeResult: ReaAnalysisResult? = null,
    val parentStack: List<ReaAnalysisResult> = emptyList(),
    val recentSessions: List<TargetSessionEntity> = emptyList(),
    val pinnedEvidence: List<PinnedEvidenceEntity> = emptyList(),
    val activeTab: InspectorTab = InspectorTab.OVERVIEW,
    val selectedProcedureIndex: Int = 0,
    val searchQuery: String = "",
    val symbolKindFilter: SymbolKind? = null,
    val stringCategoryFilter: StringCategory? = null,
    val showXrefsOnly: Boolean = false,
    val hexOffset: Long = 0L,
    val hexLines: List<HexLine> = emptyList(),
    val toolHistory: List<ToolCommandResult> = emptyList(),
    val diffReport: DiffReport? = null,
    val doctorReport: DoctorReport = ReverseEngineeringService.buildDoctorReport(0),
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

class ReaViewModel(application: Application) : AndroidViewModel(application) {

    private val repository: ReaRepository by lazy {
        val db = ReaDatabase.getInstance(application)
        ReaRepository(application, db.reaDao())
    }

    private val _internalState = MutableStateFlow(ReaUiState())

    val uiState: StateFlow<ReaUiState> = combine(
        _internalState,
        repository.recentSessions,
        repository.pinnedEvidence
    ) { state, sessions, pinned ->
        state.copy(
            recentSessions = sessions,
            pinnedEvidence = pinned,
            doctorReport = ReverseEngineeringService.buildDoctorReport(sessions.size)
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = ReaUiState()
    )

    fun inspectUri(uri: Uri, onReady: () -> Unit) {
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            repository.inspectUri(uri)
                .onSuccess { result ->
                    applyNewResult(result, clearStack = true)
                    onReady()
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Failed to read file.")
                    }
                }
        }
    }

    fun inspectHostApk(onReady: () -> Unit) {
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            repository.inspectHostApk()
                .onSuccess { result ->
                    applyNewResult(result, clearStack = true)
                    onReady()
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Failed to inspect host APK.")
                    }
                }
        }
    }

    fun inspectRawInput(targetName: String, rawText: String, onReady: () -> Unit) {
        if (rawText.isBlank()) return
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            repository.inspectRawInput(targetName, rawText)
                .onSuccess { result ->
                    applyNewResult(result, clearStack = true)
                    onReady()
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Failed to analyze input.")
                    }
                }
        }
    }

    fun inspectWebUrl(url: String, onReady: () -> Unit) {
        if (url.isBlank()) return
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            repository.inspectWebUrl(url)
                .onSuccess { result ->
                    applyNewResult(result, clearStack = true)
                    onReady()
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Web fetch failed.")
                    }
                }
        }
    }

    fun reopenSession(session: TargetSessionEntity, onReady: () -> Unit) {
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            repository.reopenSession(session)
                .onSuccess { result ->
                    applyNewResult(result, clearStack = true)
                    onReady()
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Cached target unavailable.")
                    }
                }
        }
    }

    fun drillIntoEntry(entry: ContainerEntry) {
        val current = _internalState.value.activeResult ?: return
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            val extracted = when (current.format) {
                TargetFormat.ASAR -> PeWasmAsarInspectorProvider.extractAsarEntry(current.rawBytes, entry)
                TargetFormat.SOURCEMAP -> JsHarInspectorProvider.extractSourceMapEntry(current.rawBytes, entry.crc32.toInt())
                else -> ReverseEngineeringService.extractZipEntry(current.rawBytes, entry.path)
            }
            if (extracted == null) {
                _internalState.update {
                    it.copy(isAnalyzing = false, errorMessage = "Unable to extract entry: ${entry.path}")
                }
                return@launch
            }
            repository.inspectContainerEntry(current, entry.path, extracted)
                .onSuccess { childResult ->
                    val newStack = _internalState.value.parentStack + current
                    _internalState.update {
                        it.copy(
                            isAnalyzing = false,
                            activeResult = childResult,
                            parentStack = newStack,
                            activeTab = pickDefaultTab(childResult),
                            selectedProcedureIndex = 0,
                            searchQuery = "",
                            symbolKindFilter = null,
                            stringCategoryFilter = null,
                            showXrefsOnly = false,
                            hexOffset = 0L,
                            hexLines = StringsAndHexAnalyzer.readHexPage(childResult.rawBytes, 0L)
                        )
                    }
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Entry inspection failed.")
                    }
                }
        }
    }

    fun popToParent(): Boolean {
        val stack = _internalState.value.parentStack
        if (stack.isEmpty()) return false
        val parent = stack.last()
        _internalState.update {
            it.copy(
                activeResult = parent,
                parentStack = stack.dropLast(1),
                activeTab = InspectorTab.STRUCTURE,
                selectedProcedureIndex = 0,
                searchQuery = "",
                symbolKindFilter = null,
                stringCategoryFilter = null,
                showXrefsOnly = false,
                hexOffset = 0L,
                hexLines = StringsAndHexAnalyzer.readHexPage(parent.rawBytes, 0L)
            )
        }
        return true
    }

    private fun applyNewResult(result: ReaAnalysisResult, clearStack: Boolean) {
        _internalState.update {
            it.copy(
                isAnalyzing = false,
                activeResult = result,
                parentStack = if (clearStack) emptyList() else it.parentStack,
                activeTab = pickDefaultTab(result),
                selectedProcedureIndex = 0,
                searchQuery = "",
                symbolKindFilter = null,
                stringCategoryFilter = null,
                showXrefsOnly = false,
                hexOffset = 0L,
                hexLines = StringsAndHexAnalyzer.readHexPage(result.rawBytes, 0L),
                toolHistory = emptyList()
            )
        }
    }

    private fun pickDefaultTab(result: ReaAnalysisResult): InspectorTab {
        return when (result.format) {
            TargetFormat.AXML, TargetFormat.JAVASCRIPT, TargetFormat.ARSC, TargetFormat.CERT, TargetFormat.SQLITE -> InspectorTab.DECODED
            else -> InspectorTab.OVERVIEW
        }
    }

    fun selectTab(tab: InspectorTab) {
        _internalState.update { it.copy(activeTab = tab) }
    }

    fun selectProcedure(index: Int) {
        _internalState.update { it.copy(selectedProcedureIndex = index) }
    }

    fun openSymbolInDisasm(symbolName: String, fallbackOffset: Long) {
        val active = _internalState.value.activeResult ?: return
        val procIdx = active.procedures.indexOfFirst { it.name.contains(symbolName, ignoreCase = true) }
        if (procIdx >= 0) {
            _internalState.update {
                it.copy(activeTab = InspectorTab.DECODED, selectedProcedureIndex = procIdx)
            }
        } else {
            jumpToHexTab(fallbackOffset)
        }
    }

    fun jumpToHexTab(offset: Long) {
        val raw = _internalState.value.activeResult?.rawBytes ?: return
        val maxOff = (raw.size - 16).coerceAtLeast(0).toLong()
        val clamped = offset.coerceIn(0L, maxOff)
        _internalState.update {
            it.copy(
                activeTab = InspectorTab.HEX,
                hexOffset = clamped,
                hexLines = StringsAndHexAnalyzer.readHexPage(raw, clamped)
            )
        }
    }

    fun findXrefsFor(query: String) {
        _internalState.update {
            it.copy(
                activeTab = InspectorTab.SYMBOLS,
                showXrefsOnly = true,
                searchQuery = query
            )
        }
    }

    fun toggleXrefsMode(enabled: Boolean) {
        _internalState.update { it.copy(showXrefsOnly = enabled) }
    }

    fun updateSearchQuery(query: String) {
        _internalState.update { it.copy(searchQuery = query) }
    }

    fun toggleSymbolFilter(kind: SymbolKind?) {
        _internalState.update {
            it.copy(
                showXrefsOnly = false,
                symbolKindFilter = if (it.symbolKindFilter == kind) null else kind
            )
        }
    }

    fun toggleStringCategoryFilter(cat: StringCategory?) {
        _internalState.update {
            it.copy(stringCategoryFilter = if (it.stringCategoryFilter == cat) null else cat)
        }
    }

    fun jumpHexOffset(offset: Long) {
        val raw = _internalState.value.activeResult?.rawBytes ?: return
        val maxOff = (raw.size - 16).coerceAtLeast(0).toLong()
        val clamped = offset.coerceIn(0L, maxOff)
        _internalState.update {
            it.copy(
                hexOffset = clamped,
                hexLines = StringsAndHexAnalyzer.readHexPage(raw, clamped)
            )
        }
    }

    fun nextHexPage() {
        jumpHexOffset(_internalState.value.hexOffset + 512L)
    }

    fun prevHexPage() {
        jumpHexOffset((_internalState.value.hexOffset - 512L).coerceAtLeast(0L))
    }

    fun applyHexPatch(hexBytesInput: String) {
        val current = _internalState.value.activeResult ?: return
        val offset = _internalState.value.hexOffset
        viewModelScope.launch {
            val patched = BinaryDiffAndPatchEngine.patchBytes(current.rawBytes, offset, hexBytesInput)
            patched.onSuccess { newBytes ->
                repository.analyzePatchedBytes(current, newBytes)
                    .onSuccess { newRes ->
                        _internalState.update {
                            it.copy(
                                activeResult = newRes,
                                hexLines = StringsAndHexAnalyzer.readHexPage(newRes.rawBytes, offset),
                                statusMessage = "Patched bytes at ${com.example.rea.engine.BinaryUtils.formatHexOffset(offset)}"
                            )
                        }
                    }
            }.onFailure { err ->
                _internalState.update { it.copy(errorMessage = err.message ?: "Patch failed.") }
            }
        }
    }

    fun exportPatchedToUri(uri: Uri) {
        val active = _internalState.value.activeResult ?: return
        viewModelScope.launch {
            repository.exportBytesToUri(uri, active.rawBytes)
                .onSuccess {
                    _internalState.update { it.copy(statusMessage = "Exported ${active.targetName}") }
                }
                .onFailure { err ->
                    _internalState.update { it.copy(errorMessage = err.message ?: "Export failed.") }
                }
        }
    }

    fun runToolCommand(command: String) {
        val s = uiState.value
        val result = ReaToolDispatcher.execute(command, s.activeResult, s.doctorReport)
        _internalState.update {
            it.copy(toolHistory = (listOf(result) + it.toolHistory).take(25))
        }
    }

    fun runDiff(left: TargetSessionEntity, right: TargetSessionEntity) {
        viewModelScope.launch {
            _internalState.update { it.copy(isAnalyzing = true, errorMessage = null) }
            repository.diffSessions(left, right)
                .onSuccess { report ->
                    _internalState.update { it.copy(isAnalyzing = false, diffReport = report) }
                }
                .onFailure { err ->
                    _internalState.update {
                        it.copy(isAnalyzing = false, errorMessage = err.message ?: "Diff failed.")
                    }
                }
        }
    }

    fun dismissDiffReport() {
        _internalState.update { it.copy(diffReport = null) }
    }

    fun deleteSession(session: TargetSessionEntity) {
        viewModelScope.launch { repository.deleteSession(session) }
    }

    fun clearHistory() {
        viewModelScope.launch { repository.clearAllSessions() }
    }

    fun pinFinding(title: String, detail: String, provenance: String) {
        val active = _internalState.value.activeResult ?: return
        viewModelScope.launch {
            repository.pinFinding(
                sessionSha256 = active.sha256,
                targetName = active.targetName,
                title = title,
                detail = detail,
                provenance = provenance
            )
        }
    }

    fun deletePinnedFinding(id: String) {
        viewModelScope.launch { repository.deletePinnedFinding(id) }
    }

    fun buildMarkdownReport(): String {
        val s = uiState.value
        return repository.exportMarkdownReport(s.activeResult, s.pinnedEvidence)
    }

    fun buildJsonReport(): String {
        val s = uiState.value
        return repository.exportJsonReport(s.activeResult, s.pinnedEvidence)
    }

    fun clearError() {
        _internalState.update { it.copy(errorMessage = null) }
    }

    fun clearStatus() {
        _internalState.update { it.copy(statusMessage = null) }
    }
}
