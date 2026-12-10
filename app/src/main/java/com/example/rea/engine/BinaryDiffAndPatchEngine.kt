package com.example.rea.engine

object BinaryDiffAndPatchEngine {

    fun diff(left: ReaAnalysisResult, right: ReaAnalysisResult): DiffReport {
        val leftSyms = left.symbols.map { it.name }.toSet()
        val rightSyms = right.symbols.map { it.name }.toSet()
        val addedSyms = (rightSyms - leftSyms).take(120)
        val removedSyms = (leftSyms - rightSyms).take(120)

        val leftStrs = left.strings.map { it.value }.toSet()
        val rightStrs = right.strings.map { it.value }.toSet()
        val addedStrs = (rightStrs - leftStrs).take(120)
        val removedStrs = (leftStrs - rightStrs).take(120)

        val minSize = minOf(left.rawBytes.size, right.rawBytes.size)
        val byteDiffs = mutableListOf<String>()
        var diffCount = 0
        for (i in 0 until minOf(minSize, 1_000_000)) {
            if (left.rawBytes[i] != right.rawBytes[i]) {
                diffCount++
                if (byteDiffs.size < 64) {
                    byteDiffs.add(
                        "${BinaryUtils.formatHexOffset(i.toLong())}: %02X -> %02X".format(
                            left.rawBytes[i].toInt() and 0xFF,
                            right.rawBytes[i].toInt() and 0xFF
                        )
                    )
                }
            }
        }

        val sizeDelta = right.sizeBytes - left.sizeBytes
        val entDelta = ((right.entropy - left.entropy) * 100.0).toInt() / 100.0
        val summary = buildString {
            appendLine("Diff: ${left.targetName} -> ${right.targetName}")
            appendLine("Size delta: ${if (sizeDelta >= 0) "+" else ""}$sizeDelta bytes | Entropy delta: $entDelta")
            appendLine("Symbols: +${addedSyms.size} / -${removedSyms.size} | Strings: +${addedStrs.size} / -${removedStrs.size}")
            appendLine("Changed bytes (first 1MB): $diffCount")
        }.trim()

        return DiffReport(
            leftName = left.targetName,
            rightName = right.targetName,
            sizeDeltaBytes = sizeDelta,
            entropyDelta = entDelta,
            addedSymbols = addedSyms,
            removedSymbols = removedSyms,
            addedStrings = addedStrs,
            removedStrings = removedStrs,
            changedByteOffsets = byteDiffs,
            summary = summary
        )
    }

    fun patchBytes(original: ByteArray, offset: Long, hexInput: String): Result<ByteArray> {
        val patch = BinaryUtils.parseHexStringOrNull(hexInput)
            ?: return Result.failure(IllegalArgumentException("Invalid hex bytes (e.g. 90 90 or C3)."))
        val start = offset.toInt()
        if (start < 0 || start + patch.size > original.size) {
            return Result.failure(IllegalArgumentException("Patch exceeds binary bounds (${original.size} bytes)."))
        }
        val copy = original.copyOf()
        System.arraycopy(patch, 0, copy, start, patch.size)
        return Result.success(copy)
    }
}
