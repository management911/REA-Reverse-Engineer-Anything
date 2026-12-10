package com.example.rea.engine

object AxmlParser {

    private const val RES_XML_TYPE = 0x0003
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103
    private const val UTF8_FLAG = 1 shl 8

    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val TYPE_REFERENCE = 0x01

    fun parse(bytes: ByteArray): DecodedManifestInfo {
        if (bytes.size < 16 || BinaryUtils.u16le(bytes, 0) != RES_XML_TYPE) {
            val fallbackText = String(bytes, Charsets.UTF_8)
            return DecodedManifestInfo(
                packageName = null,
                versionName = null,
                versionCode = null,
                minSdk = null,
                targetSdk = null,
                permissions = emptyList(),
                activities = emptyList(),
                services = emptyList(),
                receivers = emptyList(),
                providers = emptyList(),
                rawXml = if (fallbackText.trimStart().startsWith("<")) fallbackText else "Binary XML header not detected."
            )
        }

        var strings: List<String> = emptyList()
        var offset = BinaryUtils.u16le(bytes, 2)

        var packageName: String? = null
        var versionName: String? = null
        var versionCode: String? = null
        var minSdk: String? = null
        var targetSdk: String? = null
        val permissions = mutableListOf<String>()
        val activities = mutableListOf<String>()
        val services = mutableListOf<String>()
        val receivers = mutableListOf<String>()
        val providers = mutableListOf<String>()

        val xmlBuilder = StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
        var indent = 0
        var guard = 0

        while (offset + 8 <= bytes.size && guard < 20_000) {
            guard++
            val chunkType = BinaryUtils.u16le(bytes, offset)
            val headerSize = BinaryUtils.u16le(bytes, offset + 2)
            val chunkSize = BinaryUtils.u32le(bytes, offset + 4).toInt()
            if (chunkSize < 8 || offset + chunkSize > bytes.size) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    strings = parseStringPool(bytes, offset, chunkSize)
                }

                RES_XML_RESOURCE_MAP_TYPE -> {
                    // Resource ID table; parsed silently
                }

                RES_XML_START_ELEMENT_TYPE -> {
                    if (offset + headerSize + 20 <= bytes.size) {
                        val attrExt = offset + headerSize
                        val nameIdx = BinaryUtils.u32le(bytes, attrExt + 4).toInt()
                        val attrStart = BinaryUtils.u16le(bytes, attrExt + 8)
                        val attrSize = BinaryUtils.u16le(bytes, attrExt + 10).coerceAtLeast(20)
                        val attrCount = BinaryUtils.u16le(bytes, attrExt + 12)

                        val tagName = strings.getOrNull(nameIdx) ?: "tag_$nameIdx"
                        val attrs = mutableListOf<Pair<String, String>>()

                        val attrsBase = attrExt + attrStart
                        for (i in 0 until attrCount) {
                            val aOff = attrsBase + i * attrSize
                            if (aOff + 20 > offset + chunkSize) break
                            val attrNameIdx = BinaryUtils.u32le(bytes, aOff + 4).toInt()
                            val rawValueIdx = BinaryUtils.u32le(bytes, aOff + 8).toInt()
                            val dataType = BinaryUtils.u8(bytes, aOff + 15)
                            val dataVal = BinaryUtils.u32le(bytes, aOff + 16)

                            val attrName = strings.getOrNull(attrNameIdx) ?: "attr_$attrNameIdx"
                            val attrValue = formatAttributeValue(strings, rawValueIdx, dataType, dataVal)
                            attrs.add(attrName to attrValue)
                        }

                        when (tagName) {
                            "manifest" -> {
                                attrs.forEach { (k, v) ->
                                    when (k) {
                                        "package" -> packageName = v
                                        "versionName" -> versionName = v
                                        "versionCode" -> versionCode = v
                                    }
                                }
                            }
                            "uses-sdk" -> {
                                attrs.forEach { (k, v) ->
                                    when (k) {
                                        "minSdkVersion" -> minSdk = v
                                        "targetSdkVersion" -> targetSdk = v
                                    }
                                }
                            }
                            "uses-permission", "uses-permission-sdk-23" -> {
                                attrs.firstOrNull { it.first == "name" }?.second?.let { permissions.add(it) }
                            }
                            "activity", "activity-alias" -> {
                                attrs.firstOrNull { it.first == "name" }?.second?.let { activities.add(it) }
                            }
                            "service" -> {
                                attrs.firstOrNull { it.first == "name" }?.second?.let { services.add(it) }
                            }
                            "receiver" -> {
                                attrs.firstOrNull { it.first == "name" }?.second?.let { receivers.add(it) }
                            }
                            "provider" -> {
                                attrs.firstOrNull { it.first == "name" }?.second?.let { providers.add(it) }
                            }
                        }

                        val pad = "  ".repeat(indent.coerceIn(0, 12))
                        xmlBuilder.append("$pad<$tagName")
                        if (attrs.isNotEmpty()) {
                            attrs.forEach { (k, v) ->
                                xmlBuilder.append("\n$pad  android:$k=\"$v\"")
                            }
                        }
                        xmlBuilder.append(">\n")
                        indent++
                    }
                }

                RES_XML_END_ELEMENT_TYPE -> {
                    if (offset + headerSize + 8 <= bytes.size) {
                        val nameIdx = BinaryUtils.u32le(bytes, offset + headerSize + 4).toInt()
                        val tagName = strings.getOrNull(nameIdx) ?: "tag_$nameIdx"
                        indent = (indent - 1).coerceAtLeast(0)
                        val pad = "  ".repeat(indent.coerceIn(0, 12))
                        xmlBuilder.append("$pad</$tagName>\n")
                    }
                }
            }
            offset += chunkSize
        }

        return DecodedManifestInfo(
            packageName = packageName,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            permissions = permissions.distinct(),
            activities = activities.distinct(),
            services = services.distinct(),
            receivers = receivers.distinct(),
            providers = providers.distinct(),
            rawXml = xmlBuilder.toString().trim()
        )
    }

    private fun parseStringPool(bytes: ByteArray, chunkOffset: Int, chunkSize: Int): List<String> {
        if (chunkOffset + 28 > bytes.size) return emptyList()
        val stringCount = BinaryUtils.u32le(bytes, chunkOffset + 8).toInt().coerceIn(0, 50_000)
        val flags = BinaryUtils.u32le(bytes, chunkOffset + 16).toInt()
        val stringsStart = BinaryUtils.u32le(bytes, chunkOffset + 20).toInt()
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val offsetsBase = chunkOffset + 28
        val dataBase = chunkOffset + stringsStart
        val chunkEnd = chunkOffset + chunkSize

        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val offPos = offsetsBase + i * 4
            if (offPos + 4 > chunkEnd) break
            val relOff = BinaryUtils.u32le(bytes, offPos).toInt()
            val strPos = dataBase + relOff
            if (strPos < dataBase || strPos >= chunkEnd) {
                result.add("")
                continue
            }
            val parsed = if (isUtf8) readUtf8PoolString(bytes, strPos, chunkEnd) else readUtf16PoolString(bytes, strPos, chunkEnd)
            result.add(parsed)
        }
        return result
    }

    private fun readUtf8PoolString(bytes: ByteArray, pos: Int, limit: Int): String {
        var p = pos
        if (p >= limit) return ""
        // Skip char length (1 or 2 bytes)
        if ((bytes[p].toInt() and 0x80) != 0) p += 2 else p += 1
        if (p >= limit) return ""
        // Read byte length (1 or 2 bytes)
        val byteLen = if ((bytes[p].toInt() and 0x80) != 0) {
            if (p + 1 >= limit) return ""
            val v = ((bytes[p].toInt() and 0x7F) shl 8) or (bytes[p + 1].toInt() and 0xFF)
            p += 2
            v
        } else {
            val v = bytes[p].toInt() and 0x7F
            p += 1
            v
        }
        val safeLen = byteLen.coerceIn(0, (limit - p).coerceAtLeast(0))
        return String(bytes, p, safeLen, Charsets.UTF_8)
    }

    private fun readUtf16PoolString(bytes: ByteArray, pos: Int, limit: Int): String {
        var p = pos
        if (p + 2 > limit) return ""
        val first = BinaryUtils.u16le(bytes, p)
        p += 2
        val charLen = if ((first and 0x8000) != 0) {
            if (p + 2 > limit) return ""
            val low = BinaryUtils.u16le(bytes, p)
            p += 2
            ((first and 0x7FFF) shl 16) or low
        } else {
            first
        }
        val byteLen = (charLen * 2).coerceIn(0, (limit - p).coerceAtLeast(0))
        return String(bytes, p, byteLen, Charsets.UTF_16LE)
    }

    private fun formatAttributeValue(
        strings: List<String>,
        rawValueIdx: Int,
        dataType: Int,
        dataVal: Long
    ): String {
        if (rawValueIdx >= 0 && rawValueIdx < strings.size) {
            return strings[rawValueIdx]
        }
        return when (dataType) {
            TYPE_STRING -> strings.getOrNull(dataVal.toInt()) ?: "@str/$dataVal"
            TYPE_INT_DEC -> dataVal.toInt().toString()
            TYPE_INT_HEX -> "0x%08x".format(dataVal)
            TYPE_INT_BOOLEAN -> if (dataVal != 0L) "true" else "false"
            TYPE_REFERENCE -> "@0x%08x".format(dataVal)
            else -> "0x%x".format(dataVal)
        }
    }
}
