package com.securedrop.core

fun interface ProgressListener {
    fun onProgress(bytesTransferred: Long, totalBytes: Long)
}

data class LanPeer(
    val deviceId: String,
    val deviceName: String,
    val address: String,
    val port: Int,
)

data class HistoryItem(
    val metadata: String,
    val status: String,
    val createdAt: Long,
)

expect object SecureDropBridge {
    suspend fun discoverLan(timeoutMs: Int = 3000): List<LanPeer>

    suspend fun sendFile(
        host: String,
        port: Int,
        pin: String,
        filePath: String,
        useTcp: Boolean,
        onProgress: ProgressListener? = null,
    )

    suspend fun receiveFile(
        port: Int,
        pin: String,
        outputDir: String,
        useTcp: Boolean,
        onProgress: ProgressListener? = null,
    )

    suspend fun wanSend(
        serverHost: String,
        serverPort: Int,
        myId: String,
        peerId: String,
        pin: String,
        filePath: String,
        onProgress: ProgressListener? = null,
    )

    suspend fun wanReceive(
        serverHost: String,
        serverPort: Int,
        myId: String,
        peerId: String,
        pin: String,
        outputDir: String,
        onProgress: ProgressListener? = null,
    )

    suspend fun stunProbe(serverHost: String, stunPort: Int): String

    suspend fun dropUpload(
        serverHost: String,
        serverPort: Int,
        username: String,
        password: String,
        dropId: String,
        pin: String,
        filePath: String,
        ttlSeconds: Int = 3600,
        burnAfterDownload: Boolean = true,
    )

    suspend fun dropFetch(
        serverHost: String,
        serverPort: Int,
        dropId: String,
        pin: String,
        outputPath: String,
    )

    suspend fun historyQuery(
        serverHost: String,
        serverPort: Int,
        username: String,
        password: String,
    ): List<HistoryItem>
}

internal fun parseLanPeersJson(json: String): List<LanPeer> {
    val items = Regex("""\{[^}]*\}""").findAll(json)
    return items.mapNotNull { m ->
        val obj = m.value
        val id = extractJsonStr(obj, "device_id") ?: return@mapNotNull null
        val name = extractJsonStr(obj, "device_name") ?: "Unknown"
        val addr = extractJsonStr(obj, "address") ?: return@mapNotNull null
        val port = extractJsonNum(obj, "port")?.toInt() ?: return@mapNotNull null
        LanPeer(id, name, addr, port)
    }.toList()
}

internal fun parseHistoryJson(json: String): List<HistoryItem> {
    val items = Regex("""\{[^}]*\}""").findAll(json)
    return items.mapNotNull { m ->
        val obj = m.value
        val meta = extractJsonStr(obj, "metadata") ?: ""
        val status = extractJsonStr(obj, "status") ?: "completed"
        val ts = extractJsonNum(obj, "created_at") ?: 0L
        HistoryItem(meta, status, ts)
    }.toList()
}

private fun extractJsonStr(obj: String, key: String): String? {
    val match = Regex(""""$key"\s*:\s*"((?:[^"\\]|\\.)*)"""").find(obj) ?: return null
    return match.groupValues[1].replace("\\\"", "\"").replace("\\\\", "\\")
}

private fun extractJsonNum(obj: String, key: String): Long? {
    val match = Regex(""""$key"\s*:\s*(\d+)""").find(obj) ?: return null
    return match.groupValues[1].toLongOrNull()
}
