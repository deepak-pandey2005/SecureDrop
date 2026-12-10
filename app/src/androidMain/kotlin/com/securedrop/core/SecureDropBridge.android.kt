package com.securedrop.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

actual object SecureDropBridge {
    actual suspend fun discoverLan(timeoutMs: Int): List<LanPeer> = withContext(Dispatchers.IO) {
        parseLanPeersJson(SecureDropJni.discoverLan(timeoutMs))
    }

    actual suspend fun sendFile(
        host: String,
        port: Int,
        pin: String,
        filePath: String,
        useTcp: Boolean,
        onProgress: ProgressListener?,
    ) = withContext(Dispatchers.IO) {
        SecureDropJni.sendFile(host, port, pin, filePath, useTcp, onProgress)
    }

    actual suspend fun receiveFile(
        port: Int,
        pin: String,
        outputDir: String,
        useTcp: Boolean,
        onProgress: ProgressListener?,
    ) = withContext(Dispatchers.IO) {
        SecureDropJni.receiveFile(port, pin, outputDir, useTcp, onProgress)
    }

    actual suspend fun wanSend(
        serverHost: String,
        serverPort: Int,
        myId: String,
        peerId: String,
        pin: String,
        filePath: String,
        onProgress: ProgressListener?,
    ) = withContext(Dispatchers.IO) {
        SecureDropJni.wanSend(serverHost, serverPort, myId, peerId, pin, filePath, onProgress)
    }

    actual suspend fun wanReceive(
        serverHost: String,
        serverPort: Int,
        myId: String,
        peerId: String,
        pin: String,
        outputDir: String,
        onProgress: ProgressListener?,
    ) = withContext(Dispatchers.IO) {
        SecureDropJni.wanReceive(serverHost, serverPort, myId, peerId, pin, outputDir, onProgress)
    }

    actual suspend fun stunProbe(serverHost: String, stunPort: Int): String =
        withContext(Dispatchers.IO) {
            SecureDropJni.stunProbe(serverHost, stunPort)
        }

    actual suspend fun dropUpload(
        serverHost: String,
        serverPort: Int,
        username: String,
        password: String,
        dropId: String,
        pin: String,
        filePath: String,
        ttlSeconds: Int,
        burnAfterDownload: Boolean,
    ) = withContext(Dispatchers.IO) {
        SecureDropJni.dropUpload(
            serverHost, serverPort, username, password, dropId, pin, filePath, ttlSeconds, burnAfterDownload
        )
    }

    actual suspend fun dropFetch(
        serverHost: String,
        serverPort: Int,
        dropId: String,
        pin: String,
        outputPath: String,
    ) = withContext(Dispatchers.IO) {
        SecureDropJni.dropFetch(serverHost, serverPort, dropId, pin, outputPath)
    }

    actual suspend fun historyQuery(
        serverHost: String,
        serverPort: Int,
        username: String,
        password: String,
    ): List<HistoryItem> = withContext(Dispatchers.IO) {
        parseHistoryJson(SecureDropJni.historyQuery(serverHost, serverPort, username, password))
    }
}
