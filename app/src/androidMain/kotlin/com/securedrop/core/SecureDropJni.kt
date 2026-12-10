package com.securedrop.core

internal object SecureDropJni {
    init {
        System.loadLibrary("securedrop_core")
    }

    external fun discoverLan(timeoutMs: Int): String
    external fun sendFile(
        host: String,
        port: Int,
        pin: String,
        filePath: String,
        useTcp: Boolean,
        callback: ProgressListener?,
    )
    external fun receiveFile(
        port: Int,
        pin: String,
        outputDir: String,
        useTcp: Boolean,
        callback: ProgressListener?,
    )
    external fun wanSend(
        serverHost: String,
        serverPort: Int,
        myId: String,
        peerId: String,
        pin: String,
        filePath: String,
        callback: ProgressListener?,
    )
    external fun wanReceive(
        serverHost: String,
        serverPort: Int,
        myId: String,
        peerId: String,
        pin: String,
        outputDir: String,
        callback: ProgressListener?,
    )
    external fun stunProbe(serverHost: String, stunPort: Int): String
    external fun dropUpload(
        serverHost: String,
        serverPort: Int,
        username: String,
        password: String,
        dropId: String,
        pin: String,
        filePath: String,
        ttlSeconds: Int,
        burnAfterDownload: Boolean,
    )
    external fun dropFetch(
        serverHost: String,
        serverPort: Int,
        dropId: String,
        pin: String,
        outputPath: String,
    )
    external fun historyQuery(
        serverHost: String,
        serverPort: Int,
        username: String,
        password: String,
    ): String
}
