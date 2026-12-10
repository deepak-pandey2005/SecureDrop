package com.securedrop.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.securedrop.core.HistoryItem
import com.securedrop.core.LanPeer
import com.securedrop.core.ProgressListener
import com.securedrop.core.SecureDropBridge
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecureDropApp() {
    val scope = rememberCoroutineScope()
    var selectedTab by remember { mutableStateOf(0) }
    var status by remember { mutableStateOf("Ready") }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf<Float?>(null) }

    var peers by remember { mutableStateOf<List<LanPeer>>(emptyList()) }
    var history by remember { mutableStateOf<List<HistoryItem>>(emptyList()) }

    // Direct P2P state
    var host by remember { mutableStateOf("127.0.0.1") }
    var port by remember { mutableStateOf("9500") }
    var pin by remember { mutableStateOf("123456") }
    var filePath by remember { mutableStateOf("./README.md") }
    var outDir by remember { mutableStateOf("./downloads") }
    var useTcp by remember { mutableStateOf(false) }

    // WAN & Drop state
    var srvHost by remember { mutableStateOf("127.0.0.1") }
    var srvPort by remember { mutableStateOf("9000") }
    var wanMyId by remember { mutableStateOf("alice") }
    var wanPeerId by remember { mutableStateOf("bob") }
    var wanPin by remember { mutableStateOf("123456") }

    var user by remember { mutableStateOf("alice") }
    var pass by remember { mutableStateOf("secret") }
    var dropId by remember { mutableStateOf("drop-001") }
    var dropPin by remember { mutableStateOf("123456") }
    var dropOut by remember { mutableStateOf("./fetched_drop.bin") }

    val progressListener = remember {
        ProgressListener { transferred, total ->
            progress = if (total > 0) transferred.toFloat() / total.toFloat() else null
            status = "Transferred $transferred / $total bytes"
        }
    }

    fun runTask(label: String, block: suspend () -> Unit) {
        scope.launch {
            busy = true
            progress = null
            status = "$label..."
            try {
                block()
            } catch (e: Throwable) {
                status = "Error: ${e.message ?: e::class.simpleName}"
            } finally {
                busy = false
                progress = null
            }
        }
    }

    MaterialTheme(colorScheme = darkColorScheme()) {
        Scaffold(
            topBar = {
                TopAppBar(title = { Text("SecureDrop — E2EE File Sharing") })
            },
            bottomBar = {
                Surface(tonalElevation = 3.dp, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Status: $status",
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            },
        ) { padding ->
            Column(modifier = Modifier.padding(padding).fillMaxSize()) {
                PrimaryScrollableTabRow(selectedTabIndex = selectedTab) {
                    Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Nearby LAN") })
                    Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Direct P2P") })
                    Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("WAN Relay") })
                    Tab(selected = selectedTab == 3, onClick = { selectedTab = 3 }, text = { Text("Burn Drop") })
                    Tab(selected = selectedTab == 4, onClick = { selectedTab = 4 }, text = { Text("History") })
                }

                if (busy) {
                    val p = progress
                    if (p != null) {
                        LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth())
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }

                when (selectedTab) {
                    0 -> Column(Modifier.padding(16.dp).fillMaxSize()) {
                        Button(
                            enabled = !busy,
                            onClick = {
                                runTask("Scanning LAN") {
                                    peers = SecureDropBridge.discoverLan(3000)
                                    status = "Found ${peers.size} peer(s)"
                                }
                            },
                        ) {
                            Icon(Icons.Default.Search, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Scan LAN Peers")
                        }
                        Spacer(Modifier.height(12.dp))
                        LazyColumn(Modifier.fillMaxSize()) {
                            items(peers) { peer ->
                                ListItem(
                                    headlineContent = { Text(peer.deviceName) },
                                    supportingContent = { Text("${peer.address}:${peer.port} (${peer.deviceId})") },
                                    trailingContent = {
                                        TextButton(onClick = {
                                            host = peer.address
                                            port = peer.port.toString()
                                            selectedTab = 1
                                        }) { Text("Select") }
                                    },
                                )
                            }
                        }
                    }

                    1 -> Column(
                        Modifier.padding(16.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(host, { host = it }, label = { Text("Peer Host") }, modifier = Modifier.weight(1f))
                            OutlinedTextField(port, { port = it }, label = { Text("Port") }, modifier = Modifier.width(110.dp))
                        }
                        OutlinedTextField(pin, { pin = it }, label = { Text("6-Digit PIN (E2EE)") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(filePath, { filePath = it }, label = { Text("File Path to Send") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(outDir, { outDir = it }, label = { Text("Receive Output Dir") }, modifier = Modifier.fillMaxWidth())
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Switch(checked = useTcp, onCheckedChange = { useTcp = it })
                            Spacer(Modifier.width(8.dp))
                            Text("Use TCP Fallback (instead of QUIC)")
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(enabled = !busy, onClick = {
                                runTask("Sending $filePath") {
                                    SecureDropBridge.sendFile(host, port.toInt(), pin, filePath, useTcp, progressListener)
                                    status = "File sent & SHA-256 verified!"
                                }
                            }) { Text("Send File") }
                            OutlinedButton(enabled = !busy, onClick = {
                                runTask("Listening on $port") {
                                    SecureDropBridge.receiveFile(port.toInt(), pin, outDir, useTcp, progressListener)
                                    status = "File received & SHA-256 verified!"
                                }
                            }) { Text("Listen & Receive") }
                        }
                    }

                    2 -> Column(
                        Modifier.padding(16.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(srvHost, { srvHost = it }, label = { Text("Server Host") }, modifier = Modifier.weight(1f))
                            OutlinedTextField(srvPort, { srvPort = it }, label = { Text("TCP Port") }, modifier = Modifier.width(110.dp))
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(wanMyId, { wanMyId = it }, label = { Text("My Label") }, modifier = Modifier.weight(1f))
                            OutlinedTextField(wanPeerId, { wanPeerId = it }, label = { Text("Peer Label") }, modifier = Modifier.weight(1f))
                        }
                        OutlinedTextField(wanPin, { wanPin = it }, label = { Text("E2EE PIN") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(filePath, { filePath = it }, label = { Text("File Path") }, modifier = Modifier.fillMaxWidth())
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(enabled = !busy, onClick = {
                                runTask("Sending via WAN Relay") {
                                    SecureDropBridge.wanSend(srvHost, srvPort.toInt(), wanMyId, wanPeerId, wanPin, filePath, progressListener)
                                    status = "WAN E2EE transfer complete!"
                                }
                            }) { Text("Send (WAN)") }
                            OutlinedButton(enabled = !busy, onClick = {
                                runTask("Waiting on WAN Relay") {
                                    SecureDropBridge.wanReceive(srvHost, srvPort.toInt(), wanMyId, wanPeerId, wanPin, outDir, progressListener)
                                    status = "WAN file received & verified!"
                                }
                            }) { Text("Receive (WAN)") }
                        }
                    }

                    3 -> Column(
                        Modifier.padding(16.dp).verticalScroll(rememberScrollState()),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(user, { user = it }, label = { Text("Username") }, modifier = Modifier.weight(1f))
                            OutlinedTextField(pass, { pass = it }, label = { Text("Password") }, modifier = Modifier.weight(1f))
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(dropId, { dropId = it }, label = { Text("Drop ID") }, modifier = Modifier.weight(1f))
                            OutlinedTextField(dropPin, { dropPin = it }, label = { Text("E2EE PIN") }, modifier = Modifier.weight(1f))
                        }
                        OutlinedTextField(filePath, { filePath = it }, label = { Text("File to Upload") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(dropOut, { dropOut = it }, label = { Text("Fetch Output Path") }, modifier = Modifier.fillMaxWidth())
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(enabled = !busy, onClick = {
                                runTask("Encrypting & uploading drop") {
                                    SecureDropBridge.dropUpload(srvHost, srvPort.toInt(), user, pass, dropId, dropPin, filePath)
                                    status = "Uploaded E2EE burn-after-download drop!"
                                }
                            }) { Text("Upload Drop") }
                            OutlinedButton(enabled = !busy, onClick = {
                                runTask("Fetching & decrypting drop") {
                                    SecureDropBridge.dropFetch(srvHost, srvPort.toInt(), dropId, dropPin, dropOut)
                                    status = "Drop fetched, decrypted & burned!"
                                }
                            }) { Text("Fetch Drop") }
                        }
                    }

                    4 -> Column(Modifier.padding(16.dp).fillMaxSize()) {
                        Button(enabled = !busy, onClick = {
                            runTask("Loading encrypted history") {
                                history = SecureDropBridge.historyQuery(srvHost, srvPort.toInt(), user, pass)
                                status = "Loaded ${history.size} history record(s)"
                            }
                        }) {
                            Icon(Icons.Default.Refresh, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Refresh History")
                        }
                        Spacer(Modifier.height(12.dp))
                        LazyColumn(Modifier.fillMaxSize()) {
                            items(history) { item ->
                                ListItem(
                                    headlineContent = { Text(item.metadata) },
                                    supportingContent = { Text("Status: ${item.status} • ts: ${item.createdAt}") },
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
