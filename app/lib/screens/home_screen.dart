import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';

import '../ffi/securedrop_ffi.dart';

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});

  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> with SingleTickerProviderStateMixin {
  late final TabController _tabs;
  String _status = 'Ready';
  bool _busy = false;
  double? _progress;
  List<LanPeer> _peers = [];
  List<HistoryItem> _history = [];

  // Direct P2P controllers
  final _hostCtrl = TextEditingController(text: '127.0.0.1');
  final _portCtrl = TextEditingController(text: '9500');
  final _pinCtrl = TextEditingController(text: '123456');
  final _outDirCtrl = TextEditingController(text: './downloads');
  bool _useTcp = false;

  // WAN Relay + Offline Drop + History controllers
  final _srvHostCtrl = TextEditingController(text: '127.0.0.1');
  final _srvPortCtrl = TextEditingController(text: '9000');
  final _wanMyIdCtrl = TextEditingController(text: 'alice');
  final _wanPeerIdCtrl = TextEditingController(text: 'bob');
  final _wanPinCtrl = TextEditingController(text: '123456');

  final _userCtrl = TextEditingController(text: 'alice');
  final _passCtrl = TextEditingController(text: 'secret');
  final _dropIdCtrl = TextEditingController(text: 'drop-001');
  final _dropPinCtrl = TextEditingController(text: '123456');
  final _dropOutCtrl = TextEditingController(text: './fetched_drop.bin');

  @override
  void initState() {
    super.initState();
    _tabs = TabController(length: 5, vsync: this);
  }

  @override
  void dispose() {
    _tabs.dispose();
    _hostCtrl.dispose();
    _portCtrl.dispose();
    _pinCtrl.dispose();
    _outDirCtrl.dispose();
    _srvHostCtrl.dispose();
    _srvPortCtrl.dispose();
    _wanMyIdCtrl.dispose();
    _wanPeerIdCtrl.dispose();
    _wanPinCtrl.dispose();
    _userCtrl.dispose();
    _passCtrl.dispose();
    _dropIdCtrl.dispose();
    _dropPinCtrl.dispose();
    _dropOutCtrl.dispose();
    super.dispose();
  }

  void _onProgress(int transferred, int total) {
    if (!mounted) return;
    setState(() {
      _progress = total > 0 ? transferred / total : null;
      _status = 'Transferred $transferred / $total bytes';
    });
  }

  Future<void> _runTask(String label, Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _progress = null;
      _status = '$label...';
    });
    try {
      await action();
    } catch (e) {
      if (mounted) {
        setState(() => _status = 'Error: $e');
      }
    } finally {
      if (mounted) {
        setState(() {
          _busy = false;
          _progress = null;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('SecureDrop — E2EE File Sharing'),
        bottom: TabBar(
          controller: _tabs,
          isScrollable: true,
          tabs: const [
            Tab(icon: Icon(Icons.radar), text: 'Nearby LAN'),
            Tab(icon: Icon(Icons.swap_horiz), text: 'Direct P2P'),
            Tab(icon: Icon(Icons.public), text: 'WAN Relay'),
            Tab(icon: Icon(Icons.local_fire_department), text: 'Burn Drop'),
            Tab(icon: Icon(Icons.history), text: 'History'),
          ],
        ),
      ),
      body: Column(
        children: [
          if (_busy) LinearProgressIndicator(value: _progress),
          Expanded(
            child: TabBarView(
              controller: _tabs,
              children: [
                _buildNearbyTab(),
                _buildDirectTab(),
                _buildWanRelayTab(),
                _buildDropTab(),
                _buildHistoryTab(),
              ],
            ),
          ),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.all(12),
            color: Theme.of(context).colorScheme.surfaceContainerHighest,
            child: Text('Status: $_status', style: const TextStyle(fontFamily: 'monospace')),
          ),
        ],
      ),
    );
  }

  Widget _buildNearbyTab() {
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ElevatedButton.icon(
            onPressed: _busy
                ? null
                : () => _runTask('Scanning LAN via UDP multicast', () async {
                      final found = await SecureDropCore.discoverLan();
                      setState(() {
                        _peers = found;
                        _status = 'Found ${found.length} peer(s)';
                      });
                    }),
            icon: const Icon(Icons.search),
            label: const Text('Scan LAN Peers'),
          ),
          const SizedBox(height: 16),
          Expanded(
            child: _peers.isEmpty
                ? const Center(child: Text('No LAN peers discovered yet.'))
                : ListView.builder(
                    itemCount: _peers.length,
                    itemBuilder: (_, i) {
                      final p = _peers[i];
                      return ListTile(
                        leading: const Icon(Icons.devices),
                        title: Text(p.deviceName),
                        subtitle: Text('${p.address}:${p.port} (${p.deviceId})'),
                        trailing: TextButton(
                          onPressed: () {
                            _hostCtrl.text = p.address;
                            _portCtrl.text = p.port.toString();
                            _tabs.animateTo(1);
                          },
                          child: const Text('Select'),
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }

  Widget _buildDirectTab() {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _hostCtrl,
                  decoration: const InputDecoration(labelText: 'Peer Host / IP'),
                ),
              ),
              const SizedBox(width: 12),
              SizedBox(
                width: 110,
                child: TextField(
                  controller: _portCtrl,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: 'Port'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _pinCtrl,
            decoration: const InputDecoration(labelText: '6-Digit Pairing PIN (E2EE)'),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _outDirCtrl,
            decoration: const InputDecoration(labelText: 'Receive Output Directory'),
          ),
          SwitchListTile(
            title: const Text('Use TCP Fallback (instead of QUIC)'),
            value: _useTcp,
            onChanged: (v) => setState(() => _useTcp = v),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 12,
            children: [
              FilledButton.icon(
                onPressed: _busy
                    ? null
                    : () async {
                        final res = await FilePicker.platform.pickFiles();
                        if (res == null || res.files.single.path == null) return;
                        final path = res.files.single.path!;
                        await _runTask('Sending $path', () async {
                          await SecureDropCore.sendFile(
                            host: _hostCtrl.text.trim(),
                            port: int.parse(_portCtrl.text.trim()),
                            pin: _pinCtrl.text.trim(),
                            filePath: path,
                            useTcp: _useTcp,
                            onProgress: _onProgress,
                          );
                          setState(() => _status = 'File sent & SHA-256 verified!');
                        });
                      },
                icon: const Icon(Icons.upload_file),
                label: const Text('Pick & Send File'),
              ),
              OutlinedButton.icon(
                onPressed: _busy
                    ? null
                    : () => _runTask('Listening for incoming transfer', () async {
                          await SecureDropCore.receiveFile(
                            port: int.parse(_portCtrl.text.trim()),
                            pin: _pinCtrl.text.trim(),
                            outputDir: _outDirCtrl.text.trim(),
                            useTcp: _useTcp,
                            onProgress: _onProgress,
                          );
                          setState(() => _status = 'File received & SHA-256 verified!');
                        }),
                icon: const Icon(Icons.download),
                label: const Text('Listen & Receive'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildWanRelayTab() {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _srvHostCtrl,
                  decoration: const InputDecoration(labelText: 'Server Host'),
                ),
              ),
              const SizedBox(width: 12),
              SizedBox(
                width: 110,
                child: TextField(
                  controller: _srvPortCtrl,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(labelText: 'TCP Port'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _wanMyIdCtrl,
                  decoration: const InputDecoration(labelText: 'My Device Label'),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: TextField(
                  controller: _wanPeerIdCtrl,
                  decoration: const InputDecoration(labelText: 'Peer Device Label'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _wanPinCtrl,
            decoration: const InputDecoration(labelText: 'E2EE Pairing PIN'),
          ),
          const SizedBox(height: 16),
          Wrap(
            spacing: 12,
            children: [
              FilledButton.icon(
                onPressed: _busy
                    ? null
                    : () async {
                        final res = await FilePicker.platform.pickFiles();
                        if (res == null || res.files.single.path == null) return;
                        final path = res.files.single.path!;
                        await _runTask('Sending via WAN Relay', () async {
                          await SecureDropCore.wanSend(
                            serverHost: _srvHostCtrl.text.trim(),
                            serverPort: int.parse(_srvPortCtrl.text.trim()),
                            myIdLabel: _wanMyIdCtrl.text.trim(),
                            peerIdLabel: _wanPeerIdCtrl.text.trim(),
                            pin: _wanPinCtrl.text.trim(),
                            filePath: path,
                            onProgress: _onProgress,
                          );
                          setState(() => _status = 'WAN E2EE transfer complete!');
                        });
                      },
                icon: const Icon(Icons.send),
                label: const Text('Pick & Send (WAN)'),
              ),
              OutlinedButton.icon(
                onPressed: _busy
                    ? null
                    : () => _runTask('Waiting on WAN Relay', () async {
                          await SecureDropCore.wanReceive(
                            serverHost: _srvHostCtrl.text.trim(),
                            serverPort: int.parse(_srvPortCtrl.text.trim()),
                            myIdLabel: _wanMyIdCtrl.text.trim(),
                            peerIdLabel: _wanPeerIdCtrl.text.trim(),
                            pin: _wanPinCtrl.text.trim(),
                            outputDir: _outDirCtrl.text.trim(),
                            onProgress: _onProgress,
                          );
                          setState(() => _status = 'WAN file received & verified!');
                        }),
                icon: const Icon(Icons.download_for_offline),
                label: const Text('Wait & Receive (WAN)'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildDropTab() {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _userCtrl,
                  decoration: const InputDecoration(labelText: 'Username'),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: TextField(
                  controller: _passCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(labelText: 'Password'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _dropIdCtrl,
                  decoration: const InputDecoration(labelText: 'Drop ID'),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: TextField(
                  controller: _dropPinCtrl,
                  decoration: const InputDecoration(labelText: 'E2EE Decryption PIN'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _dropOutCtrl,
            decoration: const InputDecoration(labelText: 'Fetch Output File Path'),
          ),
          const SizedBox(height: 16),
          Wrap(
            spacing: 12,
            children: [
              FilledButton.icon(
                onPressed: _busy
                    ? null
                    : () async {
                        final res = await FilePicker.platform.pickFiles();
                        if (res == null || res.files.single.path == null) return;
                        final path = res.files.single.path!;
                        await _runTask('Encrypting & uploading drop', () async {
                          await SecureDropCore.uploadDrop(
                            serverHost: _srvHostCtrl.text.trim(),
                            serverPort: int.parse(_srvPortCtrl.text.trim()),
                            username: _userCtrl.text.trim(),
                            password: _passCtrl.text,
                            dropId: _dropIdCtrl.text.trim(),
                            pin: _dropPinCtrl.text.trim(),
                            filePath: path,
                          );
                          setState(() => _status = 'Uploaded E2EE burn-after-download drop!');
                        });
                      },
                icon: const Icon(Icons.cloud_upload),
                label: const Text('Encrypt & Upload Drop'),
              ),
              OutlinedButton.icon(
                onPressed: _busy
                    ? null
                    : () => _runTask('Fetching & decrypting drop', () async {
                          await SecureDropCore.fetchDrop(
                            serverHost: _srvHostCtrl.text.trim(),
                            serverPort: int.parse(_srvPortCtrl.text.trim()),
                            dropId: _dropIdCtrl.text.trim(),
                            pin: _dropPinCtrl.text.trim(),
                            outputPath: _dropOutCtrl.text.trim(),
                          );
                          setState(() => _status = 'Drop fetched, decrypted & burned on server!');
                        }),
                icon: const Icon(Icons.cloud_download),
                label: const Text('Fetch & Decrypt Drop'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildHistoryTab() {
    return Padding(
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ElevatedButton.icon(
            onPressed: _busy
                ? null
                : () => _runTask('Fetching encrypted transfer history', () async {
                      final items = await SecureDropCore.queryHistory(
                        serverHost: _srvHostCtrl.text.trim(),
                        serverPort: int.parse(_srvPortCtrl.text.trim()),
                        username: _userCtrl.text.trim(),
                        password: _passCtrl.text,
                      );
                      setState(() {
                        _history = items;
                        _status = 'Loaded ${items.length} history record(s)';
                      });
                    }),
            icon: const Icon(Icons.refresh),
            label: const Text('Refresh History'),
          ),
          const SizedBox(height: 16),
          Expanded(
            child: _history.isEmpty
                ? const Center(child: Text('No transfer history loaded.'))
                : ListView.builder(
                    itemCount: _history.length,
                    itemBuilder: (_, i) {
                      final item = _history[i];
                      return ListTile(
                        leading: const Icon(Icons.verified_user),
                        title: Text(item.metadata),
                        subtitle: Text('Status: ${item.status} • ts: ${item.createdAt}'),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }
}
