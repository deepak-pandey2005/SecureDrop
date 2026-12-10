import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Dialogs
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 720
    height: 560
    visible: true
    title: "SecureDrop — E2EE File Sharing"

    Material.theme: Material.Dark
    Material.accent: Material.Teal

    FileDialog {
        id: filePicker
        property var targetField: null
        onAccepted: {
            if (targetField) {
                targetField.text = selectedFile.toString()
            }
        }
    }

    header: ColumnLayout {
        spacing: 0
        TabBar {
            id: tabBar
            Layout.fillWidth: true
            TabButton { text: "Nearby LAN" }
            TabButton { text: "Direct P2P" }
            TabButton { text: "WAN Relay" }
            TabButton { text: "Burn Drop" }
            TabButton { text: "History" }
        }
        ProgressBar {
            Layout.fillWidth: true
            visible: sd.busy
            indeterminate: sd.progress <= 0.0
            value: sd.progress
        }
    }

    footer: ToolBar {
        Label {
            anchors.fill: parent
            anchors.margins: 10
            text: "Status: " + sd.status
            font.family: "monospace"
            elide: Text.ElideRight
            verticalAlignment: Text.AlignVCenter
        }
    }

    StackLayout {
        anchors.fill: parent
        anchors.margins: 16
        currentIndex: tabBar.currentIndex

        // 0: Nearby LAN
        ColumnLayout {
            spacing: 12
            Button {
                text: "Scan LAN Peers"
                enabled: !sd.busy
                onClicked: sd.scanLan(3000)
            }
            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                model: sd.peers
                clip: true
                delegate: ItemDelegate {
                    width: ListView.view.width
                    text: modelData.deviceName + " (" + modelData.address + ":" + modelData.port + ")"
                    onClicked: {
                        hostField.text = modelData.address
                        portField.text = modelData.port.toString()
                        tabBar.currentIndex = 1
                    }
                }
            }
        }

        // 1: Direct P2P
        ScrollView {
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width
                spacing: 10
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: hostField; text: "127.0.0.1"; placeholderText: "Peer Host"; Layout.fillWidth: true }
                    TextField { id: portField; text: "9500"; placeholderText: "Port"; Layout.preferredWidth: 100 }
                }
                TextField { id: pinField; text: "123456"; placeholderText: "6-Digit Pairing PIN"; Layout.fillWidth: true }
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: fileField; text: "./README.md"; placeholderText: "File Path to Send"; Layout.fillWidth: true }
                    Button {
                        text: "Browse"
                        onClicked: {
                            filePicker.targetField = fileField
                            filePicker.open()
                        }
                    }
                }
                TextField { id: outDirField; text: "./downloads"; placeholderText: "Receive Output Dir"; Layout.fillWidth: true }
                Switch { id: tcpSwitch; text: "Use TCP Fallback (instead of QUIC)" }
                RowLayout {
                    spacing: 12
                    Button {
                        text: "Send File"
                        highlighted: true
                        enabled: !sd.busy
                        onClicked: sd.sendFile(hostField.text, parseInt(portField.text), pinField.text, fileField.text, tcpSwitch.checked)
                    }
                    Button {
                        text: "Listen & Receive"
                        enabled: !sd.busy
                        onClicked: sd.receiveFile(parseInt(portField.text), pinField.text, outDirField.text, tcpSwitch.checked)
                    }
                }
            }
        }

        // 2: WAN Relay
        ScrollView {
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width
                spacing: 10
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: srvHostField; text: "127.0.0.1"; placeholderText: "Server Host"; Layout.fillWidth: true }
                    TextField { id: srvPortField; text: "9000"; placeholderText: "TCP Port"; Layout.preferredWidth: 100 }
                }
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: wanMyField; text: "alice"; placeholderText: "My Device Label"; Layout.fillWidth: true }
                    TextField { id: wanPeerField; text: "bob"; placeholderText: "Peer Device Label"; Layout.fillWidth: true }
                }
                TextField { id: wanPinField; text: "123456"; placeholderText: "E2EE PIN"; Layout.fillWidth: true }
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: wanFileField; text: "./README.md"; placeholderText: "File Path"; Layout.fillWidth: true }
                    Button {
                        text: "Browse"
                        onClicked: {
                            filePicker.targetField = wanFileField
                            filePicker.open()
                        }
                    }
                }
                RowLayout {
                    spacing: 12
                    Button {
                        text: "Send (WAN)"
                        highlighted: true
                        enabled: !sd.busy
                        onClicked: sd.wanSend(srvHostField.text, parseInt(srvPortField.text), wanMyField.text, wanPeerField.text, wanPinField.text, wanFileField.text)
                    }
                    Button {
                        text: "Receive (WAN)"
                        enabled: !sd.busy
                        onClicked: sd.wanReceive(srvHostField.text, parseInt(srvPortField.text), wanMyField.text, wanPeerField.text, wanPinField.text, outDirField.text)
                    }
                }
            }
        }

        // 3: Burn Drop
        ScrollView {
            contentWidth: availableWidth
            ColumnLayout {
                width: parent.width
                spacing: 10
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: userField; text: "alice"; placeholderText: "Username"; Layout.fillWidth: true }
                    TextField { id: passField; text: "secret"; placeholderText: "Password"; echoMode: TextInput.Password; Layout.fillWidth: true }
                }
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: dropIdField; text: "drop-001"; placeholderText: "Drop ID"; Layout.fillWidth: true }
                    TextField { id: dropPinField; text: "123456"; placeholderText: "E2EE PIN"; Layout.fillWidth: true }
                }
                RowLayout {
                    Layout.fillWidth: true
                    TextField { id: dropFileField; text: "./README.md"; placeholderText: "File to Upload"; Layout.fillWidth: true }
                    Button {
                        text: "Browse"
                        onClicked: {
                            filePicker.targetField = dropFileField
                            filePicker.open()
                        }
                    }
                }
                TextField { id: dropOutField; text: "./fetched_drop.bin"; placeholderText: "Fetch Output Path"; Layout.fillWidth: true }
                RowLayout {
                    spacing: 12
                    Button {
                        text: "Upload Drop"
                        highlighted: true
                        enabled: !sd.busy
                        onClicked: sd.uploadDrop(srvHostField.text, parseInt(srvPortField.text), userField.text, passField.text, dropIdField.text, dropPinField.text, dropFileField.text)
                    }
                    Button {
                        text: "Fetch Drop"
                        enabled: !sd.busy
                        onClicked: sd.fetchDrop(srvHostField.text, parseInt(srvPortField.text), dropIdField.text, dropPinField.text, dropOutField.text)
                    }
                }
            }
        }

        // 4: History
        ColumnLayout {
            spacing: 12
            Button {
                text: "Refresh History"
                enabled: !sd.busy
                onClicked: sd.refreshHistory(srvHostField.text, parseInt(srvPortField.text), userField.text, passField.text)
            }
            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                model: sd.history
                clip: true
                delegate: ItemDelegate {
                    width: ListView.view.width
                    text: modelData.metadata + " [" + modelData.status + "]"
                }
            }
        }
    }
}
