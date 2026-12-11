#include "controller.hpp"

#include "securedrop/client.hpp"
#include "securedrop/crypto.hpp"
#include "securedrop/discovery.hpp"
#include "securedrop/transfer.hpp"
#include "securedrop/transport.hpp"

#include <QMetaObject>
#include <QUrl>
#include <QVariantMap>

#include <algorithm>
#include <filesystem>

namespace {

securedrop::proto::TransferId label_to_id(const std::string& label) {
    securedrop::crypto::Sha256Hasher h;
    h.update(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(label.data()),
        label.size()));
    const auto d = h.finalize();
    securedrop::proto::TransferId id{};
    std::copy_n(d.begin(), id.size(), id.begin());
    return id;
}

std::string normalize_path(const QString& raw) {
    const QUrl url(raw);
    if (url.isLocalFile()) {
        return url.toLocalFile().toStdString();
    }
    return raw.toStdString();
}

} // namespace

SecureDropController::SecureDropController(QObject* parent) : QObject(parent) {}

SecureDropController::~SecureDropController() {
    if (worker_.joinable()) {
        worker_.join();
    }
}

void SecureDropController::setBusy(bool b) {
    if (busy_ != b) {
        busy_ = b;
        emit busyChanged();
    }
}

void SecureDropController::setProgress(double p) {
    progress_ = p;
    emit progressChanged();
}

void SecureDropController::setStatus(const QString& s) {
    if (status_ != s) {
        status_ = s;
        emit statusChanged();
    }
}

void SecureDropController::runAsync(const QString& label, std::function<void()> task) {
    if (busy_) {
        return;
    }
    if (worker_.joinable()) {
        worker_.join();
    }
    setBusy(true);
    setProgress(0.0);
    setStatus(label + QStringLiteral("..."));

    worker_ = std::jthread([this, task = std::move(task)]() {
        try {
            task();
        } catch (const std::exception& ex) {
            const QString msg = QStringLiteral("Error: ") + QString::fromUtf8(ex.what());
            QMetaObject::invokeMethod(this, [this, msg]() { setStatus(msg); }, Qt::QueuedConnection);
        }
        QMetaObject::invokeMethod(
            this,
            [this]() {
                setBusy(false);
                setProgress(0.0);
            },
            Qt::QueuedConnection);
    });
}

void SecureDropController::scanLan(int timeoutMs) {
    runAsync(QStringLiteral("Scanning LAN via UDP multicast"), [this, timeoutMs]() {
        securedrop::discovery::LanDiscovery disc;
        const auto found = disc.browse(static_cast<std::uint32_t>(timeoutMs));
        QVariantList list;
        for (const auto& p : found) {
            QVariantMap m;
            m.insert(QStringLiteral("deviceId"), QString::fromStdString(p.device_id));
            m.insert(QStringLiteral("deviceName"), QString::fromStdString(p.device_name));
            m.insert(QStringLiteral("address"), QString::fromStdString(p.address));
            m.insert(QStringLiteral("port"), static_cast<int>(p.port));
            list.push_back(m);
        }
        QMetaObject::invokeMethod(
            this,
            [this, list]() {
                peers_ = list;
                emit peersChanged();
                setStatus(QStringLiteral("Found %1 peer(s)").arg(peers_.size()));
            },
            Qt::QueuedConnection);
    });
}

void SecureDropController::sendFile(
    const QString& host,
    int port,
    const QString& pin,
    const QString& filePath,
    bool useTcp) {
    const auto h = host.trimmed().toStdString();
    const auto p = pin.trimmed().toStdString();
    const auto f = normalize_path(filePath);

    runAsync(QStringLiteral("Sending file"), [this, h, port, p, f, useTcp]() {
        const auto kind = useTcp ? securedrop::transport::TransportKind::Tcp
                                 : securedrop::transport::TransportKind::Quic;
        auto stream = securedrop::transport::connect_peer(h, static_cast<std::uint16_t>(port), kind);
        securedrop::transfer::send_file(
            *stream,
            securedrop::crypto::random_id(),
            "securedrop-qt",
            p,
            f,
            [this](const securedrop::transfer::TransferProgress& tp) {
                const double ratio = tp.total_bytes > 0
                                         ? static_cast<double>(tp.bytes_transferred) /
                                               static_cast<double>(tp.total_bytes)
                                         : 0.0;
                const auto msg = QStringLiteral("Sent %1 / %2 bytes")
                                     .arg(tp.bytes_transferred)
                                     .arg(tp.total_bytes);
                QMetaObject::invokeMethod(
                    this,
                    [this, ratio, msg]() {
                        setProgress(ratio);
                        setStatus(msg);
                    },
                    Qt::QueuedConnection);
            });
        QMetaObject::invokeMethod(
            this,
            [this]() { setStatus(QStringLiteral("File sent & SHA-256 verified!")); },
            Qt::QueuedConnection);
    });
}

void SecureDropController::receiveFile(
    int port,
    const QString& pin,
    const QString& outputDir,
    bool useTcp) {
    const auto p = pin.trimmed().toStdString();
    const auto out = normalize_path(outputDir);

    runAsync(QStringLiteral("Listening for incoming transfer"), [this, port, p, out, useTcp]() {
        const auto kind = useTcp ? securedrop::transport::TransportKind::Tcp
                                 : securedrop::transport::TransportKind::Quic;
        auto stream = securedrop::transport::listen_and_accept(static_cast<std::uint16_t>(port), kind);
        const auto saved = securedrop::transfer::receive_file(
            *stream,
            securedrop::crypto::random_id(),
            "securedrop-qt",
            p,
            out,
            [this](const securedrop::transfer::TransferProgress& tp) {
                const double ratio = tp.total_bytes > 0
                                         ? static_cast<double>(tp.bytes_transferred) /
                                               static_cast<double>(tp.total_bytes)
                                         : 0.0;
                const auto msg = QStringLiteral("Received %1 / %2 bytes")
                                     .arg(tp.bytes_transferred)
                                     .arg(tp.total_bytes);
                QMetaObject::invokeMethod(
                    this,
                    [this, ratio, msg]() {
                        setProgress(ratio);
                        setStatus(msg);
                    },
                    Qt::QueuedConnection);
            });
        const QString savedStr = QString::fromStdString(saved.string());
        QMetaObject::invokeMethod(
            this,
            [this, savedStr]() { setStatus(QStringLiteral("Saved verified file: ") + savedStr); },
            Qt::QueuedConnection);
    });
}

void SecureDropController::wanSend(
    const QString& serverHost,
    int serverPort,
    const QString& myLabel,
    const QString& peerLabel,
    const QString& pin,
    const QString& filePath) {
    const auto sh = serverHost.trimmed().toStdString();
    const auto my_id = label_to_id(myLabel.trimmed().toStdString());
    const auto peer_id = label_to_id(peerLabel.trimmed().toStdString());
    const auto p = pin.trimmed().toStdString();
    const auto f = normalize_path(filePath);

    runAsync(QStringLiteral("Connecting via Smart WAN (STUN + Hole Punch)"), [this, sh, serverPort, my_id, peer_id, p, f]() {
        auto wan = securedrop::client::connect_wan_peer(
            sh,
            static_cast<std::uint16_t>(serverPort),
            static_cast<std::uint16_t>(serverPort + 1),
            my_id,
            peer_id,
            "securedrop-qt");
        const QString mode = wan.is_direct_p2p
                                 ? QStringLiteral("Direct QUIC P2P")
                                 : QStringLiteral("E2EE Relay Fallback");
        QMetaObject::invokeMethod(
            this, [this, mode]() { setStatus(QStringLiteral("Connected via ") + mode); }, Qt::QueuedConnection);

        securedrop::transfer::send_file(
            *wan.stream,
            my_id,
            "securedrop-qt",
            p,
            f,
            [this](const securedrop::transfer::TransferProgress& tp) {
                const double ratio = tp.total_bytes > 0
                                         ? static_cast<double>(tp.bytes_transferred) /
                                               static_cast<double>(tp.total_bytes)
                                         : 0.0;
                QMetaObject::invokeMethod(
                    this, [this, ratio]() { setProgress(ratio); }, Qt::QueuedConnection);
            });
        QMetaObject::invokeMethod(
            this,
            [this, mode]() { setStatus(QStringLiteral("WAN E2EE complete (") + mode + QStringLiteral(")!")); },
            Qt::QueuedConnection);
    });
}

void SecureDropController::wanReceive(
    const QString& serverHost,
    int serverPort,
    const QString& myLabel,
    const QString& peerLabel,
    const QString& pin,
    const QString& outputDir) {
    const auto sh = serverHost.trimmed().toStdString();
    const auto my_id = label_to_id(myLabel.trimmed().toStdString());
    const auto peer_id = label_to_id(peerLabel.trimmed().toStdString());
    const auto p = pin.trimmed().toStdString();
    const auto out = normalize_path(outputDir);

    runAsync(QStringLiteral("Waiting on Smart WAN (STUN + Hole Punch)"), [this, sh, serverPort, my_id, peer_id, p, out]() {
        auto wan = securedrop::client::listen_wan_peer(
            sh,
            static_cast<std::uint16_t>(serverPort),
            static_cast<std::uint16_t>(serverPort + 1),
            my_id,
            peer_id,
            "securedrop-qt");
        const QString mode = wan.is_direct_p2p
                                 ? QStringLiteral("Direct QUIC P2P")
                                 : QStringLiteral("E2EE Relay Fallback");
        QMetaObject::invokeMethod(
            this, [this, mode]() { setStatus(QStringLiteral("Connected via ") + mode); }, Qt::QueuedConnection);

        const auto saved = securedrop::transfer::receive_file(
            *wan.stream,
            my_id,
            "securedrop-qt",
            p,
            out,
            [this](const securedrop::transfer::TransferProgress& tp) {
                const double ratio = tp.total_bytes > 0
                                         ? static_cast<double>(tp.bytes_transferred) /
                                               static_cast<double>(tp.total_bytes)
                                         : 0.0;
                QMetaObject::invokeMethod(
                    this, [this, ratio]() { setProgress(ratio); }, Qt::QueuedConnection);
            });
        const QString savedStr = QString::fromStdString(saved.string());
        QMetaObject::invokeMethod(
            this,
            [this, savedStr, mode]() {
                setStatus(QStringLiteral("WAN saved (") + mode + QStringLiteral("): ") + savedStr);
            },
            Qt::QueuedConnection);
    });
}

void SecureDropController::uploadDrop(
    const QString& serverHost,
    int serverPort,
    const QString& username,
    const QString& password,
    const QString& dropId,
    const QString& pin,
    const QString& filePath) {
    const auto sh = serverHost.trimmed().toStdString();
    const auto u = username.trimmed().toStdString();
    const auto pw = password.toStdString();
    const auto id = dropId.trimmed().toStdString();
    const auto p = pin.trimmed().toStdString();
    const auto f = normalize_path(filePath);

    runAsync(QStringLiteral("Encrypting & uploading drop"), [this, sh, serverPort, u, pw, id, p, f]() {
        securedrop::client::ServerClient cli(sh, static_cast<std::uint16_t>(serverPort));
        auto auth = cli.login(u, pw);
        if (!auth.ok) {
            auth = cli.register_account(u, pw);
        }
        if (!auth.ok) {
            throw std::runtime_error(auth.message);
        }
        if (!cli.upload_encrypted_drop(auth.session_token, id, p, f, 3600, true)) {
            throw std::runtime_error("Drop upload failed");
        }
        QMetaObject::invokeMethod(
            this,
            [this]() { setStatus(QStringLiteral("Uploaded E2EE burn-after-download drop!")); },
            Qt::QueuedConnection);
    });
}

void SecureDropController::fetchDrop(
    const QString& serverHost,
    int serverPort,
    const QString& dropId,
    const QString& pin,
    const QString& outputPath) {
    const auto sh = serverHost.trimmed().toStdString();
    const auto id = dropId.trimmed().toStdString();
    const auto p = pin.trimmed().toStdString();
    const auto out = normalize_path(outputPath);

    runAsync(QStringLiteral("Fetching & decrypting drop"), [this, sh, serverPort, id, p, out]() {
        securedrop::client::ServerClient cli(sh, static_cast<std::uint16_t>(serverPort));
        if (!cli.fetch_encrypted_drop(id, p, out)) {
            throw std::runtime_error("Drop not found or expired");
        }
        QMetaObject::invokeMethod(
            this,
            [this]() { setStatus(QStringLiteral("Drop fetched, decrypted & burned!")); },
            Qt::QueuedConnection);
    });
}

void SecureDropController::refreshHistory(
    const QString& serverHost,
    int serverPort,
    const QString& username,
    const QString& password) {
    const auto sh = serverHost.trimmed().toStdString();
    const auto u = username.trimmed().toStdString();
    const auto pw = password.toStdString();

    runAsync(QStringLiteral("Loading encrypted history"), [this, sh, serverPort, u, pw]() {
        securedrop::client::ServerClient cli(sh, static_cast<std::uint16_t>(serverPort));
        const auto auth = cli.login(u, pw);
        if (!auth.ok) {
            throw std::runtime_error(auth.message);
        }
        const auto entries = cli.query_history(auth.session_token);
        QVariantList list;
        for (const auto& e : entries) {
            QVariantMap m;
            const std::string meta(e.encrypted_metadata.begin(), e.encrypted_metadata.end());
            m.insert(QStringLiteral("metadata"), QString::fromStdString(meta));
            m.insert(QStringLiteral("status"), QString::fromStdString(e.status));
            m.insert(QStringLiteral("createdAt"), static_cast<qint64>(e.created_at));
            list.push_back(m);
        }
        QMetaObject::invokeMethod(
            this,
            [this, list]() {
                history_ = list;
                emit historyChanged();
                setStatus(QStringLiteral("Loaded %1 history record(s)").arg(history_.size()));
            },
            Qt::QueuedConnection);
    });
}
