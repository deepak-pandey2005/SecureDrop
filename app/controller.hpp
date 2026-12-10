#pragma once

#include <QObject>
#include <QString>
#include <QVariantList>

#include <thread>

class SecureDropController : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(double progress READ progress NOTIFY progressChanged)
    Q_PROPERTY(QString status READ status NOTIFY statusChanged)
    Q_PROPERTY(QVariantList peers READ peers NOTIFY peersChanged)
    Q_PROPERTY(QVariantList history READ history NOTIFY historyChanged)

public:
    explicit SecureDropController(QObject* parent = nullptr);
    ~SecureDropController() override;

    bool busy() const noexcept { return busy_; }
    double progress() const noexcept { return progress_; }
    QString status() const { return status_; }
    QVariantList peers() const { return peers_; }
    QVariantList history() const { return history_; }

    Q_INVOKABLE void scanLan(int timeoutMs = 3000);
    Q_INVOKABLE void sendFile(
        const QString& host,
        int port,
        const QString& pin,
        const QString& filePath,
        bool useTcp);
    Q_INVOKABLE void receiveFile(
        int port,
        const QString& pin,
        const QString& outputDir,
        bool useTcp);
    Q_INVOKABLE void wanSend(
        const QString& serverHost,
        int serverPort,
        const QString& myLabel,
        const QString& peerLabel,
        const QString& pin,
        const QString& filePath);
    Q_INVOKABLE void wanReceive(
        const QString& serverHost,
        int serverPort,
        const QString& myLabel,
        const QString& peerLabel,
        const QString& pin,
        const QString& outputDir);
    Q_INVOKABLE void uploadDrop(
        const QString& serverHost,
        int serverPort,
        const QString& username,
        const QString& password,
        const QString& dropId,
        const QString& pin,
        const QString& filePath);
    Q_INVOKABLE void fetchDrop(
        const QString& serverHost,
        int serverPort,
        const QString& dropId,
        const QString& pin,
        const QString& outputPath);
    Q_INVOKABLE void refreshHistory(
        const QString& serverHost,
        int serverPort,
        const QString& username,
        const QString& password);

signals:
    void busyChanged();
    void progressChanged();
    void statusChanged();
    void peersChanged();
    void historyChanged();

private:
    void setBusy(bool b);
    void setProgress(double p);
    void setStatus(const QString& s);
    void runAsync(const QString& label, std::function<void()> task);

    bool busy_ = false;
    double progress_ = 0.0;
    QString status_ = QStringLiteral("Ready");
    QVariantList peers_;
    QVariantList history_;
    std::jthread worker_;
};
