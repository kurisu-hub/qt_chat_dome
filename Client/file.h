#ifndef FILE_H
#define FILE_H

#include "protocol.h"
#include "sharefile.h"

#include <QFile>
#include <QSaveFile>
#include <QListWidget>
#include <QTimer>
#include <QWidget>

namespace Ui {
class File;
}

class File : public QWidget
{
    Q_OBJECT

public:
    //用户的路径
    QString m_strUserPath;
    //当前浏览的路径
    QString m_strCurPath;
    QList<FileInfo*>m_pFileList;
    ShareFile *m_pShareFile;
    explicit File(QWidget *parent = nullptr);
    ~File();
    void updateFileList(QList<FileInfo*> pFileList);
    void flushFile_LW(QList<FileInfo*>pFileList);
    void flushFile();
    void handleTransferResponse(const PDU &frame);
    QString interruptTransfers();
    void initFileList();
private slots:
    void on_mkDir_PB_clicked();

    void on_flush_PB_clicked();

    void on_delFile_PB_clicked();

    void on_rename_PB_clicked();


    void on_listWidget_itemDoubleClicked(QListWidgetItem *item);

    void on_return_PB_clicked();

    void on_upload_PB_clicked();

    void on_download_PB_clicked();

    void on_share_PB_clicked();

private:
    enum class TransferStage { Idle, Starting, Transferring, AwaitingCommit };
    struct Transfer {
        TransferStage stage = TransferStage::Idle;
        quint64 id = 0;
        qint64 total = 0;
        qint64 bytes = 0;
        QTimer timeout;
    };

    void pumpUpload();
    void requestDownloadChunk();
    void handleUploadResponse(const PDU &frame);
    void handleDownloadResponse(const PDU &frame);
    void finishUpload(const QString &status, bool success = false);
    void finishDownload(const QString &status, bool success = false);
    void cancelRemoteTransfer(quint64 id);

    quint64 m_lastTransferId = 0;
    Transfer m_upload;
    Transfer m_download;
    QFile m_uploadFile;
    QSaveFile m_downloadFile;
    Ui::File *ui;
};

#endif // FILE_H
