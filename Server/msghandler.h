#ifndef MSGHANDLER_H
#define MSGHANDLER_H

#include "protocol.h"

#include <QFile>
#include <QSaveFile>
#include <QElapsedTimer>
#include <memory>
#include <QString>

class MyTcpSocket;


class MsgHandler
{
public:
    MsgHandler();
    QString actor;
    std::unique_ptr<QSaveFile> m_fUploadFile;
    quint64 m_uploadId = 0;
    qint64 m_iUploadFileSize = 0;
    qint64 m_iUploadReceivedSize = 0;
    QElapsedTimer m_uploadActivity;
    void expireUpload();
    QFile m_fDownloadFile;
    quint64 m_downloadId = 0;
    qint64 m_downloadRemaining = 0;
    PDU *pdu = nullptr;
    PDU *regist();
    PDU *findUser();
    PDU*onlineUser();
    PDU*addFriend();
    PDU*addfriendAgree();
    PDU*flushFriend();
    PDU*deleteFriend();
    PDU *sendChat(MyTcpSocket *origin);
    PDU *chatHistory();
    PDU*createFile();
    PDU*flushFile();
    PDU*delFile();
    PDU*renameFile();
    PDU*uploadFileInit();
    PDU*uploadFileData();
    PDU*downloadFile();
    PDU*downloadFileData();
    void cancelFileTransfer(quint64 id);
    PDU*shareFile();
    PDU*shareFileAgree();
};

#endif // MSGHANDLER_H
