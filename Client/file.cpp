#include "client.h"
#include "file.h"
#include "protocol.h"
#include "../Shared/filetransferprotocol.h"
#include "ui_file.h"
#include<QDebug>
#include <QFileDialog>
#include <QFileInfo>
#include <QInputDialog>
#include <QMessageBox>
#include <QSet>

namespace {
constexpr int TransferTimeoutMs = 30000;
constexpr qint64 UploadBufferLimit = 256 * 1024;

int transferPercent(qint64 bytes, qint64 total)
{
    // 100% 保留给保存成功。传完最后一块后，仍可能在等待提交。
    return total > 0 ? qMin(99, int(100.0 * (double(bytes) / double(total)))) : 0;
}

bool sendTransferFrame(PDU *frame, quint64 id)
{
    FileTransferProtocol::setId(*frame, id);
    return Client::getInstance().sendMsg(frame);
}
}

File::File(QWidget *parent) :
    QWidget(parent),
      m_pFileList(),
    ui(new Ui::File)

{

    ui->setupUi(this);
    ui->uploadStatus->hide();
    ui->downloadStatus->hide();
    ui->uploadProgress->hide();
    ui->downloadProgress->hide();
    m_downloadFile.setDirectWriteFallback(false);
    for (Transfer *transfer : {&m_upload, &m_download}) {
        transfer->timeout.setSingleShot(true);
        transfer->timeout.setInterval(TransferTimeoutMs);
    }
    connect(&m_upload.timeout, &QTimer::timeout, this, [this] {
        const quint64 id = m_upload.id;
        const bool awaitingCommit = m_upload.stage == TransferStage::AwaitingCommit;
        finishUpload(awaitingCommit ? tr("上传结果待确认：未收到服务器保存回执") : tr("上传超时"));
        cancelRemoteTransfer(id);
    });
    connect(&m_download.timeout, &QTimer::timeout, this, [this] {
        const quint64 id = m_download.id;
        finishDownload(tr("下载超时"));
        cancelRemoteTransfer(id);
    });
    auto &socket = Client::getInstance().socket;
    connect(&socket, &QTcpSocket::bytesWritten, this, [this](qint64) { pumpUpload(); });
      m_pShareFile=new ShareFile;
    qDebug()<<"file构造函数";
}

File::~File()
{
    initFileList();
    delete ui;
}

void File::updateFileList(QList<FileInfo *> pFileList)
{
    // Retain incoming pointers even when the caller passes our own list.
       QList<FileInfo*> listCopy;
       QSet<FileInfo*> incoming;
       for (FileInfo *info : pFileList) {
           if (info && !incoming.contains(info)) {
               incoming.insert(info);
               listCopy.append(info);
           }
       }
       const QSet<FileInfo*> previous(m_pFileList.begin(), m_pFileList.end());
       for (FileInfo *info : previous)
           if (!incoming.contains(info)) delete info;
       ui->listWidget->clear();

       foreach (FileInfo* pFileInfo, listCopy) {
           QListWidgetItem* pItem = new QListWidgetItem;
           if (pFileInfo->uiType == 0) {
               pItem->setIcon(QIcon(QPixmap(":/dir.png")));
           } else if (pFileInfo->uiType == 1) {
               pItem->setIcon(QIcon(QPixmap(":/file.png")));
           }
           pItem->setText(pFileInfo->caName);
           ui->listWidget->addItem(pItem);
       }

       m_pFileList = listCopy;
}

void File::flushFile_LW(QList<FileInfo *> pFileList)
{
    qDebug()<<"数量:"<<pFileList.size();

    foreach(FileInfo*p,pFileList)
    {
        qDebug()<<p<<"名字"<<p->caName;
    }
    ui->listWidget->clear();
    updateFileList(pFileList);

}

void File::flushFile()
{
    PDU*pdu=mkPDU(m_strCurPath.toStdString().size()+1);
    memcpy(pdu->caMsg,m_strCurPath.toStdString().c_str(),m_strCurPath.toStdString().size());
    pdu->uiType=ENUM_MSG_TYPE_FLUSH_FILE_REQUEST;
    Client::getInstance().sendMsg(pdu);
}


// 每轮只填充少量 socket 写缓冲，待 bytesWritten 再继续读取本地文件。
void File::pumpUpload()
{
    if (m_upload.stage != TransferStage::Transferring) return;
    auto &socket = Client::getInstance().socket;
    while (m_upload.bytes < m_upload.total && socket.bytesToWrite() < UploadBufferLimit) {
        const qint64 count = qMin(qint64(FileTransferProtocol::ChunkSize), m_upload.total - m_upload.bytes);
        const QByteArray chunk = m_uploadFile.read(count);
        if (chunk.size() != count) {
            const quint64 id = m_upload.id;
            const QString error = m_uploadFile.error() == QFile::NoError
                ? tr("文件在上传期间被截短") : m_uploadFile.errorString();
            finishUpload(tr("上传读取失败：%1").arg(error));
            cancelRemoteTransfer(id);
            return;
        }
        PDU *pdu = mkPDU(chunk.size());
        memcpy(pdu->caMsg, chunk.constData(), chunk.size());
        pdu->uiType = ENUM_MSG_TYPE_UPLOAD_FILE_DATA_REQUEST;
        if (!sendTransferFrame(pdu, m_upload.id)) {
            const quint64 id = m_upload.id;
            finishUpload(tr("上传失败：无法发送文件数据"));
            cancelRemoteTransfer(id);
            return;
        }
        m_upload.bytes += count;
        m_upload.timeout.start();
    }
    ui->uploadProgress->setValue(transferPercent(m_upload.bytes, m_upload.total));
    if (m_upload.bytes == m_upload.total) {
        m_uploadFile.close();
        m_upload.stage = TransferStage::AwaitingCommit;
        ui->uploadStatus->setText(tr("上传：数据已入队，等待服务器保存"));
    }
}

void File::handleTransferResponse(const PDU &frame)
{
    if (frame.uiType == ENUM_MSG_TYPE_UPLOAD_FILE_INIT_RESPOND || frame.uiType == ENUM_MSG_TYPE_UPLOAD_FILE_DATA_RESPOND)
        handleUploadResponse(frame);
    else
        handleDownloadResponse(frame);
}

// 断线后主界面会隐藏，同时把传输状态带到登录页，便于用户看到处理结果。
QString File::interruptTransfers()
{
    QStringList notices;
    if (m_upload.stage != TransferStage::Idle) {
        notices.append(m_upload.stage == TransferStage::AwaitingCommit
                           ? tr("上传结果待确认：等待服务器回执时连接断开") : tr("上传中断：连接已断开"));
        finishUpload(notices.last());
    }
    if (m_download.stage != TransferStage::Idle) {
        notices.append(tr("下载中断：连接已断开"));
        finishDownload(notices.last());
    }
    return notices.join('\n');
}

void File::handleUploadResponse(const PDU &frame)
{
    if (m_upload.stage == TransferStage::Idle) return;
    const quint64 id = FileTransferProtocol::id(frame);
    if (id == 0) {
        finishUpload(tr("上传失败：请更新服务端后重试"));
        return;
    }
    if (id != m_upload.id) return; // 已结束的任务可能还有回执在途。
    if (frame.uiType == ENUM_MSG_TYPE_UPLOAD_FILE_INIT_RESPOND) {
        if (m_upload.stage != TransferStage::Starting) return;
        if (!frame.caData[0]) {
            finishUpload(tr("上传失败：服务器未能创建目标文件"));
            return;
        }
        m_upload.stage = TransferStage::Transferring;
        m_upload.timeout.start();
        ui->uploadStatus->setText(tr("上传：正在发送文件"));
        pumpUpload();
        return;
    }
    if (!frame.caData[0]) {
        finishUpload(tr("上传失败：服务器未能保存文件"));
    } else if (m_upload.stage == TransferStage::AwaitingCommit) {
        finishUpload(tr("上传完成：服务器已保存"), true);
        flushFile();
    }
}

void File::finishUpload(const QString &status, bool success)
{
    if (m_upload.stage == TransferStage::Idle) return;
    m_upload.timeout.stop();
    m_upload.stage = TransferStage::Idle;
    m_upload.id = 0;
    if (m_uploadFile.isOpen()) m_uploadFile.close();
    ui->upload_PB->setEnabled(true);
    ui->uploadStatus->setText(status);
    if (success) ui->uploadProgress->setValue(100);
}

// 只取消同一 ID 的服务端任务。已经断开时，由服务端销毁连接并回收文件。
void File::cancelRemoteTransfer(quint64 id)
{
    if (!id || !Client::getInstance().isAuthenticated()) return;
    PDU *request = mkPDU();
    request->uiType = FileTransferProtocol::Cancel;
    sendTransferFrame(request, id);
}

void File::initFileList()
{
    foreach(FileInfo* pFileInfo,m_pFileList)
    {
        if(pFileInfo)
        {
            delete pFileInfo;
        }
    }
    m_pFileList.clear();
}



void File::on_mkDir_PB_clicked()
{
    QString strFileName=QInputDialog::getText(this,"创建文件","文件名");
    qDebug()<<"strFileName"<<strFileName;
    if(strFileName.isEmpty()||strFileName.toUtf8().size()>31){
        QMessageBox::information(&Client::getInstance(),"提示","文件名非法");
        return;
    }
    PDU*pdu=mkPDU(m_strCurPath.toStdString().size()+1);
    copyTextField(pdu->caData, strFileName);
    memcpy(pdu->caMsg,m_strCurPath.toStdString().c_str(),m_strCurPath.toStdString().size());
    pdu->uiType=ENUM_MSG_TYPE_CREATE_FILE_REQUEST;
    Client::getInstance().sendMsg(pdu);

}

void File::on_flush_PB_clicked()
{
    flushFile();
}

void File::on_delFile_PB_clicked()
{
    QListWidgetItem*pItem=ui->listWidget->currentItem();
    if(!pItem){
        return;
    }
    const QString selectedName = pItem->text();
    const QString selectedPath = QString("%1/%2").arg(m_strCurPath).arg(selectedName);
    uint selectedType = 0;
    for (const FileInfo *info : m_pFileList)
        if (selectedName == info->caName) selectedType = info->uiType;
    int ret=QMessageBox::question(this,"删除文件",QString("是否删除文件%1").arg(selectedName));
    if(ret!=QMessageBox::Yes)return;
    else{
        QString strPath=selectedPath;
        PDU*pdu=mkPDU(strPath.toStdString().size()+1);
        memcpy(pdu->caMsg,strPath.toStdString().c_str(),strPath.toStdString().size());
        pdu->uiType=ENUM_MSG_TYPE_DEL_FILE_REQUEST;
        memcpy(pdu->caData, &selectedType, sizeof(selectedType));
        Client::getInstance().sendMsg(pdu);
    }
}

void File::on_rename_PB_clicked()
{
    QListWidgetItem*pItem=ui->listWidget->currentItem();
    if(!pItem){
        return;
    }
     const QString parentPath = m_strCurPath;
     const QString oldPath = QString("%1/%2").arg(parentPath).arg(pItem->text());
     QString strFileName=QInputDialog::getText(this,"创建文件","文件名");
     if(strFileName.isEmpty()||strFileName.toUtf8().size()>31){
         QMessageBox::information(&Client::getInstance(),"提示","文件名非法");
         return;
     }
     QString newPath=QString("%1/%2").arg(parentPath).arg(strFileName);
     const QByteArray oldBytes = oldPath.toUtf8();
     const QByteArray newBytes = newPath.toUtf8();
     PDU*pdu=mkPDU(oldBytes.size() + newBytes.size() + 2);
     memcpy(pdu->caMsg, oldBytes.constData(), oldBytes.size() + 1);
     memcpy(pdu->caMsg + oldBytes.size() + 1, newBytes.constData(), newBytes.size() + 1);
     pdu->uiType=ENUM_MSG_TYPE_RENAME_FILE_REQUEST;
     Client::getInstance().sendMsg(pdu);
}

void File::on_listWidget_itemDoubleClicked(QListWidgetItem *item)
{
    //我们只能获取用户名，还要判断其是否是文件夹，所以foreach遍历来获取类型
    foreach(FileInfo*pFile,m_pFileList){
        if(item->text()==pFile->caName&&pFile->uiType!=0)return;
    }
    m_strCurPath=QString("%1/%2").arg(m_strCurPath).arg(item->text());
    flushFile();
}

void File::on_return_PB_clicked()
{
    if(m_strCurPath==m_strUserPath)return;
    int index=m_strCurPath.lastIndexOf('/');
    m_strCurPath.remove(index,m_strCurPath.size()-index);
    flushFile();

}

void File::on_upload_PB_clicked()
{
    auto &client = Client::getInstance();
    if (m_upload.stage != TransferStage::Idle || !client.isAuthenticated()) return;
    const QByteArray remoteDirectory = m_strCurPath.toUtf8();
    const QString localPath = QFileDialog::getOpenFileName(this, tr("选择要上传的文件"));
    if (localPath.isEmpty() || !client.isAuthenticated()) return;

    m_upload.stage = TransferStage::Starting;
    m_upload.bytes = 0;
    ui->upload_PB->setEnabled(false);
    ui->uploadStatus->setText(tr("上传：正在准备"));
    ui->uploadStatus->show();
    ui->uploadProgress->setValue(0);
    ui->uploadProgress->show();

    const QString fileName = QFileInfo(localPath).fileName();
    if (fileName.toUtf8().size() > 31) {
        finishUpload(tr("上传失败：文件名不能超过 31 个 UTF-8 字节"));
        return;
    }
    // 初始化和传输使用同一个句柄，避免等待服务器期间重新打开另一份文件。
    m_uploadFile.setFileName(localPath);
    if (!m_uploadFile.open(QIODevice::ReadOnly)) {
        finishUpload(tr("无法打开上传文件：%1").arg(m_uploadFile.errorString()));
        return;
    }
    m_upload.total = m_uploadFile.size();
    if (m_upload.total < 0 || m_upload.total > FileTransferProtocol::UploadLimit) {
        finishUpload(tr("上传失败：文件大小无效或超过 1 GiB"));
        return;
    }
    m_upload.id = ++m_lastTransferId;
    PDU *request = mkPDU(remoteDirectory.size() + 1);
    request->uiType = ENUM_MSG_TYPE_UPLOAD_FILE_INIT_REQUEST;
    copyTextField(request->caData, fileName);
    memcpy(request->caData + 32, &m_upload.total, sizeof(m_upload.total));
    memcpy(request->caMsg, remoteDirectory.constData(), remoteDirectory.size() + 1);
    if (sendTransferFrame(request, m_upload.id))
        m_upload.timeout.start();
    else
        finishUpload(tr("上传失败：无法发送上传请求"));
}

void File::finishDownload(const QString &status, bool success)
{
    if (m_download.stage == TransferStage::Idle) return;
    m_download.timeout.stop();
    m_download.stage = TransferStage::Idle;
    m_download.id = 0;
    if (m_downloadFile.isOpen()) {
        // 标记取消后调用 commit 只会关闭并丢弃临时文件，保留原目标文件。
        m_downloadFile.cancelWriting();
        m_downloadFile.commit();
    }
    ui->download_PB->setEnabled(true);
    ui->downloadStatus->setText(status);
    if (success) ui->downloadProgress->setValue(100);
}

void File::on_download_PB_clicked()
{
    auto &client = Client::getInstance();
    auto *item = ui->listWidget->currentItem();
    if (!item || m_download.stage != TransferStage::Idle || !client.isAuthenticated()) return;
    const QByteArray remotePath = QString("%1/%2").arg(m_strCurPath).arg(item->text()).toUtf8();
    const QString localPath = QFileDialog::getSaveFileName(this, tr("保存下载文件"));
    if (localPath.isEmpty() || !client.isAuthenticated()) return;

    m_download.stage = TransferStage::Starting;
    m_download.bytes = 0;
    ui->download_PB->setEnabled(false);
    ui->downloadStatus->setText(tr("下载：正在获取文件信息"));
    ui->downloadStatus->show();
    ui->downloadProgress->setValue(0);
    ui->downloadProgress->show();
    m_downloadFile.setFileName(localPath);
    if (!m_downloadFile.open(QIODevice::WriteOnly)) {
        finishDownload(tr("无法保存下载文件：%1").arg(m_downloadFile.errorString()));
        return;
    }
    m_download.id = ++m_lastTransferId;
    PDU *request = mkPDU(remotePath.size() + 1);
    memcpy(request->caMsg, remotePath.constData(), remotePath.size() + 1);
    request->uiType = ENUM_MSG_TYPE_DOWNLOAD_FILE_REQUEST;
    if (sendTransferFrame(request, m_download.id))
        m_download.timeout.start();
    else
        finishDownload(tr("下载失败：无法发送下载请求"));
}

void File::requestDownloadChunk()
{
    const quint64 id = m_download.id;
    PDU *request = mkPDU();
    request->uiType = ENUM_MSG_TYPE_DOWNLOAD_FILE_DATA_REQUEST;
    if (sendTransferFrame(request, id)) {
        m_download.timeout.start();
    } else {
        finishDownload(tr("下载失败：无法请求下一块文件数据"));
        cancelRemoteTransfer(id);
    }
}

void File::handleDownloadResponse(const PDU &frame)
{
    if (m_download.stage == TransferStage::Idle) return;
    const quint64 id = FileTransferProtocol::id(frame);
    if (id == 0) {
        finishDownload(tr("下载失败：请更新服务端后重试"));
        return;
    }
    if (id != m_download.id) return;

    if (frame.uiType == ENUM_MSG_TYPE_DOWNLOAD_FILE_RESPOND) {
        if (!frame.caData[0]) {
            finishDownload(tr("下载失败：服务器无法读取文件"));
            return;
        }
        if (m_download.stage != TransferStage::Starting) return;
        m_download.total = FileTransferProtocol::downloadSize(frame);
        if (m_download.total < 0) {
            finishDownload(tr("下载失败：服务器返回的文件大小无效"));
            cancelRemoteTransfer(id);
            return;
        }
        m_download.stage = TransferStage::Transferring;
        ui->downloadStatus->setText(tr("下载：正在接收文件"));
        requestDownloadChunk();
        return;
    }
    if (m_download.stage != TransferStage::Transferring) return;

    if (frame.uiType == ENUM_MSG_TYPE_DOWNLOAD_FILE_DATA_RESPOND) {
        const qint64 count = frame.uiMsgLen;
        if (count == 0 || count > FileTransferProtocol::ChunkSize || count > m_download.total - m_download.bytes) {
            finishDownload(tr("下载失败：文件数据大小异常"));
            cancelRemoteTransfer(id);
            return;
        }
        if (m_downloadFile.write(frame.caMsg, count) != count) {
            finishDownload(tr("下载写入失败：%1").arg(m_downloadFile.errorString()));
            cancelRemoteTransfer(id);
            return;
        }
        m_download.bytes += count;
        ui->downloadProgress->setValue(transferPercent(m_download.bytes, m_download.total));
        requestDownloadChunk();
        return;
    }

    // 收到结束回执且字节数一致后，才把临时文件提交到目标路径。
    if (!frame.caData[0] || m_download.bytes != m_download.total) {
        finishDownload(tr("下载失败：文件数据不完整"));
        cancelRemoteTransfer(id);
    } else if (!m_downloadFile.commit()) {
        finishDownload(tr("下载保存失败：%1").arg(m_downloadFile.errorString()));
    } else {
        finishDownload(tr("下载完成：文件已保存"), true);
    }
}

void File::on_share_PB_clicked()
{

   QListWidgetItem*pItem=ui->listWidget->currentItem();
   if(!pItem)
   {
       return ;
   }
   m_pShareFile->m_strFileName=pItem->text();
   m_pShareFile->updateLW();
   if(m_pShareFile->isHidden())
   {
       m_pShareFile->show();

   }
}
