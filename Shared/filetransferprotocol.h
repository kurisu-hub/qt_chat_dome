#ifndef FILETRANSFERPROTOCOL_H
#define FILETRANSFERPROTOCOL_H

#include <QtEndian>
#include "protocol.h"

namespace FileTransferProtocol {
constexpr uint Cancel = 110;
constexpr int ChunkSize = 64 * 1024;
constexpr qint64 UploadLimit = 1024LL * 1024 * 1024;

// caData 前 40 字节保留给原协议。ID 为 0 表示来自旧客户端。
inline quint64 id(const PDU &frame)
{
    return qFromLittleEndian<quint64>(frame.caData + 40);
}

inline void setId(PDU &frame, quint64 id)
{
    qToLittleEndian(id, frame.caData + 40);
}

// 下载初始化回执在 caData 中携带从已打开的文件句柄取得的大小。
inline qint64 downloadSize(const PDU &frame)
{
    return qFromLittleEndian<qint64>(frame.caData + 32);
}

inline void setDownloadSize(PDU &frame, qint64 size)
{
    qToLittleEndian(size, frame.caData + 32);
}
}

#endif
