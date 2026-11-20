#ifndef RESHANDLER_H
#define RESHANDLER_H

#include "protocol.h"

#include <QString>



class ResHandler
{
public:
    PDU*pdu;
    void regist();
    void login();
    void captcha();
    void loginWithCaptcha();
    void findUser();
    void onlineUser();
    void addFriend();
    void addFriendResend();
    void addFriendAgree();
    void flushFriend();
    void deleteFriend();
    void createFile();
    void flushFile();
    void delFile();
    void renameFile();
    ResHandler();
    void shareFileResend();
    void shareFileAgree();
    void friendPresenceSnapshot();
    void friendPresenceNotify();
};

#endif // RESHANDLER_H
