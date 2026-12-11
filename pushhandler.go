package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openp2p-cn/totp"
)

type pushHandler struct {
}

type pushPair struct {
	from uint64
	to   uint64
}

const pushPermissionTTL = 2 * time.Minute

func (h *pushHandler) handleMessage(ctx *msgContext) error {
	if len(ctx.msg) < openP2PHeaderSize+PushHeaderSize {
		return errors.New("short push message")
	}
	head := openP2PHeader{}
	err := binary.Read(bytes.NewReader(ctx.msg[:openP2PHeaderSize]), binary.LittleEndian, &head)
	if err != nil {
		return err
	}
	pushHead := PushHeader{}
	err = binary.Read(bytes.NewReader(ctx.msg[openP2PHeaderSize:openP2PHeaderSize+PushHeaderSize]), binary.LittleEndian, &pushHead)
	if err != nil {
		return err
	}
	fromSess, ok := ctx.sess.(*wssSession)
	if !ok {
		gLog.Println(LvERROR, "interface conversion error")
		return errors.New("interface conversion error")
	}
	gLog.Printf(LvDEBUG, "%d push to %d subType=%d", pushHead.From, pushHead.To, head.SubType)
	if !isSupportMsg(head.SubType) {
		rsp := PushRsp{Error: 1, Detail: fmt.Sprintf("push denied: unSupported msg %d", head.SubType)}
		fromSess.write(head.MainType, MsgPushRsp, rsp)
		return errors.New("push denied")
	}
	gWSSessionMgr.allSessionsMtx.RLock()
	toSess, ok := gWSSessionMgr.allSessions[pushHead.To]
	gWSSessionMgr.allSessionsMtx.RUnlock()
	if !ok {
		gLog.Printf(LvERROR, "%d push to %d error: peer offline", pushHead.From, pushHead.To)
		rsp := PushRsp{Error: 1, Detail: "peer offline"}
		fromSess.write(head.MainType, MsgPushRsp, rsp)
		return errors.New("peer offline")
	}
	sameToken := fromSess.token != 0 && fromSess.token == toSess.token
	if head.SubType == MsgPushConnectReq {
		// verify user/password or TOTP relay token
		req := PushConnectReq{}
		err := json.Unmarshal(ctx.msg[openP2PHeaderSize+PushHeaderSize:], &req)
		if err != nil {
			gLog.Printf(LvERROR, "wrong MsgPushConnectReq:%s", err)
			return err
		}
		gLog.Printf(LvINFO, "%s is connecting to %s...", req.From, toSess.node)
		t := totp.TOTP{Step: totp.RelayTOTPStep}
		if !(req.Token == toSess.token || t.Verify(req.Token, toSess.token, time.Now().Unix()) || (toSess.token == req.FromToken)) {
			gLog.Printf(LvERROR, "%s --- %s MsgPushConnectReq push denied", req.From, toSess.node)
			rsp := PushRsp{Error: 1, Detail: "MsgPushConnectReq push denied"}
			fromSess.write(head.MainType, MsgPushRsp, rsp)
			return errors.New("push denied")
		}
		gWSSessionMgr.grantPushPermission(pushHead.From, pushHead.To, pushPermissionTTL)
	} else if isByPassMsg(head.SubType) {
		if !sameToken && !gWSSessionMgr.hasPushPermission(pushHead.From, pushHead.To) {
			gLog.Printf(LvERROR, "%d --- %d bypass push %d denied", pushHead.From, pushHead.To, head.SubType)
			rsp := PushRsp{Error: 1, Detail: "push denied"}
			fromSess.write(head.MainType, MsgPushRsp, rsp)
			return errors.New("push denied")
		}
		gLog.Printf(LvDEBUG, "forward push subType=%d from %d to %d", head.SubType, pushHead.From, pushHead.To)
	} else {
		// verify push permission for this (from, to) pair or same-account token
		granted := sameToken || gWSSessionMgr.hasPushPermission(pushHead.From, pushHead.To)
		if !granted {
			gLog.Printf(LvERROR, "%d --- %d push denied", pushHead.From, pushHead.To)
			rsp := PushRsp{Error: 1, Detail: "push denied"}
			fromSess.write(head.MainType, MsgPushRsp, rsp)
			return errors.New("push denied")
		}
	}
	toSess.writeBuff(ctx.msg)
	rsp := PushRsp{Error: 0, Detail: fmt.Sprintf("push msgType %d,%d to %d ok", head.MainType, head.SubType, pushHead.From)}
	fromSess.write(head.MainType, MsgPushRsp, rsp)
	return nil
}

func isSupportMsg(msgType uint16) bool {
	switch msgType {
	case MsgPushRsp,
		MsgPushConnectReq,
		MsgPushConnectRsp,
		MsgPushHandshakeStart,
		MsgPushAddRelayTunnelReq,
		MsgPushAddRelayTunnelRsp,
		MsgPushUnderlayConnect,
		MsgPushAPPKey,
		MsgPushServerSideSaveMemApp,
		MsgPushCheckRemoteService,
		MsgPushSpecTunnel,
		MsgPushSDWanRefresh,
		MsgPushNat4Detect:
		return true
	default:
		return false
	}
}

func isByPassMsg(msgType uint16) bool {
	return msgType == MsgPushAPPKey || msgType == MsgPushServerSideSaveMemApp
}
