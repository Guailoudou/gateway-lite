package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

var (
	connectResult map[string]int
	resultMtx     sync.Mutex
)

type reportHandler struct {
}

func deliverSessionRsp(wsSess *wssSession, payload []byte) {
	if wsSess == nil || wsSess.rspCh == nil {
		return
	}
	data := append([]byte(nil), payload...)
	select {
	case wsSess.rspCh <- data:
	default:
		gLog.Printf(LvDEBUG, "session %s rspCh full, drop report payload", wsSess.node)
	}
}

func (h *reportHandler) handleMessage(ctx *msgContext) error {
	if len(ctx.msg) < openP2PHeaderSize {
		return errors.New("short report message")
	}
	head := openP2PHeader{}
	err := binary.Read(bytes.NewReader(ctx.msg[:openP2PHeaderSize]), binary.LittleEndian, &head)
	if err != nil {
		return err
	}
	wsSess, ok := ctx.sess.(*wssSession)
	if !ok {
		gLog.Println(LvERROR, "interface conversion error")
		return errors.New("interface conversion error")
	}
	switch head.SubType {
	case MsgReportBasic:
		req := ReportBasic{}
		err = json.Unmarshal(ctx.msg[openP2PHeaderSize:], &req)
		if err != nil {
			gLog.Printf(LvERROR, "wrong ReportBasic:%s", err)
			return err
		}
		wsSess.os = req.OS
		wsSess.mac = req.Mac
		wsSess.lanIP = req.LanIP
		wsSess.hasIPv4 = req.HasIPv4
		wsSess.hasUPNPorNATPMP = req.HasUPNPorNATPMP
		wsSess.publicIPPort = req.PublicIPPort
		if req.IPv6 != "" {
			wsSess.IPv6 = req.IPv6
		}
		if req.Version != "" {
			wsSess.version = req.Version
			wsSess.majorVer = parseMajorVer(req.Version)
		}
		PushNotifyChan(wsSess.node)
		// openp2p >= 3.x waits for MsgReportBasicRsp and exits(9) after retry timeout if missing.
		return wsSess.write(MsgReport, MsgReportBasicRsp, nil)
	case MsgReportQuery:
		gLog.Println(LvINFO, "MsgReportQuery")
		deliverSessionRsp(wsSess, ctx.msg[openP2PHeaderSize:])
	case MsgReportApps:
		gLog.Println(LvINFO, "MsgReportApps")
		deliverSessionRsp(wsSess, ctx.msg[openP2PHeaderSize:])
	case MsgReportLog, MsgPushReportLog:
		gLog.Println(LvINFO, "MsgReportLog")
		deliverSessionRsp(wsSess, ctx.msg[openP2PHeaderSize:])
	case MsgReportMemApps:
		gLog.Println(LvDEBUG, "MsgReportMemApps")
		deliverSessionRsp(wsSess, ctx.msg[openP2PHeaderSize:])
	case MsgReportResponse:
		gLog.Println(LvDEBUG, "MsgReportResponse")
		deliverSessionRsp(wsSess, ctx.msg[openP2PHeaderSize:])
	case MsgReportConnect:
		req := ReportConnect{}
		err = json.Unmarshal(ctx.msg[openP2PHeaderSize:], &req)
		if err != nil {
			gLog.Printf(LvERROR, "wrong MsgReportConnect:%s", err)
			return err
		}
		resultMtx.Lock()
		connectResult[req.Error]++
		if req.Error == "" {
			gLog.Println(LvINFO, "MsgReportConnect OK:", wsSess.node, string(ctx.msg[openP2PHeaderSize:]))
			connectResult["totalP2PConnectOK"]++
		} else {
			gLog.Println(LvERROR, "MsgReportConnect Error:", wsSess.node, string(ctx.msg[openP2PHeaderSize:]))
			wsSess.failNodes.Store(nodeNameToID(req.PeerNode), time.Now())
		}
		resultMtx.Unlock()
	default:
		return nil
	}
	return nil
}

func init() {
	connectResult = make(map[string]int)
}
