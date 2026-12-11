package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"
)

type loginHandler struct {
}

func (h *loginHandler) handleMessage(ctx *msgContext) error {
	if len(ctx.msg) < openP2PHeaderSize {
		return errors.New("short message")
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
	switch head.MainType {
	case MsgLogin:
		rsp := LoginRsp{}
		err = json.Unmarshal(ctx.msg[openP2PHeaderSize:], &rsp)
		if err != nil {
			wsSess.close()
			gLog.Printf(LvERROR, "wrong login response:%s", err)
			return err
		}
		if rsp.Error != 0 {
			wsSess.close()
			gLog.Printf(LvERROR, "login error:%d", rsp.Error)
		} else {
			gLog.Printf(LvINFO, "%s login ok", wsSess.node)
		}
	case MsgHeartbeat:
		wsSess.activeTime = time.Now()
		// openp2p >= 3.9.0 expects an 8-byte little-endian UnixNano server timestamp
		// for clock offset (dt) calculation and synchronized hole punching (PunchTs).
		var tsBuf [8]byte
		binary.LittleEndian.PutUint64(tsBuf[:], uint64(time.Now().UnixNano()))
		wsSess.writeRaw(MsgHeartbeat, 0, tsBuf[:])
	default:
		return nil
	}
	return nil
}
