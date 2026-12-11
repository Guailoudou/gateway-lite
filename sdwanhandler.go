package main

import (
	"bytes"
	"encoding/binary"
	"errors"
)

type sdwanHandler struct {
}

func (h *sdwanHandler) handleMessage(ctx *msgContext) error {
	if len(ctx.msg) < openP2PHeaderSize {
		return errors.New("short sdwan message")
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
	case MsgSDWANInfoReq:
		// gateway-lite does not host cloud SD-WAN topology; explicitly respond with Enable=0
		// so openp2p >= 3.25 decodes SD-WAN as disabled instead of defaulting Enable to 1.
		return wsSess.write(MsgSDWAN, MsgSDWANInfoRsp, &SDWANInfo{Enable: 0})
	default:
		return nil
	}
}
