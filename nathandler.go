package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
)

type natHandler struct {
}

func (h *natHandler) handleMessage(ctx *msgContext) error {
	if len(ctx.msg) < openP2PHeaderSize {
		return errors.New("short nat message")
	}
	head := openP2PHeader{}
	err := binary.Read(bytes.NewReader(ctx.msg[:openP2PHeaderSize]), binary.LittleEndian, &head)
	if err != nil {
		gLog.Println(LvERROR, "handle message process header error:", err)
		return err
	}
	sess, ok := ctx.sess.(*UDPSession)
	if !ok {
		gLog.Println(LvERROR, "interface conversion error")
		return errors.New("interface conversion error")
	}
	switch head.MainType {
	case MsgNATDetect:
		req := NatDetectReq{}
		if len(ctx.msg) > openP2PHeaderSize {
			if err = json.Unmarshal(ctx.msg[openP2PHeaderSize:], &req); err != nil {
				gLog.Println(LvERROR, "wrong NatDetectReq:", err)
				return err
			}
		}

		if head.SubType == MsgPublicIP {
			if req.EchoPort <= 0 || req.EchoPort > 65535 {
				return errors.New("invalid echoPort")
			}
			echoAddr := &net.UDPAddr{
				IP:   sess.ra.IP,
				Port: req.EchoPort,
			}
			natRsp := NatDetectRsp{
				IP:         sess.ra.IP.String(),
				Port:       req.EchoPort,
				IsPublicIP: 1,
			}
			return sess.writeTo(echoAddr, MsgNATDetect, MsgPublicIP, natRsp)
		}

		natRsp := NatDetectRsp{
			IP:         sess.ra.IP.String(),
			Port:       sess.ra.Port,
			IsPublicIP: 0,
		}
		return sess.write(MsgNATDetect, MsgNAT, natRsp)
	default:
		return nil
	}
}
