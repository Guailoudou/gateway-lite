package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/openp2p-cn/totp"
)

type relayHandler struct {
}

func parseExcludeNodes(raw string) map[string]struct{} {
	exclude := make(map[string]struct{})
	if raw == "" {
		return exclude
	}
	for _, item := range strings.Split(raw, ",") {
		name := strings.TrimSpace(item)
		if name != "" {
			exclude[name] = struct{}{}
		}
	}
	return exclude
}

func (h *relayHandler) handleMessage(ctx *msgContext) error {
	if len(ctx.msg) < openP2PHeaderSize {
		return errors.New("short relay message")
	}
	head := openP2PHeader{}
	err := binary.Read(bytes.NewReader(ctx.msg[:openP2PHeaderSize]), binary.LittleEndian, &head)
	if err != nil {
		return err
	}
	reqSess, ok := ctx.sess.(*wssSession)
	if !ok {
		gLog.Println(LvERROR, "interface conversion error")
		return errors.New("interface conversion error")
	}
	switch head.SubType {
	case MsgRelayNodeReq:
		req := RelayNodeReq{}
		err = json.Unmarshal(ctx.msg[openP2PHeaderSize:], &req)
		if err != nil {
			gLog.Printf(LvERROR, "wrong RelayNodeReq:%s", err)
			return err
		}
		var relayNodeName string
		var relayNodeToken uint64
		relayMode := "private"
		peerNodeID := nodeNameToID(req.PeerNode)
		excludeNodes := parseExcludeNodes(req.ExcludeNodes)

		gWSSessionMgr.allSessionsMtx.Lock()
		peerSess, ok := gWSSessionMgr.allSessions[peerNodeID]
		if !ok {
			gWSSessionMgr.allSessionsMtx.Unlock()
			gLog.Printf(LvERROR, "request relay node error: %s offline", req.PeerNode)
			reqSess.write(MsgRelay, MsgRelayNodeRsp, &RelayNodeRsp{Mode: relayMode})
			return nil
		}
		peerIP := peerSess.IPv4
		gLog.Printf(LvINFO, "searching relay node: %s:%s---%s:%s (exclude=%s)", reqSess.node, reqSess.IPv4, req.PeerNode, peerIP, req.ExcludeNodes)

		// count recent failed direct/relay attempts within 1h
		failNum := 0
		cutoff := time.Now().Add(-time.Hour)
		reqSess.failNodes.Range(func(k, v interface{}) bool {
			ts := v.(time.Time)
			if ts.After(cutoff) {
				failNum++
				if failNum > MaxDirectTry {
					return false
				}
			}
			return true
		})
		preferPublic := failNum > MaxDirectTry
		if preferPublic {
			gLog.Println(LvINFO, "force search PUBLIC IP NODE")
		}

		var publicCandidate *wssSession
		var anyCandidate *wssSession
		for _, sess := range gWSSessionMgr.allSessions {
			if sess.nodeID == reqSess.nodeID || sess.nodeID == peerNodeID {
				continue
			}
			if _, excluded := excludeNodes[sess.node]; excluded {
				continue
			}
			if reqSess.majorVer != sess.majorVer {
				continue
			}
			if sess.user != reqSess.user || sess.natType == NATSymmetric {
				continue
			}
			// skip nodes sharing the same egress IPv4 as requester or peer
			if sess.IPv4 != "" && (sess.IPv4 == reqSess.IPv4 || sess.IPv4 == peerIP) {
				continue
			}
			if sess.hasIPv4 == 1 || sess.hasUPNPorNATPMP == 1 {
				if publicCandidate == nil || sess.relayTime.Before(publicCandidate.relayTime) {
					publicCandidate = sess
				}
			}
			if anyCandidate == nil || sess.relayTime.Before(anyCandidate.relayTime) {
				anyCandidate = sess
			}
		}

		var relaySess *wssSession
		if preferPublic && publicCandidate != nil {
			relaySess = publicCandidate
		} else if publicCandidate != nil && anyCandidate != nil && publicCandidate.relayTime.Before(time.Now().Add(-30*time.Minute)) {
			relaySess = publicCandidate
		} else if anyCandidate != nil {
			relaySess = anyCandidate
		}

		if relaySess != nil {
			relayNodeName = relaySess.node
			t := totp.TOTP{Step: totp.RelayTOTPStep}
			relayNodeToken = t.Gen(relaySess.token, time.Now().Unix())
			relaySess.relayTime = time.Now()
			if relaySess.user != reqSess.user {
				relayMode = "public"
			}
			gLog.Printf(LvINFO, "got %s relay node %s:%d", relayMode, relayNodeName, relayNodeToken)
		} else {
			gLog.Printf(LvINFO, "no available relay node")
		}
		gWSSessionMgr.allSessionsMtx.Unlock()

		rsp := RelayNodeRsp{
			Mode:       relayMode,
			RelayName:  relayNodeName,
			RelayToken: relayNodeToken,
		}
		reqSess.write(MsgRelay, MsgRelayNodeRsp, &rsp)
	default:
		return nil
	}
	return nil
}
