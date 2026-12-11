package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openp2p-cn/totp"
)

func init() {
	if gLog == nil {
		gLog = NewLogger(os.TempDir(), "openp2p-test", LvERROR, 1024*1024, LogConsole)
	}
}

func initTestGateway(t *testing.T) *sessionMgr {
	t.Helper()
	if gLog == nil {
		gLog = NewLogger(os.TempDir(), "openp2p-test", LvERROR, 1024*1024, LogConsole)
	}
	mgr := NewSessionMgr()
	gWSSessionMgr = mgr
	return mgr
}

func newTestSession(node, user string, token uint64) *wssSession {
	return &wssSession{
		node:       node,
		user:       user,
		token:      token,
		nodeID:     nodeNameToID(node),
		version:    OpenP2PVersion,
		majorVer:   parseMajorVer(OpenP2PVersion),
		writeCh:    make(chan []byte, 32),
		rspCh:      make(chan []byte, 8),
		done:       make(chan struct{}),
		running:    1,
		activeTime: time.Now(),
		relayTime:  time.Now().Add(-2 * time.Hour),
	}
}

func readQueuedMsg(t *testing.T, sess *wssSession) (openP2PHeader, []byte) {
	t.Helper()
	select {
	case raw := <-sess.writeCh:
		if len(raw) < openP2PHeaderSize {
			t.Fatalf("short queued message: %d bytes", len(raw))
		}
		head, err := decodeHeader(raw[:openP2PHeaderSize])
		if err != nil {
			t.Fatalf("decode header failed: %v", err)
		}
		return *head, raw[openP2PHeaderSize:]
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for message on session %s", sess.node)
		return openP2PHeader{}, nil
	}
}

func buildPushPacket(t *testing.T, subType uint16, from, to uint64, payload interface{}) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal push payload failed: %v", err)
	}
	pushBuf := new(bytes.Buffer)
	if err := binary.Write(pushBuf, binary.LittleEndian, PushHeader{From: from, To: to}); err != nil {
		t.Fatalf("encode push header failed: %v", err)
	}
	pushBuf.Write(body)
	msg, err := newMessageWithBuff(MsgPush, subType, pushBuf.Bytes())
	if err != nil {
		t.Fatalf("build push message failed: %v", err)
	}
	return msg
}

func TestHeartbeatReturnsNanoTimestamp(t *testing.T) {
	initTestGateway(t)
	sess := newTestSession("node-hb-0001", "user1", 123456)
	req, err := newMessageWithBuff(MsgHeartbeat, 0, nil)
	if err != nil {
		t.Fatalf("newMessageWithBuff: %v", err)
	}
	before := time.Now().UnixNano()
	h := &loginHandler{}
	if err := h.handleMessage(&msgContext{sess: sess, msg: req}); err != nil {
		t.Fatalf("heartbeat handleMessage failed: %v", err)
	}
	after := time.Now().UnixNano()

	head, payload := readQueuedMsg(t, sess)
	if head.MainType != MsgHeartbeat || head.SubType != 0 {
		t.Fatalf("unexpected header: %+v", head)
	}
	if len(payload) != 8 {
		t.Fatalf("expected 8-byte timestamp payload, got %d bytes", len(payload))
	}
	ts := int64(binary.LittleEndian.Uint64(payload))
	if ts < before || ts > after {
		t.Fatalf("timestamp %d out of range [%d, %d]", ts, before, after)
	}
}

func TestReportBasicRepliesAndUpdatesSession(t *testing.T) {
	initTestGateway(t)
	sess := newTestSession("node-rep-001", "user1", 123456)
	reqBody := ReportBasic{
		OS:              "windows",
		Mac:             "aa:bb:cc:dd:ee:ff",
		LanIP:           "192.168.1.42",
		HasIPv4:         1,
		HasUPNPorNATPMP: 1,
		PublicIPPort:    27188,
		IPv6:            "240e::1",
		Version:         "3.25.11",
	}
	msg, err := newMessage(MsgReport, MsgReportBasic, &reqBody)
	if err != nil {
		t.Fatalf("newMessage: %v", err)
	}
	h := &reportHandler{}
	if err := h.handleMessage(&msgContext{sess: sess, msg: msg}); err != nil {
		t.Fatalf("reportHandler failed: %v", err)
	}
	if sess.lanIP != "192.168.1.42" || sess.publicIPPort != 27188 || sess.IPv6 != "240e::1" || sess.majorVer != 3 {
		t.Fatalf("session fields not updated: lanIP=%s port=%d ipv6=%s major=%d", sess.lanIP, sess.publicIPPort, sess.IPv6, sess.majorVer)
	}
	head, _ := readQueuedMsg(t, sess)
	if head.MainType != MsgReport || head.SubType != MsgReportBasicRsp {
		t.Fatalf("expected MsgReportBasicRsp, got %+v", head)
	}
}

func TestNATHandlerUDPAndPublicIPEcho(t *testing.T) {
	initTestGateway(t)

	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	defer serverConn.Close()

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientConn.Close()

	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	defer echoConn.Close()

	clientAddr := clientConn.LocalAddr().(*net.UDPAddr)
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	h := &natHandler{}

	// 1. MsgNAT replies to sender address with sender's port
	natMsg, _ := newMessage(MsgNATDetect, MsgNAT, nil)
	if err := h.handleMessage(&msgContext{
		sess: &UDPSession{conn: serverConn, ra: clientAddr},
		msg:  natMsg,
	}); err != nil {
		t.Fatalf("MsgNAT failed: %v", err)
	}
	buf := make([]byte, 1024)
	clientConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := clientConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read MsgNAT response: %v", err)
	}
	var natRsp NatDetectRsp
	if err := json.Unmarshal(buf[openP2PHeaderSize:n], &natRsp); err != nil {
		t.Fatalf("unmarshal MsgNAT response: %v", err)
	}
	if natRsp.IP != "127.0.0.1" || natRsp.Port != clientAddr.Port || natRsp.IsPublicIP != 0 {
		t.Fatalf("unexpected MsgNAT response: %+v", natRsp)
	}

	// 2. MsgPublicIP echoes to EchoPort with IsPublicIP=1
	pubMsg, _ := newMessage(MsgNATDetect, MsgPublicIP, NatDetectReq{EchoPort: echoAddr.Port})
	if err := h.handleMessage(&msgContext{
		sess: &UDPSession{conn: serverConn, ra: clientAddr},
		msg:  pubMsg,
	}); err != nil {
		t.Fatalf("MsgPublicIP failed: %v", err)
	}
	echoConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = echoConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read MsgPublicIP echo: %v", err)
	}
	var pubRsp NatDetectRsp
	if err := json.Unmarshal(buf[openP2PHeaderSize:n], &pubRsp); err != nil {
		t.Fatalf("unmarshal MsgPublicIP response: %v", err)
	}
	if pubRsp.IP != "127.0.0.1" || pubRsp.Port != echoAddr.Port || pubRsp.IsPublicIP != 1 {
		t.Fatalf("unexpected MsgPublicIP response: %+v", pubRsp)
	}
}

func TestQueryPeerInfoReturnsLanIPAndIsolatesIPv6(t *testing.T) {
	mgr := initTestGateway(t)
	alice := newTestSession("node-alice01", "user1", 111111)
	bob := newTestSession("node-bob0001", "user1", 222222)
	bob.IPv4 = "203.0.113.10"
	bob.lanIP = "10.0.0.8"
	bob.IPv6 = "240e::88"
	bob.hasIPv4 = 1
	bob.natType = NATCone
	mgr.allSessions[alice.nodeID] = alice
	mgr.allSessions[bob.nodeID] = bob

	h := &queryHandler{}

	// Query with exact token -> IPv6 included, LanIP & PeerNode populated
	reqExact, _ := newMessage(MsgQuery, MsgQueryPeerInfoReq, &QueryPeerInfoReq{Token: bob.token, PeerNode: bob.node})
	if err := h.handleMessage(&msgContext{sess: alice, msg: reqExact}); err != nil {
		t.Fatalf("query exact token failed: %v", err)
	}
	_, body := readQueuedMsg(t, alice)
	var rsp QueryPeerInfoRsp
	if err := json.Unmarshal(body, &rsp); err != nil {
		t.Fatalf("unmarshal rsp: %v", err)
	}
	if rsp.Online != 1 || rsp.PeerNode != bob.node || rsp.LanIP != "10.0.0.8" || rsp.IPv6 != "240e::88" {
		t.Fatalf("unexpected exact-token rsp: %+v", rsp)
	}

	// Query with TOTP relay token -> IPv6 hidden
	totpGen := totp.TOTP{Step: totp.RelayTOTPStep}
	totpToken := totpGen.Gen(bob.token, time.Now().Unix())
	reqTOTP, _ := newMessage(MsgQuery, MsgQueryPeerInfoReq, &QueryPeerInfoReq{Token: totpToken, PeerNode: bob.node})
	if err := h.handleMessage(&msgContext{sess: alice, msg: reqTOTP}); err != nil {
		t.Fatalf("query totp token failed: %v", err)
	}
	_, body = readQueuedMsg(t, alice)
	rsp = QueryPeerInfoRsp{}
	if err := json.Unmarshal(body, &rsp); err != nil {
		t.Fatalf("unmarshal totp rsp: %v", err)
	}
	if rsp.Online != 1 || rsp.LanIP != "10.0.0.8" || rsp.IPv6 != "" {
		t.Fatalf("expected IPv6 hidden for TOTP token, got: %+v", rsp)
	}

	// Query with invalid token -> still sends Online=0 response instead of stalling client
	reqBad, _ := newMessage(MsgQuery, MsgQueryPeerInfoReq, &QueryPeerInfoReq{Token: 999999, PeerNode: bob.node})
	if err := h.handleMessage(&msgContext{sess: alice, msg: reqBad}); err == nil {
		t.Fatalf("expected error on invalid token")
	}
	_, body = readQueuedMsg(t, alice)
	rsp = QueryPeerInfoRsp{}
	_ = json.Unmarshal(body, &rsp)
	if rsp.Online != 0 || rsp.PeerNode != bob.node {
		t.Fatalf("expected Online=0 reply on denied query, got %+v", rsp)
	}
}

func TestPushHandlerV325MessagesAndMultiPeerPermissions(t *testing.T) {
	mgr := initTestGateway(t)
	nodeA := newTestSession("node-push-a1", "user1", 1001)
	nodeB := newTestSession("node-push-b1", "user2", 2002)
	nodeC := newTestSession("node-push-c1", "user3", 3003)
	nodeD := newTestSession("node-push-d1", "user4", 4004)
	mgr.allSessions[nodeA.nodeID] = nodeA
	mgr.allSessions[nodeB.nodeID] = nodeB
	mgr.allSessions[nodeC.nodeID] = nodeC
	mgr.allSessions[nodeD.nodeID] = nodeD

	// Grant A<->B and A<->C independently (must NOT overwrite each other)
	mgr.grantPushPermission(nodeA.nodeID, nodeB.nodeID, time.Minute)
	mgr.grantPushPermission(nodeA.nodeID, nodeC.nodeID, time.Minute)

	h := &pushHandler{}

	// 1. A -> B MsgPushServerSideSaveMemApp succeeds even after granting A -> C
	saveMem := buildPushPacket(t, MsgPushServerSideSaveMemApp, nodeA.nodeID, nodeB.nodeID, &ServerSideSaveMemApp{
		From:     nodeA.node,
		Node:     nodeB.node,
		TunnelID: 42,
		AppID:    99,
	})
	if err := h.handleMessage(&msgContext{sess: nodeA, msg: saveMem}); err != nil {
		t.Fatalf("MsgPushServerSideSaveMemApp A->B failed: %v", err)
	}
	headB, _ := readQueuedMsg(t, nodeB)
	if headB.MainType != MsgPush || headB.SubType != MsgPushServerSideSaveMemApp {
		t.Fatalf("nodeB did not receive MsgPushServerSideSaveMemApp: %+v", headB)
	}
	_, _ = readQueuedMsg(t, nodeA) // MsgPushRsp

	// 2. A -> C MsgPushSpecTunnel succeeds
	specMsg := buildPushPacket(t, MsgPushSpecTunnel, nodeA.nodeID, nodeC.nodeID, &SpecTunnel{TunnelIndex: 1})
	if err := h.handleMessage(&msgContext{sess: nodeA, msg: specMsg}); err != nil {
		t.Fatalf("MsgPushSpecTunnel A->C failed: %v", err)
	}
	headC, _ := readQueuedMsg(t, nodeC)
	if headC.SubType != MsgPushSpecTunnel {
		t.Fatalf("nodeC did not receive MsgPushSpecTunnel: %+v", headC)
	}
	_, _ = readQueuedMsg(t, nodeA)

	// 3. Unauthorized D -> B MsgPushServerSideSaveMemApp must be denied
	unauthMsg := buildPushPacket(t, MsgPushServerSideSaveMemApp, nodeD.nodeID, nodeB.nodeID, &ServerSideSaveMemApp{
		From: nodeD.node,
	})
	if err := h.handleMessage(&msgContext{sess: nodeD, msg: unauthMsg}); err == nil {
		t.Fatalf("expected unauthorized push D->B to fail")
	}
	_, rspBody := readQueuedMsg(t, nodeD)
	var pushRsp PushRsp
	_ = json.Unmarshal(rspBody, &pushRsp)
	if pushRsp.Error == 0 {
		t.Fatalf("expected non-zero PushRsp.Error for unauthorized push")
	}
}

func TestRelayHandlerExcludeNodesAndOfflineReply(t *testing.T) {
	mgr := initTestGateway(t)
	reqSess := newTestSession("node-req-001", "user1", 1001)
	reqSess.IPv4 = "198.51.100.1"
	reqSess.natType = NATSymmetric

	peerSess := newTestSession("node-peer-01", "user1", 1001)
	peerSess.IPv4 = "198.51.100.2"
	peerSess.natType = NATSymmetric

	relayCone := newTestSession("node-relay01", "user1", 1001)
	relayCone.IPv4 = "198.51.100.3"
	relayCone.natType = NATCone
	relayCone.hasIPv4 = 0

	relayPub := newTestSession("node-relay02", "user1", 1001)
	relayPub.IPv4 = "198.51.100.4"
	relayPub.natType = NATCone
	relayPub.hasIPv4 = 1

	mgr.allSessions[reqSess.nodeID] = reqSess
	mgr.allSessions[relayCone.nodeID] = relayCone
	mgr.allSessions[relayPub.nodeID] = relayPub

	h := &relayHandler{}

	// 1. Offline peer -> must still reply with empty RelayNodeRsp (avoid 10s client timeout)
	msgOffline, _ := newMessage(MsgRelay, MsgRelayNodeReq, &RelayNodeReq{PeerNode: peerSess.node})
	if err := h.handleMessage(&msgContext{sess: reqSess, msg: msgOffline}); err != nil {
		t.Fatalf("offline relay request returned error: %v", err)
	}
	head, body := readQueuedMsg(t, reqSess)
	if head.MainType != MsgRelay || head.SubType != MsgRelayNodeRsp {
		t.Fatalf("expected MsgRelayNodeRsp on offline peer, got %+v", head)
	}
	var rsp RelayNodeRsp
	_ = json.Unmarshal(body, &rsp)
	if rsp.RelayName != "" {
		t.Fatalf("expected empty RelayName for offline peer, got %q", rsp.RelayName)
	}

	// Bring peer online
	mgr.allSessions[peerSess.nodeID] = peerSess

	// 2. Exclude node-relay01 -> must pick node-relay02
	msgExcl, _ := newMessage(MsgRelay, MsgRelayNodeReq, &RelayNodeReq{
		PeerNode:     peerSess.node,
		ExcludeNodes: "node-relay01, other-node",
	})
	if err := h.handleMessage(&msgContext{sess: reqSess, msg: msgExcl}); err != nil {
		t.Fatalf("relay exclude failed: %v", err)
	}
	_, body = readQueuedMsg(t, reqSess)
	rsp = RelayNodeRsp{}
	_ = json.Unmarshal(body, &rsp)
	if rsp.RelayName != "node-relay02" || rsp.RelayToken == 0 {
		t.Fatalf("expected node-relay02, got %+v", rsp)
	}

	// 3. When failNum > MaxDirectTry, prefer public IP node even if cone node is older/more idle
	relayCone.relayTime = time.Now().Add(-10 * time.Hour)
	relayPub.relayTime = time.Now().Add(-5 * time.Minute)
	for i := 0; i <= MaxDirectTry+1; i++ {
		reqSess.failNodes.Store(uint64(i+1), time.Now())
	}
	msgPub, _ := newMessage(MsgRelay, MsgRelayNodeReq, &RelayNodeReq{PeerNode: peerSess.node})
	if err := h.handleMessage(&msgContext{sess: reqSess, msg: msgPub}); err != nil {
		t.Fatalf("relay prefer public failed: %v", err)
	}
	_, body = readQueuedMsg(t, reqSess)
	rsp = RelayNodeRsp{}
	_ = json.Unmarshal(body, &rsp)
	if rsp.RelayName != "node-relay02" {
		t.Fatalf("expected public relay node-relay02 after >MaxDirectTry failures, got %+v", rsp)
	}
}

func TestSDWANHandlerReturnsExplicitDisabled(t *testing.T) {
	initTestGateway(t)
	sess := newTestSession("node-sdwan01", "user1", 123456)
	req, _ := newMessage(MsgSDWAN, MsgSDWANInfoReq, nil)
	h := &sdwanHandler{}
	if err := h.handleMessage(&msgContext{sess: sess, msg: req}); err != nil {
		t.Fatalf("sdwanHandler failed: %v", err)
	}
	head, body := readQueuedMsg(t, sess)
	if head.MainType != MsgSDWAN || head.SubType != MsgSDWANInfoRsp {
		t.Fatalf("unexpected sdwan header: %+v", head)
	}
	if !strings.Contains(string(body), `"enable":0`) {
		t.Fatalf("expected explicit \"enable\":0 in SDWANInfo JSON, got: %s", string(body))
	}
	// Verify openp2p's decodeSDWANInfo semantics (starts with Enable: 1)
	decoded := SDWANInfo{Enable: 1}
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("unmarshal SDWANInfo: %v", err)
	}
	if decoded.Enable != 0 {
		t.Fatalf("expected decoded Enable=0, got %d", decoded.Enable)
	}
}

func TestWssSessionConcurrentWriteAndCloseNoPanic(t *testing.T) {
	initTestGateway(t)
	sess := newTestSession("node-race-01", "user1", 123456)
	gWSSessionMgr.allSessions[sess.nodeID] = sess

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = sess.write(MsgHeartbeat, 0, nil)
				_ = sess.writeRaw(MsgHeartbeat, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
				_ = sess.writeBuff([]byte{0, 0, 0, 0, 1, 0, 0, 0})
			}
		}()
	}
	go func() {
		time.Sleep(time.Millisecond)
		_ = sess.close()
		_ = sess.close() // idempotent
	}()
	wg.Wait()
	if sess.isRunning() {
		t.Fatalf("session should not be running after close")
	}
}

func TestExtractClientIP(t *testing.T) {
	if got := extractClientIP("203.0.113.5:54321", "1.2.3.4"); got != "203.0.113.5" {
		t.Fatalf("expected public IPv4 from remoteAddr, got %q", got)
	}
	if got := extractClientIP("[240e::1]:54321", "203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("expected fallback to query ipv4 for IPv6 remote, got %q", got)
	}
	if got := extractClientIP("127.0.0.1:54321", "203.0.113.9"); got != "203.0.113.9" {
		t.Fatalf("expected fallback to query ipv4 for loopback remote, got %q", got)
	}
}
