package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

type wssSession struct {
	conn            *websocket.Conn
	wsMtx           sync.Mutex // avoid concurrent write to websocket connection
	writeCh         chan []byte
	rspCh           chan []byte
	done            chan struct{}
	closeOnce       sync.Once
	running         int32
	node            string
	shareBandWidth  int
	user            string
	token           uint64
	nodeID          uint64
	natType         int
	os              string
	lanIP           string
	hasUPNPorNATPMP int
	hasIPv4         int
	publicIPPort    int
	IPv4            string
	IPv6            string
	mac             string
	version         string
	majorVer        int
	activeTime      time.Time
	relayTime       time.Time
	failNodes       sync.Map
}

var upGrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type sessionMgr struct {
	allSessions    map[uint64]*wssSession
	allSessionsMtx sync.RWMutex
	pushPermission sync.Map
}

func NewSessionMgr() *sessionMgr {
	return &sessionMgr{allSessions: make(map[uint64]*wssSession)}
}

func (mgr *sessionMgr) grantPushPermission(from, to uint64, ttl time.Duration) {
	exp := time.Now().Add(ttl)
	mgr.pushPermission.Store(pushPair{from: from, to: to}, exp)
	mgr.pushPermission.Store(pushPair{from: to, to: from}, exp)
}

func (mgr *sessionMgr) hasPushPermission(from, to uint64) bool {
	key := pushPair{from: from, to: to}
	v, ok := mgr.pushPermission.Load(key)
	if !ok {
		return false
	}
	exp, ok := v.(time.Time)
	if !ok || !exp.After(time.Now()) {
		mgr.pushPermission.Delete(key)
		return false
	}
	return true
}

func (mgr *sessionMgr) clearPushPermission(nodeID uint64) {
	mgr.pushPermission.Range(func(k, v interface{}) bool {
		if pair, ok := k.(pushPair); ok && (pair.from == nodeID || pair.to == nodeID) {
			mgr.pushPermission.Delete(k)
		}
		return true
	})
}

func extractClientIP(remoteAddr, queryIPv4 string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
		return ip.To4().String()
	}
	if qIP := net.ParseIP(strings.TrimSpace(queryIPv4)); qIP != nil && qIP.To4() != nil {
		return qIP.To4().String()
	}
	return host
}

func (mgr *sessionMgr) run() {
	r := gin.New()
	r.Use(gin.Recovery())
	r.StaticFS("/files", gin.Dir("/var/openp2p", false))
	r.GET("/openp2p/v1/login", mgr.handleLogin) // deprecated
	r.GET("/api/v1/login", mgr.handleLogin)

	go r.RunTLS(fmt.Sprintf(":%d", WsPort), "api.crt", "api.key")
	if port2Str := strings.TrimSpace(os.Getenv("OPENP2P_WS_PORT2")); port2Str != "" {
		if port2, err := strconv.Atoi(port2Str); err == nil && port2 > 0 && port2 <= 65535 && port2 != WsPort {
			gLog.Printf(LvINFO, "listen alternative WS TLS port: %d", port2)
			go r.RunTLS(fmt.Sprintf(":%d", port2), "api.crt", "api.key")
		}
	}
	statTimer := time.NewTicker(time.Minute)

	for {
		select {
		case <-statTimer.C:
			if time.Now().Minute() == 0 && time.Now().Hour()%6 == 0 {
				mgr.allSessionsMtx.RLock()
				gLog.Println(LvINFO, "总览", fmt.Sprintf("在线客户端数量:%d\n连接汇总:%v", len(mgr.allSessions), connectResult))
				mgr.allSessionsMtx.RUnlock()
			}
		}
	}
}

func (mgr *sessionMgr) handleLogin(c *gin.Context) {
	node := c.Query("node")
	tokenStr := c.Query("token")
	version := c.Query("version")
	natTypeStr := c.Query("nattype")
	bwStr := c.Query("sharebandwidth")
	queryIPv4 := c.Query("ipv4")
	queryIPv6 := c.Query("ipv6")
	shareBw, _ := strconv.Atoi(bwStr)
	natType, _ := strconv.Atoi(natTypeStr)
	token, _ := strconv.ParseUint(tokenStr, 10, 64)
	gLog.Printf(LvINFO, "handle login:node=%s,natType=%s,bw=%d,version=%s", node, natTypeStr, shareBw, version)
	ws, err := upGrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		gLog.Printf(LvERROR, "%s:accept web socket failed:%s", node, err)
		return
	}

	ipv4 := extractClientIP(ws.RemoteAddr().String(), queryIPv4)
	sess := &wssSession{
		node:           node,
		user:           gUser,
		token:          token,
		shareBandWidth: shareBw,
		conn:           ws,
		IPv4:           ipv4,
		IPv6:           queryIPv6,
		writeCh:        make(chan []byte, 128),
		rspCh:          make(chan []byte, 16),
		done:           make(chan struct{}),
		running:        1,
		nodeID:         nodeNameToID(node),
		natType:        natType,
		version:        version,
		majorVer:       parseMajorVer(version),
		activeTime:     time.Now(),
		relayTime:      time.Now().AddDate(0, 0, -1),
	}
	if len(sess.node) < MinNodeNameLen {
		gLog.Println(LvERROR, ErrNodeTooShort)
		sess.writeSync(MsgLogin, 0, &LoginRsp{
			Error:  500,
			Detail: ErrNodeTooShort.Error(),
			Ts:     0,
		})
		ws.Close()
		return
	}
	if token != gToken {
		gLog.Println(LvERROR, "Invalid token:", token)
		sess.writeSync(MsgLogin, 0, &LoginRsp{
			Error:  600,
			Detail: "Invalid token",
			Ts:     0,
		})
		ws.Close()
		return
	}
	mgr.allSessionsMtx.Lock()
	mgr.allSessions[sess.nodeID] = sess
	mgr.allSessionsMtx.Unlock()
	gLog.Println(LvDEBUG, sess)
	gLog.Println(LvINFO, "client login success:", sess.node)
	// TODO: use epoll for large numbers of connections
	go sess.writeLoop()
	go sess.readLoop()
	sess.write(MsgLogin, 0, &LoginRsp{
		Error:         0,
		Ts:            time.Now().Unix(),
		User:          sess.user,
		Token:         sess.token,
		Node:          sess.node,
		LoginMaxDelay: 5,
	})
}

func (sess *wssSession) isRunning() bool {
	return atomic.LoadInt32(&sess.running) == 1
}

func (sess *wssSession) writeLoop() {
	for {
		select {
		case msg := <-sess.writeCh:
			sess.wsMtx.Lock()
			err := sess.conn.WriteMessage(websocket.BinaryMessage, msg)
			sess.wsMtx.Unlock()
			if err != nil {
				gLog.Printf(LvERROR, "session %s write failed:%s", sess.node, err)
				sess.close()
				return
			}
		case <-sess.done:
			return
		}
	}
}

func (sess *wssSession) readLoop() {
	for {
		sess.conn.SetReadDeadline(time.Now().Add(NetworkHeartbeatTime + time.Second*5))
		t, msg, err := sess.conn.ReadMessage()
		if err != nil {
			gLog.Printf(LvERROR, "%s,%d read error %s, offline", sess.node, sess.nodeID, err)
			sess.close()
			break
		}
		if t == websocket.BinaryMessage {
			MsgQueue <- &msgContext{
				sess: sess,
				msg:  msg,
			}
		}
	}
}

func (sess *wssSession) close() error {
	var err error
	sess.closeOnce.Do(func() {
		atomic.StoreInt32(&sess.running, 0)
		if sess.done != nil {
			close(sess.done)
		}
		if sess.conn != nil {
			err = sess.conn.Close()
		}
		if gWSSessionMgr != nil {
			gWSSessionMgr.allSessionsMtx.Lock()
			// sometimes the new ws session has replaced the old one, DO NOT delete it.
			if s, ok := gWSSessionMgr.allSessions[sess.nodeID]; ok && s == sess {
				delete(gWSSessionMgr.allSessions, sess.nodeID)
			}
			gWSSessionMgr.allSessionsMtx.Unlock()
			gWSSessionMgr.clearPushPermission(sess.nodeID)
		}
	})
	return err
}

func (sess *wssSession) enqueue(msg []byte) error {
	if !sess.isRunning() {
		return nil
	}
	select {
	case sess.writeCh <- msg:
	case <-sess.done:
	default:
		gLog.Printf(LvWARN, "session %s writeCh full, drop msg", sess.node)
	}
	return nil
}

func (sess *wssSession) write(mainType uint16, subType uint16, packet interface{}) error {
	msg, err := newMessage(mainType, subType, packet)
	if err != nil {
		return err
	}
	return sess.enqueue(msg)
}

func (sess *wssSession) writeRaw(mainType uint16, subType uint16, payload []byte) error {
	msg, err := newMessageWithBuff(mainType, subType, payload)
	if err != nil {
		return err
	}
	return sess.enqueue(msg)
}

func (sess *wssSession) writeSync(mainType uint16, subType uint16, packet interface{}) error {
	msg, err := newMessage(mainType, subType, packet)
	if err != nil {
		return err
	}
	if sess.isRunning() && sess.conn != nil {
		sess.wsMtx.Lock()
		if err := sess.conn.WriteMessage(websocket.BinaryMessage, msg); err != nil {
			gLog.Printf(LvERROR, "session %s write failed:%s", sess.node, err)
		}
		sess.wsMtx.Unlock()
	}
	return nil
}

func (sess *wssSession) writeBuff(buff []byte) error {
	return sess.enqueue(buff)
}
