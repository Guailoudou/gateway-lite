package main

import (
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var (
	gWSSessionMgr *sessionMgr
	gHandler      *msgHandler
	gToken        uint64
	gUser         string
	gPassword     string
)

func main() {
	// https://pkg.go.dev/net/http/pprof
	go func() {
		log.Println(http.ListenAndServe("0.0.0.0:6060", nil))
	}()

	gLog = NewLogger(filepath.Dir(os.Args[0]), "openp2p", LvINFO, 1*1024*1024, LogFileAndConsole)
	rand.Seed(time.Now().UnixNano())
	if err := parseParams(); err != nil {
		gLog.Println(LvERROR, err)
		return
	}
	gHandler = &msgHandler{
		handlers: make(map[uint16]handlerInterface),
	}
	login := loginHandler{}
	gHandler.registerHandler(MsgLogin, &login)
	gHandler.registerHandler(MsgHeartbeat, &login)
	gHandler.registerHandler(MsgPush, &pushHandler{})
	gHandler.registerHandler(MsgRelay, &relayHandler{})
	gHandler.registerHandler(MsgReport, &reportHandler{})
	gHandler.registerHandler(MsgQuery, &queryHandler{})
	gHandler.registerHandler(MsgSDWAN, &sdwanHandler{})
	nat := natHandler{}
	gHandler.registerHandler(MsgNATDetect, &nat)
	for i := 0; i < 16; i++ {
		go gHandler.handleMessage()
	}
	initStun()
	gWSSessionMgr = NewSessionMgr()
	go gWSSessionMgr.run()
	runWeb()
	forever := make(chan bool)
	<-forever
}

func initStun() {
	go tcpServer(NATDetectPort1)
	go tcpServer(NATDetectPort2)

	udpPorts := []int{NATDetectPort1, NATDetectPort2, UDPPort1, UDPPort2}
	for _, port := range udpPorts {
		if _, err := newUDPServer(&net.UDPAddr{IP: net.IPv4zero, Port: port}); err != nil {
			gLog.Printf(LvERROR, "listen udp %d failed: %s", port, err)
		}
	}
	gLog.Printf(LvINFO, "listen STUN UDP on: %v", udpPorts)
}

func parseParams() error {
	gUser = strings.TrimSpace(os.Getenv("OPENP2P_USER"))
	gPassword = os.Getenv("OPENP2P_PASSWORD")
	tokenStr := strings.TrimSpace(os.Getenv("OPENP2P_TOKEN"))
	if tokenStr != "" {
		parsed, err := strconv.ParseUint(tokenStr, 10, 64)
		if err != nil || parsed == 0 {
			return fmt.Errorf("invalid OPENP2P_TOKEN: %q", tokenStr)
		}
		if gUser == "" {
			gUser = "gldoffice"
		}
		gToken = parsed
		if gPassword != "" {
			JWTSecret = gUser + gPassword + "@openp2p.cn"
		} else {
			JWTSecret = fmt.Sprintf("%s:%d@openp2p.cn", gUser, gToken)
		}
		gLog.Println(LvINFO, "TOKEN:", gToken)
		return nil
	}
	if gUser == "" || gPassword == "" {
		return ErrUserOrPwdNotSet
	}
	gToken = nodeNameToID(gUser + gPassword)
	gLog.Println(LvINFO, "TOKEN:", gToken)
	JWTSecret = gUser + gPassword + "@openp2p.cn"
	return nil
}
