package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com"
	"github.com"
	"github.com"
)

//go:embed ebpf/tproxy_redir.bpf.o
var nativeBpfObj []byte

type bpfConfig struct {
	TproxyPort uint16
	DnsPort    uint16
	BypassMark uint32
	TproxyMark uint32
	LoIfindex  uint32
	LanIp      uint32
}

type natKey struct {
	ClientIP   uint32
	ClientPort uint16
	Proto      uint8
	Pad        uint8
}

type natVal struct {
	OrigDstIP   uint32
	OrigDstPort uint16
	ProxyPort   uint16
}

var (
	bpfMu       sync.RWMutex
	bpfColl     *ebpf.Collection
	bpfLinks    []link.Link
	ebpfTcpLn   net.Listener
	ebpfUdpConn *net.UDPConn
)

func getInterfaceIPv4(ifName string) net.IP {
	ief, err := net.InterfaceByName(ifName)
	if err != nil {
		return net.ParseIP("127.0.0.1").To4()
	}
	addrs, err := ief.Addrs()
	if err != nil {
		return net.ParseIP("127.0.0.1").To4()
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				return ip4
			}
		}
	}
	return net.ParseIP("127.0.0.1").To4()
}

func cleanupOldRoutingRules() {
	_ = exec.Command("nft", "delete", "table", "inet", "xbox_ebpf").Run()
	_ = exec.Command("ip", "rule", "del", "pref", "90").Run()
	_ = exec.Command("ip", "rule", "del", "pref", "91").Run()
	_ = exec.Command("ip", "rule", "del", "fwmark", "0x1000000", "lookup", "2024").Run()
	_ = exec.Command("ip", "route", "flush", "table", "2024").Run()
}

func syncBypassPids() {
	bpfMu.RLock()
	coll := bpfColl
	bpfMu.RUnlock()
	if coll == nil {
		return
	}
	pm := coll.Maps["bypass_pid_map"]
	if pm == nil {
		return
	}

	var val uint8 = 1
	selfPid := uint32(os.Getpid())
	_ = pm.Put(selfPid, val)

	cmdMu.Lock()
	if activeCmd != nil && activeCmd.Process != nil {
		childPid := uint32(activeCmd.Process.Pid)
		_ = pm.Put(childPid, val)
	}
	cmdMu.Unlock()
}

func lookupNatTarget(clientIP net.IP, clientPort int, proto uint8) (net.IP, uint16, bool) {
	ip4 := clientIP.To4()
	if ip4 == nil {
		return nil, 0, false
	}
	cIP := binary.NativeEndian.Uint32(ip4)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(clientPort))
	cPort := binary.NativeEndian.Uint16(portBuf[:])

	key := natKey{ClientIP: cIP, ClientPort: cPort, Proto: proto}
	var val natVal

	bpfMu.RLock()
	coll := bpfColl
	bpfMu.RUnlock()
	if coll == nil || coll.Maps["nat_map"] == nil {
		return nil, 0, false
	}
	if err := coll.Maps["nat_map"].Lookup(&key, &val); err != nil || val.OrigDstIP == 0 {
		return nil, 0, false
	}

	var dstIP [4]byte
	binary.NativeEndian.PutUint32(dstIP[:], val.OrigDstIP)
	var dstPortBuf [2]byte
	binary.NativeEndian.PutUint16(dstPortBuf[:], val.OrigDstPort)
	dstPort := binary.BigEndian.Uint16(dstPortBuf[:])

	return net.IPv4(dstIP[0], dstIP[1], dstIP[2], dstIP[3]), dstPort, true
}

func startEbpfRelays(listenPort int, socksPort int) {
	// 1. TCP Transparent Relay -> SOCKS5 127.0.0.1:7890
	if ln, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", listenPort)); err == nil {
		ebpfTcpLn = ln
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go handleEbpfTcpConn(c, socksPort)
			}
		}()
	} else {
		pushLogLine("eBPF TCP relay listen err: " + err.Error())
	}

	// 2. UDP Transparent Relay -> SOCKS5 UDP Associate 127.0.0.1:7890
	if uConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort}); err == nil {
		ebpfUdpConn = uConn
		go serveEbpfUdpRelay(uConn, socksPort)
	} else {
		pushLogLine("eBPF UDP relay listen err: " + err.Error())
	}
}

func handleEbpfTcpConn(client net.Conn, socksPort int) {
	defer client.Close()
	rAddr, ok := client.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	dstIP, dstPort, ok := lookupNatTarget(rAddr.IP, rAddr.Port, 6)
	if !ok {
		return
	}

	up, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", socksPort), 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	if _, err := up.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return
	}
	var greet [2]byte
	if _, err := io.ReadFull(up, greet[:]); err != nil || greet[0] != 0x05 {
		return
	}
	ip4 := dstIP.To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(dstPort >> 8), byte(dstPort)}
	if _, err := up.Write(req); err != nil {
		return
	}
	var rep [10]byte
	if _, err := io.ReadFull(up, rep[:]); err != nil || rep[1] != 0x00 {
		return
	}

	go func() {
		_, _ = io.Copy(up, client)
		_ = up.Close()
	}()
	_, _ = io.Copy(client, up)
}

type udpSession struct {
	tcpCtrl  net.Conn
	udpRelay *net.UDPConn
	lastSeen time.Time
}

func serveEbpfUdpRelay(lanConn *net.UDPConn, socksPort int) {
	sessions := map[string]*udpSession{}
	var mu sync.Mutex

	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()
			mu.Lock()
			for k, s := range sessions {
				if now.Sub(s.lastSeen) > 45*time.Second {
					_ = s.udpRelay.Close()
					_ = s.tcpCtrl.Close()
					delete(sessions, k)
				}
			}
			mu.Unlock()
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, cAddr, err := lanConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		dstIP, dstPort, ok := lookupNatTarget(cAddr.IP, cAddr.Port, 17)
		if !ok {
			continue
		}

		cKey := cAddr.String()
		mu.Lock()
		sess, exists := sessions[cKey]
		if exists {
			sess.lastSeen = time.Now()
		}
		mu.Unlock()

		if !exists {
			s, err := openSocks5UdpSession(socksPort, lanConn, cAddr)
			if err != nil {
				continue
			}
			mu.Lock()
			sessions[cKey] = s
			sess = s
			mu.Unlock()
		}

		ip4 := dstIP.To4()
		pkt := make([]byte, 10+n)
		pkt[3] = 0x01 // IPv4
		copy(pkt[4:8], ip4)
		binary.BigEndian.PutUint16(pkt[8:10], dstPort)
		copy(pkt[10:], buf[:n])
		_, _ = sess.udpRelay.Write(pkt)
	}
}

func openSocks5UdpSession(socksPort int, lanConn *net.UDPConn, clientAddr *net.UDPAddr) (*udpSession, error) {
	tcpCtrl, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", socksPort), 4*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := tcpCtrl.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = tcpCtrl.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(tcpCtrl, greet[:]); err != nil || greet[0] != 0x05 {
		_ = tcpCtrl.Close()
		return nil, err
	}
	// CMD 0x03 = UDP ASSOCIATE
	if _, err := tcpCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = tcpCtrl.Close()
		return nil, err
	}
	var rep [10]byte
	if _, err := io.ReadFull(tcpCtrl, rep[:]); err != nil || rep[1] != 0x00 {
		_ = tcpCtrl.Close()
		return nil, err
	}
	relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
	udpRelay, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: relayPort})
	if err != nil {
		_ = tcpCtrl.Close()
		return nil, err
	}

	sess := &udpSession{tcpCtrl: tcpCtrl, udpRelay: udpRelay, lastSeen: time.Now()}
	go func() {
		rbuf := make([]byte, 65535)
		for {
			rn, err := udpRelay.Read(rbuf)
			if err != nil {
				return
			}
			if rn > 10 && rbuf[3] == 0x01 {
				sess.lastSeen = time.Now()
				_, _ = lanConn.WriteToUDP(rbuf[10:rn], clientAddr)
			}
		}
	}()
	return sess, nil
}

func startNativeEbpf(lanIf string, tproxyPort int, dnsPort int) error {
	progName := strings.ToLower(filepath.Base(os.Args[0]))
	if !strings.Contains(progName, "ebpf") && os.Getenv("XRAY_EBPF") != "1" {
		return nil
	}

	stopNativeEbpf()

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("memlock: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(nativeBpfObj))
	if err != nil {
		return fmt.Errorf("load bpf spec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("new bpf collection: %w", err)
	}

	var loIdx uint32
	if loIf, err := net.InterfaceByName("lo"); err == nil {
		loIdx = uint32(loIf.Index)
	}

	lanIP4 := getInterfaceIPv4(lanIf)
	lanIPUint32 := binary.NativeEndian.Uint32(lanIP4)

	cfg := bpfConfig{
		TproxyPort: uint16(tproxyPort),
		DnsPort:    uint16(dnsPort),
		BypassMark: 666,
		TproxyMark: 0x1000000,
		LoIfindex:  loIdx,
		LanIp:      lanIPUint32,
	}

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, cfg); err != nil {
		coll.Close()
		return fmt.Errorf("encode cfg_map: %w", err)
	}

	if m := coll.Maps["cfg_map"]; m != nil {
		var key uint32 = 0
		if err := m.Put(key, buf.Bytes()); err != nil {
			coll.Close()
			return fmt.Errorf("update cfg_map: %w", err)
		}
	}

	bpfMu.Lock()
	bpfColl = coll
	bpfMu.Unlock()

	syncBypassPids()
	cleanupOldRoutingRules()

	var attachedLinks []link.Link

	iface, err := net.InterfaceByName(lanIf)
	if err != nil {
		stopNativeEbpf()
		return fmt.Errorf("interface %s: %w", lanIf, err)
	}

	if prog := coll.Programs["tcx_lan_ingress"]; prog != nil {
		l, err := link.AttachTCX(link.TCXOptions{
			Interface: iface.Index,
			Program:   prog,
			Attach:    ebpf.AttachTCXIngress,
		})
		if err != nil {
			stopNativeEbpf()
			return fmt.Errorf("attach tcx ingress on %s: %w", lanIf, err)
		}
		attachedLinks = append(attachedLinks, l)
	}

	if prog := coll.Programs["tcx_lan_egress"]; prog != nil {
		l, err := link.AttachTCX(link.TCXOptions{
			Interface: iface.Index,
			Program:   prog,
			Attach:    ebpf.AttachTCXEgress,
		})
		if err != nil {
			stopNativeEbpf()
			return fmt.Errorf("attach tcx egress on %s: %w", lanIf, err)
		}
		attachedLinks = append(attachedLinks, l)
	}

	cgPath := "/sys/fs/cgroup"
	if prog := coll.Programs["cg_connect4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupInet4Connect,
			Program: prog,
		}); err == nil {
			attachedLinks = append(attachedLinks, l)
		}
	}
	if prog := coll.Programs["cg_sendmsg4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupUDP4Sendmsg,
			Program: prog,
		}); err == nil {
			attachedLinks = append(attachedLinks, l)
		}
	}

	bpfMu.Lock()
	bpfLinks = append(bpfLinks, attachedLinks...)
	bpfMu.Unlock()

	startEbpfRelays(tproxyPort, 7890)

	go func() {
		for i := 0; i < 5; i++ {
			time.Sleep(300 * time.Millisecond)
			syncBypassPids()
		}

		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			bpfMu.RLock()
			active := bpfColl != nil
			bpfMu.RUnlock()
			if !active {
				return
			}
			syncBypassPids()
		}
	}()

	pushLogLine(fmt.Sprintf("Pure eBPF L4 TCP+UDP Relay attached on %s (%s) (Proxy:%d, DNS:%d)", lanIf, lanIP4.String(), tproxyPort, dnsPort))
	return nil
}

func stopNativeEbpf() {
	if ebpfTcpLn != nil {
		_ = ebpfTcpLn.Close()
		ebpfTcpLn = nil
	}
	if ebpfUdpConn != nil {
		_ = ebpfUdpConn.Close()
		ebpfUdpConn = nil
	}
	cleanupOldRoutingRules()

	bpfMu.Lock()
	for _, l := range bpfLinks {
		_ = l.Close()
	}
	bpfLinks = nil

	if bpfColl != nil {
		bpfColl.Close()
		bpfColl = nil
	}
	bpfMu.Unlock()
}

func flushEbpfSessions() {
	bpfMu.RLock()
	coll := bpfColl
	bpfMu.RUnlock()
	if coll == nil || coll.Maps["nat_map"] == nil {
		return
	}
	var key natKey
	var nextKey natKey
	for {
		err := coll.Maps["nat_map"].NextKey(&key, &nextKey)
		if err != nil {
			break
		}
		_ = coll.Maps["nat_map"].Delete(&nextKey)
		key = nextKey
	}
}

