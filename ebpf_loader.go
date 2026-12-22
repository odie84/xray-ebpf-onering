package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"https://github.com"
	"https://github.com"
	"https://github.com"
)

//go:embed ebpf/tproxy_redir.bpf.o
var nativeBpfObj []byte

type bpfConfig struct {
	TproxyPort uint16
	RedirPort  uint16
	DnsPort    uint16
	Pad        uint16
	BypassMark uint32
	TproxyMark uint32
}

type bpfOrigDst struct {
	IP   uint32
	Port uint16
	Pad  uint16
}

var (
	bpfColl  *ebpf.Collection
	bpfLinks []link.Link
	redirLn  net.Listener
)

func syncBypassPids() {
	if bpfColl == nil {
		return
	}
	pm := bpfColl.Maps["bypass_pid_map"]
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

func startLocalRedirBridge(redirPort int, socksPort int) {
	if redirLn != nil {
		_ = redirLn.Close()
		redirLn = nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", redirPort))
	if err != nil {
		pushLogLine("redir bridge listen failed: " + err.Error())
		return
	}
	redirLn = ln

	go func() {
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleRedirConn(clientConn, socksPort)
		}
	}()
}

func handleRedirConn(c net.Conn, socksPort int) {
	defer c.Close()

	tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || bpfColl == nil {
		return
	}
	m := bpfColl.Maps["orig_dst_map"]
	if m == nil {
		return
	}

	sport := uint16(tcpAddr.Port)
	var dst bpfOrigDst
	if err := m.Lookup(sport, &dst); err != nil {
		var zero uint16 = 0
		if err2 := m.Lookup(zero, &dst); err2 != nil {
			return
		}
	}

	var ipBytes [4]byte
	binary.LittleEndian.PutUint32(ipBytes[:], dst.IP)
	var portBytes [2]byte
	binary.LittleEndian.PutUint16(portBytes[:], dst.Port)
	dstPort := int(binary.BigEndian.Uint16(portBytes[:]))
	if dstPort <= 0 {
		return
	}

	sConn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
	if err != nil {
		return
	}
	defer sConn.Close()

	if _, err := sConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return
	}
	var authResp [2]byte
	if _, err := io.ReadFull(sConn, authResp[:]); err != nil || authResp[1] != 0x00 {
		return
	}

	req := []byte{0x05, 0x01, 0x00, 0x01, ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3], byte(dstPort >> 8), byte(dstPort)}
	if _, err := sConn.Write(req); err != nil {
		return
	}
	var rep [10]byte
	if _, err := io.ReadFull(sConn, rep[:]); err != nil || rep[1] != 0x00 {
		return
	}

	go func() {
		_, _ = io.Copy(sConn, c)
		_ = sConn.Close()
	}()
	_, _ = io.Copy(c, sConn)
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
	bpfColl = coll

	redirPort := 9797
	cfg := bpfConfig{
		TproxyPort: uint16(tproxyPort),
		RedirPort:  uint16(redirPort),
		DnsPort:    uint16(dnsPort),
		Pad:        0,
		BypassMark: 666,
		TproxyMark: 0x1000000,
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, cfg)
	if m := coll.Maps["cfg_map"]; m != nil {
		var key uint32 = 0
		if err := m.Put(key, buf.Bytes()); err != nil {
			stopNativeEbpf()
			return fmt.Errorf("update cfg_map: %w", err)
		}
	}

	syncBypassPids()
	startLocalRedirBridge(redirPort, 7890)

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
		bpfLinks = append(bpfLinks, l)
	}

	cgPath := "/sys/fs/cgroup"
	if prog := coll.Programs["cg_connect4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupInet4Connect,
			Program: prog,
		}); err == nil {
			bpfLinks = append(bpfLinks, l)
		}
	}
	if prog := coll.Programs["cg_sockops"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupSockOps,
			Program: prog,
		}); err == nil {
			bpfLinks = append(bpfLinks, l)
		}
	}
	if prog := coll.Programs["cg_sendmsg4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupUDP4Sendmsg,
			Program: prog,
		}); err == nil {
			bpfLinks = append(bpfLinks, l)
		}
	}

	pushLogLine(fmt.Sprintf("Native eBPF attached on %s (TProxy:%d, RedirBridge:%d->7890, DNS:%d)", lanIf, tproxyPort, redirPort, dnsPort))
	return nil
}

func stopNativeEbpf() {
	if redirLn != nil {
		_ = redirLn.Close()
		redirLn = nil
	}
	for _, l := range bpfLinks {
		_ = l.Close()
	}
	bpfLinks = nil
	if bpfColl != nil {
		bpfColl.Close()
		bpfColl = nil
	}
}
