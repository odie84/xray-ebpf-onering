package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"https://github.com"
	"https://github.com"
	"https://github.com"
)

//go:embed ebpf/tproxy_redir.bpf.o
var nativeBpfObj []byte

type bpfConfig struct {
	TproxyPort uint16
	DnsPort    uint16
	BypassMark uint32
	TproxyMark uint32
}

var (
	bpfMu    sync.RWMutex
	bpfColl  *ebpf.Collection
	bpfLinks []link.Link
)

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

	bpfMu.Lock()
	bpfColl = coll
	bpfMu.Unlock()

	cfg := bpfConfig{
		TproxyPort: uint16(tproxyPort),
		DnsPort:    uint16(dnsPort),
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

	// Tempelkan TCX Ingress ke br-lan (klien LAN) DAN ke lo (trafik lokal router fwmark 0x1000000)
	if prog := coll.Programs["tcx_tproxy_ingress"]; prog != nil {
		for _, ifName := range []string{lanIf, "lo"} {
			if iface, err := net.InterfaceByName(ifName); err == nil {
				if l, err := link.AttachTCX(link.TCXOptions{
					Interface: iface.Index,
					Program:   prog,
					Attach:    ebpf.AttachTCXIngress,
				}); err == nil {
					bpfLinks = append(bpfLinks, l)
				} else {
					pushLogLine(fmt.Sprintf("attach tcx on %s warning: %v", ifName, err))
				}
			}
		}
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
	if prog := coll.Programs["cg_sendmsg4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupUDP4Sendmsg,
			Program: prog,
		}); err == nil {
			bpfLinks = append(bpfLinks, l)
		}
	}

	pushLogLine(fmt.Sprintf("Native eBPF attached on %s + lo (TProxy:%d, DNS:%d)", lanIf, tproxyPort, dnsPort))
	return nil
}

func stopNativeEbpf() {
	for _, l := range bpfLinks {
		_ = l.Close()
	}
	bpfLinks = nil

	bpfMu.Lock()
	if bpfColl != nil {
		bpfColl.Close()
		bpfColl = nil
	}
	bpfMu.Unlock()
}
