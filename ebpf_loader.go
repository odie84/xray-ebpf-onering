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

var (
	bpfColl  *ebpf.Collection
	bpfLinks []link.Link
)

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

	cfg := bpfConfig{
		TproxyPort: uint16(tproxyPort),
		RedirPort:  9797,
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
	if prog := coll.Programs["cg_sendmsg4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupUDP4Sendmsg,
			Program: prog,
		}); err == nil {
			bpfLinks = append(bpfLinks, l)
		}
	}

	pushLogLine(fmt.Sprintf("Native eBPF attached on %s (TProxy:%d, Redir:9797, DNS:%d)", lanIf, tproxyPort, dnsPort))
	return nil
}

func stopNativeEbpf() {
	for _, l := range bpfLinks {
		_ = l.Close()
	}
	bpfLinks = nil
	if bpfColl != nil {
		bpfColl.Close()
		bpfColl = nil
	}
}
