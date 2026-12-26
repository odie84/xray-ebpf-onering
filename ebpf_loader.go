package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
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
}

var (
	bpfMu    sync.RWMutex
	bpfColl  *ebpf.Collection
	bpfLinks []link.Link
)

func setupEbpfPolicyRouting() {
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.br-lan.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.lo.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.route_localnet=1").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.accept_local=1").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.br-lan.accept_local=1").Run()

	_ = exec.Command("ip", "rule", "del", "pref", "90").Run()
	_ = exec.Command("ip", "rule", "del", "pref", "91").Run()
	_ = exec.Command("ip", "rule", "add", "fwmark", "0x2024", "lookup", "2024", "pref", "90").Run()
	_ = exec.Command("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "2024").Run()

	nftScript := `table inet xbox_ebpf
delete table inet xbox_ebpf
table inet xbox_ebpf {
  set local4 {
    type ipv4_addr
    flags interval
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }
  }
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    meta mark 666 return
    iifname "br-lan" meta l4proto { tcp, udp } th dport 53 meta mark set 0x2024 tproxy ip to 127.0.0.1:1053 accept
    fib daddr type local return
    ip daddr @local4 return
    iifname "br-lan" meta l4proto { tcp, udp } meta mark set 0x2024 tproxy ip to 127.0.0.1:9898 accept
  }
}
`
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nftScript)
	_ = cmd.Run()
}

func cleanupEbpfPolicyRouting() {
	_ = exec.Command("ip", "rule", "del", "pref", "90").Run()
	_ = exec.Command("ip", "rule", "del", "pref", "91").Run()
	_ = exec.Command("ip", "rule", "del", "fwmark", "0x1000000", "lookup", "2024").Run()
	_ = exec.Command("ip", "route", "flush", "table", "2024").Run()
	_ = exec.Command("nft", "delete", "table", "inet", "xbox_ebpf").Run()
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
	setupEbpfPolicyRouting()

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

	if prog := coll.Programs["cg_sendmsg4"]; prog != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupUDP4Sendmsg,
			Program: prog,
		}); err == nil {
			bpfLinks = append(bpfLinks, l)
		}
	}

	go func() {
		for {
			time.Sleep(3 * time.Second)
			bpfMu.RLock()
			active := bpfColl != nil
			bpfMu.RUnlock()
			if !active {
				return
			}
			setupEbpfPolicyRouting()
			syncBypassPids()
		}
	}()

	pushLogLine(fmt.Sprintf("Native eBPF attached on %s (TProxy:%d, DNS:%d)", lanIf, tproxyPort, dnsPort))
	return nil
}

func stopNativeEbpf() {
	cleanupEbpfPolicyRouting()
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
