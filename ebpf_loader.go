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
	LoIfindex  uint32
}

var (
	bpfMu    sync.RWMutex
	bpfColl  *ebpf.Collection
	bpfLinks []link.Link
)

func setupEbpfPolicyRouting() {
	// Matikan rp_filter agar paket IP publik yang dialihkan ke socket lokal tidak dibuang kernel
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.default.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.br-lan.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.lo.rp_filter=0").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.route_localnet=1").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.all.accept_local=1").Run()
	_ = exec.Command("sysctl", "-w", "net.ipv4.conf.br-lan.accept_local=1").Run()

	// Bersihkan sisa rule/nftables lama agar murni eBPF yang menangani trafik
	_ = exec.Command("nft", "delete", "table", "inet", "xbox_ebpf").Run()
	_ = exec.Command("ip", "rule", "del", "pref", "90").Run()
	_ = exec.Command("ip", "rule", "del", "pref", "91").Run()
	_ = exec.Command("ip", "rule", "del", "fwmark", "0x1000000", "lookup", "2024").Run()

	// Routing policy khusus trafik keluar lokal router (cgroup fwmark 0x1000000 -> lo)
	_ = exec.Command("ip", "rule", "add", "fwmark", "0x1000000", "lookup", "2024", "pref", "90").Run()
	_ = exec.Command("ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "2024").Run()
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

	var loIdx uint32
	if loIf, err := net.InterfaceByName("lo"); err == nil {
		loIdx = uint32(loIf.Index)
	}

	cfg := bpfConfig{
		TproxyPort: uint16(tproxyPort),
		DnsPort:    uint16(dnsPort),
		BypassMark: 666,
		TproxyMark: 0x1000000,
		LoIfindex:  loIdx,
	}

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, cfg); err != nil {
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
	setupEbpfPolicyRouting()

	var attachedLinks []link.Link

	// 1. Attach TCX Ingress pada interface LAN (br-lan)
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

	// 2. Attach TCX Ingress pada interface Loopback (lo) untuk trafik lokal router
	if loIface, err := net.InterfaceByName("lo"); err == nil {
		if prog := coll.Programs["tcx_lo_ingress"]; prog != nil {
			l, err := link.AttachTCX(link.TCXOptions{
				Interface: loIface.Index,
				Program:   prog,
				Attach:    ebpf.AttachTCXIngress,
			})
			if err != nil {
				pushLogLine(fmt.Sprintf("Warning: attach tcx ingress on lo failed: %v", err))
			} else {
				attachedLinks = append(attachedLinks, l)
			}
		}
	}

	// 3. Attach Cgroup v2 hooks untuk trafik keluar lokal router
	cgPath := "/sys/fs/cgroup"
	if prog := coll.Programs["cg_connect4"]; prog != nil {
		l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupInet4Connect,
			Program: prog,
		})
		if err != nil {
			pushLogLine(fmt.Sprintf("Warning: attach cg_connect4 failed: %v", err))
		} else {
			attachedLinks = append(attachedLinks, l)
		}
	}
	if prog := coll.Programs["cg_sendmsg4"]; prog != nil {
		l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    cgPath,
			Attach:  ebpf.AttachCGroupUDP4Sendmsg,
			Program: prog,
		})
		if err != nil {
			pushLogLine(fmt.Sprintf("Warning: attach cg_sendmsg4 failed: %v", err))
		} else {
			attachedLinks = append(attachedLinks, l)
		}
	}

	bpfMu.Lock()
	bpfLinks = attachedLinks
	bpfMu.Unlock()

	// Sync PID secara agresif di detik pertama saat xray-core baru spawn, lalu setiap 5 detik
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
			if out, err := exec.Command("ip", "rule", "show", "pref", "90").Output(); err == nil && len(bytes.TrimSpace(out)) == 0 {
				setupEbpfPolicyRouting()
			}
		}
	}()

	pushLogLine(fmt.Sprintf("Pure eBPF attached on %s + lo (TProxy:%d, DNS:%d)", lanIf, tproxyPort, dnsPort))
	return nil
}

func stopNativeEbpf() {
	cleanupEbpfPolicyRouting()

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
