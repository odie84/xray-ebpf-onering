package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

//go:embed embed/xray-onering-arm64
var xrayBin []byte

//go:embed embed/sing-box-ebpf-arm64
var ebpfBin []byte

type OutboundInfo struct {
	Tag     string
	Proto   string
	Address string
	Port    int
}

type YacdRule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

type YacdConnMeta struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	DestinationIP   string `json:"destinationIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	DNSMode         string `json:"dnsMode"`
	ProcessPath     string `json:"processPath"`
}

type YacdConn struct {
	ID          string       `json:"id"`
	Metadata    YacdConnMeta `json:"metadata"`
	Upload      uint64       `json:"upload"`
	Download    uint64       `json:"download"`
	Start       string       `json:"start"`
	Chains      []string     `json:"chains"`
	Rule        string       `json:"rule"`
	RulePayload string       `json:"rulePayload"`
}

var (
	cfgMu        sync.RWMutex
	origCfgPath  string
	runCfgPath   string
	xrayBinPath  string
	ebpfBinPath  string
	selectedTag  string
	outboundList []OutboundInfo
	yacdRules    []YacdRule
	activeCmd    *exec.Cmd
	ebpfCmd      *exec.Cmd
	cmdMu        sync.Mutex

	logMu      sync.Mutex
	logRing    []string
	connMu     sync.Mutex
	recentConn []YacdConn
	connSeq    uint64
)

func extractBin(data []byte, name string) (string, error) {
	dir := "/tmp/.xbox-xr-rt"
	_ = os.MkdirAll(dir, 0755)
	p := filepath.Join(dir, name)
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(data)) {
		_ = os.Chmod(p, 0755)
		return p, nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		return "", err
	}
	return p, nil
}

func findConfigPath(args []string) string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "-c" || args[i] == "-config" || args[i] == "--config") && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "-c=") {
			return strings.TrimPrefix(args[i], "-c=")
		}
	}
	return ""
}

func pipeOutput(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		pushLogLine(sc.Text())
	}
}

func readSettingIni() (lanIf string, ipv6 bool, dnsPort int, socksPort int) {
	lanIf = "br-lan"
	ipv6 = false
	dnsPort = 1053
	socksPort = 7890

	if raw, err := os.ReadFile("/etc/xbox/setting.ini"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			kv := strings.SplitN(line, "=", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.TrimSpace(kv[0])
			v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
			switch k {
			case "lan_bridge":
				if v != "" {
					lanIf = v
				}
			case "ipv6":
				ipv6 = (v == "true" || v == "1")
			case "mihomo_dns_port":
				var p int
				if _, err := fmt.Sscanf(v, "%d", &p); err == nil && p > 0 {
					dnsPort = p
				}
			}
		}
	}

	if origCfgPath != "" {
		if raw, err := os.ReadFile(origCfgPath); err == nil {
			var doc struct {
				Inbounds []struct {
					Tag      string `json:"tag"`
					Port     int    `json:"port"`
					Protocol string `json:"protocol"`
				} `json:"inbounds"`
			}
			if json.Unmarshal(raw, &doc) == nil {
				for _, inb := range doc.Inbounds {
					if inb.Protocol == "dokodemo-door" && (inb.Tag == "dns-in" || inb.Port == 1053) && inb.Port > 0 {
						dnsPort = inb.Port
					} else if inb.Protocol == "socks" && inb.Port > 0 {
						socksPort = inb.Port
					}
				}
			}
		}
	}
	return
}

func startManagedEbpf() {
	progName := strings.ToLower(filepath.Base(os.Args[0]))
	if !strings.Contains(progName, "ebpf") && os.Getenv("XRAY_EBPF") != "1" {
		return
	}
	if ebpfBinPath == "" {
		return
	}

	lanIf, ipv6, _, socksPort := readSettingIni()

	wanIf := ""
	if out, err := exec.Command("sh", "-c", "ip -4 route show default 2>/dev/null | awk '{print $5; exit}'").Output(); err == nil {
		w := strings.TrimSpace(string(out))
		if w != "" && w != "lo" && w != "tun0" {
			wanIf = w
		}
	}

	routeObj := map[string]any{
		"final":                   "xray-local",
		"default_mark":            666,
		"default_domain_resolver": "dns-direct",
		"rules": []any{
			map[string]any{"action": "sniff"},
			map[string]any{
				"type":   "logical",
				"mode":   "or",
				"rules":  []any{map[string]any{"port": 53}, map[string]any{"protocol": "dns"}},
				"action": "hijack-dns",
			},
			map[string]any{"ip_is_private": true, "action": "route", "outbound": "direct"},
		},
	}
	if wanIf != "" {
		routeObj["auto_detect_interface"] = false
		routeObj["default_interface"] = wanIf
	} else {
		routeObj["auto_detect_interface"] = true
	}

	cfgMap := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "xray-local"},
				map[string]any{"type": "udp", "tag": "dns-direct", "server": "223.5.5.5", "routing_mark": 666},
			},
			"rules": []any{
				map[string]any{"domain_suffix": []string{".lan"}, "action": "route", "server": "dns-direct"},
			},
			"final": "dns-remote",
		},
		"inbounds": []any{
			map[string]any{
				"type":    "ebpf",
				"tag":     "ebpf-in",
				"network": []string{"tcp", "udp"},
				"local": map[string]any{
					"enabled":                true,
					"data_plane":             "cgroup",
					"dns_mode":               "respect_policy",
					"ipv6":                   ipv6,
					"bypass_private_address": true,
				},
				"shared": map[string]any{
					"enabled":                true,
					"data_plane":             "packet_rewrite",
					"dns_mode":               "hijack",
					"interface":              []string{lanIf},
					"ipv6":                   ipv6,
					"bypass_private_address": true,
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct", "routing_mark": 666},
			map[string]any{"type": "socks", "tag": "xray-local", "server": "127.0.0.1", "server_port": socksPort, "routing_mark": 666},
		},
		"route": routeObj,
	}

	rawJSON, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		pushLogLine("eBPF json marshal failed: " + err.Error())
		return
	}

	rtDir := "/tmp/.xbox-xr-rt"
	ebpfCfg := filepath.Join(rtDir, "ebpf-bridge.json")
	_ = os.WriteFile(ebpfCfg, rawJSON, 0644)

	cmdMu.Lock()
	defer cmdMu.Unlock()
	if ebpfCmd != nil && ebpfCmd.Process != nil {
		_ = ebpfCmd.Process.Kill()
		_, _ = ebpfCmd.Process.Wait()
	}
	c := exec.Command(ebpfBinPath, "run", "-c", ebpfCfg)
	if err := c.Start(); err == nil {
		ebpfCmd = c
		pushLogLine(fmt.Sprintf("eBPF helper attached on %s (wan=%s, ipv6=%v -> socks:%d)", lanIf, wanIf, ipv6, socksPort))
	} else {
		pushLogLine("eBPF helper failed: " + err.Error())
	}
}

func stopAllProcs() {
	cmdMu.Lock()
	defer cmdMu.Unlock()
	if ebpfCmd != nil && ebpfCmd.Process != nil {
		_ = ebpfCmd.Process.Signal(syscall.SIGTERM)
		_ = ebpfCmd.Process.Kill()
		ebpfCmd = nil
	}
	if activeCmd != nil && activeCmd.Process != nil {
		_ = activeCmd.Process.Signal(syscall.SIGTERM)
	}
}

func startManagedXray(baseArgs []string, cfgFile string) error {
	cmdMu.Lock()
	defer cmdMu.Unlock()
	if activeCmd != nil && activeCmd.Process != nil {
		_ = activeCmd.Process.Signal(syscall.SIGTERM)
		_, _ = activeCmd.Process.Wait()
	}
	var args []string
	for i := 0; i < len(baseArgs); i++ {
		if (baseArgs[i] == "-c" || baseArgs[i] == "-config" || baseArgs[i] == "--config") && i+1 < len(baseArgs) {
			args = append(args, baseArgs[i], cfgFile)
			i++
			continue
		}
		if strings.HasPrefix(baseArgs[i], "-c=") {
			args = append(args, "-c="+cfgFile)
			continue
		}
		args = append(args, baseArgs[i])
	}
	cmd := exec.Command(xrayBinPath, args...)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		return err
	}
	activeCmd = cmd
	if stdout != nil {
		go pipeOutput(stdout)
	}
	if stderr != nil {
		go pipeOutput(stderr)
	}
	return nil
}

func main() {
	var err error
	xrayBinPath, err = extractBin(xrayBin, "xray-core")
	if err != nil {
		fmt.Fprintln(os.Stderr, "extract xray:", err)
		os.Exit(1)
	}
	ebpfBinPath, _ = extractBin(ebpfBin, "ebpf-helper")

	args := os.Args[1:]
	origCfgPath = findConfigPath(args)

	if origCfgPath != "" {
		cfgMu.Lock()
		runCfgPath, outboundList, selectedTag, yacdRules = buildRuntimeConfig(origCfgPath, "")
		cfgMu.Unlock()
		startYacdBridge(args)

		if err := startManagedXray(args, runCfgPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		startManagedEbpf()

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			stopAllProcs()
			os.Exit(0)
		}()

		for {
			cmdMu.Lock()
			c := activeCmd
			cmdMu.Unlock()
			if c == nil {
				break
			}
			err := c.Wait()
			cmdMu.Lock()
			same := (activeCmd == c)
			cmdMu.Unlock()
			if same {
				stopAllProcs()
				if err != nil {
					os.Exit(1)
				}
				os.Exit(0)
			}
		}
	}

	cmd := exec.Command(xrayBinPath, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
}
