package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed embed/xray-onering-arm64
var embeddedXray []byte

//go:embed embed/sing-box-ebpf-arm64
var embeddedSingBox []byte

func createMemFD(name string, data []byte) (*os.File, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall(279, uintptr(unsafe.Pointer(namePtr)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	f := os.NewFile(fd, name)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func isEBPFActive() bool {
	if strings.Contains(strings.ToLower(os.Args[0]), "ebpf") {
		return true
	}
	if ini, err := os.ReadFile("/etc/xbox/setting.ini"); err == nil {
		if regexp.MustCompile(`(?m)^\s*network_mode\s*=\s*["']?ebpf["']?`).Match(ini) {
			return true
		}
	}
	return false
}

func injectLocalSocksInbound(raw []byte) []byte {
	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return raw
	}
	if cfg["fakedns"] == nil {
		cfg["fakedns"] = []interface{}{
			map[string]interface{}{
				"ipPool":   "198.18.0.0/15",
				"poolSize": 65535,
			},
		}
	}
	inbs, _ := cfg["inbounds"].([]interface{})
	hasLocalSocks := false
	for _, item := range inbs {
		if m, ok := item.(map[string]interface{}); ok {
			if p, ok := m["port"].(float64); ok && int(p) == 10808 {
				hasLocalSocks = true
				break
			}
		}
	}
	if !hasLocalSocks {
		socksIn := map[string]interface{}{
			"tag":      "ebpf-socks-bridge",
			"listen":   "127.0.0.1",
			"port":     10808,
			"protocol": "socks",
			"settings": map[string]interface{}{
				"auth": "noauth",
				"udp":  true,
				"ip":   "127.0.0.1",
			},
		}
		cfg["inbounds"] = append([]interface{}{socksIn}, inbs...)
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return raw
	}
	return out
}

func buildEBPFFrontendJSON() []byte {
	sb := map[string]interface{}{
		"log": map[string]interface{}{"level": "warn"},
		"dns": map[string]interface{}{
			"servers": []interface{}{
				map[string]interface{}{
					"type":   "https",
					"tag":    "dns-remote",
					"server": "1.1.1.1",
					"path":   "/dns-query",
					"detour": "xray-upstream",
				},
				map[string]interface{}{
					"type":         "udp",
					"tag":          "dns-direct",
					"server":       "223.5.5.5",
					"routing_mark": 666,
				},
			},
			"rules": []interface{}{
				map[string]interface{}{
					"domain_suffix": []string{".lan"},
					"action":        "route",
					"server":        "dns-direct",
				},
			},
			"final":    "dns-remote",
			"strategy": "ipv4_only",
		},
		"inbounds": []interface{}{
			map[string]interface{}{
				"type":    "ebpf",
				"tag":     "ebpf-in",
				"network": []string{"tcp", "udp"},
				"local":   map[string]interface{}{"enabled": false},
				"shared": map[string]interface{}{
					"enabled":                true,
					"data_plane":             "packet_rewrite",
					"dns_mode":               "hijack",
					"interface":              []string{"br-lan"},
					"ipv6":                   false,
					"bypass_private_address": true,
				},
			},
		},
		"outbounds": []interface{}{
			map[string]interface{}{
				"type":        "socks",
				"tag":         "xray-upstream",
				"server":      "127.0.0.1",
				"server_port": 10808,
				"version":     "5",
			},
			map[string]interface{}{
				"type":         "direct",
				"tag":          "direct",
				"routing_mark": 666,
			},
		},
		"route": map[string]interface{}{
			"rules": []interface{}{
				map[string]interface{}{"action": "sniff"},
				map[string]interface{}{
					"type": "logical",
					"mode": "or",
					"rules": []interface{}{
						map[string]interface{}{"port": 53},
						map[string]interface{}{"protocol": "dns"},
					},
					"action": "hijack-dns",
				},
				map[string]interface{}{"protocol": "quic", "action": "reject"},
				map[string]interface{}{"ip_is_private": true, "action": "route", "outbound": "direct"},
			},
			"final":                   "xray-upstream",
			"default_domain_resolver": "dns-direct",
		},
	}
	b, _ := json.MarshalIndent(sb, "", "  ")
	return b
}

func waitPortReady(addr string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func main() {
	_ = os.Setenv("GOMEMLIMIT", "36MiB")
	_ = os.Setenv("GOGC", "30")

	args := append([]string{}, os.Args[1:]...)
	isRun := false
	isTest := false
	cfgIdx := -1
	for i := 0; i < len(args); i++ {
		if args[i] == "run" {
			isRun = true
		}
		if args[i] == "-test" {
			isTest = true
		}
		if (args[i] == "-c" || args[i] == "--config") && i+1 < len(args) {
			cfgIdx = i + 1
		}
	}

	ebpfMode := isEBPFActive()

	xrFile, err := createMemFD("xray-onering", embeddedXray)
	if err != nil {
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var sbCmd *exec.Cmd
	pid := os.Getpid()

	if cfgIdx != -1 && ebpfMode {
		if raw, err := os.ReadFile(args[cfgIdx]); err == nil {
			patchedXr := fmt.Sprintf("/tmp/.xr-cfg-%d.json", pid)
			_ = os.WriteFile(patchedXr, injectLocalSocksInbound(raw), 0600)
			defer os.Remove(patchedXr)
			args[cfgIdx] = patchedXr
		}
	}

	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.ExtraFiles = []*os.File{xrFile}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Start(); err != nil {
		_ = xrFile.Close()
		os.Exit(1)
	}
	_ = xrFile.Close()

	if isRun && !isTest && ebpfMode {
		waitPortReady("127.0.0.1:10808", 25*time.Second)
		sbCfg := fmt.Sprintf("/tmp/.xr-ebpf-%d.json", pid)
		_ = os.WriteFile(sbCfg, buildEBPFFrontendJSON(), 0600)
		defer os.Remove(sbCfg)

		if sbFile, err := createMemFD("sing-box-ebpf", embeddedSingBox); err == nil {
			sbCmd = exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-c", sbCfg)
			sbCmd.ExtraFiles = []*os.File{sbFile}
			sbCmd.Stdout = os.Stdout
			sbCmd.Stderr = os.Stderr
			_ = sbCmd.Start()
			_ = sbFile.Close()
		}
	}

	signal.Ignore(syscall.SIGHUP)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		cancel()
		if sbCmd != nil && sbCmd.Process != nil {
			_ = sbCmd.Process.Signal(sig)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
		}
	}()

	err = cmd.Wait()
	if sbCmd != nil && sbCmd.Process != nil {
		_ = sbCmd.Process.Kill()
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}
