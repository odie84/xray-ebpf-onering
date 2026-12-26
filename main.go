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
	Process         string `json:"process"`
	ProcessPath     string `json:"processPath"`
	SpecialProxy    string `json:"specialProxy"`
	UID             int    `json:"uid"`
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
	selectedTag  string
	outboundList []OutboundInfo
	yacdRules    []YacdRule
	activeCmd    *exec.Cmd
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
	_ = os.Symlink("/etc/xbox/xray/geosite.dat", filepath.Join(dir, "geosite.dat"))
	_ = os.Symlink("/etc/xbox/xray/geoip.dat", filepath.Join(dir, "geoip.dat"))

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

func hasTestFlag(args []string) bool {
	for _, a := range args {
		if a == "-test" || a == "--test" || a == "test" {
			return true
		}
	}
	return false
}

func pipeOutput(r io.Reader) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		pushLogLine(sc.Text())
	}
}

func readNativeEbpfParams() (lanIf string, tproxyPort int, dnsPort int) {
	lanIf = "br-lan"
	tproxyPort = 9898
	dnsPort = 1053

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
			case "tproxy_port":
				var p int
				if _, err := fmt.Sscanf(v, "%d", &p); err == nil && p > 0 {
					tproxyPort = p
				}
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
					if inb.Protocol == "dokodemo-door" && inb.Port > 0 {
						if inb.Tag == "dns-in" || inb.Port == 1053 {
							dnsPort = inb.Port
						} else {
							tproxyPort = inb.Port
						}
					}
				}
			}
		}
	}
	return
}

func startManagedXray(baseArgs []string, cfgFile string) error {
	cmdMu.Lock()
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
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET=/etc/xbox/xray")
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		cmdMu.Unlock()
		return err
	}
	activeCmd = cmd
	cmdMu.Unlock()

	syncBypassPids()

	if stdout != nil {
		go pipeOutput(stdout)
	}
	if stderr != nil {
		go pipeOutput(stderr)
	}
	return nil
}

func main() {
	if os.Getenv("XRAY_LOCATION_ASSET") == "" {
		_ = os.Setenv("XRAY_LOCATION_ASSET", "/etc/xbox/xray")
	}

	var err error
	xrayBinPath, err = extractBin(xrayBin, "xray-core")
	if err != nil {
		fmt.Fprintln(os.Stderr, "extract xray:", err)
		os.Exit(1)
	}

	args := os.Args[1:]
	origCfgPath = findConfigPath(args)

	if origCfgPath != "" && hasTestFlag(args) {
		convCfg, _, _, _, _ := buildRuntimeConfig(origCfgPath, "")
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-c" || args[i] == "-config" {
				args[i+1] = convCfg
			}
		}
	}

	if origCfgPath != "" && !hasTestFlag(args) {
		cfgMu.Lock()
		runCfgPath, outboundList, selectedTag, yacdRules, hasGamesRule = buildRuntimeConfig(origCfgPath, "")
		cfgMu.Unlock()
		go startYacdBridge(args)

		if err := startManagedXray(args, runCfgPath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

		connMode, _, _ := detectActiveModeAndProc()
		if connMode == "eBPF" {
			lanIf, tpPort, dnsPort := readNativeEbpfParams()
			if err := startNativeEbpf(lanIf, tpPort, dnsPort); err != nil {
				pushLogLine("Native eBPF error: " + err.Error())
			}
		}
		sigCh := make(chan os.Signal, 2)

		lanIf, tproxyPort, dnsPort := readNativeEbpfParams()
		if err := startNativeEbpf(lanIf, tproxyPort, dnsPort); err != nil {
			pushLogLine("Native eBPF error: " + err.Error())
		}

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			stopNativeEbpf()
			cmdMu.Lock()
			if activeCmd != nil && activeCmd.Process != nil {
				_ = activeCmd.Process.Signal(syscall.SIGTERM)
			}
			cmdMu.Unlock()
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
				stopNativeEbpf()
				if err != nil {
					os.Exit(1)
				}
				os.Exit(0)
			}
		}
	}

	cmd := exec.Command(xrayBinPath, args...)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET=/etc/xbox/xray")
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
