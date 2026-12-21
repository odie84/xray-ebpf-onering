package main

import (
	"bufio"
	"crypto/sha1"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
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
	_, _ = extractBin(ebpfBin, "ebpf-helper")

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

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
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

func pushLogLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	logMu.Lock()
	logRing = append(logRing, line)
	if len(logRing) > 200 {
		logRing = logRing[len(logRing)-200:]
	}
	logMu.Unlock()

	if strings.Contains(line, " accepted ") {
		parseAccessLine(line)
	}
}

func parseAccessLine(line string) {
	parts := strings.Fields(line)
	var src, dst, chain string
	for i := 0; i < len(parts); i++ {
		if parts[i] == "from" && i+1 < len(parts) {
			src = parts[i+1]
		}
		if parts[i] == "accepted" && i+1 < len(parts) {
			dst = parts[i+1]
		}
	}
	if idx := strings.LastIndex(line, "["); idx != -1 {
		if end := strings.LastIndex(line, "]"); end > idx {
			chain = line[idx+1 : end]
		}
	}
	if dst == "" {
		return
	}
	netType := "tcp"
	if strings.HasPrefix(dst, "udp:") {
		netType = "udp"
		dst = strings.TrimPrefix(dst, "udp:")
	} else {
		dst = strings.TrimPrefix(dst, "tcp:")
	}
	srcIP, srcPort, err := net.SplitHostPort(src)
	if err != nil {
		srcIP = src
	}
	dstHost, dstPort, err := net.SplitHostPort(dst)
	if err != nil {
		dstHost = dst
	}
	outTag := selectedTag
	if outTag == "" {
		outTag = "PROXY"
	}
	if arrow := strings.Index(chain, "->"); arrow != -1 {
		t := strings.TrimSpace(chain[arrow+2:])
		if t != "" {
			outTag = t
		}
	}

	connMu.Lock()
	connSeq++
	c := YacdConn{
		ID: fmt.Sprintf("xr-%d", connSeq),
		Metadata: YacdConnMeta{
			Network:         netType,
			Type:            "Transparent",
			SourceIP:        srcIP,
			SourcePort:      srcPort,
			DestinationIP:   dstHost,
			DestinationPort: dstPort,
			Host:            dstHost,
			DNSMode:         "normal",
		},
		Start:       time.Now().UTC().Format(time.RFC3339),
		Chains:      []string{outTag, "PROXY"},
		Rule:        "Match",
		RulePayload: outTag,
	}
	recentConn = append(recentConn, c)
	if len(recentConn) > 60 {
		recentConn = recentConn[len(recentConn)-60:]
	}
	connMu.Unlock()
}

func normalizeOutboundForXray26(m map[string]any) {
	settings, ok := m["settings"].(map[string]any)
	if !ok || settings == nil {
		return
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if srv, ok := vnext[0].(map[string]any); ok {
			if addr, ok := srv["address"]; ok {
				settings["address"] = addr
			}
			if port, ok := srv["port"]; ok {
				settings["port"] = port
			}
			if users, ok := srv["users"].([]any); ok && len(users) > 0 {
				if u, ok := users[0].(map[string]any); ok {
					for k, v := range u {
						if _, exists := settings[k]; !exists {
							settings[k] = v
						}
					}
				}
			}
		}
		delete(settings, "vnext")
	}
	if stream, ok := m["streamSettings"].(map[string]any); ok && stream != nil {
		if ws, ok := stream["wsSettings"].(map[string]any); ok && ws != nil {
			if hdrs, ok := ws["headers"].(map[string]any); ok && hdrs != nil {
				for hk, hv := range hdrs {
					if strings.EqualFold(hk, "host") {
						if _, hasTopHost := ws["host"]; !hasTopHost {
							ws["host"] = hv
						}
						delete(hdrs, hk)
						break
					}
				}
			}
		}
	}
}

func extractServerAddr(ob map[string]any) (string, int) {
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return "", 0
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if srv, ok := vnext[0].(map[string]any); ok {
			addr, _ := srv["address"].(string)
			port, _ := srv["port"].(float64)
			return addr, int(port)
		}
	}
	if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
		if srv, ok := servers[0].(map[string]any); ok {
			addr, _ := srv["address"].(string)
			port, _ := srv["port"].(float64)
			return addr, int(port)
		}
	}
	addr, _ := settings["address"].(string)
	port, _ := settings["port"].(float64)
	return addr, int(port)
}

func parseXrayRules(rules []any, fallbackProxy string) []YacdRule {
	var out []YacdRule
	for _, r := range rules {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		target, _ := m["outboundTag"].(string)
		if target == "api" {
			continue
		}
		if target == "" {
			target = fallbackProxy
		}
		if doms, ok := m["domain"].([]any); ok {
			for _, d := range doms {
				if ds, ok := d.(string); ok {
					out = append(out, YacdRule{Type: "Domain", Payload: ds, Proxy: target})
				}
			}
		}
		if ips, ok := m["ip"].([]any); ok {
			for _, ip := range ips {
				if is, ok := ip.(string); ok {
					out = append(out, YacdRule{Type: "IPCIDR", Payload: is, Proxy: target})
				}
			}
		}
		if port, ok := m["port"].(string); ok && port != "" {
			out = append(out, YacdRule{Type: "DstPort", Payload: port, Proxy: target})
		}
		if netw, ok := m["network"].(string); ok && netw != "" {
			out = append(out, YacdRule{Type: "Network", Payload: netw, Proxy: target})
		}
	}
	out = append(out, YacdRule{Type: "Match", Payload: "ALL", Proxy: fallbackProxy})
	return out
}

func buildRuntimeConfig(srcPath string, forceTopTag string) (string, []OutboundInfo, string, []YacdRule) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return srcPath, nil, "", nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return srcPath, nil, "", nil
	}

	logCfg, _ := doc["log"].(map[string]any)
	if logCfg == nil {
		logCfg = map[string]any{}
	}
	logCfg["loglevel"] = "info"
	logCfg["access"] = "stdout"
	logCfg["error"] = "stdout"
	doc["log"] = logCfg

	doc["stats"] = map[string]any{}
	doc["api"] = map[string]any{
		"tag":      "api",
		"services": []string{"StatsService"},
	}
	pol, _ := doc["policy"].(map[string]any)
	if pol == nil {
		pol = map[string]any{}
	}
	sysPol, _ := pol["system"].(map[string]any)
	if sysPol == nil {
		sysPol = map[string]any{}
	}
	sysPol["statsOutboundUplink"] = true
	sysPol["statsOutboundDownlink"] = true
	pol["system"] = sysPol
	doc["policy"] = pol

	inbounds, _ := doc["inbounds"].([]any)
	hasApiIn := false
	for _, inb := range inbounds {
		if m, ok := inb.(map[string]any); ok && m["tag"] == "api" {
			hasApiIn = true
		}
	}
	if !hasApiIn {
		inbounds = append(inbounds, map[string]any{
			"tag":      "api",
			"listen":   "127.0.0.1",
			"port":     10085,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1"},
		})
		doc["inbounds"] = inbounds
	}

	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{"domainStrategy": "AsIs"}
	}
	rules, _ := routing["rules"].([]any)
	hasApiRule := false
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["outboundTag"] == "api" {
			hasApiRule = true
		}
	}
	if !hasApiRule {
		apiRule := map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		}
		rules = append([]any{apiRule}, rules...)
		routing["rules"] = rules
	}
	doc["routing"] = routing

	rawOutbounds, _ := doc["outbounds"].([]any)
	var list []OutboundInfo
	var reordered []any
	var topObj any

	for _, ob := range rawOutbounds {
		m, ok := ob.(map[string]any)
		if !ok {
			reordered = append(reordered, ob)
			continue
		}
		normalizeOutboundForXray26(m)
		tag, _ := m["tag"].(string)
		proto, _ := m["protocol"].(string)
		if tag == "" {
			tag = proto
		}
		if proto != "freedom" && proto != "blackhole" && proto != "dns" && tag != "api" {
			addr, port := extractServerAddr(m)
			list = append(list, OutboundInfo{Tag: tag, Proto: proto, Address: addr, Port: port})
			if forceTopTag != "" && tag == forceTopTag {
				topObj = ob
				continue
			}
		}
		reordered = append(reordered, ob)
	}
	if topObj != nil {
		reordered = append([]any{topObj}, reordered...)
		doc["outbounds"] = reordered
	}

	active := ""
	if len(list) > 0 {
		active = list[0].Tag
		if forceTopTag != "" {
			active = forceTopTag
		}
	}
	parsedRules := parseXrayRules(rules, active)

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return srcPath, list, active, parsedRules
	}
	tmpCfg := "/tmp/.xbox-xr-rt/xray-yacd.json"
	_ = os.MkdirAll(filepath.Dir(tmpCfg), 0755)
	if err := os.WriteFile(tmpCfg, outBytes, 0644); err != nil {
		return srcPath, list, active, parsedRules
	}
	return tmpCfg, list, active, parsedRules
}

func queryXrayTraffic() (uint64, uint64) {
	if xrayBinPath == "" {
		return 0, 0
	}
	out, err := exec.Command(xrayBinPath, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "outbound>>>").Output()
	if err != nil {
		return 0, 0
	}
	var parsed struct {
		Stat []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return 0, 0
	}
	var upTotal, downTotal uint64
	for _, item := range parsed.Stat {
		parts := strings.Split(item.Name, ">>>")
		if len(parts) < 4 || parts[0] != "outbound" {
			continue
		}
		tag := parts[1]
		if tag == "" || tag == "direct" || tag == "block" || tag == "api" {
			continue
		}
		rawVal := strings.Trim(string(item.Value), "\" ")
		v, _ := strconv.ParseUint(rawVal, 10, 64)
		if parts[3] == "uplink" {
			upTotal += v
		} else if parts[3] == "downlink" {
			downTotal += v
		}
	}
	return upTotal, downTotal
}

func getUsedMemBytes() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	var total, avail uint64
	for _, ln := range strings.Split(string(b), "\n") {
		fields := strings.Fields(ln)
		if len(fields) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(fields[1], 10, 64)
		if fields[0] == "MemTotal:" {
			total = v * 1024
		} else if fields[0] == "MemAvailable:" {
			avail = v * 1024
		}
	}
	if total > avail {
		return total - avail
	}
	return 0
}

func measureTcpDelay(addr string, port int) int {
	if addr == "" || port <= 0 {
		return 0
	}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(addr, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		return 0
	}
	_ = c.Close()
	d := int(time.Since(t0).Milliseconds())
	if d < 1 {
		d = 1
	}
	return d
}

func testAllNodesDelay() map[string]int {
	cfgMu.RLock()
	list := append([]OutboundInfo(nil), outboundList...)
	cfgMu.RUnlock()

	res := make(map[string]int)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, ob := range list {
		wg.Add(1)
		go func(item OutboundInfo) {
			defer wg.Done()
			d := measureTcpDelay(item.Address, item.Port)
			if d > 0 {
				mu.Lock()
				res[item.Tag] = d
				mu.Unlock()
			}
		}(ob)
	}
	wg.Wait()
	res["DIRECT"] = 1
	return res
}

func upgradeAndStreamWS(w http.ResponseWriter, r *http.Request, producer func() [][]byte) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		w.Header().Set("Content-Type", "application/json")
		msgs := producer()
		if len(msgs) > 0 {
			_, _ = w.Write(msgs[len(msgs)-1])
		} else {
			_, _ = w.Write([]byte("{}"))
		}
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	_, _ = buf.WriteString(resp)
	_ = buf.Flush()

	sendFrame := func(payload []byte) error {
		n := len(payload)
		var hdr []byte
		if n < 126 {
			hdr = []byte{0x81, byte(n)}
		} else if n < 65536 {
			hdr = []byte{0x81, 126, byte(n >> 8), byte(n)}
		} else {
			hdr = make([]byte, 10)
			hdr[0] = 0x81
			hdr[1] = 127
			binary.BigEndian.PutUint64(hdr[2:], uint64(n))
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(hdr); err != nil {
			return err
		}
		_, err := conn.Write(payload)
		return err
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for _, msg := range producer() {
		if err := sendFrame(msg); err != nil {
			return
		}
	}
	for range ticker.C {
		for _, msg := range producer() {
			if err := sendFrame(msg); err != nil {
				return
			}
		}
	}
}

func withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func startYacdBridge(baseArgs []string) {
	mux := http.NewServeMux()

	mux.HandleFunc("/", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"hello": "clash"})
	}))

	uiDirs := []string{"/www/ui", "/www/xbox/yacd", "/etc/xbox/yacd", "/etc/xbox/ui"}
	for _, d := range uiDirs {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			fs := http.StripPrefix("/ui", http.FileServer(http.Dir(d)))
			mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/ui" {
					http.Redirect(w, r, "/ui/", http.StatusMovedPermanently)
					return
				}
				fs.ServeHTTP(w, r)
			})
			mux.Handle("/ui/", fs)
			break
		}
	}

	mux.HandleFunc("/version", withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": "Xray-eBPF-OneRing", "premium": true})
	}))

	mux.HandleFunc("/configs", withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"port": 0, "socks-port": 0, "redir-port": 0, "tproxy-port": 0, "mixed-port": 0,
			"allow-lan": true, "mode": "Rule", "log-level": "info",
		})
	}))

	mux.HandleFunc("/proxies", withCORS(func(w http.ResponseWriter, r *http.Request) {
		cfgMu.RLock()
		list := append([]OutboundInfo(nil), outboundList...)
		sel := selectedTag
		cfgMu.RUnlock()

		proxies := map[string]any{}
		var allNames []string
		for _, ob := range list {
			allNames = append(allNames, ob.Tag)
			proxies[ob.Tag] = map[string]any{
				"name":    ob.Tag,
				"type":    strings.ToUpper(ob.Proto),
				"udp":     true,
				"history": []any{},
			}
		}
		if len(allNames) == 0 {
			allNames = []string{"DIRECT"}
		}
		if sel == "" {
			sel = allNames[0]
		}
		proxies["DIRECT"] = map[string]any{"name": "DIRECT", "type": "Direct", "udp": true, "history": []any{}}
		proxies["PROXY"] = map[string]any{
			"name":    "PROXY",
			"type":    "Selector",
			"now":     sel,
			"all":     allNames,
			"udp":     true,
			"history": []any{},
		}
		proxies["GLOBAL"] = map[string]any{
			"name":    "GLOBAL",
			"type":    "Selector",
			"now":     sel,
			"all":     append(append([]string(nil), allNames...), "DIRECT"),
			"udp":     true,
			"history": []any{},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"proxies": proxies})
	}))

	mux.HandleFunc("/group/", withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(testAllNodesDelay())
	}))

	mux.HandleFunc("/proxies/", withCORS(func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/proxies/")
		if strings.HasSuffix(trimmed, "/delay") {
			rawName := strings.TrimSuffix(trimmed, "/delay")
			name, _ := url.PathUnescape(rawName)
			if name == "PROXY" || name == "GLOBAL" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(testAllNodesDelay())
				return
			}
			cfgMu.RLock()
			var target OutboundInfo
			for _, ob := range outboundList {
				if ob.Tag == name {
					target = ob
					break
				}
			}
			cfgMu.RUnlock()

			delay := 1
			if name != "DIRECT" {
				delay = measureTcpDelay(target.Address, target.Port)
			}
			w.Header().Set("Content-Type", "application/json")
			if delay == 0 {
				w.WriteHeader(http.StatusGatewayTimeout)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "timeout"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": delay})
			return
		}

		if r.Method == http.MethodPut {
			var body struct {
				Name string
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.Name != "" {
				cfgMu.Lock()
				newCfg, newList, act, newRules := buildRuntimeConfig(origCfgPath, body.Name)
				runCfgPath = newCfg
				outboundList = newList
				selectedTag = act
				yacdRules = newRules
				cfgMu.Unlock()
				go func() { _ = startManagedXray(baseArgs, newCfg) }()
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	var prevUp, prevDown uint64
	var statMu sync.Mutex
	mux.HandleFunc("/traffic", withCORS(func(w http.ResponseWriter, r *http.Request) {
		upgradeAndStreamWS(w, r, func() [][]byte {
			u, d := queryXrayTraffic()
			statMu.Lock()
			var du, dd uint64
			if prevUp > 0 && u >= prevUp {
				du = u - prevUp
			}
			if prevDown > 0 && d >= prevDown {
				dd = d - prevDown
			}
			prevUp, prevDown = u, d
			statMu.Unlock()
			b, _ := json.Marshal(map[string]uint64{"up": du, "down": dd})
			return [][]byte{b}
		})
	}))

	mux.HandleFunc("/memory", withCORS(func(w http.ResponseWriter, r *http.Request) {
		upgradeAndStreamWS(w, r, func() [][]byte {
			b, _ := json.Marshal(map[string]uint64{"inuse": getUsedMemBytes(), "oslimit": 0})
			return [][]byte{b}
		})
	}))

	mux.HandleFunc("/connections", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			connMu.Lock()
			recentConn = nil
			connMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}

		upgradeAndStreamWS(w, r, func() [][]byte {
			u, d := queryXrayTraffic()
			connMu.Lock()
			list := append([]YacdConn(nil), recentConn...)
			connMu.Unlock()
			if list == nil {
				list = []YacdConn{}
			}
			b, _ := json.Marshal(map[string]any{
				"downloadTotal": d,
				"uploadTotal":   u,
				"connections":   list,
			})
			return [][]byte{b}
		})
	}))

	var sentIdx int
	var logSendMu sync.Mutex
	mux.HandleFunc("/logs", withCORS(func(w http.ResponseWriter, r *http.Request) {
		upgradeAndStreamWS(w, r, func() [][]byte {
			logMu.Lock()
			lines := append([]string(nil), logRing...)
			logMu.Unlock()
			logSendMu.Lock()
			if sentIdx > len(lines) {
				sentIdx = 0
			}
			newLines := lines[sentIdx:]
			sentIdx = len(lines)
			logSendMu.Unlock()
			var frames [][]byte
			for _, ln := range newLines {
				lvl := "info"
				low := strings.ToLower(ln)
				if strings.Contains(low, "error") || strings.Contains(low, "failed") {
					lvl = "error"
				} else if strings.Contains(low, "warning") {
					lvl = "warning"
				}
				b, _ := json.Marshal(map[string]string{"type": lvl, "payload": ln})
				frames = append(frames, b)
			}
			return frames
		})
	}))

	mux.HandleFunc("/rules", withCORS(func(w http.ResponseWriter, r *http.Request) {
		cfgMu.RLock()
		rules := append([]YacdRule(nil), yacdRules...)
		cfgMu.RUnlock()
		if rules == nil {
			rules = []YacdRule{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"rules": rules})
	}))

	mux.HandleFunc("/providers/proxies", withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{}})
	}))

	mux.HandleFunc("/providers/rules", withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{}})
	}))

	srv := &http.Server{
		Addr:              ":9090",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.ListenAndServe()
	}()
}
