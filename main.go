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

var (
	cfgMu        sync.RWMutex
	origCfgPath  string
	runCfgPath   string
	xrayBinPath  string
	selectedTag  string
	outboundList []OutboundInfo
	activeCmd    *exec.Cmd
	cmdMu        sync.Mutex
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

func buildRuntimeConfig(srcPath string, forceTopTag string) (string, []OutboundInfo, string) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return srcPath, nil, ""
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return srcPath, nil, ""
	}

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

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return srcPath, list, active
	}
	tmpCfg := "/tmp/.xbox-xr-rt/xray-yacd.json"
	_ = os.MkdirAll(filepath.Dir(tmpCfg), 0755)
	if err := os.WriteFile(tmpCfg, outBytes, 0644); err != nil {
		return srcPath, list, active
	}
	return tmpCfg, list, active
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

func queryXrayTraffic() (uint64, uint64) {
	if xrayBinPath == "" {
		return 0, 0
	}
	out, err := exec.Command(xrayBinPath, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "outbound>>>").Output()
	if err != nil {
		return 0, 0
	}
	var upTotal, downTotal uint64
	reName := regexp.MustCompile(`"name":\s*"outbound>>>([^>]+)>>>traffic>>>(uplink|downlink)"`)
	reVal := regexp.MustCompile(`"value":\s*"?(\d+)"?`)
	lines := strings.Split(string(out), "\n")
	var curTag, curDir string
	for _, ln := range lines {
		if m := reName.FindStringSubmatch(ln); len(m) == 3 {
			curTag = m[1]
			curDir = m[2]
		} else if m := reVal.FindStringSubmatch(ln); len(m) == 2 && curTag != "" && curTag != "direct" && curTag != "block" && curTag != "api" {
			v, _ := strconv.ParseUint(m[1], 10, 64)
			if curDir == "uplink" {
				upTotal += v
			} else if curDir == "downlink" {
				downTotal += v
			}
			curTag = ""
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

func upgradeAndStreamWS(w http.ResponseWriter, r *http.Request, producer func() []byte) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(producer())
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

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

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

	if err := sendFrame(producer()); err != nil {
		return
	}
	for range ticker.C {
		if err := sendFrame(producer()); err != nil {
			return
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

func restartXrayProcess(baseArgs []string, newCfg string) {
	cmdMu.Lock()
	defer cmdMu.Unlock()
	if activeCmd != nil && activeCmd.Process != nil {
		_ = activeCmd.Process.Signal(syscall.SIGTERM)
		_, _ = activeCmd.Process.Wait()
	}
	var args []string
	for i := 0; i < len(baseArgs); i++ {
		if (baseArgs[i] == "-c" || baseArgs[i] == "-config" || baseArgs[i] == "--config") && i+1 < len(baseArgs) {
			args = append(args, baseArgs[i], newCfg)
			i++
			continue
		}
		if strings.HasPrefix(baseArgs[i], "-c=") {
			args = append(args, "-c="+newCfg)
			continue
		}
		args = append(args, baseArgs[i])
	}
	cmd := exec.Command(xrayBinPath, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err == nil {
		activeCmd = cmd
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

	mux.HandleFunc("/proxies/", withCORS(func(w http.ResponseWriter, r *http.Request) {
		trimmed := strings.TrimPrefix(r.URL.Path, "/proxies/")
		if strings.HasSuffix(trimmed, "/delay") {
			rawName := strings.TrimSuffix(trimmed, "/delay")
			name, _ := url.PathUnescape(rawName)
			cfgMu.RLock()
			var target OutboundInfo
			for _, ob := range outboundList {
				if ob.Tag == name {
					target = ob
					break
				}
			}
			cfgMu.RUnlock()

			delay := 0
			if target.Address != "" && target.Port > 0 {
				t0 := time.Now()
				c, err := net.DialTimeout("tcp", net.JoinHostPort(target.Address, strconv.Itoa(target.Port)), 3*time.Second)
				if err == nil {
					_ = c.Close()
					delay = int(time.Since(t0).Milliseconds())
					if delay < 1 {
						delay = 1
					}
				}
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
				newCfg, newList, act := buildRuntimeConfig(origCfgPath, body.Name)
				runCfgPath = newCfg
				outboundList = newList
				selectedTag = act
				cfgMu.Unlock()
				go restartXrayProcess(baseArgs, newCfg)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	var prevUp, prevDown uint64
	var statMu sync.Mutex
	mux.HandleFunc("/traffic", withCORS(func(w http.ResponseWriter, r *http.Request) {
		upgradeAndStreamWS(w, r, func() []byte {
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
			return b
		})
	}))

	mux.HandleFunc("/memory", withCORS(func(w http.ResponseWriter, r *http.Request) {
		upgradeAndStreamWS(w, r, func() []byte {
			b, _ := json.Marshal(map[string]uint64{"inuse": getUsedMemBytes(), "oslimit": 0})
			return b
		})
	}))

	mux.HandleFunc("/connections", withCORS(func(w http.ResponseWriter, r *http.Request) {
		upgradeAndStreamWS(w, r, func() []byte {
			u, d := queryXrayTraffic()
			b, _ := json.Marshal(map[string]any{
				"downloadTotal": d,
				"uploadTotal":   u,
				"connections":   []any{},
			})
			return b
		})
	}))

	mux.HandleFunc("/rules", withCORS(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"rules": []any{}})
	}))

	mux.HandleFunc("/providers/proxies", withCORS(func(w http.ResponseWriter, r *http.Request) {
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

func main() {
	_ = bufio.NewReader(os.Stdin)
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
		runCfgPath, outboundList, selectedTag = buildRuntimeConfig(origCfgPath, "")
		cfgMu.Unlock()
		startYacdBridge(args)
		var runArgs []string
		for i := 0; i < len(args); i++ {
			if (args[i] == "-c" || args[i] == "-config" || args[i] == "--config") && i+1 < len(args) {
				runArgs = append(runArgs, args[i], runCfgPath)
				i++
				continue
			}
			if strings.HasPrefix(args[i], "-c=") {
				runArgs = append(runArgs, "-c="+runCfgPath)
				continue
			}
			runArgs = append(runArgs, args[i])
		}
		cmdMu.Lock()
		activeCmd = exec.Command(xrayBinPath, runArgs...)
		activeCmd.Stdout = os.Stdout
		activeCmd.Stderr = os.Stderr
		if err := activeCmd.Start(); err != nil {
			cmdMu.Unlock()
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		cmdMu.Unlock()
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
