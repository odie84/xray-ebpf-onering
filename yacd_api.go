package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	// Lengkapi path repositori dan sub-package yang dituju
	routerCmd "github.com"
	statsCmd "github.com"
	"github.com"
	"github.com"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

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
	Upload      int64        `json:"upload"`
	Download    int64        `json:"download"`
	Start       string       `json:"start"`
	Chains      []string     `json:"chains"`
	Rule        string       `json:"rule"`
	RulePayload string       `json:"rulePayload"`
}

type LogEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

var (
	cfgMu        sync.RWMutex
	origCfgPath  string
	runCfgPath   string
	outboundList []OutboundInfo
	selectedTag  string
	yacdRules    []YacdRule
	hasGamesRule bool

	groupMu   sync.Mutex
	proxyNow  string
	regionNow string
	googleNow string
	gamesNow  string

	delayMu  sync.RWMutex
	delayMap = map[string]int{}

	connMu     sync.Mutex
	connSeq    int64
	recentConn []YacdConn

	logMu   sync.Mutex
	logRing []LogEntry

	procMu  sync.Mutex
	xrayCmd *exec.Cmd
)

func pushLog(lvl, msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	if strings.Contains(msg, "[api -> api]") || strings.Contains(msg, "127.0.0.1:10085") {
		return
	}
	logMu.Lock()
	logRing = append(logRing, LogEntry{Type: lvl, Payload: msg})
	if len(logRing) > 120 {
		logRing = logRing[len(logRing)-120:]
	}
	logMu.Unlock()
}

func tailAccessLog(path string) {
	var offset int64
	for {
		st, err := os.Stat(path)
		if err != nil {
			time.Sleep(1 * time.Second)
			continue
		}
		if st.Size() < offset {
			offset = 0
		}
		if st.Size() > offset {
			f, err := os.Open(path)
			if err == nil {
				_, _ = f.Seek(offset, io.SeekStart)
				sc := bufio.NewScanner(f)
				for sc.Scan() {
					line := sc.Text()
					parseAccessLine(line)
				}
				offset, _ = f.Seek(0, io.SeekCurrent)
				_ = f.Close()
			}
		}
		time.Sleep(800 * time.Millisecond)
	}
}

func startManagedXray(args []string, cfgPath string) error {
	procMu.Lock()
	defer procMu.Unlock()

	if xrayCmd != nil && xrayCmd.Process != nil {
		_ = xrayCmd.Process.Kill()
		_, _ = xrayCmd.Process.Wait()
		xrayCmd = nil
	}

	rtBin := "/tmp/.xbox-xr-rt/xray-core"
	_ = os.MkdirAll(filepath.Dir(rtBin), 0755)
	if selfPath, err := os.Executable(); err == nil {
		_ = os.Remove(rtBin)
		_ = os.Symlink(selfPath, rtBin)
	}

	newArgs := make([]string, len(args))
	copy(newArgs, args)
	replaced := false
	for i := 0; i < len(newArgs); i++ {
		if (newArgs[i] == "-c" || newArgs[i] == "-config") && i+1 < len(newArgs) {
			newArgs[i+1] = cfgPath
			replaced = true
			break
		}
	}
	if !replaced {
		newArgs = append(newArgs, "-c", cfgPath)
	}

	cmd := exec.Command(rtBin, newArgs...)
	cmd.Env = append(os.Environ(), "XRAY_CORE_CHILD=1")
	stderr, _ := cmd.StderrPipe()
	stdout, _ := cmd.StdoutPipe()

	if err := cmd.Start(); err != nil {
		return err
	}
	xrayCmd = cmd

	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			pushLog("info", sc.Text())
		}
	}()
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			lvl := "warning"
			if strings.Contains(strings.ToLower(line), "error") || strings.Contains(strings.ToLower(line), "failed") {
				lvl = "error"
			}
			pushLog(lvl, line)
		}
	}()

	return nil
}

func hotReloadRoutingLive(cfgPath string) bool {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false
	}
	var xc conf.Config
	if err := json.Unmarshal(raw, &xc); err != nil || xc.RouterConfig == nil {
		return false
	}
	pbRouter, err := xc.RouterConfig.Build()
	if err != nil {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, "127.0.0.1:10085", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		return false
	}
	defer conn.Close()

	client := routerCmd.NewRoutingServiceClient(conn)
	_, err = client.AddRule(ctx, &routerCmd.AddRuleRequest{
		Config:       serial.ToTypedMessage(pbRouter),
		ShouldAppend: false,
	})
	return err == nil
}

func syncXrayLive(newTag string, args []string) {
	cfgMu.Lock()
	newCfg, obs, sel, rules, hasGm := buildRuntimeConfig(origCfgPath, newTag)
	runCfgPath = newCfg
	outboundList = obs
	selectedTag = sel
	yacdRules = rules
	hasGamesRule = hasGm
	cfgMu.Unlock()

	if hotReloadRoutingLive(newCfg) {
		syncBypassPids()
		return
	}

	_ = startManagedXray(args, newCfg)
	syncBypassPids()
	time.AfterFunc(800*time.Millisecond, syncBypassPids)
}

func queryXrayTrafficStats() (int64, int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()

	conn, err := grpc.DialContext(ctx, "127.0.0.1:10085", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		return 0, 0
	}
	defer conn.Close()

	client := statsCmd.NewStatsServiceClient(conn)
	resp, err := client.QueryStats(ctx, &statsCmd.QueryStatsRequest{
		Pattern: "outbound>>>",
		Reset_:  true,
	})
	if err != nil || resp == nil {
		return 0, 0
	}

	var up, down int64
	for _, st := range resp.Stat {
		if strings.Contains(st.Name, ">>>api>>>") || strings.Contains(st.Name, ">>>block>>>") {
			continue
		}
		if strings.HasSuffix(st.Name, ">>>traffic>>>uplink") {
			up += st.Value
		} else if strings.HasSuffix(st.Name, ">>>traffic>>>downlink") {
			down += st.Value
		}
	}
	return up, down
}

func probeOutboundDelay(ob OutboundInfo, testURL string) int {
	if ob.Address == "" || ob.Port <= 0 {
		return 0
	}
	if testURL == "" {
		testURL = "https://gstatic.com"
	}

	dialer := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 666)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	start := time.Now()
	conn, err := dialer.Dial("tcp", net.JoinHostPort(ob.Address, strconv.Itoa(ob.Port)))
	if err != nil {
		return 0
	}
	defer conn.Close()

	if ob.Port == 443 {
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		_ = tlsConn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			return 0
		}
		_ = tlsConn.Close()
	}

	ms := int(time.Since(start).Milliseconds())
	if ms <= 0 {
		ms = 1
	}
	return ms
}

func startYacdBridge(origCfg string, xrayArgs []string) {
	origCfgPath = origCfg
	rtCfg, obs, sel, rules, hasGm := buildRuntimeConfig(origCfg, "")

	cfgMu.Lock()
	runCfgPath = rtCfg
	outboundList = obs
	selectedTag = sel
	yacdRules = rules
	hasGamesRule = hasGm
	cfgMu.Unlock()

	_ = startManagedXray(xrayArgs, rtCfg)
	syncBypassPids()
	time.AfterFunc(800*time.Millisecond, syncBypassPids)
	go tailAccessLog("/tmp/.xbox-xr-rt/access.log")

	mux := http.NewServeMux()
	uiDir := "/etc/xbox/ui"

	writeCORS := func(w http.ResponseWriter) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	}

	writeJSON := func(w http.ResponseWriter, code int, v any) {
		writeCORS(w)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			writeCORS(w)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		p := r.URL.Path
		switch {
		case p == "/" || p == "/ui" || p == "/ui/":
			if _, err := os.Stat(filepath.Join(uiDir, "index.html")); err == nil {
				http.Redirect(w, r, "/ui/index.html", http.StatusFound)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"hello": "clash"})

		case strings.HasPrefix(p, "/ui/"):
			rel := strings.TrimPrefix(p, "/ui/")
			if rel == "" {
				rel = "index.html"
			}
			fp := filepath.Join(uiDir, filepath.Clean(rel))
			if st, err := os.Stat(fp); err == nil && !st.IsDir() {
				http.ServeFile(w, r, fp)
				return
			}
			http.NotFound(w, r)

		case p == "/version":
			writeJSON(w, http.StatusOK, map[string]any{
				"version": "1.18.10",
				"premium": true,
				"meta":    true,
			})

		case p == "/configs":
			if r.Method == http.MethodPatch || r.Method == http.MethodPut {
				writeCORS(w)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"port":        7890,
				"socks-port":  7890,
				"redir-port":  9898,
				"tproxy-port": 9898,
				"mixed-port":  7890,
				"allow-lan":   true,
				"mode":        "rule",
				"log-level":   "info",
				"ipv6":        false,
			})

		case p == "/traffic":
			writeCORS(w)
			w.Header().Set("Content-Type", "application/json")
			flusher, ok := w.(http.Flusher)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			for {
				up, down := queryXrayTrafficStats()
				payload, _ := json.Marshal(map[string]int64{"up": up, "down": down})
				if _, err := fmt.Fprintf(w, "%s\n", payload); err != nil {
					return
				}
				flusher.Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(1 * time.Second):
				}
			}

		case p == "/memory":
			writeCORS(w)
			w.Header().Set("Content-Type", "application/json")
			flusher, ok := w.(http.Flusher)
			if !ok {
				return
			}
			for {
				payload, _ := json.Marshal(map[string]int64{"inuse": 16777216, "oslimit": 0})
				if _, err := fmt.Fprintf(w, "%s\n", payload); err != nil {
					return
				}
				flusher.Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(2 * time.Second):
				}
			}

		case p == "/logs":
			writeCORS(w)
			w.Header().Set("Content-Type", "application/json")
			flusher, ok := w.(http.Flusher)
			if !ok {
				return
			}
			logMu.Lock()
			initLogs := make([]LogEntry, len(logRing))
			copy(initLogs, logRing)
			lastIdx := len(logRing)
			logMu.Unlock()

			for _, entry := range initLogs {
				b, _ := json.Marshal(entry)
				_, _ = fmt.Fprintf(w, "%s\n", b)
			}
			flusher.Flush()

			for {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(1 * time.Second):
					logMu.Lock()
					if len(logRing) > lastIdx {
						for _, entry := range logRing[lastIdx:] {
							b, _ := json.Marshal(entry)
							_, _ = fmt.Fprintf(w, "%s\n", b)
						}
						lastIdx = len(logRing)
						flusher.Flush()
					}
					logMu.Unlock()
				}
			}

		case p == "/connections":
			if r.Method == http.MethodDelete {
				connMu.Lock()
				recentConn = nil
				connMu.Unlock()
				writeCORS(w)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			connMu.Lock()
			snap := make([]YacdConn, len(recentConn))
			copy(snap, recentConn)
			connMu.Unlock()
			if snap == nil {
				snap = []YacdConn{}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"downloadTotal": 0,
				"uploadTotal":   0,
				"connections":   snap,
			})

		case strings.HasPrefix(p, "/connections/"):
			id := strings.TrimPrefix(p, "/connections/")
			connMu.Lock()
			var filtered []YacdConn
			for _, c := range recentConn {
				if c.ID != id {
					filtered = append(filtered, c)
				}
			}
			recentConn = filtered
			connMu.Unlock()
			writeCORS(w)
			w.WriteHeader(http.StatusNoContent)

		case p == "/rules":
			cfgMu.RLock()
			rSnap := make([]YacdRule, len(yacdRules))
			copy(rSnap, yacdRules)
			cfgMu.RUnlock()
			if rSnap == nil {
				rSnap = []YacdRule{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"rules": rSnap})

		case p == "/providers/proxies":
			writeJSON(w, http.StatusOK, map[string]any{"providers": map[string]any{}})

		case p == "/providers/rules":
			writeJSON(w, http.StatusOK, map[string]any{"providers": map[string]any{}})

		case p == "/proxies":
			cfgMu.RLock()
			obs := make([]OutboundInfo, len(outboundList))
			copy(obs, outboundList)
			hasGm := hasGamesRule
			cfgMu.RUnlock()

			delayMu.RLock()
			dCopy := make(map[string]int, len(delayMap))
			for k, v := range delayMap {
				dCopy[k] = v
			}
			delayMu.RUnlock()

			proxiesMap := map[string]any{
				"DIRECT": map[string]any{
					"name":    "DIRECT",
					"type":    "Direct",
					"udp":     true,
					"history": []any{},
				},
				"REJECT": map[string]any{
					"name":    "REJECT",
					"type":    "Reject",
					"udp":     true,
					"history": []any{},
				},
			}

			var nodeNames []string
			bestNode := ""
			bestDelay := 999999
			nowStr := time.Now().Format(time.RFC3339)

			for _, ob := range obs {
				nodeNames = append(nodeNames, ob.Tag)
				hist := []any{}
				if ms, ok := dCopy[ob.Tag]; ok && ms > 0 {
					hist = []any{map[string]any{"time": nowStr, "delay": ms}}
					if ms < bestDelay {
						bestDelay = ms
						bestNode = ob.Tag
					}
				}
				proxiesMap[ob.Tag] = map[string]any{
					"name":    ob.Tag,
					"type":    strings.ToUpper(ob.Proto),
					"udp":     true,
					"history": hist,
				}
			}
			if bestNode == "" && len(nodeNames) > 0 {
				bestNode = nodeNames[0]
			}

			groupMu.Lock()
			pNow := proxyNow
			rNow := regionNow
			gNow := googleNow
			gmNow := gamesNow
			groupMu.Unlock()

			autoHist := []any{}
			if bestDelay < 999999 {
				autoHist = []any{map[string]any{"time": nowStr, "delay": bestDelay}}
			}
			proxiesMap["AUTO"] = map[string]any{
				"name":    "AUTO",
				"type":    "URLTest",
				"udp":     true,
				"now":     bestNode,
				"all":     nodeNames,
				"history": autoHist,
			}

			proxyAll := append([]string{"AUTO"}, nodeNames...)
			proxyAll = append(proxyAll, "DIRECT")
			proxiesMap["Proxy"] = map[string]any{
				"name":    "Proxy",
				"type":    "Selector",
				"udp":     true,
				"now":     pNow,
				"all":     proxyAll,
				"history": []any{},
			}

			subAll := append([]string{"Proxy", "AUTO"}, nodeNames...)
			subAll = append(subAll, "DIRECT")
			proxiesMap["Region"] = map[string]any{
				"name":    "Region",
				"type":    "Selector",
				"udp":     true,
				"now":     rNow,
				"all":     subAll,
				"history": []any{},
			}
			proxiesMap["Google"] = map[string]any{
				"name":    "Google",
				"type":    "Selector",
				"udp":     true,
				"now":     gNow,
				"all":     subAll,
				"history": []any{},
			}
			if hasGm {
				gamesAll := append([]string{"DIRECT", "Proxy", "AUTO"}, nodeNames...)
				proxiesMap["Games"] = map[string]any{
					"name":    "Games",
					"type":    "Selector",
					"udp":     true,
					"now":     gmNow,
					"all":     gamesAll,
					"history": []any{},
				}
			}

			writeJSON(w, http.StatusOK, map[string]any{"proxies": proxiesMap})

		case strings.HasPrefix(p, "/proxies/"):
			rest := strings.TrimPrefix(p, "/proxies/")
			if strings.HasSuffix(rest, "/delay") {
				tag := strings.TrimSuffix(rest, "/delay")
				testURL := r.URL.Query().Get("url")
				cfgMu.RLock()
				var targetOb OutboundInfo
				for _, ob := range outboundList {
					if ob.Tag == tag {
						targetOb = ob
						break
					}
				}
				cfgMu.RUnlock()

				ms := probeOutboundDelay(targetOb, testURL)
				if ms > 0 {
					delayMu.Lock()
					delayMap[tag] = ms
					delayMu.Unlock()
					writeJSON(w, http.StatusOK, map[string]any{"delay": ms})
				} else {
					writeJSON(w, http.StatusGatewayTimeout, map[string]any{"message": "timeout"})
				}
				return
			}

			if r.Method == http.MethodPut {
				var body struct {
					Name string `json:"name"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body.Name != "" {
					groupMu.Lock()
					switch rest {
					case "Region":
						regionNow = body.Name
					case "Google":
						googleNow = body.Name
					case "Games":
						gamesNow = body.Name
					default:
						proxyNow = body.Name
					}
					pCur := proxyNow
					groupMu.Unlock()

					go syncXrayLive(pCur, xrayArgs)
				}
				writeCORS(w)
				w.WriteHeader(http.StatusNoContent)
				return
			}

			writeJSON(w, http.StatusOK, map[string]any{"name": rest})

		default:
			writeCORS(w)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	_ = http.ListenAndServe("0.0.0.0:9090", mux)
}
