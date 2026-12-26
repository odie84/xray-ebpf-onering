package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"os/exec"

	routerCmd "github.com"
	statsCmd "github.com"
	"github.com"
	"github.com"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type LogEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

var (
	hasGamesRule bool

	groupMu   sync.Mutex
	proxyNow  string
	regionNow string
	googleNow string
	gamesNow  string
	globalNow = "Proxy"

	delayMu  sync.RWMutex
	delayMap = map[string]int{}
	trafficMu sync.Mutex
)

func pushLogLine(msg string) {
	pushLog("info", msg)
}

func pushLog(lvl, msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	if strings.Contains(msg, "[api -> api]") || strings.Contains(msg, "127.0.0.1:10085") {
		return
	}
	logMu.Lock()
	logRing = append(logRing, msg)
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
	conn, err := grpc.NewClient("127.0.0.1:10085", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return false
	}
	defer conn.Close()

	client := routerCmd.NewRoutingServiceClient(conn)
	_, err = client.AddRule(ctx, &routerCmd.AddRuleRequest{
		Config:       serial.ToTypedMessage(pbRouter),
		ShouldAppend: false,
	})
	if err != nil {
		pushLog("warning", "Live route reload note: "+err.Error())
		return false
	}
	return true
}

var restartMu sync.Mutex

func syncXrayLive(newTag string, args []string) {
	restartMu.Lock()
	defer restartMu.Unlock()

	cfgMu.Lock()
	newCfg, obs, sel, rules, hasGm := buildRuntimeConfig(origCfgPath, newTag)
	runCfgPath = newCfg
	outboundList = obs
	selectedTag = sel
	yacdRules = rules
	hasGamesRule = hasGm
	cfgMu.Unlock()

	restartXrayCoreOnly(newCfg)
	syncBypassPids()
}

func restartXrayCoreOnly(cfgPath string) {
	bin := "/tmp/.xbox-xr-rt/xray-core"
	if _, err := os.Stat(bin); err != nil {
		return
	}
	cmdMu.Lock()
	if activeCmd != nil && activeCmd.Process != nil {
		_ = activeCmd.Process.Kill()
		_, _ = activeCmd.Process.Wait()
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err == nil {
		activeCmd = cmd
		go func(c *exec.Cmd) {
			_ = c.Wait()
		}(cmd)
	}
	cmdMu.Unlock()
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
	if up > 0 || down > 0 {
		trafficMu.Lock()
		totalUp += up
		totalDown += down
		trafficMu.Unlock()
	}
	return up, down
}

func probeOutboundDelay(ob OutboundInfo, testURL string) int {
	syncBypassPids()
	if testURL == "" {
		testURL = "http://gstatic.com"
	}
	if pURL, err := url.Parse("http://127.0.0.1:7890"); err == nil {
		cli := &http.Client{
			Timeout: 4 * time.Second,
			Transport: &http.Transport{
				Proxy:                 http.ProxyURL(pURL),
				DisableKeepAlives:     true,
				TLSHandshakeTimeout:   3 * time.Second,
				ResponseHeaderTimeout: 3 * time.Second,
			},
		}
		t0 := time.Now()
		if resp, err := cli.Get(testURL); err == nil {
			_ = resp.Body.Close()
			if ms := int(time.Since(t0).Milliseconds()); ms > 0 {
				return ms
			}
			return 1
		}
	}
	if ob.Address == "" || ob.Port <= 0 {
		return 0
	}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(ob.Address, strconv.Itoa(ob.Port)), 3*time.Second)
	if err != nil {
		return 0
	}
	_ = c.Close()
	if ms := int(time.Since(t0).Milliseconds()); ms > 0 {
		return ms
	}
	return 1
}

func startAutoPingLoop() {
	runProbeAll := func() {
		cfgMu.RLock()
		obs := make([]OutboundInfo, len(outboundList))
		copy(obs, outboundList)
		curSel := selectedTag
		cfgMu.RUnlock()

		var wg sync.WaitGroup
		for _, ob := range obs {
			wg.Add(1)
			go func(o OutboundInfo) {
				defer wg.Done()
				ms := probeOutboundDelay(o, "")
				delayMu.Lock()
				if ms > 0 {
					delayMap[o.Tag] = ms
				} else {
					delete(delayMap, o.Tag)
				}
				delayMu.Unlock()
			}(ob)
		}
		wg.Wait()

		var bestTag string
		bestMs := 999999
		delayMu.RLock()
		for _, ob := range obs {
			if ms, ok := delayMap[ob.Tag]; ok && ms > 0 && ms < bestMs {
				bestMs = ms
				bestTag = ob.Tag
			}
		}
		delayMu.RUnlock()

		groupMu.Lock()
		isAuto := proxyNow == "AUTO" || proxyNow == ""
		groupMu.Unlock()

		if isAuto && bestTag != "" && bestTag != curSel {
			go syncXrayLive("AUTO", nil)
		}
	}

	time.Sleep(1500 * time.Millisecond)
	runProbeAll()

	ticker := time.NewTicker(45 * time.Second)
	for range ticker.C {
		runProbeAll()
	}
}

func startYacdBridge(xrayArgs []string) {
	syncBypassPids()
	time.AfterFunc(800*time.Millisecond, syncBypassPids)
	go tailAccessLog("/tmp/.xbox-xr-rt/access.log")
	go startAutoPingLoop()
	go startStatsPoller()

	mux := http.NewServeMux()
	uiDir := "/etc/xbox/mihomo/ui"
	for _, cand := range []string{
		"/etc/xbox/mihomo/ui",
		"/etc/xbox/sing-box/ui",
		"/etc/xbox/xray/ui",
		"/etc/xbox/ui",
	} {
		if _, err := os.Stat(filepath.Join(cand, "index.html")); err == nil {
			uiDir = cand
			break
		}
	}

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
			idxPath := filepath.Join(uiDir, "index.html")
			if _, err := os.Stat(idxPath); err == nil {
				http.ServeFile(w, r, idxPath)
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
			if isWebSocketUpgrade(r) {
				serveTrafficWS(w, r)
				return
			}
			writeCORS(w)
			w.Header().Set("Content-Type", "application/json")
			flusher, ok := w.(http.Flusher)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			for {
				up, down := getInstantSpeed()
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
			if isWebSocketUpgrade(r) {
				serveMemoryWS(w, r)
				return
			}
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
			if isWebSocketUpgrade(r) {
				serveLogsWS(w, r)
				return
			}
			writeCORS(w)
			w.Header().Set("Content-Type", "application/json")
			flusher, ok := w.(http.Flusher)
			if !ok {
				return
			}
			logMu.Lock()
			initLogs := make([]string, len(logRing))
			copy(initLogs, logRing)
			lastIdx := len(logRing)
			logMu.Unlock()

			for _, entry := range initLogs {
				b, _ := json.Marshal(map[string]string{"type": "info", "payload": entry})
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
							b, _ := json.Marshal(map[string]string{"type": "info", "payload": entry})
							_, _ = fmt.Fprintf(w, "%s\n", b)
						}
						lastIdx = len(logRing)
						flusher.Flush()
					}
					logMu.Unlock()
				}
			}

		case p == "/connections":
			if isWebSocketUpgrade(r) {
				serveConnectionsWS(w, r)
				return
			}
			if r.Method == http.MethodDelete {
				connMu.Lock()
				recentConn = nil
				connMu.Unlock()
				writeCORS(w)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeJSON(w, http.StatusOK, buildConnectionsPayload())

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
			if len(rSnap) == 0 {
				if raw, err := os.ReadFile("/tmp/.xbox-xr-rt/xray-yacd.json"); err == nil {
					var doc map[string]any
					if json.Unmarshal(raw, &doc) == nil {
						if rt, ok := doc["routing"].(map[string]any); ok {
							if rList, ok := rt["rules"].([]any); ok {
								for _, item := range rList {
									rm, ok := item.(map[string]any)
									if !ok {
										continue
									}
									px, _ := rm["outboundTag"].(string)
									if px == "" {
										px, _ = rm["balancerTag"].(string)
									}
									if doms, ok := rm["domain"].([]any); ok && len(doms) > 0 {
										rSnap = append(rSnap, YacdRule{Type: "Domain", Payload: fmt.Sprint(doms[0]), Proxy: px})
									} else if ips, ok := rm["ip"].([]any); ok && len(ips) > 0 {
										rSnap = append(rSnap, YacdRule{Type: "IPCIDR", Payload: fmt.Sprint(ips[0]), Proxy: px})
									} else if netw, _ := rm["network"].(string); netw != "" {
										rSnap = append(rSnap, YacdRule{Type: "Match", Payload: netw, Proxy: px})
									}
								}
							}
						}
					}
				}
			}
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
					"alive":   true,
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
			glNow := globalNow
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

			proxyAll := make([]string, 0, len(nodeNames)+2)
			proxyAll = append(proxyAll, "AUTO")
			proxyAll = append(proxyAll, nodeNames...)
			proxyAll = append(proxyAll, "DIRECT")
			proxiesMap["Proxy"] = map[string]any{
				"name":    "Proxy",
				"type":    "Selector",
				"udp":     true,
				"now":     pNow,
				"all":     proxyAll,
				"history": []any{},
			}

			subAll := make([]string, 0, len(nodeNames)+3)
			subAll = append(subAll, "Proxy", "AUTO")
			subAll = append(subAll, nodeNames...)
			subAll = append(subAll, "DIRECT")
			proxiesMap["Region"] = map[string]any{
				"name":    "Region",
				"type":    "Selector",
				"udp":     true,
				"now":     rNow,
				"all":     subAll,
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
				gamesAll := make([]string, 0, len(nodeNames)+3)
				gamesAll = append(gamesAll, "DIRECT", "Proxy", "AUTO")
				gamesAll = append(gamesAll, nodeNames...)
				proxiesMap["Games"] = map[string]any{
					"name":    "Games",
					"type":    "Selector",
					"udp":     true,
					"now":     gmNow,
					"all":     gamesAll,
					"history": []any{},
				}
			}

			gAll := make([]string, 0, len(nodeNames)+6)
			gAll = append(gAll, "Proxy", "AUTO", "Region", "Google")
			if hasGm {
				gAll = append(gAll, "Games")
			}
			gAll = append(gAll, nodeNames...)
			gAll = append(gAll, "DIRECT")
			proxiesMap["GLOBAL"] = map[string]any{
				"name":    "GLOBAL",
				"type":    "Selector",
				"udp":     true,
				"now":     glNow,
				"all":     gAll,
				"history": []any{},
			}

			writeJSON(w, http.StatusOK, map[string]any{"proxies": proxiesMap})

		case strings.HasPrefix(p, "/group/") && strings.HasSuffix(p, "/delay"):
			testURL := r.URL.Query().Get("url")
			cfgMu.RLock()
			obs := make([]OutboundInfo, len(outboundList))
			copy(obs, outboundList)
			cfgMu.RUnlock()

			res := map[string]int{}
			var resMu sync.Mutex
			var wg sync.WaitGroup
			for _, ob := range obs {
				wg.Add(1)
				go func(o OutboundInfo) {
					defer wg.Done()
					ms := probeOutboundDelay(o, testURL)
					if ms > 0 {
						delayMu.Lock()
						delayMap[o.Tag] = ms
						delayMu.Unlock()
						resMu.Lock()
						res[o.Tag] = ms
						resMu.Unlock()
					}
				}(ob)
			}
			wg.Wait()
			writeJSON(w, http.StatusOK, res)

		case strings.HasPrefix(p, "/proxies/"):
			rest := strings.TrimPrefix(p, "/proxies/")
			if unesc, err := url.PathUnescape(rest); err == nil {
				rest = unesc
			}
			if strings.HasSuffix(rest, "/delay") {
				tag := strings.TrimSuffix(rest, "/delay")
				if unescTag, err := url.PathUnescape(tag); err == nil {
					tag = unescTag
				}
				testURL := r.URL.Query().Get("url")
				cfgMu.RLock()
				var targetOb OutboundInfo
				obsSnap := make([]OutboundInfo, len(outboundList))
				copy(obsSnap, outboundList)
				for _, ob := range outboundList {
					if ob.Tag == tag {
						targetOb = ob
						break
					}
				}
				cfgMu.RUnlock()

				if targetOb.Address == "" {
					best := 0
					for _, ob := range obsSnap {
						if ms := probeOutboundDelay(ob, testURL); ms > 0 {
							delayMu.Lock()
							delayMap[ob.Tag] = ms
							delayMu.Unlock()
							if best == 0 || ms < best {
								best = ms
							}
						}
					}
					if best > 0 {
						writeJSON(w, http.StatusOK, map[string]any{"delay": best})
					} else {
						writeJSON(w, http.StatusGatewayTimeout, map[string]any{"message": "timeout"})
					}
					return
				}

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
					case "GLOBAL":
						globalNow = body.Name
						if body.Name != "Proxy" {
							proxyNow = body.Name
						}
					case "Region":
						regionNow = body.Name
					case "Google":
						googleNow = body.Name
					case "Games":
						gamesNow = body.Name
					default:
						proxyNow = body.Name
						globalNow = "Proxy"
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
			fp := filepath.Join(uiDir, filepath.Clean(p))
			if st, err := os.Stat(fp); err == nil && !st.IsDir() {
				http.ServeFile(w, r, fp)
				return
			}
			writeCORS(w)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	_ = http.ListenAndServe("0.0.0.0:9090", mux)
}
