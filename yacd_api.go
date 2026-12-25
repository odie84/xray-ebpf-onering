package main

import (
	"bufio"
	"context"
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

	routerCmd "github.com"
	"github.com"
	"github.com"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

var (
	tailStarted  bool
	delayMu      sync.RWMutex
	delayHistory = map[string][]map[string]any{}
	curLogLevel  = "info"

	hasGamesRule bool
	groupMu      sync.RWMutex
	urlTestNow   = ""
	proxyNow     = "AUTO"
	regionNow    = ""
	googleNow    = ""
	gamesNow     = "DIRECT"
	globalNow    = "Proxy"
)

func tailLogFile(path string) {
	var offset int64
	initialized := false

	for {
		st, err := os.Stat(path)
		if err != nil {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		if !initialized {
			if st.Size() > 8192 {
				offset = st.Size() - 8192
			} else {
				offset = 0
			}
			initialized = true
		} else if st.Size() < offset {
			offset = 0
		}

		if st.Size() > offset {
			f, err := os.Open(path)
			if err == nil {
				_, _ = f.Seek(offset, io.SeekStart)
				rd := bufio.NewReader(f)
				for {
					line, err := rd.ReadString('\n')
					if len(line) > 0 {
						offset += int64(len(line))
						clean := strings.TrimSpace(line)
						if strings.HasSuffix(path, "access.log") {
							parseAccessLine(clean)
						} else {
							pushLogLine(clean)
						}
					}
					if err != nil {
						break
					}
				}
				_ = f.Close()
			}
		}
		time.Sleep(350 * time.Millisecond)
	}
}

func recordDelay(tag string, ms int) {
	delayMu.Lock()
	defer delayMu.Unlock()
	entry := map[string]any{
		"time":  time.Now().Format(time.RFC3339),
		"delay": ms,
	}
	h := append(delayHistory[tag], entry)
	if len(h) > 10 {
		h = h[len(h)-10:]
	}
	delayHistory[tag] = h
}

func getDelayHistory(tag string) []map[string]any {
	delayMu.RLock()
	defer delayMu.RUnlock()
	if h, ok := delayHistory[tag]; ok && len(h) > 0 {
		cp := make([]map[string]any, len(h))
		copy(cp, h)
		return cp
	}
	return []map[string]any{}
}

func dialBypassed(network, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{
		Timeout: timeout,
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
	return d.Dial(network, addr)
}

func measureOutboundDelay(tag string) int {
	cfgMu.RLock()
	var targetAddr string
	var targetPort int
	for _, o := range outboundList {
		if o.Tag == tag {
			targetAddr = o.Address
			targetPort = o.Port
			break
		}
	}
	cfgMu.RUnlock()

	if targetAddr == "" || targetPort <= 0 {
		return 0
	}
	start := time.Now()
	conn, err := dialBypassed("tcp", net.JoinHostPort(targetAddr, strconv.Itoa(targetPort)), 3*time.Second)
	if err != nil {
		recordDelay(tag, 0)
		return 0
	}
	_ = conn.Close()
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	recordDelay(tag, ms)
	return ms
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

func reloadRuntimeAndRestart(newTag string, args []string) {
	cfgMu.Lock()
	newCfg, obs, sel, rules, hasGm := buildRuntimeConfig(origCfgPath, newTag)
	runCfgPath = newCfg
	outboundList = obs
	selectedTag = sel
	yacdRules = rules
	hasGamesRule = hasGm
	cfgMu.Unlock()

	if hotReloadRoutingLive(newCfg) {
		return
	}

	_ = startManagedXray(args, newCfg)
	syncBypassPids()
}

func testAllAndPickBest(args []string) map[string]int {
	cfgMu.RLock()
	obs := append([]OutboundInfo(nil), outboundList...)
	cfgMu.RUnlock()

	var wg sync.WaitGroup
	var mu sync.Mutex
	bestTag := ""
	bestMs := 999999
	resMap := map[string]int{}

	for _, o := range obs {
		wg.Add(1)
		go func(tag string) {
			defer wg.Done()
			d := measureOutboundDelay(tag)
			if d > 0 {
				mu.Lock()
				resMap[tag] = d
				if d < bestMs {
					bestMs = d
					bestTag = tag
				}
				mu.Unlock()
			}
		}(o.Tag)
	}
	wg.Wait()

	if bestTag != "" {
		groupMu.Lock()
		urlTestNow = bestTag
		pChoice := proxyNow
		groupMu.Unlock()

		if pChoice == "AUTO" || pChoice == "URL-Test" {
			reloadRuntimeAndRestart(bestTag, args)
		}
	}
	return resMap
}

func startYacdBridge(args []string) {
	if !tailStarted {
		tailStarted = true
		go tailLogFile("/tmp/.xbox-xr-rt/access.log")
		go tailLogFile("/tmp/.xbox-xr-rt/error.log")
	}
	go startStatsPoller()

	mux := http.NewServeMux()

	cors := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("/", cors(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"hello": "clash"})
			return
		}
		if r.URL.Path == "/ui" {
			http.Redirect(w, r, "/ui/", http.StatusMovedPermanently)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/ui/") {
			uiDirs := []string{"/www/ui", "/etc/xbox/mihomo/ui", "/etc/xbox/sing-box/ui", "/www/xbox/yacd", "/www/yacd"}
			for _, d := range uiDirs {
				if st, err := os.Stat(d); err == nil && st.IsDir() {
					http.StripPrefix("/ui/", http.FileServer(http.Dir(d))).ServeHTTP(w, r)
					return
				}
			}
		}
		http.NotFound(w, r)
	}))

	mux.HandleFunc("/version", cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": "1.18.10",
			"meta":    true,
			"premium": true,
		})
	}))

	mux.HandleFunc("/configs", cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch || r.Method == http.MethodPut {
			var patch map[string]any
			if json.NewDecoder(r.Body).Decode(&patch) == nil {
				if lvl, ok := patch["log-level"].(string); ok && lvl != "" {
					curLogLevel = lvl
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"port":        7890,
			"socks-port":  7890,
			"redir-port":  9797,
			"tproxy-port": 9898,
			"mixed-port":  7890,
			"allow-lan":   true,
			"mode":        "rule",
			"log-level":   curLogLevel,
		})
	}))

	mux.HandleFunc("/proxies", cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cfgMu.RLock()
		obs := append([]OutboundInfo(nil), outboundList...)
		sel := selectedTag
		hasGm := hasGamesRule
		cfgMu.RUnlock()

		proxies := map[string]any{
			"DIRECT": map[string]any{"name": "DIRECT", "type": "Direct", "udp": true, "history": []any{}},
			"REJECT": map[string]any{"name": "REJECT", "type": "Reject", "udp": true, "history": []any{}},
		}
		var names []string
		for _, o := range obs {
			names = append(names, o.Tag)
			proxies[o.Tag] = map[string]any{
				"name":    o.Tag,
				"type":    strings.ToUpper(o.Proto),
				"udp":     true,
				"history": getDelayHistory(o.Tag),
			}
		}
		if sel == "" && len(names) > 0 {
			sel = names[0]
		}
		if names == nil {
			names = []string{}
		}

		groupMu.Lock()
		if urlTestNow == "" {
			urlTestNow = sel
		}
		if len(names) > 1 {
			if regionNow == "" {
				regionNow = names[len(names)-1]
			}
			if googleNow == "" {
				googleNow = names[1]
			}
		}
		uNow := urlTestNow
		pNow := proxyNow
		rNow := regionNow
		gNow := googleNow
		gmNow := gamesNow
		glNow := globalNow
		groupMu.Unlock()

		proxies["AUTO"] = map[string]any{
			"name":    "AUTO",
			"type":    "URLTest",
			"now":     uNow,
			"all":     names,
			"udp":     true,
			"history": []any{},
		}

		if len(names) > 1 {
			mainAll := append([]string{"AUTO"}, names...)
			mainAll = append(mainAll, "DIRECT")

			regionAll := []string{names[len(names)-1], "Proxy"}
			regionAll = append(regionAll, names[:len(names)-1]...)
			regionAll = append(regionAll, "DIRECT")

			googleAll := []string{names[1], "Proxy"}
			for i, n := range names {
				if i != 1 {
					googleAll = append(googleAll, n)
				}
			}
			googleAll = append(googleAll, "DIRECT")

			proxies["Proxy"] = map[string]any{
				"name":    "Proxy",
				"type":    "Selector",
				"now":     pNow,
				"all":     mainAll,
				"udp":     true,
				"history": []any{},
			}
			proxies["Region"] = map[string]any{
				"name":    "Region",
				"type":    "Selector",
				"now":     rNow,
				"all":     regionAll,
				"udp":     true,
				"history": []any{},
			}
			proxies["Google"] = map[string]any{
				"name":    "Google",
				"type":    "Selector",
				"now":     gNow,
				"all":     googleAll,
				"udp":     true,
				"history": []any{},
			}

			globalAll := []string{"Proxy", "Region", "Google"}
			if hasGm {
				gamesAll := append([]string{"DIRECT", "Proxy"}, names...)
				proxies["Games"] = map[string]any{
					"name":    "Games",
					"type":    "Selector",
					"now":     gmNow,
					"all":     gamesAll,
					"udp":     true,
					"history": []any{},
				}
				globalAll = append(globalAll, "Games")
			}
			globalAll = append(globalAll, "AUTO", "DIRECT")
			globalAll = append(globalAll, names...)

			proxies["GLOBAL"] = map[string]any{
				"name":    "GLOBAL",
				"type":    "Selector",
				"now":     glNow,
				"all":     globalAll,
				"udp":     true,
				"history": []any{},
			}
		} else {
			singleAll := append([]string{"AUTO"}, names...)
			singleAll = append(singleAll, "DIRECT")
			proxies["PROXY"] = map[string]any{
				"name":    "PROXY",
				"type":    "Selector",
				"now":     pNow,
				"all":     singleAll,
				"udp":     true,
				"history": []any{},
			}
			proxies["GLOBAL"] = map[string]any{
				"name":    "GLOBAL",
				"type":    "Selector",
				"now":     "PROXY",
				"all":     append([]string{"PROXY", "AUTO", "DIRECT"}, names...),
				"udp":     true,
				"history": []any{},
			}
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"proxies": proxies})
	}))

	mux.HandleFunc("/proxies/", cors(func(w http.ResponseWriter, r *http.Request) {
		rawPath := strings.TrimPrefix(r.URL.Path, "/proxies/")
		decoded, err := url.PathUnescape(rawPath)
		if err != nil {
			decoded = rawPath
		}

		if strings.HasSuffix(decoded, "/delay") {
			nodeName := strings.TrimSuffix(decoded, "/delay")
			w.Header().Set("Content-Type", "application/json")
			if nodeName == "GLOBAL" || nodeName == "PROXY" || nodeName == "Proxy" || nodeName == "Region" || nodeName == "Google" || nodeName == "Games" || nodeName == "AUTO" || nodeName == "URL-Test" {
				resMap := testAllAndPickBest(args)
				_ = json.NewEncoder(w).Encode(resMap)
				return
			}
			d := measureOutboundDelay(nodeName)
			if d <= 0 {
				w.WriteHeader(http.StatusGatewayTimeout)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "timeout"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": d})
			return
		}

		if r.Method == http.MethodPut {
			var body struct {
				Name string `json:"name"`
			}
			if json.NewDecoder(r.Body).Decode(&body) == nil && body.Name != "" {
				choice := body.Name
				groupMu.Lock()
				switch decoded {
				case "Proxy", "PROXY":
					proxyNow = choice
				case "Region":
					regionNow = choice
				case "Google":
					googleNow = choice
				case "Games":
					gamesNow = choice
				case "GLOBAL":
					globalNow = choice
				}
				uBest := urlTestNow
				groupMu.Unlock()

				if (decoded == "Proxy" || decoded == "PROXY") && choice == "AUTO" {
					if uBest != "" {
						reloadRuntimeAndRestart(uBest, args)
					} else {
						testAllAndPickBest(args)
					}
				} else if decoded == "Proxy" || decoded == "PROXY" {
					reloadRuntimeAndRestart(choice, args)
				} else {
					reloadRuntimeAndRestart("", args)
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	mux.HandleFunc("/group/", cors(func(w http.ResponseWriter, r *http.Request) {
		rawPath := strings.TrimPrefix(r.URL.Path, "/group/")
		decoded, err := url.PathUnescape(rawPath)
		if err != nil {
			decoded = rawPath
		}
		if strings.HasSuffix(decoded, "/delay") {
			w.Header().Set("Content-Type", "application/json")
			resMap := testAllAndPickBest(args)
			_ = json.NewEncoder(w).Encode(resMap)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))

	mux.HandleFunc("/rules", cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cfgMu.RLock()
		rl := append([]YacdRule(nil), yacdRules...)
		cfgMu.RUnlock()
		if rl == nil {
			rl = []YacdRule{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rules": rl})
	}))

	mux.HandleFunc("/connections", cors(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			connMu.Lock()
			recentConn = nil
			connMu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if isWebSocketUpgrade(r) {
			serveConnectionsWS(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(buildConnectionsPayload())
	}))

	mux.HandleFunc("/traffic", cors(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgrade(r) {
			serveTrafficWS(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		up, down := getInstantSpeed()
		_ = json.NewEncoder(w).Encode(map[string]any{"up": up, "down": down})
	}))

	mux.HandleFunc("/memory", cors(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgrade(r) {
			serveMemoryWS(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"inuse": 28 * 1024 * 1024, "oslimit": 0})
	}))

	mux.HandleFunc("/logs", cors(func(w http.ResponseWriter, r *http.Request) {
		if isWebSocketUpgrade(r) {
			serveLogsWS(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		logMu.Lock()
		out := strings.Join(logRing, "\n")
		logMu.Unlock()
		_, _ = w.Write([]byte(out + "\n"))
	}))

	srv := &http.Server{
		Addr:    ":9090",
		Handler: mux,
	}
	go func() {
		_ = srv.ListenAndServe()
	}()
}

func pushLogLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.Contains(line, "[api -> api]") || strings.Contains(line, "127.0.0.1:10085") {
		return
	}
	logMu.Lock()
	logRing = append(logRing, line)
	if len(logRing) > 200 {
		logRing = logRing[len(logRing)-200:]
	}
	logMu.Unlock()
}
