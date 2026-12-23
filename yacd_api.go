package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	delayMu     sync.RWMutex
	nodeDelays  = map[string]int{}
	tailStarted bool
)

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

func makeHistory(tag string) []map[string]any {
	delayMu.RLock()
	d := nodeDelays[tag]
	delayMu.RUnlock()
	if d <= 0 {
		return []map[string]any{}
	}
	return []map[string]any{
		{"time": time.Now().UTC().Format(time.RFC3339), "delay": d},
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
	if !tailStarted {
		tailStarted = true
		go tailLogFile("/tmp/.xbox-xr-rt/access.log")
		go tailLogFile("/tmp/.xbox-xr-rt/error.log")
	}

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
		var nodeNames []string
		for _, ob := range list {
			nodeNames = append(nodeNames, ob.Tag)
			proxies[ob.Tag] = map[string]any{
				"name":    ob.Tag,
				"type":    strings.ToUpper(ob.Proto),
				"udp":     true,
				"history": makeHistory(ob.Tag),
			}
		}
		if len(nodeNames) == 0 {
			nodeNames = []string{"DIRECT"}
		}
		bestNode := nodeNames[0]
		if sel != "" && sel != "AUTO" && sel != "URL-Test" {
			bestNode = sel
		}
		if sel == "" || sel == "URL-Test" {
			sel = "AUTO"
		}

		proxyAll := append(append([]string{"AUTO"}, nodeNames...), "DIRECT")
		proxies["DIRECT"] = map[string]any{"name": "DIRECT", "type": "Direct", "udp": true, "history": makeHistory("DIRECT")}
		proxies["AUTO"] = map[string]any{
			"name":    "AUTO",
			"type":    "URLTest",
			"now":     bestNode,
			"all":     nodeNames,
			"udp":     true,
			"history": makeHistory(bestNode),
		}
		proxies["Proxy"] = map[string]any{
			"name":    "Proxy",
			"type":    "Selector",
			"now":     sel,
			"all":     proxyAll,
			"udp":     true,
			"history": makeHistory(bestNode),
		}
		proxies["GLOBAL"] = map[string]any{
			"name":    "GLOBAL",
			"type":    "Selector",
			"now":     sel,
			"all":     proxyAll,
			"udp":     true,
			"history": makeHistory(bestNode),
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
			if name == "Proxy" || name == "PROXY" || name == "GLOBAL" || name == "AUTO" {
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
			delayMu.Lock()
			nodeDelays[name] = delay
			delayMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": delay})
			return
		}

		if r.Method == http.MethodPut {
			var body struct {
				Name string
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.Name != "" {
				targetTag := body.Name
				if targetTag == "AUTO" {
					targetTag = "URL-Test"
				}
				cfgMu.Lock()
				newCfg, newList, act, newRules := buildRuntimeConfig(origCfgPath, targetTag)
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

	registerYacdStreams(mux)

	srv := &http.Server{
		Addr:              ":9090",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.ListenAndServe()
	}()
}
