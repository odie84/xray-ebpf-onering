package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var tailStarted bool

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
			// Mulai dari posisi saat ini (atau 8KB terakhir agar riwayat terbaru langsung muncul)
			if st.Size() > 8192 {
				offset = st.Size() - 8192
			} else {
				offset = 0
			}
			initialized = true
		} else if st.Size() < offset {
			// File di-reset / truncate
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
			"log-level":   "info",
		})
	}))

	mux.HandleFunc("/proxies", cors(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cfgMu.RLock()
		obs := append([]OutboundInfo(nil), outboundList...)
		sel := selectedTag
		cfgMu.RUnlock()

		proxies := map[string]any{
			"DIRECT": map[string]any{"name": "DIRECT", "type": "Direct", "history": []any{}},
			"REJECT": map[string]any{"name": "REJECT", "type": "Reject", "history": []any{}},
		}
		var names []string
		for _, o := range obs {
			names = append(names, o.Tag)
			proxies[o.Tag] = map[string]any{
				"name":    o.Tag,
				"type":    strings.ToUpper(o.Proto),
				"udp":     true,
				"history": []any{},
			}
		}
		if sel == "" && len(names) > 0 {
			sel = names[0]
		}
		proxies["GLOBAL"] = map[string]any{
			"name":    "GLOBAL",
			"type":    "Selector",
			"now":     sel,
			"all":     names,
			"history": []any{},
		}
		proxies["PROXY"] = map[string]any{
			"name":    "PROXY",
			"type":    "Selector",
			"now":     sel,
			"all":     names,
			"history": []any{},
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"proxies": proxies})
	}))

	mux.HandleFunc("/proxies/", cors(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/proxies/")
		if strings.HasSuffix(name, "/delay") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 45})
			return
		}
		if r.Method == http.MethodPut {
			var body struct {
				Name string `json:"name"`
			}
			if json.NewDecoder(r.Body).Decode(&body) == nil && body.Name != "" {
				_ = os.WriteFile(filepath.Join("/tmp/.xbox-xr-rt", "selected_proxy.txt"), []byte(body.Name), 0644)
				cfgMu.Lock()
				newCfg, obs, sel, rules := buildRuntimeConfig(origCfgPath, body.Name)
				runCfgPath = newCfg
				outboundList = obs
				selectedTag = sel
				yacdRules = rules
				cfgMu.Unlock()
				_ = startManagedXray(args, newCfg)
			}
			w.WriteHeader(http.StatusNoContent)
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
