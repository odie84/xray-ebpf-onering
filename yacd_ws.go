package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

func tailLogFile(path string) {
	var offset int64
	for {
		time.Sleep(1 * time.Second)
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			continue
		}
		if st.Size() < offset {
			offset = 0
		}
		if st.Size() > offset {
			_, _ = f.Seek(offset, 0)
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				pushLogLine(sc.Text())
			}
			offset = st.Size()
		}
		_ = f.Close()
	}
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

func readProcRssBytes(pid int) uint64 {
	p := "/proc/self/status"
	if pid > 0 {
		p = "/proc/" + strconv.Itoa(pid) + "/status"
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(ln, "VmRSS:") {
			fields := strings.Fields(ln)
			if len(fields) >= 2 {
				v, _ := strconv.ParseUint(fields[1], 10, 64)
				return v * 1024
			}
		}
	}
	return 0
}

func getUsedMemBytes() uint64 {
	rss := readProcRssBytes(0)
	cmdMu.Lock()
	if activeCmd != nil && activeCmd.Process != nil {
		rss += readProcRssBytes(activeCmd.Process.Pid)
	}
	cmdMu.Unlock()
	return rss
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

	delayMu.Lock()
	for k, v := range res {
		nodeDelays[k] = v
	}
	delayMu.Unlock()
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

func registerYacdStreams(mux *http.ServeMux) {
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
}
