package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	statsMu       sync.RWMutex
	totalUp       uint64
	totalDown     uint64
	instUpSpeed   uint64
	instDownSpeed uint64
	pollerStarted bool
)

func startStatsPoller() {
	statsMu.Lock()
	if pollerStarted {
		statsMu.Unlock()
		return
	}
	pollerStarted = true
	statsMu.Unlock()

	var prevUp, prevDown uint64
	first := true

	for {
		time.Sleep(1 * time.Second)
		if xrayBinPath == "" {
			continue
		}
		out, err := exec.Command(xrayBinPath, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "outbound>>>").Output()
		if err != nil {
			continue
		}
		var up, down uint64
		lines := strings.Split(string(out), "\n")
		var curName string
		for _, ln := range lines {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, `"name":`) {
				curName = strings.Trim(strings.TrimPrefix(ln, `"name":`), ` ",`)
			} else if strings.HasPrefix(ln, `"value":`) {
				valStr := strings.Trim(strings.TrimPrefix(ln, `"value":`), ` ",`)
				v, _ := strconv.ParseUint(valStr, 10, 64)
				if strings.Contains(curName, ">>>traffic>>>uplink") && !strings.Contains(curName, "outbound>>>api>>>") && !strings.Contains(curName, "outbound>>>direct>>>") && !strings.Contains(curName, "outbound>>>block>>>") {
					up += v
				} else if strings.Contains(curName, ">>>traffic>>>downlink") && !strings.Contains(curName, "outbound>>>api>>>") && !strings.Contains(curName, "outbound>>>direct>>>") && !strings.Contains(curName, "outbound>>>block>>>") {
					down += v
				}
			}
		}

		statsMu.Lock()
		if !first && up >= prevUp && down >= prevDown {
			instUpSpeed = up - prevUp
			instDownSpeed = down - prevDown
		} else {
			instUpSpeed = 0
			instDownSpeed = 0
		}
		prevUp = up
		prevDown = down
		totalUp = up
		totalDown = down
		first = false
		statsMu.Unlock()
	}
}

func getInstantSpeed() (uint64, uint64) {
	statsMu.RLock()
	defer statsMu.RUnlock()
	return instUpSpeed, instDownSpeed
}

func buildConnectionsPayload() map[string]any {
	connMu.Lock()
	list := make([]YacdConn, len(recentConn))
	copy(list, recentConn)
	connMu.Unlock()

	// Urutkan terbaru di atas
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}

	statsMu.RLock()
	up := totalUp
	down := totalDown
	statsMu.RUnlock()

	return map[string]any{
		"connections":   list,
		"downloadTotal": down,
		"uploadTotal":   up,
	}
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Upgrade")), "websocket")
}

func hijackWS(w http.ResponseWriter, r *http.Request) (net.Conn, bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing ws key", http.StatusBadRequest)
		return nil, false
	}
	h := sha1.New()
	h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, false
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return nil, false
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	_, _ = bufrw.WriteString(resp)
	_ = bufrw.Flush()
	return conn, true
}

func writeWSFrame(conn net.Conn, payload []byte) error {
	l := len(payload)
	var hdr []byte
	if l <= 125 {
		hdr = []byte{0x81, byte(l)}
	} else if l <= 65535 {
		hdr = []byte{0x81, 126, byte(l >> 8), byte(l)}
	} else {
		hdr = []byte{
			0x81, 127,
			byte(l >> 56), byte(l >> 48), byte(l >> 40), byte(l >> 32),
			byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l),
		}
	}
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
}

func serveConnectionsWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer conn.Close()

	for {
		b, _ := json.Marshal(buildConnectionsPayload())
		if err := writeWSFrame(conn, b); err != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}
}

func serveTrafficWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer conn.Close()

	for {
		up, down := getInstantSpeed()
		b, _ := json.Marshal(map[string]any{"up": up, "down": down})
		if err := writeWSFrame(conn, b); err != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}
}

func serveMemoryWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer conn.Close()

	for {
		b, _ := json.Marshal(map[string]any{"inuse": 28 * 1024 * 1024, "oslimit": 0})
		if err := writeWSFrame(conn, b); err != nil {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

func serveLogsWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer conn.Close()

	sent := 0
	for {
		logMu.Lock()
		n := len(logRing)
		if sent > n {
			sent = 0
		}
		newLines := append([]string(nil), logRing[sent:]...)
		sent = n
		logMu.Unlock()

		for _, ln := range newLines {
			b, _ := json.Marshal(map[string]any{
				"type":    "info",
				"payload": ln,
			})
			if err := writeWSFrame(conn, b); err != nil {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}
