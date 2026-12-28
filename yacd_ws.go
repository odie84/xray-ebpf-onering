package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

var (
	totalUp   int64
	totalDown int64
	lastUp    int64
	lastDown  int64
)

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, fmt.Errorf("missing key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, fmt.Errorf("hijack unsupported")
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := buf.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := buf.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func writeWSFrame(conn net.Conn, opcode byte, payload []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n := len(payload)
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	if n <= 125 {
		hdr = append(hdr, byte(n))
	} else if n <= 65535 {
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	} else {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, b[:]...)
	}
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func watchWSClose(conn net.Conn) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 256)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n > 0 && (buf[0]&0x0f) == 0x08 {
				return
			}
		}
	}()
	return done
}

func startStatsPoller() {
	ticker := time.NewTicker(1 * time.Second)
	for range ticker.C {
		up, down := queryXrayTrafficStats()
		trafficMu.Lock()
		lastUp = up
		lastDown = down
		trafficMu.Unlock()
	}
}

func getInstantSpeed() (int64, int64) {
	trafficMu.Lock()
	u := lastUp
	d := lastDown
	trafficMu.Unlock()
	return u, d
}

func readProcessMemoryBytes() int64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					var kb int64
					if _, err := fmt.Sscanf(fields[1], "%d", &kb); err == nil && kb > 0 {
						return kb * 1024
					}
				}
			}
		}
	}
	return 16777216
}

func buildConnectionsPayload() map[string]any {
	trafficMu.Lock()
	u := totalUp
	d := totalDown
	trafficMu.Unlock()

	now := time.Now()
	connMu.Lock()
	var active []YacdConn
	for _, c := range recentConn {
		if t, err := time.Parse(time.RFC3339, c.Start); err == nil {
			if now.Sub(t) <= 12*time.Second {
				active = append(active, c)
			}
		} else if tNano, err2 := time.Parse(time.RFC3339Nano, c.Start); err2 == nil {
			if now.Sub(tNano) <= 12*time.Second {
				active = append(active, c)
			}
		}
	}
	recentConn = active
	list := make([]YacdConn, len(active))
	copy(list, active)
	connMu.Unlock()

	if list == nil {
		list = []YacdConn{}
	}
	return map[string]any{
		"downloadTotal": d,
		"uploadTotal":   u,
		"connections":   list,
	}
}

func serveTrafficWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	closed := watchWSClose(conn)

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		up, down := getInstantSpeed()
		b, _ := json.Marshal(map[string]int64{"up": up, "down": down})
		if err := writeWSFrame(conn, 0x01, b); err != nil {
			return
		}
		select {
		case <-closed:
			return
		case <-ticker.C:
		}
	}
}

func serveMemoryWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	closed := watchWSClose(conn)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		b, _ := json.Marshal(map[string]int64{"inuse": readProcessMemoryBytes(), "oslimit": 0})
		if err := writeWSFrame(conn, 0x01, b); err != nil {
			return
		}
		select {
		case <-closed:
			return
		case <-ticker.C:
		}
	}
}

func serveConnectionsWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	closed := watchWSClose(conn)

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		b, _ := json.Marshal(buildConnectionsPayload())
		if err := writeWSFrame(conn, 0x01, b); err != nil {
			return
		}
		select {
		case <-closed:
			return
		case <-ticker.C:
		}
	}
}

func serveLogsWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	closed := watchWSClose(conn)

	logMu.Lock()
	initLogs := make([]string, len(logRing))
	copy(initLogs, logRing)
	lastIdx := len(logRing)
	logMu.Unlock()

	for _, entry := range initLogs {
		b, _ := json.Marshal(map[string]string{"type": "info", "payload": entry})
		if err := writeWSFrame(conn, 0x01, b); err != nil {
			return
		}
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-closed:
			return
		case <-ticker.C:
			logMu.Lock()
			if len(logRing) > lastIdx {
				batch := make([]string, len(logRing[lastIdx:]))
				copy(batch, logRing[lastIdx:])
				lastIdx = len(logRing)
				logMu.Unlock()
				for _, entry := range batch {
					b, _ := json.Marshal(map[string]string{"type": "info", "payload": entry})
					if err := writeWSFrame(conn, 0x01, b); err != nil {
						return
					}
				}
			} else {
				logMu.Unlock()
			}
		}
	}
}
