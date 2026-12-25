package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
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
	statsMu      sync.RWMutex
	totalUp      int64
	totalDown    int64
	lastUpRate   int64
	lastDownRate int64
	pollerActive bool
)

func queryXrayTraffic() (uint64, uint64) {
	bin := "/tmp/.xbox-xr-rt/xray-core"
	cmd := exec.Command(bin, "api", "statsquery", "--server=127.0.0.1:10085", "-reset=false")
	out, err := cmd.Output()
	if err != nil {
		return 0, 0
	}

	var upSum, downSum uint64
	lines := strings.Split(string(out), "\n")
	var curName string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "\"name\":") {
			curName = strings.Trim(strings.TrimPrefix(line, "\"name\":"), " \",")
		} else if strings.HasPrefix(line, "\"value\":") && curName != "" {
			valStr := strings.Trim(strings.TrimPrefix(line, "\"value\":"), " \",")
			val, _ := strconv.ParseUint(valStr, 10, 64)
			if strings.HasPrefix(curName, "outbound>>>") && !strings.Contains(curName, ">>>api>>>") && !strings.Contains(curName, ">>>dns-out>>>") {
				if strings.HasSuffix(curName, ">>>uplink") {
					upSum += val
				} else if strings.HasSuffix(curName, ">>>downlink") {
					downSum += val
				}
			}
			curName = ""
		}
	}
	return upSum, downSum
}

func startStatsPoller() {
	statsMu.Lock()
	if pollerActive {
		statsMu.Unlock()
		return
	}
	pollerActive = true
	statsMu.Unlock()

	var prevUp int64
	var prevDown int64
	initialized := false
	lastTick := time.Now()

	for {
		time.Sleep(1 * time.Second)
		now := time.Now()
		dt := now.Sub(lastTick).Seconds()
		if dt <= 0.1 {
			dt = 1.0
		}
		lastTick = now

		upRaw, downRaw := queryXrayTraffic()
		curUp := int64(upRaw)
		curDown := int64(downRaw)

		statsMu.Lock()
		if !initialized || curUp < prevUp || curDown < prevDown {
			prevUp = curUp
			prevDown = curDown
			totalUp = curUp
			totalDown = curDown
			lastUpRate = 0
			lastDownRate = 0
			initialized = true
		} else {
			dUp := curUp - prevUp
			dDown := curDown - prevDown
			prevUp = curUp
			prevDown = curDown
			totalUp = curUp
			totalDown = curDown
			lastUpRate = int64(float64(dUp) / dt)
			lastDownRate = int64(float64(dDown) / dt)
		}
		statsMu.Unlock()
	}
}

func getInstantSpeed() (int64, int64) {
	statsMu.RLock()
	defer statsMu.RUnlock()
	return lastUpRate, lastDownRate
}

func buildConnectionsPayload() map[string]any {
	statsMu.RLock()
	u := totalUp
	d := totalDown
	statsMu.RUnlock()

	connMu.Lock()
	list := make([]YacdConn, len(recentConn))
	copy(list, recentConn)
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

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") &&
		strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func hijackWS(w http.ResponseWriter, r *http.Request) (net.Conn, bool) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return nil, false
	}
	h := sha1.New()
	_, _ = h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, false
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return nil, false
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	_, _ = buf.WriteString(resp)
	_ = buf.Flush()
	return conn, true
}

func writeWSJSON(conn net.Conn, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return writeWSFrame(conn, data)
}

func writeWSFrame(conn net.Conn, payload []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	length := len(payload)
	var header []byte
	if length <= 125 {
		header = []byte{0x81, byte(length)}
	} else if length <= 65535 {
		header = make([]byte, 4)
		header[0] = 0x81
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:4], uint16(length))
	} else {
		header = make([]byte, 10)
		header[0] = 0x81
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:10], uint64(length))
	}
	if _, err := conn.Write(header); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
}

func serveTrafficWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer func() { _ = conn.Close() }()

	for {
		up, down := getInstantSpeed()
		if err := writeWSJSON(conn, map[string]any{"up": up, "down": down}); err != nil {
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
	defer func() { _ = conn.Close() }()

	for {
		if err := writeWSJSON(conn, map[string]any{"inuse": 28 * 1024 * 1024, "oslimit": 0}); err != nil {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

func serveConnectionsWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer func() { _ = conn.Close() }()

	for {
		if err := writeWSJSON(conn, buildConnectionsPayload()); err != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}
}

func serveLogsWS(w http.ResponseWriter, r *http.Request) {
	conn, ok := hijackWS(w, r)
	if !ok {
		return
	}
	defer func() { _ = conn.Close() }()

	lastIdx := 0
	for {
		logMu.Lock()
		n := len(logRing)
		var batch []string
		if n > lastIdx {
			batch = append(batch, logRing[lastIdx:n]...)
			lastIdx = n
		} else if n < lastIdx {
			batch = append(batch, logRing...)
			lastIdx = n
		}
		logMu.Unlock()

		for _, line := range batch {
			lvl := "info"
			lower := strings.ToLower(line)
			if strings.Contains(lower, "error") || strings.Contains(lower, "failed") {
				lvl = "error"
			} else if strings.Contains(lower, "warn") {
				lvl = "warning"
			}
			if err := writeWSJSON(conn, map[string]any{"type": lvl, "payload": line}); err != nil {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}
