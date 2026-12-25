package main

import (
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

		curUp, curDown, ok := queryXrayStatsCumulative()
		if !ok {
			statsMu.Lock()
			lastUpRate = 0
			lastDownRate = 0
			statsMu.Unlock()
			continue
		}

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

func queryXrayStatsCumulative() (int64, int64, bool) {
	bin := "/tmp/.xbox-xr-rt/xray-core"
	cmd := exec.Command(bin, "api", "statsquery", "--server=127.0.0.1:10085", "-reset=false")
	out, err := cmd.Output()
	if err != nil {
		return 0, 0, false
	}

	var upSum, downSum int64
	lines := strings.Split(string(out), "\n")
	var curName string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "\"name\":") {
			curName = strings.Trim(strings.TrimPrefix(line, "\"name\":"), " \",")
		} else if strings.HasPrefix(line, "\"value\":") && curName != "" {
			valStr := strings.Trim(strings.TrimPrefix(line, "\"value\":"), " \",")
			val, _ := strconv.ParseInt(valStr, 10, 64)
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
	return upSum, downSum, true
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

	connMu.RLock()
	list := make([]YacdConn, len(recentConn))
	copy(list, recentConn)
	connMu.RUnlock()

	if list == nil {
		list = []YacdConn{}
	}
	return map[string]any{
		"downloadTotal": d,
		"uploadTotal":   u,
		"connections":   list,
	}
}
