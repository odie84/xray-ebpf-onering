package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func pushLogLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	logMu.Lock()
	logRing = append(logRing, line)
	if len(logRing) > 200 {
		logRing = logRing[len(logRing)-200:]
	}
	logMu.Unlock()

	if strings.Contains(line, " accepted ") {
		parseAccessLine(line)
	}
}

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

func parseAccessLine(line string) {
	parts := strings.Fields(line)
	var src, dst, chain string
	for i := 0; i < len(parts); i++ {
		if parts[i] == "from" && i+1 < len(parts) {
			src = parts[i+1]
		}
		if parts[i] == "accepted" && i+1 < len(parts) {
			dst = parts[i+1]
		}
	}
	if idx := strings.LastIndex(line, "["); idx != -1 {
		if end := strings.LastIndex(line, "]"); end > idx {
			chain = line[idx+1 : end]
		}
	}
	if dst == "" {
		return
	}
	netType := "tcp"
	if strings.HasPrefix(dst, "udp:") {
		netType = "udp"
		dst = strings.TrimPrefix(dst, "udp:")
	} else {
		dst = strings.TrimPrefix(dst, "tcp:")
	}
	srcIP, srcPort, err := net.SplitHostPort(src)
	if err != nil {
		srcIP = src
	}
	dstHost, dstPort, err := net.SplitHostPort(dst)
	if err != nil {
		dstHost = dst
	}
	outTag := selectedTag
	if outTag == "" {
		outTag = "PROXY"
	}
	if arrow := strings.Index(chain, "->"); arrow != -1 {
		t := strings.TrimSpace(chain[arrow+2:])
		if t != "" {
			outTag = t
		}
	}

	connMu.Lock()
	connSeq++
	c := YacdConn{
		ID: fmt.Sprintf("xr-%d", connSeq),
		Metadata: YacdConnMeta{
			Network:         netType,
			Type:            "Transparent",
			SourceIP:        srcIP,
			SourcePort:      srcPort,
			DestinationIP:   dstHost,
			DestinationPort: dstPort,
			Host:            dstHost,
			DNSMode:         "normal",
		},
		Start:       time.Now().UTC().Format(time.RFC3339),
		Chains:      []string{outTag, "PROXY"},
		Rule:        "Match",
		RulePayload: outTag,
	}
	recentConn = append(recentConn, c)
	if len(recentConn) > 60 {
		recentConn = recentConn[len(recentConn)-60:]
	}
	connMu.Unlock()
}

func normalizeOutboundForXray26(m map[string]any) {
	settings, ok := m["settings"].(map[string]any)
	if !ok || settings == nil {
		return
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if srv, ok := vnext[0].(map[string]any); ok {
			if addr, ok := srv["address"]; ok {
				settings["address"] = addr
			}
			if port, ok := srv["port"]; ok {
				settings["port"] = port
			}
			if users, ok := srv["users"].([]any); ok && len(users) > 0 {
				if u, ok := users[0].(map[string]any); ok {
					for k, v := range u {
						if _, exists := settings[k]; !exists {
							settings[k] = v
						}
					}
				}
			}
		}
		delete(settings, "vnext")
	}
	if stream, ok := m["streamSettings"].(map[string]any); ok && stream != nil {
		if ws, ok := stream["wsSettings"].(map[string]any); ok && ws != nil {
			if hdrs, ok := ws["headers"].(map[string]any); ok && hdrs != nil {
				for hk, hv := range hdrs {
					if strings.EqualFold(hk, "host") {
						if _, hasTopHost := ws["host"]; !hasTopHost {
							ws["host"] = hv
						}
						delete(hdrs, hk)
						break
					}
				}
			}
		}
	}
}

func extractServerAddr(ob map[string]any) (string, int) {
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return "", 0
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if srv, ok := vnext[0].(map[string]any); ok {
			addr, _ := srv["address"].(string)
			port, _ := srv["port"].(float64)
			return addr, int(port)
		}
	}
	if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
		if srv, ok := servers[0].(map[string]any); ok {
			addr, _ := srv["address"].(string)
			port, _ := srv["port"].(float64)
			return addr, int(port)
		}
	}
	addr, _ := settings["address"].(string)
	port, _ := settings["port"].(float64)
	return addr, int(port)
}

func parseXrayRules(rules []any, fallbackProxy string) []YacdRule {
	var out []YacdRule
	for _, r := range rules {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		target, _ := m["outboundTag"].(string)
		if target == "api" {
			continue
		}
		if target == "" {
			target = fallbackProxy
		}
		if doms, ok := m["domain"].([]any); ok {
			for _, d := range doms {
				if ds, ok := d.(string); ok {
					out = append(out, YacdRule{Type: "Domain", Payload: ds, Proxy: target})
				}
			}
		}
		if ips, ok := m["ip"].([]any); ok {
			for _, ip := range ips {
				if is, ok := ip.(string); ok {
					out = append(out, YacdRule{Type: "IPCIDR", Payload: is, Proxy: target})
				}
			}
		}
		if port, ok := m["port"].(string); ok && port != "" {
			out = append(out, YacdRule{Type: "DstPort", Payload: port, Proxy: target})
		}
		if netw, ok := m["network"].(string); ok && netw != "" {
			out = append(out, YacdRule{Type: "Network", Payload: netw, Proxy: target})
		}
	}
	out = append(out, YacdRule{Type: "Match", Payload: "ALL", Proxy: fallbackProxy})
	return out
}

func buildRuntimeConfig(srcPath string, forceTopTag string) (string, []OutboundInfo, string, []YacdRule) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return srcPath, nil, "", nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return srcPath, nil, "", nil
	}

	rtDir := "/tmp/.xbox-xr-rt"
	_ = os.MkdirAll(rtDir, 0755)
	accFile := filepath.Join(rtDir, "access.log")
	errFile := filepath.Join(rtDir, "error.log")
	_ = os.WriteFile(accFile, nil, 0644)
	_ = os.WriteFile(errFile, nil, 0644)

	logCfg, _ := doc["log"].(map[string]any)
	if logCfg == nil {
		logCfg = map[string]any{}
	}
	logCfg["loglevel"] = "info"
	logCfg["access"] = accFile
	logCfg["error"] = errFile
	doc["log"] = logCfg

	doc["stats"] = map[string]any{}
	doc["api"] = map[string]any{
		"tag":      "api",
		"services": []string{"StatsService"},
	}
	pol, _ := doc["policy"].(map[string]any)
	if pol == nil {
		pol = map[string]any{}
	}
	sysPol, _ := pol["system"].(map[string]any)
	if sysPol == nil {
		sysPol = map[string]any{}
	}
	sysPol["statsOutboundUplink"] = true
	sysPol["statsOutboundDownlink"] = true
	pol["system"] = sysPol
	doc["policy"] = pol

	inbounds, _ := doc["inbounds"].([]any)
	hasApiIn := false
	for _, inb := range inbounds {
		if m, ok := inb.(map[string]any); ok && m["tag"] == "api" {
			hasApiIn = true
		}
	}
	if !hasApiIn {
		inbounds = append(inbounds, map[string]any{
			"tag":      "api",
			"listen":   "127.0.0.1",
			"port":     10085,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1"},
		})
		doc["inbounds"] = inbounds
	}

	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{"domainStrategy": "AsIs"}
	}
	rules, _ := routing["rules"].([]any)
	hasApiRule := false
	for _, r := range rules {
		if m, ok := r.(map[string]any); ok && m["outboundTag"] == "api" {
			hasApiRule = true
		}
	}
	if !hasApiRule {
		apiRule := map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		}
		rules = append([]any{apiRule}, rules...)
		routing["rules"] = rules
	}
	doc["routing"] = routing

	rawOutbounds, _ := doc["outbounds"].([]any)
	var list []OutboundInfo
	var reordered []any
	var topObj any

	for _, ob := range rawOutbounds {
		m, ok := ob.(map[string]any)
		if !ok {
			reordered = append(reordered, ob)
			continue
		}
		normalizeOutboundForXray26(m)
		tag, _ := m["tag"].(string)
		proto, _ := m["protocol"].(string)
		if tag == "" {
			tag = proto
		}
		if proto != "freedom" && proto != "blackhole" && proto != "dns" && tag != "api" {
			addr, port := extractServerAddr(m)
			list = append(list, OutboundInfo{Tag: tag, Proto: proto, Address: addr, Port: port})
			if forceTopTag != "" && tag == forceTopTag {
				topObj = ob
				continue
			}
		}
		reordered = append(reordered, ob)
	}
	if topObj != nil {
		reordered = append([]any{topObj}, reordered...)
		doc["outbounds"] = reordered
	}

	active := ""
	if len(list) > 0 {
		active = list[0].Tag
		if forceTopTag != "" {
			active = forceTopTag
		}
	}
	parsedRules := parseXrayRules(rules, active)

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return srcPath, list, active, parsedRules
	}
	tmpCfg := filepath.Join(rtDir, "xray-yacd.json")
	if err := os.WriteFile(tmpCfg, outBytes, 0644); err != nil {
		return srcPath, list, active, parsedRules
	}
	return tmpCfg, list, active, parsedRules
}
