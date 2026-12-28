package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func detectWanDNS() string {
	for _, path := range []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 2 && fields[0] == "nameserver" {
				ip := fields[1]
				if ip != "127.0.0.1" && ip != "::1" && ip != "0.0.0.0" {
					return ip
				}
			}
		}
	}
	return "1.1.1.1"
}

func detectActiveModeAndProc() (connType string, procName string, procPath string) {
	procName = filepath.Base(os.Args[0])
	if procName == "" {
		procName = "xray"
	}
	procPath = "/etc/xbox/bin/" + procName
	connType = "TProxy"
	if strings.Contains(strings.ToLower(procName), "ebpf") {
		connType = "eBPF"
	}
	if raw, err := os.ReadFile("/etc/xbox/setting.ini"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "network_mode=") {
				switch strings.ToLower(strings.Trim(strings.TrimPrefix(line, "network_mode="), `"' `)) {
				case "ebpf":
					connType = "eBPF"
				case "tproxy":
					connType = "TProxy"
				case "redirect":
					connType = "Redirect"
				case "tun":
					connType = "TUN"
				}
				break
			}
		}
	}
	return
}

func splitHostPortSafe(hp string) (string, string) {
	if idx := strings.LastIndex(hp, ":"); idx >= 0 {
		return hp[:idx], hp[idx+1:]
	}
	return hp, ""
}

func parseAccessLine(line string) {
	if strings.Contains(line, "[api -> api]") || strings.Contains(line, "[api >> api]") || strings.Contains(line, "127.0.0.1:10085") || strings.Contains(line, "from DNS ") {
		return
	}
	parts := strings.Fields(line)
	if len(parts) < 5 {
		return
	}
	var srcRaw, dstRaw string
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "from" {
			srcRaw = parts[i+1]
		}
		if parts[i] == "accepted" {
			dstRaw = parts[i+1]
		}
	}
	if srcRaw == "" || dstRaw == "" {
		return
	}

	netProto := "tcp"
	if strings.HasPrefix(dstRaw, "udp:") {
		netProto = "udp"
	}
	srcIP, srcPort := splitHostPortSafe(strings.TrimPrefix(strings.TrimPrefix(srcRaw, "tcp:"), "udp:"))
	dstHost, dstPort := splitHostPortSafe(strings.TrimPrefix(strings.TrimPrefix(dstRaw, "tcp:"), "udp:"))

	ruleName, chainTag := "Match", ""
	if idx := strings.LastIndex(line, "["); idx >= 0 {
		if end := strings.Index(line[idx:], "]"); end > 0 {
			bracket := line[idx+1 : idx+end]
			arrow := strings.Index(bracket, ">>")
			if arrow < 0 {
				arrow = strings.Index(bracket, "->")
			}
			if arrow >= 0 {
				if inTag := strings.TrimSpace(bracket[:arrow]); inTag != "" {
					ruleName = inTag
				}
				chainTag = strings.TrimSpace(bracket[arrow+2:])
			} else {
				chainTag = strings.TrimSpace(bracket)
			}
		}
	}

	chains := []string{}
	if chainTag != "" {
		chains = []string{chainTag}
	}
	connType, procName, procPath := detectActiveModeAndProc()

	connMu.Lock()
	connSeq++
	recentConn = append(recentConn, YacdConn{
		ID: fmt.Sprintf("xr-%d", connSeq),
		Metadata: YacdConnMeta{
			Network:         netProto,
			Type:            connType,
			SourceIP:        srcIP,
			DestinationIP:   dstHost,
			SourcePort:      srcPort,
			DestinationPort: dstPort,
			Host:            dstHost,
			DNSMode:         "normal",
			Process:         procName,
			ProcessPath:     procPath,
		},
		Start:  time.Now().Format(time.RFC3339),
		Chains: chains,
		Rule:   ruleName,
	})
	if len(recentConn) > 120 {
		recentConn = recentConn[len(recentConn)-120:]
	}
	connMu.Unlock()
}

func injectMark666(m map[string]any) {
	stream, _ := m["streamSettings"].(map[string]any)
	if stream == nil {
		stream = map[string]any{}
		m["streamSettings"] = stream
	}
	sockopt, _ := stream["sockopt"].(map[string]any)
	if sockopt == nil {
		sockopt = map[string]any{}
		stream["sockopt"] = sockopt
	}
	sockopt["mark"] = 666
	sockopt["tcpNoDelay"] = true
}

func classifyRuleGroup(rm map[string]any) string {
	if doms, ok := rm["domain"].([]any); ok {
		for _, d := range doms {
			ds := strings.ToLower(fmt.Sprint(d))
			if strings.Contains(ds, "category-games") {
				return "Games"
			}
			if strings.Contains(ds, "google") || strings.Contains(ds, "youtube") || strings.Contains(ds, "openai") || strings.Contains(ds, "gstatic") {
				return "Google"
			}
			if strings.HasSuffix(ds, ":id") || strings.HasSuffix(ds, ".id") {
				return "Region"
			}
		}
	}
	if ips, ok := rm["ip"].([]any); ok {
		for _, ip := range ips {
			if strings.ToLower(fmt.Sprint(ip)) == "geoip:id" {
				return "Region"
			}
		}
	}
	return "Proxy"
}

func resolveChoice(choice, proxyChoice, firstProxy string) string {
	eff := choice
	if eff == "" || eff == "Proxy" || eff == "PROXY" || eff == "AUTO" || eff == "URL-Test" || eff == "proxy-balancer" {
		eff = proxyChoice
	}
	if eff == "" || eff == "AUTO" || eff == "URL-Test" || eff == "proxy-balancer" {
		eff = firstProxy
	}
	switch eff {
	case "DIRECT":
		return "direct"
	case "REJECT":
		return "block"
	case "":
		return "direct"
	default:
		return eff
	}
}

func buildRuntimeConfig(origPath string, forcedTag string) (string, []OutboundInfo, string, []YacdRule, bool) {
	rtDir := "/tmp/.xbox-xr-rt"
	_ = os.MkdirAll(rtDir, 0755)
	outPath := filepath.Join(rtDir, "xray-yacd.json")

	raw, err := os.ReadFile(origPath)
	if err != nil {
		return origPath, nil, "", nil, false
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return origPath, nil, "", nil, false
	}

	wanDNS := detectWanDNS()
	var obsList []OutboundInfo
	var proxyTags []string
	domainSet := map[string]bool{}
	firstProxy := ""

	// 1. Pasang SO_MARK 666 pada outbound tanpa mengubah domain server menjadi IP statis
	var validObs []any
	rawObs, _ := doc["outbounds"].([]any)
	for _, item := range rawObs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := m["tag"].(string)
		proto, _ := m["protocol"].(string)
		if tag == "" || proto == "" {
			continue
		}
		validObs = append(validObs, m)

		if proto == "freedom" || proto == "blackhole" || proto == "dns" || tag == "api" || tag == "direct" || tag == "block" || tag == "dns-out" {
			if tag == "direct" || tag == "dns-out" || proto == "freedom" || proto == "dns" {
				injectMark666(m)
			}
			continue
		}

		injectMark666(m)
		addr, port := "", 0
		if settings, ok := m["settings"].(map[string]any); ok {
			if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
				if v0, ok := vnext[0].(map[string]any); ok {
					addr, _ = v0["address"].(string)
					if p, ok := v0["port"].(float64); ok {
						port = int(p)
					}
				}
			} else if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
				if s0, ok := servers[0].(map[string]any); ok {
					addr, _ = s0["address"].(string)
					if p, ok := s0["port"].(float64); ok {
						port = int(p)
					}
				}
			} else {
				addr, _ = settings["address"].(string)
				if p, ok := settings["port"].(float64); ok {
					port = int(p)
				}
			}
		}
		if addr != "" && net.ParseIP(addr) == nil {
			domainSet[addr] = true
		}

		obsList = append(obsList, OutboundInfo{Tag: tag, Proto: proto, Address: addr, Port: port})
		proxyTags = append(proxyTags, tag)
		if firstProxy == "" {
			firstProxy = tag
		}
	}

	// 2. Pilih 1 node aktif (konsisten, bisa diganti langsung di Yacd)
	validTagSet := map[string]bool{}
	for _, t := range proxyTags {
		validTagSet[t] = true
	}

	groupMu.Lock()
	if forcedTag != "" {
		proxyNow = forcedTag
	}
	if proxyNow == "" || proxyNow == "AUTO" || (proxyNow != "DIRECT" && proxyNow != "REJECT" && !validTagSet[proxyNow]) {
		proxyNow = firstProxy
	}
	if regionNow == "" {
		regionNow = "Proxy"
	}
	if googleNow == "" {
		googleNow = "Proxy"
	}
	if gamesNow == "" {
		gamesNow = "DIRECT"
	}
	pChoice, rChoice, gChoice, gmChoice := proxyNow, regionNow, googleNow, gamesNow
	groupMu.Unlock()

	activeProxy := resolveChoice(pChoice, pChoice, firstProxy)

	// 3. DNS Standar (Tanpa FakeIP) + Direct WAN DNS khusus domain akun
	delete(doc, "fakedns")
	var outboundDomains []string
	for dom := range domainSet {
		outboundDomains = append(outboundDomains, "full:"+dom)
	}
	dnsServers := []any{
    	map[string]any{"address": "https://1.1.1" + "/dns-query"},
    	map[string]any{"address": "https://8.8.8" + "/dns-query"},
	}
	if len(outboundDomains) > 0 {
		dnsServers = append([]any{
			map[string]any{
				"address":      wanDNS,
				"port":         53,
				"domains":      outboundDomains,
				"skipFallback": true,
			},
		}, dnsServers...)
	}
	doc["dns"] = map[string]any{
		"tag":           "dns-internal",
		"queryStrategy": "UseIPv4",
		"disableCache":  false,
		"hosts": map[string]any{
			"cloudflare-dns.com": []string{"1.1.1.1", "1.0.0.1"},
			"dns.google":         []string{"8.8.8.8", "8.8.4.4"},
		},
		"servers": dnsServers,
	}

	// 4. Inbounds Bersih (TProxy routeOnly: true + DNS 1053 non-redirect tanpa FakeIP)
	redirPort, tproxyPort, mixedPort := 9797, 9898, 7890
	if rawIni, err := os.ReadFile("/etc/xbox/setting.ini"); err == nil {
		for _, line := range strings.Split(string(rawIni), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "redir_port=") {
				if v, err := strconv.Atoi(strings.Trim(strings.TrimPrefix(line, "redir_port="), `"' `)); err == nil && v > 0 {
					redirPort = v
				}
			} else if strings.HasPrefix(line, "tproxy_port=") {
				if v, err := strconv.Atoi(strings.Trim(strings.TrimPrefix(line, "tproxy_port="), `"' `)); err == nil && v > 0 {
					tproxyPort = v
				}
			} else if strings.HasPrefix(line, "mixed_port=") {
				if v, err := strconv.Atoi(strings.Trim(strings.TrimPrefix(line, "mixed_port="), `"' `)); err == nil && v > 0 {
					mixedPort = v
				}
			}
		}
	}

	isEbpf := strings.Contains(strings.ToLower(filepath.Base(os.Args[0])), "ebpf") || os.Getenv("XRAY_EBPF") == "1"
	tproxyListen, tproxySock := "127.0.0.1", "tproxy"
	tproxySet := map[string]any{"network": "tcp,udp", "followRedirect": true}
	if isEbpf {
		// tcx_lan_ingress me-rewrite daddr ke lan_ip (10.10.10.1:9898) -> wajib 0.0.0.0, tproxy off, routeOnly false
		tproxyListen, tproxySock = "0.0.0.0", "off"
		tproxySet = map[string]any{"address": "127.0.0.1", "port": 443, "network": "tcp,udp", "followRedirect": false}
	}

	inboundsList := []any{
		map[string]any{
			"tag":            "dns-in",
			"listen":         "0.0.0.0",
			"port":           1053,
			"protocol":       "dokodemo-door",
			"settings":       map[string]any{"address": "1.1.1.1", "port": 53, "network": "tcp,udp", "followRedirect": false},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "off"}},
		},
		map[string]any{
			"tag":      "mixed-in",
			"listen":   "0.0.0.0",
			"port":     mixedPort,
			"protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true},
			"sniffing": map[string]any{"enabled": true, "routeOnly": true, "destOverride": []string{"http", "tls", "quic"}},
		},
		map[string]any{
			"tag":      "api",
			"listen":   "127.0.0.1",
			"port":     10085,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1"},
		},
	}
	if !isEbpf {
		inboundsList = append(inboundsList, map[string]any{
			"tag":      "tproxy-in",
			"listen":   "127.0.0.1",
			"port":     tproxyPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp,udp", "followRedirect": true},
			"sniffing": map[string]any{
				"enabled":      true,
				"routeOnly":    true,
				"destOverride": []string{"http", "tls", "quic"},
			},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "tproxy"}},
		})
	} else {
		inboundsList = append(inboundsList, map[string]any{
			"tag":            "redir-in",
			"listen":         "127.0.0.1",
			"port":           redirPort,
			"protocol":       "dokodemo-door",
			"settings":       map[string]any{"network": "tcp", "followRedirect": true},
			"sniffing":       map[string]any{"enabled": true, "routeOnly": true, "destOverride": []string{"http", "tls", "quic"}},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "redirect"}},
		})
	}
	doc["inbounds"] = inboundsList

	// 5. Pastikan outbound sistem lengkap
	hasDir, hasBlk, hasDns := false, false, false
	for _, ob := range validObs {
		if m, ok := ob.(map[string]any); ok {
			switch m["tag"] {
			case "direct":
				hasDir = true
			case "block":
				hasBlk = true
			case "dns-out":
				hasDns = true
			}
		}
	}
	if !hasDir {
		d := map[string]any{"tag": "direct", "protocol": "freedom"}
		injectMark666(d)
		validObs = append(validObs, d)
	}
	if !hasBlk {
		validObs = append(validObs, map[string]any{"tag": "block", "protocol": "blackhole"})
	}
	if !hasDns {
		dn := map[string]any{"tag": "dns-out", "protocol": "dns", "settings": map[string]any{"nonIPQuery": "reject"}}
		injectMark666(dn)
		validObs = append(validObs, dn)
	}
	doc["outbounds"] = validObs

	// 6. Routing Sederhana: API -> DNS -> Block QUIC -> User Rules -> 1 Active Proxy
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		doc["routing"] = routing
	}
	routing["domainStrategy"] = "IPIfNonMatch"
	delete(routing, "balancers")
	delete(doc, "observatory")

	directIps := []string{}
	if wanDNS != "" && wanDNS != "1.1.1.1" && wanDNS != "8.8.8.8" {
    	directIps = append(directIps, wanDNS)
	}

	finalRules := []any{
		map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
		map[string]any{"type": "field", "inboundTag": []string{"dns-in"}, "outboundTag": "dns-out"},
		map[string]any{"type": "field", "inboundTag": []string{"tproxy-in", "mixed-in"}, "port": "53", "outboundTag": "dns-out"},
	}
	if len(directIps) > 0 {
		finalRules = append(finalRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"dns-internal"},
			"ip":          directIps,
			"outboundTag": "direct",
		})
	}
	finalRules = append(finalRules,
		map[string]any{"type": "field", "inboundTag": []string{"dns-internal"}, "outboundTag": activeProxy},
		map[string]any{"type": "field", "network": "udp", "port": "443", "outboundTag": "block"},
	)

	var parsedRules []YacdRule
	hasGames := false
	rawRules, _ := routing["rules"].([]any)
	for _, rItem := range rawRules {
		rm, ok := rItem.(map[string]any)
		if !ok {
			continue
		}
		if nw, _ := rm["network"].(string); nw == "tcp,udp" {
			continue
		}
		ot, _ := rm["outboundTag"].(string)
		if ot == "api" || ot == "dns-out" {
			continue
		}
		if inb, ok := rm["inboundTag"].([]any); ok && len(inb) > 0 {
			continue
		}

		delete(rm, "balancerTag")
		cat := classifyRuleGroup(rm)
		if cat == "Games" {
			hasGames = true
			rm["outboundTag"] = resolveChoice(gmChoice, activeProxy, firstProxy)
		} else if ot != "direct" && ot != "block" {
			switch cat {
			case "Region":
				rm["outboundTag"] = resolveChoice(rChoice, activeProxy, firstProxy)
			case "Google":
				rm["outboundTag"] = resolveChoice(gChoice, activeProxy, firstProxy)
			default:
				rm["outboundTag"] = activeProxy
			}
		}
		
		if curOut, _ := rm["outboundTag"].(string); curOut == "" {
    		rm["outboundTag"] = activeProxy
		}

		finalRules = append(finalRules, rm)

		rType, payload := "Rule", ""
		if doms, ok := rm["domain"].([]any); ok && len(doms) > 0 {
			rType = "Domain"
			var ss []string
			for _, d := range doms {
				ss = append(ss, fmt.Sprint(d))
			}
			payload = strings.Join(ss, ", ")
		} else if ips, ok := rm["ip"].([]any); ok && len(ips) > 0 {
			rType = "IPCIDR"
			var ss []string
			for _, ip := range ips {
				ss = append(ss, fmt.Sprint(ip))
			}
			payload = strings.Join(ss, ", ")
		}
		parsedRules = append(parsedRules, YacdRule{Type: rType, Payload: payload, Proxy: fmt.Sprint(rm["outboundTag"])})
	}

	finalRules = append(finalRules, map[string]any{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": activeProxy,
	})
	routing["rules"] = finalRules

	doc["api"] = map[string]any{"tag": "api", "services": []string{"StatsService", "RoutingService"}}
	doc["stats"] = map[string]any{}
	doc["policy"] = map[string]any{
		"levels": map[string]any{
			"0": map[string]any{
				"handshake":    4,
				"connIdle":     30,
				"uplinkOnly":   1,
				"downlinkOnly": 2,
				"bufferSize":   64,
			},
		},
		"system": map[string]any{
			"statsOutboundUplink":   true,
			"statsOutboundDownlink": true,
		},
	}
	doc["log"] = map[string]any{
		"access":   "/tmp/.xbox-xr-rt/access.log",
		"error":    "/tmp/.xbox-xr-rt/error.log",
		"loglevel": "warning",
	}

	if encoded, err := json.MarshalIndent(doc, "", "  "); err == nil {
		_ = os.WriteFile(outPath, encoded, 0644)
	}
	return outPath, obsList, activeProxy, parsedRules, hasGames
}
