package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"strconv"
)

func detectWanDNS() string {
	candidates := []string{
		"/tmp/resolv.conf.d/resolv.conf.auto",
		"/tmp/resolv.conf.auto",
	}
	for _, path := range candidates {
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

func resolveViaWanDNS(domain, wanDNS string) string {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 2 * time.Second,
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
			return d.DialContext(ctx, "udp", net.JoinHostPort(wanDNS, "53"))
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip4", domain)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].String()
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
				mode := strings.ToLower(strings.Trim(strings.TrimPrefix(line, "network_mode="), `"' `))
				switch mode {
				case "ebpf":
					connType = "eBPF"
				case "tproxy":
					connType = "TProxy"
				case "redirect":
					connType = "Redirect"
				case "tun":
					connType = "TUN"
				case "enhance":
					connType = "Enhance"
				case "mixed":
					connType = "Mixed"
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
	srcClean := strings.TrimPrefix(strings.TrimPrefix(srcRaw, "tcp:"), "udp:")
	dstClean := strings.TrimPrefix(strings.TrimPrefix(dstRaw, "tcp:"), "udp:")

	srcIP, srcPort := splitHostPortSafe(srcClean)
	dstHost, dstPort := splitHostPortSafe(dstClean)

	ruleName := "Match"
	chainTag := ""
	if idx := strings.LastIndex(line, "["); idx >= 0 {
		if end := strings.Index(line[idx:], "]"); end > 0 {
			bracket := line[idx+1 : idx+end]
			arrow := strings.Index(bracket, ">>")
			if arrow < 0 {
				arrow = strings.Index(bracket, "->")
			}
			if arrow >= 0 {
				inTag := strings.TrimSpace(bracket[:arrow])
				outTag := strings.TrimSpace(bracket[arrow+2:])
				if inTag != "" {
					ruleName = inTag
				}
				chainTag = outTag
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
	c := YacdConn{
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
			SpecialProxy:    "",
			UID:             0,
		},
		Upload:      0,
		Download:    0,
		Start:       time.Now().Format(time.RFC3339),
		Chains:      chains,
		Rule:        ruleName,
		RulePayload: "",
	}
	recentConn = append(recentConn, c)
	if len(recentConn) > 60 {
		recentConn = recentConn[len(recentConn)-60:]
	}
	connMu.Unlock()
}

func applyGroupTarget(rm map[string]any, choice string, proxyChoice string, hasBalancer bool, firstProxy string) string {
	effective := choice
	if effective == "" || effective == "Proxy" || effective == "PROXY" {
		effective = proxyChoice
	}
	if effective == "" {
		if hasBalancer {
			effective = "AUTO"
		} else {
			effective = firstProxy
		}
	}

	switch effective {
	case "AUTO", "URL-Test", "proxy-balancer":
		if hasBalancer {
			delete(rm, "outboundTag")
			rm["balancerTag"] = "balancer-auto"
			return "AUTO"
		}
		delete(rm, "balancerTag")
		rm["outboundTag"] = firstProxy
		return firstProxy
	case "DIRECT":
		delete(rm, "balancerTag")
		rm["outboundTag"] = "direct"
		return "direct"
	case "REJECT":
		delete(rm, "balancerTag")
		rm["outboundTag"] = "block"
		return "block"
	default:
		delete(rm, "balancerTag")
		rm["outboundTag"] = effective
		return effective
	}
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
	sockopt["domainStrategy"] = "UseIPv4"
	sockopt["tcpNoDelay"] = true
	sockopt["tcpKeepAliveInterval"] = 15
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
			is := strings.ToLower(fmt.Sprint(ip))
			if is == "geoip:id" {
				return "Region"
			}
		}
	}
	return "Proxy"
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
	var pChoice string
	var rChoice string
	var hasBalancer bool
	var firstProxy string

	defer func() {
		if doc == nil {
			return
		}
		if rtMap, ok := doc["routing"].(map[string]any); ok {
			rList, _ := rtMap["rules"].([]any)
			var filtered []any
			for _, r := range rList {
				if rm, ok := r.(map[string]any); ok {
					if nw, _ := rm["network"].(string); nw == "tcp,udp" {
						continue
					}
					if pt, _ := rm["port"].(string); pt == "0-65535" {
						continue
					}
				}
				filtered = append(filtered, r)
			}
			defRule := map[string]any{
				"type":    "field",
				"network": "tcp,udp",
			}
			applyGroupTarget(defRule, pChoice, pChoice, hasBalancer, firstProxy)
			rtMap["rules"] = append(filtered, defRule)
		}
		if encoded, err := json.MarshalIndent(doc, "", "  "); err == nil {
			_ = os.WriteFile(outPath, encoded, 0644)
		}
	}()

	if err := json.Unmarshal(raw, &doc); err != nil {
		return origPath, nil, "", nil, false
	}

	wanDNS := detectWanDNS()
	var obsList []OutboundInfo
	var proxyTags []string
	domainSet := map[string]bool{}

	var validObs []any
	rawObs, _ := doc["outbounds"].([]any)
	for _, item := range rawObs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := m["tag"].(string)
		proto, _ := m["protocol"].(string)
		if proto == "" {
			if typ, _ := m["type"].(string); typ != "" {
				switch strings.ToLower(typ) {
				case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
					proto = strings.ToLower(typ)
					m["protocol"] = proto
					delete(m, "type")
				case "direct":
					proto = "freedom"
					m["protocol"] = proto
					delete(m, "type")
				case "block":
					proto = "blackhole"
					m["protocol"] = proto
					delete(m, "type")
				}
			}
		}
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

		if srv, hasSrv := m["server"].(string); hasSrv && srv != "" {
			srvPort := 443
			if sp, ok := m["server_port"].(float64); ok && sp > 0 {
				srvPort = int(sp)
			}
			uuidStr, _ := m["uuid"].(string)
			pwdStr, _ := m["password"].(string)
			if net.ParseIP(srv) == nil {
				domainSet[srv] = true
			}
			if proto == "vless" {
				m["settings"] = map[string]any{
					"address":    srv,
					"port":       srvPort,
					"id":         uuidStr,
					"encryption": "none",
				}
			} else if proto == "trojan" {
				m["settings"] = map[string]any{
					"servers": []any{
						map[string]any{"address": srv, "port": srvPort, "password": pwdStr},
					},
				}
			}
			stream := map[string]any{}
			if tlsMap, ok := m["tls"].(map[string]any); ok {
				if en, _ := tlsMap["enabled"].(bool); en {
					stream["security"] = "tls"
					sni, _ := tlsMap["server_name"].(string)
					insec, _ := tlsMap["insecure"].(bool)
					tlsCfg := map[string]any{
						"serverName":    sni,
						"allowInsecure": insec,
					}
					if alpn, ok := tlsMap["alpn"]; ok && alpn != nil {
						tlsCfg["alpn"] = alpn
					} else {
						tlsCfg["alpn"] = []string{"h2", "http/1.1"}
					}
					if utls, ok := tlsMap["utls"].(map[string]any); ok {
						if fp, ok := utls["fingerprint"].(string); ok && fp != "" {
							tlsCfg["fingerprint"] = fp
						}
					}
					stream["tlsSettings"] = tlsCfg
				}
			}
			if trMap, ok := m["transport"].(map[string]any); ok {
				trType, _ := trMap["type"].(string)
				pathStr, _ := trMap["path"].(string)
				hostStr := ""
				if hdrs, ok := trMap["headers"].(map[string]any); ok {
					for hk, hv := range hdrs {
						if strings.EqualFold(hk, "Host") {
							hostStr, _ = hv.(string)
						}
					}
				}
				if hVal, ok := trMap["host"].(string); ok && hVal != "" {
					hostStr = hVal
				}
				switch trType {
				case "ws":
					stream["network"] = "ws"
					stream["wsSettings"] = map[string]any{"path": pathStr, "host": hostStr}
				case "httpupgrade":
					stream["network"] = "httpupgrade"
					stream["httpupgradeSettings"] = map[string]any{"path": pathStr, "host": hostStr}
				case "xhttp", "splithttp":
					stream["network"] = "xhttp"
					xhttpCfg := map[string]any{"path": pathStr, "host": hostStr}
					if modeStr, ok := trMap["mode"].(string); ok && modeStr != "" {
						xhttpCfg["mode"] = modeStr
					} else {
						xhttpCfg["mode"] = "auto"
					}
					if extraVal, ok := trMap["extra"]; ok && extraVal != nil {
						xhttpCfg["extra"] = extraVal
					}
					stream["xhttpSettings"] = xhttpCfg
				case "grpc":
					sn, _ := trMap["service_name"].(string)
					stream["network"] = "grpc"
					stream["grpcSettings"] = map[string]any{"serviceName": sn}
				}
			}
			m["streamSettings"] = stream
			for _, k := range []string{"server", "server_port", "uuid", "password", "tls", "transport", "flow", "packet_encoding", "multiplex", "domain_strategy", "domain_resolver", "routing_mark"} {
				delete(m, k)
			}
		}
		injectMark666(m)

		if stream, ok := m["streamSettings"].(map[string]any); ok {
			if netName, _ := stream["network"].(string); netName == "splithttp" {
				stream["network"] = "xhttp"
			}
			if sh, ok := stream["splithttpSettings"].(map[string]any); ok {
				if _, exists := stream["xhttpSettings"]; !exists {
					stream["xhttpSettings"] = sh
				}
				delete(stream, "splithttpSettings")
			}
			for _, key := range []string{"wsSettings", "httpupgradeSettings", "xhttpSettings"} {
				if tr, ok := stream[key].(map[string]any); ok {
					if hdrs, ok := tr["headers"].(map[string]any); ok {
						for hk, hv := range hdrs {
							if strings.EqualFold(hk, "Host") {
								if hs, ok := hv.(string); ok && hs != "" {
									tr["host"] = hs
								}
								delete(hdrs, hk)
							}
						}
						if len(hdrs) == 0 {
							delete(tr, "headers")
						}
					}
				}
			}
		}

		addr := ""
		port := 0
		if settings, ok := m["settings"].(map[string]any); ok {
			if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
				if v0, ok := vnext[0].(map[string]any); ok {
					addr, _ = v0["address"].(string)
					if addr != "" && net.ParseIP(addr) == nil {
						if rip := resolveViaWanDNS(addr, wanDNS); rip != "" {
							domainSet[addr] = true
							addr = rip
							v0["address"] = rip
						}
					}
					if p, ok := v0["port"].(float64); ok {
						port = int(p)
					}
					if proto == "vless" {
						flat := map[string]any{"address": addr, "port": port}
						if users, ok := v0["users"].([]any); ok && len(users) > 0 {
							if u0, ok := users[0].(map[string]any); ok {
								for uk, uv := range u0 {
									flat[uk] = uv
								}
							}
						}
						if _, hasEnc := flat["encryption"]; !hasEnc {
							flat["encryption"] = "none"
						}
						m["settings"] = flat
					}
				}
			} else if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
				if s0, ok := servers[0].(map[string]any); ok {
					addr, _ = s0["address"].(string)
					if addr != "" && net.ParseIP(addr) == nil {
						if rip := resolveViaWanDNS(addr, wanDNS); rip != "" {
							domainSet[addr] = true
							addr = rip
							s0["address"] = rip
						}
					}
					if p, ok := s0["port"].(float64); ok {
						port = int(p)
					}
				}
			} else {
				addr, _ = settings["address"].(string)
				if addr != "" && net.ParseIP(addr) == nil {
					if rip := resolveViaWanDNS(addr, wanDNS); rip != "" {
						domainSet[addr] = true
						addr = rip
						settings["address"] = rip
					}
				}
				if p, ok := settings["port"].(float64); ok {
					port = int(p)
				}
			}
		}

		obsList = append(obsList, OutboundInfo{Tag: tag, Proto: proto, Address: addr, Port: port})
		proxyTags = append(proxyTags, tag)
		if firstProxy == "" {
			firstProxy = tag
		}
	}

	hostsMap := map[string]any{
		"cloudflare-dns.com": []string{"1.1.1.1", "1.0.0.1"},
		"dns.google":         []string{"8.8.8.8", "8.8.4.4"},
	}
	for dom := range domainSet {
		if resolvedIP := resolveViaWanDNS(dom, wanDNS); resolvedIP != "" {
			hostsMap[dom] = resolvedIP
		}
	}

	var outboundDomains []string
	for dom := range domainSet {
		outboundDomains = append(outboundDomains, "full:"+dom)
	}

	dnsServers := []any{
		map[string]any{"address": "tls://1.1.1.1:853"},
		map[string]any{"address": "https://dns.google" + "/dns-query"},
		map[string]any{"address": "tcp://8.8.8.8:53"},
	}
	if len(outboundDomains) > 0 {
		directResolver := wanDNS
		if directResolver == "" {
			directResolver = "1.1.1.1"
		}
		dnsServers = append([]any{
			map[string]any{
				"address":      directResolver,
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
		"hosts":         hostsMap,
		"servers":       dnsServers,
	}

	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
		doc["routing"] = routing
	}
	routing["domainStrategy"] = "AsIs"

	hasBalancer = len(proxyTags) > 0
	if hasBalancer {
		doc["observatory"] = map[string]any{
			"subjectSelector":   proxyTags,
			"probeURL":          "https://gstatic.com" + "/generate_204",
			"probeInterval":     "30s",
			"enableConcurrency": true,
		}
		routing["balancers"] = []any{
			map[string]any{
				"tag":         "balancer-auto",
				"selector":    proxyTags,
				"fallbackTag": firstProxy,
				"strategy":    map[string]any{"type": "leastPing"},
			},
		}
	}

	validTagSet := map[string]bool{}
	for _, t := range proxyTags {
		validTagSet[t] = true
	}

	groupMu.Lock()
	if forcedTag != "" {
		proxyNow = forcedTag
	}
	if proxyNow != "" && proxyNow != "DIRECT" && proxyNow != "REJECT" && proxyNow != "AUTO" && !validTagSet[proxyNow] {
		proxyNow = ""
	}
	if regionNow != "" && regionNow != "DIRECT" && regionNow != "REJECT" && regionNow != "AUTO" && regionNow != "Proxy" && !validTagSet[regionNow] {
		regionNow = ""
	}
	if googleNow != "" && googleNow != "DIRECT" && googleNow != "REJECT" && googleNow != "AUTO" && googleNow != "Proxy" && !validTagSet[googleNow] {
		googleNow = ""
	}
	if gamesNow != "" && gamesNow != "DIRECT" && gamesNow != "REJECT" && gamesNow != "AUTO" && gamesNow != "Proxy" && !validTagSet[gamesNow] {
		gamesNow = ""
	}

	if proxyNow == "" {
		if firstProxy != "" {
			proxyNow = firstProxy
		} else {
			proxyNow = "AUTO"
		}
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

	pChoice = proxyNow
	rChoice = regionNow
	gChoice := googleNow
	gmChoice := gamesNow
	groupMu.Unlock()

	rules, _ := routing["rules"].([]any)
	var parsedRules []YacdRule
	hasGames := false
	for _, rItem := range rules {
		rm, ok := rItem.(map[string]any)
		if !ok {
			continue
		}
		if ips, ok := rm["ip"].([]any); ok {
			for i, ip := range ips {
				if fmt.Sprint(ip) == "223.5.5.5" {
					ips[i] = wanDNS
				}
			}
		}

		target, _ := rm["outboundTag"].(string)
		if target == "" {
			target, _ = rm["balancerTag"].(string)
		}
		if target == "api" || target == "dns-out" {
			continue
		}

		cat := classifyRuleGroup(rm)
		if portStr, _ := rm["port"].(string); portStr == "0-65535" {
			target = applyGroupTarget(rm, pChoice, pChoice, hasBalancer, firstProxy)
		} else if cat == "Games" {
			hasGames = true
			target = applyGroupTarget(rm, gmChoice, pChoice, hasBalancer, firstProxy)
		} else if target != "direct" && target != "block" {
			switch cat {
			case "Region":
				target = applyGroupTarget(rm, rChoice, pChoice, hasBalancer, firstProxy)
			case "Google":
				target = applyGroupTarget(rm, gChoice, pChoice, hasBalancer, firstProxy)
			default:
				target = applyGroupTarget(rm, pChoice, pChoice, hasBalancer, firstProxy)
			}
		}

		rType := "Rule"
		payload := ""
		if doms, ok := rm["domain"].([]any); ok && len(doms) > 0 {
			rType = "Domain"
			var ss []string
			for _, d := range doms {
				if ds, ok := d.(string); ok {
					ss = append(ss, ds)
				}
			}
			payload = strings.Join(ss, ", ")
		} else if ips, ok := rm["ip"].([]any); ok && len(ips) > 0 {
			rType = "IPCIDR"
			var ss []string
			for _, ip := range ips {
				if is, ok := ip.(string); ok {
					ss = append(ss, is)
				}
			}
			payload = strings.Join(ss, ", ")
		} else if netStr, ok := rm["network"].(string); ok && netStr != "" {
			rType = "Network"
			payload = netStr
		}
		parsedRules = append(parsedRules, YacdRule{
			Type:    rType,
			Payload: payload,
			Proxy:   target,
		})
	}

	redirPort := 9797
	tproxyPort := 9898
	mixedPort := 7890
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
	tproxyListen := "127.0.0.1"
	dnsListen := "0.0.0.0"
	dnsMode := "redirect"
	tproxySockMode := "tproxy"
	tproxySettings := map[string]any{"network": "tcp,udp", "followRedirect": true}

	if isEbpf {
		tproxyListen = "0.0.0.0" // Dengarkan di 10.10.10.1 (LAN) sekaligus 127.0.0.1 (lokal router)
		dnsListen = "0.0.0.0"    // Dengarkan di 127.0.0.1:1053 (dnsmasq) sekaligus 10.10.10.1:1053 (klien LAN)
		dnsMode = "off"
		tproxySockMode = "off"
		// WAJIB followRedirect: false agar tidak memicu "loopback connection detected"
		tproxySettings = map[string]any{
			"address":        "1.1.1.1",
			"port":           443,
			"network":        "tcp,udp",
			"followRedirect": false,
		}
	}

	inbounds, _ := doc["inbounds"].([]any)
	hasApiIn := false
	hasTproxyIn := false
	hasRedirIn := false
	hasDnsIn := false
	hasMixedIn := false
	for _, inb := range inbounds {
		if m, ok := inb.(map[string]any); ok {
			if lp, hasLp := m["listen_port"]; hasLp && m["port"] == nil {
				m["port"] = lp
			}
			delete(m, "listen_port")
			if typ, hasTyp := m["type"].(string); hasTyp {
				switch typ {
				case "tproxy", "redirect", "direct":
					m["protocol"] = "dokodemo-door"
				case "mixed", "socks", "http":
					m["protocol"] = typ
				}
				delete(m, "type")
			}

			t, _ := m["tag"].(string)
			p, _ := m["port"].(float64)
			if t == "api" {
				hasApiIn = true
			}
			if t == "tproxy-in" || int(p) == tproxyPort {
				hasTproxyIn = true
				m["protocol"] = "dokodemo-door"
				m["listen"] = tproxyListen
				m["port"] = tproxyPort
				m["settings"] = tproxySettings
				m["sniffing"] = map[string]any{
					"enabled":      true,
					"routeOnly":    false,
					"destOverride": []string{"http", "tls", "quic"},
				}
				m["streamSettings"] = map[string]any{"sockopt": map[string]any{"tproxy": tproxySockMode}}
			}

			if t == "redir-in" || int(p) == redirPort {
				hasRedirIn = true
				m["protocol"] = "dokodemo-door"
				m["listen"] = "0.0.0.0"
				m["port"] = redirPort
				m["settings"] = map[string]any{"network": "tcp", "followRedirect": true}
				m["streamSettings"] = map[string]any{"sockopt": map[string]any{"tproxy": "redirect"}}
			}
			if t == "dns-in" || int(p) == 1053 || int(p) == 53 {
				hasDnsIn = true
				m["tag"] = "dns-in"
				m["protocol"] = "dokodemo-door"
				m["listen"] = dnsListen
				m["port"] = 1053
				m["settings"] = map[string]any{"address": "1.1.1.1", "port": 53, "network": "tcp,udp", "followRedirect": true}
				m["streamSettings"] = map[string]any{"sockopt": map[string]any{"tproxy": dnsMode}}
			}
			if t == "mixed-in" || int(p) == mixedPort {
				hasMixedIn = true
				m["protocol"] = "mixed"
				m["listen"] = "0.0.0.0"
				m["port"] = mixedPort
				m["settings"] = map[string]any{"auth": "noauth", "udp": true}
			}
		}
	}

	if !hasApiIn {
		inbounds = append(inbounds, map[string]any{
			"tag": "api", "listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1"},
		})
	}
	if !hasTproxyIn {
		inbounds = append(inbounds, map[string]any{
			"tag":            "tproxy-in",
			"listen":         tproxyListen,
			"port":           tproxyPort,
			"protocol":       "dokodemo-door",
			"settings":       tproxySettings,
			"sniffing":       map[string]any{"enabled": true, "routeOnly": false, "destOverride": []string{"http", "tls", "quic"}},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": tproxySockMode}},
		})
	}
	if !hasRedirIn {
		inbounds = append(inbounds, map[string]any{
			"tag":            "redir-in",
			"listen":         "0.0.0.0",
			"port":           redirPort,
			"protocol":       "dokodemo-door",
			"settings":       map[string]any{"network": "tcp", "followRedirect": true},
			"sniffing":       map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": "redirect"}},
		})
	}
	if !hasMixedIn {
		inbounds = append(inbounds, map[string]any{
			"tag":      "mixed-in",
			"listen":   "0.0.0.0",
			"port":     mixedPort,
			"protocol": "mixed",
			"settings": map[string]any{"auth": "noauth", "udp": true},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}},
		})
	}
	if !hasDnsIn {
		inbounds = append(inbounds, map[string]any{
			"tag":            "dns-in",
			"listen":         dnsListen,
			"port":           1053,
			"protocol":       "dokodemo-door",
			"settings":       map[string]any{"address": "1.1.1.1", "port": 53, "network": "tcp,udp", "followRedirect": true},
			"streamSettings": map[string]any{"sockopt": map[string]any{"tproxy": dnsMode}},
		})
	}
	doc["inbounds"] = inbounds

	hasDirectOut := false
	hasBlockOut := false
	hasDnsOut := false
	for _, ob := range validObs {
		if m, ok := ob.(map[string]any); ok {
			t, _ := m["tag"].(string)
			switch t {
			case "direct":
				hasDirectOut = true
			case "block":
				hasBlockOut = true
			case "dns-out":
				hasDnsOut = true
			}
		}
	}
	if !hasDirectOut {
		directOb := map[string]any{
			"tag":      "direct",
			"protocol": "freedom",
		}
		injectMark666(directOb)
		validObs = append(validObs, directOb)
	}
	if !hasBlockOut {
		validObs = append(validObs, map[string]any{
			"tag":      "block",
			"protocol": "blackhole",
		})
	}
	if !hasDnsOut {
		dnsOb := map[string]any{
			"tag":      "dns-out",
			"protocol": "dns",
			"settings": map[string]any{
				"nonIPQuery": "reject",
			},
		}
		injectMark666(dnsOb)
		validObs = append(validObs, dnsOb)
	}
	doc["outbounds"] = validObs

	if _, ok := doc["api"]; !ok {
		doc["api"] = map[string]any{
			"tag":      "api",
			"services": []string{"StatsService", "RoutingService"},
		}
	} else if apiMap, ok := doc["api"].(map[string]any); ok {
		apiMap["services"] = []string{"StatsService", "RoutingService"}
	}
	if _, ok := doc["stats"]; !ok {
		doc["stats"] = map[string]any{}
	}

	policy, _ := doc["policy"].(map[string]any)
	if policy == nil {
		policy = map[string]any{}
		doc["policy"] = policy
	}
	sysPol, _ := policy["system"].(map[string]any)
	if sysPol == nil {
		sysPol = map[string]any{}
		policy["system"] = sysPol
	}
	sysPol["statsOutboundUplink"] = true
	sysPol["statsOutboundDownlink"] = true
	routing["domainStrategy"] = "IPIfNonMatch"
	policy["levels"] = map[string]any{
		"0": map[string]any{
			"handshake":    4,
			"connIdle":     30,
			"uplinkOnly":   1,
			"downlinkOnly": 2,
			"bufferSize":   64,
		},
	}

	var prefixRules []any
	hasApiRule := false
	for _, rItem := range rules {
		if rm, ok := rItem.(map[string]any); ok {
			if t, _ := rm["outboundTag"].(string); t == "api" {
				hasApiRule = true
			}
		}
	}
	if !hasApiRule {
		prefixRules = append(prefixRules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{"api"},
			"outboundTag": "api",
		})
	}

	// DNS internal query ke resolver langsung (WAN DNS / 1.1.1.1 port 53) diarahkan direct
	directIps := []string{"1.1.1.1"}
	if wanDNS != "" && wanDNS != "1.1.1.1" {
		directIps = append(directIps, wanDNS)
	}
	prefixRules = append(prefixRules, map[string]any{
		"type":        "field",
		"inboundTag":  []string{"dns-internal"},
		"port":        "53",
		"ip":          directIps,
		"outboundTag": "direct",
	})
	// DNS internal DoT/DoH/TCP resolver dilewatkan ke proxy pilihan
	dohDnsRule := map[string]any{
		"type":       "field",
		"inboundTag": []string{"dns-internal"},
		"ip":         []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"},
	}
	applyGroupTarget(dohDnsRule, pChoice, pChoice, hasBalancer, firstProxy)
	prefixRules = append(prefixRules, dohDnsRule)

	// Tangkap semua query DNS yang masuk melalui dns-in (port 1053 dari eBPF) ke dns-out
	prefixRules = append(prefixRules, map[string]any{
		"type":        "field",
		"inboundTag":  []string{"dns-in"},
		"outboundTag": "dns-out",
	})
	// Tangkap query DNS port 53 dari mixed-in / tproxy-in ke dns-out
	prefixRules = append(prefixRules, map[string]any{
		"type":        "field",
		"inboundTag":  []string{"tproxy-in", "mixed-in"},
		"port":        "53",
		"outboundTag": "dns-out",
	})
	// Blokir UDP 443 (QUIC) agar trafik fallback ke TCP TLS
	prefixRules = append(prefixRules, map[string]any{
		"type":        "field",
		"network":     "udp",
		"port":        "443",
		"outboundTag": "block",
	})
	rules = append(prefixRules, rules...)

	var cleanRules []any
	for _, rItem := range rules {
		rm, ok := rItem.(map[string]any)
		if !ok {
			continue
		}
		ot, _ := rm["outboundTag"].(string)
		bt, _ := rm["balancerTag"].(string)
		if ot == "" && bt == "" {
			applyGroupTarget(rm, pChoice, pChoice, hasBalancer, firstProxy)
		}
		cleanRules = append(cleanRules, rm)
	}
	routing["rules"] = cleanRules

	doc["fakedns"] = []any{
		map[string]any{
			"ipPool":   "198.18.0.0/15",
			"poolSize": 65535,
		},
	}
	if dnsMap, ok := doc["dns"].(map[string]any); ok {
		if srvs, ok := dnsMap["servers"].([]any); ok {
			var newSrvs []any
			insertedFake := false
			for _, s := range srvs {
				newSrvs = append(newSrvs, s)
				if !insertedFake {
					newSrvs = append(newSrvs, "fakedns")
					insertedFake = true
				}
			}
			dnsMap["servers"] = newSrvs
		}
	}
	if inbs, ok := doc["inbounds"].([]any); ok {
		for _, item := range inbs {
			if m, ok := item.(map[string]any); ok {
				if sn, ok := m["sniffing"].(map[string]any); ok {
					sn["enabled"] = true
					sn["destOverride"] = []string{"http", "tls", "quic", "fakedns"}
				}
			}
		}
	}
	delete(doc, "route")
	delete(doc, "experimental")
	delete(doc, "http_clients")
	doc["log"] = map[string]any{
		"access":   "/tmp/.xbox-xr-rt/access.log",
		"error":    "/tmp/.xbox-xr-rt/error.log",
		"loglevel": "warning",
	}
	return outPath, obsList, pChoice, parsedRules, hasGames
}
