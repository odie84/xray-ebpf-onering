package main

import (
	"bufio"
	"crypto/sha1"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed embed/xray-onering-arm64
var xrayBin []byte

//go:embed embed/sing-box-ebpf-arm64
var ebpfBin []byte

type OutboundInfo struct {
	Tag     string
	Proto   string
	Address string
	Port    int
}

type DelayRecord struct {
	Time  string `json:"time"`
	Delay int    `json:"delay"`
}

type RuleItem struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

type LogEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

var (
	cfgMu        sync.RWMutex
	origCfgPath  string
	runCfgPath   string
	xrayBinPath  string
	selectedTag  string
	outboundList []OutboundInfo
	ruleList     []RuleItem
	delayHistory = map[string][]DelayRecord{}
	delayMu      sync.RWMutex

	logMu      sync.Mutex
	logRing    []LogEntry
	logSubs    = map[chan LogEntry]struct{}{}
	activeCmd  *exec.Cmd
	cmdMu      sync.Mutex
	connStart  = map[string]string{}
	connStartM sync.Mutex
)

func pushLogLine(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	lvl := "info"
	low := strings.ToLower(line)
	if strings.Contains(low, "[error]") || strings.Contains(low, "failed") || strings.Contains(low, "rejected") {
		lvl = "error"
	} else if strings.Contains(low, "[warning]") || strings.Contains(low, "warn") {
		lvl = "warning"
	}
	entry := LogEntry{Type: lvl, Payload: line}

	logMu.Lock()
	logRing = append(logRing, entry)
	if len(logRing) > 200 {
		logRing = logRing[len(logRing)-200:]
	}
	for ch := range logSubs {
		select {
		case ch <- entry:
		default:
		}
	}
	logMu.Unlock()
}

func pipeOutput(r io.Reader, dst io.Writer) {
	sc := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 512*1024)
	for sc.Scan() {
		ln := sc.Text()
		_, _ = fmt.Fprintln(dst, ln)
		pushLogLine(ln)
	}
}

func extractBin(data []byte, name string) (string, error) {
	dir := "/tmp/.xbox-xr-rt"
	_ = os.MkdirAll(dir, 0755)
	p := filepath.Join(dir, name)
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(data)) {
		_ = os.Chmod(p, 0755)
		return p, nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, p); err != nil {
		return "", err
	}
	return p, nil
}

func findConfigPath(args []string) string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "-c" || args[i] == "-config" || args[i] == "--config") && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "-c=") {
			return strings.TrimPrefix(args[i], "-c=")
		}
	}
	return ""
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

func parseRulesFromDoc(doc map[string]any) []RuleItem {
	routing, _ := doc["routing"].(map[string]any)
	if routing == nil {
		return nil
	}
	rawRules, _ := routing["rules"].([]any)
	var items []RuleItem
	joinSlice := func(v any) string {
		arr, ok := v.([]any)
		if !ok {
			return ""
		}
		var parts []string
		for _, x := range arr {
			parts = append(parts, fmt.Sprint(x))
		}
		return strings.Join(parts, ", ")
	}
	for _, r := range rawRules {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		obTag, _ := m["outboundTag"].(string)
		if obTag == "" {
			obTag, _ = m["balancerTag"].(string)
		}
		if obTag == "" || obTag == "api" {
			continue
		}
		rType := "Field"
		payload := "*"
		if s := joinSlice(m["domain"]); s != "" {
			rType = "Domain"
			payload = s
		} else if s := joinSlice(m["ip"]); s != "" {
			rType = "IPCIDR"
			payload = s
		} else if p, ok := m["port"]; ok {
			rType = "DstPort"
			payload = fmt.Sprint(p)
		} else if s := joinSlice(m["protocol"]); s != "" {
			rType = "Protocol"
			payload = s
		} else if s := joinSlice(m["inboundTag"]); s != "" {
			rType = "Inbound"
			payload = s
		} else if netw, ok := m["network"].(string); ok && netw != "" {
			rType = "Network"
			payload = netw
		}
		items = append(items, RuleItem{
			Type:    rType,
			Payload: payload,
			Proxy:   obTag,
		})
	}
	return items
}

func buildRuntimeConfig(srcPath string, forceTopTag string) (string, []OutboundInfo, []RuleItem, string) {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return srcPath, nil, nil, ""
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return srcPath, nil, nil, ""
	}

	// Aktifkan access & error log agar terbaca di YACD tab Logs
	logCfg, _ := doc["log"].(map[string]any)
	if logCfg == nil {
		logCfg = map[string]any{}
	}
	if lv, _ := logCfg["loglevel"].(string); lv == "" || lv == "none" {
		logCfg["loglevel"] = "info"
	}
	logCfg["access"] = ""
	logCfg["error"] = ""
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

	parsedRules := parseRulesFromDoc(doc)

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

	outBytes, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return srcPath, list, parsedRules, active
	}
	tmpCfg := "/tmp/.xbox-xr-rt/xray-yacd.json"
	_ = os.MkdirAll(filepath.Dir(tmpCfg), 0755)
	if err := os.WriteFile(tmpCfg, outBytes, 0644); err != nil {
		return srcPath, list, parsedRules, active
	}
	return tmpCfg, list, parsedRules, active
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

func testOutboundDelay(ob OutboundInfo) int {
	if ob.Address == "" || ob.Port <= 0 {
		return 0
	}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ob.Address, strconv.Itoa(ob.Port)), 3*time.Second)
	if err != nil {
		return 0
	}
	_ = c.Close()
	d := int(time.Since(t0).Milliseconds())
	if d < 1 {
		d = 1
	}
	delayMu.Lock()
	delayHistory[ob.Tag] = append(delayHistory[ob.Tag], DelayRecord{
		Time:  time.Now().Format(time.RFC3339),
		Delay: d,
	})
	if len(delayHistory[ob.Tag]) > 10 {
		delayHistory[ob.Tag] = delayHistory[ob.Tag][len(delayHistory[ob.Tag])-10:]
	}
	delayMu.Unlock()
return d
}
func queryXrayTraffic() (uint64, uint64) {
if xrayBinPath == "" {
return 0, 0
}
out, err := exec.Command(xrayBinPath, "api", "statsquery", "--server=127.0.0.1:10085", "-pattern", "outbound>>>").Output()
if err != nil {
return 0, 0
}
var upTotal, downTotal uint64
reName := regexp.MustCompile("name":\s*"outbound>>>([^>]+)>>>traffic>>>(uplink|downlink)")
reVal := regexp.MustCompile("value":\s*"?(\d+)"?)
lines := strings.Split(string(out), "\n")
var curTag, curDir string
for _, ln := range lines {
if m := reName.FindStringSubmatch(ln); len(m) == 3 {
curTag = m[1]
curDir = m[2]
} else if m := reVal.FindStringSubmatch(ln); len(m) == 2 && curTag != "" && curTag != "direct" && curTag != "block" && curTag != "api" {
v, _ := strconv.ParseUint(m[1], 10, 64)
if curDir == "uplink" {
upTotal += v
} else if curDir == "downlink" {
downTotal += v
}
curTag = ""
}
}
return upTotal, downTotal
}
func parseProcHexIPPort(s string) (string, int) {
parts := strings.Split(s, ":")
if len(parts) != 2 {
return "", 0
}
p64, err := strconv.ParseInt(parts[1], 16, 32)
if err != nil {
return "", 0
}
port := int(p64)
b, err := hex.DecodeString(parts[0])
if err != nil {
return "", port
}
if len(b) == 4 {
return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0]), port
}
if len(b) == 16 {
var ip net.IP = make([]byte, 16)
for w := 0; w < 4; w++ {
ip[w4+0] = b[w4+3]
ip[w4+1] = b[w4+2]
ip[w4+2] = b[w4+1]
ip[w4+3] = b[w4+0]
}
if v4 := ip.To4(); v4 != nil {
return v4.String(), port
}
return ip.String(), port
}
return "", port
}
func readActiveConnections(upTotal, downTotal uint64) []map[string]any {
cfgMu.RLock()
sel := selectedTag
cfgMu.RUnlock()
if sel == "" {
sel = "PROXY"
}
var conns []map[string]any
seen := map[string]bool{}
files := []struct {
path string
netw string
}{
{"/proc/net/tcp", "tcp"},
{"/proc/net/tcp6", "tcp"},
}
for _, f := range files {
raw, err := os.ReadFile(f.path)
if err != nil {
continue
}
lines := strings.Split(string(raw), "\n")
for idx, ln := range lines {
if idx == 0 {
continue
}
cols := strings.Fields(ln)
if len(cols) < 10 {
continue
}
// State 01 = ESTABLISHED
if cols[3] != "01" {
continue
}
srcIP, srcPort := parseProcHexIPPort(cols[1])
dstIP, dstPort := parseProcHexIPPort(cols[2])
if dstIP == "" || dstPort == 0 {
continue
}
if dstIP == "127.0.0.1" || dstIP == "::1" || dstIP == "0.0.0.0" {
continue
}
if srcPort == 9090 || srcPort == 80 || srcPort == 22 || dstPort == 9090 {
continue
}
id := cols[9]
if id == "" || id == "0" {
id = fmt.Sprintf("%s:%d->%s:%d", srcIP, srcPort, dstIP, dstPort)
}
if seen[id] {
continue
}
seen[id] = true
connStartM.Lock()
st, ok := connStart[id]
if !ok {
st = time.Now().Format(time.RFC3339)
connStart[id] = st
}
connStartM.Unlock()
conns = append(conns, map[string]any{
"id": id,
"metadata": map[string]any{
"network":         f.netw,
"type":            "TProxy",
"sourceIP":        srcIP,
"destinationIP":   dstIP,
"sourcePort":      strconv.Itoa(srcPort),
"destinationPort": strconv.Itoa(dstPort),
"host":            "",
"dnsMode":         "normal",
"processPath":     "xray",
},
"upload":      0,
"download":    0,
"start":       st,
"chains":      []string{sel, "PROXY"},
"rule":        "Match",
"rulePayload": "",
})
}
}
if len(conns) > 0 {
perUp := upTotal / uint64(len(conns))
perDown := downTotal / uint64(len(conns))
for i := range conns {
conns[i]["upload"] = perUp
conns[i]["download"] = perDown
}
}
if conns == nil {
conns = []map[string]any{}
}
return conns
}
func getUsedMemBytes() uint64 {
b, err := os.ReadFile("/proc/meminfo")
if err != nil {
return 0
}
var total, avail uint64
for _, ln := range strings.Split(string(b), "\n") {
fields := strings.Fields(ln)
if len(fields) < 2 {
continue
}
v, _ := strconv.ParseUint(fields[1], 10, 64)
if fields[0] == "MemTotal:" {
total = v * 1024
} else if fields[0] == "MemAvailable:" {
avail = v * 1024
}
}
if total > avail {
return total - avail
}
return 0
}
func writeWSFrame(conn net.Conn, payload []byte) error {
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
