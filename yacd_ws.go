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
