package shield

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// Status describes the running shield from the kernel's side, for
// `V2bX shield status`: it works from another process.
func Status() (string, error) {
	data, err := execNft{}.List("table", "inet", table)
	if err != nil {
		return "", fmt.Errorf("the shield is not running (no %s table): %w", table, err)
	}
	return describe(data), nil
}

func describe(data []byte) string {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return "unreadable"
	}
	sizes := map[string]int{}
	ports := map[string][]string{}
	counts := map[string]uint64{}
	lockdown, firewall := false, false
	for _, obj := range doc.Nftables {
		if raw, ok := obj["set"]; ok {
			var s struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &s) == nil {
				sizes[s.Name] = len(s.Elem)
				for _, e := range s.Elem {
					ports[s.Name] = append(ports[s.Name], elemText(e))
				}
			}
		}
		if raw, ok := obj["counter"]; ok {
			var c struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			}
			if json.Unmarshal(raw, &c) == nil {
				counts[c.Name] = c.Packets
			}
		}
		if raw, ok := obj["rule"]; ok {
			text := string(raw)
			if strings.Contains(text, `"lockdown"`) {
				lockdown = true
			}
			if strings.Contains(text, `"closed"`) {
				firewall = true
			}
		}
	}
	var b strings.Builder
	mode := "normal"
	if lockdown {
		mode = "lockdown (only addresses users signed in from may connect)"
	}
	fmt.Fprintf(&b, "Mode:            %s\n", mode)
	fmt.Fprintf(&b, "Node ports:      tcp %s | udp %s\n", strings.Join(ports["tports"], ","), strings.Join(ports["uports"], ","))
	if firewall {
		fmt.Fprintf(&b, "Open ports:      tcp %s | udp %s (everything else is closed)\n", strings.Join(ports["open_tcp"], ","), strings.Join(ports["open_udp"], ","))
	} else {
		fmt.Fprintf(&b, "Open ports:      left to the machine's firewall\n")
	}
	fmt.Fprintf(&b, "Banned:          %d addresses\n", sizes["ban4"]+sizes["ban6"])
	fmt.Fprintf(&b, "Trusted now:     %d addresses (users signed in from them)\n", sizes["trust4"]+sizes["trust6"])
	fmt.Fprintf(&b, "Known (7 days):  %d addresses\n", sizes["known4"]+sizes["known6"])
	fmt.Fprintf(&b, "CDN and relays:  %d addresses (carried real traffic: never limited)\n", sizes["busy4"]+sizes["busy6"])
	fmt.Fprintf(&b, "Scanner bots:    %d addresses banned (knocked on ports where nothing listens)\n", sizes["scan4"]+sizes["scan6"])
	fmt.Fprintf(&b, "Packets dropped: banned %d, flood %d, too many connections %d, malformed %d, lockdown %d, closed ports %d, scanners %d, outbound abuse %d\n",
		counts["banned"], counts["flood"], counts["conncap"], counts["invalid"], counts["lockdown"], counts["closed"], counts["scanned"], counts["outbound_abuse"])
	return b.String()
}

func elemText(e json.RawMessage) string {
	var plain any
	if json.Unmarshal(e, &plain) != nil {
		return "?"
	}
	switch v := plain.(type) {
	case float64:
		return fmt.Sprint(int(v))
	case string:
		return v
	case map[string]any:
		if r, ok := v["range"].([]any); ok && len(r) == 2 {
			return fmt.Sprintf("%v-%v", r[0], r[1])
		}
		if el, ok := v["elem"].(map[string]any); ok {
			return fmt.Sprint(el["val"])
		}
	}
	return "?"
}

// Unban lifts an address's ban now, from another process. A ban is lifted
// by itself as soon as a user signs in from the address.
func Unban(ip string) error {
	a, ok := parseIP(ip)
	if !ok {
		return fmt.Errorf("%q is not an IP address", ip)
	}
	return execNft{}.Apply(remove("ban", []netip.Addr{a}) + remove("scan", []netip.Addr{a}))
}
