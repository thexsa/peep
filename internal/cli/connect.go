package cli

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/ui"
)

// runConnectivityCheck performs a TCP-only connectivity test to the target host:port.
// Exits with code 0 when reachable and non-zero (1) when unreachable.
func runConnectivityCheck(host, port string, timeout time.Duration) error {
	target := net.JoinHostPort(host, port)
	start := time.Now()

	conn, err := net.DialTimeout("tcp", target, timeout)
	latency := time.Since(start)

	ipStr := "Unknown"
	if err == nil {
		if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil {
			ipStr = tcpAddr.IP.String()
		}
		conn.Close()
	} else {
		ipStr = lookupIPBounded(host, timeout)
	}

	if flagJSON {
		if err == nil {
			type result struct {
				Host      string `json:"host"`
				Port      string `json:"port"`
				IP        string `json:"ip"`
				Reachable bool   `json:"reachable"`
				LatencyMs int64  `json:"latency_ms"`
			}
			res := result{
				Host:      host,
				Port:      port,
				IP:        ipStr,
				Reachable: true,
				LatencyMs: latency.Milliseconds(),
			}
			out, marshalErr := marshalReportJSON(res)
			if marshalErr != nil {
				return fmt.Errorf("failed to marshal JSON: %w", marshalErr)
			}
			fmt.Println(string(out))
			return nil
		}

		type result struct {
			Host      string `json:"host"`
			Port      string `json:"port"`
			IP        string `json:"ip"`
			Reachable bool   `json:"reachable"`
			Error     string `json:"error"`
		}
		res := result{
			Host:      host,
			Port:      port,
			IP:        ipStr,
			Reachable: false,
			Error:     err.Error(),
		}
		out, marshalErr := marshalReportJSON(res)
		if marshalErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", marshalErr)
		}
		fmt.Println(string(out))
		return newSilentExitError(err.Error())
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CONNECTIVITY CHECK"))
	lines = append(lines, fmt.Sprintf("Target:    %s", ui.SanitizeUntrusted(target)))
	lines = append(lines, fmt.Sprintf("IP:        %s", ui.SanitizeUntrusted(ipStr)))
	lines = append(lines, "")

	if err == nil {
		lines = append(lines, ui.Theme.SuccessStyle.Render(fmt.Sprintf("[PASS] TCP connection succeeded (latency: %dms)", latency.Milliseconds())))
		fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
		return nil
	}

	errMsg := ui.SanitizeUntrusted(err.Error())
	lines = append(lines, ui.Theme.ErrorStyle.Render(fmt.Sprintf("[FAIL] TCP connection failed: %s", errMsg)))

	var hint string
	if strings.Contains(errMsg, "refused") {
		hint = "Port is not listening or is blocked by a host-level firewall."
	} else if strings.Contains(errMsg, "timeout") || strings.Contains(errMsg, "timed out") {
		hint = "No response — port may be filtered by a network firewall, or host is unreachable."
	} else if strings.Contains(errMsg, "no such host") {
		hint = "DNS resolution failed — check the hostname."
	} else {
		hint = "Check network connectivity and firewall rules."
	}
	lines = append(lines, ui.Theme.MutedStyle.Render(hint))

	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	return newSilentExitError(err.Error())
}

func lookupIPBounded(host string, timeout time.Duration) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return addr.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return "Unknown"
	}
	return addrs[0].IP.String()
}
