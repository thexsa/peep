//go:build windows

package dns

import (
	"golang.org/x/sys/windows/registry"
)

func readSystemNameservers() []string {
	seen := make(map[string]struct{})
	var out []string

	appendUnique := func(raw string) {
		for _, srv := range parseWindowsDNSServerList(raw) {
			if _, ok := seen[srv]; !ok {
				seen[srv] = struct{}{}
				out = append(out, srv)
			}
		}
	}

	readKeyDNS := func(k registry.Key) {
		if ns, _, err := k.GetStringValue("NameServer"); err == nil && ns != "" {
			appendUnique(ns)
			return
		}
		if dhcp, _, err := k.GetStringValue("DhcpNameServer"); err == nil && dhcp != "" {
			appendUnique(dhcp)
		}
	}

	readInterfaces := func(path string) {
		parent, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			return
		}
		defer parent.Close()

		names, err := parent.ReadSubKeyNames(-1)
		if err != nil {
			return
		}
		for _, name := range names {
			sub, err := registry.OpenKey(parent, name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			readKeyDNS(sub)
			_ = sub.Close()
		}
	}

	readInterfaces(`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`)
	readInterfaces(`SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces`)

	if len(out) == 0 {
		for _, path := range []string{
			`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`,
			`SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`,
		} {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			readKeyDNS(k)
			_ = k.Close()
		}
	}

	return out
}
