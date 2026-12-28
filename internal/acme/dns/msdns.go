package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const (
	winRMDefaultHTTPSPort = 5986
	winRMDefaultHTTPPort  = 5985
	winRMMaxReceiveLoops  = 30
	winRMHTTPTimeout      = 75 * time.Second
)

// MSDNSProvider manages DNS-01 TXT records on Microsoft DNS / Active Directory Domain Controllers.
// Supported modes:
//   - "powershell": local Windows PowerShell DnsServer module using native AD/Kerberos identity
//   - "winrm": pure-Go WS-Management SOAP client over HTTPS/HTTP (available on all OSes)
//   - "rfc2136": dynamic DNS UPDATE against the AD DNS server
type MSDNSProvider struct {
	cfg        ProviderConfig
	resolver   *secrets.Resolver
	mode       string
	host       string
	httpClient *http.Client
	winrmURL   string
	rfc2136    *RFC2136Provider
	ttl        int
}

func newMSDNSProvider(cfg ProviderConfig, resolver *secrets.Resolver) (*MSDNSProvider, error) {
	rawHost := strings.TrimSpace(cfg.Host)
	if rawHost == "" {
		return nil, errors.New("msdns provider requires host (Active Directory DC or Windows DNS server)")
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.MSDNSMode))
	if mode == "" || mode == "auto" {
		hasWinRMCreds := strings.TrimSpace(cfg.Username) != "" ||
			strings.TrimSpace(cfg.Password) != "" ||
			strings.TrimSpace(os.Getenv("PEEP_DNS_MSDNS_USERNAME")) != "" ||
			strings.TrimSpace(os.Getenv("PEEP_DNS_MSDNS_PASSWORD")) != ""
		mode = defaultMSDNSMode(hasWinRMCreds)
	}

	switch mode {
	case "powershell", "winrm", "rfc2136":
	default:
		return nil, fmt.Errorf("unsupported msdns_mode %q (supported: auto, powershell, winrm, rfc2136)", cfg.MSDNSMode)
	}

	p := &MSDNSProvider{
		cfg:      cfg,
		resolver: resolver,
		mode:     mode,
		ttl:      effectiveTTL(cfg.TTL),
	}

	switch mode {
	case "powershell":
		hostOnly := extractHostnameOnly(rawHost)
		if err := ValidateHostname(hostOnly); err != nil {
			return nil, fmt.Errorf("invalid msdns host: %w", err)
		}
		p.host = hostOnly

	case "winrm":
		allowInsecureHTTP := cfg.AllowInsecureHTTP || cfg.InsecureSkipVerify
		endpoint, hostOnly, err := buildWinRMEndpoint(rawHost, cfg.Port, cfg.UseHTTPS, allowInsecureHTTP)
		if err != nil {
			return nil, err
		}
		if err := ValidateHostname(hostOnly); err != nil {
			return nil, fmt.Errorf("invalid msdns host: %w", err)
		}
		client, err := newHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, winRMHTTPTimeout)
		if err != nil {
			return nil, err
		}
		p.host = hostOnly
		p.winrmURL = endpoint
		p.httpClient = client

	case "rfc2136":
		subCfg := cfg
		subCfg.Host = extractHostPortForDNS(rawHost, cfg.Port)
		r, err := newRFC2136Provider(subCfg, resolver)
		if err != nil {
			return nil, err
		}
		p.host = extractHostnameOnly(rawHost)
		p.rfc2136 = r
	}

	return p, nil
}

func extractHostnameOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

func extractHostPortForDNS(raw string, port int) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if port <= 0 {
		port = 53
	}
	return net.JoinHostPort(strings.Trim(s, "[]"), strconv.Itoa(port))
}

func buildWinRMEndpoint(rawHost string, port int, useHTTPS, allowInsecureHTTP bool) (endpoint string, hostOnly string, err error) {
	s := strings.TrimSpace(rawHost)
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", "", fmt.Errorf("invalid winrm endpoint %q", rawHost)
		}
		if strings.EqualFold(u.Scheme, "http") && !allowInsecureHTTP {
			return "", "", errors.New("msdns winrm Basic Auth requires https:// (set insecure_skip_verify: true or allow_insecure_http: true only for insecure testing)")
		}
		if u.Port() == "" {
			p := port
			if p <= 0 {
				if strings.EqualFold(u.Scheme, "http") {
					p = winRMDefaultHTTPPort
				} else {
					p = winRMDefaultHTTPSPort
				}
			}
			u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(p))
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/wsman"
		}
		return u.String(), u.Hostname(), nil
	}

	host := s
	parsedPort := ""
	if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
		host = h
		parsedPort = p
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", "", errors.New("winrm host must not be empty")
	}

	scheme := "https"
	pNum := port
	if parsedPort != "" {
		if n, convErr := strconv.Atoi(parsedPort); convErr == nil {
			pNum = n
		}
	}
	if !useHTTPS && pNum == winRMDefaultHTTPPort {
		if !allowInsecureHTTP {
			return "", "", fmt.Errorf("msdns winrm refuses cleartext http:// on port %d for Basic Auth (use HTTPS on port %d, or set insecure_skip_verify: true / allow_insecure_http: true only for insecure testing)",
				winRMDefaultHTTPPort, winRMDefaultHTTPSPort)
		}
		scheme = "http"
	}
	if pNum <= 0 {
		if scheme == "http" {
			pNum = winRMDefaultHTTPPort
		} else {
			pNum = winRMDefaultHTTPSPort
		}
	}

	return fmt.Sprintf("%s://%s/wsman", scheme, net.JoinHostPort(host, strconv.Itoa(pNum))), host, nil
}

func (p *MSDNSProvider) Name() string { return "msdns" }

// Close closes any idle HTTP connections held by the WinRM transport.
func (p *MSDNSProvider) Close() {
	if p != nil && p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}

// Mode returns the resolved execution mode ("powershell", "winrm", or "rfc2136").
func (p *MSDNSProvider) Mode() string { return p.mode }

// PreferredResolvers returns the DNS resolvers preferred by this provider,
// placing its configured Active Directory DNS server ahead of any fallback resolvers.
func (p *MSDNSProvider) PreferredResolvers() []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(addr string) {
		norm := normalizeResolverAddr(addr)
		if norm == "" {
			return
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	if p.mode == "rfc2136" && p.rfc2136 != nil {
		add(p.rfc2136.server)
	} else if p.host != "" {
		add(net.JoinHostPort(p.host, "53"))
	}
	for _, r := range p.cfg.Resolvers {
		add(r)
	}
	return out
}

func (p *MSDNSProvider) resolveZone(ctx context.Context, fqdn string) (string, error) {
	if z := strings.TrimSpace(p.cfg.Zone); z != "" {
		return UnFQDN(z), nil
	}
	zone, err := FindZoneBySOA(ctx, fqdn, p.PreferredResolvers())
	if err != nil {
		return "", fmt.Errorf("msdns automatic zone discovery failed (set zone explicitly): %w", err)
	}
	return UnFQDN(zone), nil
}

// buildMSDNSPresentScript builds a strictly validated PowerShell DnsServer Add command.
func buildMSDNSPresentScript(host, zone, fqdn, value string, ttl int) (string, error) {
	if err := ValidateHostname(host); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe host: %w", err)
	}
	if err := ValidateDNSName(zone); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe zone: %w", err)
	}
	if err := ValidateDNSName(fqdn); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe FQDN: %w", err)
	}
	if err := ValidateTXTValue(value); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe TXT value: %w", err)
	}
	nodeName, err := relativeRecordName(fqdn, zone)
	if err != nil {
		return "", err
	}
	if err := validateRelativeDNSName(nodeName); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe node name: %w", err)
	}
	if ttl <= 0 || ttl > 86400 {
		ttl = defaultRecordTTL
	}
	return fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'; Add-DnsServerResourceRecordTxt -ComputerName '%s' -ZoneName '%s' -Name '%s' -DescriptiveText '%s' -TimeToLive ([TimeSpan]::FromSeconds(%d)) -ErrorAction Stop",
		host, UnFQDN(zone), nodeName, value, ttl,
	), nil
}

// buildMSDNSCleanUpScript builds a strictly validated PowerShell DnsServer Remove command.
func buildMSDNSCleanUpScript(host, zone, fqdn, value string) (string, error) {
	if err := ValidateHostname(host); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe host: %w", err)
	}
	if err := ValidateDNSName(zone); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe zone: %w", err)
	}
	if err := ValidateDNSName(fqdn); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe FQDN: %w", err)
	}
	if err := ValidateTXTValue(value); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe TXT value: %w", err)
	}
	nodeName, err := relativeRecordName(fqdn, zone)
	if err != nil {
		return "", err
	}
	if err := validateRelativeDNSName(nodeName); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe node name: %w", err)
	}
	return fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'; Remove-DnsServerResourceRecord -ComputerName '%s' -ZoneName '%s' -Name '%s' -RRType 'Txt' -RecordData '%s' -Force -ErrorAction Stop",
		host, UnFQDN(zone), nodeName, value,
	), nil
}

// buildMSDNSCheckScript builds a strictly validated read-only PowerShell DnsServer check command.
func buildMSDNSCheckScript(host, zone string) (string, error) {
	if err := ValidateHostname(host); err != nil {
		return "", fmt.Errorf("msdns rejected unsafe host: %w", err)
	}
	z := UnFQDN(zone)
	if z != "" {
		if err := ValidateDNSName(z); err != nil {
			return "", fmt.Errorf("msdns rejected unsafe zone: %w", err)
		}
		return fmt.Sprintf("$ErrorActionPreference = 'Stop'; Get-DnsServerZone -ComputerName '%s' -Name '%s' -ErrorAction Stop | Out-Null", host, z), nil
	}
	return fmt.Sprintf("$ErrorActionPreference = 'Stop'; Get-DnsServerZone -ComputerName '%s' -ErrorAction Stop | Select-Object -First 1 | Out-Null", host), nil
}

func (p *MSDNSProvider) CheckConfig(ctx context.Context) error {
	switch p.mode {
	case "rfc2136":
		return p.rfc2136.CheckConfig(ctx)
	case "powershell":
		script, err := buildMSDNSCheckScript(p.host, p.cfg.Zone)
		if err != nil {
			return err
		}
		return runLocalPowerShell(ctx, script)
	case "winrm":
		script, err := buildMSDNSCheckScript(p.host, p.cfg.Zone)
		if err != nil {
			return err
		}
		return p.runWinRMPowerShell(ctx, script)
	default:
		return fmt.Errorf("unsupported msdns mode %q", p.mode)
	}
}

func (p *MSDNSProvider) Present(ctx context.Context, fqdn, value string) error {
	if p.mode == "rfc2136" {
		return p.rfc2136.Present(ctx, fqdn, value)
	}
	zone, err := p.resolveZone(ctx, fqdn)
	if err != nil {
		return err
	}
	script, err := buildMSDNSPresentScript(p.host, zone, fqdn, value, p.ttl)
	if err != nil {
		return err
	}
	if p.mode == "powershell" {
		return runLocalPowerShell(ctx, script)
	}
	return p.runWinRMPowerShell(ctx, script)
}

func (p *MSDNSProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	if p.mode == "rfc2136" {
		return p.rfc2136.CleanUp(ctx, fqdn, value)
	}
	zone, err := p.resolveZone(ctx, fqdn)
	if err != nil {
		return err
	}
	script, err := buildMSDNSCleanUpScript(p.host, zone, fqdn, value)
	if err != nil {
		return err
	}
	if p.mode == "powershell" {
		return runLocalPowerShell(ctx, script)
	}
	return p.runWinRMPowerShell(ctx, script)
}

// --- Pure-Go WinRM WS-Management SOAP client ---

func (p *MSDNSProvider) resolveWinRMAuthHeader(ctx context.Context) (string, error) {
	user, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.Username, "PEEP_DNS_MSDNS_USERNAME")
	if err != nil {
		return "", fmt.Errorf("msdns winrm username resolution failed: %w", err)
	}
	defer secrets.ZeroBytes(user)

	pass, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.Password, "PEEP_DNS_MSDNS_PASSWORD")
	if err != nil {
		return "", fmt.Errorf("msdns winrm password resolution failed: %w", err)
	}
	defer secrets.ZeroBytes(pass)

	if len(user) == 0 || len(pass) == 0 {
		return "", errors.New("msdns winrm mode requires username and password")
	}

	raw := make([]byte, 0, len(user)+1+len(pass))
	raw = append(raw, user...)
	raw = append(raw, ':')
	raw = append(raw, pass...)
	defer secrets.ZeroBytes(raw)

	return "Basic " + base64.StdEncoding.EncodeToString(raw), nil
}

func (p *MSDNSProvider) runWinRMPowerShell(ctx context.Context, script string) error {
	authHeader, err := p.resolveWinRMAuthHeader(ctx)
	if err != nil {
		return err
	}

	shellID, err := p.winrmCreateShell(ctx, authHeader)
	if err != nil {
		return err
	}
	defer func() {
		delCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = p.winrmDeleteShell(delCtx, authHeader, shellID)
	}()

	encodedScript := encodePowerShellUTF16LEBase64(script)
	cmdID, err := p.winrmRunCommand(ctx, authHeader, shellID, "powershell.exe", "-NoProfile -NonInteractive -EncodedCommand "+encodedScript)
	if err != nil {
		return err
	}

	exitCode, stderrOut, err := p.winrmReceiveOutput(ctx, authHeader, shellID, cmdID)
	if err != nil {
		return err
	}
	if exitCode != 0 {
		msg := strings.TrimSpace(stderrOut)
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if msg != "" {
			return fmt.Errorf("msdns winrm command failed with exit code %d: %s", exitCode, msg)
		}
		return fmt.Errorf("msdns winrm command failed with exit code %d", exitCode)
	}
	return nil
}

func (p *MSDNSProvider) winrmPostSOAP(ctx context.Context, authHeader, soapXML string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.winrmURL, strings.NewReader(soapXML))
	if err != nil {
		return nil, fmt.Errorf("winrm request creation failed: %w", err)
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("winrm HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("winrm response read failed: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if fault := extractSOAPFault(body); fault != "" {
			return nil, fmt.Errorf("winrm SOAP error (HTTP %d): %s", resp.StatusCode, fault)
		}
		return nil, fmt.Errorf("winrm request failed (HTTP %d)", resp.StatusCode)
	}
	return body, nil
}

func (p *MSDNSProvider) winrmCreateShell(ctx context.Context, authHeader string) (string, error) {
	msgID := newUUIDv4()
	envelope := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
  </s:Header>
  <s:Body>
    <rsp:Shell>
      <rsp:InputStreams>stdin</rsp:InputStreams>
      <rsp:OutputStreams>stdout stderr</rsp:OutputStreams>
    </rsp:Shell>
  </s:Body>
</s:Envelope>`, xmlEscapeText(p.winrmURL), msgID)

	respBody, err := p.winrmPostSOAP(ctx, authHeader, envelope)
	if err != nil {
		return "", fmt.Errorf("winrm create shell: %w", err)
	}
	shellID := extractXMLElementText(respBody, "ShellId")
	if shellID == "" {
		shellID = extractXMLSelector(respBody, "ShellId")
	}
	if shellID == "" {
		return "", errors.New("winrm create shell: response missing ShellId")
	}
	return shellID, nil
}

func (p *MSDNSProvider) winrmRunCommand(ctx context.Context, authHeader, shellID, command, arguments string) (string, error) {
	msgID := newUUIDv4()
	envelope := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body>
    <rsp:CommandLine>
      <rsp:Command>%s</rsp:Command>
      <rsp:Arguments>%s</rsp:Arguments>
    </rsp:CommandLine>
  </s:Body>
</s:Envelope>`, xmlEscapeText(p.winrmURL), msgID, xmlEscapeText(shellID), xmlEscapeText(command), xmlEscapeText(arguments))

	respBody, err := p.winrmPostSOAP(ctx, authHeader, envelope)
	if err != nil {
		return "", fmt.Errorf("winrm command execution: %w", err)
	}
	cmdID := extractXMLElementText(respBody, "CommandId")
	if cmdID == "" {
		return "", errors.New("winrm command execution: response missing CommandId")
	}
	return cmdID, nil
}

func (p *MSDNSProvider) winrmReceiveOutput(ctx context.Context, authHeader, shellID, cmdID string) (int, string, error) {
	var stderrBuf strings.Builder
	for i := 0; i < winRMMaxReceiveLoops; i++ {
		msgID := newUUIDv4()
		envelope := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
            xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:OperationTimeout>PT60S</w:OperationTimeout>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body>
    <rsp:Receive>
      <rsp:DesiredStream CommandId="%s">stdout stderr</rsp:DesiredStream>
    </rsp:Receive>
  </s:Body>
</s:Envelope>`, xmlEscapeText(p.winrmURL), msgID, xmlEscapeText(shellID), xmlEscapeText(cmdID))

		respBody, err := p.winrmPostSOAP(ctx, authHeader, envelope)
		if err != nil {
			return -1, stderrBuf.String(), fmt.Errorf("winrm receive output: %w", err)
		}

		done, exitCode, chunkStderr, parseErr := parseWinRMReceive(respBody)
		if chunkStderr != "" {
			stderrBuf.WriteString(chunkStderr)
		}
		if parseErr != nil {
			return -1, stderrBuf.String(), parseErr
		}
		if done {
			return exitCode, stderrBuf.String(), nil
		}
	}
	return -1, stderrBuf.String(), errors.New("winrm receive exceeded maximum polling iterations")
}

func (p *MSDNSProvider) winrmDeleteShell(ctx context.Context, authHeader, shellID string) error {
	msgID := newUUIDv4()
	envelope := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
  <s:Header>
    <a:To>%s</a:To>
    <w:ResourceURI s:mustUnderstand="true">http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
    <a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
    <a:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</a:Action>
    <w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize>
    <a:MessageID>uuid:%s</a:MessageID>
    <w:OperationTimeout>PT10S</w:OperationTimeout>
    <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
  </s:Header>
  <s:Body/>
</s:Envelope>`, xmlEscapeText(p.winrmURL), msgID, xmlEscapeText(shellID))

	_, err := p.winrmPostSOAP(ctx, authHeader, envelope)
	return err
}

func encodePowerShellUTF16LEBase64(script string) string {
	encoded := utf16.Encode([]rune(script))
	buf := make([]byte, len(encoded)*2)
	for i, u := range encoded {
		binary.LittleEndian.PutUint16(buf[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0F) | 0x40
	b[8] = (b[8] & 0x3F) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func xmlEscapeText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func extractXMLElementText(doc []byte, localName string) string {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == localName {
			var text string
			if err := dec.DecodeElement(&text, &se); err == nil {
				return strings.TrimSpace(text)
			}
		}
	}
}

func extractXMLSelector(doc []byte, nameAttr string) string {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "Selector" {
			matched := false
			for _, a := range se.Attr {
				if a.Name.Local == "Name" && a.Value == nameAttr {
					matched = true
					break
				}
			}
			if matched {
				var text string
				if err := dec.DecodeElement(&text, &se); err == nil {
					return strings.TrimSpace(text)
				}
			}
		}
	}
}

func extractSOAPFault(doc []byte) string {
	if text := extractXMLElementText(doc, "Text"); text != "" {
		if len(text) > 256 {
			return text[:256]
		}
		return text
	}
	if text := extractXMLElementText(doc, "faultstring"); text != "" {
		if len(text) > 256 {
			return text[:256]
		}
		return text
	}
	return ""
}

func parseWinRMReceive(doc []byte) (done bool, exitCode int, stderrText string, err error) {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	var stderr strings.Builder
	hasExitCode := false
	var exitCodeErr error

	for {
		tok, tokErr := dec.Token()
		if tokErr != nil {
			if tokErr == io.EOF {
				break
			}
			return false, -1, stderr.String(), fmt.Errorf("winrm receive: malformed XML response: %w", tokErr)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Stream":
			streamName := ""
			for _, a := range se.Attr {
				if a.Name.Local == "Name" {
					streamName = a.Value
				}
			}
			var b64 string
			if decErr := dec.DecodeElement(&b64, &se); decErr == nil && strings.TrimSpace(b64) != "" && streamName == "stderr" {
				if decoded, b64Err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); b64Err == nil {
					stderr.Write(decoded)
				}
			}
		case "CommandState":
			for _, a := range se.Attr {
				if a.Name.Local == "State" && strings.HasSuffix(a.Value, "/Done") {
					done = true
				}
			}
		case "ExitCode":
			var codeStr string
			if decErr := dec.DecodeElement(&codeStr, &se); decErr == nil {
				trimmed := strings.TrimSpace(codeStr)
				v, convErr := strconv.Atoi(trimmed)
				if convErr != nil {
					exitCodeErr = fmt.Errorf("winrm receive: invalid ExitCode %q", trimmed)
				} else {
					exitCode = v
					hasExitCode = true
				}
			}
		}
	}

	if done {
		if exitCodeErr != nil {
			return true, -1, stderr.String(), exitCodeErr
		}
		if !hasExitCode {
			return true, -1, stderr.String(), errors.New("winrm receive: command reached Done state without ExitCode")
		}
	}
	return done, exitCode, stderr.String(), nil
}
