package probe

import (
	"crypto/tls"
	"net"
	"time"
)

// probeDirectTLS performs a direct TLS connection and returns the connection state.
func probeDirectTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config) (*tls.ConnectionState, string, []string, error) {
	return probeDirectTLSWithOptions(target, hostname, timeout, customTLS, customTLS == nil, nil)
}

func probeDirectTLSWithOptions(target, hostname string, timeout time.Duration, customTLS *tls.Config, offerALPN bool, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	var notes []string

	state, remoteIP, err := dialDirectTLSOnce(target, hostname, timeout, customTLS, offerALPN, cap)
	if err != nil {
		// If HTTP ALPN ("h2", "http/1.1") was offered and a custom-port non-HTTP TLS
		// service rejected ALPN with a TLS alert (and did not abort for mTLS), retry
		// once immediately without NextProtos.
		if offerALPN && !cap.isRequested() && !isDialOrTimeoutError(err) {
			retryState, retryIP, retryErr := dialDirectTLSOnce(target, hostname, timeout, customTLS, false, cap)
			if retryErr == nil {
				notes = append(notes, "Server rejected HTTP ALPN probe; Direct TLS handshake succeeded without ALPN")
				return retryState, retryIP, notes, nil
			}
			if retryIP != "" {
				remoteIP = retryIP
			}
			return nil, remoteIP, notes, retryErr
		}
		return nil, remoteIP, notes, err
	}

	notes = append(notes, "Direct TLS handshake completed successfully")
	return state, remoteIP, notes, nil
}

func dialDirectTLSOnce(target, hostname string, timeout time.Duration, customTLS *tls.Config, offerALPN bool, cap *tlsCapture) (*tls.ConnectionState, string, error) {
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, "", err
	}
	defer rawConn.Close()

	remoteIP := peerIPFromConn(rawConn)
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	conf := buildTLSConfig(customTLS, hostname)
	if offerALPN && len(conf.NextProtos) == 0 {
		conf.NextProtos = []string{"h2", "http/1.1"}
	}

	tlsConn := tls.Client(rawConn, conf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, err
	}

	// In TLS 1.3 (RFC 8446 §4.4), client Finished is the last handshake message, so
	// a mandatory-mTLS server sends its fatal certificate_required / bad_certificate
	// alert immediately after Handshake() returns nil. Peek briefly only when the
	// server requested a client certificate so normal scans incur zero latency.
	if cap.isRequested() {
		peekWindow := 150 * time.Millisecond
		if timeout > 0 && timeout < peekWindow {
			peekWindow = timeout
		}
		_ = rawConn.SetReadDeadline(time.Now().Add(peekWindow))
		var one [1]byte
		_, readErr := tlsConn.Read(one[:])
		if readErr != nil && isMTLSAlertError(readErr) {
			cap.markRequired(readErr.Error())
		}
	}

	state := tlsConn.ConnectionState()
	return &state, remoteIP, nil
}
