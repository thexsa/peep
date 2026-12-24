package acme

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// DaemonOptions configures the foreground ACME renewal daemon.
type DaemonOptions struct {
	Manager         *Manager
	Interval        time.Duration     // Base check interval (default 12h)
	Jitter          time.Duration     // Max randomized jitter added to Interval (default 45m; negative disables)
	MetricsAddr     string            // Optional Prometheus /metrics listen address (e.g. "127.0.0.1:9108")
	OnMetricsListen func(addr string) // Optional callback invoked with actual bound metrics address
	AuditLog        *AuditLogger      // Optional ACME audit logger (defaults to Manager.AuditLog())
	LogFunc         func(format string, args ...any)
}

type renewalCounterKey struct {
	Cert   string
	Action string
}

// Daemon runs a foreground ACME renewal loop with randomized jitter, graceful shutdown,
// and an optional Prometheus /metrics exposition server.
type Daemon struct {
	mgr             *Manager
	interval        time.Duration
	jitter          time.Duration
	metricsAddr     string
	onMetricsListen func(string)
	auditLog        *AuditLogger
	logf            func(string, ...any)
	nowFn           func() time.Time

	mu            sync.RWMutex
	certNotAfter  map[string]time.Time
	liveMatch     map[string]float64
	renewalsTotal map[renewalCounterKey]uint64
	errorsTotal   map[string]uint64
	lastRunTime   time.Time
}

// NewDaemon constructs a Daemon from opts.
func NewDaemon(opts DaemonOptions) (*Daemon, error) {
	if opts.Manager == nil {
		return nil, fmt.Errorf("Daemon requires a non-nil Manager")
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 12 * time.Hour
	}
	jitter := opts.Jitter
	if jitter == 0 {
		jitter = 45 * time.Minute
	} else if jitter < 0 {
		jitter = 0
	}
	logf := opts.LogFunc
	if logf == nil {
		logf = func(string, ...any) {}
	}
	auditLog := opts.AuditLog
	if auditLog == nil {
		auditLog = opts.Manager.AuditLog()
	}
	return &Daemon{
		mgr:             opts.Manager,
		interval:        interval,
		jitter:          jitter,
		metricsAddr:     strings.TrimSpace(opts.MetricsAddr),
		onMetricsListen: opts.OnMetricsListen,
		auditLog:        auditLog,
		logf:            logf,
		nowFn:           time.Now,
		certNotAfter:    make(map[string]time.Time),
		liveMatch:       make(map[string]float64),
		renewalsTotal:   make(map[renewalCounterKey]uint64),
		errorsTotal:     make(map[string]uint64),
	}, nil
}

// Run starts the optional Prometheus /metrics server, performs an immediate renewal pass,
// and continues looping with Interval + random jitter until ctx is cancelled.
func (d *Daemon) Run(ctx context.Context) error {
	var (
		srv   *http.Server
		srvWG sync.WaitGroup
	)
	if d.metricsAddr != "" {
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, "tcp", d.metricsAddr)
		if err != nil {
			return fmt.Errorf("listen on metrics address %s: %w", d.metricsAddr, err)
		}
		mux := http.NewServeMux()
		mux.Handle("/metrics", d.MetricsHandler())
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		srv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				d.logf("metrics server error: %v", err)
			}
		}()
		if d.onMetricsListen != nil {
			d.onMetricsListen(ln.Addr().String())
		}
		d.auditLog.Log(AuditEvent{
			Level:   "INFO",
			Command: "daemon",
			Stage:   "metrics",
			Status:  "listening",
			Target:  ln.Addr().String(),
			Detail:  "prometheus /metrics server listening",
		})
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
			_ = ln.Close()
			srvWG.Wait()
		}()
	}

	d.auditLog.Log(AuditEvent{
		Level:   "INFO",
		Command: "daemon",
		Status:  "started",
		Detail:  fmt.Sprintf("interval=%s jitter=%s certs=%d", d.interval, d.jitter, len(d.mgr.Config().Certificates)),
	})

	// Initial pass immediately on startup
	if _, err := d.RunOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
		d.logf("initial ACME cycle failed: %v", err)
	}

	for {
		wait := d.interval + cryptoRandDuration(d.jitter)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			d.auditLog.Log(AuditEvent{
				Level:   "INFO",
				Command: "daemon",
				Status:  "stopped",
				Detail:  "graceful shutdown",
			})
			return nil
		case <-timer.C:
			if _, err := d.RunOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
				d.logf("scheduled ACME cycle failed: %v", err)
			}
		}
	}
}

// RunOnce executes one renewal pass across all managed certificates and refreshes Prometheus metrics.
func (d *Daemon) RunOnce(ctx context.Context) ([]PipelineResult, error) {
	cycleStart := time.Now()
	results, err := d.mgr.Run(ctx, RunOptions{})
	if err != nil {
		d.mu.Lock()
		d.errorsTotal["_manager"]++
		d.lastRunTime = time.Now().UTC()
		d.mu.Unlock()
		d.auditLog.Log(AuditEvent{
			Level:      "ERROR",
			Command:    "daemon",
			Stage:      "cycle",
			Status:     "failed",
			DurationMs: time.Since(cycleStart).Milliseconds(),
			Error:      err.Error(),
		})
		return nil, err
	}

	var (
		issuedCount     int
		renewedCount    int
		skippedCount    int
		rolledBackCount int
		failedCount     int
	)
	now := d.now()
	d.mu.Lock()
	d.lastRunTime = now.UTC()
	for _, r := range results {
		if r.NotAfter != nil {
			d.certNotAfter[r.Name] = r.NotAfter.UTC()
		}
		if r.LiveTarget != "" {
			if r.LiveSerialMatch && r.LiveVerified {
				d.liveMatch[r.Name] = 1
			} else {
				d.liveMatch[r.Name] = 0
			}
		}
		switch r.Action {
		case "issued":
			issuedCount++
			d.renewalsTotal[renewalCounterKey{Cert: r.Name, Action: r.Action}]++
		case "renewed":
			renewedCount++
			d.renewalsTotal[renewalCounterKey{Cert: r.Name, Action: r.Action}]++
		case "rolled_back":
			rolledBackCount++
			d.renewalsTotal[renewalCounterKey{Cert: r.Name, Action: r.Action}]++
		case "skipped", "dry_run":
			skippedCount++
		default:
			failedCount++
		}
		if r.Action == "failed" || r.Action == "rolled_back" || r.Error != "" {
			d.errorsTotal[r.Name]++
		}
	}
	d.mu.Unlock()

	cycleLevel := "INFO"
	cycleStatus := "ok"
	if failedCount > 0 || rolledBackCount > 0 {
		cycleLevel = "ERROR"
		cycleStatus = "failed"
	}
	d.auditLog.Log(AuditEvent{
		Level:      cycleLevel,
		Command:    "daemon",
		Stage:      "cycle",
		Status:     cycleStatus,
		DurationMs: time.Since(cycleStart).Milliseconds(),
		Detail: fmt.Sprintf(
			"total=%d issued=%d renewed=%d skipped=%d rolled_back=%d failed=%d",
			len(results), issuedCount, renewedCount, skippedCount, rolledBackCount, failedCount,
		),
	})

	// Refresh live drift gauge for skipped certs that have verify_target configured
	if statuses, stErr := CheckStatus(ctx, d.mgr.Config(), true); stErr == nil {
		d.mu.Lock()
		for _, st := range statuses {
			if st.NotAfter != nil {
				d.certNotAfter[st.Name] = st.NotAfter.UTC()
			}
			if st.LiveChecked {
				if st.LiveSerialMatch && st.LiveError == "" {
					d.liveMatch[st.Name] = 1
				} else {
					d.liveMatch[st.Name] = 0
				}
			}
		}
		d.mu.Unlock()
	}

	return results, nil
}

// MetricsHandler returns an http.Handler serving Prometheus text exposition metrics.
func (d *Daemon) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		d.mu.RLock()
		notAfterCopy := make(map[string]time.Time, len(d.certNotAfter))
		for k, v := range d.certNotAfter {
			notAfterCopy[k] = v
		}
		liveCopy := make(map[string]float64, len(d.liveMatch))
		for k, v := range d.liveMatch {
			liveCopy[k] = v
		}
		renewalsCopy := make(map[renewalCounterKey]uint64, len(d.renewalsTotal))
		for k, v := range d.renewalsTotal {
			renewalsCopy[k] = v
		}
		errorsCopy := make(map[string]uint64, len(d.errorsTotal))
		for k, v := range d.errorsTotal {
			errorsCopy[k] = v
		}
		d.mu.RUnlock()

		scrapeNow := d.now()
		expiryCopy := make(map[string]float64, len(notAfterCopy))
		for name, na := range notAfterCopy {
			expiryCopy[name] = na.Sub(scrapeNow).Seconds()
		}

		var b strings.Builder

		b.WriteString("# HELP peep_acme_cert_expiry_seconds Seconds remaining until certificate NotAfter timestamp.\n")
		b.WriteString("# TYPE peep_acme_cert_expiry_seconds gauge\n")
		for _, name := range sortedKeysFloat(expiryCopy) {
			fmt.Fprintf(&b, "peep_acme_cert_expiry_seconds{cert=%q} %.0f\n", name, expiryCopy[name])
		}

		b.WriteString("# HELP peep_acme_live_match Whether the live TLS endpoint certificate serial matches disk (1=match, 0=mismatch).\n")
		b.WriteString("# TYPE peep_acme_live_match gauge\n")
		for _, name := range sortedKeysFloat(liveCopy) {
			fmt.Fprintf(&b, "peep_acme_live_match{cert=%q} %.0f\n", name, liveCopy[name])
		}

		b.WriteString("# HELP peep_acme_renewals_total Total certificate issuance, renewal, and rollback actions.\n")
		b.WriteString("# TYPE peep_acme_renewals_total counter\n")
		rKeys := make([]renewalCounterKey, 0, len(renewalsCopy))
		for k := range renewalsCopy {
			rKeys = append(rKeys, k)
		}
		sort.Slice(rKeys, func(i, j int) bool {
			if rKeys[i].Cert != rKeys[j].Cert {
				return rKeys[i].Cert < rKeys[j].Cert
			}
			return rKeys[i].Action < rKeys[j].Action
		})
		for _, k := range rKeys {
			fmt.Fprintf(&b, "peep_acme_renewals_total{cert=%q,action=%q} %d\n", k.Cert, k.Action, renewalsCopy[k])
		}

		b.WriteString("# HELP peep_acme_errors_total Total ACME pipeline errors observed per certificate.\n")
		b.WriteString("# TYPE peep_acme_errors_total counter\n")
		for _, name := range sortedKeysUint(errorsCopy) {
			fmt.Fprintf(&b, "peep_acme_errors_total{cert=%q} %d\n", name, errorsCopy[name])
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(b.String()))
		}
	})
}

func (d *Daemon) now() time.Time {
	if d != nil && d.nowFn != nil {
		return d.nowFn()
	}
	return time.Now()
}

func cryptoRandDuration(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0
	}
	n := binary.BigEndian.Uint64(raw[:])
	return time.Duration(n % uint64(max))
}

func sortedKeysFloat(m map[string]float64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysUint(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
