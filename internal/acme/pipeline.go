package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/probe"
	xacme "golang.org/x/crypto/acme"
)

const maxHookOutputBytes = 8 * 1024

// StageEvent records the outcome and timing of one stage in the 7-stage rotation pipeline.
type StageEvent struct {
	Stage      int    `json:"stage"`
	Name       string `json:"name"`
	Status     string `json:"status"` // "ok", "skipped", "failed", "rolled_back"
	Detail     string `json:"detail,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// PipelineResult is the structured, secret-free outcome of processing a single ManagedCert.
type PipelineResult struct {
	Name            string       `json:"name"`
	Domains         []string     `json:"domains"`
	Action          string       `json:"action"` // "issued", "renewed", "skipped", "rolled_back", "failed", "dry_run"
	Reason          string       `json:"reason,omitempty"`
	OldSerial       string       `json:"old_serial,omitempty"`
	NewSerial       string       `json:"new_serial,omitempty"`
	NotAfter        *time.Time   `json:"not_after,omitempty"`
	DaysRemaining   int          `json:"days_remaining"`
	PreAuditPassed  bool         `json:"pre_audit_passed"`
	HookExecuted    bool         `json:"hook_executed"`
	HookOutput      string       `json:"hook_output,omitempty"`
	LiveVerified    bool         `json:"live_verified"`
	LiveSerialMatch bool         `json:"live_serial_match"`
	LiveTarget      string       `json:"live_target,omitempty"`
	RolledBack      bool         `json:"rolled_back"`
	ARIWindow       *ARIWindow   `json:"ari_window,omitempty"`
	Error           string       `json:"error,omitempty"`
	Stages          []StageEvent `json:"stages"`
}

// CertStatus captures current on-disk, ARI, and optional live wire status for `peep acme status`.
type CertStatus struct {
	Name            string     `json:"name"`
	Domains         []string   `json:"domains"`
	Challenge       string     `json:"challenge"`
	Present         bool       `json:"present"`
	DiskSerial      string     `json:"disk_serial,omitempty"`
	NotBefore       *time.Time `json:"not_before,omitempty"`
	NotAfter        *time.Time `json:"not_after,omitempty"`
	DaysRemaining   int        `json:"days_remaining"`
	NeedsRenewal    bool       `json:"needs_renewal"`
	RenewalReason   string     `json:"renewal_reason,omitempty"`
	ARIWindow       *ARIWindow `json:"ari_window,omitempty"`
	ARIError        string     `json:"ari_error,omitempty"`
	LiveChecked     bool       `json:"live_checked"`
	LiveTarget      string     `json:"live_target,omitempty"`
	LiveSerial      string     `json:"live_serial,omitempty"`
	LiveSerialMatch bool       `json:"live_serial_match"`
	LiveError       string     `json:"live_error,omitempty"`
}

// PreflightCheckResult records one check performed by TestConfig (`peep acme test`).
type PreflightCheckResult struct {
	Component string `json:"component"`
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	Detail    string `json:"detail,omitempty"`
	Error     string `json:"error,omitempty"`
}

// PreflightTestReport summarizes dry-run connectivity and configuration checks.
type PreflightTestReport struct {
	OK        bool                   `json:"ok"`
	Directory *DirectoryInfo         `json:"directory,omitempty"`
	Checks    []PreflightCheckResult `json:"checks"`
}

// ManagerOptions configures the ACME lifecycle Manager.
type ManagerOptions struct {
	Config               *Config
	SecretResolver       SecretResolver
	DNSProviderFactory   DNSProviderFactory
	DNSPropagationFunc   DNSPropagationFunc
	ChallengeFQDNFunc    ChallengeFQDNFunc
	HTTP01ListenCallback func(addr string)
	ALPN01ListenCallback func(addr string)
	AuditLog             *AuditLogger
	Command              string
	Now                  func() time.Time
}

// RunOptions controls execution of Manager.Run and Manager.ProcessCert.
type RunOptions struct {
	CertNames []string // Optional subset filter; empty processes all configured certs
	Force     bool     // Bypass renewal window check (pre-audit and live verify still run)
	DryRun    bool     // Evaluate Stage 1 only without contacting CA order endpoint or mutating disk
	NoARI     bool     // Skip RFC 9773 ARI early-renewal evaluation
}

// Manager orchestrates the 7-stage closed-loop ACME certificate lifecycle.
type Manager struct {
	cfg      *Config
	store    *Store
	resolver SecretResolver
	opts     ManagerOptions
	nowFn    func() time.Time
}

// NewManager creates a validated ACME Manager backed by cfg.StateDir.
func NewManager(opts ManagerOptions) (*Manager, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("ACME Manager requires a non-nil Config")
	}
	cfg := *opts.Config
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid ACME config: %w", err)
	}
	store, err := NewStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Manager{
		cfg:      &cfg,
		store:    store,
		resolver: EnsureResolver(opts.SecretResolver),
		opts:     opts,
		nowFn:    nowFn,
	}, nil
}

// Config returns the active configuration.
func (m *Manager) Config() *Config { return m.cfg }

// Store returns the backing filesystem store.
func (m *Manager) Store() *Store { return m.store }

// AuditLog returns the configured ACME audit logger (may be nil).
func (m *Manager) AuditLog() *AuditLogger { return m.opts.AuditLog }

func (m *Manager) effectiveCommand(fallback string) string {
	if c := strings.TrimSpace(m.opts.Command); c != "" {
		return c
	}
	return fallback
}

func (m *Manager) logPipelineResult(fallbackCmd string, res PipelineResult) {
	if m.opts.AuditLog != nil {
		m.opts.AuditLog.LogPipelineResult(m.effectiveCommand(fallbackCmd), res)
	}
}

// Run executes the 7-stage pipeline for all configured certificates (or opts.CertNames).
// Acquires the exclusive state lock unless opts.DryRun is true.
func (m *Manager) Run(ctx context.Context, opts RunOptions) ([]PipelineResult, error) {
	selected, err := m.selectCerts(opts.CertNames)
	if err != nil {
		return nil, err
	}

	if !opts.DryRun {
		lock, err := m.store.Lock(15 * time.Second)
		if err != nil {
			return nil, fmt.Errorf("acquire ACME state lock: %w", err)
		}
		defer func() { _ = lock.Release() }()
	}

	results := make([]PipelineResult, 0, len(selected))
	for _, cert := range selected {
		if err := ctx.Err(); err != nil {
			r := PipelineResult{
				Name:    cert.Name,
				Domains: append([]string(nil), cert.Domains...),
				Action:  "failed",
				Error:   err.Error(),
			}
			m.logPipelineResult("acme", r)
			results = append(results, r)
			continue
		}
		results = append(results, m.ProcessCert(ctx, cert, opts))
	}
	return results, nil
}

func (m *Manager) selectCerts(names []string) ([]ManagedCert, error) {
	if len(names) == 0 {
		return append([]ManagedCert(nil), m.cfg.Certificates...), nil
	}
	byName := make(map[string]ManagedCert, len(m.cfg.Certificates))
	for _, c := range m.cfg.Certificates {
		byName[c.Name] = c
	}
	var out []ManagedCert
	for _, n := range names {
		c, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("certificate %q not found in ACME configuration", n)
		}
		out = append(out, c)
	}
	return out, nil
}

// ProcessCert executes all 7 closed-loop stages for a single ManagedCert:
//  1. Pre-flight (local cert audit, SAN drift, RFC 9773 ARI, renewal window)
//  2. Acquire (ACME registration/EAB, challenge solve, CSR finalization, preferred chain)
//  3. Offline Pre-Audit (staged chain, private key match, SAN coverage, trust store)
//  4. Atomic Swap + Archive Backup + Deploy (PEM, combined PEM, PKCS#12)
//  5. Reload Hook (timeout-bounded command with PEEP_* env vars)
//  6. Live Wire Verification (probe + AnalyzeChain confirming exact NewSerial on wire)
//  7. Commit + Prune + Webhook (or Automatic Rollback + Hook Re-run on Stage 5/6 failure)
func (m *Manager) ProcessCert(ctx context.Context, cert ManagedCert, opts RunOptions) (res PipelineResult) {
	defer func() {
		m.logPipelineResult("acme", res)
	}()

	res = PipelineResult{
		Name:    cert.Name,
		Domains: append([]string(nil), cert.Domains...),
		Action:  "failed",
	}

	now := m.nowFn()
	dirURL, err := ResolveDirectoryURL(m.cfg.CA.Preset, m.cfg.CA.Directory)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	// --- STAGE 1: Pre-flight ---
	s1Start := time.Now()
	existingCerts, loadErr := m.store.LoadLiveCert(cert.Name)
	var (
		isFirstIssue      bool
		needsRenew        bool
		resumeUncommitted bool
		resumedKeyPEM     []byte
		resumedCertURL    string
		reason            string
		ariResp           *ARIResponse
	)
	defer func() {
		zeroSecretBytes(resumedKeyPEM)
	}()

	if loadErr != nil {
		// Corrupted/unreadable existing cert -> re-issue cleanly
		isFirstIssue = true
		needsRenew = true
		reason = fmt.Sprintf("existing certificate unreadable (%v); issuing replacement", loadErr)
	} else if len(existingCerts) == 0 {
		isFirstIssue = true
		needsRenew = true
		reason = "no existing certificate found"
	} else {
		leaf := analyzer.FindLeafCert(existingCerts)
		res.OldSerial = formatCertSerial(leaf)
		na := leaf.NotAfter.UTC()
		res.NotAfter = &na
		res.DaysRemaining = computeDaysRemaining(leaf.NotAfter, now)

		// Best-effort RFC 9773 ARI check (non-fatal if CA does not support ARI or unreachable)
		if !opts.NoARI {
			if httpClient, hcErr := BuildHTTPClient(m.cfg.CA.CABundle, 15*time.Second); hcErr == nil {
				ariCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				ari, ariErr := fetchRenewalInfo(ariCtx, httpClient, dirURL, leaf, m.cfg.CA.AllowInsecureACME)
				cancel()
				httpClient.CloseIdleConnections()
				if ariErr == nil && ari != nil {
					ariResp = ari
					winCopy := ari.SuggestedWindow
					res.ARIWindow = &winCopy
				}
			}
		}

		needsRenew, reason = ShouldRenew(leaf, m.cfg.EffectiveRenewBefore(cert), ariResp, now)
		if opts.NoARI && !needsRenew {
			reason += " (ARI disabled)"
		}

		if missing := missingRequestedDomains(leaf, cert.Domains); len(missing) > 0 {
			needsRenew = true
			reason = fmt.Sprintf("SAN drift: existing certificate missing domain(s): %s", strings.Join(missing, ", "))
		}

		certState, stateErr := m.store.LoadCertState(cert.Name)
		if stateErr == nil && (certState == nil || certState.LastRenewed == nil) {
			if certState != nil {
				resumedCertURL = certState.CertURL
			}
			if !needsRenew && !opts.Force {
				if liveSigner, liveKeyBytes, keyErr := m.store.LoadLiveKey(cert.Name); keyErr == nil {
					if liveKeyMatchesConfig(liveSigner, leaf, m.cfg.EffectiveKeyAlg(cert)) {
						resumeUncommitted = true
						isFirstIssue = true
						resumedKeyPEM = liveKeyBytes
						res.OldSerial = ""
						reason = fmt.Sprintf("resuming uncommitted deployment for issued serial %s", formatCertSerial(leaf))
					} else {
						zeroSecretBytes(liveKeyBytes)
						isFirstIssue = true
						needsRenew = true
						reason = fmt.Sprintf("key algorithm drift on uncommitted certificate (configured %s); issuing replacement", m.cfg.EffectiveKeyAlg(cert))
					}
				}
			} else {
				isFirstIssue = true
				res.OldSerial = ""
			}
		}
	}

	if opts.Force {
		needsRenew = true
		reason = "forced renewal requested"
	}

	res.Reason = reason
	res.Stages = append(res.Stages, StageEvent{
		Stage:      1,
		Name:       "preflight",
		Status:     "ok",
		Detail:     reason,
		DurationMs: time.Since(s1Start).Milliseconds(),
	})

	if !needsRenew && !resumeUncommitted {
		res.Action = "skipped"
		return res
	}
	if opts.DryRun {
		res.Action = "dry_run"
		return res
	}

	// --- STAGE 2: Acquire ---
	var (
		keyPEM       []byte
		leafPEM      []byte
		chainPEM     []byte
		fullchainPEM []byte
		issuedLeaf   *x509.Certificate
		na           time.Time
		certURL      string
	)
	if resumeUncommitted {
		keyPEM = resumedKeyPEM
		resumedKeyPEM = nil
		defer zeroSecretBytes(keyPEM)

		leafPEM, chainPEM, fullchainPEM = EncodeCertChainPEM(existingCerts)
		issuedLeaf = analyzer.FindLeafCert(existingCerts)
		certURL = resumedCertURL
		res.NewSerial = formatCertSerial(issuedLeaf)
		na = issuedLeaf.NotAfter.UTC()
		res.NotAfter = &na
		res.DaysRemaining = computeDaysRemaining(issuedLeaf.NotAfter, m.nowFn())

		res.Stages = append(res.Stages, StageEvent{
			Stage:      2,
			Name:       "acquire",
			Status:     "skipped",
			Detail:     fmt.Sprintf("reusing uncommitted live certificate serial %s", res.NewSerial),
			DurationMs: 0,
		})
	} else {
		s2Start := time.Now()
		client, acctErr := m.ensureClientAndAccount(ctx, dirURL)
		if acctErr != nil {
			res.Error = acctErr.Error()
			res.Stages = append(res.Stages, StageEvent{
				Stage:      2,
				Name:       "acquire",
				Status:     "failed",
				Detail:     acctErr.Error(),
				DurationMs: time.Since(s2Start).Milliseconds(),
			})
			m.dispatchWebhook(ctx, res)
			return res
		}
		defer client.HTTPClient().CloseIdleConnections()

		var leafKey crypto.Signer
		if cert.ReuseKey {
			if existingKey, existingPEM, rkErr := m.store.LoadLiveKey(cert.Name); rkErr == nil {
				leafKey = existingKey
				keyPEM = existingPEM
			}
		}
		if leafKey == nil {
			var keyErr error
			leafKey, keyPEM, keyErr = GeneratePrivateKey(m.cfg.EffectiveKeyAlg(cert))
			if keyErr != nil {
				res.Error = keyErr.Error()
				res.Stages = append(res.Stages, StageEvent{
					Stage:      2,
					Name:       "acquire",
					Status:     "failed",
					Detail:     keyErr.Error(),
					DurationMs: time.Since(s2Start).Milliseconds(),
				})
				m.dispatchWebhook(ctx, res)
				return res
			}
		}
		defer zeroSecretBytes(keyPEM)

		csrDER, csrErr := CreateCSR(leafKey, cert.Domains)
		if csrErr != nil {
			res.Error = csrErr.Error()
			res.Stages = append(res.Stages, StageEvent{
				Stage:      2,
				Name:       "acquire",
				Status:     "failed",
				Detail:     csrErr.Error(),
				DurationMs: time.Since(s2Start).Milliseconds(),
			})
			m.dispatchWebhook(ctx, res)
			return res
		}

		solver, solverErr := m.buildSolver(cert)
		if solverErr != nil {
			res.Error = solverErr.Error()
			res.Stages = append(res.Stages, StageEvent{
				Stage:      2,
				Name:       "acquire",
				Status:     "failed",
				Detail:     solverErr.Error(),
				DurationMs: time.Since(s2Start).Milliseconds(),
			})
			m.dispatchWebhook(ctx, res)
			return res
		}
		if dnsSolver, ok := solver.(*DNS01Solver); ok {
			if closer, ok := dnsSolver.Challenger.(interface{ Close() }); ok {
				defer closer.Close()
			}
		}

		bundle, issueErr := client.OrderAndIssue(ctx, IssueRequest{
			Domains:        cert.Domains,
			CSR:            csrDER,
			Solver:         solver,
			PreferredChain: m.cfg.EffectivePreferredChain(cert),
		})
		if issueErr != nil {
			res.Error = issueErr.Error()
			res.Stages = append(res.Stages, StageEvent{
				Stage:      2,
				Name:       "acquire",
				Status:     "failed",
				Detail:     issueErr.Error(),
				DurationMs: time.Since(s2Start).Milliseconds(),
			})
			m.dispatchWebhook(ctx, res)
			return res
		}

		leafPEM, chainPEM, fullchainPEM = EncodeCertChainPEM(bundle.Certs)
		issuedLeaf = bundle.Certs[0]
		certURL = bundle.CertURL
		res.NewSerial = formatCertSerial(issuedLeaf)
		na = issuedLeaf.NotAfter.UTC()
		res.NotAfter = &na
		res.DaysRemaining = computeDaysRemaining(issuedLeaf.NotAfter, m.nowFn())

		res.Stages = append(res.Stages, StageEvent{
			Stage:      2,
			Name:       "acquire",
			Status:     "ok",
			Detail:     fmt.Sprintf("issued serial %s (chain length %d)", res.NewSerial, len(bundle.Certs)),
			DurationMs: time.Since(s2Start).Milliseconds(),
		})
	}

	// --- STAGE 3: Offline Pre-Audit (strictly before touching live files) ---
	s3Start := time.Now()
	if auditErr := m.runOfflinePreAudit(cert, keyPEM, fullchainPEM); auditErr != nil {
		res.PreAuditPassed = false
		res.Error = fmt.Sprintf("offline pre-audit failed (aborted before swap): %v", auditErr)
		res.Stages = append(res.Stages, StageEvent{
			Stage:      3,
			Name:       "pre_audit",
			Status:     "failed",
			Detail:     auditErr.Error(),
			DurationMs: time.Since(s3Start).Milliseconds(),
		})
		m.dispatchWebhook(ctx, res)
		return res
	}
	res.PreAuditPassed = true
	res.Stages = append(res.Stages, StageEvent{
		Stage:      3,
		Name:       "pre_audit",
		Status:     "ok",
		Detail:     "staged chain order, trust, SAN coverage, and private key match verified",
		DurationMs: time.Since(s3Start).Milliseconds(),
	})

	rollbackEnabled := m.cfg.EffectiveRollbackOnFail(cert)

	// Capture existing active generation explicitly BEFORE StageAndSwap so any
	// Stage 4/5/6 failure rolls back specifically to prevGen.
	var (
		priorActiveGen   string
		priorArchiveGens []string
	)
	if priorSt, priorErr := m.store.LoadCertState(cert.Name); priorErr == nil && priorSt != nil && priorSt.LastRenewed != nil {
		priorActiveGen = priorSt.ActiveGeneration
	} else if isFirstIssue && !resumeUncommitted {
		priorArchiveGens, _ = m.store.ListGenerations(cert.Name)
	}

	// --- STAGE 4: Atomic Swap + Archive Backup + Deploy ---
	s4Start := time.Now()
	newGen, prevGen, swapErr := m.store.StageAndSwap(
		ctx,
		cert.Name,
		keyPEM, leafPEM, chainPEM, fullchainPEM,
		cert.Deploy,
		m.resolver,
	)
	if isFirstIssue {
		prevGen = ""
	} else if prevGen == "" {
		prevGen = priorActiveGen
	}
	if swapErr != nil {
		res.Stages = append(res.Stages, StageEvent{
			Stage:      4,
			Name:       "swap_deploy",
			Status:     "failed",
			Detail:     swapErr.Error(),
			DurationMs: time.Since(s4Start).Milliseconds(),
		})
		res.Error = swapErr.Error()
		// Only roll back if StageAndSwap actually mutated live/ or deploy targets (newGen != "").
		if rollbackEnabled && newGen != "" && prevGen != "" {
			m.performRollback(ctx, cert, &res, prevGen, newGen, "stage 4 swap/deploy failure")
		}
		m.dispatchWebhook(ctx, res)
		return res
	}
	res.Stages = append(res.Stages, StageEvent{
		Stage:      4,
		Name:       "swap_deploy",
		Status:     "ok",
		Detail:     fmt.Sprintf("activated generation %s", newGen),
		DurationMs: time.Since(s4Start).Milliseconds(),
	})

	desiredAction := "renewed"
	if isFirstIssue {
		desiredAction = "issued"
	}

	// --- STAGE 5: Reload Hook ---
	s5Start := time.Now()
	if hookCmd := strings.TrimSpace(cert.PostHook); hookCmd != "" {
		hookOut, hookErr := m.runPostHook(ctx, cert, hookCmd, res.NewSerial, desiredAction)
		res.HookExecuted = true
		res.HookOutput = hookOut
		if hookErr != nil {
			res.Stages = append(res.Stages, StageEvent{
				Stage:      5,
				Name:       "reload_hook",
				Status:     "failed",
				Detail:     hookErr.Error(),
				DurationMs: time.Since(s5Start).Milliseconds(),
			})
			res.Error = fmt.Sprintf("reload hook failed: %v", hookErr)
			if rollbackEnabled && prevGen != "" {
				m.performRollback(ctx, cert, &res, prevGen, newGen, "reload hook failure")
			}
			m.dispatchWebhook(ctx, res)
			return res
		}
		res.Stages = append(res.Stages, StageEvent{
			Stage:      5,
			Name:       "reload_hook",
			Status:     "ok",
			Detail:     "reload hook succeeded",
			DurationMs: time.Since(s5Start).Milliseconds(),
		})
	} else {
		res.Stages = append(res.Stages, StageEvent{
			Stage:      5,
			Name:       "reload_hook",
			Status:     "skipped",
			Detail:     "no post_hook configured",
			DurationMs: time.Since(s5Start).Milliseconds(),
		})
	}

	// --- STAGE 6: Live Wire Verification ---
	s6Start := time.Now()
	if target := strings.TrimSpace(cert.VerifyTarget); target != "" {
		liveTarget, serialMatched, verifyErr := m.runLiveVerification(ctx, cert, issuedLeaf)
		res.LiveTarget = liveTarget
		res.LiveSerialMatch = serialMatched
		if verifyErr != nil {
			res.LiveVerified = false
			res.Stages = append(res.Stages, StageEvent{
				Stage:      6,
				Name:       "live_verify",
				Status:     "failed",
				Detail:     verifyErr.Error(),
				DurationMs: time.Since(s6Start).Milliseconds(),
			})
			res.Error = fmt.Sprintf("live wire verification failed for %s: %v", liveTarget, verifyErr)
			if rollbackEnabled && prevGen != "" {
				m.performRollback(ctx, cert, &res, prevGen, newGen, "live verification failure")
			}
			m.dispatchWebhook(ctx, res)
			return res
		}
		res.LiveVerified = true
		res.Stages = append(res.Stages, StageEvent{
			Stage:      6,
			Name:       "live_verify",
			Status:     "ok",
			Detail:     fmt.Sprintf("confirmed live endpoint %s serving exact serial %s", liveTarget, res.NewSerial),
			DurationMs: time.Since(s6Start).Milliseconds(),
		})
	} else {
		res.Stages = append(res.Stages, StageEvent{
			Stage:      6,
			Name:       "live_verify",
			Status:     "skipped",
			Detail:     "no verify_target configured",
			DurationMs: time.Since(s6Start).Milliseconds(),
		})
	}

	// --- STAGE 7: Commit + Prune + Webhook ---
	s7Start := time.Now()
	st, stErr := m.store.LoadCertState(cert.Name)
	if stErr != nil || st == nil {
		st = &CertState{Name: cert.Name}
	}
	nb := issuedLeaf.NotBefore.UTC()
	renewedAt := m.nowFn().UTC()
	st.Domains = append([]string(nil), cert.Domains...)
	st.Serial = res.NewSerial
	st.NotBefore = &nb
	st.NotAfter = &na
	st.CertURL = certURL
	st.LastRenewed = &renewedAt
	st.ActiveGeneration = newGen
	if prevGen != "" {
		st.PreviousGeneration = prevGen
	} else if isFirstIssue {
		st.PreviousGeneration = ""
	}
	st.ARIWindow = nil
	st.LastARICheck = nil
	if saveErr := m.store.SaveCertState(cert.Name, st); saveErr != nil {
		res.Action = "failed"
		res.Error = fmt.Sprintf("commit certificate state failed: %v", saveErr)
		res.Stages = append(res.Stages, StageEvent{
			Stage:      7,
			Name:       "commit",
			Status:     "failed",
			Detail:     saveErr.Error(),
			DurationMs: time.Since(s7Start).Milliseconds(),
		})
		m.dispatchWebhook(ctx, res)
		return res
	}
	for _, oldUncommitted := range priorArchiveGens {
		if oldUncommitted != "" && oldUncommitted != newGen {
			_ = m.store.RemoveGeneration(cert.Name, oldUncommitted)
		}
	}
	commitDetail := fmt.Sprintf("committed %s and pruned backups (keep=%d)", desiredAction, m.cfg.EffectiveKeepBackups())
	if pruneErr := m.store.PruneBackups(cert.Name, m.cfg.EffectiveKeepBackups()); pruneErr != nil {
		commitDetail = fmt.Sprintf("committed %s (backup prune warning: %v)", desiredAction, pruneErr)
	}

	res.Action = desiredAction
	res.Stages = append(res.Stages, StageEvent{
		Stage:      7,
		Name:       "commit",
		Status:     "ok",
		Detail:     commitDetail,
		DurationMs: time.Since(s7Start).Milliseconds(),
	})

	m.dispatchWebhook(ctx, res)
	return res
}

func (m *Manager) performRollback(ctx context.Context, cert ManagedCert, res *PipelineResult, targetGen, failedGen, cause string) {
	rbStart := time.Now()
	var (
		restoredGen string
		rbErr       error
	)
	if strings.TrimSpace(targetGen) != "" {
		restoredGen, rbErr = m.store.RollbackTo(ctx, cert.Name, targetGen, cert.Deploy, m.resolver)
	} else {
		restoredGen, rbErr = m.store.Rollback(ctx, cert.Name, cert.Deploy, m.resolver)
	}
	if rbErr != nil {
		res.RolledBack = false
		res.Action = "failed"
		res.Error = fmt.Sprintf("%s; automatic rollback also failed: %v", res.Error, rbErr)
		res.Stages = append(res.Stages, StageEvent{
			Stage:      7,
			Name:       "rollback",
			Status:     "failed",
			Detail:     rbErr.Error(),
			DurationMs: time.Since(rbStart).Milliseconds(),
		})
		return
	}

	if failedGen != "" && failedGen != restoredGen {
		_ = m.store.RemoveGeneration(cert.Name, failedGen)
	}

	// Refresh NotAfter and DaysRemaining from the restored certificate so callers and
	// Prometheus/audit logs reflect the active certificate rather than the rejected one.
	if restoredCerts, loadErr := m.store.LoadLiveCert(cert.Name); loadErr == nil && len(restoredCerts) > 0 {
		restoredLeaf := analyzer.FindLeafCert(restoredCerts)
		na := restoredLeaf.NotAfter.UTC()
		res.NotAfter = &na
		res.DaysRemaining = computeDaysRemaining(restoredLeaf.NotAfter, m.nowFn())
	}

	detail := fmt.Sprintf("rolled back to generation %s after %s", restoredGen, cause)
	if hookCmd := strings.TrimSpace(cert.PostHook); hookCmd != "" {
		if _, hookErr := m.runPostHook(ctx, cert, hookCmd, res.OldSerial, "rollback"); hookErr != nil {
			detail += fmt.Sprintf(" (post-rollback hook warning: %v)", hookErr)
		} else {
			detail += " and re-ran reload hook"
		}
	}

	res.RolledBack = true
	res.Action = "rolled_back"
	res.Stages = append(res.Stages, StageEvent{
		Stage:      7,
		Name:       "rollback",
		Status:     "rolled_back",
		Detail:     detail,
		DurationMs: time.Since(rbStart).Milliseconds(),
	})
}

func (m *Manager) ensureClientAndAccount(ctx context.Context, dirURL string) (*Client, error) {
	acctKey, _, err := m.store.LoadOrCreateAccountKey(dirURL)
	if err != nil {
		return nil, err
	}
	client, err := NewClient(m.cfg.CA, acctKey)
	if err != nil {
		return nil, err
	}
	existingURI := ""
	var existingCreatedAt time.Time
	if rec, loadErr := m.store.LoadAccountRecord(dirURL); loadErr == nil && rec != nil {
		existingURI = rec.URI
		existingCreatedAt = rec.CreatedAt
	}
	rec, err := client.Register(ctx, m.cfg.CA, m.resolver, existingURI)
	if err != nil {
		client.HTTPClient().CloseIdleConnections()
		return nil, err
	}
	if existingURI != "" && rec.URI == existingURI && !existingCreatedAt.IsZero() {
		rec.CreatedAt = existingCreatedAt
	}
	if err := m.store.SaveAccountRecord(dirURL, rec); err != nil {
		client.HTTPClient().CloseIdleConnections()
		return nil, fmt.Errorf("persist ACME account record: %w", err)
	}
	return client, nil
}

func (m *Manager) buildSolver(cert ManagedCert) (ChallengeSolver, error) {
	ch := strings.ToLower(strings.TrimSpace(cert.Challenge))
	if ch == "" {
		ch = "http-01"
	}
	switch ch {
	case "http-01":
		return &HTTP01StandaloneSolver{
			Addr:     cert.HTTPAddr,
			OnListen: m.opts.HTTP01ListenCallback,
		}, nil
	case "webroot":
		return &HTTP01WebrootSolver{
			Webroot: cert.Webroot,
		}, nil
	case "tls-alpn-01":
		return &TLSALPN01Solver{
			Addr:     cert.ALPNAddr,
			OnListen: m.opts.ALPN01ListenCallback,
		}, nil
	case "dns-01":
		if m.opts.DNSProviderFactory == nil {
			return nil, fmt.Errorf("dns-01 challenge requires a DNSProviderFactory to be wired into Manager")
		}
		effDNS := m.cfg.EffectiveDNS(cert)
		challenger, err := m.opts.DNSProviderFactory(effDNS, m.resolver)
		if err != nil {
			return nil, fmt.Errorf("initialize DNS provider %q: %w", effDNS.Provider, err)
		}
		return &DNS01Solver{
			Challenger:      challenger,
			Config:          effDNS,
			FQDNFunc:        m.opts.ChallengeFQDNFunc,
			PropagationFunc: m.opts.DNSPropagationFunc,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported challenge type %q", cert.Challenge)
	}
}

func (m *Manager) runOfflinePreAudit(cert ManagedCert, keyPEM, fullchainPEM []byte) error {
	paths, err := m.store.CertPaths(cert.Name)
	if err != nil {
		return err
	}
	if err := ensureRestrictedDir(paths.BaseDir, 0700); err != nil {
		return fmt.Errorf("prepare staging base dir: %w", err)
	}
	stageDir, err := os.MkdirTemp(paths.BaseDir, ".stage-*")
	if err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)
	if err := restrictPathPermissions(stageDir, 0700, true); err != nil {
		return fmt.Errorf("restrict staging dir: %w", err)
	}

	stagedFullchain := filepath.Join(stageDir, "fullchain.pem")
	stagedKey := filepath.Join(stageDir, "privkey.pem")
	if err := atomicWriteFile(stagedFullchain, fullchainPEM, 0644); err != nil {
		return fmt.Errorf("write staged fullchain: %w", err)
	}
	if err := atomicWriteFile(stagedKey, keyPEM, 0600); err != nil {
		return fmt.Errorf("write staged private key: %w", err)
	}

	certs, _, err := analyzer.LoadLocalCertificates(stagedFullchain)
	if err != nil {
		return fmt.Errorf("load staged certificate chain: %w", err)
	}
	if len(certs) == 0 {
		return fmt.Errorf("staged certificate chain is empty")
	}
	leaf := certs[0]

	// 1. Verify private key cryptographically matches staged leaf public key
	keyMatch, err := analyzer.CheckPrivateKeyMatch(leaf, stagedKey)
	if err != nil {
		return fmt.Errorf("private key match check: %w", err)
	}
	if !keyMatch.Matched {
		return fmt.Errorf("staged private key does not match issued leaf certificate: %s", keyMatch.Detail)
	}

	// 2. Verify every requested domain is covered by leaf SANs
	if missing := missingRequestedDomains(leaf, cert.Domains); len(missing) > 0 {
		return fmt.Errorf("issued certificate does not cover requested domain(s): %s", strings.Join(missing, ", "))
	}

	// 3. Verify chain order, intermediates, expiry, and trust via analyzer.AnalyzeChain
	now := m.nowFn()
	if !leaf.NotAfter.After(now) {
		return fmt.Errorf("issued certificate is already expired (NotAfter=%s)", leaf.NotAfter.UTC().Format(time.RFC3339))
	}

	verifyCA := m.cfg.EffectiveVerifyCABundle(cert)
	skipTrust := verifyCA == "" && isStagingPreset(m.cfg.CA.Preset)
	verifyHost := verifyHostForDomains(cert.Domains)

	chainAnalysis := analyzer.AnalyzeChain(&tls.ConnectionState{
		PeerCertificates: certs,
	}, verifyHost, skipTrust, verifyCA)

	if !chainAnalysis.ChainOrderCorrect {
		return fmt.Errorf("staged certificate chain is out of order")
	}
	if chainAnalysis.HasWrongIntermediate {
		return fmt.Errorf("staged certificate chain contains a mismatched intermediate CA")
	}
	if chainAnalysis.HasMissingIntermediate || chainAnalysis.LeafOnlyMissingIntermediate {
		return fmt.Errorf("staged certificate chain is missing an issuing intermediate CA")
	}
	if !skipTrust && !chainAnalysis.TrustStoreVerified {
		return fmt.Errorf("staged certificate chain failed trust verification: %s", chainAnalysis.VerificationError)
	}

	return nil
}

func (m *Manager) runPostHook(ctx context.Context, cert ManagedCert, cmdStr, serial, action string) (string, error) {
	paths, err := m.store.CertPaths(cert.Name)
	if err != nil {
		return "", err
	}
	timeout := m.cfg.EffectiveHookTimeout()
	hookCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := buildHookCommand(hookCtx, cmdStr)

	certPath := firstNonEmpty(cert.Deploy.CertPath, paths.Cert)
	chainPath := firstNonEmpty(cert.Deploy.ChainPath, paths.Chain)
	fullchainPath := firstNonEmpty(cert.Deploy.FullchainPath, paths.Fullchain)
	keyPath := firstNonEmpty(cert.Deploy.KeyPath, paths.PrivKey)

	env := append(os.Environ(),
		"PEEP_CERT_NAME="+cert.Name,
		"PEEP_CERT_PATH="+certPath,
		"PEEP_CHAIN_PATH="+chainPath,
		"PEEP_FULLCHAIN_PATH="+fullchainPath,
		"PEEP_KEY_PATH="+keyPath,
		"PEEP_SERIAL="+serial,
		"PEEP_DOMAINS="+strings.Join(cert.Domains, ","),
		"PEEP_ACTION="+action,
	)
	if cert.Deploy.CombinedPath != "" {
		env = append(env, "PEEP_COMBINED_PATH="+cert.Deploy.CombinedPath)
	}
	if cert.Deploy.P12Path != "" {
		env = append(env, "PEEP_P12_PATH="+cert.Deploy.P12Path)
	}
	cmd.Env = env

	var outBuf limitedBuffer
	outBuf.limit = maxHookOutputBytes
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	runErr := cmd.Run()
	output := strings.TrimSpace(outBuf.String())
	if runErr != nil {
		if output != "" {
			return output, fmt.Errorf("hook exited with error (%v): %s", runErr, output)
		}
		return output, fmt.Errorf("hook exited with error: %w", runErr)
	}
	return output, nil
}

func (m *Manager) runLiveVerification(ctx context.Context, cert ManagedCert, expectedLeaf *x509.Certificate) (string, bool, error) {
	host, port := parseTargetHostPort(cert.VerifyTarget)
	targetAddr := net.JoinHostPort(host, port)
	sni := strings.TrimSpace(cert.VerifySNI)
	if sni == "" {
		sni = verifyHostForDomains(cert.Domains)
	}
	if sni == "" {
		sni = host
	}

	verifyCA := m.cfg.EffectiveVerifyCABundle(cert)
	skipTrust := verifyCA == "" && isStagingPreset(m.cfg.CA.Preset)
	verifyHost := sni
	if verifyHost == "" {
		verifyHost = verifyHostForDomains(cert.Domains)
	}

	retries := m.cfg.EffectiveVerifyRetries()
	delay := m.cfg.EffectiveVerifyDelay()
	expectedSerial := formatCertSerial(expectedLeaf)

	var lastErr error
	var lastSerialMatched bool
	for attempt := 1; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			return targetAddr, lastSerialMatched, err
		}

		probeRes, err := probe.Probe(probe.ProbeOptions{
			Host:    host,
			Port:    port,
			SNI:     sni,
			Proto:   strings.TrimSpace(cert.VerifyProto),
			Timeout: 10 * time.Second,
		})
		if err != nil {
			lastSerialMatched = false
			lastErr = err
		} else if probeRes == nil || probeRes.ConnState == nil || len(probeRes.ConnState.PeerCertificates) == 0 {
			lastSerialMatched = false
			lastErr = fmt.Errorf("live endpoint presented no peer certificates")
		} else {
			wireLeaf := analyzer.FindLeafCert(probeRes.ConnState.PeerCertificates)
			wireSerial := formatCertSerial(wireLeaf)
			if wireSerial != expectedSerial || !bytes.Equal(wireLeaf.Raw, expectedLeaf.Raw) {
				lastSerialMatched = false
				lastErr = fmt.Errorf("live endpoint served serial %s (expected newly issued serial %s)", wireSerial, expectedSerial)
			} else {
				lastSerialMatched = true
				chainAnalysis := analyzer.AnalyzeChain(probeRes.ConnState, verifyHost, skipTrust, verifyCA)
				switch {
				case !chainAnalysis.ChainOrderCorrect:
					lastErr = fmt.Errorf("live endpoint presented certificate chain out of wire order")
				case chainAnalysis.HasWrongIntermediate:
					lastErr = fmt.Errorf("live endpoint presented wrong intermediate CA")
				case chainAnalysis.HasMissingIntermediate || chainAnalysis.LeafOnlyMissingIntermediate:
					lastErr = fmt.Errorf("live endpoint omitted required intermediate CA")
				case !skipTrust && !chainAnalysis.TrustStoreVerified:
					lastErr = fmt.Errorf("live endpoint chain failed trust verification: %s", chainAnalysis.VerificationError)
				default:
					return targetAddr, true, nil
				}
			}
		}

		if attempt < retries {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return targetAddr, lastSerialMatched, ctx.Err()
			case <-timer.C:
			}
		}
	}

	return targetAddr, lastSerialMatched, fmt.Errorf("after %d attempt(s): %w", retries, lastErr)
}

func (m *Manager) dispatchWebhook(ctx context.Context, res PipelineResult) {
	urlStr := strings.TrimSpace(m.cfg.Defaults.WebhookURL)
	if urlStr == "" {
		return
	}
	logWebhookWarn := func(errMsg string) {
		if m.opts.AuditLog != nil {
			m.opts.AuditLog.Log(AuditEvent{
				Level:   "WARN",
				Command: m.effectiveCommand("acme"),
				Cert:    res.Name,
				Stage:   "webhook",
				Status:  "failed",
				Target:  urlStr,
				Error:   errMsg,
			})
		}
	}
	if err := ValidateWebhookURL(urlStr, m.cfg.CA.AllowInsecureACME); err != nil {
		logWebhookWarn(err.Error())
		return
	}

	payload, err := json.Marshal(res)
	if err != nil {
		logWebhookWarn(fmt.Sprintf("marshal webhook payload: %v", err))
		return
	}
	whCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(whCtx, http.MethodPost, urlStr, bytes.NewReader(payload))
	if err != nil {
		logWebhookWarn(fmt.Sprintf("build webhook request: %v", err))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", defaultUserAgent)

	for k, v := range m.cfg.Defaults.WebhookHeaders {
		resolved, resErr := m.resolver.Resolve(whCtx, v)
		if resErr != nil {
			logWebhookWarn(fmt.Sprintf("aborted webhook delivery: failed to resolve header %q: %v", k, resErr))
			return
		}
		req.Header.Set(k, resolved)
	}

	httpClient, err := BuildHTTPClient(m.cfg.CA.CABundle, 10*time.Second)
	if err != nil {
		logWebhookWarn(fmt.Sprintf("build webhook HTTP client: %v", err))
		return
	}
	defer httpClient.CloseIdleConnections()
	// Strictly block all redirects on webhooks so resolved webhook_headers never leak.
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		logWebhookWarn(fmt.Sprintf("webhook request failed: %v", err))
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		logWebhookWarn(fmt.Sprintf("webhook returned HTTP %d", resp.StatusCode))
	}
}

// RevokeCert revokes the currently active live certificate for certName with the ACME CA.
func (m *Manager) RevokeCert(ctx context.Context, certName string, reason xacme.CRLReasonCode) error {
	start := time.Now()
	res := PipelineResult{
		Name:   certName,
		Action: "failed",
		Reason: fmt.Sprintf("crl_reason=%d", reason),
	}
	defer func() {
		m.logPipelineResult("revoke", res)
	}()

	if err := ValidateCertName(certName); err != nil {
		res.Error = err.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return err
	}

	lock, lockErr := m.store.Lock(15 * time.Second)
	if lockErr != nil {
		wrapped := fmt.Errorf("acquire ACME state lock: %w", lockErr)
		res.Error = wrapped.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     wrapped.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return wrapped
	}
	defer func() { _ = lock.Release() }()

	certs, err := m.store.LoadLiveCert(certName)
	if err != nil {
		wrapped := fmt.Errorf("load live certificate %q: %w", certName, err)
		res.Error = wrapped.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     wrapped.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return wrapped
	}
	if len(certs) == 0 {
		wrapped := fmt.Errorf("no live certificate found for %q", certName)
		res.Error = wrapped.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     wrapped.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return wrapped
	}
	leaf := analyzer.FindLeafCert(certs)
	res.OldSerial = formatCertSerial(leaf)
	dirURL, err := ResolveDirectoryURL(m.cfg.CA.Preset, m.cfg.CA.Directory)
	if err != nil {
		res.Error = err.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return err
	}
	client, err := m.ensureClientAndAccount(ctx, dirURL)
	if err != nil {
		res.Error = err.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return err
	}
	defer client.HTTPClient().CloseIdleConnections()
	if err := client.Revoke(ctx, leaf.Raw, nil, reason); err != nil {
		res.Error = err.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "revoke",
			Status:     "failed",
			Detail:     err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return err
	}
	res.Action = "revoked"
	res.Stages = append(res.Stages, StageEvent{
		Stage:      1,
		Name:       "revoke",
		Status:     "ok",
		Detail:     fmt.Sprintf("revoked serial %s (crl_reason=%d)", res.OldSerial, reason),
		DurationMs: time.Since(start).Milliseconds(),
	})
	return nil
}

// RollbackCert manually rolls back certName to its previous generation and optionally re-runs its PostHook.
func (m *Manager) RollbackCert(ctx context.Context, certName string, runHook bool) (string, error) {
	start := time.Now()
	res := PipelineResult{
		Name:   certName,
		Action: "failed",
	}
	defer func() {
		m.logPipelineResult("rollback", res)
	}()

	selected, err := m.selectCerts([]string{certName})
	if err != nil {
		res.Error = err.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "rollback",
			Status:     "failed",
			Detail:     err.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return "", err
	}
	cert := selected[0]
	res.Domains = append([]string(nil), cert.Domains...)

	lock, err := m.store.Lock(15 * time.Second)
	if err != nil {
		wrapped := fmt.Errorf("acquire ACME state lock: %w", err)
		res.Error = wrapped.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "rollback",
			Status:     "failed",
			Detail:     wrapped.Error(),
			DurationMs: time.Since(start).Milliseconds(),
		})
		return "", wrapped
	}
	defer func() { _ = lock.Release() }()

	if curCerts, lErr := m.store.LoadLiveCert(cert.Name); lErr == nil && len(curCerts) > 0 {
		res.OldSerial = formatCertSerial(analyzer.FindLeafCert(curCerts))
	}

	rbStart := time.Now()
	restoredGen, err := m.store.Rollback(ctx, cert.Name, cert.Deploy, m.resolver)
	if err != nil {
		res.Error = err.Error()
		res.Stages = append(res.Stages, StageEvent{
			Stage:      1,
			Name:       "rollback",
			Status:     "failed",
			Detail:     err.Error(),
			DurationMs: time.Since(rbStart).Milliseconds(),
		})
		return "", err
	}

	serial := ""
	if certs, loadErr := m.store.LoadLiveCert(cert.Name); loadErr == nil && len(certs) > 0 {
		leaf := analyzer.FindLeafCert(certs)
		serial = formatCertSerial(leaf)
		na := leaf.NotAfter.UTC()
		res.NotAfter = &na
		res.DaysRemaining = computeDaysRemaining(leaf.NotAfter, m.nowFn())
	}
	res.NewSerial = serial
	res.RolledBack = true
	res.Reason = fmt.Sprintf("restored generation %s", restoredGen)
	res.Stages = append(res.Stages, StageEvent{
		Stage:      1,
		Name:       "rollback",
		Status:     "ok",
		Detail:     fmt.Sprintf("restored generation %s", restoredGen),
		DurationMs: time.Since(rbStart).Milliseconds(),
	})

	if runHook && strings.TrimSpace(cert.PostHook) != "" {
		hookStart := time.Now()
		if _, hookErr := m.runPostHook(ctx, cert, cert.PostHook, serial, "rollback"); hookErr != nil {
			wrapped := fmt.Errorf("rolled back to %s but reload hook failed: %w", restoredGen, hookErr)
			res.Error = wrapped.Error()
			res.Stages = append(res.Stages, StageEvent{
				Stage:      2,
				Name:       "reload_hook",
				Status:     "failed",
				Detail:     hookErr.Error(),
				DurationMs: time.Since(hookStart).Milliseconds(),
			})
			return restoredGen, wrapped
		}
		res.HookExecuted = true
		res.Stages = append(res.Stages, StageEvent{
			Stage:      2,
			Name:       "reload_hook",
			Status:     "ok",
			Detail:     "post-rollback reload hook succeeded",
			DurationMs: time.Since(hookStart).Milliseconds(),
		})
	}

	res.Action = "rolled_back"
	return restoredGen, nil
}

// CheckStatus evaluates the current disk state, renewal readiness, ARI window, and optional
// live-vs-disk serial match for every certificate in cfg.
func CheckStatus(ctx context.Context, cfg *Config, liveCheck bool) ([]CertStatus, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	cfgCopy := *cfg
	cfgCopy.ApplyDefaults()
	store, err := NewStore(cfgCopy.StateDir)
	if err != nil {
		return nil, err
	}

	dirURL, _ := ResolveDirectoryURL(cfgCopy.CA.Preset, cfgCopy.CA.Directory)
	httpClient, _ := BuildHTTPClient(cfgCopy.CA.CABundle, 15*time.Second)
	if httpClient != nil {
		defer httpClient.CloseIdleConnections()
	}
	now := time.Now()

	statuses := make([]CertStatus, 0, len(cfgCopy.Certificates))
	for _, cert := range cfgCopy.Certificates {
		if err := ctx.Err(); err != nil {
			return statuses, err
		}
		st := CertStatus{
			Name:      cert.Name,
			Domains:   append([]string(nil), cert.Domains...),
			Challenge: cert.Challenge,
		}
		certs, loadErr := store.LoadLiveCert(cert.Name)
		if loadErr != nil {
			st.NeedsRenewal = true
			st.RenewalReason = fmt.Sprintf("unable to read local certificate: %v", loadErr)
		} else if len(certs) == 0 {
			st.NeedsRenewal = true
			st.RenewalReason = "no certificate issued yet"
		} else {
			leaf := analyzer.FindLeafCert(certs)
			st.Present = true
			st.DiskSerial = formatCertSerial(leaf)
			nb := leaf.NotBefore.UTC()
			na := leaf.NotAfter.UTC()
			st.NotBefore = &nb
			st.NotAfter = &na
			st.DaysRemaining = computeDaysRemaining(leaf.NotAfter, now)

			var ari *ARIResponse
			if dirURL != "" && httpClient != nil {
				ariCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				ariRes, ariErr := fetchRenewalInfo(ariCtx, httpClient, dirURL, leaf, cfgCopy.CA.AllowInsecureACME)
				cancel()
				if ariErr != nil {
					st.ARIError = ariErr.Error()
				} else if ariRes != nil {
					ari = ariRes
					win := ariRes.SuggestedWindow
					st.ARIWindow = &win
				}
			}

			st.NeedsRenewal, st.RenewalReason = ShouldRenew(leaf, cfgCopy.EffectiveRenewBefore(cert), ari, now)
			if missing := missingRequestedDomains(leaf, cert.Domains); len(missing) > 0 {
				st.NeedsRenewal = true
				st.RenewalReason = fmt.Sprintf("SAN drift: missing %s", strings.Join(missing, ", "))
			}
		}

		if liveCheck && strings.TrimSpace(cert.VerifyTarget) != "" {
			if err := ctx.Err(); err != nil {
				return statuses, err
			}
			host, port := parseTargetHostPort(cert.VerifyTarget)
			st.LiveChecked = true
			st.LiveTarget = net.JoinHostPort(host, port)
			sni := strings.TrimSpace(cert.VerifySNI)
			if sni == "" {
				sni = verifyHostForDomains(cert.Domains)
			}
			probeRes, probeErr := probe.Probe(probe.ProbeOptions{
				Host:    host,
				Port:    port,
				SNI:     sni,
				Proto:   strings.TrimSpace(cert.VerifyProto),
				Timeout: 10 * time.Second,
			})
			if probeErr != nil {
				st.LiveError = probeErr.Error()
			} else if probeRes != nil && probeRes.ConnState != nil && len(probeRes.ConnState.PeerCertificates) > 0 {
				wireLeaf := analyzer.FindLeafCert(probeRes.ConnState.PeerCertificates)
				st.LiveSerial = formatCertSerial(wireLeaf)
				st.LiveSerialMatch = st.Present && st.LiveSerial != "" && st.LiveSerial == st.DiskSerial
			} else {
				st.LiveError = "server presented no certificates"
			}
		}

		statuses = append(statuses, st)
	}

	return statuses, nil
}

// TestConfig runs non-destructive preflight checks for `peep acme test`:
// config validation, ACME directory reachability/ARI detection, secret resolution (without
// printing secret values), and DNS provider CheckConfig.
func TestConfig(ctx context.Context, cfg *Config, resolver SecretResolver, dnsFactory DNSProviderFactory) (*PreflightTestReport, error) {
	report := &PreflightTestReport{OK: true}
	if cfg == nil {
		return nil, fmt.Errorf("config must not be nil")
	}
	cfgCopy := *cfg
	cfgCopy.ApplyDefaults()
	if err := cfgCopy.Validate(); err != nil {
		report.OK = false
		report.Checks = append(report.Checks, PreflightCheckResult{
			Component: "config",
			Name:      "validation",
			OK:        false,
			Error:     err.Error(),
		})
		return report, nil
	}
	report.Checks = append(report.Checks, PreflightCheckResult{
		Component: "config",
		Name:      "validation",
		OK:        true,
		Detail:    fmt.Sprintf("valid v%d config with %d certificate(s)", cfgCopy.Version, len(cfgCopy.Certificates)),
	})

	res := EnsureResolver(resolver)

	// Check ACME directory reachability using an ephemeral test key (no registration)
	ephemeralKey, _, keyErr := GeneratePrivateKey("ecdsa-p256")
	if keyErr == nil {
		client, clientErr := NewClient(cfgCopy.CA, ephemeralKey)
		if clientErr != nil {
			report.OK = false
			report.Checks = append(report.Checks, PreflightCheckResult{
				Component: "ca",
				Name:      "client",
				OK:        false,
				Error:     clientErr.Error(),
			})
		} else {
			defer client.HTTPClient().CloseIdleConnections()
			dirInfo, dirErr := client.CheckDirectory(ctx)
			if dirErr != nil {
				report.OK = false
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "ca",
					Name:      "directory",
					OK:        false,
					Error:     dirErr.Error(),
				})
			} else {
				report.Directory = dirInfo
				ariNote := "ARI not advertised"
				if dirInfo.ARISupported {
					ariNote = "ARI supported"
				}
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "ca",
					Name:      "directory",
					OK:        true,
					Detail:    fmt.Sprintf("reachable in %dms (%s)", dirInfo.LatencyMs, ariNote),
				})
			}
		}
	}

	// Verify EAB secret references resolve cleanly (never expose resolved values)
	if cfgCopy.CA.EABKID != "" {
		if _, err := res.Resolve(ctx, cfgCopy.CA.EABKID); err != nil {
			report.OK = false
			report.Checks = append(report.Checks, PreflightCheckResult{Component: "secrets", Name: "ca.eab_kid", OK: false, Error: err.Error()})
		} else {
			report.Checks = append(report.Checks, PreflightCheckResult{Component: "secrets", Name: "ca.eab_kid", OK: true, Detail: "resolved"})
		}
	}
	if cfgCopy.CA.EABHMAC != "" {
		if val, err := res.Resolve(ctx, cfgCopy.CA.EABHMAC); err != nil {
			report.OK = false
			report.Checks = append(report.Checks, PreflightCheckResult{Component: "secrets", Name: "ca.eab_hmac", OK: false, Error: err.Error()})
		} else if b, decErr := decodeBase64Flexible(val); decErr != nil {
			report.OK = false
			report.Checks = append(report.Checks, PreflightCheckResult{Component: "secrets", Name: "ca.eab_hmac", OK: false, Error: "invalid base64/base64url HMAC encoding"})
		} else {
			zeroSecretBytes(b)
			report.Checks = append(report.Checks, PreflightCheckResult{Component: "secrets", Name: "ca.eab_hmac", OK: true, Detail: "resolved and base64 validated"})
		}
	}

	// Verify DNS provider configs for any dns-01 certificates
	for _, cert := range cfgCopy.Certificates {
		if strings.EqualFold(cert.Challenge, "dns-01") {
			effDNS := cfgCopy.EffectiveDNS(cert)
			if dnsFactory == nil {
				report.OK = false
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "dns",
					Name:      cert.Name,
					OK:        false,
					Error:     "no DNS provider factory available",
				})
				continue
			}
			prov, err := dnsFactory(effDNS, res)
			if err != nil {
				report.OK = false
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "dns",
					Name:      cert.Name,
					OK:        false,
					Error:     err.Error(),
				})
				continue
			}
			if err := prov.CheckConfig(ctx); err != nil {
				report.OK = false
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "dns",
					Name:      cert.Name + " (" + prov.Name() + ")",
					OK:        false,
					Error:     err.Error(),
				})
			} else {
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "dns",
					Name:      cert.Name + " (" + prov.Name() + ")",
					OK:        true,
					Detail:    "DNS provider credentials and zone configuration verified",
				})
			}
			if closer, ok := prov.(interface{ Close() }); ok {
				closer.Close()
			}
		}

		if cert.Deploy.P12Password != "" {
			if _, err := res.Resolve(ctx, cert.Deploy.P12Password); err != nil {
				report.OK = false
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "secrets",
					Name:      cert.Name + ".p12_password",
					OK:        false,
					Error:     err.Error(),
				})
			} else {
				report.Checks = append(report.Checks, PreflightCheckResult{
					Component: "secrets",
					Name:      cert.Name + ".p12_password",
					OK:        true,
					Detail:    "resolved",
				})
			}
		}
	}

	// Verify ACME audit log path writability when audit logging is enabled
	if logPath, disabled := cfgCopy.EffectiveLogFile(); !disabled && logPath != "" {
		logChk := checkAuditLogWritable(logPath, cfgCopy.EffectiveLogFormat())
		if !logChk.OK {
			report.OK = false
		}
		report.Checks = append(report.Checks, logChk)
	}

	return report, nil
}

func missingRequestedDomains(leaf *x509.Certificate, requested []string) []string {
	if leaf == nil {
		return append([]string(nil), requested...)
	}
	var missing []string
	for _, raw := range requested {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		clean := strings.ToLower(strings.TrimSuffix(d, "."))
		if strings.HasPrefix(clean, "*.") {
			found := false
			for _, san := range leaf.DNSNames {
				if strings.EqualFold(strings.TrimSuffix(san, "."), clean) {
					found = true
					break
				}
			}
			if !found || leaf.VerifyHostname("peep-check."+strings.TrimPrefix(clean, "*.")) != nil {
				missing = append(missing, d)
			}
			continue
		}
		if err := leaf.VerifyHostname(clean); err != nil {
			missing = append(missing, d)
		}
	}
	return missing
}

func verifyHostForDomains(domains []string) string {
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		if d != "" && !strings.HasPrefix(d, "*.") {
			return strings.TrimSuffix(d, ".")
		}
	}
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		if strings.HasPrefix(d, "*.") {
			return "peep-check." + strings.TrimSuffix(strings.TrimPrefix(d, "*."), ".")
		}
	}
	return ""
}

func parseTargetHostPort(target string) (string, string) {
	trimmed := strings.TrimSpace(target)
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if port == "" {
			port = "443"
		}
		return host, port
	}
	return strings.Trim(trimmed, "[]"), "443"
}

func computeDaysRemaining(notAfter, now time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24.0))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}
