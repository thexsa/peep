package acme

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	xacme "golang.org/x/crypto/acme"
)

// RFC 8555 Section 8.3: ACME tokens MUST be base64url characters (16..128 bytes).
// Enforcing this strict regex prevents path traversal and header injection.
var challengeTokenRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// ValidateChallengeToken validates that an ACME challenge token strictly conforms
// to RFC 8555 character and length constraints.
func ValidateChallengeToken(token string) error {
	if !challengeTokenRegex.MatchString(token) {
		return fmt.Errorf("invalid ACME challenge token format")
	}
	return nil
}

// HTTP01StandaloneSolver starts an ephemeral HTTP/1.1 listener to answer ACME HTTP-01
// challenges at /.well-known/acme-challenge/<token>, then shuts down cleanly.
type HTTP01StandaloneSolver struct {
	Addr     string            // Listen address (defaults to ":80")
	OnListen func(addr string) // Optional callback receiving actual bound host:port (useful for ":0")
}

// ChallengeType returns "http-01".
func (s *HTTP01StandaloneSolver) ChallengeType() string { return "http-01" }

// Solve binds an ephemeral HTTP server answering only the exact challenge token path.
func (s *HTTP01StandaloneSolver) Solve(ctx context.Context, client *xacme.Client, _ *xacme.Authorization, chal *xacme.Challenge) (func(), error) {
	if err := ValidateChallengeToken(chal.Token); err != nil {
		return nil, err
	}
	keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return nil, fmt.Errorf("compute HTTP-01 key authorization: %w", err)
	}
	expectedPath := client.HTTP01ChallengePath(chal.Token)

	addr := strings.TrimSpace(s.Addr)
	if addr == "" {
		addr = ":80"
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s for HTTP-01 challenge: %w", addr, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(expectedPath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != expectedPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(keyAuth))
		}
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Server closed or accept error; caller observes failure via ACME validation.
		}
	}()

	if s.OnListen != nil {
		s.OnListen(ln.Addr().String())
	}

	cleanup := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		_ = ln.Close()
		wg.Wait()
	}
	return cleanup, nil
}

// HTTP01WebrootSolver writes the ACME HTTP-01 token file atomically into
// <Webroot>/.well-known/acme-challenge/<token> and removes it on cleanup.
type HTTP01WebrootSolver struct {
	Webroot string
}

// ChallengeType returns "http-01".
func (s *HTTP01WebrootSolver) ChallengeType() string { return "http-01" }

// Solve writes the challenge key authorization file atomically and returns a cleanup callback.
func (s *HTTP01WebrootSolver) Solve(_ context.Context, client *xacme.Client, _ *xacme.Authorization, chal *xacme.Challenge) (func(), error) {
	if strings.TrimSpace(s.Webroot) == "" {
		return nil, fmt.Errorf("webroot directory must not be empty")
	}
	if err := ValidateChallengeToken(chal.Token); err != nil {
		return nil, err
	}
	keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return nil, fmt.Errorf("compute HTTP-01 key authorization: %w", err)
	}

	_, challengeDir, err := confineWebrootChallengeDir(s.Webroot, true)
	if err != nil {
		return nil, err
	}

	targetFile := filepath.Join(challengeDir, chal.Token)
	// Defense-in-depth path confinement check
	if filepath.Dir(targetFile) != challengeDir || filepath.Base(targetFile) != chal.Token {
		return nil, fmt.Errorf("rejected webroot challenge file outside challenge directory")
	}
	if fi, lErr := os.Lstat(targetFile); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to overwrite symlink at webroot challenge file %q", targetFile)
		}
		if fi.IsDir() {
			return nil, fmt.Errorf("webroot challenge target %q is a directory", targetFile)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect webroot challenge file %q: %w", targetFile, lErr)
	}

	if err := atomicWriteFile(targetFile, []byte(keyAuth), 0644); err != nil {
		return nil, fmt.Errorf("write webroot challenge file: %w", err)
	}

	cleanup := func() {
		_, curChallengeDir, cErr := confineWebrootChallengeDir(s.Webroot, false)
		if cErr != nil || curChallengeDir != challengeDir {
			return
		}
		fi, lErr := os.Lstat(targetFile)
		if lErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return
		}
		_ = os.Remove(targetFile)
	}
	return cleanup, nil
}

// confineWebrootChallengeDir resolves webroot via EvalSymlinks, validates/creates
// .well-known and acme-challenge rejecting any symlink component, and verifies
// the resulting challenge directory stays strictly confined under the resolved webroot.
func confineWebrootChallengeDir(webroot string, create bool) (string, string, error) {
	trimmed := strings.TrimSpace(webroot)
	if trimmed == "" {
		return "", "", fmt.Errorf("webroot directory must not be empty")
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("access webroot directory %q: %w", trimmed, err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("webroot path %q is not a directory", trimmed)
	}
	resolvedWebroot, err := filepath.EvalSymlinks(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("resolve webroot directory %q: %w", trimmed, err)
	}
	resolvedWebroot, err = filepath.Abs(resolvedWebroot)
	if err != nil {
		return "", "", fmt.Errorf("normalize webroot directory %q: %w", resolvedWebroot, err)
	}

	cur := resolvedWebroot
	for _, comp := range []string{".well-known", "acme-challenge"} {
		next := filepath.Join(cur, comp)
		fi, lErr := os.Lstat(next)
		if lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", "", fmt.Errorf("refusing to follow symlink at webroot component %q", next)
			}
			if !fi.IsDir() {
				return "", "", fmt.Errorf("webroot path %q exists and is not a directory", next)
			}
		} else if errors.Is(lErr, os.ErrNotExist) {
			if !create {
				return "", "", fmt.Errorf("webroot challenge directory %q does not exist", next)
			}
			if mkErr := os.Mkdir(next, 0755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				return "", "", fmt.Errorf("create webroot challenge directory %q: %w", next, mkErr)
			}
			fi, lErr = os.Lstat(next)
			if lErr != nil {
				return "", "", fmt.Errorf("verify webroot component %q: %w", next, lErr)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return "", "", fmt.Errorf("refusing to follow symlink at webroot component %q", next)
			}
			if !fi.IsDir() {
				return "", "", fmt.Errorf("webroot path %q exists and is not a directory", next)
			}
		} else {
			return "", "", fmt.Errorf("inspect webroot component %q: %w", next, lErr)
		}
		cur = next
	}

	resolvedChallengeDir, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", "", fmt.Errorf("resolve webroot challenge directory %q: %w", cur, err)
	}
	resolvedChallengeDir, err = filepath.Abs(resolvedChallengeDir)
	if err != nil {
		return "", "", fmt.Errorf("normalize webroot challenge directory %q: %w", resolvedChallengeDir, err)
	}

	expectedRel := filepath.Join(".well-known", "acme-challenge")
	expectedAbs := filepath.Join(resolvedWebroot, expectedRel)
	rel, err := filepath.Rel(resolvedWebroot, resolvedChallengeDir)
	if err != nil || rel != expectedRel || resolvedChallengeDir != expectedAbs {
		return "", "", fmt.Errorf("webroot challenge directory %q escaped webroot %q", resolvedChallengeDir, resolvedWebroot)
	}
	return resolvedWebroot, resolvedChallengeDir, nil
}

// DNS01Solver fulfills ACME DNS-01 challenges via a pluggable DNSChallenger,
// optional CNAME alias resolution, and DNS TXT propagation verification.
type DNS01Solver struct {
	Challenger      DNSChallenger
	Config          DNSConfig
	FQDNFunc        ChallengeFQDNFunc
	PropagationFunc DNSPropagationFunc
}

// ChallengeType returns "dns-01".
func (s *DNS01Solver) ChallengeType() string { return "dns-01" }

// Solve publishes the _acme-challenge TXT record, waits for propagation unless skipped,
// and returns a cleanup callback that deletes the TXT record using a detached timeout context.
func (s *DNS01Solver) Solve(ctx context.Context, client *xacme.Client, authz *xacme.Authorization, chal *xacme.Challenge) (func(), error) {
	if s.Challenger == nil {
		return nil, fmt.Errorf("DNS-01 solver has no DNS provider configured")
	}
	if err := ValidateChallengeToken(chal.Token); err != nil {
		return nil, err
	}
	txtValue, err := client.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return nil, fmt.Errorf("compute DNS-01 TXT digest: %w", err)
	}

	fqdnFn := s.FQDNFunc
	if fqdnFn == nil {
		fqdnFn = DefaultChallengeFQDN
	}
	fqdn, err := fqdnFn(ctx, authz.Identifier.Value, s.Config.CNAMEAlias)
	if err != nil {
		return nil, fmt.Errorf("resolve DNS-01 challenge FQDN for %s: %w", authz.Identifier.Value, err)
	}

	if err := s.Challenger.Present(ctx, fqdn, txtValue); err != nil {
		return nil, fmt.Errorf("DNS provider %s Present(%s): %w", s.Challenger.Name(), fqdn, err)
	}

	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.Challenger.CleanUp(cleanupCtx, fqdn, txtValue)
	}

	if !s.Config.SkipPropagationCheck {
		propFn := s.PropagationFunc
		if propFn == nil {
			timeout := 2 * time.Minute
			if s.Config.PropagationTimeout != "" {
				if d, err := ParseHumanDuration(s.Config.PropagationTimeout); err == nil && d > 0 {
					timeout = d
				}
			}
			interval := 5 * time.Second
			if s.Config.PollingInterval != "" {
				if d, err := ParseHumanDuration(s.Config.PollingInterval); err == nil && d > 0 {
					interval = d
				}
			}
			propFn = DefaultWaitDNSPropagation(s.Config.Resolvers, timeout, interval)
		}

		if _, err := propFn(ctx, authz.Identifier.Value, s.Config.CNAMEAlias, txtValue); err != nil {
			cleanup()
			return nil, fmt.Errorf("DNS-01 propagation check failed for %s: %w", fqdn, err)
		}
	}

	return cleanup, nil
}
