package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ErrLockBusy is returned when another process or goroutine holds the ACME state lock.
var ErrLockBusy = errors.New("acme state lock is currently held by another process")

var (
	inProcessLockMu sync.Mutex
	inProcessLocks  = make(map[string]bool)

	genTimeMu   sync.Mutex
	lastGenTime time.Time
)

// StateLock represents an exclusive cross-process and intra-process filesystem lock
// guarding ACME state mutations.
type StateLock struct {
	mu       sync.Mutex
	file     *os.File
	lockPath string
	released bool
}

// TryAcquireStateLock attempts to acquire the exclusive state lock immediately.
func TryAcquireStateLock(stateDir string) (*StateLock, error) {
	return AcquireStateLock(stateDir, 0)
}

// AcquireStateLock acquires an exclusive lock on <stateDir>/.peep-acme.lock, polling
// up to waitTimeout before returning ErrLockBusy.
func AcquireStateLock(stateDir string, waitTimeout time.Duration) (*StateLock, error) {
	if strings.TrimSpace(stateDir) == "" {
		return nil, fmt.Errorf("state directory must not be empty")
	}
	if err := ensureRestrictedDir(stateDir, 0700); err != nil {
		return nil, fmt.Errorf("create ACME state directory %q: %w", stateDir, err)
	}
	resolvedDir := stateDir
	if evalDir, evalErr := filepath.EvalSymlinks(stateDir); evalErr == nil && evalDir != "" {
		resolvedDir = evalDir
	}
	lockPath, err := filepath.Abs(filepath.Join(resolvedDir, ".peep-acme.lock"))
	if err != nil {
		lockPath = filepath.Clean(filepath.Join(resolvedDir, ".peep-acme.lock"))
	}

	deadline := time.Now().Add(waitTimeout)
	for {
		lock, err := acquireLockOnce(lockPath)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, ErrLockBusy) || waitTimeout <= 0 || !time.Now().Before(deadline) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func acquireLockOnce(lockPath string) (*StateLock, error) {
	// Guard intra-process concurrency first because POSIX fcntl locks are per-process.
	inProcessLockMu.Lock()
	if inProcessLocks[lockPath] {
		inProcessLockMu.Unlock()
		return nil, ErrLockBusy
	}
	inProcessLocks[lockPath] = true
	inProcessLockMu.Unlock()

	releaseInProcess := func() {
		inProcessLockMu.Lock()
		delete(inProcessLocks, lockPath)
		inProcessLockMu.Unlock()
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		releaseInProcess()
		return nil, fmt.Errorf("open lock file %q: %w", lockPath, err)
	}

	if err := tryLockFile(f); err != nil {
		_ = f.Close()
		releaseInProcess()
		return nil, err
	}
	if err := restrictPathPermissions(lockPath, 0600, false); err != nil {
		_ = unlockFile(f)
		_ = f.Close()
		releaseInProcess()
		return nil, fmt.Errorf("restrict lock file permissions %q: %w", lockPath, err)
	}

	// Best-effort diagnostic metadata (PID + timestamp, never secrets)
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d acquired=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339))

	return &StateLock{
		file:     f,
		lockPath: lockPath,
	}, nil
}

// Release releases the state lock. Calling Release multiple times is safe.
func (l *StateLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return nil
	}
	l.released = true

	var firstErr error
	if l.file != nil {
		if err := unlockFile(l.file); err != nil {
			firstErr = err
		}
		if err := l.file.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		l.file = nil
	}

	inProcessLockMu.Lock()
	delete(inProcessLocks, l.lockPath)
	inProcessLockMu.Unlock()

	return firstErr
}

// CertPaths enumerates the canonical on-disk storage paths for a managed certificate.
type CertPaths struct {
	BaseDir    string
	LiveDir    string
	ArchiveDir string
	PrivKey    string
	Cert       string
	Chain      string
	Fullchain  string
	StateFile  string
}

// CertState records non-secret lifecycle metadata for a managed certificate.
type CertState struct {
	Name               string     `json:"name"`
	Domains            []string   `json:"domains"`
	Serial             string     `json:"serial,omitempty"`
	NotBefore          *time.Time `json:"not_before,omitempty"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	CertURL            string     `json:"cert_url,omitempty"`
	LastRenewed        *time.Time `json:"last_renewed,omitempty"`
	ActiveGeneration   string     `json:"active_generation,omitempty"`
	PreviousGeneration string     `json:"previous_generation,omitempty"`
	LastARICheck       *time.Time `json:"last_ari_check,omitempty"`
	ARIWindow          *ARIWindow `json:"ari_window,omitempty"`
}

// Store manages per-file atomic persistence of ACME accounts, certificates, keys, archives, and deploys.
type Store struct {
	rootDir string
}

// NewStore initializes a Store rooted at stateDir.
func NewStore(stateDir string) (*Store, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultStateDir()
	}
	cleaned := filepath.Clean(stateDir)
	if err := ensureRestrictedDir(cleaned, 0700); err != nil {
		return nil, fmt.Errorf("initialize ACME state directory %q: %w", cleaned, err)
	}
	return &Store{rootDir: cleaned}, nil
}

// RootDir returns the store's state root path.
func (s *Store) RootDir() string { return s.rootDir }

// Lock acquires the store's exclusive state lock.
func (s *Store) Lock(waitTimeout time.Duration) (*StateLock, error) {
	return AcquireStateLock(s.rootDir, waitTimeout)
}

// CASlug derives a collision-free, filesystem-safe directory slug for an ACME directory URL.
func CASlug(directoryURL string) string {
	trimmed := strings.TrimSpace(directoryURL)
	sum := sha256.Sum256([]byte(trimmed))
	suffix := hex.EncodeToString(sum[:4])

	host := "ca"
	if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
		var b strings.Builder
		for _, r := range strings.ToLower(u.Host) {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
				b.WriteRune(r)
			} else {
				b.WriteByte('_')
			}
		}
		if sanitized := strings.Trim(b.String(), "._-"); sanitized != "" {
			host = sanitized
		}
	}
	return host + "-" + suffix
}

func (s *Store) accountDir(directoryURL string) string {
	return filepath.Join(s.rootDir, "accounts", CASlug(directoryURL))
}

// LoadOrCreateAccountKey loads the persisted ACME account key for directoryURL,
// or generates and atomically persists a new ECDSA P-256 key at 0600 permissions.
func (s *Store) LoadOrCreateAccountKey(directoryURL string) (crypto.Signer, bool, error) {
	dir := s.accountDir(directoryURL)
	keyPath := filepath.Join(dir, "account.key")

	if data, err := os.ReadFile(keyPath); err == nil {
		defer zeroSecretBytes(data)
		signer, parseErr := parsePrivateKeyPEM(data)
		if parseErr != nil {
			return nil, false, fmt.Errorf("parse existing ACME account key %q: %w", keyPath, parseErr)
		}
		return signer, false, nil
	} else if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("read ACME account key %q: %w", keyPath, err)
	}

	signer, keyPEM, err := GeneratePrivateKey("ecdsa-p256")
	if err != nil {
		return nil, false, fmt.Errorf("generate ACME account key: %w", err)
	}
	defer zeroSecretBytes(keyPEM)

	if err := ensureRestrictedDir(dir, 0700); err != nil {
		return nil, false, fmt.Errorf("create account directory %q: %w", dir, err)
	}
	if err := atomicWriteFile(keyPath, keyPEM, 0600); err != nil {
		return nil, false, fmt.Errorf("persist ACME account key: %w", err)
	}
	return signer, true, nil
}

// LoadAccountRecord reads the non-secret account metadata record for directoryURL.
// Returns (nil, nil) if no account record exists yet.
func (s *Store) LoadAccountRecord(directoryURL string) (*AccountRecord, error) {
	path := filepath.Join(s.accountDir(directoryURL), "account.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read account record %q: %w", path, err)
	}
	var rec AccountRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("parse account record %q: %w", path, err)
	}
	return &rec, nil
}

// SaveAccountRecord persists non-secret ACME account metadata (URI, email, directory URL).
func (s *Store) SaveAccountRecord(directoryURL string, rec *AccountRecord) error {
	if rec == nil {
		return fmt.Errorf("cannot save nil account record")
	}
	dir := s.accountDir(directoryURL)
	if err := ensureRestrictedDir(dir, 0700); err != nil {
		return fmt.Errorf("create account directory %q: %w", dir, err)
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal account record: %w", err)
	}
	raw = append(raw, '\n')
	return atomicWriteFile(filepath.Join(dir, "account.json"), raw, 0600)
}

// CertPaths returns the on-disk paths for certName after validating against path traversal.
func (s *Store) CertPaths(certName string) (CertPaths, error) {
	if err := ValidateCertName(certName); err != nil {
		return CertPaths{}, err
	}
	base := filepath.Join(s.rootDir, "certs", certName)
	live := filepath.Join(base, "live")
	return CertPaths{
		BaseDir:    base,
		LiveDir:    live,
		ArchiveDir: filepath.Join(base, "archive"),
		PrivKey:    filepath.Join(live, "privkey.pem"),
		Cert:       filepath.Join(live, "cert.pem"),
		Chain:      filepath.Join(live, "chain.pem"),
		Fullchain:  filepath.Join(live, "fullchain.pem"),
		StateFile:  filepath.Join(base, "state.json"),
	}, nil
}

// LoadLiveCert loads the active live fullchain certificate(s) using analyzer.LoadLocalCertificates.
// Returns (nil, nil) if no live certificate exists yet.
func (s *Store) LoadLiveCert(certName string) ([]*x509.Certificate, error) {
	paths, err := s.CertPaths(certName)
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(paths.Fullchain); statErr != nil {
		if os.IsNotExist(statErr) {
			if _, certStat := os.Stat(paths.Cert); certStat == nil {
				certs, _, loadErr := analyzer.LoadLocalCertificates(paths.Cert)
				return certs, loadErr
			}
			return nil, nil
		}
		return nil, statErr
	}
	certs, _, err := analyzer.LoadLocalCertificates(paths.Fullchain)
	return certs, err
}

// LoadLiveKey loads the active live private key for ReuseKey renewals.
func (s *Store) LoadLiveKey(certName string) (crypto.Signer, []byte, error) {
	paths, err := s.CertPaths(certName)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(paths.PrivKey)
	if err != nil {
		return nil, nil, err
	}
	signer, err := parsePrivateKeyPEM(data)
	if err != nil {
		zeroSecretBytes(data)
		return nil, nil, err
	}
	return signer, data, nil
}

// LoadCertState loads certs/<name>/state.json. Returns (nil, nil) if absent.
func (s *Store) LoadCertState(certName string) (*CertState, error) {
	paths, err := s.CertPaths(certName)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(paths.StateFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read cert state %q: %w", paths.StateFile, err)
	}
	var st CertState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse cert state %q: %w", paths.StateFile, err)
	}
	return &st, nil
}

// SaveCertState atomically writes certs/<name>/state.json.
func (s *Store) SaveCertState(certName string, state *CertState) error {
	if state == nil {
		return fmt.Errorf("cannot save nil cert state")
	}
	paths, err := s.CertPaths(certName)
	if err != nil {
		return err
	}
	if err := ensureRestrictedDir(paths.BaseDir, 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal cert state: %w", err)
	}
	raw = append(raw, '\n')
	return atomicWriteFile(paths.StateFile, raw, 0600)
}

// StageAndSwap pre-builds all deploy payloads in memory, preserves any existing live
// generation for rollback, archives the new generation, writes live/ and all configured
// DeployConfig files (including combined PEM and PKCS#12) using per-file atomic renames,
// and updates state.json with generation pointers.
//
// If preparation fails before live/ or external deploy targets are modified, newGen is
// returned empty so callers know no rollback is required. If live/ or any deploy target
// was touched before an error occurred, both newGen and prevGen are returned so callers
// can roll back specifically to prevGen via RollbackTo.
func (s *Store) StageAndSwap(
	ctx context.Context,
	certName string,
	keyPEM, leafPEM, chainPEM, fullchainPEM []byte,
	deploy DeployConfig,
	resolver SecretResolver,
) (newGen string, prevGen string, err error) {
	paths, err := s.CertPaths(certName)
	if err != nil {
		return "", "", err
	}
	if err := ensureRestrictedDir(paths.BaseDir, 0700); err != nil {
		return "", "", fmt.Errorf("create cert base dir: %w", err)
	}
	if err := ensureRestrictedDir(paths.LiveDir, 0700); err != nil {
		return "", "", fmt.Errorf("create live dir: %w", err)
	}
	if err := ensureRestrictedDir(paths.ArchiveDir, 0700); err != nil {
		return "", "", fmt.Errorf("create archive dir: %w", err)
	}

	st, err := s.LoadCertState(certName)
	if err != nil {
		return "", "", err
	}
	if st == nil {
		st = &CertState{Name: certName}
	}

	// When resuming an uncommitted first-issuance bundle (st.LastRenewed == nil),
	// reuse its existing archive generation in place instead of creating duplicate
	// archive generations or a 0000-pre snapshot of the same uncommitted certificate.
	reuseGen := ""
	if st.LastRenewed == nil {
		if st.ActiveGeneration != "" && archiveMatchesBundle(filepath.Join(paths.ArchiveDir, st.ActiveGeneration), keyPEM, fullchainPEM) {
			reuseGen = st.ActiveGeneration
		} else if st.ActiveGeneration == "" {
			if gens, lErr := s.listArchiveGenerations(paths.ArchiveDir); lErr == nil && len(gens) > 0 {
				if archiveMatchesBundle(filepath.Join(paths.ArchiveDir, gens[0]), keyPEM, fullchainPEM) {
					reuseGen = gens[0]
				}
			}
		}
	}

	// Capture existing active generation before mutating anything on disk.
	if reuseGen != "" {
		prevGen = st.PreviousGeneration
	} else {
		prevGen = st.ActiveGeneration
		if prevGen == "" && fileExists(paths.Fullchain) && fileExists(paths.PrivKey) {
			snapGen := makeGenerationID("0000-pre")
			if snapErr := snapshotLiveToArchive(paths, snapGen); snapErr != nil {
				return "", "", fmt.Errorf("snapshot existing live certificate before swap: %w", snapErr)
			}
			prevGen = snapGen
		}
	}

	// Pre-build ALL external deploy payloads (including PKCS#12 + Vault password resolution
	// and combined PEM) in memory BEFORE overwriting live/ or any external deploy target.
	prep, err := prepareDeployArtifacts(ctx, keyPEM, leafPEM, chainPEM, fullchainPEM, deploy, resolver)
	if err != nil {
		return "", prevGen, fmt.Errorf("prepare deploy certificate targets: %w", err)
	}
	defer prep.Zero()

	if reuseGen != "" {
		newGen = reuseGen
	} else {
		newGen = makeGenerationID("")
	}
	genDir := filepath.Join(paths.ArchiveDir, newGen)
	if err := ensureRestrictedDir(genDir, 0700); err != nil {
		return "", prevGen, fmt.Errorf("create archive generation dir: %w", err)
	}
	if reuseGen == "" {
		if err := writeCertBundleDir(genDir, keyPEM, leafPEM, chainPEM, fullchainPEM); err != nil {
			_ = os.RemoveAll(genDir)
			return "", prevGen, fmt.Errorf("write archive generation %s: %w", newGen, err)
		}
	}

	// Swap live/ using per-file atomic writes. Once live/ is touched, return newGen on
	// any subsequent error so the pipeline knows to roll back to prevGen.
	if err := writeCertBundleDir(paths.LiveDir, keyPEM, leafPEM, chainPEM, fullchainPEM); err != nil {
		if prevGen == "" && reuseGen == "" {
			_ = os.RemoveAll(paths.LiveDir)
			_ = os.RemoveAll(genDir)
			return "", "", fmt.Errorf("swap live certificate files: %w", err)
		}
		return newGen, prevGen, fmt.Errorf("swap live certificate files: %w", err)
	}

	// Deploy external target paths (cert_path, fullchain_path, key_path, combined_path, p12_path)
	if err := prep.WriteAll(); err != nil {
		return newGen, prevGen, fmt.Errorf("deploy certificate targets: %w", err)
	}

	st.ActiveGeneration = newGen
	if prevGen != "" {
		st.PreviousGeneration = prevGen
	}
	if err := s.SaveCertState(certName, st); err != nil {
		return newGen, prevGen, fmt.Errorf("update cert state after swap: %w", err)
	}

	return newGen, prevGen, nil
}

// Rollback restores the previous archived generation into live/ and re-deploys all
// DeployConfig paths using per-file atomic writes. It never rolls forward to a newer
// (potentially failed) generation and rotates PreviousGeneration to the next older backup.
func (s *Store) Rollback(ctx context.Context, certName string, deploy DeployConfig, resolver SecretResolver) (string, error) {
	paths, err := s.CertPaths(certName)
	if err != nil {
		return "", err
	}
	st, err := s.LoadCertState(certName)
	if err != nil {
		return "", err
	}

	active := ""
	if st != nil {
		active = st.ActiveGeneration
	}

	targetGen := ""
	if st != nil && st.PreviousGeneration != "" && st.PreviousGeneration != active {
		if active == "" || st.PreviousGeneration < active {
			if dirExists(filepath.Join(paths.ArchiveDir, st.PreviousGeneration)) {
				targetGen = st.PreviousGeneration
			}
		}
	}
	if targetGen == "" {
		gens, listErr := s.listArchiveGenerations(paths.ArchiveDir)
		if listErr != nil {
			if os.IsNotExist(listErr) {
				return "", fmt.Errorf("no previous archived generation available to roll back certificate %q", certName)
			}
			return "", listErr
		}
		for _, g := range gens {
			if g == active {
				continue
			}
			if active != "" && g >= active {
				continue
			}
			targetGen = g
			break
		}
	}
	if targetGen == "" {
		return "", fmt.Errorf("no previous archived generation available to roll back certificate %q", certName)
	}

	return s.RollbackTo(ctx, certName, targetGen, deploy, resolver)
}

// RollbackTo explicitly restores archived generation targetGen into live/, re-deploys
// all DeployConfig targets, and rotates state.json so ActiveGeneration == targetGen and
// PreviousGeneration points to the next strictly older valid archived generation (or "").
func (s *Store) RollbackTo(ctx context.Context, certName, targetGen string, deploy DeployConfig, resolver SecretResolver) (string, error) {
	targetGen = strings.TrimSpace(targetGen)
	if targetGen == "" {
		return "", fmt.Errorf("rollback target generation must not be empty")
	}
	if strings.Contains(targetGen, "..") || strings.ContainsAny(targetGen, `/\`) {
		return "", fmt.Errorf("invalid rollback target generation %q", targetGen)
	}

	paths, err := s.CertPaths(certName)
	if err != nil {
		return "", err
	}

	genDir := filepath.Join(paths.ArchiveDir, targetGen)
	if !dirExists(genDir) {
		return "", fmt.Errorf("archived generation %q not found for certificate %q", targetGen, certName)
	}

	keyPEM, leafPEM, chainPEM, fullchainPEM, err := readCertBundleDir(genDir)
	if err != nil {
		return "", fmt.Errorf("read archived generation %s: %w", targetGen, err)
	}
	defer zeroSecretBytes(keyPEM)

	prep, err := prepareDeployArtifacts(ctx, keyPEM, leafPEM, chainPEM, fullchainPEM, deploy, resolver)
	if err != nil {
		return "", fmt.Errorf("prepare rolled-back deploy files from %s: %w", targetGen, err)
	}
	defer prep.Zero()

	if err := ensureRestrictedDir(paths.LiveDir, 0700); err != nil {
		return "", fmt.Errorf("ensure live dir for rollback: %w", err)
	}
	if err := writeCertBundleDir(paths.LiveDir, keyPEM, leafPEM, chainPEM, fullchainPEM); err != nil {
		return "", fmt.Errorf("restore live files from %s: %w", targetGen, err)
	}
	if err := prep.WriteAll(); err != nil {
		return "", fmt.Errorf("re-deploy rolled-back files from %s: %w", targetGen, err)
	}

	st, err := s.LoadCertState(certName)
	if err != nil {
		return targetGen, fmt.Errorf("load state after rollback: %w", err)
	}
	if st == nil {
		st = &CertState{Name: certName}
	}
	st.ActiveGeneration = targetGen
	st.PreviousGeneration = s.findOlderGeneration(paths.ArchiveDir, targetGen)
	st.ARIWindow = nil
	st.LastARICheck = nil
	st.CertURL = ""
	if certs, loadErr := s.LoadLiveCert(certName); loadErr == nil && len(certs) > 0 {
		leaf := analyzer.FindLeafCert(certs)
		st.Serial = formatCertSerial(leaf)
		nb := leaf.NotBefore.UTC()
		na := leaf.NotAfter.UTC()
		st.NotBefore = &nb
		st.NotAfter = &na
	}
	if err := s.SaveCertState(certName, st); err != nil {
		return targetGen, fmt.Errorf("update state after rollback: %w", err)
	}
	return targetGen, nil
}

// RemoveGeneration removes a specific archived generation directory (e.g., a failed
// generation after rolling back to the previous generation).
func (s *Store) RemoveGeneration(certName, gen string) error {
	gen = strings.TrimSpace(gen)
	if gen == "" || strings.Contains(gen, "..") || strings.ContainsAny(gen, `/\`) {
		return fmt.Errorf("invalid generation %q", gen)
	}
	paths, err := s.CertPaths(certName)
	if err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(paths.ArchiveDir, gen))
}

func (s *Store) findOlderGeneration(archiveDir, targetGen string) string {
	gens, err := s.listArchiveGenerations(archiveDir)
	if err != nil {
		return ""
	}
	for _, g := range gens {
		if g < targetGen {
			return g
		}
	}
	return ""
}

// PruneBackups deletes old archive generations beyond keep, always retaining the
// active and previous generations.
func (s *Store) PruneBackups(certName string, keep int) error {
	if keep <= 0 {
		keep = 5
	}
	paths, err := s.CertPaths(certName)
	if err != nil {
		return err
	}
	st, err := s.LoadCertState(certName)
	if err != nil {
		return fmt.Errorf("load cert state for backup pruning: %w", err)
	}
	protected := map[string]bool{}
	if st != nil {
		if st.ActiveGeneration != "" {
			protected[st.ActiveGeneration] = true
		}
		if st.PreviousGeneration != "" {
			protected[st.PreviousGeneration] = true
		}
	}

	gens, err := s.listArchiveGenerations(paths.ArchiveDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(gens) <= keep {
		return nil
	}

	kept := 0
	var firstErr error
	for _, g := range gens {
		if kept < keep || protected[g] {
			kept++
			continue
		}
		if rmErr := os.RemoveAll(filepath.Join(paths.ArchiveDir, g)); rmErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("remove pruned backup %s: %w", g, rmErr)
		}
	}
	return firstErr
}

// ListGenerations returns archived generation names for certName sorted newest-first.
func (s *Store) ListGenerations(certName string) ([]string, error) {
	paths, err := s.CertPaths(certName)
	if err != nil {
		return nil, err
	}
	gens, err := s.listArchiveGenerations(paths.ArchiveDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return gens, err
}

func (s *Store) listArchiveGenerations(archiveDir string) ([]string, error) {
	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		return nil, err
	}
	var gens []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			gens = append(gens, e.Name())
		}
	}
	// Newest first (UTC RFC3339-like timestamps sort lexicographically)
	sort.Sort(sort.Reverse(sort.StringSlice(gens)))
	return gens, nil
}

type deployArtifact struct {
	label       string
	path        string
	data        []byte
	perm        os.FileMode
	ownedSecret bool
}

type preparedDeploy struct {
	artifacts []deployArtifact
}

func (p *preparedDeploy) Zero() {
	if p == nil {
		return
	}
	for i := range p.artifacts {
		if p.artifacts[i].ownedSecret {
			zeroSecretBytes(p.artifacts[i].data)
		}
	}
}

func (p *preparedDeploy) WriteAll() error {
	if p == nil {
		return nil
	}
	for _, a := range p.artifacts {
		if err := atomicWriteFile(a.path, a.data, a.perm); err != nil {
			return fmt.Errorf("write %s %q: %w", a.label, a.path, err)
		}
	}
	return nil
}

func prepareDeployArtifacts(
	ctx context.Context,
	keyPEM, leafPEM, chainPEM, fullchainPEM []byte,
	deploy DeployConfig,
	resolver SecretResolver,
) (*preparedDeploy, error) {
	prep := &preparedDeploy{}
	failed := true
	defer func() {
		if failed {
			prep.Zero()
		}
	}()

	if p := strings.TrimSpace(deploy.CertPath); p != "" {
		prep.artifacts = append(prep.artifacts, deployArtifact{label: "cert_path", path: p, data: leafPEM, perm: 0644})
	}
	if p := strings.TrimSpace(deploy.ChainPath); p != "" {
		prep.artifacts = append(prep.artifacts, deployArtifact{label: "chain_path", path: p, data: chainPEM, perm: 0644})
	}
	if p := strings.TrimSpace(deploy.FullchainPath); p != "" {
		prep.artifacts = append(prep.artifacts, deployArtifact{label: "fullchain_path", path: p, data: fullchainPEM, perm: 0644})
	}
	if p := strings.TrimSpace(deploy.KeyPath); p != "" {
		prep.artifacts = append(prep.artifacts, deployArtifact{label: "key_path", path: p, data: keyPEM, perm: 0600})
	}
	if p := strings.TrimSpace(deploy.CombinedPath); p != "" {
		var combined bytes.Buffer
		combined.Write(bytes.TrimSpace(fullchainPEM))
		combined.WriteByte('\n')
		combined.Write(bytes.TrimSpace(keyPEM))
		combined.WriteByte('\n')
		prep.artifacts = append(prep.artifacts, deployArtifact{
			label:       "combined_path",
			path:        p,
			data:        combined.Bytes(),
			perm:        0600,
			ownedSecret: true,
		})
	}
	if p := strings.TrimSpace(deploy.P12Path); p != "" {
		pfxData, err := buildPKCS12(ctx, keyPEM, fullchainPEM, deploy.P12Password, deploy.P12Legacy, resolver)
		if err != nil {
			return nil, fmt.Errorf("encode p12_path %q: %w", p, err)
		}
		prep.artifacts = append(prep.artifacts, deployArtifact{
			label:       "p12_path",
			path:        p,
			data:        pfxData,
			perm:        0600,
			ownedSecret: true,
		})
	}

	failed = false
	return prep, nil
}

// DeployFiles pre-builds all requested deployment artifacts in memory (including
// combined PEM and PKCS#12) and writes each file using a temp-file + sync + rename.
// Keys, combined PEMs, and PKCS#12 bundles are strictly written with 0600 permissions
// (and restricted Windows NTFS DACLs).
func DeployFiles(
	ctx context.Context,
	keyPEM, leafPEM, chainPEM, fullchainPEM []byte,
	deploy DeployConfig,
	resolver SecretResolver,
) error {
	prep, err := prepareDeployArtifacts(ctx, keyPEM, leafPEM, chainPEM, fullchainPEM, deploy, resolver)
	if err != nil {
		return err
	}
	defer prep.Zero()
	return prep.WriteAll()
}

func buildPKCS12(
	ctx context.Context,
	keyPEM, fullchainPEM []byte,
	passwordRef string,
	legacy bool,
	resolver SecretResolver,
) ([]byte, error) {
	privKey, err := parsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key for PKCS#12: %w", err)
	}
	certs, err := parsePEMCerts(fullchainPEM)
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("parse certificate chain for PKCS#12: %w", err)
	}

	password := ""
	if strings.TrimSpace(passwordRef) != "" {
		pw, resErr := EnsureResolver(resolver).Resolve(ctx, passwordRef)
		if resErr != nil {
			return nil, fmt.Errorf("resolve p12_password: %w", resErr)
		}
		password = pw
	}

	enc := pkcs12.Modern
	if legacy {
		enc = pkcs12.Legacy
	}
	pfxData, err := enc.Encode(privKey, certs[0], certs[1:], password)
	if err != nil {
		return nil, fmt.Errorf("PKCS#12 encode failed: %w", err)
	}
	return pfxData, nil
}

// GeneratePrivateKey generates a new RSA or ECDSA key pair and returns both the
// crypto.Signer and its PKCS#8 PEM encoding.
func GeneratePrivateKey(alg string) (crypto.Signer, []byte, error) {
	var (
		signer crypto.Signer
		err    error
	)
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "ecdsa-p256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-2048":
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-4096":
		signer, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return nil, nil, fmt.Errorf("unsupported key algorithm %q", alg)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("generate %s private key: %w", alg, err)
	}
	keyPEM, err := marshalPrivateKeyPEM(signer)
	if err != nil {
		return nil, nil, err
	}
	return signer, keyPEM, nil
}

func marshalPrivateKeyPEM(signer crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, fmt.Errorf("marshal private key to PKCS#8: %w", err)
	}
	defer zeroSecretBytes(der)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

func parsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		upper := strings.ToUpper(strings.TrimSpace(block.Type))
		if upper == "CERTIFICATE" || upper == "EC PARAMETERS" {
			continue
		}
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if signer, ok := k.(crypto.Signer); ok {
				return signer, nil
			}
			return nil, fmt.Errorf("private key type %T does not implement crypto.Signer", k)
		}
		if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return k, nil
		}
		if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return k, nil
		}
		return nil, fmt.Errorf("unsupported or malformed PEM private key")
	}
	return nil, fmt.Errorf("no private key PEM block found")
}

// CreateCSR constructs a DER-encoded PKCS#10 Certificate Signing Request for domains.
func CreateCSR(key crypto.Signer, domains []string) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("CSR private key must not be nil")
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("CSR requires at least one domain")
	}
	var dnsNames []string
	var ipAddrs []net.IP
	cn := ""
	for _, raw := range domains {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		if ip := net.ParseIP(d); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			clean := strings.TrimSuffix(d, ".")
			dnsNames = append(dnsNames, clean)
			if cn == "" && len(clean) <= 64 {
				cn = clean
			}
		}
	}
	tmpl := &x509.CertificateRequest{
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}
	if cn != "" {
		tmpl.Subject = pkix.Name{CommonName: cn}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, fmt.Errorf("create PKCS#10 CSR: %w", err)
	}
	return der, nil
}

// EncodeCertChainPEM encodes a certificate chain into leaf, chain (intermediates), and fullchain PEM blocks.
func EncodeCertChainPEM(certs []*x509.Certificate) (leafPEM, chainPEM, fullchainPEM []byte) {
	if len(certs) == 0 {
		return nil, nil, nil
	}
	leafPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certs[0].Raw,
	})
	var chainBuf bytes.Buffer
	var fullBuf bytes.Buffer
	fullBuf.Write(leafPEM)
	for _, c := range certs[1:] {
		blk := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: c.Raw,
		})
		chainBuf.Write(blk)
		fullBuf.Write(blk)
	}
	return leafPEM, chainBuf.Bytes(), fullBuf.Bytes()
}

func parsePEMCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no CERTIFICATE PEM blocks found")
	}
	return certs, nil
}

func writeCertBundleDir(dir string, keyPEM, leafPEM, chainPEM, fullchainPEM []byte) error {
	if err := atomicWriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(dir, "cert.pem"), leafPEM, 0644); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(dir, "chain.pem"), chainPEM, 0644); err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(dir, "fullchain.pem"), fullchainPEM, 0644); err != nil {
		return err
	}
	return nil
}

func readCertBundleDir(dir string) (keyPEM, leafPEM, chainPEM, fullchainPEM []byte, err error) {
	keyPEM, err = os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	leafPEM, err = os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		zeroSecretBytes(keyPEM)
		return nil, nil, nil, nil, err
	}
	chainPEM, _ = os.ReadFile(filepath.Join(dir, "chain.pem"))
	fullchainPEM, err = os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		zeroSecretBytes(keyPEM)
		return nil, nil, nil, nil, err
	}
	return keyPEM, leafPEM, chainPEM, fullchainPEM, nil
}

func snapshotLiveToArchive(paths CertPaths, genName string) error {
	keyPEM, err := os.ReadFile(paths.PrivKey)
	if err != nil {
		return err
	}
	defer zeroSecretBytes(keyPEM)

	fullchainPEM, err := os.ReadFile(paths.Fullchain)
	if err != nil {
		return err
	}

	leafPEM, leafErr := os.ReadFile(paths.Cert)
	chainPEM, chainErr := os.ReadFile(paths.Chain)
	if (leafErr != nil && os.IsNotExist(leafErr)) || (chainErr != nil && os.IsNotExist(chainErr)) {
		if certs, parseErr := parsePEMCerts(fullchainPEM); parseErr == nil && len(certs) > 0 {
			derivedLeaf, derivedChain, _ := EncodeCertChainPEM(certs)
			if leafErr != nil && os.IsNotExist(leafErr) {
				leafPEM = derivedLeaf
				leafErr = nil
			}
			if chainErr != nil && os.IsNotExist(chainErr) {
				chainPEM = derivedChain
				chainErr = nil
			}
		}
	}
	if leafErr != nil {
		return leafErr
	}
	if chainErr != nil && !os.IsNotExist(chainErr) {
		return chainErr
	}

	genDir := filepath.Join(paths.ArchiveDir, genName)
	if err := ensureRestrictedDir(genDir, 0700); err != nil {
		return err
	}
	return writeCertBundleDir(genDir, keyPEM, leafPEM, chainPEM, fullchainPEM)
}

func makeGenerationID(prefix string) string {
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	genTimeMu.Lock()
	now := time.Now().UTC()
	if !now.After(lastGenTime) {
		now = lastGenTime.Add(time.Nanosecond)
	}
	lastGenTime = now
	genTimeMu.Unlock()

	ts := now.Format("20060102T150405.000000000Z")
	if prefix != "" {
		return prefix + "-" + ts + "-" + hex.EncodeToString(rnd[:])
	}
	return ts + "-" + hex.EncodeToString(rnd[:])
}

// WriteFileAtomic writes data to path via a temp file in the same directory with exact
// permissions (and protected Windows NTFS DACLs for restricted modes), fsyncs, and renames.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return atomicWriteFile(path, data, perm)
}

// atomicWriteFile writes data to a temporary file in the same directory with exact
// permissions set before writing payload bytes, syncs to disk, and renames into place.
func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	dirPerm := os.FileMode(0755)
	if perm&0077 == 0 {
		dirPerm = 0700
	}
	if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
		if err := os.MkdirAll(dir, dirPerm); err != nil {
			return fmt.Errorf("create parent directory %q: %w", dir, err)
		}
		if dirPerm&0007 == 0 {
			if err := restrictPathPermissions(dir, dirPerm, true); err != nil {
				return fmt.Errorf("restrict parent directory %q: %w", dir, err)
			}
		}
	} else if statErr != nil {
		return fmt.Errorf("inspect parent directory %q: %w", dir, statErr)
	}

	tmp, err := os.CreateTemp(dir, ".peep-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(perm); err != nil {
		cleanupTmp()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := restrictPathPermissions(tmpPath, perm, false); err != nil {
		cleanupTmp()
		return fmt.Errorf("restrict temp file permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanupTmp()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %q -> %q: %w", tmpPath, path, err)
	}
	if err := restrictPathPermissions(path, perm, false); err != nil {
		return fmt.Errorf("restrict target file permissions %q: %w", path, err)
	}
	return nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func formatCertSerial(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return fmt.Sprintf("%X", cert.SerialNumber)
}

func archiveMatchesBundle(genDir string, keyPEM, fullchainPEM []byte) bool {
	archFullchain, err := os.ReadFile(filepath.Join(genDir, "fullchain.pem"))
	if err != nil || !bytes.Equal(bytes.TrimSpace(archFullchain), bytes.TrimSpace(fullchainPEM)) {
		return false
	}
	archKey, err := os.ReadFile(filepath.Join(genDir, "privkey.pem"))
	if err != nil {
		return false
	}
	defer zeroSecretBytes(archKey)
	return bytes.Equal(bytes.TrimSpace(archKey), bytes.TrimSpace(keyPEM))
}

func liveKeyMatchesConfig(signer crypto.Signer, leaf *x509.Certificate, effectiveKeyAlg string) bool {
	if signer == nil || leaf == nil || leaf.PublicKey == nil {
		return false
	}
	sigPubDER, err1 := x509.MarshalPKIXPublicKey(signer.Public())
	leafPubDER, err2 := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err1 != nil || err2 != nil || !bytes.Equal(sigPubDER, leafPubDER) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(effectiveKeyAlg)) {
	case "", "ecdsa-p256":
		ek, ok := signer.(*ecdsa.PrivateKey)
		return ok && ek.Curve == elliptic.P256()
	case "ecdsa-p384":
		ek, ok := signer.(*ecdsa.PrivateKey)
		return ok && ek.Curve == elliptic.P384()
	case "rsa-2048":
		rk, ok := signer.(*rsa.PrivateKey)
		return ok && rk.N != nil && rk.N.BitLen() == 2048
	case "rsa-4096":
		rk, ok := signer.(*rsa.PrivateKey)
		return ok && rk.N != nil && rk.N.BitLen() == 4096
	default:
		return false
	}
}
