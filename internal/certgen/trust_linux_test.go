//go:build linux

package certgen

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectLinuxTrustBackendWith(t *testing.T) {
	cases := []struct {
		name      string
		dirs      map[string]bool
		bins      map[string]bool
		wantDir   string
		wantExt   string
		wantCmd0  string
		wantFound bool
	}{
		{
			name:      "debian-ubuntu",
			dirs:      map[string]bool{"/usr/local/share/ca-certificates": true},
			wantDir:   "/usr/local/share/ca-certificates",
			wantExt:   ".crt",
			wantCmd0:  "update-ca-certificates",
			wantFound: true,
		},
		{
			name:      "rhel-fedora",
			dirs:      map[string]bool{"/etc/pki/ca-trust/source/anchors": true},
			wantDir:   "/etc/pki/ca-trust/source/anchors",
			wantExt:   ".pem",
			wantCmd0:  "update-ca-trust",
			wantFound: true,
		},
		{
			name:      "suse",
			dirs:      map[string]bool{"/etc/pki/trust/anchors": true},
			bins:      map[string]bool{"update-ca-certificates": true},
			wantDir:   "/etc/pki/trust/anchors",
			wantExt:   ".pem",
			wantCmd0:  "update-ca-certificates",
			wantFound: true,
		},
		{
			name:      "arch",
			dirs:      map[string]bool{"/etc/ca-certificates/trust-source/anchors": true},
			wantDir:   "/etc/ca-certificates/trust-source/anchors",
			wantExt:   ".crt",
			wantCmd0:  "update-ca-trust",
			wantFound: true,
		},
		{
			name:      "unknown",
			wantFound: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, ok := detectLinuxTrustBackendWith(
				func(p string) bool { return tc.dirs[p] },
				func(bin string) bool { return tc.bins[bin] },
			)
			if ok != tc.wantFound {
				t.Fatalf("ok=%v, want %v", ok, tc.wantFound)
			}
			if !ok {
				return
			}
			if b.anchorDir != tc.wantDir || b.ext != tc.wantExt || b.installCmd[0] != tc.wantCmd0 {
				t.Errorf("got %+v, want dir=%s ext=%s cmd0=%s", b, tc.wantDir, tc.wantExt, tc.wantCmd0)
			}
		})
	}
}

func TestLinuxTrust_RejectsUserStoreAndRollsBackOnCommandFailure(t *testing.T) {
	if err := validateLinuxTrustOptions(TrustOptions{UserStore: true}); err == nil {
		t.Fatal("expected validateLinuxTrustOptions(UserStore=true) to return error on Linux")
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "peep-test-ca.crt")
	newPEM := []byte("-----BEGIN CERTIFICATE-----\nNEW\n-----END CERTIFICATE-----\n")
	action := &TrustAction{
		OS:         "linux",
		Store:      "test",
		TargetPath: target,
		Command:    []string{"/usr/sbin/update-ca-certificates"},
	}

	// Fresh install failure must remove the written anchor so no orphan remains.
	_, err := installLinuxTrustWithRunner(action, newPEM, func([]string) error {
		return errors.New("update-ca-certificates failed")
	})
	if err == nil {
		t.Fatal("expected runner error to propagate")
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("expected orphan anchor %s to be removed on failure, stat err=%v", target, statErr)
	}

	// Re-install failure must restore the previous anchor contents cleanly.
	oldPEM := []byte("-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(target, oldPEM, 0o644); err != nil {
		t.Fatalf("WriteFile(old): %v", err)
	}
	_, err = installLinuxTrustWithRunner(action, newPEM, func([]string) error {
		return errors.New("update-ca-certificates failed")
	})
	if err == nil {
		t.Fatal("expected runner error to propagate on reinstall")
	}
	got, readErr := os.ReadFile(target)
	if readErr != nil || !bytes.Equal(got, oldPEM) {
		t.Fatalf("expected previous anchor to be restored, err=%v got=%q", readErr, got)
	}

	// Uninstall failure must restore the deleted anchor so OS trust bundle stays in sync.
	_, err = uninstallLinuxTrustWithRunner(action, func([]string) error {
		return errors.New("update-ca-certificates --fresh failed")
	})
	if err == nil {
		t.Fatal("expected uninstall runner error to propagate")
	}
	gotAfterFailedUninstall, readErr := os.ReadFile(target)
	if readErr != nil || !bytes.Equal(gotAfterFailedUninstall, oldPEM) {
		t.Fatalf("expected deleted anchor to be restored after uninstall command failure, err=%v got=%q", readErr, gotAfterFailedUninstall)
	}

	// Successful uninstall removes the anchor cleanly.
	if _, err := uninstallLinuxTrustWithRunner(action, func([]string) error { return nil }); err != nil {
		t.Fatalf("expected clean uninstall to succeed, got: %v", err)
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("expected anchor %s to remain removed after successful uninstall, stat err=%v", target, statErr)
	}
}
