//go:build !linux && !darwin && !windows

package acme

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

func resolvePOSIXCrontab() (string, error) {
	return resolveSystemBinary("crontab", "/usr/bin/crontab", "/bin/crontab")
}

// PlanSchedule builds a POSIX crontab schedule plan for AIX, BSD, and other Unix systems.
func PlanSchedule(opts ScheduleOptions) (*SchedulePlan, error) {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return nil, err
	}
	crontabBin, cErr := resolvePOSIXCrontab()
	if cErr != nil {
		crontabBin = "/usr/bin/crontab"
	}
	entry := RenderCronEntry(norm)
	return &SchedulePlan{
		Backend:     "cron",
		Platform:    runtime.GOOS,
		UnitName:    norm.UnitName,
		Commands:    [][]string{{crontabBin, "-"}},
		Description: fmt.Sprintf("Install POSIX crontab entry: %s", entry),
	}, nil
}

// InstallSchedule inserts or updates the managed POSIX crontab entry.
func InstallSchedule(ctx context.Context, opts ScheduleOptions) (*SchedulePlan, error) {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		return plan, nil
	}
	crontabBin, err := resolvePOSIXCrontab()
	if err != nil {
		return plan, fmt.Errorf("resolve crontab: %w", err)
	}
	norm, _ := normalizeScheduleOptions(opts)
	lines, err := readPOSIXCrontab(ctx)
	if err != nil {
		return plan, err
	}
	marker := cronMarker(norm.UnitName)
	var updated []string
	for _, line := range lines {
		if !strings.Contains(line, marker) {
			updated = append(updated, line)
		}
	}
	updated = append(updated, RenderCronEntry(norm))
	cmd := exec.CommandContext(ctx, crontabBin, "-")
	cmd.Stdin = bytes.NewBufferString(strings.Join(updated, "\n") + "\n")
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return plan, fmt.Errorf("crontab install failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return plan, nil
}

// RemoveSchedule removes the managed POSIX crontab entry.
func RemoveSchedule(ctx context.Context, opts ScheduleOptions) error {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return err
	}
	crontabBin, err := resolvePOSIXCrontab()
	if err != nil {
		return fmt.Errorf("resolve crontab: %w", err)
	}
	lines, err := readPOSIXCrontab(ctx)
	if err != nil {
		return err
	}
	marker := cronMarker(norm.UnitName)
	var kept []string
	for _, line := range lines {
		if !strings.Contains(line, marker) {
			kept = append(kept, line)
		}
	}
	payload := ""
	if len(kept) > 0 {
		payload = strings.Join(kept, "\n") + "\n"
	}
	cmd := exec.CommandContext(ctx, crontabBin, "-")
	cmd.Stdin = bytes.NewBufferString(payload)
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return fmt.Errorf("crontab update failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return nil
}

// ScheduleStatus inspects the user's POSIX crontab for the managed entry.
func ScheduleStatus(ctx context.Context, opts ScheduleOptions) (*ScheduleStatusInfo, error) {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return nil, err
	}
	info := &ScheduleStatusInfo{
		Backend:    "cron",
		Platform:   runtime.GOOS,
		UnitName:   norm.UnitName,
		ConfigPath: opts.ConfigPath,
	}
	lines, err := readPOSIXCrontab(ctx)
	if err != nil {
		info.Detail = err.Error()
		return info, nil
	}
	marker := cronMarker(norm.UnitName)
	for _, line := range lines {
		if strings.Contains(line, marker) {
			info.Installed = true
			info.Active = true
			info.Detail = strings.TrimSpace(line)
			break
		}
	}
	return info, nil
}

func readPOSIXCrontab(ctx context.Context) ([]string, error) {
	crontabBin, err := resolvePOSIXCrontab()
	if err != nil {
		return nil, fmt.Errorf("resolve crontab: %w", err)
	}
	out, err := exec.CommandContext(ctx, crontabBin, "-l").CombinedOutput()
	if err != nil {
		lower := strings.ToLower(string(out))
		if strings.Contains(lower, "no crontab") || strings.Contains(lower, "cannot open") {
			return nil, nil
		}
		return nil, fmt.Errorf("crontab -l failed: %w", err)
	}
	raw := strings.TrimRight(string(out), "\n")
	if raw == "" {
		return nil, nil
	}
	return strings.Split(raw, "\n"), nil
}
