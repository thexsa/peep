//go:build linux

package acme

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func resolveLinuxSystemctl() (string, error) {
	return resolveSystemBinary("systemctl", "/usr/bin/systemctl", "/bin/systemctl")
}

func resolveLinuxCrontab() (string, error) {
	return resolveSystemBinary("crontab", "/usr/bin/crontab", "/bin/crontab")
}

// PlanSchedule builds a Linux systemd timer plan (or POSIX crontab plan when systemd is unavailable).
func PlanSchedule(opts ScheduleOptions) (*SchedulePlan, error) {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return nil, err
	}

	if systemctlBin, lookErr := resolveLinuxSystemctl(); lookErr == nil {
		unitDir := ""
		ctlPrefix := []string{systemctlBin}
		isSystemWide := norm.SystemWide && !norm.UserMode
		if isSystemWide {
			norm.UserMode = false
			unitDir = "/etc/systemd/system"
		} else {
			norm.UserMode = true
			norm.SystemWide = false
			home, homeErr := os.UserHomeDir()
			if homeErr != nil || strings.TrimSpace(home) == "" {
				return nil, fmt.Errorf("determine home directory for user systemd unit: %w", homeErr)
			}
			unitDir = filepath.Join(home, ".config", "systemd", "user")
			ctlPrefix = []string{systemctlBin, "--user"}
		}

		servicePath := filepath.Join(unitDir, norm.UnitName+".service")
		timerPath := filepath.Join(unitDir, norm.UnitName+".timer")

		desc := fmt.Sprintf("Install systemd timer %s.timer in %s", norm.UnitName, unitDir)
		if !norm.UserMode && norm.ServiceUser != "" {
			if norm.ServiceGroup != "" {
				desc += fmt.Sprintf(" (User=%s, Group=%s)", norm.ServiceUser, norm.ServiceGroup)
			} else {
				desc += fmt.Sprintf(" (User=%s)", norm.ServiceUser)
			}
		}

		return &SchedulePlan{
			Backend:  "systemd",
			Platform: runtime.GOOS,
			UnitName: norm.UnitName,
			Files: []ScheduleFile{
				{Path: servicePath, Content: RenderSystemdService(norm), Mode: 0644},
				{Path: timerPath, Content: RenderSystemdTimer(norm), Mode: 0644},
			},
			Commands: [][]string{
				append(append([]string(nil), ctlPrefix...), "daemon-reload"),
				append(append([]string(nil), ctlPrefix...), "enable", "--now", norm.UnitName+".timer"),
			},
			Description: desc,
		}, nil
	}

	crontabBin, err := resolveLinuxCrontab()
	if err != nil {
		crontabBin = "crontab"
	}
	return &SchedulePlan{
		Backend:     "cron",
		Platform:    runtime.GOOS,
		UnitName:    norm.UnitName,
		Commands:    [][]string{{crontabBin, "-"}},
		Description: fmt.Sprintf("Install crontab entry: %s", RenderCronEntry(norm)),
	}, nil
}

// InstallSchedule installs the systemd service/timer (or crontab entry on non-systemd Linux).
func InstallSchedule(ctx context.Context, opts ScheduleOptions) (*SchedulePlan, error) {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		return plan, nil
	}

	if plan.Backend == "systemd" {
		for _, f := range plan.Files {
			if err := atomicWriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
				return plan, fmt.Errorf("write systemd unit %q: %w", f.Path, err)
			}
		}
		for _, args := range plan.Commands {
			cmd := exec.CommandContext(ctx, args[0], args[1:]...)
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				return plan, fmt.Errorf("command %q failed: %w (%s)", strings.Join(args, " "), runErr, strings.TrimSpace(string(out)))
			}
		}
		return plan, nil
	}

	norm, _ := normalizeScheduleOptions(opts)
	if err := upsertCrontabEntry(ctx, norm.UnitName, RenderCronEntry(norm)); err != nil {
		return plan, err
	}
	return plan, nil
}

// RemoveSchedule disables and removes the systemd timer/service or managed crontab entry.
func RemoveSchedule(ctx context.Context, opts ScheduleOptions) error {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return err
	}
	if plan.Backend == "systemd" {
		systemctlBin, sErr := resolveLinuxSystemctl()
		if sErr != nil {
			return fmt.Errorf("resolve systemctl: %w", sErr)
		}
		ctlArgs := []string{"disable", "--now", plan.UnitName + ".timer"}
		reloadArgs := []string{"daemon-reload"}
		if !opts.SystemWide || opts.UserMode {
			ctlArgs = append([]string{"--user"}, ctlArgs...)
			reloadArgs = append([]string{"--user"}, reloadArgs...)
		}
		_ = exec.CommandContext(ctx, systemctlBin, ctlArgs...).Run()
		var firstErr error
		for _, f := range plan.Files {
			if rmErr := os.Remove(f.Path); rmErr != nil && !os.IsNotExist(rmErr) && firstErr == nil {
				firstErr = fmt.Errorf("remove systemd unit %q: %w", f.Path, rmErr)
			}
		}
		_ = exec.CommandContext(ctx, systemctlBin, reloadArgs...).Run()
		return firstErr
	}
	return removeCrontabEntry(ctx, plan.UnitName)
}

// ScheduleStatus checks whether the systemd timer or crontab entry is installed and active.
func ScheduleStatus(ctx context.Context, opts ScheduleOptions) (*ScheduleStatusInfo, error) {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return nil, err
	}
	info := &ScheduleStatusInfo{
		Backend:    plan.Backend,
		Platform:   runtime.GOOS,
		UnitName:   plan.UnitName,
		ConfigPath: opts.ConfigPath,
	}

	if plan.Backend == "systemd" {
		if len(plan.Files) >= 2 && fileExists(plan.Files[1].Path) {
			info.Installed = true
		}
		systemctlBin, sErr := resolveLinuxSystemctl()
		if sErr != nil {
			info.Detail = sErr.Error()
			return info, nil
		}
		args := []string{"is-active", plan.UnitName + ".timer"}
		if !opts.SystemWide || opts.UserMode {
			args = append([]string{"--user"}, args...)
		}
		out, runErr := exec.CommandContext(ctx, systemctlBin, args...).CombinedOutput()
		state := strings.TrimSpace(string(out))
		info.Active = runErr == nil && state == "active"
		info.Detail = state
		return info, nil
	}

	lines, err := readCrontabLines(ctx)
	if err != nil {
		info.Detail = err.Error()
		return info, nil
	}
	marker := cronMarker(plan.UnitName)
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

func readCrontabLines(ctx context.Context) ([]string, error) {
	crontabBin, err := resolveLinuxCrontab()
	if err != nil {
		return nil, fmt.Errorf("resolve crontab: %w", err)
	}
	out, err := exec.CommandContext(ctx, crontabBin, "-l").CombinedOutput()
	if err != nil {
		lower := strings.ToLower(string(out))
		if strings.Contains(lower, "no crontab") {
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

func upsertCrontabEntry(ctx context.Context, unitName, entry string) error {
	crontabBin, err := resolveLinuxCrontab()
	if err != nil {
		return fmt.Errorf("resolve crontab: %w", err)
	}
	lines, err := readCrontabLines(ctx)
	if err != nil {
		return err
	}
	marker := cronMarker(unitName)
	var updated []string
	for _, line := range lines {
		if !strings.Contains(line, marker) {
			updated = append(updated, line)
		}
	}
	updated = append(updated, entry)
	payload := strings.Join(updated, "\n") + "\n"
	cmd := exec.CommandContext(ctx, crontabBin, "-")
	cmd.Stdin = bytes.NewBufferString(payload)
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return fmt.Errorf("crontab install failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeCrontabEntry(ctx context.Context, unitName string) error {
	crontabBin, err := resolveLinuxCrontab()
	if err != nil {
		return fmt.Errorf("resolve crontab: %w", err)
	}
	lines, err := readCrontabLines(ctx)
	if err != nil {
		return err
	}
	marker := cronMarker(unitName)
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
