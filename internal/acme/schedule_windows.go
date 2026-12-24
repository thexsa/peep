//go:build windows

package acme

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func resolveWindowsSchtasks() (string, error) {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	trusted := filepath.Join(sysRoot, "System32", "schtasks.exe")
	return resolveSystemBinary("schtasks.exe", trusted)
}

// PlanSchedule builds a Windows Task Scheduler (schtasks.exe) installation plan.
func PlanSchedule(opts ScheduleOptions) (*SchedulePlan, error) {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return nil, err
	}
	schtasksBin, err := resolveWindowsSchtasks()
	if err != nil {
		sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		schtasksBin = filepath.Join(sysRoot, "System32", "schtasks.exe")
	}
	args := RenderSchtasksArgs(norm)
	cmd := append([]string{schtasksBin}, args...)
	return &SchedulePlan{
		Backend:     "schtasks",
		Platform:    runtime.GOOS,
		UnitName:    norm.UnitName,
		Commands:    [][]string{cmd},
		Description: fmt.Sprintf("Register Windows Scheduled Task %q", norm.UnitName),
	}, nil
}

// InstallSchedule creates or replaces the Windows Scheduled Task via schtasks.exe.
func InstallSchedule(ctx context.Context, opts ScheduleOptions) (*SchedulePlan, error) {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		return plan, nil
	}
	schtasksBin, err := resolveWindowsSchtasks()
	if err != nil {
		return plan, fmt.Errorf("resolve schtasks.exe: %w", err)
	}
	cmdArgs := plan.Commands[0]
	out, runErr := exec.CommandContext(ctx, schtasksBin, cmdArgs[1:]...).CombinedOutput()
	if runErr != nil {
		return plan, fmt.Errorf("schtasks create failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return plan, nil
}

// RemoveSchedule deletes the Windows Scheduled Task.
func RemoveSchedule(ctx context.Context, opts ScheduleOptions) error {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return err
	}
	schtasksBin, err := resolveWindowsSchtasks()
	if err != nil {
		return fmt.Errorf("resolve schtasks.exe: %w", err)
	}
	out, runErr := exec.CommandContext(ctx, schtasksBin, "/Delete", "/F", "/TN", norm.UnitName).CombinedOutput()
	if runErr != nil {
		return fmt.Errorf("schtasks delete failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return nil
}

// ScheduleStatus queries Windows Task Scheduler for the managed task.
func ScheduleStatus(ctx context.Context, opts ScheduleOptions) (*ScheduleStatusInfo, error) {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return nil, err
	}
	info := &ScheduleStatusInfo{
		Backend:    "schtasks",
		Platform:   runtime.GOOS,
		UnitName:   norm.UnitName,
		ConfigPath: opts.ConfigPath,
	}
	schtasksBin, err := resolveWindowsSchtasks()
	if err != nil {
		info.Detail = err.Error()
		return info, nil
	}
	out, runErr := exec.CommandContext(ctx, schtasksBin, "/Query", "/TN", norm.UnitName, "/FO", "LIST").CombinedOutput()
	if runErr == nil {
		info.Installed = true
		text := string(out)
		info.Active = !strings.Contains(strings.ToLower(text), "disabled")
		info.Detail = strings.TrimSpace(text)
	} else {
		info.Detail = strings.TrimSpace(string(out))
	}
	return info, nil
}
