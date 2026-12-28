//go:build darwin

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

func launchdLabel(unitName string) string {
	return "io.github.thexsa." + unitName
}

func resolveDarwinLaunchctl() (string, error) {
	return resolveSystemBinary("launchctl", "/bin/launchctl", "/usr/bin/launchctl")
}

// PlanSchedule builds a macOS launchd LaunchAgent or LaunchDaemon plist installation plan.
func PlanSchedule(opts ScheduleOptions) (*SchedulePlan, error) {
	norm, err := normalizeScheduleOptions(opts)
	if err != nil {
		return nil, err
	}
	label := launchdLabel(norm.UnitName)
	var plistDir string
	if norm.SystemWide && !norm.UserMode {
		plistDir = "/Library/LaunchDaemons"
	} else {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil || strings.TrimSpace(home) == "" {
			return nil, fmt.Errorf("determine home directory for LaunchAgents: %w", homeErr)
		}
		plistDir = filepath.Join(home, "Library", "LaunchAgents")
	}
	plistPath := filepath.Join(plistDir, label+".plist")

	launchctlBin, lErr := resolveDarwinLaunchctl()
	if lErr != nil {
		launchctlBin = "/bin/launchctl"
	}

	return &SchedulePlan{
		Backend:  "launchd",
		Platform: runtime.GOOS,
		UnitName: label,
		Files: []ScheduleFile{
			{Path: plistPath, Content: RenderLaunchdPlist(label, norm), Mode: 0644},
		},
		Commands: [][]string{
			{launchctlBin, "unload", plistPath},
			{launchctlBin, "load", "-w", plistPath},
		},
		Description: fmt.Sprintf("Install launchd plist %s", plistPath),
	}, nil
}

// InstallSchedule writes the launchd plist and loads it with launchctl.
func InstallSchedule(ctx context.Context, opts ScheduleOptions) (*SchedulePlan, error) {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun {
		return plan, nil
	}
	launchctlBin, err := resolveDarwinLaunchctl()
	if err != nil {
		return plan, fmt.Errorf("resolve launchctl: %w", err)
	}
	for _, f := range plan.Files {
		if err := atomicWriteFile(f.Path, []byte(f.Content), os.FileMode(f.Mode)); err != nil {
			return plan, fmt.Errorf("write launchd plist %q: %w", f.Path, err)
		}
	}
	// Best-effort unload prior version, then load
	_ = exec.CommandContext(ctx, launchctlBin, "unload", plan.Files[0].Path).Run()
	if out, runErr := exec.CommandContext(ctx, launchctlBin, "load", "-w", plan.Files[0].Path).CombinedOutput(); runErr != nil {
		return plan, fmt.Errorf("launchctl load failed: %w (%s)", runErr, strings.TrimSpace(string(out)))
	}
	return plan, nil
}

// RemoveSchedule unloads and removes the launchd plist.
func RemoveSchedule(ctx context.Context, opts ScheduleOptions) error {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return err
	}
	launchctlBin, err := resolveDarwinLaunchctl()
	if err != nil {
		return fmt.Errorf("resolve launchctl: %w", err)
	}
	if len(plan.Files) > 0 {
		_ = exec.CommandContext(ctx, launchctlBin, "unload", "-w", plan.Files[0].Path).Run()
		if rmErr := os.Remove(plan.Files[0].Path); rmErr != nil && !os.IsNotExist(rmErr) {
			return rmErr
		}
	}
	return nil
}

// ScheduleStatus checks whether the launchd plist exists and is registered with launchctl.
func ScheduleStatus(ctx context.Context, opts ScheduleOptions) (*ScheduleStatusInfo, error) {
	plan, err := PlanSchedule(opts)
	if err != nil {
		return nil, err
	}
	info := &ScheduleStatusInfo{
		Backend:    "launchd",
		Platform:   runtime.GOOS,
		UnitName:   plan.UnitName,
		ConfigPath: opts.ConfigPath,
	}
	if len(plan.Files) > 0 && fileExists(plan.Files[0].Path) {
		info.Installed = true
	}
	launchctlBin, err := resolveDarwinLaunchctl()
	if err != nil {
		info.Detail = err.Error()
		return info, nil
	}
	out, runErr := exec.CommandContext(ctx, launchctlBin, "list", plan.UnitName).CombinedOutput()
	if runErr == nil {
		info.Active = true
		info.Detail = "loaded in launchd"
	} else {
		info.Detail = strings.TrimSpace(string(out))
	}
	return info, nil
}
