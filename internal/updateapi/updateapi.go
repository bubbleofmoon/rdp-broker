// Package updateapi defines the release-update contract shared between the
// interactive TUI and concrete updater implementations without pulling release
// verification dependencies into the TUI package graph.
package updateapi

import "context"

// BinaryRole identifies which executable is being checked or updated.
type BinaryRole string

const (
	RoleClient BinaryRole = "client"
	RoleServer BinaryRole = "server"
	RoleBroker BinaryRole = "broker"
)

// BinaryName returns the executable name used in release assets and -version.
func (role BinaryRole) BinaryName() string {
	if role == RoleBroker {
		return "rdp-broker"
	}
	return "rdp-broker-" + string(role)
}

// CheckResult summarizes the outcome of a release check.
type CheckResult struct {
	CurrentVersion  string
	LatestVersion   string
	ReleaseURL      string
	UpdateAvailable bool
	LauncherRepair  bool
	IsDev           bool
	FromCache       bool
	UsedFallback    bool
}

// UpdateResult summarizes the outcome of an Update run.
type UpdateResult struct {
	CurrentVersion string
	LatestVersion  string
	Updated        bool
	LauncherOnly   bool
	TargetPath     string
	BackupPath     string
	UsedFallback   bool
}

// Service checks for GitHub Releases and performs verified self-updates.
type Service interface {
	Check(ctx context.Context, socksAddr string, force bool) (CheckResult, error)
	Update(ctx context.Context, socksAddr, expectedVersion string) (UpdateResult, error)
}
