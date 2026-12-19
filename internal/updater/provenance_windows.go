package updater

import (
	"context"

	"github.com/bubbleofmoon/rdp-broker/internal/releaseverify"
)

func (u *Updater) verifyManifest(ctx context.Context, parent, tag, socksAddr string, manifest, bundle []byte) error {
	if u.opts.Role != RoleBroker {
		return u.verifyWithCLI(ctx, parent, tag, socksAddr, manifest, bundle)
	}
	// All published Windows dashboards, CLI updates and services update
	// the unified executable. Never retry a failed verification via PATH.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := releaseverify.Verify(u.opts.RepoOwner+"/"+u.opts.RepoName, tag, manifest, bundle); err != nil {
		return err
	}
	return ctx.Err()
}
