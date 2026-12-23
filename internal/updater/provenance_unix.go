//go:build !windows && !darwin

package updater

import "context"

func (u *Updater) verifyManifest(ctx context.Context, parent, tag, socksAddr string, manifest, bundle []byte) error {
	return u.verifyWithCLI(ctx, parent, tag, socksAddr, manifest, bundle)
}
