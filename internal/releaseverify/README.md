# Windows and Mac terminal release verification

The [published installers](../../REFERENCE.md#verified-installation) are the first trust decision. The release build stamps the raw and gzip digests for the Windows application in `install.ps1` and both Mac architectures in `install.sh` before signing the manifest. Each script checks the archive before decompression and the executable before launching it in verification mode. The Windows verifier can return its embedded login launcher on a pipe after successful verification for its own release. The installer checks that file against its own manifest entry and version before replacing any files. Later updates authenticate the manifest with the already installed program.

The original public GitHub release path is the only input to mirror selection. Signed redirect queries, credentials, custom repositories, installer scripts and update checks are excluded. Verification is identical regardless of the download host. A directly launched Windows download is itself the initial trust decision, so use the official EXE or verify its digest against the authenticated manifest before opening it.

[Sigstore Go](https://github.com/sigstore/sigstore-go) verifies the bundle locally. The same policy applies to the installer, dashboard, service update and command line. The official repository ID is pinned alongside its name. An explicit installer repository override selects a different publisher. The workflow must still be `.github/workflows/release.yml` on the exact release tag, signed by GitHub Actions on a GitHub-hosted runner.

## Trust material

`trusted_root.json` contains public verification material from [Sigstore's production TUF repository](https://tuf-repo-cdn.sigstore.dev/targets.json). It was obtained with the module-pinned Sigstore Go client on 2026-12-19 UTC. TUF targets metadata version 14 authenticates the 6,787-byte file with SHA-256 `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`.

For a rotation, use `github.com/sigstore/sigstore-go/pkg/tuf.DefaultClient()` in a clean environment and its `GetTarget("trusted_root.json")` method. Check both errors. Compare the returned bytes and digest against the authenticated TUF target entry. Review changed certificate authorities, log keys and validity intervals before replacing the file and updating this record. Ship overlapping trust material before a switch where possible. A verifier with outdated keys must fail closed. Users can bootstrap again from a newly reviewed installer.

## Regression checks

- `testdata/v0.6.2` contains the original public [manifest](https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.6.2/SHA256SUMS.txt) and [bundle](https://github.com/bubbleofmoon/rdp-broker/releases/download/v0.6.2/SHA256SUMS.txt.sigstore.json). Preserve their exact bytes.
- Run `go test ./internal/releaseverify` on any platform. On Windows, run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check.ps1 -Smoke` to cover the dashboard, installer, protected paths and missing GitHub CLI.
- `sh scripts/test_release_verification.sh` and `python3 -I scripts/test_mac_install.py` check the installer stamps. After signing, read-only Windows and Mac release jobs install the actual signed files. Publication also requires independent verification of the attestation and source commit.
