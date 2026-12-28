# Releasing TerraTrack

TerraTrack publishes signed, cross-compiled release archives via [GoReleaser](.goreleaser.yaml) and keyless [Sigstore Cosign](https://docs.sigstore.dev/) inside GitHub Actions ([.github/workflows/release.yml](.github/workflows/release.yml)).

## Versioning Policy

TerraTrack follows [Semantic Versioning](https://semver.org/):

- `v0.x.y`: Pre-1.0 releases. Minor bumps (`v0.2.0`) introduce new assurance capabilities, input adapters, or report formats while keeping existing JSON `v1` fields backward compatible. Patch bumps (`v0.2.1`) contain bug fixes and security patches.
- `vX.Y.Z`: Stable releases once `v1.0.0` is reached.

## Pre-Release Checklist

Run every verification gate on a clean `main` branch before tagging:

```bash
# 1. Confirm formatting, module integrity, static analysis, and race tests
test -z "$(gofmt -l .)"
go mod verify
go vet ./...
go test -mod=readonly -race -count=1 ./...

# 2. Check for known Go vulnerabilities
govulncheck ./...

# 3. Validate GoReleaser configuration and snapshot build (optional locally)
goreleaser check
goreleaser release --snapshot --clean --skip=sign
```

Verify also that:

1. `DefaultVersion` in `internal/cli/root.go` matches the upcoming release version (without the `v` prefix).
2. All workflows in `.github/workflows/ci.yml` and `.github/workflows/codeql.yml` are green on `main`.
3. `README.md`, `docs/`, and `action.yml` reflect any new flags, rules, or IAM permissions.

## Creating and Publishing a Release

1. Ensure your local `main` branch is up to date and clean:

```bash
git checkout main
git pull --ff-only origin main
git status --short
```

2. Create an annotated tag and push it to GitHub:

```bash
VERSION=v0.2.0
git tag -a "$VERSION" -m "Release $VERSION"
git push origin "$VERSION"
```

3. Monitor the **Release** workflow in GitHub Actions (`.github/workflows/release.yml`). It runs with least-privilege `contents: write` and `id-token: write` permissions to:
   - Build static (`CGO_ENABLED=0`, `-trimpath`, `-mod=readonly`) binaries for `linux`, `darwin`, and `windows` across `amd64` and `arm64`, embedding `DefaultVersion`, `BuildCommit`, and `BuildDate` via `-ldflags`.
   - Package `.tar.gz` (Linux/macOS) and `.zip` (Windows) archives with `LICENSE` and `README.md`.
   - Generate `checksums.txt` (SHA-256).
   - Sign `checksums.txt` using keyless Sigstore OIDC (`cosign sign-blob --bundle=checksums.txt.sigstore.json checksums.txt --yes`), producing a transparency-logged `checksums.txt.sigstore.json` bundle.
   - Publish the GitHub Release with all archives, `checksums.txt`, and `checksums.txt.sigstore.json`.

## Verifying a Published Release (End Users)

Every release archive can be verified cryptographically against GitHub Actions' OIDC identity before executing the binary:

```bash
VERSION=v0.2.0
ARCHIVE="terratrack_${VERSION#v}_linux_amd64.tar.gz"
BASE_URL="https://github.com/alexno10/TerraTrack/releases/download/${VERSION}"

# 1. Download archive, checksums, and Sigstore bundle
curl -fsSLO "${BASE_URL}/${ARCHIVE}"
curl -fsSLO "${BASE_URL}/checksums.txt"
curl -fsSLO "${BASE_URL}/checksums.txt.sigstore.json"

# 2. Verify the Cosign Sigstore bundle against the official release workflow
cosign verify-blob \
  --certificate-identity "https://github.com/alexno10/TerraTrack/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 3. Verify the downloaded archive SHA-256 checksum
sha256sum --check --ignore-missing checksums.txt
```

On macOS, replace `sha256sum --check --ignore-missing checksums.txt` with `shasum -a 256 -c --ignore-missing checksums.txt`.

## Handling a Broken Release

Never force-move or silently overwrite a published tag, because Go module proxy caches (`proxy.golang.org`) and Sigstore transparency logs are immutable. If a regression is discovered after tagging:

1. Mark the broken GitHub Release as a pre-release or add a prominent warning note in its release body.
2. Fix the issue on `main` and publish the next patch version (for example, `v0.2.1`).
3. If a critical vulnerability affects an old version, add a `retract` directive in `go.mod` when releasing the patched version.
