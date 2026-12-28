# Download and build TerraTrack

You can install TerraTrack either by downloading a signed pre-built binary from [GitHub Releases](https://github.com/alexno10/TerraTrack/releases) (no Go toolchain required) or by building from source with [Go 1.25 or later](https://go.dev/dl/).

## Download signed release binaries

Pre-built static archives are published on [GitHub Releases](https://github.com/alexno10/TerraTrack/releases) for `linux`, `darwin`, and `windows` on both `amd64` and `arm64`, together with `checksums.txt` and a keyless Sigstore Cosign bundle (`checksums.txt.sigstore.json`).

Verify the signature and SHA-256 checksum before extracting and running the binary:

```bash
VERSION=v0.2.0
ARCHIVE="terratrack_${VERSION#v}_linux_amd64.tar.gz"
BASE_URL="https://github.com/alexno10/TerraTrack/releases/download/${VERSION}"

# 1. Download archive, checksums, and Sigstore Cosign bundle
curl -fsSLO "${BASE_URL}/${ARCHIVE}"
curl -fsSLO "${BASE_URL}/checksums.txt"
curl -fsSLO "${BASE_URL}/checksums.txt.sigstore.json"

# 2. Verify checksums.txt against the official release workflow OIDC identity
cosign verify-blob \
  --certificate-identity "https://github.com/alexno10/TerraTrack/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --bundle checksums.txt.sigstore.json \
  checksums.txt

# 3. Verify the downloaded archive SHA-256 checksum
sha256sum --check --ignore-missing checksums.txt

# 4. Extract and install to ~/.local/bin
mkdir -p "$HOME/.local/bin"
tar -xzf "${ARCHIVE}" terratrack
install -m 755 ./terratrack "$HOME/.local/bin/terratrack"
terratrack version
```

- On **macOS**, use `darwin_arm64` or `darwin_amd64` in `ARCHIVE`, and replace `sha256sum --check --ignore-missing checksums.txt` with `shasum -a 256 -c --ignore-missing checksums.txt`.
- On **Windows**, download `terratrack_${VERSION#v}_windows_amd64.zip` (or `windows_arm64.zip`), verify `checksums.txt.sigstore.json` with `cosign verify-blob`, compare `Get-FileHash` (SHA256) against `checksums.txt`, and extract `terratrack.exe`.
- See [RELEASING.md](../../RELEASING.md#verifying-a-published-release-end-users) for full release signing and verification details.

## Install with curl

The [installer](../../install.sh) downloads a source archive, builds TerraTrack locally with [Go 1.25 or later](https://go.dev/dl/), and installs the binary in `/usr/bin` by default. It requires `go`, `curl`, `tar`, and a POSIX shell.

```bash
curl -fsSL https://raw.githubusercontent.com/alexno10/TerraTrack/main/install.sh | sh
terratrack version
```

The installer may request `sudo` to write to `/usr/bin`. To install without administrator privileges, set `INSTALL_DIR` to a user-writable directory.

## Choose a custom install location

Download and inspect the script before running it:

```bash
curl -fsSL https://raw.githubusercontent.com/alexno10/TerraTrack/main/install.sh -o install.sh
cat install.sh
```

Install into `~/.local/bin` and ensure it is on your `PATH`:

```bash
INSTALL_DIR="$HOME/.local/bin" sh install.sh
export PATH="$HOME/.local/bin:$PATH"
terratrack version
```

Add the `export PATH=...` line to your shell profile (`~/.bashrc`, `~/.zshrc`, etc.) to keep it across sessions.

## Choose a source revision

The installer builds `main` by default. Set `TERRATRACK_REF` to a release tag (such as `v0.2.0`), branch, or commit SHA for reproducible installs:

```bash
TERRATRACK_REF="v0.2.0" INSTALL_DIR="$HOME/.local/bin" sh install.sh
```

## Install with a GitHub token

When installing from a private fork (`TERRATRACK_REPO=org/TerraTrack`) or avoiding unauthenticated GitHub rate limits, pass `GITHUB_TOKEN` to `install.sh`:

```bash
GITHUB_TOKEN="$(gh auth token)" INSTALL_DIR="$HOME/.local/bin" sh install.sh
```

## Build from source

With Git and Go `1.25+` installed, clone the repository and build locally.

### Linux and macOS

```bash
git clone https://github.com/alexno10/TerraTrack.git
cd TerraTrack
go build -mod=readonly -trimpath -o terratrack .
./terratrack version
```

Install the built binary to `~/.local/bin`:

```bash
mkdir -p "$HOME/.local/bin"
install -m 755 ./terratrack "$HOME/.local/bin/terratrack"
export PATH="$HOME/.local/bin:$PATH"
terratrack version
```

### Windows (PowerShell)

```powershell
git clone https://github.com/alexno10/TerraTrack.git
cd TerraTrack
go build -mod=readonly -trimpath -o terratrack.exe .
.\terratrack.exe version
```

### Install with `go install`

With Go `1.25` or later:

```bash
go install github.com/alexno10/TerraTrack@v0.2.0
```

[Shell completion and updates](../installation.md#shell-completion) | [Back to README](../../README.md)
