# Download and build TerraTrack

The [installer](../../install.sh) downloads a source archive, builds TerraTrack locally with [Go 1.24 or later](https://go.dev/dl/), and installs the binary in `/usr/bin` by default. It requires `go`, `curl`, `tar`, and a POSIX shell.

## Install with curl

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

The installer builds `main` by default. Set `TERRATRACK_REF` to a tag, branch, or commit SHA for reproducible installs:

```bash
TERRATRACK_REF="$(git rev-parse HEAD)" INSTALL_DIR="$HOME/.local/bin" sh install.sh
```

## Install with a GitHub token

When installing from a private fork (`TERRATRACK_REPO=org/TerraTrack`) or avoiding unauthenticated GitHub rate limits, pass `GITHUB_TOKEN` to `install.sh`:

```bash
GITHUB_TOKEN="$(gh auth token)" INSTALL_DIR="$HOME/.local/bin" sh install.sh
```

## Build from source

With Git and Go `1.24+` installed, clone the repository and build locally.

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

With Go `1.24` or later:

```bash
go install github.com/alexno10/TerraTrack@latest
```

[Shell completion and updates](../installation.md#shell-completion) | [Back to README](../../README.md)
