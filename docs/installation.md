# Install and update TerraTrack

The [download guide](installation/download-guide.md) covers signed pre-built GitHub Release binaries (no Go toolchain required), the `install.sh` source installer, custom install directories, pinned revisions, `go install`, and building from source. Source builds require [Go 1.25 or later](https://go.dev/dl/).

- [Download signed release binaries (GitHub Releases + Cosign / SHA-256)](installation/download-guide.md#download-signed-release-binaries)
- [Install with curl (`install.sh`)](installation/download-guide.md#install-with-curl)
- [Choose a custom install location](installation/download-guide.md#choose-a-custom-install-location)
- [Choose a source revision](installation/download-guide.md#choose-a-source-revision)
- [Install with a GitHub token (private forks or rate limits)](installation/download-guide.md#install-with-a-github-token)
- [Build from source (Linux, macOS, Windows)](installation/download-guide.md#build-from-source)

Every GitHub Release publishes cross-compiled static archives for `linux`, `darwin`, and `windows` (`amd64` and `arm64`) alongside `checksums.txt` and a keyless Sigstore Cosign bundle (`checksums.txt.sigstore.json`). See [RELEASING.md](../RELEASING.md#verifying-a-published-release-end-users) for full release signing and verification details.

Verify that the installed CLI is on your `PATH`:

```bash
terratrack version
```

## Shell completion

TerraTrack ships with built-in Cobra completion generators for `bash`, `zsh`, `fish`, and `powershell`:

```bash
# bash (Linux)
terratrack completion bash > ~/.local/share/bash-completion/completions/terratrack

# zsh
terratrack completion zsh > "${fpath[1]}/_terratrack"

# fish
terratrack completion fish > ~/.config/fish/completions/terratrack.fish

# PowerShell
terratrack completion powershell | Out-String | Invoke-Expression
```

Run `terratrack completion <shell> --help` for persistent setup instructions for your shell.

## Update or uninstall

- **Pre-built binary:** Download, verify, and extract the newer archive from [GitHub Releases](https://github.com/alexno10/TerraTrack/releases), replacing the previous `terratrack` executable.
- **Script install:** Rerun `install.sh` with your chosen `TERRATRACK_REF` and `INSTALL_DIR`.
- **Source build:** Pull the latest commits and run `go build` again.
- **Uninstall:** Remove the `terratrack` binary from your install directory and delete any completion script you generated.

[Back to README](../README.md)
