# Install and update TerraTrack

The [download guide](installation/download-guide.md) covers the installer script, custom install directories, pinned revisions, `go install`, and building from source. All methods build TerraTrack with [Go 1.24 or later](https://go.dev/dl/).

- [Install with curl](installation/download-guide.md#install-with-curl)
- [Choose a custom install location](installation/download-guide.md#choose-a-custom-install-location)
- [Choose a source revision](installation/download-guide.md#choose-a-source-revision)
- [Install with a GitHub token (private forks or rate limits)](installation/download-guide.md#install-with-a-github-token)
- [Build from source (Linux, macOS, Windows)](installation/download-guide.md#build-from-source)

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

To update a script installation, rerun `install.sh` with your chosen `TERRATRACK_REF` and `INSTALL_DIR`. To update a source build, pull the latest commits and run `go build` again. To uninstall, remove the `terratrack` binary from your install directory and delete any completion script you generated.

[Back to README](../README.md)
