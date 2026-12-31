# Installing Criminal IP CLI

The command is `cip`. The Linux packages are named `criminalip-cli`.

- [Install script](#install-script)
- [Linux packages](#linux-packages)
- [Direct download](#direct-download)
- [Verify a download](#verify-a-download)
- [Build from source](#build-from-source)
- [Shell completions](#shell-completions)
- [Update](#update)
- [Uninstall](#uninstall)

## Install script

macOS and Linux:

```bash
curl -fsSL https://packages.criminalip.io/cli/install.sh | sh
```

This installs `cip` in `~/.local/bin`, or replaces an existing `~/bin/cip`. It adds the folder to your PATH if needed.

Windows (PowerShell):

```powershell
irm https://packages.criminalip.io/cli/install.ps1 | iex
```

This installs `cip.exe` in `%LOCALAPPDATA%\Programs\cip` and adds that folder to your PATH. Windows on Arm needs Windows 11, which emulates the amd64 build.

Neither script needs administrator rights. Both compare the SHA-256 checksum of the download with `checksums.txt` on the release server. This detects a damaged download. It does not prove who published the script itself, so read the script first if your policy requires it:

```bash
curl -fsSLO https://packages.criminalip.io/cli/install.sh
less install.sh
sh install.sh
```

### Installer options

These environment variables change what `install.sh` and `install.ps1` do:

| Variable | Effect |
|---|---|
| `CIP_VERSION` | Installs this version, such as `v1.0.1`, instead of the latest |
| `CIP_INSTALL_DIR` | Installs into this folder. `cip update` replaces only a `cip` in the default folders (see [Update](#update)) |
| `CIP_NO_MODIFY_PATH` | With any value that is not empty, leaves PATH alone |
| `CIP_DOWNLOAD_URL` | Downloads from another server with the same layout. Give its address without `/cli`. Use only a server that you trust |

## Linux packages

The packages install `/usr/bin/cip` and completions for bash, zsh, and fish. They have no package signature, so the steps below verify the SHA-256 checksum before you install.

**1. Download and verify.** Set `ext` for your distribution: `deb` (Debian, Ubuntu), `rpm` (Fedora, RHEL, Rocky Linux), `apk` (Alpine), or `pkg.tar.zst` (Arch Linux).

```bash
ext=deb
base=https://packages.criminalip.io/cli
version=$(curl -fsSL "$base/latest.json" | grep -oE '"version" *: *"v?[0-9.]+"' | grep -oE '[0-9]+(\.[0-9]+)+')
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
file="criminalip-cli_${version}_linux_${arch}.$ext"
curl -fsSLO "$base/releases/v$version/$file" &&
  curl -fsSL "$base/releases/v$version/checksums.txt" | grep " $file\$" | sha256sum -c -
```

Continue only if the last line ends with `OK`.

**2. Install** in the same terminal.

Debian, Ubuntu:

```bash
sudo apt install "./$file"
```

Fedora, RHEL, Rocky Linux:

```bash
sudo dnf install "./$file"
```

Arch Linux:

```bash
sudo pacman -U "./$file"
```

Alpine (`apk` refuses a package without a signature unless you add `--allow-untrusted`, so use it only for the file that you verified):

```bash
sudo apk add --allow-untrusted "./$file"
```

If your organization requires signed packages, ask your security team which installation methods are approved. If your policy permits it, you can also [build from source](#build-from-source).

## Direct download

[GitHub Releases](https://github.com/criminalip/criminalip-cli/releases/latest) has a `.tar.gz` for macOS and Linux and a `.zip` for Windows. Verify the file, extract it, and put `cip` in a folder on your PATH.

## Verify a download

Download `checksums.txt` from the same release into the same folder.

Linux:

```bash
sha256sum -c --ignore-missing checksums.txt
```

macOS:

```bash
shasum -a 256 -c --ignore-missing checksums.txt
codesign --verify --verbose=2 cip   # after you extract the archive
codesign -dv --verbose=2 cip        # the authority is "Developer ID Application: AI Spera Inc."
```

Windows (PowerShell):

```powershell
Get-FileHash .\cip_*_windows_amd64.zip   # compare with checksums.txt
Get-AuthenticodeSignature .\cip.exe | Format-List Status, SignerCertificate   # Status must be Valid, and the signer "AI Spera Inc."
```

A matching checksum shows that the download is the file listed in `checksums.txt`. Both come from the same release, so a checksum cannot prove who published them. A valid signature from the expected publisher can. The macOS and Windows binaries are signed. The Linux files are not.

## Build from source

Use Rust 1.100.1, the version that builds and tests the releases. Replace `vX.Y.Z` with a [release](https://github.com/criminalip/criminalip-cli/releases):

```bash
cargo install --locked --git https://github.com/criminalip/criminalip-cli --tag vX.Y.Z
```

Without `--tag`, Cargo builds the latest development version from the default branch.

If you installed v1.0.0 this way, run `cargo uninstall cip` first. The Cargo package was named `cip` then and is `criminalip-cli` now, and Cargo does not replace the `cip` program of another package.

## Shell completions

The Linux packages install completions for bash, zsh, and fish. The macOS and Linux script adds them for bash and fish if their completion folders exist. In other cases, print the script for your shell:

```bash
cip completion zsh   # or bash, fish, powershell
```

## Update

```bash
cip update           # install the latest version
cip update --check   # check for available updates
```

`cip update` compares the SHA-256 checksum of the download before it replaces anything, and it never installs an older version. It replaces only a `cip` in the folders that the installers use (`~/.local/bin/cip`, `~/bin/cip`, `%LOCALAPPDATA%\Programs\cip\cip.exe`). For a deb, rpm, apk, or Arch package it prints the command to run. For any other location, it points you to the installation guide.

If you installed the agent skills with `cip setup`, run `cip setup` again after the update.

On Windows the replaced program stays next to the new one as `cip.exe.replaced` until the next `cip` command deletes it. If an update is cut off and `cip.exe` is missing, rename that file back to `cip.exe`.

`--check` changes nothing. It exits with 0 whether or not there is a newer version, and with a nonzero code when the check fails. It can reuse a result that is up to 24 hours old.

## Uninstall

1. If you ran `cip setup`, remove the plugin with `claude plugin uninstall cip@criminalip` or `codex plugin remove cip@criminalip`.
2. Run `cip auth logout --all`. It revokes browser logins on the server and deletes all stored keys. It does not change `CIP_API_KEY` or the cache.
3. Run `cip config path` to find the data folder. Back up any files you want to keep, such as templates, then delete the folder. If `CIP_DATA_DIR` points to a folder with other files, delete only the `cip` files in it.
4. Remove the `criminalip-cli` package with your package manager, or delete the `cip` file.
