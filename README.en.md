# UsbSentinel

[Français](README.md)

Windows application for **security and health auditing of USB drives and external disks**. It scans a device read-only as soon as it is plugged in, rates it (green, orange, red) and keeps a history to spot what changes from one scan to the next.

Written in Rust with [egui](https://github.com/emilk/egui). The interface is available in French, English, Spanish, German and Italian (texts in `lang/*.json`, one language per file, to be declared in `src/i18n.rs`).

## Preview

![Scan of a USB drive](docs/screenshots/en/main.png)

| Light theme | Settings |
| --- | --- |
| ![Light theme](docs/screenshots/en/light.png) | ![Settings](docs/screenshots/en/settings.png) |

## Features

- **Content scan** (read-only): `autorun.inf`, double extensions, hidden or disguised executables, suspicious shortcuts ("shortcut virus"), NTLM leaks (`.scf`, `.url`, `.library-ms`), Office documents with macros, `.hta`, NTFS alternate data streams, unexplained space, volume larger than the physical disk.
- **Scan modes**: quick (30,000 entries, 20 s), standard (300,000, 90 s) or full.
- **Authenticode signatures**, **Microsoft Defender scan** (optional, adjustable timeout) and **VirusTotal lookup**: the SHA-256 hash of executables (at most 4 per audit) is compared with VirusTotal's database, and the file itself is never uploaded. On by default, it does nothing until a free API key is entered in the settings.
- **Speed**: uncached read and write test, with a curve.
- **Real capacity test**: writes then reads back data in the free space to expose a fake capacity.
- **Hardware**: BadUSB detection (keyboard/HID interfaces), SMART health, negotiated USB port speed with an alert when the drive is plugged into a port slower than it is.
- **Composite devices**: the virtual CD drives of a USB drive (invisible to many tools) and its other volumes are scanned read-only, and reported with a score penalty. The alert is specific to each side (the drive reports its CD, the CD reports its drive).
- **What to do?** A button offers solutions suited to the problem. For a virtual CD, which cannot be deleted because it is written in the drive's firmware: disable the drive, remove its letter (both reversible from the settings), eject the disc, block autorun, or look for the manufacturer's tool. For a hidden keyboard (BadUSB): disable the HID interface. For dangerous files: guided cleanup. Also: read-only mode, Defender scan, reformatting.
- **Folder and disk image**: any folder, or an ISO / VHD / VHDX image mounted read-only for the duration of the scan, can be analysed with no drive plugged in (button or drag and drop). Mounting a VHD image sometimes needs administrator rights.
- **Write protection**: switch a disk to read-only (UAC elevation) before opening it, reversible.
- **Score and level** with the detail of every point deducted. Speed is graded separately (in line, below, far below) and does not affect the security score: a slow but clean drive stays green.
- **Health alert**: read or write speed down by at least 40% since the previous scan of the same drive, I/O error during the test, SMART status.
- Comparison with the previous scan, journal of devices already seen (notification for any new serial number).
- **Reports**: PDF, JSON, HTML and copyable summary. Every export comes with a `.sha256` file (the report's fingerprint); "Verify a report…" or `--verify` detects any modification. The fingerprint only proves integrity if it is kept or noted somewhere other than the report itself.
- **Guided cleanup** (quarantine then removal of dangerous files, or unhiding of hidden folders, item by item; copies are kept in `%APPDATA%\UsbSentinel\quarantine`) and protected **reformatting** (exFAT / NTFS / FAT32, UAC elevation, confirmation by typing the drive letter, refused for the system drive).
- **Verified safe eject**.
- **USB policy of this PC** (settings): allow drives, make them read-only or block USB storage on this PC (administrator rights), and block autorun. Useful for a reception desk or a shared computer; it is not a fleet management tool.
- **Theme**: dark, light or the system's (settings).
- **Background**: tray icon, start with Windows (`--background`), single instance, real-time plug detection, drag and drop of a drive onto the window.

## Installation

Download `UsbSentinel-Setup.exe` (installer) or `UsbSentinel.exe` (portable) from the [releases](https://github.com/TitouanRoger/UsbSentinel/releases) page. Each version is built automatically by GitHub Actions, with its SHA256 hash.

The application checks for a new version at startup and offers to download it, verify its hash and replace itself. The check can be turned off in the settings.

With a package manager:

    winget install TitouanRoger.UsbSentinel
    scoop install https://raw.githubusercontent.com/TitouanRoger/UsbSentinel/main/packaging/scoop/usbsentinel.json

The manifests are in `packaging/`; `packaging\update.ps1 -Version X.Y.Z` fills them with the release hashes (for winget, then submit the generated folder with `wingetcreate submit`). The Scoop manifest holds a null hash until that script has been run after the first release.

To build it yourself, run `build.bat` (see below): the portable executable is `dist\UsbSentinel.exe`, and the installer `dist\UsbSentinel-Setup.exe` if [Inno Setup](https://jrsoftware.org/isinfo.php) is installed.

## Build

Install [Rust](https://rustup.rs), then double-click `build.bat` or run:

```
cargo build --release
cargo test
```

## Data

Settings and history: `%APPDATA%\UsbSentinel` (`settings.json`, `history.db`).

## Command line

- `UsbSentinel.exe D:`: scan drive `D:` (wakes the running instance if there is one).
- `UsbSentinel.exe --background`: start in the tray.
- `UsbSentinel.exe --audit <drive or folder>`: scan without a window. Options: `--format text|json|html`, `--out <file>`, `--mode quick|standard|full`, `--no-bench`, `--help`. Exit code: 0 green, 1 orange, 2 red, 3 error.
- `UsbSentinel.exe --verify <report>`: checks an exported report against its `.sha256` file. Exit code: 0 intact, 1 modified, 3 not found. With `--out`, the fingerprint is created too.

Since the application is a graphical one, `cmd` does not wait for it to finish: to get the exit code, use `start /wait "" UsbSentinel.exe --audit E: --format json --out report.json`.

## Publishing a version

1. Update `version` in `Cargo.toml`, commit, then push a `vX.Y.Z` tag: GitHub Actions tests, builds, creates the installer and publishes the release with the SHA-256 hashes.
2. Optional: SignPath signing as soon as the `SIGNPATH_API_TOKEN` secret and the `SIGNPATH_ORGANIZATION_ID` variable are set in the repository (configurations in `.signpath/`, slugs `exe` and `installer`, project `UsbSentinel`, policy `release-signing`). Without them, releases stay unsigned.
3. Once the release is published: `packaging\update.ps1 -Version X.Y.Z`, then `wingetcreate submit packaging\winget\X.Y.Z`.

## Code signing

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

- Author, reviewer and approver: [TitouanRoger](https://github.com/TitouanRoger).
- Privacy policy: this program does not transmit any data to other networked systems unless the user or the installer asks for it: update check against the GitHub API (can be turned off in the settings) and, only if a VirusTotal API key is entered, sending the SHA-256 hash of a few executables (never their content).

## License

[MIT](LICENSE)
