# AVSuite

A Windows antivirus suite built to run **alongside** Windows Defender, not to
replace it. Open source, no subscription, no cloud dependency except the
ClamAV signature feed.

Built and cross-compiled from Linux. No MinGW or cgo anywhere in the build.

---

## What it actually is

Four detection layers, each of which can be switched off independently:

| Layer | What it catches | Speed |
|---|---|---|
| ClamAV daemon (`clamd`) | Known malware, ~2.8M signatures, updated every 2h | Fast (persistent DB, socket round-trip) |
| YARA rules | Commodity behaviour: injection, macro auto-exec, ransomware notes, miners | Medium (subprocess per scan) |
| PE heuristics (built in) | Packed/encrypted executables, process injection imports, forged timestamps, WX sections, overlays | Very fast (pure Go, no dependencies) |
| Hash reputation | Known-bad SHA-256 via abuse.ch MalwareBazaar | Opt-in, off by default (discloses hashes) |

Plus real-time protection: watches your user folders and scans files as they
land.

**Quarantine is always reversible.** A detected file is encrypted (AES-256-GCM)
into the vault and the original is removed — but the vault copy can be restored
byte-for-byte, and the restore re-verifies the SHA-256 recorded at quarantine
time. **Nothing is ever permanently deleted automatically.**

---

## Honest limitations

Read this before trusting it.

- **Unsigned.** SmartScreen will warn about an unknown publisher. Fixing that
  needs an EV code-signing certificate (roughly $300+/yr) plus Microsoft's
  attestation signing.
- **Not an ESET replacement.** No kernel-mode file filter driver, no behavioural
  sandbox, no exploit mitigation, no cloud reputation beyond a hash lookup. It
  will be well behind a commercial suite on zero-days. Its realistic value is
  catching known malware and commodity junk, as a second opinion to Defender.
- **Runs alongside Defender, does not disable it.** Registering as a real
  antimalware provider with Windows Security Center requires a signed,
  running service. Deliberately not attempted.
- **Never tested on real Windows.** See "Verification" below for exactly what
  was and was not tested. The first install is a genuine unknown.
- **No tray icon.** Right-click "Scan with AVSuite" and the Start Menu
  shortcuts work; there is no tray UI. Untested UI code was judged worse than
  none.
- **YARA rules are a starter set.** 12 rules, tuned against a false-positive
  corpus. They are not a comprehensive rule set.

---

## Install

1. Copy `build/dist/AVSuite-0.1.2-setup.exe` to the Windows machine.
2. Right-click → Run as administrator (SmartScreen: More info → Run anyway).
3. Choose components. Leave **Signatures** ticked — without the ~250 MB
   download, ClamAV finds nothing until the first scheduled update.
4. Reboot is not required. Real-time protection starts at next logon.

The installer registers `clamd` and `freshclam` as real Windows services
(ClamAV's own `--install-service`), installs a weekly scheduled scan, and adds
Explorer context-menu entries for files, folders and drives.

---

## Command line

`avscan.exe` is a normal console program. Exit codes: **0** clean, **1** threat
found, **2** error — usable from scripts.

```
avscan status                    which engines are live, and any that are broken
avscan scan C:\Users             scan a tree
avscan scan --quarantine X       scan and quarantine detections
avscan scan --json X             machine-readable output
avscan monitor                   real-time protection in the foreground
avscan quarantine list           list vaulted files
avscan quarantine restore <id>   put a file back, byte for byte
avscan quarantine verify <id>    prove a vault blob is intact
avscan update-db                 refresh signatures now
avscan compile-rules             pre-compile the YARA rule set
```

Config lives at `C:\ProgramData\AVSuite\config.yaml` and is rewritten on
upgrade. Data layout:

```
C:\Program Files\AVSuite\      engine, ClamAV, YARA, rules
C:\ProgramData\AVSuite\        config.yaml, database, quarantine, logs
```

### Switching to report-only

Real-time protection quarantines by default. To only report and never touch a
file, set in `config.yaml`:

```yaml
monitor:
  action: report
```

This is worth doing for the first few days if you want to watch what it would
have caught before letting it act.

---

## Verification: what was actually tested

Everything below was executed, not assumed.

**Verified on Linux (native):**
- EICAR detected by **both** ClamAV and YARA, correct SHA-256
- Quarantine round-trip: encrypt → verify → restore → byte-identical
- Tamper detection: a single flipped byte in a vault blob fails GCM
  authentication and the restore is refused
- Real-time monitor: file dropped into a watched directory was detected,
  quarantined and removed within ~7s; `action: report` left it in place
- **Zero false positives across 184 real, legitimate Windows binaries**
  (the ClamAV and YARA Windows distributions) — this is the test that matters
  most, because a heuristic scanner that flags legitimate software is useless
- Full unit test suite, including under `go test -race`

**Verified on Windows (under Wine, real Windows binaries):**
- `avscan.exe` and `avsetup.exe` run; Windows paths resolve correctly
  (`C:\ProgramData\AVSuite\...`)
- `avsetup init` generates `config.yaml`, `clamd.conf` and `freshclam.conf`
  with correct Windows paths
- YARA detection works on Windows paths (`EICAR_Test_File`)
- Quarantine round-trip on Windows, including the DPAPI-wrapped key (178-byte
  blob, not a raw 32-byte key) and a byte-identical restore
- Installer is a structurally valid Windows GUI executable containing all 58
  files

**NOT verified — you are the first to test these:**
- The installer running on real Windows (NSIS UI, service registration,
  `icacls`, scheduled task)
- `clamd` and `freshclam` actually starting as Windows services
- Real-time protection on Windows (`ReadDirectoryChangesW` via fsnotify)
- Coexistence with Windows Defender
- The `freshclam` signature download end-to-end on Windows

Wine could not cover directory walking (`os.ReadDir` needs
`GetFileInformationByHandleEx`, unimplemented in Wine 6.0.3), so all
tree-scanning paths on Windows remain unverified.

### Bugs the Wine testing caught

Worth recording, because all three were invisible on Linux:

1. **A failed scan was reported as an infection.** A ClamAV error was stored as
   a detection with `Engine: "clamav"`, and the verdict reducer treats any
   ClamAV detection as malicious. Every file that could not be scanned — for
   example with a missing signature database — was reported MALICIOUS and would
   have been quarantined. Fixed by separating engine failures (`ScanErrors`)
   from detections, and by reporting "could not be scanned" rather than "clean"
   when no signature engine completes.
2. **Use-after-free in the DPAPI wrapper.** The key bytes were returned as a
   slice aliasing the `LocalAlloc`'d DPAPI buffer, which a deferred `LocalFree`
   then freed. The caller wrote freed memory to the key file. Fixed by copying.
3. **Sharing violation on quarantine.** `defer src.Close()` meant `os.Remove`
   ran while the file handle was still open. Windows refuses to delete an open
   file, so the original was never removed; Linux allows it, which hid the bug.

A fourth issue was a design error rather than a crash: manually prefixing paths
with `\\?\` for long-path support. Go's `os` package already does this
internally, and the manual prefix broke child processes and path
normalisation. Removed.

---

## Building

```bash
./build/build-windows.sh        # -> build/dist/AVSuite-0.1.2-setup.exe
go test ./...                   # unit tests
```

Requires Go and `makensis`. The `third_party/` tree holds the official ClamAV
1.5.4 and YARA 4.5.5 Windows binaries.

The ClamAV payload is verified: the release signature checks out against the
Talos PGP key (`5BADCA2665EF59DCF8A23D8B707F0DB480836771`), and that fingerprint
was confirmed from two independent sources — the keyserver and the key
published on clamav.net itself.

---

## Layout

```
cmd/avscan/          scanner CLI and vault manager
cmd/avsetup/         installer helper: config, services, verification
internal/clamd/      clamd TCP protocol client (INSTREAM)
internal/yarascan/   YARA subprocess wrapper
internal/pescan/     PE static analyser and heuristics
internal/quarantine/ AES-256-GCM vault, DPAPI key wrapping
internal/monitor/    real-time filesystem watcher
internal/engine/     orchestrates the detection layers into one verdict
internal/config/     configuration
rules/               YARA rules
installer/           NSIS script
tools/               icon generator, Wine test shim
```

---

## Licences

ClamAV is GPL-2.0; YARA is BSD-3-Clause. Both are redistributed unmodified
inside the installer, with their licence files included. AVSuite's own code is
original.
