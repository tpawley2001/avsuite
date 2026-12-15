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

Plus an optional **VirusTotal second opinion** on files AVSuite has already
flagged: see [VirusTotal second opinion](#virustotal-second-opinion).

Plus real-time protection: watches your user folders and scans files as they
land.

And a desktop app to drive it all: a shield in the notification area that
changes colour with your protection status, and a dashboard window for
scanning, reviewing and restoring quarantined files, pausing protection and
changing settings. See [The desktop app](#the-desktop-app).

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
  sandbox, no exploit mitigation, no cloud reputation beyond hash lookups. It
  will be well behind a commercial suite on zero-days. Its realistic value is
  catching known malware and commodity junk, as a second opinion to Defender.
- **Runs alongside Defender, does not disable it.** Registering as a real
  antimalware provider with Windows Security Center requires a signed,
  running service. Deliberately not attempted.
- **Never tested on real Windows.** See "Verification" below for exactly what
  was and was not tested. The first install is a genuine unknown.
- **The dashboard is a local web page.** It opens in a chrome-less Edge (or
  Chrome) app window rather than a native one. See the desktop app section
  for why, and for how it is locked down.
- **YARA rules are a starter set.** 12 rules, tuned against a false-positive
  corpus. They are not a comprehensive rule set.

---

## Install

1. Download `AVSuite-<version>-setup.exe` from the
   [latest release](https://github.com/tpawley2001/avsuite/releases/latest)
   (or build it yourself, see [Building](#building)).
2. Right-click → Run as administrator (SmartScreen: More info → Run anyway).
3. Choose components. Leave **Signatures** ticked — without the ~250 MB
   download, ClamAV finds nothing until the first scheduled update.
4. Reboot is not required. Leave **Open AVSuite** ticked on the last page and
   the app starts straight away; after that it starts at every logon.

The installer registers `clamd` and `freshclam` as real Windows services
(ClamAV's own `--install-service`), starts the desktop app at logon for every
user (`HKLM\...\Run`), installs a weekly scheduled scan of every profile (as SYSTEM, so no window), and adds a
**Scan with AVSuite** Explorer context-menu entry for files, folders and
drives.

After that, new releases install themselves: see [Updates](#updates).
0.1.x and 0.2.x have no updater, so moving off them takes one manual install.

Upgrading from 0.1.x: run the new installer over the old one. It closes the
running copy first, replaces the old console monitor (`avscan monitor` in the
installing user's Run key) with the desktop app, and removes the old console
Start-menu shortcuts. Settings, quarantine and signatures are kept.

---

## The desktop app

`avsuite.exe` is what most people use. One copy runs per logged-on user. It
does three jobs:

- **Tray icon.** A shield next to the clock: blue when protected, grey when
  real-time protection is paused or off, amber when something needs
  attention (the ClamAV service is down, definitions are over 3 days old),
  red when threats were found that you have not looked at yet. Right-click
  for Quick scan, Update definitions, Pause for 1 hour and Exit. Detections
  and finished scans show a Windows notification; clicking it opens the
  relevant page.
- **Real-time protection.** It runs the monitor in-process, so nothing shows a
  console window any more. If neither ClamAV nor YARA is available (typical
  for the first seconds after logon, before the service is up) it does not
  pretend to protect: it reports the problem and retries every 30 seconds.
  A pause always has an end time (15 minutes, 1 or 4 hours) so protection
  cannot be left off by accident.
- **Dashboard.** Overview (am I protected, and the one button that fixes it if
  not), Scan (quick, full or custom, with live progress, and you choose what
  to quarantine unless auto-quarantine is on), Quarantine (restore, verify,
  delete), History (every scan, detection and change, including scheduled
  and command-line scans) and Settings.

Restoring a file offers to exclude it from future scans, and does so
*before* restoring: otherwise real-time protection would put a restored
false positive straight back into quarantine. If something already exists at
the original path, the file is restored next to it instead of overwriting it.

Launching `avsuite.exe` again (Start menu, or **Scan with AVSuite** in
Explorer) hands the request to the running copy and exits. Explorer runs the
context-menu command once per selected file, so scan requests that arrive
during a scan are queued and run together when it finishes.

```
avsuite.exe                     open the dashboard (starting AVSuite if needed)
avsuite.exe --background        start in the tray only (what runs at logon)
avsuite.exe --scan <path>...    scan paths and show the results
avsuite.exe --view quarantine   open on a page: overview, scan, quarantine, history, settings
```

### Why a local web page, and how it is locked down

Every Go GUI toolkit that does more than a message box needs cgo, which would
end the MinGW-free cross-build from Linux. So the tray icon is written
directly against Win32 (`Shell_NotifyIcon` and a hidden window), and the
dashboard is plain HTML/CSS/JS embedded in the exe, served on `127.0.0.1` to
an Edge `--app` window with its own private browser profile. Nothing is
loaded from the network.

Loopback alone is not a boundary: any local process, and any web page you
visit, can send requests to `127.0.0.1`. So:

- The server listens on a random port and generates a fresh 256-bit secret at
  every start. The window is opened with the secret in the URL, which is
  swapped for an `HttpOnly`, `SameSite=Strict` cookie and redirected away.
  Every other request without the secret gets 401.
- The `Host` header must be exactly `127.0.0.1:<port>`, which defeats DNS
  rebinding.
- Requests that change anything must carry an `X-AVSuite` header, which a
  cross-site form cannot set.
- A strict Content-Security-Policy allows only the app's own scripts and
  styles, and the page builds all DOM nodes with `textContent`, never
  `innerHTML`. That matters because malware picks its own file name, and file
  names are displayed everywhere.

A second launch finds the running copy through
`%LOCALAPPDATA%\AVSuite\instance.json` (address and secret, readable only by
that user).

---

## Updates

The installer registers an **AVSuite Update** service (LocalSystem, delayed
automatic start). Every 6 hours, give or take 10% so a fleet does not check
in at once, it reads the release channel. When it finds a newer release it:

1. downloads the installer into `C:\Program Files\AVSuite\update\`, a folder
   it gives an explicit ACL (SYSTEM and Administrators only), and checks the
   size and SHA-256 against the manifest, then again just before running it;
2. asks the AVSuite app in every logged-on session to close
   (`avsuite.exe --quit`, run as that user), so tray icons go away cleanly;
3. runs the installer silently and exits;
4. the installer replaces everything and starts the new service last, which
   restarts the app as the user in each session that had it, and records
   "AVSuite updated to X" in History.

On a test box this takes about 20 seconds from check to the app being back.

**Trust.** The service runs installers as SYSTEM, so everything rests on the
release signature: `manifest.json` must carry a valid ed25519 signature
(`manifest.json.sig`) from the release key, whose public half is compiled into
`internal/update`. The private key lives only on the build host,
outside the repository (`tools/publish.sh` reads its path from
`AVSUITE_RELEASE_KEY`). Whoever controls the server, DNS
or network can serve anything they like, and it is refused unless it is
signed. A manifest may only name a bare installer file in its own channel,
and a release is installed only if its version is newer than the running
one, so an old signed manifest cannot be replayed to force a downgrade. A
tampered manifest shows "release manifest signature is not valid" in
Settings → Updates and nothing is downloaded.

**Channels.** By default the updater reads this project's
[GitHub Releases](https://github.com/tpawley2001/avsuite/releases): every
release carries `manifest.json`, `manifest.json.sig` and the installer as
assets, and `releases/latest/download/` always points at the newest. A
private build can bake in its own channels instead, fastest first, from
`UPDATE_CHANNELS` in `build/update.env` (kept out of git), for example a LAN
address, a VPN address, then a public mount for machines outside the network.
`update.channels` in `config.yaml` overrides them, which is how a test box
is pointed at a staging channel. Signatures are checked the same way
whichever channel answers.

**Users' choice.** Settings → Updates shows the version, the last check and
any release notes, and has **Check now** and **Install**. Turning off
*Install updates automatically* makes the service announce a release in
History and on the Overview and wait for the user to install it. Turning off
*Check for updates automatically* stops scheduled checks; Check now still
works. The dashboard never touches the network for this: it drops a request
file in `C:\ProgramData\AVSuite\update\` and the service does the work.

```
avupdate check                  what the channels offer, from this machine
avupdate trigger install        ask the service to check and install now
avupdate status                 the service's last status (JSON)
```

### Publishing a release

```bash
tools/publish.sh 0.3.5 "One or two sentences users will see in Settings → Updates"
```

`build/update.env` sets `AVSUITE_RELEASE_KEY` (the private key's path) and
`UPDATE_CHANNELS`.

It refuses a version that is not newer than the one published, runs the
tests, builds the installer, signs the manifest and publishes to
`/var/www/html/avsuite/` (installer first, manifest last), keeping the
previous installer for clients mid-download. It then builds the public
installer (`PUBLIC=1`, GitHub as its only channel), signs it, pushes, tags
`v<version>` and creates the GitHub release with the installer and its
manifest attached (`GITHUB_RELEASE=0` skips this; staging publishes skip it
by default). For a dry run against a test
box, publish to a staging channel with
`AVSUITE_CHANNEL=/var/www/html/avsuite-staging tools/publish.sh ...` and set
that box's `update.channels`.

The release key was made with `go run ./tools/avsign keygen`. **If it is lost,
installed copies can never be updated automatically again**, since the key
is what they trust; keep a backup. If it leaks, publish a release built with
a new key immediately, while the old key still works for that one update.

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
avscan vt <file|sha256>...       VirusTotal second opinion (hash only; exit 1 if
                                 5+ engines call it malicious)
```

`avscan scan` records its result in the shared activity log, so scheduled and
command-line scans appear in the dashboard's History. Pass `--source` to
label them (the weekly task uses `--source scheduled`).

Config lives at `C:\ProgramData\AVSuite\config.yaml`. The dashboard's
Settings page edits it; an upgrade keeps your values. Data layout:

```
C:\Program Files\AVSuite\      engine, ClamAV, YARA, rules
C:\ProgramData\AVSuite\        config.yaml, database, quarantine, logs, events.jsonl
%LOCALAPPDATA%\AVSuite\        per-user dashboard state (window profile, instance.json)
```

### VirusTotal second opinion

VirusTotal cannot supply definitions: it has no downloadable signature feed,
only a per-file lookup. So AVSuite uses it as a **second opinion on files it
has already flagged**, not as a detection layer. It is off by default.

- Turn it on under **Settings → Detection engines** and paste a VirusTotal API
  key (free with a VirusTotal account; **Test** checks it against the EICAR
  test file's hash).
- **Only the SHA-256 is sent, never the file.** Uploading a file would share
  it with every VirusTotal subscriber.
- **It never changes a verdict.** A Threat stays a Threat, a Suspicious file
  stays Suspicious; you get the extra information and decide. It is most
  useful on heuristic-only "Suspicious" hits: *0 of 71 engines flag it* on a
  well-known file is a strong hint of a false positive.
- With **Check flagged files automatically** on (the default once enabled),
  every threat or suspicious file a scan or real-time protection finds is
  looked up in the background. Otherwise use **Check on VirusTotal** on a
  scan result or a quarantined file. Real-time detections get their answer
  recorded in History.
- Results read as *malicious* (5 or more engines), *few engines* (1–4, often
  false positives), *clean* or *not seen* (nobody has submitted the file,
  common for things you built yourself, and no evidence either way).
  **VirusTotal ↗** opens the file's page in your browser.
- The free API allows **4 lookups a minute and 500 a day**, for personal,
  non-commercial use. AVSuite paces itself to that (one background lookup at a
  time, waiting rather than failing, backing off if VirusTotal says to slow
  down), caches answers in `C:\ProgramData\AVSuite\virustotal.json` (a day for
  known files, 6 hours for unseen ones), and remembers how much of the day's
  allowance is spent across restarts. The count resets at midnight UTC, as
  VirusTotal's does. With a paid key, raise the limits in `config.yaml`:

```yaml
virustotal:
  enabled: true
  api_key: <your key>
  auto_check: true
  requests_per_minute: 4
  requests_per_day: 500
```

### Switching to report-only

Real-time protection quarantines by default. To only report and never touch a
file, choose **Report only** under Settings → Real-time protection, or set in
`config.yaml`:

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

### 0.2.0: the desktop app

**Verified on real Windows 10** (22H2, installed with the real installer):

- Silent install from scratch completes in under a minute, signatures
  included; an upgrade over a running copy closes it first and takes ~15s
- Tray icon registers (`Shell_NotifyIcon` succeeds), the dashboard opens as an
  Edge app window with the AVSuite icon, and the installer's `WM_CLOSE` to
  `AVSuiteTrayWindowClass` shuts the app down cleanly
- Through the API: custom scan → finding → quarantine → verify → restore with
  exclusion, which the unelevated app writes to `C:\ProgramData\AVSuite\
  config.yaml`
- Real-time protection quarantines a file dropped into Downloads, including
  straight after an exclusion change
- A second launch with `--scan` hands the scan to the running copy
- `avscan scan --source scheduled` shows up in the dashboard's History

**Verified on Linux** (the dashboard against a real clamd and YARA, in
headless Chromium, light and dark): every page, a scan that finds EICAR in a
file named `invoice<img src=x onerror=alert(1)>.pdf.exe` (rendered as text,
no script runs), quarantine and restore from the UI, settings round trip,
pause and resume, a failing definition update, and the API's auth checks
(no secret → 401, foreign `Host` → 421, missing `X-AVSuite` → 403).

**Automatic update, verified on the same box** (0.3.0 → 0.3.1 → 0.3.2 from a
staging channel): a manifest with one changed field was refused and nothing
was downloaded; with auto-install on, the update ran from check to the app
being back in ~19 s, the old app closed itself, and the new one came back in
session 1 as the user (not SYSTEM); with auto-install off, the release was
only announced, then installed when Install was pressed. The download
folder's ACL was SYSTEM + Administrators only.

**Not verified:** the tray icon *visually*, toast notifications, and the
right-click menu, because the Windows test box's desktop was in use, so
nothing captured more than AVSuite's own window. Windows 11 has not been
tried.

Bugs this round found:

1. **The installer crashed during the signature download.** freshclam's
   progress bar is one line redrawn with carriage returns; `nsExec::ExecToLog`
   took the whole download as a single line and died with an access violation
   in `nsExec.dll`. The orphaned freshclam then blocked on its full output
   pipe, which is what looked like "freshclam stalls at 0 bytes" in 0.1.2 (the
   15-minute timeout only hid it). `avscan update-db` now relays freshclam's
   output line by line with progress throttled.
2. **AVSuite detected its own YARA rules as malware.** The rule source
   contains the strings it searches for, so a full scan flagged
   `rules\avsuite_basic.yar`, and quarantining it would have disabled YARA.
   The rules, compiled rules, signature database and vault are now always
   excluded, whatever `exclude_paths` says.
3. **The quarantine manifest was not safe across processes.** Each process
   loaded it once and wrote its own copy back, so a long-running process (the
   old `avscan monitor`, now the app) would silently drop entries the
   scheduled scan had added, stranding their blobs with no way to restore
   them. Every write now re-reads the manifest first.
4. **Every upgrade doomed the ClamAV services.** `avsetup install-service` ran
   ClamAV's own `--install-service` again on an upgrade. When the service
   exists, ClamAV deletes it and re-creates it; the delete only marks a
   running service for removal, the re-create fails, and the output
   ("already exists") was being treated as harmless. The services kept running
   but showed as *Disabled* and would have disappeared at the next reboot,
   taking signature scanning with them. Fixed in 0.3.3: an existing service is
   left in place (set to automatic and started), and one already marked for
   deletion is stopped, allowed to disappear, and registered fresh, so the
   0.3.3 update repairs machines that earlier upgrades broke.
5. **Terminal windows flashed up on the desktop.** The desktop app has no
   console, so every console helper it started got a fresh window, and
   real-time protection runs `yara.exe` once per changed file: each change in
   Temp or Downloads flashed a terminal. Fixed in 0.3.4: every helper is
   started with `CREATE_NO_WINDOW` (`internal/procattr`), and a test fails if
   code the app links in starts a process without it. The weekly scan, which
   opened a console in the installing user's session every Sunday, now runs
   as SYSTEM over every profile, out of sight.
6. **Changing a setting left real-time protection blind for ~30s.** Restarting
   the monitor re-registers one watch per directory (3,400+ on a normal
   profile). Settings changes are now applied to the running monitor; only a
   change to the watched folders restarts it, and the status reads
   "starting" until every watch is in place.

---

## Building

```bash
./third_party/fetch.sh                      # ClamAV + YARA, signature-checked
VERSION=0.3.5 ./build/build-windows.sh      # -> build/dist/AVSuite-0.3.5-setup.exe
go test ./...                               # unit tests
```

Requires Go, Python 3 (icon generation), `makensis`, `gpg`, `curl`, `unzip`
and `rsync`. `fetch.sh` fills the `third_party/` tree (kept out of git) with
the official ClamAV 1.5.4 and YARA 4.5.5 Windows binaries. Each exe gets its icon, version info and manifest from
[go-winres](https://github.com/tc-hib/go-winres), which is pure Go and is
fetched by `go run` on first build.

The dashboard runs on Linux too (without the tray icon), which is how most of
it is developed and tested:

```bash
go run ./cmd/avsuite --config /path/to/test-config.yaml
```

It prints nothing; the dashboard address and secret are in
`~/.config/avsuite/instance.json`. `tools/wintest/` has the helpers for
driving the real GUI on a Windows box over SSH.

The ClamAV payload is verified: the release signature checks out against the
Talos PGP key (`5BADCA2665EF59DCF8A23D8B707F0DB480836771`), and that fingerprint
was confirmed from two independent sources — the keyserver and the key
published on clamav.net itself.

---

## Layout

```
cmd/avsuite/         desktop app: tray, real-time protection, dashboard
cmd/avscan/          scanner CLI and vault manager
cmd/avsetup/         installer helper: config, services, verification
cmd/avupdate/        AVSuite Update service: signed self-update
internal/gui/        dashboard server, protection supervisor, scans; web/ is the front end
internal/tray/       Win32 notification-area icon (no cgo)
internal/desktop/    single instance, app window, UAC, folder picker
internal/events/     activity log shared by every AVSuite process
internal/update/     release manifest, signature check, download
internal/clamd/      clamd TCP protocol client (INSTREAM)
internal/yarascan/   YARA subprocess wrapper
internal/pescan/     PE static analyser and heuristics
internal/quarantine/ AES-256-GCM vault, DPAPI key wrapping
internal/monitor/    real-time filesystem watcher
internal/engine/     orchestrates the detection layers into one verdict
internal/config/     configuration
rules/               YARA rules
installer/           NSIS script
tools/               icon generator, Wine test shim, Windows GUI test helpers,
                     avsign (release key and signing), publish.sh
```

---

## Licences

ClamAV is GPL-2.0; YARA is BSD-3-Clause. Both are redistributed unmodified
inside the installer, with their licence files included. AVSuite's own code is
MIT-licensed (see `LICENSE`), Copyright (c) 2026 Hillyard Tech.
