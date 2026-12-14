**Live Demo:** [trickme-web.vercel.app](https://trickme-web.vercel.app)
# IntegrityScanner

IntegrityScanner is a Windows-focused, read-only device integrity checker with
a local helper for a hosted exam portal. It reports indicators for review; it
does not determine whether a person cheated or whether software is malicious.

## Quick start

### Use the prebuilt Windows helper

1. Download `dist/IntegrityScannerAgent.exe` from this repository.
2. Run it and leave its console window open. The first device scan can take a
   little while.
3. Open the hosted exam portal at `https://trickme-web.vercel.app`.
4. Allow the browser's local-network access prompt if it appears. The portal
   refreshes results every three seconds.

The helper listens only on `127.0.0.1:8765`. Close its console window or press
**Ctrl+C** to stop it. The executable is unsigned; managed Windows devices may
block it under Application Control. Ask the device administrator to approve it
or distribute a properly signed build. Do not bypass device security policy.

## Background apps and optional Chrome AI-site monitor

The scanner keeps a separate informational inventory of accessible process
names for its local report. The local and hosted portals show apps with visible
top-level windows, using friendly names for recognized apps such as WhatsApp
and Microsoft Teams. Background services without an app window (for example,
update or gaming services) are not shown. This list does not affect the risk
score; Windows system-directory apps and windows the scanner cannot inspect may
be omitted.

To show recognized AI-service hostnames from open Chrome tabs:

1. Start the local IntegrityScanner helper.
2. In Chrome, open `chrome://extensions` and enable **Developer mode**.
3. Choose **Load unpacked** and select this repository's
   `IntegrityScanner_v4\chrome_extension` folder.
4. Open the extension's **Details** page and choose **Extension options** to
   add any AI-service domains not in the built-in list. Enter one hostname per
   line; subdomains are matched automatically.

The portal guides setup in stages: it first shows the helper instructions,
then the Chrome extension instructions after the helper connects. Once the
extension monitor is active, it shows the local scan. The AI activity card
appears only while a recognized AI provider is detected in an open tab.

The extension checks open tab URLs locally to extract hostnames. It sends only
matching provider labels and hostnames to the helper at
`http://127.0.0.1:8765`; it does not send tab titles, URL paths, or page
contents. The helper keeps the latest observation in memory and expires it
when the extension stops reporting. The local portal and Vercel page display
matched provider names, such as Gemini, as informational activity. Browser
responses do not include domains, page titles, URL paths, or page contents.
The extension requests Chrome's `tabs`, `storage`, and `alarms` permissions,
plus access to `http://127.0.0.1:8765/*`. Chrome may describe `tabs` as
"Read your browsing history"; the extension uses open tab URLs locally to
match hostnames, and does not send titles, paths, or page contents. `storage`
keeps custom domains on-device; `alarms` schedules its heartbeat. The network
permission is limited to the local helper.
To keep network findings actionable, they may include the process executable
or a recognized app name (for example, Visual Studio Code for a Node.js process
launched by VS Code), but not its PID, executable path, IP addresses, or ports.
Unrecognized processes retain their executable name.
Chrome's `tabs` permission allows the extension to read open tab URLs, so
install it only if you accept that permission and trust this source. The
built-in catalog covers common services, not every AI service; custom domains
can be added in extension options.

### Run from source

To run the scanner from source on Windows, install Git and Python 3.11 or
newer, then open PowerShell and run these steps:

#### Step 1: Clone the repository

```powershell
git clone https://github.com/Vivek-Koundal/TrickMe.git
cd TrickMe\IntegrityScanner_v4
```

#### Step 2: Install the dependencies

```powershell
py -3.11 -m pip install -r requirements.txt
```

#### Step 3: Run the main program

```powershell
py -3.11 main.py --cli-scan
```

For machine-readable output:

```powershell
py -3.11 main.py --json
```

To start the continuous local helper instead:

```powershell
py -3.11 agent_server.py
```

The source helper and prebuilt executable provide the same local status service.
Only run one at a time; both use port `8765`.

## Portal and Vercel

The portal is a React and TypeScript app in `web/`; Vercel hosts the built page,
not the scanner. To deploy from this GitHub repository:

1. Import `Vivek-Koundal/TrickMe` as a Vercel project.
2. Set **Root Directory** to `web`.
3. Select the **Vite** framework preset, use `npm run build` as the build
   command and `dist` as the output directory, then deploy. Vercel installs
   dependencies from `web/package.json`.
4. Each user must separately start the local helper on their own device.

For local portal development, run `npm install` and `npm run dev` from `web/`.
Use `npm run build` to create the production site in `web/dist/`.

The page reads `http://127.0.0.1:8765/status`. The local helper returns
browser-readable CORS headers to `https://trickme-web.vercel.app` and the
standard local Vite/preview origins on ports `5173` and `4173`. Opening
`web/index.html` directly as a `file://` page is not allowed by this origin
restriction. The browser also must permit the local connection.
Browser requests to `/status` and `/health` receive the scan status, score,
actionable finding summaries, friendly names of apps with visible windows, and
matched AI provider names plus monitor status. Background service processes
without windows are excluded. The app list is informational and does not
affect the score. Device context, PIDs, executable paths, browser hostnames,
warnings, and raw network evidence are omitted from browser responses. Direct
local requests to the helper endpoints return the full report on the user's
device.

## Build the executable

On a Windows build machine with Python 3.11 or newer, install the project
requirements and run:

```powershell
py -3.11 -m pip install -r requirements.txt
.\build_exe.bat
```

The one-file helper is written to `dist/IntegrityScannerAgent.exe`. End users
do not need Python or a repository checkout to run that executable.

## What it checks

- Visible windows with capture-exclusion settings and selected always-on-top
  overlay styles.
- Accessible process module paths and command lines for known screen-capture
  or input-automation markers.
- Chromium startup options, browser profiles, extension permissions, and
  current-user native-messaging registrations.
- Process socket metadata, UI Automation usage, and available Windows security
  and display context.

These are heuristic checks. Ordinary software can trigger findings, and
restricted process information may be unavailable. A finding should be
reviewed with the user; it is not proof of misconduct.

The risk score adds severities for actionable findings (severity 4 or higher)
and caps the result at 100. Lower scores mean fewer reported actionable
indicators, not a guarantee that a device is safe or compliant.

## Privacy and security

The scanner does not capture keystrokes, clipboard contents, or webcam footage.
The local report can include device model and display context, browser extension
names, process paths, and socket metadata. Treat it as sensitive device data.
If the optional Chrome extension is installed, the report also contains the
matching AI-service hostnames currently open in Chrome. The hosted portal
receives a sanitized summary and provider names only; process names, hostnames,
and raw evidence are kept out of its browser response. This is a browser-to-
localhost request; the helper does not upload the report to Vercel's server.

The helper binds to loopback and does not itself upload reports. The CORS
allowlist restricts browser pages to the configured Vercel origin, but it does
not prevent local software from requesting the report or prevent trusted page
code from transmitting data. The local report can contain sensitive device
details; publish a clear user-consent and data-retention policy. Existing
helper executables must be rebuilt and redistributed for this origin restriction
to apply to them.

## Design and product documentation

- [PRD.md](PRD.md) — product goals, scope, user journeys, and acceptance criteria.
- [HLD.md](HLD.md) — system components, runtime flows, deployment, and trust boundaries.
- [LLD.md](LLD.md) — active interfaces, report shape, scoring, collector behavior, and inactive modules.
- [ARCHITECTURE.md](ARCHITECTURE.md) — implementation notes and detailed limitations.

## Project layout

- `main.py` — collectors, CLI scan, JSON output, and report scoring.
- `agent_server.py` — periodic scanner and localhost HTTP endpoint.
- `collectors/` and `core/` — read-only device and application checks.
- `chrome_extension/` — optional Chrome extension for local AI-service hostname reporting.
- `web/src/App.tsx` — exam readiness portal and local report polling.
- `web/src/components/ui/ascii-aquarium.tsx` — animated aquarium canvas.
- `web/src/styles.css` — portal and aquarium styling.
- `web/index.html` — Vite app entry point.
- `build_exe.bat` — Windows one-file executable build.
- `native/` — optional signature helper source and build script.
- `PRD.md`, `HLD.md`, and `LLD.md` — product and design documentation.
