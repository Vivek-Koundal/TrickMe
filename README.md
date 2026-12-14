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
browser-readable CORS headers only to `https://trickme-web.vercel.app`.
Opening `web/index.html` directly as a `file://` page is not allowed by this
origin restriction. The browser also must permit the local connection.
The `/status` endpoint returns the raw JSON report; `/health` returns the same
report. The portal filters the display to findings with severity 4 or higher.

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
- `web/src/App.tsx` — exam readiness portal and local report polling.
- `web/src/components/ui/ascii-aquarium.tsx` — animated aquarium canvas.
- `web/src/styles.css` — portal and aquarium styling.
- `web/index.html` — Vite app entry point.
- `build_exe.bat` — Windows one-file executable build.
- `native/` — optional signature helper source and build script.
- `PRD.md`, `HLD.md`, and `LLD.md` — product and design documentation.
