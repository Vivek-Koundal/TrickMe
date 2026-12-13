# High-Level Design

## 1. Purpose and scope

This document describes the current IntegrityScanner system as implemented in
the repository. It covers the command-line scanner, local HTTP agent, static
portal, Windows collectors, and executable packaging. It does not treat
unconnected helper modules as active runtime services.

## 2. System context

```text
                         HTTPS
              +-------------------------+
              | Static exam portal      |
              | web/index.html          |
              +------------+------------+
                           |
           GET /status every 3 seconds
           (browser CORS: configured origin)
                           |
               HTTP over loopback only
                           v
+-------------------------------------------------------+
| Participant's Windows device                          |
|                                                       |
|  +-------------------+  run_scan()  +--------------+ |
|  | Local HTTP agent  |------------->| main.py      | |
|  | agent_server.py   |<-------------|              | |
|  +-------------------+ cached JSON  +------+-------+ |
|                                             |         |
|                                          invokes      |
|                                             v         |
|                               +---------------------+ |
|                               | Windows collectors  | |
|                               | environment, windows,|
|                               | processes, browsers, |
|                               | sockets/UIA, context |
|                               +---------------------+ |
|                                                       |
|  Optional: native_guard.dll for selected native checks|
+-------------------------------------------------------+

CLI invocation -----------------------> main.py: run_scan()
Windows build machine -> PyInstaller -> dist executable
```

The portal is hosted independently from the scanner. Hosting the static page
does not upload scan data to the hosting provider. The page fetches the local
agent directly from the browser.

## 3. Components

### CLI and scan orchestration

`main.py` calls each collector, combines findings and warnings, normalizes
findings into JSON-compatible dictionaries, sorts by severity, and computes
the CLI/agent score. It then prints either a human-readable summary or JSON.

### Collectors

- `core/environment_gate.py`: Windows security posture, device model,
  virtualization-related facts, display topology, remote-session state, and
  selected attached media/display devices.
- `collectors/window_process_auditor.py`: visible-window display-affinity and
  style checks, accessible process module/command-line markers, and an
  optional WinVerifyTrust helper.
- `collectors/browser_auditor.py`: Chromium process arguments, profile
  directories, extension manifest permissions, and current-user native
  messaging registrations.
- `collectors/ipc_and_net_auditor.py`: process socket metadata, loaded UI
  Automation modules, and the limits of available microphone-session
  attribution.
- `collectors/behavior_auditor.py`: explicitly reports that key cadence and
  clipboard checks are disabled.

Collectors produce observations, not conclusions. Restricted process data,
platform differences, optional dependencies, and ordinary software behavior
can affect their results.

### Local agent

`agent_server.py` starts a daemon scanner thread and a
`ThreadingHTTPServer` bound to `127.0.0.1:8765`. It caches the latest report
under a lock and serves JSON at `/status` and `/health`. The scan loop aims to
start a new scan every three seconds, accounting for the duration of the prior
scan.

### Static portal

`web/index.html` fetches `/status` every three seconds without caching. It
shows connection state, risk points, and findings with severity 4 or higher.
The page uses text nodes for finding content rather than inserting report
values as HTML.

### Executable packaging

`build_exe.bat` invokes PyInstaller to package `agent_server.py` as
`dist/IntegrityScannerAgent.exe`. The end-user executable runs the same local
agent flow and does not require Python on the target device.

### Optional native helper

`native/native_guard.cpp` can be built separately. When present, selected
Windows collector checks attempt to use its signature and environment
functions. Without the DLL, those results can be unavailable; the Python
scanner continues.

## 4. Runtime flows

### Single scan

1. The CLI calls `run_scan()`.
2. The scanner calls environment, window, process, browser, socket/UIA,
   behavior, and microphone-context collectors.
3. Collector findings are normalized and sorted by severity.
4. Findings at severity 4 or higher contribute their severity to the score;
   the total is capped at 100.
5. The CLI renders a summary or writes the JSON report to standard output.

### Agent and portal

1. The agent starts its scanner thread and HTTP server.
2. Before the first completed scan, the cache reports `status: "scanning"`.
3. After a successful scan, the agent adds `status: "ok"` to the report.
4. On an unexpected scan exception, the agent publishes `status: "error"` and
   an error string; the endpoint returns HTTP 503.
5. The portal polls `/status`, validates the response status, displays
   actionable findings, or shows a helper/scan error.

### Export and other modules

The documented CLI and portal paths do not export reports. The Tk dashboard
contains user-initiated JSON/HTML export controls, but it is not started by
`main.py` or `agent_server.py`. Likewise, `engine/scorer.py`,
`engine/correlator.py`, and `core/attestation_client.py` are not called by
`run_scan()` or the documented launch flows.

## 5. Trust boundaries and privacy

- **Device boundary:** collectors run as the current local process and use
  read-only system interfaces. No debug privilege is enabled.
- **Browser-to-loopback boundary:** the server binds to loopback and emits
  browser CORS headers only for `https://trickme-web.vercel.app`.
- **CORS limitation:** CORS controls browser access; it is not authentication,
  does not prevent local software from making requests, and does not prevent
  trusted portal code from transmitting data.
- **Report sensitivity:** reports may include device model/display context,
  process paths and IDs, browser extension names/profile paths, window
  attributes/titles, and socket metadata. Treat reports as sensitive endpoint
  data.
- **No automatic upload:** the scanner itself has no remote report submission
  flow. A user or trusted client could separately export or transmit a report.

## 6. Reliability and limitations

- Collection is best-effort; per-process access restrictions and unavailable
  Windows APIs can prevent individual checks.
- Some checks use heuristics and can produce false positives or miss activity.
- A low score is not a guarantee of device safety or exam compliance.
- The helper exposes a full report on both `/status` and `/health`; it does not
  provide authentication or a response-redaction layer.
- The current automated test suite contains focused tests for the agent's CORS
  behavior; it does not establish collector accuracy or certify detection
  completeness.

## 7. Deployment topology

- Host `web/` as a static HTTPS site.
- Run one local helper per participant device.
- Keep the page origin and `agent_server.py` allowlist aligned.
- Rebuild and redistribute the executable after changing agent code or origin
  policy; an already-built executable does not acquire source changes.
- Publish user-facing consent, purpose, and retention guidance before
  production use.
