# Product Requirements Document

## 1. Product summary

IntegrityScanner is a Windows-focused, local device-readiness checker for exam
scenarios. It gathers read-only observations about device posture, windows,
processes, browsers, and network activity; it presents findings for human
review. It is an indicator tool, not a way to determine whether a person
cheated or whether software is malicious.

The current product has three entry points:

- A Python command-line scan (`main.py`).
- A local HTTP agent (`agent_server.py`) that refreshes scans and serves the
  latest report to a browser.
- A static exam-readiness page (`web/index.html`) that polls that agent.

The Windows helper can be packaged as a one-file executable with
`build_exe.bat`.

## 2. Problem and users

Exam participants and support staff need a quick, understandable view of
device conditions that may conflict with an exam's published requirements.
Existing device checks can be opaque or overstate what a single technical
signal proves.

Primary users:

- **Exam participant:** runs the local helper, reviews actionable items, and
  resolves them or asks exam support for help.
- **Exam support or administrator:** explains requirements and evaluates
  reported observations in context. The scanner itself does not make
  disciplinary decisions.
- **Deployment maintainer:** builds and hosts the helper and static portal,
  and publishes the applicable consent and data-retention policy.

## 3. Product goals

1. Provide a local, read-only snapshot of relevant device and application
   conditions on supported Windows devices.
2. Explain findings with evidence, limitations, and a practical next step.
3. Keep the scanner usable without an account, a hosted scanning backend, or
   automatic report upload.
4. Make uncertainty, privacy boundaries, and unavailable checks visible.
5. Let the hosted portal display current actionable findings while the local
   helper is running.

## 4. Scope

### 4.1 Current capabilities

- Inspect selected visible-window attributes, accessible process module paths
  and command-line markers, Chromium launch options and extension manifests,
  current-user browser native-messaging registrations, process socket metadata,
  UI Automation module presence, and available Windows security/display/device
  context.
- Return findings with a category, title, explanation, severity, optional
  process/profile identity, evidence, and recommendation.
- Run one scan and print a human-readable report or JSON from the CLI.
- Refresh a cached report in the local agent and serve it to the portal over
  loopback.
- Filter the portal display to findings with severity 4 or higher.
- Build an optional Windows executable and, with an explicitly configured
  local secret, create or verify a local HMAC-signed snapshot through the
  library module.

### 4.2 Explicit non-goals

- Automatically deciding misconduct, intent, or whether a device is safe.
- Keylogging, collecting clipboard contents, webcam recording, behavioral
  biometrics, or uploading telemetry.
- Accessing process memory, enabling debug privileges, or bypassing device
  security policy.
- Treating one observation, a score, a monitor count, a socket, or a software
  permission as proof of wrongdoing.
- A user account system, remote report storage, or a central administration
  service.
- Enforcing exam policy by terminating a process automatically.

## 5. User journeys

### Participant: check a device

1. Obtain and start the helper, or install the documented Python requirements
   and run the scanner from source.
2. Review the CLI output, or open the hosted portal while the agent is running.
3. Read each actionable item and its recommendation.
4. Resolve the item if appropriate, or ask exam support to interpret it.

### Support: interpret a report

1. Receive an observation from the participant, if the participant chooses to
   share it.
2. Review its evidence, collection limitations, and the exam's actual policy.
3. Make any decision outside the scanner using an appropriate human review
   process.

## 6. Functional requirements

| ID | Requirement | Current status |
|---|---|---|
| FR-1 | Run a single scan from the CLI and emit either a readable summary or JSON. | Implemented |
| FR-2 | Collect supported observations without requesting administrator rights or enabling elevated privileges. | Implemented; access can be limited |
| FR-3 | Include scan time, findings, warnings, and available device context in the report. | Implemented |
| FR-4 | Give findings actionable explanations and recommendations, while retaining evidence where available. | Implemented |
| FR-5 | Calculate and cap the CLI report's risk points at 100; only severities of 4 or more contribute. | Implemented |
| FR-6 | Refresh the local report continuously and expose `/status` and `/health` on loopback. | Implemented |
| FR-7 | Permit browser CORS access to the configured portal origin and deny CORS access to other origins. | Implemented |
| FR-8 | Poll the local agent periodically and show actionable findings and connection errors in the portal. | Implemented |
| FR-9 | Make missing access and unsupported checks apparent rather than treating unavailable data as a clean result. | Partially implemented through warnings; collector visibility varies |
| FR-10 | Document the report's local sensitivity and require deployment owners to publish consent and retention terms. | Documentation requirement; a consent/retention workflow is not implemented |

## 7. Quality requirements

- **Privacy:** Do not collect keystrokes, clipboard contents, webcam footage, or
  send reports to a remote service. The report may still contain sensitive
  local device information.
- **Safety:** Use read-only checks for collection. Any future state-changing
  action must be explicit, separately confirmed, and limited to the current
  user's processes.
- **Clarity:** Distinguish findings from proof and identify unavailable checks.
- **Availability:** The portal must explain when the helper is not running or
  has not produced its first report.
- **Compatibility:** Source execution and Windows-specific collection target
  Windows with Python 3.11 or newer. Some checks or evidence may be unavailable
  due to OS version, access restrictions, or optional native components.
- **Local network boundary:** The web agent binds to `127.0.0.1`; browser CORS
  is an origin policy, not authentication or protection against local
  programs.

## 8. Acceptance criteria

1. Running `py -3.11 main.py --cli-scan` completes a single scan and prints a
   human-readable summary.
2. Running `py -3.11 main.py --json` emits valid JSON containing
   `started_at`, `integrity_score`, `device_context`, `warnings`, and
   `findings`.
3. Starting `py -3.11 agent_server.py` makes the latest report available at
   `http://127.0.0.1:8765/status`; `/health` returns the same report.
4. The portal polls every three seconds, displays findings with severity 4 or
   higher, and communicates initial scan and helper-error states.
5. The helper is bound to loopback, and only the configured portal origin
   receives browser CORS permission.
6. User-facing materials state that observations and scores are not proof, and
   describe the kinds of sensitive data present in reports.
7. Release/deployment owners publish a clear user-consent and data-retention
   policy before using the tool with real participants.

## 9. Constraints and open product decisions

- Collection depends on Windows APIs and process visibility; access-denied or
  unsupported checks can reduce coverage.
- The hosted page is static; the scanner and report remain on the participant's
  device unless a person or trusted page code separately transmits them.
- CORS does not authenticate local clients and does not prevent trusted portal
  code from transmitting data.
- The repository does not implement a consent prompt, centralized policy
  management, or report retention controls. These require explicit product
  and deployment decisions before broader use.
- Scores and thresholds are heuristics. They must not be used as automatic
  pass/fail or disciplinary criteria.

## 10. Release boundary

This PRD records the product represented by the current repository. It does not
promise that every module in the codebase is connected to a supported user
workflow. In particular, the Tk dashboard, standalone weighted scorer,
correlator, and signed-snapshot helpers are not invoked by the documented CLI,
agent, or portal flows. See [LLD.md](LLD.md) for implementation boundaries.
