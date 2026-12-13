# Low-Level Design

## 1. Scope and implementation status

This document records interfaces and behavior in the active code paths.
Unless a section says otherwise, details apply to the current Python
implementation in this repository. Several supporting modules exist but are
not wired into the documented CLI/agent launch path; see
["Inactive supporting modules"](#8-inactive-supporting-modules).

## 2. Entry points

### `main.py`

- `run_scan() -> dict[str, Any]`: runs collectors, normalizes findings, sorts
  them by descending severity, and returns a report dictionary.
- `print_clean_report(payload) -> None`: prints a human-readable CLI summary.
- `parse_args(argv) -> argparse.Namespace`: accepts `--cli-scan` and `--json`.
  The scan runs even when `--cli-scan` is omitted.
- `main(argv=None) -> int`: parses arguments, runs one scan, and emits JSON or
  the readable report.

### `agent_server.py`

- `start_agent(port=8765) -> None`: starts the background scan thread and a
  threaded HTTP server bound to `127.0.0.1`.
- `LocalIntegrityHandler`: handles `GET` and `OPTIONS`; only `/status` and
  `/health` are recognized by `GET`.
- `SCAN_INTERVAL_SECONDS = 3.0`.
- `ALLOWED_ORIGINS` contains only `https://trickme-web.vercel.app`.

## 3. Report and finding contracts

### Finding

`core.models.Finding` is a frozen dataclass with these fields:

| Field | Type | Meaning |
|---|---|---|
| `category` | `str` | Signal grouping, such as `environment`, `window`, `process`, `browser`, `network`, `audio`, `device`, or `correlation`. |
| `title` | `str` | Short label for the observation. |
| `detail` | `str` | Human-readable explanation and caveat. |
| `severity` | `int` | Heuristic severity; not a probability or verdict. |
| `pid` | `int \| None` | Related process ID, when available. |
| `profile` | `str \| None` | Related browser profile, when available. |
| `evidence` | `dict[str, Any]` | Supporting local metadata. |
| `recommendation` | `str` | Suggested next step. |

`Finding.to_dict()` returns a dataclass-derived JSON-compatible mapping.

### Active `run_scan()` report

```json
{
  "started_at": "UTC timestamp",
  "integrity_score": 0,
  "device_context": {},
  "warnings": [],
  "findings": []
}
```

`device_context` is produced by `collect_environment()`. Each finding is
normalized by `main._to_dict()`. If its `detail` or `recommendation` is empty,
the normalizer supplies a user-facing fallback.

### Agent response variants

- Initial state: `{"status": "scanning"}`.
- Successful state: the active report fields plus `"status": "ok"`.
- Error state: `{"status": "error", "error": "<exception type and message>"}`.

`GET /status` and `GET /health` return the cached JSON with
`Cache-Control: no-store`; HTTP status is 503 for the error state and 200
otherwise. Unknown GET paths return 404. OPTIONS returns 204. Responses vary
on `Origin`; CORS permission headers are emitted only for an allowlisted
origin.

## 4. Scan orchestration and score

`main.run_scan()` invokes the following in order:

1. `collect_environment()`; adds both its findings and warnings.
2. `audit_windows()`.
3. `audit_process_modules()`.
4. `audit_browsers()`.
5. `audit_sockets()`.
6. `audit_loaded_ui_automation()`.
7. `audit_input_behavior()`; currently emits a privacy/disabled-check warning.
8. `audit_microphone_context()`; currently emits a limitation warning when
   process-level capture attribution is not available.

The active score calculation is:

```text
actionable = findings where severity >= 4
integrity_score = min(100, sum(actionable severity))
```

This score is presented as risk points where lower is better. It is not the
weighted inverse score defined by `engine/scorer.py`; that module is currently
unused by `main.run_scan()`. The CLI and portal use their own presentation
thresholds: high/action-needed when the score is at least 25 or any finding
has severity at least 10; otherwise actionable items are review-needed.

## 5. Collector responsibilities

### Environment: `core/environment_gate.py`

Returns `EnvironmentSnapshot(facts, findings, warnings)`.

- Reads selected registry DWORDs for Secure Boot and HVCI state.
- Runs bounded, non-interactive PowerShell queries for hardware model and
  selected Plug and Play device names.
- Uses Windows display/session APIs to obtain RDP state and display counts.
- Attempts optional native helper checks when `native/native_guard.dll` exists.
- Returns a platform limitation warning off Windows.
- Does not enable privileges or modify device configuration.

### Windows and processes: `collectors/window_process_auditor.py`

- Enumerates visible windows and reads display-affinity flags, extended
  styles, owning process metadata, and a truncated window title.
- Checks accessible process executable/module paths and command-line
  arguments for selected capture/automation markers.
- Attempts optional signature verification when a path and native helper are
  available.
- Skips processes whose relevant metadata is inaccessible or disappears during
  collection.
- Contains a `WindowEventWatcher` helper; it is not started by the documented
  CLI or agent paths.

### Browser: `collectors/browser_auditor.py`

- Enumerates supported Chromium browser processes.
- Reads launch arguments to identify remote-debugging flags and custom
  user-data directories.
- Scans extension manifests under discovered/default profiles for selected
  permissions and host access.
- Reads current-user Chrome and Edge native-messaging host registrations.
- Does not inspect extension runtime behavior; declared permissions are
  indicators, not proof of use.

### Network, UI Automation, and audio: `collectors/ipc_and_net_auditor.py`

- Uses `psutil.net_connections(kind="inet")` for local socket metadata,
  deduplicates entries, and reports selected non-browser processes or browser
  loopback connections to selected ports.
- Searches accessible process mappings for `UIAutomationCore.dll` outside
  selected system/browser allowlists.
- Does not claim per-process microphone capture attribution. Depending on
  platform and installed optional packages, it returns an explanatory warning.

### Input behavior: `collectors/behavior_auditor.py`

Returns no findings and an explicit warning. Keystroke timing and clipboard
monitoring are intentionally disabled.

## 6. Portal and local HTTP behavior

`web/index.html`:

- Polls `http://127.0.0.1:8765/status` immediately and every 3,000 ms.
- Uses `cache: "no-store"`.
- Treats the initial `scanning` state separately from errors and successful
  reports.
- Filters `findings` to numeric severity >= 4.
- Clamps the displayed score to 0..100.
- Creates finding content with `textContent`/text nodes.
- Does not transmit the report to a remote API in the page implementation.

The agent:

- Runs scanning in a daemon thread; the HTTP server is separately threaded.
- Publishes the latest whole report from a lock-protected shared value.
- Waits only the remaining interval after each scan, so slow scans may cause
  the refresh cadence to exceed three seconds.
- CORS does not authenticate the endpoint. Local processes can request it
  regardless of browser origin.
- Suppresses request logs.

## 7. Build and runtime dependencies

- Source runtime: Python 3.11 or newer per the README.
- `psutil` is required; `pywin32` and `pycaw` are Windows-marked dependencies.
- `pyinstaller` is used by `build_exe.bat`.
- The optional native helper requires the separate MSVC build instructions in
  `native/build_dll.bat`.
- The local agent and source CLI share `main.run_scan()`.

## 8. Inactive supporting modules

The following code exists but is not called by `main.run_scan()`,
`agent_server.start_agent()`, or the documented source launch commands:

- `ui/dashboard.py`: Tk dashboard with one-shot scan, report view, JSON/HTML
  export, and a separately confirmed graceful process-termination action.
- `engine/scorer.py`: weighted category score using signer hints and
  deduplication, distinct from the active `main.py` score.
- `engine/correlator.py`: groups findings by PID/profile and appends
  cross-category correlation findings.
- `core/attestation_client.py`: locally HMAC-signs/verifies a report snapshot
  using an explicitly supplied secret or `INTEGRITYSCANNER_HMAC_KEY`; it
  performs no network request.
- `core/privileges.py`: reports current elevation state; it does not enable
  privileges.

These modules should not be represented as active product behavior unless a
future change wires them into an entry point and validates their behavior.

## 9. Test coverage

`tests/test_agent_server_cors.py` verifies that the configured browser origin
receives CORS access and an untrusted origin does not, for both GET and local
network preflight. This test does not verify scan accuracy, coverage,
privacy-policy compliance, or the safety of every collector.
