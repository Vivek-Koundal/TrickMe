# IntegrityScanner_v4

IntegrityScanner is a local, read-only Windows endpoint auditing utility. It
reports observations and context; it cannot establish that a user cheated or
that a process is malicious. Review evidence before acting.

## Run

To run from source, use Python 3.11 or newer:

```powershell
py -3.11 -m pip install -r requirements.txt
py -3.11 main.py --cli-scan
py -3.11 main.py --json
py -3.11 agent_server.py
```

The local agent refreshes the report every three seconds and serves it at
`http://127.0.0.1:8765/status`. To build a self-contained Windows helper for
end users, run `build_exe.bat` on a build machine with Python and the listed
dependencies installed. The resulting `dist\IntegrityScannerAgent.exe` does
not require Python on the end-user device. The exam portal example is
`web\index.html`; host it over HTTPS so browsers can poll the local helper.
The helper returns browser-readable CORS headers only to
`https://trickme-web.vercel.app`; existing helper executables must be rebuilt
and redistributed to apply this restriction.

The GUI and Win32-specific collectors require Windows. Administrator rights
improve visibility but are not required. The scanner deliberately does not
enable `SeDebugPrivilege` or access process memory. To optionally build the
signature helper, run `native\build_dll.bat` from a Visual Studio Developer
Command Prompt with the MSVC C++ workload installed. Without the DLL, Python
continues and signature status is reported as unavailable.

## Checks and limitations

- Window checks flag visible windows with capture-exclusion settings and
  topmost script/user-app overlays that use stealth window styles. They do not
  collect keystrokes or window text.
- Process checks inspect accessible module mappings and command lines for known
  capture/automation markers. Missing access is expected for protected processes.
- Browser checks read live Chromium arguments, local extension manifests, and
  current-user native-messaging registrations. Risky declared permissions are
  review prompts, not proof of activity.
- Socket inventory can be noisy because ordinary applications listen or connect.
  Loopback checks are restricted to a small set of common local service ports.
- Environment checks report available Secure Boot, HVCI, RDP, and camera context.
  Virtualization/timing fingerprinting is intentionally omitted. A monitor count
  is not treated as proof of display cloning.
- pycaw does not provide reliable per-process WASAPI capture-session attribution
  through the supported public API used here; the tool reports this limitation
  rather than mislabeling playback sessions as microphone use.
- Keystroke cadence, paste/clipboard monitoring, anti-debugging, VM-exit timing,
  remote heartbeats, and network telemetry are intentionally excluded.

## Scoring and remediation

The displayed risk score sums severity points for actionable findings
(severity 4 or higher) and is capped at 100. Lower scores indicate fewer
actionable findings; low-severity background notes do not affect the score.
No score is a verdict.

JSON and HTML exports are created only after the user selects a destination.
Exports contain local process/profile evidence and should be handled as sensitive
endpoint data. HMAC snapshots require an explicitly configured local secret and
are not transmitted.
