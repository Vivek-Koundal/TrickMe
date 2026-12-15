import { useEffect, useState } from "react";
import type { CSSProperties } from "react";
import AsciiAquarium from "./components/ui/ascii-aquarium";

const STATUS_URL = "http://127.0.0.1:8765/status";
const POLL_INTERVAL_MS = 3000;

const COMMANDS = [
  {
    title: "Step 1 · Clone the repository",
    command: "git clone https://github.com/Vivek-Koundal/TrickMe.git",
    label: "clone repository command",
  },
  {
    title: "Step 2 · Enter the project folder",
    command: "cd TrickMe",
    label: "enter project folder command",
  },
  {
    title: "Step 3 · Install dependencies",
    command: "-m pip install -r requirements.txt",
    label: "install dependencies command",
    usesPython: true,
  },
  {
    title: "Step 4 · Start the local helper",
    command: "agent_server.py",
    label: "start local helper command",
    usesPython: true,
  },
  {
    title: "Optional · One-time CLI scan",
    command: "main.py --cli-scan",
    label: "one-time CLI scan command",
    usesPython: true,
  },
  {
    title: "Optional · JSON report",
    command: "main.py --json",
    label: "JSON scan command",
    usesPython: true,
  },
];

const PYTHON_COMMAND_CHECKS = [
  { command: "python --version", label: "check the python command" },
  { command: "py -3 --version", label: "check the py launcher" },
  { command: "pip --version", label: "check which Python pip uses" },
];

const CHROME_EXTENSION_STEPS = [
  {
    title: "Step 1 · Open Chrome extensions",
    description: <>In Chrome, open <code>chrome://extensions</code>.</>,
  },
  {
    title: "Step 2 · Enable Developer mode",
    description: "Turn on Developer mode in the top-right corner.",
  },
  {
    title: "Step 3 · Load the extension folder",
    description: <>Choose <b>Load unpacked</b>, select this repository&apos;s <code>chrome_extension</code> folder, then confirm with <b>Select Folder</b>.</>,
  },
  {
    title: "Step 4 · Review permissions",
    description: <>Review Chrome&apos;s access notice. If no prompt appears, open the extension&apos;s <b>Details</b> page and check <b>Permissions</b> and <b>Site access</b>. Keep the extension enabled.</>,
  },
];

const CHROME_EXTENSION_PERMISSIONS = [
  {
    name: "Tabs",
    description: "Reads open tab URLs locally to match AI-service hostnames. Chrome may describe this as “Read your browsing history”. Tab titles, page contents, and URL paths are not sent.",
  },
  {
    name: "Storage and alarms",
    description: "Stores your optional custom-domain list and schedules a small periodic status check.",
  },
  {
    name: "Local helper access",
    description: "Connects only to http://127.0.0.1:8765 and sends recognized provider names and matching hostnames to the helper on this device.",
  },
];

type Finding = {
  severity: number | string;
  title?: string;
  detail?: string;
  recommendation?: string;
};

type AiActivity = {
  monitorActive: boolean;
  providers: string[];
};

type PortalState = {
  kind: "connecting" | "scanning" | "error" | "good" | "warn" | "bad";
  message: string;
  updated: string;
  risk: number | null;
  showSetup: boolean;
  count: string;
  emptyMessage: string;
  findings: Finding[];
  runningApps: string[];
  runningAppsIncomplete: boolean;
};

const initialState: PortalState = {
  kind: "connecting",
  message: "Connecting to local helper…",
  updated: "Waiting for the first device report",
  risk: null,
  showSetup: true,
  count: "Awaiting report",
  emptyMessage: "The latest device report will appear here.",
  findings: [],
  runningApps: [],
  runningAppsIncomplete: false,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isFinding(value: unknown): value is Finding {
  return isRecord(value) && (typeof value.severity === "number" || typeof value.severity === "string");
}

async function copyText(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall back for browsers or pages that deny clipboard access.
    }
  }

  const field = document.createElement("textarea");
  field.value = text;
  field.setAttribute("readonly", "");
  field.style.position = "fixed";
  field.style.opacity = "0";
  document.body.appendChild(field);
  field.select();
  const copied = document.execCommand("copy");
  field.remove();
  if (!copied) throw new Error("Clipboard access was denied.");
}

function CopyCommand({ command, label }: { command: string; label: string }) {
  const [feedback, setFeedback] = useState<"Copy" | "Copied" | "Copy failed">("Copy");

  useEffect(() => {
    if (feedback === "Copy") return;
    const timer = window.setTimeout(() => setFeedback("Copy"), 1800);
    return () => window.clearTimeout(timer);
  }, [feedback]);

  async function handleCopy() {
    try {
      await copyText(command);
      setFeedback("Copied");
    } catch {
      setFeedback("Copy failed");
    }
  }

  return (
    <button
      className="copy-button"
      type="button"
      onClick={handleCopy}
      aria-label={feedback === "Copied" ? "Command copied" : `Copy ${label}`}
    >
      {feedback}
    </button>
  );
}

function FindingCard({ item, number }: { item: Finding; number: number }) {
  return (
    <article className="issue">
      <span className="severity">Severity {item.severity}</span>
      <h3><span className="issue-number">{number}.</span> {item.title || "Device item"}</h3>
      <p>
        <b>What is wrong: </b>
        {item.detail || "Review this item with your exam support team."}
      </p>
      <p>
        <b>How to fix: </b>
        {item.recommendation || "Review this item with your exam support team."}
      </p>
    </article>
  );
}

function App() {
  const [portal, setPortal] = useState<PortalState>(initialState);
  const [pythonCommand, setPythonCommand] = useState<"python" | "py -3">("python");
  const [aiActivity, setAiActivity] = useState<AiActivity>({
    monitorActive: false,
    providers: [],
  });

  useEffect(() => {
    let active = true;
    let timer = 0;

    async function refreshReport() {
      try {
        const response = await fetch(STATUS_URL, { cache: "no-store" });
        const raw: unknown = await response.json();
        if (!active) return;
        if (!isRecord(raw) || typeof raw.status !== "string") {
          throw new Error("The local helper returned an invalid report.");
        }

        const activity = isRecord(raw.ai_activity) ? raw.ai_activity : {};
        setAiActivity({
          monitorActive: activity.monitor_active === true,
          providers: Array.isArray(activity.providers)
            ? activity.providers.filter((provider): provider is string => typeof provider === "string")
            : [],
        });

        if (raw.status === "scanning") {
          setPortal({
            kind: "scanning",
            message: "Initial device check running",
            updated: "Waiting for the first device report",
            risk: null,
            showSetup: false,
            count: "Scanning",
            emptyMessage: "The helper is checking this device. The report will appear automatically.",
            findings: [],
            runningApps: [],
            runningAppsIncomplete: false,
          });
          return;
        }

        if (!response.ok || raw.status === "error") {
          const error = typeof raw.error === "string" ? raw.error : "The local helper could not complete its check.";
          throw new Error(error);
        }
        if (raw.status !== "ok") {
          throw new Error("The local helper returned an unrecognized status.");
        }

        const findings = Array.isArray(raw.findings) ? raw.findings.filter(isFinding) : [];
        const actionable = findings.filter((item) => Number(item.severity) >= 4);
        const scoreValue = Number(raw.integrity_score) || 0;
        const risk = Math.max(0, Math.min(100, scoreValue));
        const kind = risk >= 25 || actionable.some((item) => Number(item.severity) >= 10)
          ? "bad"
          : actionable.length
            ? "warn"
            : "good";
        const startedAt = typeof raw.started_at === "string" ? new Date(raw.started_at).toLocaleTimeString() : "";
        const runningApps = Array.isArray(raw.running_apps)
          ? raw.running_apps.filter((name): name is string => typeof name === "string")
          : [];

        setPortal({
          kind,
          message: kind === "bad" ? "Action needed" : kind === "warn" ? "Review items below" : "Device check looks good",
          updated: startedAt ? `Last updated ${startedAt}` : "Report received",
          risk,
          showSetup: false,
          count: `${actionable.length} ${actionable.length === 1 ? "item" : "items"}`,
          emptyMessage: "No actionable items were reported.",
          findings: actionable,
          runningApps,
          runningAppsIncomplete: raw.running_apps_incomplete === true,
        });
      } catch (error) {
        if (!active) return;
        setAiActivity({ monitorActive: false, providers: [] });
        setPortal({
          kind: "error",
          message: "Local helper unavailable",
          updated: error instanceof Error ? error.message : "Could not read the local device report.",
          risk: null,
          showSetup: true,
          count: "Setup required",
          emptyMessage: "Start the local helper. If your browser shows a local-network access prompt, allow it.",
          findings: [],
          runningApps: [],
          runningAppsIncomplete: false,
        });
      } finally {
        if (active) timer = window.setTimeout(refreshReport, POLL_INTERVAL_MS);
      }
    }

    void refreshReport();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, []);

  const scoreStyle = {
    "--score-angle": `${(portal.risk ?? 0) * 3.6}deg`,
  } as CSSProperties;
  const helperConnected = !portal.showSetup;
  const showExtensionSetup = helperConnected && !aiActivity.monitorActive;
  const showScan = helperConnected && aiActivity.monitorActive;
  const showAiActivity = showScan && aiActivity.providers.length > 0;

  return (
    <>
      <AsciiAquarium
        className="aquarium-layer"
        ariaLabel="Aquarium background with four independently swimming tiled fish and flowing shoals"
        background="#000000"
        style={{
          position: "fixed",
          inset: 0,
          zIndex: 0,
          width: "100vw",
          height: "100vh",
          minHeight: 0,
        }}
      />
      <div className="backdrop" aria-hidden="true" />
      <main>
        <header className="topbar">
          <div className="brand">
            <span className="brand-mark" aria-hidden="true">&gt;_</span>
            IntegrityScanner
          </div>
          <div className="live-pill"><span className="live-dot" />Local scan service</div>
        </header>

        <section className="hero">
          <p className="eyebrow">Exam readiness</p>
          <h1>Device integrity check</h1>
          <p className="intro">A clear view of the indicators reported by the local exam helper. Keep the helper running while you take your exam.</p>
        </section>

        <section
          id="source-setup"
          className="card setup-card"
          aria-labelledby="source-setup-heading"
          hidden={!portal.showSetup}
        >
          <div className="section-heading">
            <div>
              <h2 id="source-setup-heading">Run the helper from source</h2>
              <p>Install Git and Python 3.11 or newer, open PowerShell, then copy each command.</p>
            </div>
          </div>
          <div className="python-help">
            <h3>Check which Python command works on your PC</h3>
            <p>
              Run these checks in PowerShell. Use a command that reports Python 3.11 or newer.
              If <code>python</code> says it was not found or opens the Microsoft Store, try{" "}
              <code>py -3</code>.
            </p>
            <div className="python-checks">
              {PYTHON_COMMAND_CHECKS.map(({ command, label }) => (
                <div className="command-row" key={command}>
                  <code>{command}</code>
                  <CopyCommand command={command} label={label} />
                </div>
              ))}
            </div>
            <p>
              Select the working command below; all setup commands will use it consistently.
              If neither check works, install Python 3.11 or newer and reopen PowerShell. A
              standalone <code>pip --version</code> shows which Python pip belongs to, but
              you still need a working Python command to run the scanner.
            </p>
            <fieldset className="python-command-choice">
              <legend>Use this Python command</legend>
              <label>
                <input
                  type="radio"
                  name="python-command"
                  value="python"
                  checked={pythonCommand === "python"}
                  onChange={() => setPythonCommand("python")}
                />
                <code>python</code>
              </label>
              <label>
                <input
                  type="radio"
                  name="python-command"
                  value="py -3"
                  checked={pythonCommand === "py -3"}
                  onChange={() => setPythonCommand("py -3")}
                />
                <code>py -3</code>
              </label>
            </fieldset>
          </div>
          <div className="steps">
            {COMMANDS.map(({ title, command, label, usesPython = false }) => {
              const fullCommand = usesPython ? `${pythonCommand} ${command}` : command;
              return (
                <div className="setup-step" key={title}>
                  <h3>{title}</h3>
                  <div className="command-row">
                    <code>{fullCommand}</code>
                    <CopyCommand command={fullCommand} label={label} />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section
          id="chrome-extension-setup"
          className="card setup-card extension-setup-card"
          aria-labelledby="chrome-extension-setup-heading"
          hidden={!showExtensionSetup}
        >
          <div className="section-heading">
            <div>
              <h2 id="chrome-extension-setup-heading">Connect the Chrome extension</h2>
              <p>Once its monitor connects, these steps disappear and the scan stays visible.</p>
            </div>
          </div>
          <ol className="extension-steps">
            {CHROME_EXTENSION_STEPS.map(({ title, description }) => (
              <li className="extension-step" key={title}>
                <h3>{title}</h3>
                <p>{description}</p>
              </li>
            ))}
          </ol>
          <section className="permissions-panel" aria-labelledby="permissions-heading">
            <h3 id="permissions-heading">Permissions this extension requests</h3>
            <ul>
              {CHROME_EXTENSION_PERMISSIONS.map(({ name, description }) => (
                <li key={name}>
                  <strong>{name}</strong>
                  <span>{description}</span>
                </li>
              ))}
            </ul>
            <p className="permissions-privacy">
              Matched activity remains on this device. The extension does not send it to Vercel.
            </p>
          </section>
        </section>

        <section className="card scan-card" aria-live="polite" hidden={!showScan}>
          <div className="scan-summary">
            <div>
              <div className="status">
                <span className={`status-dot ${portal.kind === "good" ? "good" : portal.kind === "bad" || portal.kind === "error" ? "bad" : ""}`} />
                <span>{portal.message}</span>
              </div>
              <p className="updated">{portal.updated}</p>
            </div>
            <div
              className="score-ring"
              role="img"
              aria-label={portal.risk === null ? "Risk score: not available" : `Risk score: ${portal.risk} out of 100`}
              style={scoreStyle}
            >
              <div className="score-inner">
                <strong>{portal.risk ?? "—"}</strong>
                <span>risk / 100</span>
              </div>
            </div>
          </div>
          <div className="review-area">
            <div className="review-header">
              <h2>Items to review</h2>
              <span className="review-count">{portal.count}</span>
            </div>
            <div id="issues">
              {portal.findings.length
                ? portal.findings.map((item, index) => (
                    <FindingCard
                      item={item}
                      number={index + 1}
                      key={`${item.title ?? "finding"}-${index}`}
                    />
                  ))
                : <p className={`empty ${portal.kind === "error" ? "error" : ""}`}>{portal.emptyMessage}</p>}
            </div>
            <p className="footnote">Findings are indicators for review, not proof of misconduct. Only actionable items are listed here.</p>
          </div>
        </section>

        <section
          className="card running-apps-card"
          aria-labelledby="running-apps-heading"
          hidden={!showScan}
        >
          <div className="running-apps-header">
            <div>
              <h2 id="running-apps-heading">Open apps</h2>
              <p>Visible app windows only; background services are excluded. This does not affect the risk score.</p>
            </div>
            <span className="review-count">
              {portal.runningApps.length} {portal.runningApps.length === 1 ? "app" : "apps"}
            </span>
          </div>
          {portal.runningApps.length ? (
            <ul className="running-apps-list">
              {portal.runningApps.map((name) => <li key={name}>{name}</li>)}
            </ul>
          ) : (
            <p className="running-apps-empty">
              {portal.kind === "scanning"
                ? "Collecting the app list…"
                : "No accessible apps with visible windows were reported in the latest scan."}
            </p>
          )}
          <p className="running-apps-note">
            {portal.runningAppsIncomplete && "Some process names could not be read. "}
            Windows system-directory and protected processes may be omitted.
          </p>
        </section>

        <section
          className="card ai-activity-card"
          aria-labelledby="ai-activity-heading"
          aria-live="polite"
          hidden={!showAiActivity}
        >
          <div className="ai-activity-header">
            <div>
              <h2 id="ai-activity-heading">AI activity in Chrome</h2>
              <p>Informational only; this does not affect the risk score.</p>
            </div>
            <span className={`ai-monitor-state ${aiActivity.monitorActive ? "connected" : ""}`}>
              {aiActivity.monitorActive ? "Monitor active" : "Monitor not connected"}
            </span>
          </div>
          <p className="ai-detected">
            Detected: {aiActivity.providers.join(", ")}
          </p>
        </section>
      </main>
    </>
  );
}

export default App;
