"""Tkinter dashboard for reviewing and exporting local scan reports."""

from __future__ import annotations

import getpass
import html
import json
import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Any

import psutil

from core.models import Finding, ScanReport


class Dashboard:
    """Render reports, accept scan events, and provide confirmed safe actions."""

    def __init__(
        self,
        root: tk.Tk,
        scan_function: Callable[[], ScanReport],
        event_queue: queue.Queue[Any] | None = None,
    ) -> None:
        """Create dashboard controls and bind report/event callbacks."""
        self.root = root
        self.scan_function = scan_function
        self.event_queue = event_queue or queue.Queue()
        self.report = ScanReport()
        self._running_scan = False
        self._findings: dict[str, Finding] = {}
        self._build()
        self._poll_events()

    def _build(self) -> None:
        """Build the dashboard layout and initial warning banner."""
        self.root.title("IntegrityScanner | Local Endpoint Audit")
        self.root.geometry("1020x690")
        self.root.minsize(800, 520)
        self.root.configure(bg="#101820")

        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("TFrame", background="#101820")
        style.configure("TLabel", background="#101820", foreground="#e6edf3")
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"))
        style.configure("Score.TLabel", font=("Segoe UI", 28, "bold"))
        style.configure(
            "Treeview",
            background="#17232d",
            foreground="#e6edf3",
            fieldbackground="#17232d",
            rowheight=27,
        )
        style.configure("Treeview.Heading", background="#243542", foreground="#e6edf3")
        style.map("Treeview", background=[("selected", "#245d73")])

        outer = ttk.Frame(self.root, padding=18)
        outer.pack(fill="both", expand=True)
        header = ttk.Frame(outer)
        header.pack(fill="x")
        ttk.Label(header, text="IntegrityScanner", style="Title.TLabel").pack(
            side="left"
        )
        self.score_label = ttk.Label(header, text="Integrity 100", style="Score.TLabel")
        self.score_label.pack(side="right")

        self.warning_label = ttk.Label(
            outer,
            text="Local read-only audit. Findings are indicators, not proof. "
            "No key/clipboard capture or outbound telemetry.",
            wraplength=950,
            justify="left",
        )
        self.warning_label.pack(fill="x", pady=(8, 12))

        columns = ("category", "severity", "title", "process", "detail")
        self.tree = ttk.Treeview(outer, columns=columns, show="headings", selectmode="browse")
        for column, width in (
            ("category", 100),
            ("severity", 70),
            ("title", 260),
            ("process", 85),
            ("detail", 430),
        ):
            self.tree.heading(column, text=column.title())
            self.tree.column(column, width=width, minwidth=65, stretch=True)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._show_selection)

        self.detail_label = ttk.Label(
            outer, text="Select a finding to view details.", wraplength=960, justify="left"
        )
        self.detail_label.pack(fill="x", pady=(10, 4))

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(12, 0))
        ttk.Button(actions, text="Scan now", command=self.start_scan).pack(side="left")
        ttk.Button(actions, text="Export JSON", command=self.export_json).pack(
            side="left", padx=8
        )
        ttk.Button(actions, text="Export HTML", command=self.export_html).pack(
            side="left"
        )
        ttk.Button(
            actions, text="Terminate selected process…", command=self.terminate_selected
        ).pack(side="right")
        self.status_label = ttk.Label(actions, text="Ready")
        self.status_label.pack(side="right", padx=12)

    def start_scan(self) -> None:
        """Run one scan on a worker thread and marshal its result to Tk."""
        if self._running_scan:
            return
        self._running_scan = True
        self.status_label.configure(text="Scanning…")

        def worker() -> None:
            """Run scanner away from the GUI thread."""
            try:
                report = self.scan_function()
                self.event_queue.put({"type": "scan_complete", "report": report})
            except Exception as exc:
                self.event_queue.put(
                    {"type": "scan_error", "message": f"{type(exc).__name__}: {exc}"}
                )

        threading.Thread(target=worker, name="IntegrityScan", daemon=True).start()

    def _poll_events(self) -> None:
        """Consume queued scan and window events without blocking the GUI."""
        for _ in range(250):
            try:
                event = self.event_queue.get_nowait()
            except queue.Empty:
                break
            kind = event.get("type") if isinstance(event, dict) else None
            if kind == "scan_complete":
                report = event.get("report")
                if isinstance(report, ScanReport):
                    self._render_report(report)
                self._running_scan = False
                self.status_label.configure(text="Scan complete")
            elif kind == "scan_error":
                self._running_scan = False
                self.status_label.configure(text="Scan failed")
                messagebox.showerror("Scan failed", str(event.get("message", "Unknown error")))
            elif kind == "warning":
                self.status_label.configure(text=str(event.get("message", "Warning")))
            elif kind == "window_event":
                self.status_label.configure(
                    text=f"Live window event observed for PID {event.get('pid', '?')}"
                )
        self.root.after(150, self._poll_events)

    def _render_report(self, report: ScanReport) -> None:
        """Replace the table contents with the supplied scan report."""
        self.report = report
        self._findings.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.score_label.configure(text=f"Integrity {report.integrity_score}/100")
        for index, finding in enumerate(report.findings):
            key = str(index)
            self._findings[key] = finding
            self.tree.insert(
                "",
                "end",
                iid=key,
                values=(
                    finding.category,
                    finding.severity,
                    finding.title,
                    finding.pid or "",
                    finding.detail,
                ),
            )
        warning_count = len(report.warnings)
        self.status_label.configure(
            text=f"{len(report.findings)} observations · {warning_count} limitations"
        )
        if report.warnings:
            self.warning_label.configure(
                text=" | ".join(report.warnings[:4])
                + "  Findings are indicators, not proof; no keys or clipboard data collected."
            )

    def _show_selection(self, _event: tk.Event[tk.Misc]) -> None:
        """Show selected finding detail and recommendation."""
        selected = self.tree.selection()
        finding = self._findings.get(selected[0]) if selected else None
        if finding is None:
            return
        evidence = json.dumps(finding.evidence, ensure_ascii=False, indent=2)
        self.detail_label.configure(
            text=f"{finding.detail}\nRecommendation: {finding.recommendation}\n"
            f"Evidence: {evidence[:1800]}"
        )

    def export_json(self) -> None:
        """Save the current report as JSON through a user-selected file dialog."""
        if not self.report.findings and not self.report.warnings:
            messagebox.showinfo("Nothing to export", "Run a scan before exporting.")
            return
        target = filedialog.asksaveasfilename(
            title="Export scan report",
            defaultextension=".json",
            filetypes=[("JSON report", "*.json")],
        )
        if not target:
            return
        try:
            Path(target).write_text(
                json.dumps(self.report.to_dict(), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        self.status_label.configure(text=f"Saved {os.path.basename(target)}")

    def export_html(self) -> None:
        """Save an escaped, self-contained HTML report."""
        target = filedialog.asksaveasfilename(
            title="Export HTML report",
            defaultextension=".html",
            filetypes=[("HTML report", "*.html")],
        )
        if not target:
            return
        rows = []
        for item in self.report.findings:
            rows.append(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td></tr>".format(
                    html.escape(item.category),
                    item.severity,
                    html.escape(item.title),
                    item.pid if item.pid is not None else "",
                    html.escape(
                        item.detail
                        + "\nRecommendation: "
                        + item.recommendation
                        + "\nEvidence: "
                        + json.dumps(item.evidence, ensure_ascii=False, indent=2)
                    ),
                )
            )
        document = (
            "<!doctype html><meta charset='utf-8'><title>IntegrityScanner report</title>"
            "<style>body{font:14px Segoe UI,sans-serif;background:#101820;color:#e6edf3;"
            "padding:24px}table{border-collapse:collapse;width:100%}td,th{border:1px "
            "solid #52616b;padding:8px;vertical-align:top}pre{white-space:pre-wrap}"
            "</style><h1>IntegrityScanner local report</h1>"
            f"<p>Integrity score: {self.report.integrity_score}/100</p>"
            "<p>Signals are indicators, not proof. Review before action.</p>"
            "<table><thead><tr><th>Category</th><th>Severity</th><th>Title</th>"
            "<th>PID</th><th>Details</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
        try:
            Path(target).write_text(document, encoding="utf-8")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        self.status_label.configure(text=f"Saved {os.path.basename(target)}")

    def terminate_selected(self) -> None:
        """Gracefully terminate only a selected, non-system process owned by this user."""
        selected = self.tree.selection()
        finding = self._findings.get(selected[0]) if selected else None
        if finding is None or finding.pid is None:
            messagebox.showinfo("No process selected", "Select a finding with a process ID.")
            return
        pid = finding.pid
        if pid in {0, 4, os.getpid()}:
            messagebox.showerror("Action blocked", "System and scanner processes are protected.")
            return
        try:
            process = psutil.Process(pid)
            name = process.name()
            owner = process.username().split("\\")[-1].lower()
            current_user = getpass.getuser().split("\\")[-1].lower()
            if owner != current_user:
                messagebox.showerror(
                    "Action blocked", "Only processes owned by the current user can be stopped."
                )
                return
            created = process.create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
            messagebox.showerror("Process unavailable", str(exc))
            return
        approved = messagebox.askyesno(
            "Confirm graceful termination",
            f"Request termination of {name} (PID {pid})?\n\n"
            "This sends a graceful terminate request only. Unsaved work may be lost.",
            icon="warning",
        )
        if not approved:
            return
        try:
            current = psutil.Process(pid)
            if current.create_time() != created:
                messagebox.showerror(
                    "Action cancelled", "The PID now refers to a different process."
                )
                return
            current.terminate()
            current.wait(timeout=5)
        except psutil.TimeoutExpired:
            messagebox.showwarning(
                "Termination pending",
                "The process did not exit within five seconds; it was not force-killed.",
            )
            return
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
            messagebox.showerror("Termination failed", str(exc))
            return
        messagebox.showinfo("Process stopped", f"{name} (PID {pid}) exited.")


def run_dashboard(
    scan_function: Callable[[], ScanReport],
    event_queue: queue.Queue[Any] | None = None,
) -> None:
    """Start the dashboard and trigger its initial scan."""
    root = tk.Tk()
    dashboard = Dashboard(root, scan_function, event_queue)
    root.after(100, dashboard.start_scan)
    root.mainloop()
