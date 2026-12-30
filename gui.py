#!/usr/bin/env python3
"""
PyEvtxSentinel Desktop GUI (Tkinter / Windows-friendly).

Real-time Windows Event Log & offline .evtx/.json forensic analyzer.
Run with:
    python gui.py
"""

from __future__ import annotations

import ctypes
import json
import platform
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Any

from analyzer import Finding, RuleLoadError, SecurityEventAnalyzer
from loaders import LogLoadError, load_events, load_live_windows_events
from reporters import to_html, to_json, to_markdown

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
ASSETS_DIR = BASE_DIR / "assets"

# Color palette (clean dark security-console theme)
BG_DARK = "#0f172a"
BG_PANEL = "#1e293b"
BG_INPUT = "#0b1220"
FG_TEXT = "#e2e8f0"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
BTN_PRIMARY = "#0284c7"
BTN_SUCCESS = "#0f766e"
BTN_SECONDARY = "#334155"
BTN_WARN = "#b45309"

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
}
SEVERITY_RANK = {"ALL": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _set_windows_app_id() -> None:
    """Ensure Windows taskbar uses PyEvtxSentinel's custom icon instead of python.exe's."""
    if platform.system() == "Windows":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(  # type: ignore[attr-defined]
                "PyEvtxSentinel.Desktop.App"
            )
        except Exception:
            pass


def _is_windows_admin() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _detect_available_channels() -> list[str]:
    channels = ["Security", "System", "Application"]
    optional_channels = [
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Sysmon/Operational",
    ]
    if platform.system() == "Windows":
        for ch in optional_channels:
            try:
                proc = subprocess.run(
                    ["wevtutil", "gl", ch],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode == 0:
                    channels.append(ch)
            except OSError:
                pass
    return channels


def _extract_actor_summary(finding: Finding) -> str:
    data = finding.event_data
    ed = data.get("EventData") if isinstance(data.get("EventData"), dict) else data
    parts = []
    for key in ("TargetUserName", "SubjectUserName", "MemberName", "IpAddress", "ServiceName", "ThreatName", "group_key"):
        val = ed.get(key) if isinstance(ed, dict) else None
        if val:
            parts.append(f"{key}={val}")
        if len(parts) >= 2:
            break
    if data.get("Computer"):
        parts.append(f"Host={data['Computer']}")
    return ", ".join(parts) if parts else "-"


class PyEvtxSentinelGUI(tk.Tk):
    def __init__(self) -> None:
        _set_windows_app_id()
        super().__init__()
        self.title("PyEvtxSentinel - Windows Event Log Security Analyzer")
        self.geometry("1220x780")
        self.minsize(960, 640)
        self.configure(bg=BG_DARK)

        self._logo_header_img: tk.PhotoImage | None = None
        self._window_icon_img: tk.PhotoImage | None = None
        self._apply_window_icon()

        self.all_events: list[dict[str, Any]] = []
        self.filtered_events: list[dict[str, Any]] = []
        self.all_findings: list[Finding] = []
        self.filtered_findings: list[Finding] = []
        self.total_events: int = 0
        self.suppressed_count: int = 0
        self.is_admin: bool = _is_windows_admin()
        self.available_channels: list[str] = _detect_available_channels()

        default_rules = BASE_DIR / "rules" / "rules.yaml"
        default_allowlist = BASE_DIR / "rules" / "allowlist.yaml"

        # No demo file pre-loaded — starts clean for real Windows logs or user-selected .evtx files
        self.logs_var = tk.StringVar(value="")
        self.rules_var = tk.StringVar(value=str(default_rules) if default_rules.exists() else "")
        self.allowlist_var = tk.StringVar(value=str(default_allowlist) if default_allowlist.exists() else "")
        self.live_channel_var = tk.StringVar(value="Security" if self.is_admin else "System")
        self.max_events_var = tk.StringVar(value="500")
        self.min_sev_var = tk.StringVar(value="ALL")
        self.search_var = tk.StringVar(value="")
        self.status_var = tk.StringVar(
            value="Ready. Click 'Scan Live Channel' or 'Scan All Live Channels', or browse for a real .evtx / .json log file."
        )

        self.kpi_vars: dict[str, tk.StringVar] = {
            k: tk.StringVar(value="0")
            for k in ("Events", "Findings", "CRITICAL", "HIGH", "MEDIUM", "LOW", "Suppressed")
        }

        self._configure_styles()
        self._build_ui()

    def _apply_window_icon(self) -> None:
        ico_path = ASSETS_DIR / "logo.ico"
        png_path = ASSETS_DIR / "logo.png"
        if platform.system() == "Windows" and ico_path.exists():
            try:
                self.iconbitmap(default=str(ico_path))
                return
            except tk.TclError:
                pass
        if png_path.exists():
            try:
                self._window_icon_img = tk.PhotoImage(file=str(png_path))
                self.iconphoto(True, self._window_icon_img)
            except tk.TclError:
                pass

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("Treeview", background=BG_INPUT, foreground=FG_TEXT, fieldbackground=BG_INPUT, rowheight=26, borderwidth=0)
        style.configure("Treeview.Heading", background=BG_PANEL, foreground=FG_TEXT, font=("Segoe UI", 9, "bold"), relief="flat")
        style.map("Treeview", background=[("selected", "#1d4ed8")], foreground=[("selected", "#ffffff")])
        style.configure(
            "TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_PANEL,
            foreground=FG_TEXT,
            arrowcolor=FG_TEXT,
            selectbackground=BG_INPUT,
            selectforeground=FG_TEXT,
            bordercolor=BTN_SECONDARY,
            lightcolor=BG_PANEL,
            darkcolor=BG_PANEL,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", BG_INPUT), ("disabled", BG_PANEL)],
            foreground=[("readonly", FG_TEXT), ("disabled", FG_MUTED)],
            selectbackground=[("readonly", BG_INPUT)],
            selectforeground=[("readonly", FG_TEXT)],
            background=[("readonly", BG_PANEL), ("active", BTN_SECONDARY)],
        )
        self.option_add("*TCombobox*Listbox.background", BG_INPUT)
        self.option_add("*TCombobox*Listbox.foreground", FG_TEXT)
        self.option_add("*TCombobox*Listbox.selectBackground", BTN_PRIMARY)
        self.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        style.configure("TNotebook", background=BG_DARK, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_PANEL, foreground=FG_MUTED, padding=(14, 6), font=("Segoe UI", 9, "bold"))
        style.map("TNotebook.Tab", background=[("selected", BTN_PRIMARY)], foreground=[("selected", "#ffffff")])

    def _build_ui(self) -> None:
        # Header with custom logo
        header = tk.Frame(self, bg=BG_DARK, padx=16, pady=10)
        header.pack(fill="x")

        header_logo_path = ASSETS_DIR / "logo_header.png"
        if header_logo_path.exists():
            try:
                self._logo_header_img = tk.PhotoImage(file=str(header_logo_path))
                tk.Label(header, image=self._logo_header_img, bg=BG_DARK).pack(side="left", padx=(0, 10))
            except tk.TclError:
                pass

        title_box = tk.Frame(header, bg=BG_DARK)
        title_box.pack(side="left")
        tk.Label(
            title_box,
            text="PyEvtxSentinel",
            font=("Segoe UI", 16, "bold"),
            fg=ACCENT,
            bg=BG_DARK,
        ).pack(anchor="w")
        tk.Label(
            title_box,
            text="Live Windows Event Log & Offline .EVTX Security Analyzer",
            font=("Segoe UI", 9),
            fg=FG_MUTED,
            bg=BG_DARK,
        ).pack(anchor="w")

        # Windows Administrator badge / 1-click elevation button
        if platform.system() == "Windows":
            if self.is_admin:
                tk.Label(
                    header,
                    text=" Administrator ",
                    font=("Segoe UI", 8, "bold"),
                    fg="#ffffff",
                    bg="#15803d",
                    padx=8,
                    pady=3,
                ).pack(side="right", pady=6)
            else:
                tk.Button(
                    header,
                    text="Relaunch as Admin (for Security Log)",
                    command=self._relaunch_as_admin,
                    bg=BTN_WARN,
                    fg="#ffffff",
                    activebackground="#92400e",
                    activeforeground="#ffffff",
                    font=("Segoe UI", 8, "bold"),
                    relief="flat",
                    padx=10,
                    pady=4,
                    cursor="hand2",
                ).pack(side="right", pady=6)

        # File & Live Channel Controls
        controls = tk.Frame(self, bg=BG_PANEL, padx=14, pady=10)
        controls.pack(fill="x", padx=16, pady=(0, 10))

        self._add_file_row(controls, 0, "Offline Log File (.evtx / .json):", self.logs_var, self._browse_logs)
        self._add_file_row(controls, 1, "Rules YAML:", self.rules_var, self._browse_rules)
        self._add_file_row(controls, 2, "Allowlist YAML (optional):", self.allowlist_var, self._browse_allowlist)

        action_bar = tk.Frame(controls, bg=BG_PANEL)
        action_bar.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(10, 0))

        tk.Label(action_bar, text="Live Channel:", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 9)).pack(side="left")
        channel_box = ttk.Combobox(
            action_bar,
            textvariable=self.live_channel_var,
            values=self.available_channels,
            width=44,
            state="readonly",
        )
        channel_box.pack(side="left", padx=(6, 6))

        tk.Label(action_bar, text="Max:", bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 9)).pack(side="left")
        ttk.Combobox(
            action_bar,
            textvariable=self.max_events_var,
            values=["200", "500", "1000", "2500"],
            width=6,
            state="readonly",
        ).pack(side="left", padx=(4, 8))

        tk.Button(
            action_bar,
            text="Scan Live Channel",
            command=self._run_live_analysis,
            bg=BTN_PRIMARY,
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            action_bar,
            text="Scan All Live Channels",
            command=self._run_all_live_analysis,
            bg=BTN_SUCCESS,
            fg="#ffffff",
            activebackground="#115e59",
            activeforeground="#ffffff",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            action_bar,
            text="Analyze Offline File",
            command=self._run_file_analysis,
            bg=BTN_SECONDARY,
            fg=FG_TEXT,
            activebackground="#475569",
            activeforeground="#ffffff",
            font=("Segoe UI", 9),
            relief="flat",
            padx=10,
            pady=5,
            cursor="hand2",
        ).pack(side="left")

        for label, fmt in (("Export JSON", "json"), ("Export Markdown", "markdown"), ("Export HTML", "html")):
            tk.Button(
                action_bar,
                text=label,
                command=lambda f=fmt: self._export_report(f),
                bg=BTN_SECONDARY,
                fg=FG_TEXT,
                activebackground="#475569",
                activeforeground="#ffffff",
                font=("Segoe UI", 9),
                relief="flat",
                padx=10,
                pady=5,
                cursor="hand2",
            ).pack(side="right", padx=(6, 0))

        controls.columnconfigure(1, weight=1)

        # KPI Strip
        kpi_frame = tk.Frame(self, bg=BG_DARK, padx=16)
        kpi_frame.pack(fill="x", pady=(0, 10))
        kpi_colors = {
            "Events": FG_TEXT,
            "Findings": ACCENT,
            "CRITICAL": "#f87171",
            "HIGH": "#fb923c",
            "MEDIUM": "#fbbf24",
            "LOW": "#60a5fa",
            "Suppressed": "#34d399",
        }
        for idx, (label, var) in enumerate(self.kpi_vars.items()):
            card = tk.Frame(kpi_frame, bg=BG_PANEL, padx=12, pady=8)
            card.pack(side="left", fill="x", expand=True, padx=(0 if idx == 0 else 6, 0))
            tk.Label(card, text=label, bg=BG_PANEL, fg=FG_MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w")
            tk.Label(card, textvariable=var, bg=BG_PANEL, fg=kpi_colors[label], font=("Segoe UI", 14, "bold")).pack(anchor="w")

        # Filter & Search Bar
        filter_bar = tk.Frame(self, bg=BG_DARK, padx=16)
        filter_bar.pack(fill="x", pady=(0, 8))

        tk.Label(filter_bar, text="Min Severity:", bg=BG_DARK, fg=FG_MUTED, font=("Segoe UI", 9)).pack(side="left")
        sev_box = ttk.Combobox(
            filter_bar,
            textvariable=self.min_sev_var,
            values=["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
            width=10,
            state="readonly",
        )
        sev_box.pack(side="left", padx=(6, 16))
        sev_box.bind("<<ComboboxSelected>>", lambda _e: self._apply_filters())

        tk.Label(filter_bar, text="Search (rule, EID, channel, provider, user, IP):", bg=BG_DARK, fg=FG_MUTED, font=("Segoe UI", 9)).pack(side="left")
        search_entry = tk.Entry(
            filter_bar,
            textvariable=self.search_var,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        )
        search_entry.pack(side="left", fill="x", expand=True, padx=(6, 0), ipady=4)
        self.search_var.trace_add("write", lambda *_args: self._apply_filters())

        # Main Split: Tabbed Tables (Findings + All Real Scanned Events) + Detail Inspector
        paned = tk.PanedWindow(self, orient=tk.VERTICAL, bg=BG_DARK, sashwidth=6, sashrelief="flat")
        paned.pack(fill="both", expand=True, padx=16, pady=(0, 8))

        self.notebook = ttk.Notebook(paned)

        # Tab 1: Security Findings
        findings_tab = tk.Frame(self.notebook, bg=BG_PANEL)
        columns = ("timestamp", "severity", "event_id", "rule", "attack", "details")
        self.tree = ttk.Treeview(findings_tab, columns=columns, show="headings", selectmode="browse")
        headings = {
            "timestamp": ("Timestamp", 170),
            "severity": ("Severity", 90),
            "event_id": ("Event ID", 75),
            "rule": ("Rule Name", 280),
            "attack": ("MITRE ATT&CK", 210),
            "details": ("Key Context", 280),
        }
        for col, (title, width) in headings.items():
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        for sev, color in SEVERITY_COLORS.items():
            self.tree.tag_configure(sev, foreground=color)

        yscroll = ttk.Scrollbar(findings_tab, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=yscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        yscroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select_finding)
        self.notebook.add(findings_tab, text="Security Findings (0)")

        # Tab 2: All Real Scanned Events
        raw_tab = tk.Frame(self.notebook, bg=BG_PANEL)
        raw_cols = ("timestamp", "channel", "event_id", "provider", "computer")
        self.raw_tree = ttk.Treeview(raw_tab, columns=raw_cols, show="headings", selectmode="browse")
        raw_headings = {
            "timestamp": ("Timestamp", 185),
            "channel": ("Channel", 240),
            "event_id": ("Event ID", 80),
            "provider": ("Provider", 280),
            "computer": ("Computer", 220),
        }
        for col, (title, width) in raw_headings.items():
            self.raw_tree.heading(col, text=title)
            self.raw_tree.column(col, width=width, anchor="w")

        raw_yscroll = ttk.Scrollbar(raw_tab, orient="vertical", command=self.raw_tree.yview)
        self.raw_tree.configure(yscrollcommand=raw_yscroll.set)
        self.raw_tree.pack(side="left", fill="both", expand=True)
        raw_yscroll.pack(side="right", fill="y")
        self.raw_tree.bind("<<TreeviewSelect>>", self._on_select_raw_event)
        self.notebook.add(raw_tab, text="All Scanned Events (0)")

        paned.add(self.notebook, minsize=240)

        # Detail Inspector
        detail_frame = tk.Frame(paned, bg=BG_PANEL, padx=8, pady=6)
        tk.Label(
            detail_frame,
            text="Selected Event / Finding Details",
            bg=BG_PANEL,
            fg=ACCENT,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        self.detail_text = scrolledtext.ScrolledText(
            detail_frame,
            height=10,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            font=("Consolas", 9),
            relief="flat",
            wrap="word",
        )
        self.detail_text.pack(fill="both", expand=True)
        self.detail_text.configure(state="disabled")
        paned.add(detail_frame, minsize=140)

        # Status Bar
        status_bar = tk.Label(
            self,
            textvariable=self.status_var,
            bg=BG_PANEL,
            fg=FG_MUTED,
            anchor="w",
            padx=16,
            pady=6,
            font=("Segoe UI", 9),
        )
        status_bar.pack(fill="x", side="bottom")

    def _relaunch_as_admin(self) -> None:
        if platform.system() != "Windows":
            return
        params = "" if getattr(sys, "frozen", False) else f'"{Path(__file__).resolve()}"'
        rc = ctypes.windll.shell32.ShellExecuteW(  # type: ignore[attr-defined]
            None, "runas", sys.executable, params, None, 1
        )
        if rc > 32:
            self.destroy()
        else:
            messagebox.showwarning("Elevation Canceled", "Administrator elevation was canceled.")

    def _clear_detail_pane(self) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.configure(state="disabled")

    def _set_detail_text(self, content: str) -> None:
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", content)
        self.detail_text.configure(state="disabled")

    def _add_file_row(
        self,
        parent: tk.Frame,
        row: int,
        label: str,
        var: tk.StringVar,
        command: Any,
    ) -> None:
        tk.Label(parent, text=label, bg=BG_PANEL, fg=FG_TEXT, font=("Segoe UI", 9)).grid(
            row=row, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        tk.Entry(
            parent,
            textvariable=var,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        ).grid(row=row, column=1, sticky="ew", pady=3, ipady=4)
        tk.Button(
            parent,
            text="Browse...",
            command=command,
            bg=BTN_SECONDARY,
            fg=FG_TEXT,
            relief="flat",
            padx=10,
            pady=3,
            cursor="hand2",
        ).grid(row=row, column=2, padx=(8, 0), pady=3)

    def _browse_logs(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Event Log File",
            filetypes=[("Event Logs", "*.evtx *.json *.jsonl"), ("All Files", "*.*")],
        )
        if path:
            self.logs_var.set(path)

    def _browse_rules(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Rules YAML",
            filetypes=[("YAML Files", "*.yaml *.yml"), ("All Files", "*.*")],
        )
        if path:
            self.rules_var.set(path)

    def _browse_allowlist(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Allowlist YAML",
            filetypes=[("YAML Files", "*.yaml *.yml"), ("All Files", "*.*")],
        )
        if path:
            self.allowlist_var.set(path)

    def _get_max_events(self) -> int:
        try:
            return max(1, int(self.max_events_var.get()))
        except ValueError:
            return 500

    def _run_file_analysis(self) -> None:
        logs_path = self.logs_var.get().strip()
        rules_path = self.rules_var.get().strip()
        allowlist_path = self.allowlist_var.get().strip() or None
        if not logs_path:
            messagebox.showwarning("No Log File Selected", "Click 'Browse...' to select a real .evtx or .json file, or use 'Scan Live Channel'.")
            return
        if not rules_path:
            messagebox.showwarning("Missing Rules", "Please select a rules YAML file.")
            return
        self.status_var.set(f"Analyzing {Path(logs_path).name}...")
        threading.Thread(
            target=self._worker_analyze,
            args=(lambda: load_events(logs_path), rules_path, allowlist_path, Path(logs_path).name),
            daemon=True,
        ).start()

    def _run_live_analysis(self) -> None:
        channel = self.live_channel_var.get().strip()
        rules_path = self.rules_var.get().strip()
        allowlist_path = self.allowlist_var.get().strip() or None
        max_events = self._get_max_events()
        if not rules_path:
            messagebox.showwarning("Missing Rules", "Please select a rules YAML file.")
            return
        if channel == "Security" and platform.system() == "Windows" and not self.is_admin:
            if messagebox.askyesno(
                "Administrator Required",
                "Reading the Windows 'Security' Event Log requires Administrator privileges.\n\n"
                "Would you like to relaunch PyEvtxSentinel as Administrator now?",
            ):
                self._relaunch_as_admin()
            return
        self.status_var.set(f"Reading up to {max_events} live events from '{channel}'...")
        threading.Thread(
            target=self._worker_analyze,
            args=(lambda: load_live_windows_events(channel, max_events), rules_path, allowlist_path, f"Live:{channel}"),
            daemon=True,
        ).start()

    def _run_all_live_analysis(self) -> None:
        rules_path = self.rules_var.get().strip()
        allowlist_path = self.allowlist_var.get().strip() or None
        max_events = self._get_max_events()
        if not rules_path:
            messagebox.showwarning("Missing Rules", "Please select a rules YAML file.")
            return
        if platform.system() == "Windows" and not self.is_admin:
            if messagebox.askyesno(
                "Administrator Recommended",
                "Scanning all channels including 'Security' requires Administrator privileges.\n\n"
                "Relaunch as Administrator now? (Choose 'No' to scan non-Security channels only.)",
            ):
                self._relaunch_as_admin()
                return

        channels = [
            ch for ch in self.available_channels
            if ch != "Security" or self.is_admin or platform.system() != "Windows"
        ]
        self.status_var.set(f"Scanning {len(channels)} live Windows channels (up to {max_events} events each)...")

        def _load_all() -> list[dict[str, Any]]:
            combined: list[dict[str, Any]] = []
            for ch in channels:
                try:
                    combined.extend(load_live_windows_events(ch, max_events))
                except LogLoadError:
                    continue
            return combined

        threading.Thread(
            target=self._worker_analyze,
            args=(_load_all, rules_path, allowlist_path, f"Live:All ({len(channels)} channels)"),
            daemon=True,
        ).start()

    def _worker_analyze(self, loader_fn: Any, rules_path: str, allowlist_path: str | None, source_label: str) -> None:
        try:
            events = loader_fn()
            analyzer = SecurityEventAnalyzer(rules_path, allowlist_path=allowlist_path)
            findings = analyzer.analyze_all(events)
            self.after(0, self._on_analysis_complete, events, findings, analyzer.suppressed_count, source_label)
        except (LogLoadError, RuleLoadError) as exc:
            self.after(0, self._on_analysis_error, str(exc))
        except Exception as exc:  # pragma: no cover - defensive UI fallback
            self.after(0, self._on_analysis_error, f"Unexpected error: {exc}")

    def _on_analysis_error(self, message: str) -> None:
        self.status_var.set(f"Error: {message}")
        messagebox.showerror("Analysis Error", message)

    def _on_analysis_complete(
        self,
        events: list[dict[str, Any]],
        findings: list[Finding],
        suppressed_count: int,
        source_label: str,
    ) -> None:
        self.all_events = events
        self.total_events = len(events)
        self.all_findings = findings
        self.suppressed_count = suppressed_count
        self._clear_detail_pane()
        self._apply_filters()
        self.status_var.set(
            f"Completed [{source_label}]: {self.total_events} real event(s) scanned, "
            f"{len(self.all_findings)} security finding(s), {self.suppressed_count} suppressed by allowlist."
        )

    def _apply_filters(self) -> None:
        min_rank = SEVERITY_RANK.get(self.min_sev_var.get(), -1)
        query = self.search_var.get().strip().lower()

        filtered: list[Finding] = []
        for f in self.all_findings:
            if SEVERITY_RANK.get(f.severity, 0) < min_rank:
                continue
            if query:
                haystack = " ".join([
                    str(f.event_id),
                    f.severity,
                    f.rule_name,
                    f.description,
                    " ".join(f.mitre_attack),
                    json.dumps(f.event_data, default=str),
                ]).lower()
                if query not in haystack:
                    continue
            filtered.append(f)

        filtered_raw: list[dict[str, Any]] = []
        for ev in self.all_events:
            if query:
                haystack = " ".join([
                    str(ev.get("EventID", "")),
                    str(ev.get("Channel", "")),
                    str(ev.get("Provider", "")),
                    str(ev.get("Computer", "")),
                    json.dumps(ev.get("EventData", {}), default=str),
                ]).lower()
                if query not in haystack:
                    continue
            filtered_raw.append(ev)

        self.filtered_findings = filtered
        self.filtered_events = filtered_raw
        self._clear_detail_pane()
        self._refresh_tables()
        self._refresh_kpis()

    def _refresh_kpis(self) -> None:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.filtered_findings:
            if f.severity in counts:
                counts[f.severity] += 1
        self.kpi_vars["Events"].set(str(self.total_events))
        self.kpi_vars["Findings"].set(str(len(self.filtered_findings)))
        self.kpi_vars["Suppressed"].set(str(self.suppressed_count))
        for sev, val in counts.items():
            self.kpi_vars[sev].set(str(val))

        self.notebook.tab(0, text=f"Security Findings ({len(self.filtered_findings)})")
        self.notebook.tab(1, text=f"All Scanned Events ({len(self.filtered_events)})")

    def _refresh_tables(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        for idx, f in enumerate(self.filtered_findings):
            attack = ", ".join(f.mitre_attack) if f.mitre_attack else "-"
            self.tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(f.timestamp or "-", f.severity, f.event_id, f.rule_name, attack, _extract_actor_summary(f)),
                tags=(f.severity,),
            )

        for item in self.raw_tree.get_children():
            self.raw_tree.delete(item)
        # Show up to 1,500 rows in the raw events table to keep Tkinter instant
        for idx, ev in enumerate(self.filtered_events[:1500]):
            self.raw_tree.insert(
                "",
                "end",
                iid=str(idx),
                values=(
                    ev.get("TimeCreated") or "-",
                    ev.get("Channel") or "-",
                    ev.get("EventID") if ev.get("EventID") is not None else "-",
                    ev.get("Provider") or "-",
                    ev.get("Computer") or "-",
                ),
            )

    def _on_select_finding(self, _event: Any) -> None:
        selected = self.tree.selection()
        if not selected:
            return
        idx = int(selected[0])
        if idx >= len(self.filtered_findings):
            return
        f = self.filtered_findings[idx]
        pretty = (
            f"Rule:         {f.rule_name}\n"
            f"Severity:     {f.severity}\n"
            f"Event ID:     {f.event_id}\n"
            f"Timestamp:    {f.timestamp or '-'}\n"
            f"MITRE ATT&CK: {', '.join(f.mitre_attack) if f.mitre_attack else '-'}\n"
            f"Description:  {f.description}\n\n"
            f"Event Data:\n{json.dumps(f.event_data, indent=2, default=str)}"
        )
        self._set_detail_text(pretty)

    def _on_select_raw_event(self, _event: Any) -> None:
        selected = self.raw_tree.selection()
        if not selected:
            return
        idx = int(selected[0])
        if idx >= len(self.filtered_events):
            return
        ev = self.filtered_events[idx]
        pretty = (
            f"Channel:   {ev.get('Channel', '-')}\n"
            f"Provider:  {ev.get('Provider', '-')}\n"
            f"Event ID:  {ev.get('EventID', '-')}\n"
            f"Timestamp: {ev.get('TimeCreated', '-')}\n"
            f"Computer:  {ev.get('Computer', '-')}\n\n"
            f"Raw Event Data:\n{json.dumps(ev.get('EventData', {}), indent=2, default=str)}"
        )
        self._set_detail_text(pretty)

    def _export_report(self, fmt: str) -> None:
        if not self.filtered_findings and self.total_events == 0:
            messagebox.showinfo("Nothing to Export", "Run a live scan or analyze a log file first before exporting.")
            return

        ext_map = {
            "html": (".html", [("HTML Report", "*.html")]),
            "markdown": (".md", [("Markdown Report", "*.md")]),
            "json": (".json", [("JSON Report", "*.json")]),
        }
        default_ext, filetypes = ext_map[fmt]
        out_path = filedialog.asksaveasfilename(
            title=f"Save {fmt.upper()} Report",
            defaultextension=default_ext,
            filetypes=filetypes,
        )
        if not out_path:
            return

        if fmt == "html":
            content = to_html(self.filtered_findings, self.total_events)
        elif fmt == "markdown":
            content = to_markdown(self.filtered_findings, self.total_events)
        else:
            content = to_json(self.filtered_findings, self.total_events)

        Path(out_path).write_text(content, encoding="utf-8")
        self.status_var.set(f"Exported {fmt.upper()} report to {out_path}")
        messagebox.showinfo("Report Saved", f"Saved {len(self.filtered_findings)} finding(s) to:\n{out_path}")


if __name__ == "__main__":
    app = PyEvtxSentinelGUI()
    app.mainloop()
