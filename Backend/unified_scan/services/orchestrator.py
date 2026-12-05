"""
AttackLens Unified Scan Orchestration Engine

Coordinates and executes security scans across all 9 AttackLens security engines in sequence:
1. Port & Network Discovery (scan)
2. HTTP Detection & Header Audit (scan)
3. Endpoint & Route Discovery (scan)
4. Web Application Attack-Surface Analysis (attack_surface)
5. Technology Fingerprinting (technology_fingerprinting)
6. TLS / SSL Security Analysis (tls_analysis)
7. Security Configuration Audit (analysis)
8. API Security Deep Analysis (api_analysis)
9. Codebase Security Analysis / SAST (codebase_analysis)
"""

import datetime
import io
import json
import logging
import os
import socket
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional, Callable

import requests
from django.utils import timezone

from .findings_engine import FindingsEngine
from .risk_engine import RiskScoringEngine
from ..models import UnifiedScanRecord

# Import existing scanner engines directly
from scan.views import (
    clean_and_extract_target,
    parse_http_target,
    COMMON_PORTS,
    scan_single_port,
    perform_http_detection,
    crawl_target_endpoints
)
from attack_surface.services.web_application_analyzer import analyze_web_application_attack_surface
from technology_fingerprinting.views import analyze_target_technologies
from tls_analysis.services.tls_scanner import scan_tls_security
from analysis.engine.analyzer import analyze_security_configuration
from api_analysis.services.api_scanner import scan_api_inventory
from codebase_analysis.services.codebase_scanner import (
    analyze_extracted_workspace,
    scan_project_zip
)

logger = logging.getLogger(__name__)

MODULE_METADATA: Dict[str, Dict[str, Any]] = {
    "ports": {
        "name": "Port & Network Discovery",
        "short_name": "Port Scanner",
        "page_id": "ports",
        "category": "Network & Host"
    },
    "http": {
        "name": "HTTP Detection & Header Audit",
        "short_name": "HTTP Inspector",
        "page_id": "http",
        "category": "Web Application"
    },
    "endpoints": {
        "name": "Endpoint & Route Discovery",
        "short_name": "Endpoint Discovery",
        "page_id": "endpoints",
        "category": "Web Application"
    },
    "attack-surface": {
        "name": "Web Application & Form Analysis",
        "short_name": "Web App Analysis",
        "page_id": "attack-surface",
        "category": "Web Application"
    },
    "fingerprint": {
        "name": "Technology Fingerprinting",
        "short_name": "Tech Fingerprint",
        "page_id": "fingerprint",
        "category": "Web Application"
    },
    "tls": {
        "name": "TLS / SSL Security Analysis",
        "short_name": "TLS/SSL Audit",
        "page_id": "tls",
        "category": "Encryption & Config"
    },
    "security-config": {
        "name": "Security Configuration Audit",
        "short_name": "Security Config",
        "page_id": "security-config",
        "category": "Encryption & Config"
    },
    "api-analysis": {
        "name": "API Security & Deep Analysis",
        "short_name": "API Security",
        "page_id": "api-analysis",
        "category": "Source & API"
    },
    "codebase-analysis": {
        "name": "Codebase Security (SAST & Secrets)",
        "short_name": "SAST & Secrets",
        "page_id": "codebase-analysis",
        "category": "Source & API"
    }
}

# Global registry of abort signals for active scans
ACTIVE_SCAN_ABORT_SIGNALS: Dict[str, threading.Event] = {}


class UnifiedScanOrchestrator:
    """
    Stateful orchestrator executing the selected suite of security modules for a given UnifiedScanRecord.
    """

    def __init__(
        self,
        scan_record_id: str,
        target: str,
        active_module_ids: List[str],
        scan_profile: str = "standard",
        intensity: str = "normal",
        codebase_source_type: str = "path",
        codebase_path: str = "",
        uploaded_zip_bytes: Optional[bytes] = None,
        uploaded_zip_name: str = "",
        event_callback: Optional[Callable[[Dict[str, Any]], None]] = None
    ):
        self.scan_record_id = str(scan_record_id)
        self.target = target.strip()
        self.active_module_ids = [m for m in active_module_ids if m in MODULE_METADATA]
        self.scan_profile = scan_profile.lower()
        self.intensity = intensity.lower()
        self.codebase_source_type = codebase_source_type
        self.codebase_path = codebase_path
        self.uploaded_zip_bytes = uploaded_zip_bytes
        self.uploaded_zip_name = uploaded_zip_name
        self.event_callback = event_callback

        self.abort_event = threading.Event()
        ACTIVE_SCAN_ABORT_SIGNALS[self.scan_record_id] = self.abort_event

        self.cleaned_target = clean_and_extract_target(self.target) or self.target
        self.resolved_ip = ""
        self.logs: List[Dict[str, Any]] = []
        self.module_statuses: Dict[str, Dict[str, Any]] = {}
        self.module_results: Dict[str, Any] = {}
        self.findings: List[Dict[str, Any]] = []
        self.start_time = 0.0

        # Initialize module statuses
        for mod_id in MODULE_METADATA:
            if mod_id in self.active_module_ids:
                self.module_statuses[mod_id] = {
                    "id": mod_id,
                    "status": "pending",
                    "progress_percent": 0,
                    "current_step": "Queued in orchestration pipeline",
                    "duration_seconds": 0.0,
                    "findings_count": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "summary_text": "Waiting for execution slot"
                }
            else:
                self.module_statuses[mod_id] = {
                    "id": mod_id,
                    "status": "skipped",
                    "progress_percent": 0,
                    "current_step": "Skipped by configuration",
                    "duration_seconds": 0.0,
                    "findings_count": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "summary_text": "Module disabled"
                }

    def emit_event(self, event_type: str, module_id: str, module_name: str, level: str, message: str, data: Any = None):
        """Emits a structured log/progress event and invokes the listener callback."""
        now_str = datetime.datetime.now().strftime("%H:%M:%S")
        log_entry = {
            "id": f"{int(time.time() * 1000)}-{len(self.logs)}",
            "timestamp": now_str,
            "module_id": module_id,
            "module_name": module_name,
            "level": level,
            "message": message
        }
        self.logs.append(log_entry)

        payload = {
            "event": event_type,
            "scan_id": self.scan_record_id,
            "module_id": module_id,
            "module_name": module_name,
            "level": level,
            "message": message,
            "log": log_entry,
            "elapsed_seconds": round(time.time() - self.start_time, 2) if self.start_time else 0.0,
            "module_statuses": self.module_statuses,
            "data": data
        }

        if self.event_callback:
            try:
                self.event_callback(payload)
            except Exception as e:
                logger.error(f"Error in event callback: {e}")

    def update_db_record(self, status: str, progress_percent: int, current_module_id: str = "", error_msg: str = ""):
        """Persists intermediate or final scan status to database record."""
        try:
            from ..models import UnifiedScanRecord
            record = UnifiedScanRecord.objects.filter(id=self.scan_record_id).first()
            if not record:
                return

            record.status = status
            record.progress_percent = progress_percent
            record.current_module_id = current_module_id
            record.cleaned_target = self.cleaned_target
            record.resolved_ip = self.resolved_ip
            record.module_statuses = self.module_statuses
            record.module_results = self.module_results
            record.findings = self.findings
            record.logs = self.logs[-200:]  # Keep last 200 logs
            
            if error_msg:
                record.error_message = error_msg

            if status == "RUNNING" and not record.started_at:
                record.started_at = timezone.now()
            elif status in ("COMPLETED", "FAILED", "ABORTED"):
                record.completed_at = timezone.now()
                score, grade, risk_text, summary_counts = self.calculate_security_posture()
                record.overall_score = score
                record.score_grade = grade
                record.risk_rating = risk_text
                record.findings_summary = summary_counts

            record.save()
        except Exception as e:
            logger.error(f"Failed to update UnifiedScanRecord in DB: {e}")

    def run(self) -> Dict[str, Any]:
        """
        Executes the unified scan sequence synchronously or within a background worker.
        """
        self.start_time = time.time()
        self.update_db_record(status="RUNNING", progress_percent=0, current_module_id="orchestrator")

        self.emit_event(
            "init", "orchestrator", "Unified Orchestrator", "info",
            f"Initiating Unified Security Assessment on [{self.target}] with {len(self.active_module_ids)} active module(s) ({self.scan_profile.upper()} profile)"
        )

        # Pre-resolve target IP
        try:
            addr_info = socket.getaddrinfo(self.cleaned_target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            self.resolved_ip = addr_info[0][4][0]
            self.emit_event(
                "dns_resolved", "orchestrator", "Unified Orchestrator", "info",
                f"Target resolved: {self.cleaned_target} -> {self.resolved_ip}"
            )
        except Exception as e:
            self.emit_event(
                "dns_warning", "orchestrator", "Unified Orchestrator", "warn",
                f"DNS pre-resolution warning for '{self.cleaned_target}': {e}"
            )

        total_active = len(self.active_module_ids)

        for index, module_id in enumerate(self.active_module_ids):
            if self.abort_event.is_set():
                self.emit_event("aborted", "orchestrator", "Unified Orchestrator", "warn", "Unified scan aborted by user.")
                self.update_db_record(status="ABORTED", progress_percent=int((index / max(1, total_active)) * 100), error_msg="Aborted by user request")
                break

            mod_meta = MODULE_METADATA.get(module_id, {"name": module_id, "short_name": module_id})
            mod_name = mod_meta["short_name"]

            # Skip codebase-analysis cleanly when no source path or ZIP archive was provided
            if module_id == "codebase-analysis":
                has_zip = self.codebase_source_type == "zip" and bool(self.uploaded_zip_bytes)
                has_path = bool(self.codebase_path and self.codebase_path.strip())
                if not has_zip and not has_path:
                    self.module_statuses[module_id]["status"] = "skipped"
                    self.module_statuses[module_id]["progress_percent"] = 100
                    self.module_statuses[module_id]["current_step"] = "Skipped — no source code provided"
                    self.module_statuses[module_id]["summary_text"] = "No source code provided (live target scan only)"
                    self.emit_event(
                        "module_complete", module_id, mod_name, "info",
                        "Skipped [Codebase Security (SAST)]: no source path or archive provided."
                    )
                    curr_progress = int(((index + 1) / max(1, total_active)) * 100)
                    self.update_db_record(status="RUNNING", progress_percent=curr_progress, current_module_id=module_id)
                    continue

            # Update module state to running
            self.module_statuses[module_id]["status"] = "running"
            self.module_statuses[module_id]["current_step"] = "Executing security engine..."
            mod_start = time.time()

            base_progress = int((index / max(1, total_active)) * 100)
            self.update_db_record(status="RUNNING", progress_percent=base_progress, current_module_id=module_id)

            self.emit_event("module_start", module_id, mod_name, "info", f"Started module execution: [{mod_meta['name']}]")

            try:
                mod_result, mod_findings = self._execute_single_module(module_id)
                mod_duration = round(time.time() - mod_start, 2)

                self.module_results[module_id] = mod_result
                self.findings.extend(mod_findings)

                # Persist and deduplicate findings in Unified Findings database
                try:
                    scan_rec = UnifiedScanRecord.objects.filter(id=self.scan_record_id).first()
                    FindingsEngine.ingest_findings(
                        source_module=module_id,
                        target=self.target,
                        raw_findings=mod_findings,
                        scan_record=scan_rec
                    )
                except Exception as fe_err:
                    logger.warning(f"Could not persist findings to FindingsEngine: {fe_err}")

                findings_count = {
                    "critical": len([f for f in mod_findings if f["severity"] == "critical"]),
                    "high": len([f for f in mod_findings if f["severity"] == "high"]),
                    "medium": len([f for f in mod_findings if f["severity"] == "medium"]),
                    "low": len([f for f in mod_findings if f["severity"] == "low"]),
                    "info": len([f for f in mod_findings if f["severity"] == "info"]),
                }

                self.module_statuses[module_id]["status"] = "completed"
                self.module_statuses[module_id]["progress_percent"] = 100
                self.module_statuses[module_id]["duration_seconds"] = mod_duration
                self.module_statuses[module_id]["findings_count"] = findings_count
                self.module_statuses[module_id]["summary_text"] = f"{len(mod_findings)} finding(s) detected ({mod_duration}s)"
                self.module_statuses[module_id]["current_step"] = "Completed successfully"

                level = "warn" if (findings_count["critical"] > 0 or findings_count["high"] > 0) else "success"
                self.emit_event(
                    "module_complete", module_id, mod_name, level,
                    f"Completed [{mod_meta['name']}] with {len(mod_findings)} finding(s) in {mod_duration}s."
                )

            except Exception as e:
                mod_duration = round(time.time() - mod_start, 2)
                err_msg = str(e)
                logger.error(f"Module {module_id} failed during unified scan: {err_msg}", exc_info=True)

                self.module_statuses[module_id]["status"] = "failed"
                self.module_statuses[module_id]["progress_percent"] = 100
                self.module_statuses[module_id]["duration_seconds"] = mod_duration
                self.module_statuses[module_id]["current_step"] = f"Failed: {err_msg}"
                self.module_statuses[module_id]["summary_text"] = f"Error: {err_msg[:60]}"

                self.emit_event(
                    "module_error", module_id, mod_name, "error",
                    f"Module [{mod_meta['name']}] encountered error: {err_msg}"
                )

            curr_progress = int(((index + 1) / max(1, total_active)) * 100)
            self.update_db_record(status="RUNNING", progress_percent=curr_progress, current_module_id=module_id)

        # Finalize scan
        if not self.abort_event.is_set():
            score, grade, risk_text, summary_counts = self.calculate_security_posture()
            self.update_db_record(status="COMPLETED", progress_percent=100, current_module_id="")
            
            total_duration = round(time.time() - self.start_time, 2)
            self.emit_event(
                "complete", "orchestrator", "Unified Orchestrator", "success",
                f"Unified Security Assessment finished in {total_duration}s. Posture Score: {score}/100 (Grade {grade} - {risk_text})"
            )

        # Clean up abort signal
        ACTIVE_SCAN_ABORT_SIGNALS.pop(self.scan_record_id, None)

        score, grade, risk_text, summary_counts = self.calculate_security_posture()
        return {
            "id": self.scan_record_id,
            "target": self.target,
            "status": "COMPLETED" if not self.abort_event.is_set() else "ABORTED",
            "progress_percent": 100 if not self.abort_event.is_set() else self.module_statuses,
            "overall_score": score,
            "score_grade": grade,
            "risk_rating": risk_text,
            "findings_summary": summary_counts,
            "module_statuses": self.module_statuses,
            "module_results": self.module_results,
            "findings": self.findings,
            "logs": self.logs
        }

    # ─── Normalization Helpers ──────────────────────────────────────────────────

    @staticmethod
    def _normalize_confidence(val: Any) -> str:
        if isinstance(val, str) and val.lower() in ("certain", "firm", "tentative"):
            return val.lower()
        try:
            num = float(val)
            if num >= 0.9:
                return "certain"
            if num >= 0.7:
                return "firm"
            return "tentative"
        except (TypeError, ValueError):
            return "firm"

    @staticmethod
    def _default_cvss_for_severity(severity: str) -> float:
        return {
            "critical": 9.1,
            "high": 7.5,
            "medium": 5.3,
            "low": 3.1,
            "info": 0.0,
        }.get((severity or "medium").lower(), 5.0)

    @staticmethod
    def _cwe_for_category(category: str, default: str = "CWE-693") -> str:
        cat = (category or "").lower()
        return {
            "security_headers": "CWE-693",
            "cookies": "CWE-614",
            "cors": "CWE-942",
            "https": "CWE-319",
            "redirects": "CWE-319",
            "http_methods": "CWE-749",
            "information_disclosure": "CWE-200",
            "certificate": "CWE-295",
            "protocol": "CWE-326",
            "cipher": "CWE-327",
            "tls": "CWE-326",
            "authentication": "CWE-306",
            "rate_limiting": "CWE-770",
            "graphql": "CWE-200",
            "api_documentation": "CWE-200",
            "deprecated_version": "CWE-1104",
        }.get(cat, default)

    # ─── Individual Module Execution Handlers ───────────────────────────────────

    def _execute_single_module(self, module_id: str) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Routes execution to the designated security module implementation."""
        if module_id == "ports":
            return self._run_port_scan()
        elif module_id == "http":
            return self._run_http_detection()
        elif module_id == "endpoints":
            return self._run_endpoint_discovery()
        elif module_id == "attack-surface":
            return self._run_attack_surface()
        elif module_id == "fingerprint":
            return self._run_technology_fingerprint()
        elif module_id == "tls":
            return self._run_tls_analysis()
        elif module_id == "security-config":
            return self._run_security_config()
        elif module_id == "api-analysis":
            return self._run_api_analysis()
        elif module_id == "codebase-analysis":
            return self._run_codebase_analysis()
        else:
            raise ValueError(f"Unknown module ID: {module_id}")

    def _run_port_scan(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes Port & Network Discovery."""
        ip = self.resolved_ip
        if not ip:
            addr_info = socket.getaddrinfo(self.cleaned_target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            ip = addr_info[0][4][0]
            self.resolved_ip = ip

        if self.scan_profile == "deep":
            # Extended port set
            ports_to_scan = sorted(list(COMMON_PORTS.keys()) + [8008, 8081, 8888, 9090, 9200, 9443, 10000, 27017])
            timeout = 0.4
            max_workers = 35
        elif self.scan_profile == "quick":
            ports_to_scan = [21, 22, 80, 443, 3000, 8000, 8080]
            timeout = 0.3
            max_workers = 10
        else:
            ports_to_scan = sorted(COMMON_PORTS.keys())
            timeout = 0.4
            max_workers = 25

        open_ports = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(scan_single_port, ip, port, timeout, 0.005): port
                for port in ports_to_scan
            }
            for future in as_completed(futures):
                p = future.result()
                if p is not None:
                    open_ports.append(p)

        open_ports.sort()

        # Live non-destructive banner grabbing & unauthenticated service verification
        banners: Dict[int, str] = {}
        unauth_services: Dict[int, str] = {}

        def _grab_banner(port_num: int) -> tuple[int, str, str]:
            banner_txt = ""
            unauth_info = ""
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            try:
                with socket.socket(family, socket.SOCK_STREAM) as s:
                    s.settimeout(1.2)
                    s.connect((ip, port_num))
                    if port_num == 6379:
                        s.sendall(b"PING\r\n")
                        resp = s.recv(256).decode("utf-8", errors="ignore").strip()
                        banner_txt = resp[:120]
                        if "+PONG" in resp:
                            unauth_info = "Redis responded +PONG without authentication"
                    elif port_num == 9200:
                        s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                        resp = s.recv(512).decode("utf-8", errors="ignore")
                        banner_txt = resp.splitlines()[0][:120] if resp else ""
                        if "cluster_name" in resp:
                            unauth_info = "Elasticsearch cluster metadata accessible without authentication"
                    elif port_num in (21, 22, 23, 25, 110, 143, 3306, 5432, 27017):
                        try:
                            resp = s.recv(256).decode("utf-8", errors="ignore").strip()
                            banner_txt = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in resp)[:120].strip()
                        except Exception:
                            pass
            except Exception:
                pass
            return port_num, banner_txt, unauth_info

        banner_targets = [p for p in open_ports if p in (21, 22, 23, 25, 110, 143, 3306, 5432, 6379, 9200, 27017)]
        if banner_targets:
            with ThreadPoolExecutor(max_workers=min(8, len(banner_targets))) as b_exec:
                for p_num, b_txt, u_txt in b_exec.map(_grab_banner, banner_targets):
                    if b_txt:
                        banners[p_num] = b_txt
                    if u_txt:
                        unauth_services[p_num] = u_txt

        port_details = [
            {
                "port": p,
                "service": COMMON_PORTS.get(p, "UNKNOWN"),
                "status": "open",
                **({"banner": banners[p]} if p in banners else {}),
            }
            for p in open_ports
        ]

        result = {
            "success": True,
            "target": self.target,
            "cleaned_target": self.cleaned_target,
            "ip": ip,
            "total_ports_scanned": len(ports_to_scan),
            "open_ports_count": len(open_ports),
            "open_ports": open_ports,
            "open_port_details": port_details
        }

        findings = []
        # Flag live exposed sensitive / administrative network ports
        risky_ports = {
            21: ("Exposed FTP Port (21/TCP)", "Cleartext FTP service accepts unencrypted connections, allowing credential sniffing and anonymous file probing.", "CWE-319", 6.5, "high", "Disable FTP and migrate transfers to SFTP (SSH) or FTPS, and block port 21 on external firewalls."),
            23: ("Exposed Telnet Port (23/TCP)", "Unencrypted remote shell listener enables credential interception and brute-force attacks.", "CWE-319", 7.5, "high", "Disable the Telnet daemon immediately, switch administration to key-based SSH, and close port 23."),
            445: ("Exposed SMB Service (445/TCP)", "SMB file sharing port is reachable externally, exposing shares and SMB relay / RCE attack vectors.", "CWE-284", 7.5, "high", "Block TCP 445 at the perimeter firewall and restrict SMB strictly to internal VPN subnets."),
            1433: ("Exposed Microsoft SQL Server Port (1433/TCP)", "Database listener is directly reachable on the network, exposing sa/login brute-forcing and data exfiltration.", "CWE-284", 6.5, "medium", "Bind MSSQL to private VPC interfaces only and enforce firewall allowlists."),
            1521: ("Exposed Oracle Database Port (1521/TCP)", "Database listener is directly reachable on the network interface.", "CWE-284", 6.5, "medium", "Restrict port 1521 to trusted application servers via network security groups."),
            3306: ("Exposed MySQL Database Port (3306/TCP)", "MySQL listener is directly exposed to network connections, allowing brute-force and DB exploit attempts.", "CWE-284", 6.8, "medium", "Set bind-address=127.0.0.1 in my.cnf or restrict TCP 3306 to application hosts via firewall."),
            3389: ("Exposed RDP Remote Desktop Port (3389/TCP)", "Remote Desktop interface is publicly reachable, inviting credential stuffing and BlueKeep-style exploits.", "CWE-284", 7.2, "high", "Place RDP behind a VPN or bastion gateway, enable Network Level Authentication (NLA), and block public 3389."),
            5432: ("Exposed PostgreSQL Port (5432/TCP)", "PostgreSQL database listener is reachable externally, exposing pg_hba authentication to network attackers.", "CWE-284", 6.8, "medium", "Configure listen_addresses = 'localhost' in postgresql.conf and firewall TCP 5432."),
            5900: ("Exposed VNC Remote Desktop Port (5900/TCP)", "VNC remote desktop service exposes graphical control and weak VNC password brute-forcing.", "CWE-284", 7.5, "high", "Disable direct external VNC access and tunnel VNC strictly over SSH or VPN."),
            6379: ("Exposed Redis Key-Value Store (6379/TCP)", "Redis listener is exposed on the network; unauthenticated access can leak all cached keys/sessions or write SSH keys/crontabs.", "CWE-284", 7.5, "high", "Set bind 127.0.0.1, enable requirepass / ACLs in redis.conf, and block TCP 6379 externally."),
            9200: ("Exposed Elasticsearch API Port (9200/TCP)", "Elasticsearch HTTP REST API is reachable externally, allowing index enumeration and data exfiltration.", "CWE-284", 7.5, "high", "Bind Elasticsearch to private interfaces, enable X-Pack TLS/authentication, and block public 9200."),
            27017: ("Exposed MongoDB Service (27017/TCP)", "MongoDB listener is exposed to the network, risking unauthenticated collection dumps or ransomware wipe.", "CWE-284", 7.5, "high", "Set net.bindIp to 127.0.0.1, enable authorization in mongod.conf, and block TCP 27017 at the firewall."),
        }

        for p in open_ports:
            if p in risky_ports:
                title, desc, cwe, cvss, sev, fix = risky_ports[p]
                if p in unauth_services:
                    sev = "critical"
                    cvss = 9.8 if p == 6379 else 9.1
                    cwe = "CWE-306"
                    title = f"Unauthenticated {COMMON_PORTS.get(p, 'Service')} Exposed ({p}/TCP)"
                    desc = f"Live probe verified {unauth_services[p]}. Any remote client can read/modify stored data without credentials."

                ev: Dict[str, Any] = {
                    "ip": ip,
                    "port": p,
                    "service": COMMON_PORTS.get(p, "UNKNOWN"),
                    "state": "open",
                }
                if p in banners:
                    ev["banner"] = banners[p]
                if p in unauth_services:
                    ev["verification"] = unauth_services[p]

                findings.append({
                    "id": f"port-{p}-{int(time.time())}",
                    "moduleId": "ports",
                    "moduleName": "Port Scanner",
                    "title": title,
                    "severity": sev,
                    "confidence": "certain",
                    "cvss": cvss,
                    "cwe": cwe,
                    "location": f"{self.cleaned_target}:{p}",
                    "evidence": ev,
                    "description": desc,
                    "remediation": fix,
                })

        return result, findings

    def _run_http_detection(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes HTTP / HTTPS Inspection."""
        target_info, err = parse_http_target(self.target)
        if err or not target_info:
            target_info = {"raw_target": self.target, "hostname": self.cleaned_target, "path": "/", "has_explicit_scheme": False}

        result = perform_http_detection(target_info)
        findings = []

        # Analyze live HTTP inspector findings
        if result.get("reachable"):
            sec_headers = result.get("security_headers", {})
            final_url = result.get("final_url") or self.target
            protocol = (result.get("protocol") or "").upper()
            is_loopback = self.cleaned_target in ("127.0.0.1", "localhost", "::1")

            if protocol == "HTTP":
                findings.append({
                    "id": f"http-cleartext-{int(time.time())}",
                    "moduleId": "http",
                    "moduleName": "HTTP Inspector",
                    "title": "Unencrypted HTTP Transport Without HTTPS Upgrade",
                    "severity": "low" if is_loopback else "medium",
                    "confidence": "certain",
                    "cvss": 3.7 if is_loopback else 5.3,
                    "cwe": "CWE-319",
                    "location": final_url,
                    "evidence": {
                        "final_url": final_url,
                        "protocol": protocol,
                        "status_code": result.get("status_code"),
                    },
                    "description": "Target serves content over plaintext HTTP without redirecting to HTTPS.",
                    "remediation": "Redirect all HTTP requests to HTTPS (301/308) and enable Strict-Transport-Security (HSTS)."
                })
            elif not sec_headers.get("Strict-Transport-Security", {}).get("present"):
                findings.append({
                    "id": f"http-hsts-{int(time.time())}",
                    "moduleId": "http",
                    "moduleName": "HTTP Inspector",
                    "title": "Missing Strict-Transport-Security (HSTS) Header",
                    "severity": "low",
                    "confidence": "certain",
                    "cvss": 3.7,
                    "cwe": "CWE-319",
                    "location": final_url,
                    "evidence": {
                        "final_url": final_url,
                        "protocol": protocol,
                        "header_missing": "Strict-Transport-Security",
                    },
                    "description": "HTTPS response omits Strict-Transport-Security, leaving clients vulnerable to first-hop SSL stripping.",
                    "remediation": "Configure Strict-Transport-Security: max-age=31536000; includeSubDomains."
                })

            server_header = result.get("server")
            if server_header and server_header != "Undisclosed" and any(char.isdigit() for char in server_header):
                findings.append({
                    "id": f"http-banner-{int(time.time())}",
                    "moduleId": "http",
                    "moduleName": "HTTP Inspector",
                    "title": f"Web Server Version Disclosure ({server_header})",
                    "severity": "low",
                    "confidence": "certain",
                    "cvss": 2.6,
                    "cwe": "CWE-200",
                    "location": final_url,
                    "evidence": {"server_header": server_header, "status_code": result.get("status_code")},
                    "description": f"Detailed server software version banner leaked in HTTP response: '{server_header}'.",
                    "remediation": "Configure web server (e.g. server_tokens off in Nginx) to suppress precise version numbers."
                })

        return result, findings

    def _run_endpoint_discovery(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes Endpoint & Route Discovery and verifies live HTTP status before flagging."""
        target_info, _ = parse_http_target(self.target)
        if not target_info:
            target_info = {"raw_target": self.target, "hostname": self.cleaned_target, "scheme": "http", "path": "/"}

        max_pages = 25 if self.scan_profile == "deep" else (10 if self.scan_profile == "standard" else 5)
        result = crawl_target_endpoints(target_info, max_pages=max_pages)
        findings = []

        discovered_eps = result.get("discovered_endpoints", [])
        sensitive_rules = [
            ("/.env", "Exposed Environment Secrets File (/.env)", "critical", 9.1, "CWE-200", "Remove .env from web root, block dotfiles (location ~ /\\. { deny all; }), and rotate any exposed API keys or database credentials."),
            ("/.git/head", "Exposed Git Repository Metadata (/.git/HEAD)", "high", 7.5, "CWE-200", "Block access to .git directories in web server config and remove .git from deployed artifacts."),
            ("/.git/config", "Exposed Git Configuration (/.git/config)", "high", 7.5, "CWE-200", "Block access to .git directories in web server config and rotate any repository tokens."),
            ("/phpinfo.php", "Exposed PHP Diagnostic Page (/phpinfo.php)", "medium", 5.3, "CWE-200", "Delete phpinfo.php from production servers to prevent environment and extension leakage."),
            ("/server-status", "Exposed Apache Server Status (/server-status)", "medium", 5.3, "CWE-200", "Restrict mod_status /server-status to localhost or disable it in production."),
            ("/actuator/env", "Exposed Spring Boot Actuator Environment (/actuator/env)", "high", 7.5, "CWE-200", "Disable sensitive actuator endpoints or protect /actuator/** behind admin authentication."),
            ("/debug", "Exposed Debug Endpoint (/debug)", "medium", 5.3, "CWE-489", "Disable debug endpoints in production builds and require authentication."),
            ("/swagger", "Exposed Swagger API Documentation", "low", 3.1, "CWE-200", "Restrict interactive API documentation to internal networks or authenticated developers."),
            ("/openapi", "Exposed OpenAPI Schema Documentation", "low", 3.1, "CWE-200", "Restrict OpenAPI schema routes in production if endpoints are internal."),
            ("/api/schema", "Exposed API Schema Endpoint", "low", 3.1, "CWE-200", "Require authentication on API schema endpoints for non-public APIs."),
            ("/actuator", "Exposed Management Actuator Endpoint", "medium", 5.3, "CWE-200", "Expose only /actuator/health publicly and lock down all other management endpoints."),
            ("/metrics", "Exposed Operational Metrics Endpoint (/metrics)", "low", 3.7, "CWE-200", "Bind metrics endpoints to an internal monitoring network or require bearer token auth."),
            ("/admin", "Publicly Reachable Administrative Interface (/admin)", "info", 0.0, "CWE-200", "Restrict administrative portals via VPN/IP allowlist and enforce MFA."),
        ]

        checked_urls = set()
        for ep in discovered_eps:
            if not isinstance(ep, dict):
                url_str = str(ep)
                status_code = None
            else:
                url_str = ep.get("url", "")
                status_code = ep.get("status_code")

            if not url_str or url_str in checked_urls:
                continue

            url_lower = url_str.lower()
            matched_rule = None
            for kw, title, sev, cvss, cwe, fix in sensitive_rules:
                if kw in url_lower:
                    matched_rule = (kw, title, sev, cvss, cwe, fix)
                    break

            if not matched_rule:
                continue

            checked_urls.add(url_str)
            kw, title, sev, cvss, cwe, fix = matched_rule

            # Verify live HTTP status and content signature (prevents SPA soft-200 HTML false positives)
            content_type = ""
            body_sample = ""
            try:
                probe_resp = requests.get(url_str, timeout=3.5, allow_redirects=False, verify=False)
                status_code = probe_resp.status_code
                content_type = probe_resp.headers.get("Content-Type", "").lower()
                body_sample = (probe_resp.text or "")[:1000]
            except Exception:
                if status_code is None:
                    continue

            if status_code in (404, 410) or status_code >= 500:
                continue

            # Guard against SPA catch-all HTML responses returning 200 for nonexistent files
            is_html_fallback = "text/html" in content_type or body_sample.lstrip().lower().startswith(("<!doctype html", "<html"))
            if kw == "/.env":
                if status_code == 200 and (is_html_fallback or "=" not in body_sample):
                    continue
            elif kw == "/.git/head":
                if status_code == 200 and "ref:" not in body_sample.lower():
                    continue
            elif kw == "/.git/config":
                if status_code == 200 and "[core]" not in body_sample.lower():
                    continue
            elif kw == "/phpinfo.php":
                if status_code == 200 and "php version" not in body_sample.lower():
                    continue
            elif kw in ("/actuator/env", "/swagger.json", "/openapi.json", "/api/schema"):
                if status_code == 200 and is_html_fallback and "swagger" not in body_sample.lower() and "openapi" not in body_sample.lower():
                    continue

            if status_code in (401, 403):
                sev = "info"
                cvss = 0.0
                title = f"Auth-Protected Sensitive Route Detected: {kw} (HTTP {status_code})"
                desc = f"Endpoint {url_str} returned HTTP {status_code}, confirming authentication/access control is enforced."
            elif status_code in (301, 302, 307, 308):
                sev = "info"
                cvss = 0.0
                title = f"Sensitive Route Redirects: {kw} (HTTP {status_code})"
                desc = f"Request to {url_str} returned HTTP {status_code} redirect."
            else:
                desc = f"Live probe confirmed unauthenticated accessible route {url_str} returning HTTP {status_code} ({content_type or 'raw'})."

            findings.append({
                "id": f"ep-sens-{abs(hash(url_str)) % 100000}",
                "moduleId": "endpoints",
                "moduleName": "Endpoint Discovery",
                "title": title,
                "severity": sev,
                "confidence": "certain",
                "cvss": cvss,
                "cwe": cwe,
                "location": url_str,
                "evidence": {
                    "url": url_str,
                    "http_status": status_code,
                    "content_type": content_type or "unspecified",
                    "matched_pattern": kw,
                },
                "description": desc,
                "remediation": fix,
            })

        return result, findings

    def _run_attack_surface(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes Web Application Attack-Surface Analysis."""
        max_pages = 20 if self.scan_profile == "deep" else (10 if self.scan_profile == "standard" else 5)
        result = analyze_web_application_attack_surface(self.target, max_crawl_pages=max_pages)
        findings = []

        # Extract real issues from observations and crawled forms
        for obs in result.get("observations", []):
            obs_type = obs.get("type", "")
            if obs_type == "session_cookie_flags":
                findings.append({
                    "id": f"as-cookie-{int(time.time())}",
                    "moduleId": "attack-surface",
                    "moduleName": "Web App Analysis",
                    "title": obs.get("title") or "Session Cookies Missing Recommended Security Flags",
                    "severity": (obs.get("severity") or "low").lower(),
                    "confidence": "certain",
                    "cvss": 3.7,
                    "cwe": "CWE-614",
                    "location": result.get("cleaned_target") or self.target,
                    "evidence": {"observation_type": obs_type, "details": obs.get("description")},
                    "description": obs.get("description") or "Session cookie missing Secure or HttpOnly flags.",
                    "remediation": "Set Secure, HttpOnly, and SameSite attributes on all session cookies."
                })

        # Check live crawled forms for cleartext password transmission and missing CSRF tokens
        csrf_keywords = ("csrf", "_token", "authenticity_token", "xsrf", "anti-forgery", "verificationtoken")
        for form in result.get("forms", []):
            action = str(form.get("action") or "")
            method = str(form.get("method") or "GET").upper()
            inputs = form.get("input_names") or []
            has_password = any("pass" in str(inp).lower() for inp in inputs)
            if has_password and action.lower().startswith("http://"):
                findings.append({
                    "id": f"as-cleartext-form-{abs(hash(action)) % 100000}",
                    "moduleId": "attack-surface",
                    "moduleName": "Web App Analysis",
                    "title": "Password Form Submits Over Unencrypted HTTP",
                    "severity": "high",
                    "confidence": "certain",
                    "cvss": 7.5,
                    "cwe": "CWE-319",
                    "location": action,
                    "evidence": {"form_action": action, "method": method, "inputs": inputs},
                    "description": f"HTML form containing a password field submits credentials in cleartext over HTTP to {action}.",
                    "remediation": "Serve all authentication pages over HTTPS and update the form action to use https://."
                })

            if method == "POST" and inputs:
                has_csrf = any(any(ck in str(inp).lower() for ck in csrf_keywords) for inp in inputs)
                if not has_csrf:
                    findings.append({
                        "id": f"as-csrf-form-{abs(hash(action)) % 100000}",
                        "moduleId": "attack-surface",
                        "moduleName": "Web App Analysis",
                        "title": f"POST Form Missing Anti-CSRF Token ({action})",
                        "severity": "medium",
                        "confidence": "firm",
                        "cvss": 5.4,
                        "cwe": "CWE-352",
                        "location": action,
                        "evidence": {"form_action": action, "method": method, "input_names": inputs[:12]},
                        "description": f"State-changing POST form targeting {action} does not include an anti-CSRF token field, potentially allowing cross-site request forgery if cookie auth is used.",
                        "remediation": "Include a cryptographically random per-session CSRF token in every state-changing POST form and set SameSite=Lax/Strict on session cookies."
                    })

        # Also preserve explicit findings if returned by analyzer
        for f in result.get("findings", []):
            sev = (f.get("severity") or "medium").lower()
            findings.append({
                "id": f.get("id") or f"as-{int(time.time())}-{len(findings)}",
                "moduleId": "attack-surface",
                "moduleName": "Web App Analysis",
                "title": f.get("title") or "Web Application Attack Vector Identified",
                "severity": sev,
                "confidence": self._normalize_confidence(f.get("confidence", "firm")),
                "cvss": float(f.get("cvss_score") or f.get("cvss") or self._default_cvss_for_severity(sev)),
                "cwe": f.get("cwe") or "CWE-20",
                "location": f.get("location") or f.get("url") or self.target,
                "evidence": f.get("evidence") or {},
                "description": f.get("description") or "Input or form attack surface detected.",
                "remediation": f.get("remediation") or f.get("recommendation") or "Validate and sanitize user input parameters on server side."
            })

        return result, findings

    def _run_technology_fingerprint(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes Technology Fingerprinting."""
        target_info, _ = parse_http_target(self.target)
        if not target_info:
            target_info = {"raw_target": self.target, "hostname": self.cleaned_target, "scheme": "http", "path": "/"}

        max_pages = 10 if self.scan_profile == "deep" else (5 if self.scan_profile == "standard" else 3)
        result = analyze_target_technologies(target_info, max_pages=max_pages)
        findings = []

        # Check for outdated or sensitive technology disclosures
        tech_list = result.get("technologies", [])
        for t in tech_list:
            if isinstance(t, dict):
                cat = t.get("category", "")
                # Fingerprint engine uses key 'technology'; fallback to 'name' for legacy data
                name = t.get("technology") or t.get("name", "")
                version = t.get("version", "")
                if cat == "cms" and version:
                    findings.append({
                        "id": f"fp-{int(time.time())}-{len(findings)}",
                        "moduleId": "fingerprint",
                        "moduleName": "Tech Fingerprint",
                        "title": f"CMS Platform Fingerprinted: {name} {version}",
                        "severity": "low",
                        "cvss": 3.1,
                        "cwe": "CWE-200",
                        "location": self.target,
                        "description": f"The application discloses its CMS platform and version: {name} {version}.",
                        "remediation": "Keep CMS plugins and core updated to latest security patches."
                    })

        return result, findings

    def _run_tls_analysis(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes TLS / SSL Security Analysis."""
        result = scan_tls_security(self.target)
        findings = []

        raw_findings = result.get("findings", [])
        for f in raw_findings:
            sev = (f.get("severity") or "medium").lower()
            cat = f.get("category") or "tls"
            findings.append({
                "id": f.get("id") or f"tls-{int(time.time())}-{len(findings)}",
                "moduleId": "tls",
                "moduleName": "TLS/SSL Audit",
                "title": f.get("title") or "TLS/SSL Cryptographic Weakness",
                "severity": sev,
                "confidence": self._normalize_confidence(f.get("confidence", "firm")),
                "cvss": float(f.get("cvss_score") or f.get("cvss") or self._default_cvss_for_severity(sev)),
                "cwe": f.get("cwe") or self._cwe_for_category(cat, "CWE-326"),
                "location": f"{self.cleaned_target}:443",
                "evidence": f.get("evidence") or {},
                "description": f.get("description") or "Cryptographic configuration weakness detected in TLS/SSL parameters.",
                "remediation": f.get("remediation") or f.get("recommendation") or "Disable obsolete protocols and enforce modern cipher suites with PFS."
            })

        return result, findings

    def _run_security_config(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes Security Configuration Audit."""
        result = analyze_security_configuration(self.target)
        findings = []

        raw_findings = result.get("findings", [])
        for f in raw_findings:
            sev = (f.get("severity") or "medium").lower()
            cat = f.get("category") or "security_headers"
            findings.append({
                "id": f.get("id") or f"sec-{int(time.time())}-{len(findings)}",
                "moduleId": "security-config",
                "moduleName": "Security Config",
                "title": f.get("title") or "Security Configuration Weakness",
                "severity": sev,
                "confidence": self._normalize_confidence(f.get("confidence", "certain")),
                "cvss": float(f.get("cvss_score") or f.get("cvss") or self._default_cvss_for_severity(sev)),
                "cwe": f.get("cwe") or self._cwe_for_category(cat, "CWE-693"),
                "location": f.get("header_name") or f.get("location") or self.target,
                "evidence": f.get("evidence") or {},
                "description": f.get("description") or "Security configuration audit identified missing or permissive controls.",
                "remediation": f.get("remediation") or f.get("recommendation") or "Configure strict HTTP security headers and cookie flags."
            })

        return result, findings

    def _run_api_analysis(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes API Security & Deep Analysis."""
        max_pages = 25 if self.scan_profile == "deep" else (15 if self.scan_profile == "standard" else 5)
        result = scan_api_inventory(self.target, max_crawl_pages=max_pages)
        findings = []

        raw_findings = result.get("findings", [])
        for f in raw_findings:
            sev = (f.get("severity") or "info").lower()
            cat = f.get("category") or "api_documentation"
            evidence = f.get("evidence") or {}
            loc = (
                f.get("endpoint")
                or f.get("location")
                or (evidence.get("endpoint") if isinstance(evidence, dict) else None)
                or (evidence.get("url") if isinstance(evidence, dict) else None)
                or self.target
            )
            findings.append({
                "id": f.get("id") or f"api-{int(time.time())}-{len(findings)}",
                "moduleId": "api-analysis",
                "moduleName": "API Security",
                "title": f.get("title") or "API Endpoint Security Finding",
                "severity": sev,
                "confidence": self._normalize_confidence(f.get("confidence", "firm")),
                "cvss": float(f.get("cvss_score") or f.get("cvss") or self._default_cvss_for_severity(sev)),
                "cwe": f.get("cwe") or self._cwe_for_category(cat, "CWE-200"),
                "location": loc,
                "evidence": evidence,
                "description": f.get("description") or "API observation recorded during live endpoint testing.",
                "remediation": f.get("remediation") or f.get("recommendation") or "Enforce server-side authorization and rate limiting."
            })

        return result, findings

    def _run_codebase_analysis(self) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Executes Codebase Security Analysis (SAST & Secrets) only when code is explicitly provided."""
        findings = []

        if self.codebase_source_type == "zip" and self.uploaded_zip_bytes:
            zip_file_obj = io.BytesIO(self.uploaded_zip_bytes)
            zip_file_obj.name = self.uploaded_zip_name or "uploaded_project.zip"
            result = scan_project_zip(zip_file_obj, project_name=self.uploaded_zip_name)
        elif self.codebase_path and os.path.isdir(self.codebase_path):
            result = analyze_extracted_workspace(self.codebase_path, project_name=os.path.basename(self.codebase_path))
        else:
            # Never fall back to scanning AttackLens's own backend workspace
            return {
                "success": True,
                "skipped": True,
                "reason": "No valid codebase directory or archive provided.",
                "findings": []
            }, []

        raw_findings = result.get("findings", [])
        for f in raw_findings:
            sev = (f.get("severity") or "medium").lower()
            findings.append({
                "id": f.get("id") or f"sast-{int(time.time())}-{len(findings)}",
                "moduleId": "codebase-analysis",
                "moduleName": "SAST & Secrets",
                "title": f.get("title") or "Static Code Security Vulnerability",
                "severity": sev,
                "confidence": self._normalize_confidence(f.get("confidence", "firm")),
                "cvss": float(f.get("cvss") or f.get("cvss_score") or self._default_cvss_for_severity(sev)),
                "cwe": f.get("cwe") or "CWE-798",
                "location": f"{f.get('file', 'source')}:{f.get('line', 1)}",
                "evidence": f.get("evidence") or f.get("code_context") or {},
                "description": f.get("description") or "Static analysis rule flagged security weakness in code.",
                "remediation": f.get("remediation") or f.get("recommendation") or "Refactor code to sanitize inputs and remove hardcoded secrets."
            })

        return result, findings

    # ─── Security Posture & Risk Calculation ───────────────────────────────────

    def calculate_security_posture(self) -> tuple[int, str, str, Dict[str, int]]:
        """
        Calculates unified security posture score (0-100), letter grade (A-F), and summary counts
        using the standardized RiskScoringEngine.
        """
        profile = RiskScoringEngine.calculate_risk_profile(self.findings, target_name=self.target)
        posture_score = int(round(profile["posture_score"]))
        grade = profile["grade"]
        risk_text = f"{profile['risk_level']} Risk"
        counts = profile["severity_breakdown"]

        return posture_score, grade, risk_text, counts


def launch_unified_scan_background(
    record_id: str,
    target: str,
    active_module_ids: List[str],
    scan_profile: str = "standard",
    intensity: str = "normal",
    codebase_source_type: str = "path",
    codebase_path: str = "",
    uploaded_zip_bytes: Optional[bytes] = None,
    uploaded_zip_name: str = ""
):
    """
    Launches the UnifiedScanOrchestrator in a background daemon thread.
    Extensible: Can easily be dispatched to a Celery worker task in production!
    """
    def worker():
        try:
            orchestrator = UnifiedScanOrchestrator(
                scan_record_id=record_id,
                target=target,
                active_module_ids=active_module_ids,
                scan_profile=scan_profile,
                intensity=intensity,
                codebase_source_type=codebase_source_type,
                codebase_path=codebase_path,
                uploaded_zip_bytes=uploaded_zip_bytes,
                uploaded_zip_name=uploaded_zip_name
            )
            orchestrator.run()
        except Exception as e:
            logger.error(f"Background unified scan execution failed for {record_id}: {e}", exc_info=True)

    thread = threading.Thread(target=worker, daemon=True, name=f"UnifiedScan-{record_id[:8]}")
    thread.start()
    return thread
