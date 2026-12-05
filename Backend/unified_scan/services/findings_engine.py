"""
Findings Engine Service
Standardizes, normalizes, deduplicates, and manages security findings across all 9 AttackLens security engines.
"""

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from django.db.models import Count, Q, QuerySet
from django.utils import timezone

from ..models import Finding, UnifiedScanRecord

logger = logging.getLogger("unified_scan.findings_engine")

MODULE_METADATA_MAP = {
    "ports": "Port & Network Discovery",
    "http": "HTTP Detection & Header Audit",
    "endpoints": "Endpoint & Route Discovery",
    "attack-surface": "Web Application & Form Analysis",
    "fingerprint": "Technology Fingerprinting",
    "tls": "TLS / SSL Security Analysis",
    "security-config": "Security Configuration Audit",
    "api-analysis": "API Security & Deep Analysis",
    "codebase-analysis": "Codebase Security (SAST & Secrets)",
}

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_STATUSES = {"open", "confirmed", "remediated", "accepted", "false_positive"}
VALID_CONFIDENCES = {"certain", "firm", "tentative"}


class FindingsEngine:
    """
    Core engine responsible for ingesting, deduplicating, querying, and updating
    unified security findings from all scanners.
    """

    @staticmethod
    def derive_attack_type_info(
        cwe: str = "",
        title: str = "",
        description: str = "",
        source_module: str = ""
    ) -> Dict[str, str]:
        """
        Derives standard attack classifications, attack vectors, and theoretical threat scenarios
        for security findings based on CWE codes, titles, and descriptions.
        """
        cwe_lower = (cwe or "").lower()
        title_lower = (title or "").lower()
        desc_lower = (description or "").lower()
        combined = f"{cwe_lower} {title_lower} {desc_lower}"

        # 1. SSL / TLS / Plaintext HTTP / HSTS
        if "hsts" in combined or "strict-transport-security" in combined or "http not upgraded" in combined or "cwe-319" in combined:
            return {
                "attack_type": "Man-in-the-Middle (MitM) / SSL Stripping",
                "attack_vector": "Network Eavesdropping & Protocol Downgrade",
                "threat_scenario": "An attacker on an untrusted network intercepts unencrypted HTTP traffic or strips TLS upgrades to eavesdrop on session credentials and sensitive data in transit."
            }

        # 2. Cookie flags (HttpOnly, Secure, SameSite, Session Hijacking)
        if "httponly" in combined or "cwe-1004" in combined:
            return {
                "attack_type": "Session Hijacking (via XSS)",
                "attack_vector": "Client-Side DOM Script Execution",
                "threat_scenario": "If client-side script injection (XSS) occurs, the lack of the HttpOnly flag permits malicious scripts to read session cookies from document.cookie and exfiltrate authentication tokens."
            }
        if "samesite" in combined or "cwe-1275" in combined:
            return {
                "attack_type": "Cross-Site Request Forgery (CSRF)",
                "attack_vector": "Cross-Origin Ambient Credential Abuse",
                "threat_scenario": "Absence of the SameSite cookie attribute allows third-party malicious web pages to trigger unauthorized state-changing browser requests with authenticated session cookies."
            }
        if ("cookie" in combined and "secure" in combined) or "cwe-614" in combined:
            return {
                "attack_type": "Plaintext Session Interception",
                "attack_vector": "Cleartext Network Transport",
                "threat_scenario": "Cookies missing the Secure attribute can be inadvertently transmitted over unencrypted HTTP requests on the same domain, exposing session tokens to network sniffers."
            }

        # 3. CSRF Protection
        if "csrf" in combined or "cwe-352" in combined:
            return {
                "attack_type": "Cross-Site Request Forgery (CSRF)",
                "attack_vector": "Unauthenticated Cross-Origin Form/API Dispatch",
                "threat_scenario": "An adversary tricks an authenticated user into visiting a hostile page that dispatches background state-modifying requests without valid CSRF anti-forgery validation."
            }

        # 4. Clickjacking / Framing
        if "clickjacking" in combined or "frame-options" in combined or "frame-ancestors" in combined or "cwe-1021" in combined:
            return {
                "attack_type": "Clickjacking (UI Redressing)",
                "attack_vector": "Iframe Overlay & Decoy Action Hijacking",
                "threat_scenario": "An attacker embeds the application in a transparent iframe on a malicious website, tricking authenticated users into clicking sensitive controls while interacting with a decoy page."
            }

        # 5. Content-Security-Policy & MIME Sniffing
        if "content-security-policy" in combined or "csp" in title_lower:
            return {
                "attack_type": "Cross-Site Scripting (XSS) Amplification",
                "attack_vector": "Arbitrary Script Execution & Resource Injection",
                "threat_scenario": "Without a restrictive Content Security Policy, injected scripts or compromised third-party dependencies can execute unrestricted and exfiltrate sensitive data."
            }
        if "nosniff" in combined or "mime" in combined:
            return {
                "attack_type": "MIME-Type Sniffing / Content Confusion",
                "attack_vector": "MIME Sniffing & Script Execution",
                "threat_scenario": "Browsers may misinterpret non-executable user-uploaded content as executable HTML or JavaScript, circumventing file type restrictions."
            }

        # 6. Sensitive Endpoints & Diagnostic Routes
        if "actuator" in combined or "metrics" in combined:
            return {
                "attack_type": "Internal Metrics & Configuration Leakage",
                "attack_vector": "Unauthenticated Diagnostic Route Access",
                "threat_scenario": "Publicly exposed management endpoints can leak JVM thread dumps, system metrics, heap configurations, or environment variables to unauthenticated actors."
            }
        if "swagger" in combined or "api/schema" in combined or "openapi" in combined:
            return {
                "attack_type": "API Attack Surface Reconnaissance",
                "attack_vector": "API Schema Enumeration & Endpoint Mapping",
                "threat_scenario": "Publicly exposed OpenAPI/Swagger documentation reveals internal API routing, parameters, and schema structures, facilitating targeted endpoint probing."
            }
        if "admin" in combined and "endpoint" in combined:
            return {
                "attack_type": "Administrative Portal Brute-Force & Enumeration",
                "attack_vector": "Public Management Interface Exposure",
                "threat_scenario": "Exposing administrative login portals directly to the internet allows adversaries to conduct automated credential stuffing, password spraying, and brute-force attacks."
            }

        # 7. Server Header & Information Disclosure
        if "server" in combined and "header" in combined:
            return {
                "attack_type": "Software Version Fingerprinting",
                "attack_vector": "Banner Grabbing & CVE Matching",
                "threat_scenario": "Exposing precise web server or operating system banners enables prospective attackers to map targeted, unpatched CVEs against exact software versions."
            }
        if "permissions-policy" in combined or "referrer-policy" in combined:
            return {
                "attack_type": "Browser Privacy & Feature Exposure",
                "attack_vector": "Browser Context & Referrer Leakage",
                "threat_scenario": "Lack of explicit policies allows sensitive referrer paths to leak to external origins or permits browser hardware features without explicit restrictions."
            }

        # 8. SSRF
        if "ssrf" in combined or "cwe-918" in combined or "server-side request" in combined:
            return {
                "attack_type": "Server-Side Request Forgery (SSRF)",
                "attack_vector": "Arbitrary Outbound Backend Request Forgery",
                "threat_scenario": "An attacker manipulates backend HTTP client calls to probe internal RFC1918 subnets, cloud metadata services (e.g., 169.254.169.254), or unauthenticated local daemons."
            }

        # 9. Hardcoded Secrets & Credentials
        if "cwe-798" in combined or "hardcoded" in combined or "secret" in combined or "api key" in combined or "private key" in combined:
            return {
                "attack_type": "Hardcoded Credential & Key Extraction",
                "attack_vector": "Source Code Analysis & Decompilation",
                "threat_scenario": "Embedded database credentials, API tokens, or cryptographic signing keys in code or client bundles allow unauthorized actors to impersonate administrative services."
            }
        if "cwe-256" in combined or "plaintext password" in combined:
            return {
                "attack_type": "Plaintext Credential Compromise",
                "attack_vector": "Database Storage Inspection / Memory Sniffing",
                "threat_scenario": "Storing unhashed passwords in memory or models allows anyone with database or log access to retrieve user credentials in cleartext."
            }

        # 10. SQL Injection
        if "cwe-89" in combined or "sql injection" in combined or "sqli" in combined:
            return {
                "attack_type": "SQL Injection (SQLi)",
                "attack_vector": "Dynamic Query String Concatenation",
                "threat_scenario": "Unsanitized user input concatenated into SQL queries allows attackers to bypass authentication, dump sensitive database tables, or execute database procedures."
            }

        # 11. Cross-Site Scripting (XSS)
        if "cwe-79" in combined or "xss" in combined or "cross-site scripting" in combined:
            return {
                "attack_type": "Cross-Site Scripting (XSS)",
                "attack_vector": "Unsanitized DOM / HTML Reflection",
                "threat_scenario": "Unescaped user input rendered in the browser DOM allows adversaries to inject arbitrary JavaScript, hijack sessions, and manipulate page contents."
            }

        # 12. Exposed Secrets / .env / .git / Backup Files
        if ".env" in combined or ".git" in combined or "heapdump" in combined or "backup" in combined:
            return {
                "attack_type": "Sensitive Credential & Source Code Exposure",
                "attack_vector": "Direct Unauthenticated File / Metadata Retrieval",
                "threat_scenario": "Attackers download exposed environment files, git history, or memory dumps to extract database passwords, JWT secrets, cloud keys, and proprietary source code for full compromise."
            }

        # 13. Exposed Network Databases / Unauthenticated Daemons (Redis, MongoDB, MySQL, Postgres, Elasticsearch, SMB, RDP)
        if any(k in combined for k in ("redis", "mongodb", "mysql", "postgresql", "elasticsearch", "mssql", "oracle", "telnet", "ftp", "rdp", "vnc", "smb")):
            return {
                "attack_type": "Exposed Network Service / Unauthenticated Data Access",
                "attack_vector": "Direct Perimeter TCP Port Exploitation",
                "threat_scenario": "An attacker connects directly to the exposed network service to dump records, execute unauthorized commands (e.g. Redis RCE / flush), brute-force credentials, or pivot deeper into the host."
            }

        # 14. Weak TLS / SSL / Certificate Validation
        if any(k in combined for k in ("tls", "ssl", "cipher", "certificate", "poodle", "heartbleed", "cwe-295", "cwe-326", "cwe-327")):
            return {
                "attack_type": "Cryptographic Downgrade & Traffic Interception",
                "attack_vector": "Weak TLS Protocol / Cipher Exploitation",
                "threat_scenario": "An active network attacker exploits deprecated SSL/TLS versions, weak ciphers, or untrusted certificates to decrypt or tamper with encrypted communications."
            }

        # 15. Unauthenticated / Broken API Authorization (CWE-306 / CWE-639 / GraphQL)
        if any(k in combined for k in ("cwe-306", "cwe-639", "idor", "bola", "graphql", "unauthenticated")):
            return {
                "attack_type": "Broken Access Control & API Exploitation",
                "attack_vector": "Unauthenticated API Access / Parameter Manipulation",
                "threat_scenario": "Attackers invoke sensitive API routes without valid authentication or alter object identifiers to read/modify other users' private records."
            }

        # Default fallback
        return {
            "attack_type": "Security Configuration & Access Control Weakness",
            "attack_vector": "Perimeter & Service Misconfiguration",
            "threat_scenario": "The identified weakness degrades defense-in-depth security boundaries, enabling adversaries to chain reconnaissance findings into unauthorized actions."
        }

    @staticmethod
    def compute_fingerprint(
        source_module: str,
        target: str,
        location: str,
        cwe: str,
        title: str
    ) -> str:
        """
        Computes a deterministic SHA-256 fingerprint hash to identify identical findings.
        """
        mod_norm = (source_module or "").strip().lower()
        target_norm = (target or "").strip().lower()
        loc_norm = (location or "").strip().lower()
        cwe_norm = (cwe or "").strip().lower()
        title_norm = (title or "").strip().lower()

        raw_key = f"{mod_norm}:{target_norm}:{loc_norm}:{cwe_norm}:{title_norm}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    @staticmethod
    def normalize_finding(raw_finding: Dict[str, Any], source_module: str, target: str) -> Dict[str, Any]:
        """
        Normalizes a raw scanner finding dictionary into standard Finding fields.
        """
        title = raw_finding.get("title") or raw_finding.get("name") or "Security Finding"
        description = raw_finding.get("description") or raw_finding.get("details") or ""
        
        # Severity normalization
        raw_sev = str(raw_finding.get("severity", "medium")).strip().lower()
        if raw_sev not in VALID_SEVERITIES:
            raw_sev = "medium"
        
        # Confidence normalization
        raw_conf = str(raw_finding.get("confidence", "firm")).strip().lower()
        if raw_conf not in VALID_CONFIDENCES:
            raw_conf = "firm"

        # CVSS Score
        cvss = raw_finding.get("cvss") or raw_finding.get("cvss_score") or 0.0
        try:
            cvss = float(cvss)
        except (ValueError, TypeError):
            cvss = 0.0

        cwe = str(raw_finding.get("cwe") or "").strip()
        location = str(
            raw_finding.get("location") 
            or raw_finding.get("affectedAsset") 
            or raw_finding.get("asset") 
            or raw_finding.get("endpoint") 
            or raw_finding.get("path") 
            or target
        ).strip()

        # Evidence normalization
        evidence = raw_finding.get("evidence")
        if evidence is None:
            evidence = {}
        elif not isinstance(evidence, dict):
            if isinstance(evidence, (list, str, int, float, bool)):
                evidence = {"details": evidence}
            else:
                evidence = {"raw": str(evidence)}

        request_data = str(raw_finding.get("request") or raw_finding.get("request_data") or "")
        response_data = str(raw_finding.get("response") or raw_finding.get("response_data") or "")
        remediation = str(raw_finding.get("remediation") or raw_finding.get("solution") or "")

        references = raw_finding.get("references")
        if references is None:
            references = []
        elif isinstance(references, str):
            references = [references]
        elif not isinstance(references, list):
            references = [str(references)]

        source_module_name = (
            raw_finding.get("moduleName") 
            or raw_finding.get("source_module_name") 
            or MODULE_METADATA_MAP.get(source_module, source_module)
        )

        attack_info = FindingsEngine.derive_attack_type_info(
            cwe=cwe,
            title=title,
            description=description,
            source_module=source_module
        )

        return {
            "title": title[:256],
            "description": description,
            "severity": raw_sev,
            "confidence": raw_conf,
            "cvss_score": round(cvss, 1),
            "cwe": cwe[:64],
            "source_module": source_module,
            "source_module_name": source_module_name[:128],
            "target": target[:512],
            "location": location[:512],
            "evidence": evidence,
            "request_data": request_data,
            "response_data": response_data,
            "remediation": remediation,
            "references": references,
            "attack_type": attack_info["attack_type"],
            "attack_vector": attack_info["attack_vector"],
            "threat_scenario": attack_info["threat_scenario"],
        }

    @classmethod
    def ingest_finding(
        cls,
        raw_finding: Dict[str, Any],
        source_module: str,
        target: str,
        scan_record: Optional[UnifiedScanRecord] = None
    ) -> Tuple[Finding, bool]:
        """
        Ingests and deduplicates a single finding.
        If a finding with the same fingerprint hash exists:
          - Increments occurrence_count
          - Updates last_seen
          - Updates scan association to the latest scan
          - Enriches evidence / references if newer
        If new:
          - Creates Finding with status='open', first_seen=now, last_seen=now.
        """
        norm = cls.normalize_finding(raw_finding, source_module, target)
        fingerprint = cls.compute_fingerprint(
            source_module=norm["source_module"],
            target=norm["target"],
            location=norm["location"],
            cwe=norm["cwe"],
            title=norm["title"]
        )

        now = timezone.now()
        existing = Finding.objects.filter(fingerprint_hash=fingerprint).first()

        if existing:
            existing.occurrence_count += 1
            existing.last_seen = now
            if scan_record:
                existing.scan = scan_record
            
            # Enrich existing record with new details if present
            if norm["description"] and len(norm["description"]) > len(existing.description or ""):
                existing.description = norm["description"]
            if norm["remediation"] and not existing.remediation:
                existing.remediation = norm["remediation"]
            if norm["evidence"]:
                existing.evidence = {**existing.evidence, **norm["evidence"]}
            if norm["references"]:
                merged_refs = list(set((existing.references or []) + norm["references"]))
                existing.references = merged_refs
            if norm["cvss_score"] > existing.cvss_score:
                existing.cvss_score = norm["cvss_score"]
            if norm["request_data"] and not existing.request_data:
                existing.request_data = norm["request_data"]
            if norm["response_data"] and not existing.response_data:
                existing.response_data = norm["response_data"]

            existing.save()
            return existing, False
        else:
            new_finding = Finding.objects.create(
                scan=scan_record,
                title=norm["title"],
                description=norm["description"],
                severity=norm["severity"],
                confidence=norm["confidence"],
                cvss_score=norm["cvss_score"],
                cwe=norm["cwe"],
                source_module=norm["source_module"],
                source_module_name=norm["source_module_name"],
                target=norm["target"],
                location=norm["location"],
                evidence=norm["evidence"],
                request_data=norm["request_data"],
                response_data=norm["response_data"],
                remediation=norm["remediation"],
                references=norm["references"],
                status="open",
                fingerprint_hash=fingerprint,
                occurrence_count=1,
                first_seen=now,
                last_seen=now,
            )
            return new_finding, True

    @classmethod
    def ingest_findings(
        cls,
        source_module: str,
        target: str,
        raw_findings: List[Dict[str, Any]],
        scan_record: Optional[UnifiedScanRecord] = None
    ) -> List[Finding]:
        """
        Ingests a list of findings from a specific security module execution.
        """
        ingested = []
        for raw in raw_findings:
            try:
                finding_obj, _ = cls.ingest_finding(
                    raw_finding=raw,
                    source_module=source_module,
                    target=target,
                    scan_record=scan_record
                )
                ingested.append(finding_obj)
            except Exception as e:
                logger.error(f"Failed to ingest finding '{raw.get('title')}': {e}", exc_info=True)
        return ingested

    @staticmethod
    def get_findings_queryset(filters: Optional[Dict[str, Any]] = None) -> QuerySet:
        """
        Builds a filtered Django QuerySet for Finding objects based on criteria.
        """
        qs = Finding.objects.all().select_related("scan")
        if not filters:
            return qs

        # Severity filter (supports comma-separated list e.g., 'critical,high')
        severity = filters.get("severity")
        if severity:
            if isinstance(severity, str):
                sevs = [s.strip().lower() for s in severity.split(",") if s.strip()]
            elif isinstance(severity, list):
                sevs = [s.lower() for s in severity]
            else:
                sevs = [str(severity).lower()]
            if sevs:
                qs = qs.filter(severity__in=sevs)

        # Status filter (supports comma-separated list e.g., 'open,confirmed')
        status = filters.get("status")
        if status:
            if isinstance(status, str):
                stats = [s.strip().lower() for s in status.split(",") if s.strip()]
            elif isinstance(status, list):
                stats = [s.lower() for s in status]
            else:
                stats = [str(status).lower()]
            if stats:
                qs = qs.filter(status__in=stats)

        # Module filter (source_module or module)
        module = filters.get("module") or filters.get("source_module")
        if module:
            if isinstance(module, str):
                mods = [m.strip() for m in module.split(",") if m.strip()]
            elif isinstance(module, list):
                mods = module
            else:
                mods = [str(module)]
            if mods:
                qs = qs.filter(source_module__in=mods)

        # Target filter
        target = filters.get("target")
        if target:
            qs = qs.filter(target__icontains=target.strip())

        # Scan ID filter
        scan_id = filters.get("scan_id") or filters.get("scanId")
        if scan_id:
            qs = qs.filter(scan_id=scan_id)

        # CWE filter
        cwe = filters.get("cwe")
        if cwe:
            qs = qs.filter(cwe__icontains=cwe.strip())

        # Free-text Search
        search = filters.get("search") or filters.get("q")
        if search:
            q_term = search.strip()
            qs = qs.filter(
                Q(title__icontains=q_term)
                | Q(description__icontains=q_term)
                | Q(location__icontains=q_term)
                | Q(cwe__icontains=q_term)
                | Q(target__icontains=q_term)
                | Q(source_module_name__icontains=q_term)
            )

        # CVSS Range
        min_cvss = filters.get("min_cvss")
        if min_cvss is not None:
            try:
                qs = qs.filter(cvss_score__gte=float(min_cvss))
            except (ValueError, TypeError):
                pass

        max_cvss = filters.get("max_cvss")
        if max_cvss is not None:
            try:
                qs = qs.filter(cvss_score__lte=float(max_cvss))
            except (ValueError, TypeError):
                pass

        # Ordering
        ordering = filters.get("ordering") or "-last_seen"
        allowed_orderings = {
            "-last_seen", "last_seen",
            "-first_seen", "first_seen",
            "-cvss_score", "cvss_score",
            "title", "-title",
            "severity", "-severity",
            "status", "-status"
        }
        if ordering in allowed_orderings:
            qs = qs.order_by(ordering)
        else:
            qs = qs.order_by("-last_seen", "-cvss_score")

        return qs

    @staticmethod
    def get_stats(target: Optional[str] = None, scan_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Calculates comprehensive summary statistics across findings.
        """
        qs = Finding.objects.all()
        if target:
            qs = qs.filter(target__icontains=target.strip())
        if scan_id:
            qs = qs.filter(scan_id=scan_id)

        total_count = qs.count()

        # Severity breakdown
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": total_count}
        for item in qs.values("severity").annotate(count=Count("id")):
            sev = item["severity"]
            if sev in severity_counts:
                severity_counts[sev] = item["count"]

        # Status breakdown
        status_counts = {"open": 0, "confirmed": 0, "remediated": 0, "accepted": 0, "false_positive": 0}
        for item in qs.values("status").annotate(count=Count("id")):
            st = item["status"]
            if st in status_counts:
                status_counts[st] = item["count"]

        # Module breakdown
        module_counts = {}
        for item in qs.values("source_module").annotate(count=Count("id")):
            mod = item["source_module"]
            module_counts[mod] = item["count"]

        # Top Targets
        top_targets = list(
            qs.values("target").annotate(count=Count("id")).order_by("-count")[:5]
        )

        # Top CWEs
        top_cwes = list(
            qs.exclude(cwe="").values("cwe").annotate(count=Count("id")).order_by("-count")[:5]
        )

        return {
            "total_findings": total_count,
            "active_vulnerabilities": status_counts["open"] + status_counts["confirmed"],
            "remediated_count": status_counts["remediated"],
            "accepted_risk_count": status_counts["accepted"],
            "false_positive_count": status_counts["false_positive"],
            "by_severity": severity_counts,
            "by_status": status_counts,
            "by_module": module_counts,
            "top_targets": top_targets,
            "top_cwes": top_cwes,
        }

    @staticmethod
    def update_finding_status(
        finding_id: str,
        new_status: str,
        note: str = ""
    ) -> Optional[Finding]:
        """
        Updates the status and optional note for a finding.
        """
        if new_status not in VALID_STATUSES:
            raise ValueError(f"Invalid status '{new_status}'. Allowed: {', '.join(VALID_STATUSES)}")

        finding = Finding.objects.filter(id=finding_id).first()
        if not finding:
            return None

        finding.status = new_status
        if note:
            finding.status_note = note
        finding.save()
        return finding
