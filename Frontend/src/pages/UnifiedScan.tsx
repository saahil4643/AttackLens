import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Zap,
  Compass,
  Cpu,
  Play,
  Square,
  RotateCcw,
  CheckCircle2,
  XCircle,
  Clock,
  Download,
  Check,
  Terminal as TerminalIcon,
  Folder,
  Upload,
  FileArchive,
  X,
  Activity,
  AlertCircle
} from 'lucide-react';
import { api } from '../services/api';
import { UnifiedScanStreamEvent } from '../services/types';
import { SecurityAssessmentWalkthrough } from '../components/SecurityAssessmentWalkthrough';

export interface UnifiedScanProps {
  setActivePage?: (page: string) => void;
}

export type ScanProfile = 'quick' | 'standard' | 'deep';
export type ModuleStatus = 'pending' | 'running' | 'completed' | 'failed' | 'skipped';
export type CodebaseSourceMode = 'path' | 'zip';

export interface SecurityModule {
  id: string;
  name: string;
  shortName: string;
  pageId: string;
  category: 'Network & Host' | 'Web Application' | 'Encryption & Config' | 'Source & API';
  icon: React.ComponentType<{ style?: React.CSSProperties; className?: string }>;
  accentColor: string;
  description: string;
  tags: string[];
  estimatedTimeSec: { quick: number; standard: number; deep: number };
  sampleSteps: string[];
}

export interface ModuleProgressState {
  id: string;
  status: ModuleStatus;
  progressPercent: number;
  currentStep: string;
  startTime?: number;
  durationMs?: number;
  findings: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  summaryText: string;
}

export interface UnifiedLogEntry {
  id: string;
  timestamp: string;
  moduleId: string;
  moduleName: string;
  level: 'info' | 'success' | 'warn' | 'error';
  message: string;
}

export interface UnifiedFindingItem {
  id: string;
  moduleId: string;
  moduleName: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cvss: number;
  cwe?: string;
  location: string;
  description: string;
  remediation: string;
}

/**
 * Only these 3 core modules are shown in the simplified Unified Scan screen.
 * At the backend, all applicable live target modules run automatically.
 */
const VISIBLE_MODULES: SecurityModule[] = [
  {
    id: 'ports',
    name: 'Port & Network Discovery',
    shortName: 'Port Scanner',
    pageId: 'ports',
    category: 'Network & Host',
    icon: Zap,
    accentColor: '#388bfd',
    description: 'Live TCP port probe & exposed service detection.',
    tags: ['TCP Probe', 'Service Detection'],
    estimatedTimeSec: { quick: 4, standard: 8, deep: 16 },
    sampleSteps: ['Scanning open network ports']
  },
  {
    id: 'endpoints',
    name: 'Endpoint & Route Discovery',
    shortName: 'Endpoint Discovery',
    pageId: 'endpoints',
    category: 'Web Application',
    icon: Compass,
    accentColor: '#3fb950',
    description: 'Live crawling and verification of routes, schemas, and admin paths.',
    tags: ['URL Crawl', 'API Routes'],
    estimatedTimeSec: { quick: 5, standard: 10, deep: 20 },
    sampleSteps: ['Discovering live endpoints and routes']
  },
  {
    id: 'fingerprint',
    name: 'Technology Fingerprinting',
    shortName: 'Tech Fingerprint',
    pageId: 'fingerprint',
    category: 'Web Application',
    icon: Cpu,
    accentColor: '#a371f7',
    description: 'Detects web servers, backend frameworks, CMS platforms, and CDN/WAF.',
    tags: ['Frameworks', 'WAF/CDN'],
    estimatedTimeSec: { quick: 4, standard: 7, deep: 15 },
    sampleSteps: ['Fingerprinting target technology stack']
  }
];

/**
 * Additional live target modules automatically executed on the backend
 * alongside the 3 visible modules.
 */
const BACKEND_AUTO_MODULES = [
  'http',
  'attack-surface',
  'tls',
  'security-config',
  'api-analysis'
];

const ALL_MODULE_NAMES: Record<string, string> = {
  ports: 'Port Scanner',
  http: 'HTTP Inspector',
  endpoints: 'Endpoint Discovery',
  'attack-surface': 'Web App Analysis',
  fingerprint: 'Tech Fingerprint',
  tls: 'TLS/SSL Audit',
  'security-config': 'Security Config',
  'api-analysis': 'API Security',
  'codebase-analysis': 'SAST & Secrets'
};

const PRESET_TARGETS = [
  { label: 'Localhost:8000', value: 'http://127.0.0.1:8000' },
  { label: 'Localhost:3000', value: 'http://localhost:3000' },
  { label: 'scanme.nmap.org', value: 'https://scanme.nmap.org' },
  { label: 'github.com', value: 'https://github.com' },
];

const DEPTH_OPTIONS: Array<{ id: ScanProfile; label: string; time: string; hint: string }> = [
  { id: 'quick', label: 'Quick', time: '~15–30s', hint: 'Top ports & baseline live checks' },
  { id: 'standard', label: 'Standard', time: '~45–75s', hint: 'Balanced live perimeter & API checks' },
  { id: 'deep', label: 'Deep', time: '~90–150s', hint: 'Extended port range & deep crawling' },
];

function normalizeModuleStatuses(rawStatuses: Record<string, any> | undefined): Record<string, ModuleProgressState> {
  const mapped: Record<string, ModuleProgressState> = {};
  if (!rawStatuses) return mapped;
  for (const [id, st] of Object.entries(rawStatuses)) {
    if (!st || typeof st !== 'object') continue;
    mapped[id] = {
      id,
      status: (st.status || 'pending') as ModuleStatus,
      progressPercent: st.progressPercent ?? st.progress_percent ?? 0,
      currentStep: st.currentStep ?? st.current_step ?? 'Queued...',
      durationMs: st.durationMs ?? (st.duration_seconds !== undefined ? Math.round(st.duration_seconds * 1000) : undefined),
      findings: st.findings ?? st.findings_count ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      summaryText: st.summaryText ?? st.summary_text ?? '',
    };
  }
  return mapped;
}

export const UnifiedScan: React.FC<UnifiedScanProps> = ({ setActivePage }) => {
  // Target & Scope State
  const [targetInput, setTargetInput] = useState('http://127.0.0.1:8000');

  // Optional Codebase Scope (empty by default so SAST only runs when code is provided)
  const [includeCodebase, setIncludeCodebase] = useState(false);
  const [codebaseSourceMode, setCodebaseSourceMode] = useState<CodebaseSourceMode>('path');
  const [codebasePath, setCodebasePath] = useState('');
  const [selectedZipFile, setSelectedZipFile] = useState<File | null>(null);
  const [isDragOver, setIsDragOver] = useState(false);

  // Profile & Visible Module Selection State (all 3 selected by default)
  const [scanProfile, setScanProfile] = useState<ScanProfile>('standard');
  const [selectedVisibleIds, setSelectedVisibleIds] = useState<string[]>(
    VISIBLE_MODULES.map(m => m.id)
  );

  // Execution State
  const [scanState, setScanState] = useState<'idle' | 'running' | 'completed' | 'aborted'>('idle');
  const [scanError, setScanError] = useState<string | null>(null);
  const [overallProgress, setOverallProgress] = useState<number>(0);
  const [elapsedSeconds, setElapsedSeconds] = useState<number>(0);
  const [currentRunningModuleId, setCurrentRunningModuleId] = useState<string | null>(null);

  // Live Results State
  const [moduleStates, setModuleStates] = useState<Record<string, ModuleProgressState>>({});
  const [logs, setLogs] = useState<UnifiedLogEntry[]>([]);
  const [findings, setFindings] = useState<UnifiedFindingItem[]>([]);
  const [liveOverallScore, setLiveOverallScore] = useState<number | null>(null);

  // Refs
  const zipInputRef = useRef<HTMLInputElement>(null);
  const activeScanIdRef = useRef<string | null>(null);
  const abortStreamRef = useRef<(() => void) | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const isCancelledRef = useRef<boolean>(false);
  const logsEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (logsEndRef.current && scanState === 'running') {
      logsEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [logs, scanState]);

  const cleanTargetPreview = useMemo(() => {
    let raw = targetInput.trim();
    if (!raw) return 'No target specified';
    try {
      if (!raw.includes('://')) raw = `http://${raw}`;
      const parsed = new URL(raw);
      return `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}`;
    } catch {
      return targetInput.trim();
    }
  }, [targetInput]);

  // Backend modules sent on start: selected visible modules + all automatic backend checks (+ codebase only if provided)
  const effectiveBackendModules = useMemo(() => {
    const ordered: string[] = [];
    if (selectedVisibleIds.includes('ports')) ordered.push('ports');
    ordered.push('http');
    if (selectedVisibleIds.includes('endpoints')) ordered.push('endpoints');
    ordered.push('attack-surface');
    if (selectedVisibleIds.includes('fingerprint')) ordered.push('fingerprint');
    ordered.push('tls', 'security-config', 'api-analysis');

    const hasCode = includeCodebase && (
      (codebaseSourceMode === 'zip' && selectedZipFile !== null) ||
      (codebaseSourceMode === 'path' && codebasePath.trim().length > 0)
    );
    if (hasCode) {
      ordered.push('codebase-analysis');
    }
    return ordered;
  }, [selectedVisibleIds, includeCodebase, codebaseSourceMode, selectedZipFile, codebasePath]);

  const totalEstimatedTimeSec = useMemo(() => {
    const selected = VISIBLE_MODULES.filter(m => selectedVisibleIds.includes(m.id));
    return selected.reduce((acc, m) => acc + m.estimatedTimeSec[scanProfile], 0) + (BACKEND_AUTO_MODULES.length * 4);
  }, [selectedVisibleIds, scanProfile]);

  const handleZipFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setSelectedZipFile(e.target.files[0]);
    }
  };

  const handleDropZip = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      if (file.name.endsWith('.zip') || file.name.endsWith('.tar.gz') || file.name.endsWith('.tgz')) {
        setSelectedZipFile(file);
      }
    }
  };

  const handleClearZip = (e: React.MouseEvent) => {
    e.stopPropagation();
    setSelectedZipFile(null);
    if (zipInputRef.current) {
      zipInputRef.current.value = '';
    }
  };

  const handleToggleModule = (id: string) => {
    setSelectedVisibleIds(prev =>
      prev.includes(id) ? prev.filter(mId => mId !== id) : [...prev, id]
    );
  };

  const handleSelectAll = () => {
    setSelectedVisibleIds(VISIBLE_MODULES.map(m => m.id));
  };

  const addLog = (
    moduleId: string,
    moduleName: string,
    level: UnifiedLogEntry['level'],
    message: string
  ) => {
    const now = new Date().toLocaleTimeString();
    setLogs(prev => [
      ...prev,
      {
        id: `${Date.now()}-${Math.random()}`,
        timestamp: now,
        moduleId,
        moduleName,
        level,
        message
      }
    ]);
  };

  // Start strictly live Unified Scan via Django backend + SSE stream (zero simulated fallback)
  const handleStartUnifiedScan = async () => {
    if (!targetInput.trim() || selectedVisibleIds.length === 0) return;

    setScanError(null);
    isCancelledRef.current = false;
    setScanState('running');
    setOverallProgress(0);
    setElapsedSeconds(0);
    setLogs([]);
    setFindings([]);
    setLiveOverallScore(null);

    const initialStates: Record<string, ModuleProgressState> = {};
    effectiveBackendModules.forEach(modId => {
      initialStates[modId] = {
        id: modId,
        status: 'pending',
        progressPercent: 0,
        currentStep: 'Queued in live pipeline...',
        findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        summaryText: 'Waiting for execution slot'
      };
    });
    setModuleStates(initialStates);

    const hasZip = includeCodebase && codebaseSourceMode === 'zip' && selectedZipFile !== null;
    const hasPath = includeCodebase && codebaseSourceMode === 'path' && codebasePath.trim().length > 0;

    addLog(
      'orchestrator',
      'Live Orchestrator',
      'info',
      `Starting live investigation for [${cleanTargetPreview}] (${scanProfile.toUpperCase()} depth)...`
    );

    const startTime = Date.now();
    timerRef.current = setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - startTime) / 1000));
    }, 1000);

    try {
      const startRes = await api.startUnifiedScan(
        {
          target: targetInput.trim(),
          modules: effectiveBackendModules,
          scan_profile: scanProfile,
          intensity: 'normal',
          codebase_source_type: hasZip ? 'zip' : 'path',
          codebase_path: hasPath ? codebasePath.trim() : ''
        },
        hasZip ? selectedZipFile : null
      );

      const scanId = startRes.scan_id;
      activeScanIdRef.current = scanId;

      addLog(
        'orchestrator',
        'Live Orchestrator',
        'info',
        `Live scan session [${scanId.slice(0, 8)}] initialized. Streaming live telemetry...`
      );

      abortStreamRef.current = api.streamUnifiedScan(
        scanId,
        (event: UnifiedScanStreamEvent) => {
          if (isCancelledRef.current) return;

          if (event.event === 'log' && event.log) {
            const rawLog = event.log as any;
            const mappedLog: UnifiedLogEntry = {
              id: rawLog.id || `${Date.now()}-${Math.random()}`,
              timestamp: rawLog.timestamp || new Date().toLocaleTimeString(),
              moduleId: rawLog.moduleId || rawLog.module_id || (event as any).current_module_id || 'orchestrator',
              moduleName: rawLog.moduleName || rawLog.module_name || 'Live Orchestrator',
              level: rawLog.level || 'info',
              message: rawLog.message || ''
            };

            setLogs(prev => (prev.some(l => l.id === mappedLog.id) ? prev : [...prev, mappedLog]));

            if (event.progress_percent !== undefined) {
              setOverallProgress(event.progress_percent);
            }
            if (event.current_module_id) {
              setCurrentRunningModuleId(event.current_module_id);
            }
            if (event.module_statuses) {
              setModuleStates(prev => ({ ...prev, ...normalizeModuleStatuses(event.module_statuses as any) }));
            }
          } else if (event.event === 'complete' || event.event === 'finished') {
            if (timerRef.current) clearInterval(timerRef.current);
            setOverallProgress(100);
            setCurrentRunningModuleId(null);
            setScanState(event.status === 'COMPLETED' ? 'completed' : 'aborted');

            if (event.findings) {
              setFindings(event.findings);
            }
            if (event.overall_score !== undefined) {
              setLiveOverallScore(event.overall_score);
            }
            if (event.module_statuses) {
              setModuleStates(prev => ({ ...prev, ...normalizeModuleStatuses(event.module_statuses as any) }));
            }

            addLog(
              'orchestrator',
              'Live Orchestrator',
              event.status === 'COMPLETED' ? 'success' : 'warn',
              `Live investigation finished (${event.status}). Posture Score: ${event.overall_score ?? 100}/100.`
            );
          } else if (event.event === 'error') {
            addLog('orchestrator', 'Live Orchestrator', 'error', event.message || 'Live stream error occurred.');
          }
        },
        (err) => {
          console.error('SSE Stream error:', err);
          api.getUnifiedScanResults(scanId)
            .then(res => {
              if (res?.scan) {
                if (timerRef.current) clearInterval(timerRef.current);
                if (res.scan.status === 'COMPLETED') {
                  setScanState('completed');
                  setOverallProgress(100);
                } else if (res.scan.status === 'FAILED' || res.scan.status === 'ABORTED') {
                  setScanState('aborted');
                  setScanError(res.scan.error_message || 'Live scan failed on backend.');
                }
                setFindings(res.scan.findings || []);
                if (res.scan.overall_score !== undefined) {
                  setLiveOverallScore(res.scan.overall_score);
                }
                if (res.scan.module_statuses) {
                  setModuleStates(normalizeModuleStatuses(res.scan.module_statuses as any));
                }
              }
            })
            .catch(() => {
              if (timerRef.current) clearInterval(timerRef.current);
              setScanError('Lost connection to live backend stream. Verify the Django API server is running.');
              setScanState('aborted');
            });
        }
      );
    } catch (apiError: any) {
      if (timerRef.current) clearInterval(timerRef.current);
      const errMsg = apiError?.message || 'Unable to connect to live backend API.';
      setScanError(`Live scan could not start: ${errMsg}. Ensure the Django backend is running.`);
      addLog('orchestrator', 'Live Orchestrator', 'error', errMsg);
      setScanState('idle');
    }
  };

  const handleStopScan = () => {
    isCancelledRef.current = true;
    if (timerRef.current) clearInterval(timerRef.current);
    if (abortStreamRef.current) {
      abortStreamRef.current();
      abortStreamRef.current = null;
    }

    if (activeScanIdRef.current) {
      api.abortUnifiedScan(activeScanIdRef.current).catch(() => {});
    }

    setScanState('aborted');
    setCurrentRunningModuleId(null);
    addLog('orchestrator', 'Live Orchestrator', 'warn', 'Investigation stopped by user.');

    setModuleStates(prev => {
      const updated = { ...prev };
      Object.keys(updated).forEach(k => {
        if (updated[k].status === 'running' || updated[k].status === 'pending') {
          updated[k] = { ...updated[k], status: 'failed', currentStep: 'Stopped before completion' };
        }
      });
      return updated;
    });
  };

  const handleResetScan = () => {
    if (timerRef.current) clearInterval(timerRef.current);
    setScanState('idle');
    setScanError(null);
    setOverallProgress(0);
    setElapsedSeconds(0);
    setCurrentRunningModuleId(null);
    setLogs([]);
    setFindings([]);
    setModuleStates({});
    setLiveOverallScore(null);
  };

  const totalFindingsCount = useMemo(() => {
    return {
      critical: findings.filter(f => f.severity === 'critical').length,
      high: findings.filter(f => f.severity === 'high').length,
      medium: findings.filter(f => f.severity === 'medium').length,
      low: findings.filter(f => f.severity === 'low').length,
      info: findings.filter(f => f.severity === 'info').length,
      total: findings.length
    };
  }, [findings]);

  // Legit posture score from backend or live findings (100 when 0 real vulnerabilities)
  const securityScore = useMemo(() => {
    if (liveOverallScore !== null) return liveOverallScore;
    if (findings.length === 0) return 100;
    const penalty =
      totalFindingsCount.critical * 25 +
      totalFindingsCount.high * 15 +
      totalFindingsCount.medium * 7 +
      totalFindingsCount.low * 2;
    return Math.max(0, Math.min(100, 100 - penalty));
  }, [liveOverallScore, totalFindingsCount, findings]);

  const scoreGrade = useMemo(() => {
    if (securityScore >= 90) return { grade: 'A', text: 'Low Risk' };
    if (securityScore >= 75) return { grade: 'B', text: 'Moderate Risk' };
    if (securityScore >= 60) return { grade: 'C', text: 'Elevated Risk' };
    if (securityScore >= 40) return { grade: 'D', text: 'High Risk' };
    return { grade: 'F', text: 'Critical Risk' };
  }, [securityScore]);

  const handleExportReport = (format: 'json' | 'markdown') => {
    let content = '';
    const dateStr = new Date().toISOString();

    if (format === 'json') {
      const exportObj = {
        scanType: 'AttackLens Forensic Investigation',
        target: cleanTargetPreview,
        profile: scanProfile,
        codebaseSource: includeCodebase
          ? (codebaseSourceMode === 'zip' ? selectedZipFile?.name || 'None' : codebasePath || 'None')
          : 'None (Live target only)',
        date: dateStr,
        postureScore: securityScore,
        scoreGrade: scoreGrade.grade,
        riskRating: scoreGrade.text,
        metrics: totalFindingsCount,
        modules: moduleStates,
        findings
      };
      content = JSON.stringify(exportObj, null, 2);
    } else {
      content = `# AttackLens Forensic Investigation Report
**Target:** \`${cleanTargetPreview}\`  
**Date:** ${new Date().toLocaleString()}  
**Profile:** ${scanProfile.toUpperCase()}  
**Posture Score:** ${securityScore}/100 (Grade ${scoreGrade.grade} - ${scoreGrade.text})  

---

## Summary
- **Critical Findings:** ${totalFindingsCount.critical}
- **High Findings:** ${totalFindingsCount.high}
- **Medium Findings:** ${totalFindingsCount.medium}
- **Low Findings:** ${totalFindingsCount.low}
- **Informational:** ${totalFindingsCount.info}
- **Total Findings:** ${totalFindingsCount.total}

---

## Discovered Findings
${findings.map((f, i) => `
### ${i + 1}. [${f.severity.toUpperCase()}] ${f.title}
- **Module:** ${f.moduleName}
- **Location:** \`${f.location}\`
- **CVSS Score:** ${f.cvss} ${f.cwe ? `(${f.cwe})` : ''}
- **Description:** ${f.description}
- **Remediation:** ${f.remediation}
`).join('\n')}
`;
    }

    const blob = new Blob([content], { type: format === 'json' ? 'application/json' : 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `attacklens-investigation-${Date.now()}.${format === 'json' ? 'json' : 'md'}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="page-enter" style={{ display: 'flex', flexDirection: 'column', gap: 20, paddingBottom: 40 }}>
      {/* Clean Page Header */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 16,
          paddingBottom: 16,
          borderBottom: '1px solid var(--border-default)',
        }}
      >
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700, color: 'var(--fg-default)', margin: 0, letterSpacing: '-0.02em' }}>
            Forensic Investigation
          </h1>
          <p style={{ fontSize: 13, color: 'var(--fg-muted)', margin: '4px 0 0 0' }}>
            Live target inspection across Port Scanner, Endpoint Discovery, and Tech Fingerprinting with full backend verification.
          </p>
        </div>

        {scanState === 'running' && (
          <button onClick={handleStopScan} className="btn btn-danger">
            <Square style={{ width: 13, height: 13, fill: 'currentColor' }} />
            Stop Investigation
          </button>
        )}

        {(scanState === 'completed' || scanState === 'aborted') && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button onClick={handleResetScan} className="btn btn-default">
              <RotateCcw style={{ width: 13, height: 13 }} />
              New Investigation
            </button>
            {scanState === 'completed' && (
              <button onClick={() => handleExportReport('markdown')} className="btn btn-primary">
                <Download style={{ width: 13, height: 13 }} />
                Export Markdown
              </button>
            )}
          </div>
        )}
      </div>

      {/* Live Error Banner (no fake simulation fallback) */}
      {scanError && (
        <div
          style={{
            padding: '12px 16px',
            borderRadius: 8,
            background: 'var(--danger-subtle)',
            border: '1px solid var(--danger-border)',
            color: 'var(--danger-fg)',
            fontSize: 13,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <AlertCircle style={{ width: 16, height: 16, flexShrink: 0 }} />
            <span>{scanError}</span>
          </div>
          <button
            type="button"
            onClick={() => setScanError(null)}
            style={{ background: 'none', border: 'none', color: 'var(--danger-fg)', cursor: 'pointer' }}
          >
            <X style={{ width: 15, height: 15 }} />
          </button>
        </div>
      )}

      {/* 1. CONFIGURATION VIEW (Idle) */}
      {scanState === 'idle' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {/* Target & Depth */}
          <div className="panel" style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div>
              <label style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--fg-default)', marginBottom: 6 }}>
                Target Host or URL
              </label>
              <input
                type="text"
                value={targetInput}
                onChange={e => setTargetInput(e.target.value)}
                placeholder="e.g. 127.0.0.1, scanme.nmap.org, https://example.com"
                className="input"
                style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: 13, padding: '8px 12px' }}
              />
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginTop: 8 }}>
                <span style={{ fontSize: 11, color: 'var(--fg-subtle)' }}>Presets:</span>
                {PRESET_TARGETS.map(preset => (
                  <button
                    key={preset.value}
                    type="button"
                    onClick={() => setTargetInput(preset.value)}
                    style={{
                      fontSize: 11,
                      padding: '2px 8px',
                      borderRadius: 4,
                      border: targetInput === preset.value ? '1px solid var(--accent-fg)' : '1px solid var(--border-default)',
                      background: targetInput === preset.value ? 'var(--accent-subtle)' : 'var(--bg-canvas)',
                      color: targetInput === preset.value ? 'var(--accent-fg)' : 'var(--fg-muted)',
                      cursor: 'pointer',
                    }}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Scan Depth Segmented Control */}
            <div style={{ borderTop: '1px solid var(--border-default)', paddingTop: 16 }}>
              <label style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--fg-default)', marginBottom: 8 }}>
                Investigation Depth
              </label>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
                {DEPTH_OPTIONS.map(opt => {
                  const active = scanProfile === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setScanProfile(opt.id)}
                      style={{
                        padding: '10px 12px',
                        borderRadius: 6,
                        border: active ? '1px solid var(--accent-fg)' : '1px solid var(--border-default)',
                        background: active ? 'var(--accent-subtle)' : 'var(--bg-canvas)',
                        textAlign: 'left',
                        cursor: 'pointer',
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: 13, fontWeight: 600, color: active ? 'var(--accent-fg)' : 'var(--fg-default)' }}>
                          {opt.label}
                        </span>
                        <span style={{ fontSize: 11, color: 'var(--fg-subtle)', fontFamily: 'JetBrains Mono, monospace' }}>
                          {opt.time}
                        </span>
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--fg-muted)', marginTop: 3 }}>
                        {opt.hint}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Optional Source Code Input (off by default when no code is present) */}
            <div style={{ borderTop: '1px solid var(--border-default)', paddingTop: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                <div>
                  <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--fg-default)' }}>
                    Source Code Analysis (Optional)
                  </span>
                  <span style={{ fontSize: 11, color: 'var(--fg-muted)', display: 'block' }}>
                    Attach source code only if inspecting a codebase; skipped automatically otherwise.
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setIncludeCodebase(prev => !prev)}
                  className="btn btn-default"
                  style={{ fontSize: 11, padding: '4px 10px' }}
                >
                  {includeCodebase ? 'Remove Code' : '+ Add Code'}
                </button>
              </div>

              {includeCodebase && (
                <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ display: 'inline-flex', alignSelf: 'flex-start', background: 'var(--bg-inset)', padding: 2, borderRadius: 6, border: '1px solid var(--border-default)' }}>
                    <button
                      type="button"
                      onClick={() => setCodebaseSourceMode('path')}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 5,
                        padding: '3px 9px',
                        borderRadius: 4,
                        fontSize: 11,
                        fontWeight: 600,
                        border: 'none',
                        background: codebaseSourceMode === 'path' ? 'var(--bg-emphasis)' : 'transparent',
                        color: codebaseSourceMode === 'path' ? 'var(--fg-default)' : 'var(--fg-muted)',
                        cursor: 'pointer'
                      }}
                    >
                      <Folder style={{ width: 12, height: 12 }} />
                      Local Path
                    </button>
                    <button
                      type="button"
                      onClick={() => setCodebaseSourceMode('zip')}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 5,
                        padding: '3px 9px',
                        borderRadius: 4,
                        fontSize: 11,
                        fontWeight: 600,
                        border: 'none',
                        background: codebaseSourceMode === 'zip' ? 'var(--bg-emphasis)' : 'transparent',
                        color: codebaseSourceMode === 'zip' ? 'var(--fg-default)' : 'var(--fg-muted)',
                        cursor: 'pointer'
                      }}
                    >
                      <Upload style={{ width: 12, height: 12 }} />
                      Upload ZIP
                    </button>
                  </div>

                  {codebaseSourceMode === 'path' ? (
                    <input
                      type="text"
                      value={codebasePath}
                      onChange={e => setCodebasePath(e.target.value)}
                      placeholder="Enter local folder path (leave empty to skip code analysis)"
                      className="input"
                      style={{ fontFamily: 'JetBrains Mono, monospace', fontSize: 12, padding: '7px 12px' }}
                    />
                  ) : (
                    <div>
                      <input
                        type="file"
                        ref={zipInputRef}
                        onChange={handleZipFileChange}
                        accept=".zip,.tar.gz,.tgz"
                        style={{ display: 'none' }}
                      />
                      {selectedZipFile ? (
                        <div
                          className="panel-inset"
                          style={{
                            padding: '8px 12px',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 10,
                          }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
                            <FileArchive style={{ width: 16, height: 16, color: 'var(--accent-fg)', flexShrink: 0 }} />
                            <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--fg-default)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {selectedZipFile.name}
                            </span>
                            <span style={{ fontSize: 11, color: 'var(--fg-muted)', fontFamily: 'JetBrains Mono, monospace', flexShrink: 0 }}>
                              ({(selectedZipFile.size / (1024 * 1024)).toFixed(2)} MB)
                            </span>
                          </div>
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button type="button" onClick={() => zipInputRef.current?.click()} className="btn btn-default" style={{ padding: '3px 8px', fontSize: 11 }}>
                              Change
                            </button>
                            <button type="button" onClick={handleClearZip} className="btn btn-default" style={{ padding: '3px 6px', color: 'var(--danger-fg)' }} title="Remove file">
                              <X style={{ width: 13, height: 13 }} />
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div
                          onClick={() => zipInputRef.current?.click()}
                          onDragOver={e => { e.preventDefault(); setIsDragOver(true); }}
                          onDragLeave={() => setIsDragOver(false)}
                          onDrop={handleDropZip}
                          style={{
                            padding: '12px 14px',
                            borderRadius: 6,
                            background: isDragOver ? 'var(--accent-subtle)' : 'var(--bg-inset)',
                            border: isDragOver ? '1px dashed var(--accent-fg)' : '1px dashed var(--border-muted)',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            gap: 8,
                            cursor: 'pointer',
                            fontSize: 12,
                            color: 'var(--fg-muted)'
                          }}
                        >
                          <Upload style={{ width: 14, height: 14, color: 'var(--fg-default)' }} />
                          <span>Click or drop source archive (.zip, .tar.gz)</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Simplified 3-Module Display (Backend automatically runs full verification suite) */}
          <div className="panel" style={{ padding: 20 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12, flexWrap: 'wrap', gap: 8 }}>
              <div>
                <h2 style={{ fontSize: 14, fontWeight: 600, color: 'var(--fg-default)', margin: 0 }}>
                  Core Discovery Modules ({selectedVisibleIds.length} / {VISIBLE_MODULES.length})
                </h2>
                <span style={{ fontSize: 12, color: 'var(--fg-muted)' }}>
                  HTTP, TLS, Security Config, and API verification run automatically on the backend.
                </span>
              </div>
              {selectedVisibleIds.length < VISIBLE_MODULES.length && (
                <button type="button" onClick={handleSelectAll} className="btn btn-default" style={{ padding: '4px 10px', fontSize: 11 }}>
                  Select All
                </button>
              )}
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 10 }}>
              {VISIBLE_MODULES.map(mod => {
                const IconComponent = mod.icon;
                const isSelected = selectedVisibleIds.includes(mod.id);
                return (
                  <button
                    key={mod.id}
                    type="button"
                    onClick={() => handleToggleModule(mod.id)}
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 6,
                      padding: '12px 14px',
                      borderRadius: 6,
                      border: isSelected ? '1px solid var(--border-muted)' : '1px solid var(--border-default)',
                      background: isSelected ? 'var(--bg-canvas)' : 'transparent',
                      opacity: isSelected ? 1 : 0.6,
                      cursor: 'pointer',
                      textAlign: 'left',
                      transition: 'all 0.12s ease',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', width: '100%' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <div
                          style={{
                            width: 16,
                            height: 16,
                            borderRadius: 4,
                            border: isSelected ? '1px solid var(--accent-fg)' : '1px solid var(--border-muted)',
                            background: isSelected ? 'var(--accent-emphasis)' : 'transparent',
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            flexShrink: 0,
                          }}
                        >
                          {isSelected && <Check style={{ width: 11, height: 11, color: '#fff', strokeWidth: 3 }} />}
                        </div>
                        <IconComponent style={{ width: 15, height: 15, color: isSelected ? 'var(--accent-fg)' : 'var(--fg-subtle)' }} />
                        <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--fg-default)' }}>
                          {mod.shortName}
                        </span>
                      </div>
                      <span style={{ fontSize: 11, color: 'var(--fg-subtle)', fontFamily: 'JetBrains Mono, monospace' }}>
                        ~{mod.estimatedTimeSec[scanProfile]}s
                      </span>
                    </div>
                    <span style={{ fontSize: 12, color: 'var(--fg-muted)', lineHeight: 1.4 }}>
                      {mod.description}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Clean Launch Footer */}
          <div
            className="panel"
            style={{
              padding: '14px 20px',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 12,
            }}
          >
            <div style={{ display: 'flex', gap: 16, fontSize: 12, color: 'var(--fg-muted)', flexWrap: 'wrap' }}>
              <span>Target: <code style={{ color: 'var(--fg-default)' }}>{cleanTargetPreview}</code></span>
              <span>Depth: <strong style={{ color: 'var(--fg-default)', textTransform: 'uppercase' }}>{scanProfile}</strong></span>
              <span>Est. <strong style={{ color: 'var(--fg-default)', fontFamily: 'JetBrains Mono, monospace' }}>~{totalEstimatedTimeSec}s</strong></span>
            </div>

            <button
              onClick={handleStartUnifiedScan}
              disabled={selectedVisibleIds.length === 0 || !targetInput.trim()}
              className="btn btn-primary"
              style={{ padding: '8px 20px', fontSize: 13 }}
            >
              <Play style={{ width: 14, height: 14, fill: 'currentColor' }} />
              Start Live Investigation
            </button>
          </div>
        </div>
      )}

      {/* 2. LIVE PROGRESS VIEW (Running) */}
      {scanState === 'running' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="panel" style={{ padding: 18 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12, flexWrap: 'wrap', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span className="spinner" style={{ width: 15, height: 15 }} />
                <span style={{ fontSize: 14, fontWeight: 600, color: 'var(--fg-default)' }}>
                  Live scan running on {cleanTargetPreview}
                </span>
                {currentRunningModuleId && (
                  <span className="badge badge-neutral">
                    {ALL_MODULE_NAMES[currentRunningModuleId] || currentRunningModuleId}
                  </span>
                )}
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 14, fontSize: 12, color: 'var(--fg-muted)' }}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                  <Clock style={{ width: 13, height: 13 }} />
                  <strong style={{ color: 'var(--fg-default)', fontFamily: 'JetBrains Mono, monospace' }}>{elapsedSeconds}s</strong>
                </span>
                <strong style={{ color: 'var(--accent-fg)', fontFamily: 'JetBrains Mono, monospace' }}>
                  {overallProgress}%
                </strong>
              </div>
            </div>
            <div className="progress" style={{ height: 6 }}>
              <div className="progress-bar" style={{ width: `${overallProgress}%` }} />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
            {/* Simplified 3-Module Status */}
            <div className="panel" style={{ padding: 16, display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h3 style={{ fontSize: 13, fontWeight: 600, color: 'var(--fg-default)', margin: '0 0 2px 0' }}>
                Core Discovery Progress
              </h3>
              {VISIBLE_MODULES.filter(m => selectedVisibleIds.includes(m.id)).map(mod => {
                const state = moduleStates[mod.id];
                const IconComp = mod.icon;
                const isCurrent = currentRunningModuleId === mod.id;

                return (
                  <div
                    key={mod.id}
                    className="panel-inset"
                    style={{
                      padding: '12px 14px',
                      borderColor: isCurrent ? 'var(--accent-fg)' : 'var(--border-subtle)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <IconComp style={{ width: 15, height: 15, color: state?.status === 'completed' ? 'var(--success-fg)' : 'var(--fg-muted)' }} />
                        <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--fg-default)' }}>
                          {mod.shortName}
                        </span>
                      </div>
                      {state?.status === 'running' ? (
                        <span style={{ fontSize: 11, color: 'var(--accent-fg)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: 4 }}>
                          <Activity style={{ width: 12, height: 12 }} /> Running
                        </span>
                      ) : state?.status === 'completed' ? (
                        <span style={{ fontSize: 11, color: 'var(--success-fg)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: 4 }}>
                          <CheckCircle2 style={{ width: 12, height: 12 }} /> Done
                        </span>
                      ) : state?.status === 'failed' ? (
                        <span style={{ fontSize: 11, color: 'var(--danger-fg)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: 4 }}>
                          <XCircle style={{ width: 12, height: 12 }} /> Failed
                        </span>
                      ) : (
                        <span style={{ fontSize: 11, color: 'var(--fg-subtle)' }}>Queued</span>
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: 'var(--fg-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {state?.summaryText || state?.currentStep || 'Waiting...'}
                    </div>
                  </div>
                );
              })}

              <div style={{ fontSize: 11, color: 'var(--fg-subtle)', marginTop: 4 }}>
                Automated backend checks (HTTP, TLS, Security Config, API) are running alongside core discovery.
              </div>
            </div>

            {/* Live Event Stream */}
            <div className="panel-inset" style={{ display: 'flex', flexDirection: 'column', height: 340, overflow: 'hidden' }}>
              <div
                style={{
                  padding: '10px 14px',
                  background: 'var(--bg-subtle)',
                  borderBottom: '1px solid var(--border-default)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <TerminalIcon style={{ width: 13, height: 13, color: 'var(--fg-muted)' }} />
                  <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--fg-default)' }}>Live Event Log</span>
                </div>
                <span style={{ fontSize: 11, color: 'var(--fg-subtle)', fontFamily: 'JetBrains Mono, monospace' }}>
                  {logs.length} events
                </span>
              </div>
              <div
                style={{
                  flex: 1,
                  padding: 12,
                  overflowY: 'auto',
                  fontFamily: 'JetBrains Mono, monospace',
                  fontSize: 11,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                {logs.map(log => {
                  let color = 'var(--fg-muted)';
                  if (log.level === 'success') color = 'var(--success-fg)';
                  if (log.level === 'warn') color = 'var(--attention-fg)';
                  if (log.level === 'error') color = 'var(--danger-fg)';

                  return (
                    <div key={log.id} style={{ display: 'flex', gap: 8, lineHeight: 1.4 }}>
                      <span style={{ color: 'var(--fg-subtle)', flexShrink: 0 }}>[{log.timestamp}]</span>
                      <span style={{ color: 'var(--accent-fg)', flexShrink: 0 }}>[{log.moduleName}]</span>
                      <span style={{ color }}>{log.message}</span>
                    </div>
                  );
                })}
                <div ref={logsEndRef} />
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 3. COMPLETED WALKTHROUGH */}
      {scanState === 'completed' && (
        <SecurityAssessmentWalkthrough
          scanId={activeScanIdRef.current}
          target={cleanTargetPreview}
          onResetScan={handleResetScan}
          onNavigate={setActivePage}
        />
      )}

      {/* 4. ABORTED STATE */}
      {scanState === 'aborted' && (
        <div className="panel" style={{ padding: 24, display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 16 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <XCircle style={{ width: 24, height: 24, color: 'var(--danger-fg)' }} />
              <div>
                <h3 style={{ fontSize: 16, fontWeight: 600, color: 'var(--fg-default)', margin: '0 0 2px 0' }}>
                  Investigation Stopped
                </h3>
                <p style={{ fontSize: 13, color: 'var(--fg-muted)', margin: 0 }}>
                  Target <code>{cleanTargetPreview}</code> stopped after {elapsedSeconds}s ({overallProgress}% complete).
                </p>
              </div>
            </div>
            <button onClick={handleResetScan} className="btn btn-primary">
              <RotateCcw style={{ width: 14, height: 14 }} />
              Configure New Investigation
            </button>
          </div>

          {logs.length > 0 && (
            <div className="terminal" style={{ maxHeight: 260 }}>
              {logs.map(log => (
                <div key={log.id} style={{ display: 'flex', gap: 8, lineHeight: 1.4, marginBottom: 4 }}>
                  <span style={{ color: 'var(--fg-subtle)', flexShrink: 0 }}>[{log.timestamp}]</span>
                  <span style={{ color: 'var(--accent-fg)', flexShrink: 0 }}>[{log.moduleName}]</span>
                  <span style={{ color: log.level === 'error' ? 'var(--danger-fg)' : log.level === 'warn' ? 'var(--attention-fg)' : 'var(--fg-muted)' }}>
                    {log.message}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
