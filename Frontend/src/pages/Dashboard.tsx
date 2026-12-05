import React, { useEffect, useState, useCallback } from 'react';
import { DashboardSummaryData } from '../services/types';
import { api } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatusBadge } from '../components/StatusBadge';
import { LoadingState } from '../components/LoadingState';
import {
  Shield,
  ShieldAlert,
  FileText,
  RefreshCw,
  ArrowRight,
  ChevronRight,
  ChevronDown,
  Search,
  Printer,
  X,
  Plus,
  Wrench,
  Zap,
  Globe,
  Layers,
  Cpu,
  Lock,
  SlidersHorizontal,
  Terminal,
  Code2,
  Network
} from 'lucide-react';

interface DashboardProps {
  setActivePage: (page: string) => void;
  onSelectFinding?: (findingId: string) => void;
}

const DIAGNOSTIC_TOOLS = [
  { id: 'attack-surface', name: 'Attack Surface Map', desc: 'Asset correlation graph & inventory', icon: Network },
  { id: 'ports', name: 'Port Scanner', desc: 'Open TCP ports & service banners', icon: Zap },
  { id: 'http', name: 'HTTP Inspector', desc: 'Redirects, headers & transport', icon: Globe },
  { id: 'endpoints', name: 'Endpoint Discovery', desc: 'Hidden routes & sensitive files', icon: Layers },
  { id: 'fingerprint', name: 'Tech Fingerprint', desc: 'Frameworks, servers & WAF/CDN', icon: Cpu },
  { id: 'security-config', name: 'Security Config', desc: 'CSP, HSTS, CORS & cookies', icon: SlidersHorizontal },
  { id: 'tls', name: 'TLS / SSL Analysis', desc: 'Certificates, ciphers & protocols', icon: Lock },
  { id: 'api-analysis', name: 'API Security', desc: 'REST/GraphQL auth & IDOR probes', icon: Terminal },
  { id: 'web-app', name: 'Web App Crawl', desc: 'Forms, input vectors & methods', icon: Globe },
  { id: 'codebase-analysis', name: 'Codebase SAST', desc: 'Static code audit & secret scan', icon: Code2 },
];

export const Dashboard: React.FC<DashboardProps> = ({ setActivePage, onSelectFinding }) => {
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [dashboardData, setDashboardData] = useState<DashboardSummaryData | null>(null);
  const [selectedTarget, setSelectedTarget] = useState<string>('all');
  const [targetsList, setTargetsList] = useState<string[]>([]);
  const [toolsOpen, setToolsOpen] = useState(false);
  const [briefingOpen, setBriefingOpen] = useState(false);

  const fetchDashboardData = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);

    try {
      const summary = await api.getDashboardSummary(selectedTarget !== 'all' ? selectedTarget : undefined);
      if (summary) {
        setDashboardData(summary);
        if (summary.targets_overview && summary.targets_overview.length > 0) {
          const tList = summary.targets_overview.map(t => t.target).filter(Boolean);
          setTargetsList(tList);
        }
      }
    } catch (err) {
      console.error('Failed to load forensic overview:', err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [selectedTarget]);

  useEffect(() => {
    fetchDashboardData();
  }, [fetchDashboardData]);

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await api.recalculateRisk(selectedTarget !== 'all' ? selectedTarget : undefined);
      await fetchDashboardData(true);
    } catch (err) {
      console.error('Failed to refresh telemetry:', err);
      setRefreshing(false);
    }
  };

  if (loading && !dashboardData) {
    return <LoadingState message="Loading forensic case summary..." />;
  }

  const risk = dashboardData?.risk;
  const attackSurface = dashboardData?.attack_surface || {
    total_assets: 0,
    total_targets: 0,
    domains_count: 0,
    ips_count: 0,
    open_ports_count: 0,
    services_count: 0,
    technologies_count: 0,
    endpoints_count: 0,
    apis_count: 0,
    tls_configs_count: 0,
    correlated_findings_count: 0
  };
  const recentScans = dashboardData?.recent_scans || [];
  const topVulnerabilities = dashboardData?.top_vulnerabilities || [];
  const sevBreakdown = risk?.severity_breakdown || {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: 0
  };

  const riskScore = risk?.overall_risk_score ?? 0;
  const postureScore = risk?.posture_score ?? 100;
  const riskLevel = risk?.risk_level ?? 'Informational';
  const grade = risk?.grade ?? 'A';

  return (
    <div className="page-enter" style={{ display: 'flex', flexDirection: 'column', gap: 28 }}>
      {/* Clean Platform Header */}
      <header
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 16,
          paddingBottom: 20,
          borderBottom: '1px solid var(--border-default)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <div
            style={{
              width: 38,
              height: 38,
              borderRadius: 8,
              background: 'var(--bg-subtle)',
              border: '1px solid var(--border-muted)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <Shield style={{ width: 19, height: 19, color: 'var(--accent-fg)' }} />
          </div>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <h1 style={{ fontSize: 22, fontWeight: 700, margin: 0, color: 'var(--fg-default)', letterSpacing: '-0.02em' }}>
                AttackLens
              </h1>
              <span
                style={{
                  fontSize: 11,
                  fontWeight: 600,
                  color: 'var(--fg-muted)',
                  padding: '2px 8px',
                  borderRadius: 20,
                  background: 'var(--bg-subtle)',
                  border: '1px solid var(--border-default)',
                }}
              >
                Forensic Critical Issue Reporting
              </span>
            </div>
            <p style={{ fontSize: 13, color: 'var(--fg-muted)', margin: '3px 0 0 0' }}>
              Investigate targets, isolate critical security issues, and produce formal forensic reports.
            </p>
          </div>
        </div>

        {/* Minimal Controls */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <select
            value={selectedTarget}
            onChange={(e) => setSelectedTarget(e.target.value)}
            aria-label="Target Scope"
            className="select"
            style={{ minWidth: 165 }}
          >
            <option value="all">All Audited Targets</option>
            {targetsList.map(t => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>

          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="btn btn-default"
            title="Refresh case metrics"
          >
            <RefreshCw style={{ width: 13, height: 13, animation: refreshing ? 'spin 1s linear infinite' : 'none' }} />
            Refresh
          </button>

          <button
            onClick={() => setActivePage('unified-scan')}
            className="btn btn-primary"
          >
            <Plus style={{ width: 14, height: 14 }} />
            New Investigation
          </button>
        </div>
      </header>

      {/* Primary Forensic Metrics (4 clean tiles) */}
      <section
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
          gap: 14,
        }}
      >
        {/* Critical Issues — highlighted only when > 0 or as primary focus */}
        <div
          onClick={() => setActivePage('vulnerabilities')}
          className="stat-card clickable"
          style={{
            borderColor: sevBreakdown.critical > 0 ? 'var(--danger-border)' : 'var(--border-default)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--fg-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              Critical Issues
            </span>
            <ShieldAlert style={{ width: 15, height: 15, color: 'var(--danger-fg)' }} />
          </div>
          <div style={{ fontSize: 32, fontWeight: 700, color: sevBreakdown.critical > 0 ? 'var(--danger-fg)' : 'var(--fg-default)', marginTop: 8, lineHeight: 1 }}>
            {sevBreakdown.critical}
          </div>
          <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 8 }}>
            Immediate forensic action
          </div>
        </div>

        <div
          onClick={() => setActivePage('vulnerabilities')}
          className="stat-card clickable"
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--fg-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              High & Medium
            </span>
            <span style={{ fontSize: 11, color: 'var(--fg-subtle)', fontWeight: 600 }}>
              {sevBreakdown.total} total
            </span>
          </div>
          <div style={{ fontSize: 32, fontWeight: 700, color: 'var(--fg-default)', marginTop: 8, lineHeight: 1 }}>
            {sevBreakdown.high + sevBreakdown.medium}
          </div>
          <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 8 }}>
            {sevBreakdown.high} high · {sevBreakdown.medium} medium
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--fg-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              Risk Index
            </span>
            <span className="badge badge-neutral">Grade {grade}</span>
          </div>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 6, marginTop: 8, lineHeight: 1 }}>
            <span style={{ fontSize: 32, fontWeight: 700, color: 'var(--fg-default)' }}>
              {riskScore}
            </span>
            <span style={{ fontSize: 13, color: 'var(--fg-subtle)' }}>/ 100</span>
          </div>
          <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 8 }}>
            {riskLevel} exposure level
          </div>
        </div>

        <div className="stat-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 11, fontWeight: 600, color: 'var(--fg-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              Remediation Posture
            </span>
            <span style={{ fontSize: 11, color: 'var(--fg-subtle)' }}>{attackSurface.total_assets} assets</span>
          </div>
          <div style={{ fontSize: 32, fontWeight: 700, color: 'var(--fg-default)', marginTop: 8, lineHeight: 1 }}>
            {postureScore}%
          </div>
          <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 8 }}>
            {risk?.remediated_count ?? 0} resolved · {risk?.active_findings_count ?? sevBreakdown.total} open
          </div>
        </div>
      </section>

      {/* Core Workflow Navigation (Replaces cluttered sidebar) */}
      <section
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
          gap: 14,
        }}
      >
        <button
          onClick={() => setActivePage('vulnerabilities')}
          className="cyber-panel-interactive"
          style={{
            padding: '18px 20px',
            borderRadius: 8,
            textAlign: 'left',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div
              style={{
                width: 36,
                height: 36,
                borderRadius: 8,
                background: 'var(--danger-subtle)',
                border: '1px solid var(--danger-border)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <ShieldAlert style={{ width: 17, height: 17, color: 'var(--danger-fg)' }} />
            </div>
            <div>
              <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--fg-default)' }}>
                Critical Issues Ledger
              </div>
              <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 2 }}>
                Inspect evidence, CVSS & triage status
              </div>
            </div>
          </div>
          <ChevronRight style={{ width: 16, height: 16, color: 'var(--fg-subtle)', flexShrink: 0 }} />
        </button>

        <button
          onClick={() => setActivePage('unified-scan')}
          className="cyber-panel-interactive"
          style={{
            padding: '18px 20px',
            borderRadius: 8,
            textAlign: 'left',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div
              style={{
                width: 36,
                height: 36,
                borderRadius: 8,
                background: 'var(--accent-subtle)',
                border: '1px solid var(--accent-border)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <Search style={{ width: 17, height: 17, color: 'var(--accent-fg)' }} />
            </div>
            <div>
              <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--fg-default)' }}>
                Run Investigation
              </div>
              <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 2 }}>
                Collect live telemetry across target & code
              </div>
            </div>
          </div>
          <ChevronRight style={{ width: 16, height: 16, color: 'var(--fg-subtle)', flexShrink: 0 }} />
        </button>

        <button
          onClick={() => setActivePage('reports')}
          className="cyber-panel-interactive"
          style={{
            padding: '18px 20px',
            borderRadius: 8,
            textAlign: 'left',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
            <div
              style={{
                width: 36,
                height: 36,
                borderRadius: 8,
                background: 'var(--bg-emphasis)',
                border: '1px solid var(--border-muted)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <FileText style={{ width: 17, height: 17, color: 'var(--fg-default)' }} />
            </div>
            <div>
              <div style={{ fontSize: 14, fontWeight: 600, color: 'var(--fg-default)' }}>
                Forensic Reports
              </div>
              <div style={{ fontSize: 12, color: 'var(--fg-muted)', marginTop: 2 }}>
                Generate & export PDF/HTML dossiers
              </div>
            </div>
          </div>
          <ChevronRight style={{ width: 16, height: 16, color: 'var(--fg-subtle)', flexShrink: 0 }} />
        </button>
      </section>

      {/* Two-Column Core Forensic Workspace */}
      <section
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))',
          gap: 18,
        }}
      >
        {/* Left: Priority Critical Issues */}
        <div className="panel" style={{ padding: 20 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
            <div>
              <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0, color: 'var(--fg-default)' }}>
                Priority Critical & High Issues
              </h2>
              <p style={{ fontSize: 12, color: 'var(--fg-muted)', margin: '2px 0 0 0' }}>
                Verified findings requiring immediate review
              </p>
            </div>
            <button
              onClick={() => setActivePage('vulnerabilities')}
              className="link"
              style={{ background: 'none', border: 'none', padding: 0, display: 'flex', alignItems: 'center', gap: 4 }}
            >
              View all <ArrowRight style={{ width: 12, height: 12 }} />
            </button>
          </div>

          {topVulnerabilities.length === 0 ? (
            <div style={{ padding: '28px 12px', textAlign: 'center', color: 'var(--fg-muted)', fontSize: 13 }}>
              No critical issues recorded for this scope yet. Start an investigation to collect forensic evidence.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {topVulnerabilities.slice(0, 6).map((f) => (
                <div
                  key={f.id}
                  onClick={() => {
                    if (onSelectFinding) onSelectFinding(f.id);
                    setActivePage('vulnerabilities');
                  }}
                  className="cyber-panel-interactive"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '10px 12px',
                    borderRadius: 6,
                    background: 'var(--bg-canvas)',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0, flex: 1 }}>
                    <SeverityBadge severity={f.severity} />
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--fg-default)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {f.title}
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--fg-subtle)', marginTop: 1 }}>
                        {f.target} · {f.source_module || 'Unified'} {f.cvss_score ? `· CVSS ${f.cvss_score}` : ''}
                      </div>
                    </div>
                  </div>
                  <ChevronRight style={{ width: 14, height: 14, color: 'var(--fg-subtle)', flexShrink: 0 }} />
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Right: Recent Investigations & Executive Brief */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="panel" style={{ padding: 20, flex: 1 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14 }}>
              <div>
                <h2 style={{ fontSize: 15, fontWeight: 600, margin: 0, color: 'var(--fg-default)' }}>
                  Recent Investigations
                </h2>
                <p style={{ fontSize: 12, color: 'var(--fg-muted)', margin: '2px 0 0 0' }}>
                  Latest forensic evidence collection runs
                </p>
              </div>
              <button
                onClick={() => setActivePage('unified-scan')}
                className="link"
                style={{ background: 'none', border: 'none', padding: 0, display: 'flex', alignItems: 'center', gap: 4 }}
              >
                Launch <ArrowRight style={{ width: 12, height: 12 }} />
              </button>
            </div>

            {recentScans.length === 0 ? (
              <div style={{ padding: '24px 12px', textAlign: 'center', color: 'var(--fg-muted)', fontSize: 13 }}>
                No investigations recorded yet.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {recentScans.slice(0, 4).map((s) => (
                  <div
                    key={s.id}
                    onClick={() => setActivePage('unified-scan')}
                    className="cyber-panel-interactive"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '10px 12px',
                      borderRadius: 6,
                      background: 'var(--bg-canvas)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                      <StatusBadge status={s.status} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--fg-default)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {s.target}
                        </div>
                        <div style={{ fontSize: 11, color: 'var(--fg-subtle)' }}>
                          {s.scan_mode.toUpperCase()} · {s.findings_count} findings
                        </div>
                      </div>
                    </div>
                    <span style={{ fontSize: 11, color: 'var(--fg-muted)', flexShrink: 0 }}>
                      {s.created_at ? new Date(s.created_at).toLocaleDateString() : 'Recent'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Instant Briefing Strip */}
          <div
            className="panel"
            style={{
              padding: '16px 20px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <div>
              <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--fg-default)' }}>
                Instant Executive Briefing
              </div>
              <div style={{ fontSize: 12, color: 'var(--fg-muted)' }}>
                Print-ready critical issue summary for stakeholders
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button onClick={() => setBriefingOpen(true)} className="btn btn-default">
                <Printer style={{ width: 13, height: 13 }} />
                Preview Brief
              </button>
              <button onClick={() => setActivePage('reports')} className="btn btn-primary">
                <FileText style={{ width: 13, height: 13 }} />
                Full Reports
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Secondary Diagnostic Modules (Collapsed by default for simplicity) */}
      <section className="panel" style={{ padding: '14px 18px' }}>
        <button
          onClick={() => setToolsOpen(prev => !prev)}
          style={{
            width: '100%',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            background: 'transparent',
            border: 'none',
            padding: 0,
            cursor: 'pointer',
            color: 'var(--fg-default)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Wrench style={{ width: 14, height: 14, color: 'var(--fg-muted)' }} />
            <span style={{ fontSize: 13, fontWeight: 600 }}>Diagnostic Tools & Surface Scanners</span>
            <span className="badge badge-neutral">{DIAGNOSTIC_TOOLS.length}</span>
          </div>
          <ChevronDown
            style={{
              width: 15,
              height: 15,
              color: 'var(--fg-muted)',
              transform: toolsOpen ? 'rotate(180deg)' : 'rotate(0deg)',
              transition: 'transform 0.15s ease',
            }}
          />
        </button>

        {toolsOpen && (
          <div
            style={{
              marginTop: 14,
              paddingTop: 14,
              borderTop: '1px solid var(--border-default)',
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))',
              gap: 10,
            }}
          >
            {DIAGNOSTIC_TOOLS.map(tool => {
              const Icon = tool.icon;
              return (
                <button
                  key={tool.id}
                  onClick={() => setActivePage(tool.id)}
                  className="cyber-panel-interactive"
                  style={{
                    padding: '10px 12px',
                    borderRadius: 6,
                    background: 'var(--bg-canvas)',
                    textAlign: 'left',
                    display: 'flex',
                    alignItems: 'flex-start',
                    gap: 10,
                  }}
                >
                  <Icon style={{ width: 15, height: 15, color: 'var(--fg-muted)', marginTop: 2, flexShrink: 0 }} />
                  <div>
                    <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--fg-default)' }}>{tool.name}</div>
                    <div style={{ fontSize: 11, color: 'var(--fg-subtle)', marginTop: 1 }}>{tool.desc}</div>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* Forensic Briefing Modal */}
      {briefingOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0, 0, 0, 0.75)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            padding: 20,
          }}
        >
          <div
            className="panel"
            style={{
              width: '100%',
              maxWidth: 680,
              maxHeight: '90vh',
              overflowY: 'auto',
              background: 'var(--bg-default)',
              padding: 26,
              display: 'flex',
              flexDirection: 'column',
              gap: 18,
              boxShadow: 'var(--shadow-overlay)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--border-default)', paddingBottom: 14 }}>
              <div>
                <h2 style={{ fontSize: 17, fontWeight: 700, margin: 0, color: 'var(--fg-default)' }}>
                  AttackLens Forensic Critical Issue Briefing
                </h2>
                <span style={{ fontSize: 12, color: 'var(--fg-muted)' }}>
                  Scope: {selectedTarget === 'all' ? 'All Audited Targets' : selectedTarget} · {new Date().toLocaleDateString()}
                </span>
              </div>
              <button
                onClick={() => setBriefingOpen(false)}
                style={{ background: 'transparent', border: 'none', color: 'var(--fg-muted)', cursor: 'pointer' }}
              >
                <X style={{ width: 18, height: 18 }} />
              </button>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
              <div className="panel-inset" style={{ padding: 12, textAlign: 'center' }}>
                <div style={{ fontSize: 11, color: 'var(--fg-muted)', fontWeight: 600 }}>CRITICAL ISSUES</div>
                <div style={{ fontSize: 24, fontWeight: 700, color: 'var(--danger-fg)', marginTop: 4 }}>{sevBreakdown.critical}</div>
              </div>
              <div className="panel-inset" style={{ padding: 12, textAlign: 'center' }}>
                <div style={{ fontSize: 11, color: 'var(--fg-muted)', fontWeight: 600 }}>RISK INDEX</div>
                <div style={{ fontSize: 24, fontWeight: 700, color: 'var(--fg-default)', marginTop: 4 }}>{riskScore}/100</div>
              </div>
              <div className="panel-inset" style={{ padding: 12, textAlign: 'center' }}>
                <div style={{ fontSize: 11, color: 'var(--fg-muted)', fontWeight: 600 }}>TOTAL FINDINGS</div>
                <div style={{ fontSize: 24, fontWeight: 700, color: 'var(--fg-default)', marginTop: 4 }}>{sevBreakdown.total}</div>
              </div>
            </div>

            <div className="panel-inset" style={{ padding: 14, fontSize: 13, lineHeight: 1.6, color: 'var(--fg-default)' }}>
              <strong>Assessment Summary:</strong> Evaluated scope carries a <strong>{riskLevel}</strong> risk posture (Grade {grade}) across{' '}
              <strong>{attackSurface.total_assets}</strong> cataloged assets.{' '}
              {sevBreakdown.critical > 0
                ? `${sevBreakdown.critical} critical issue(s) require immediate isolation and remediation.`
                : 'No critical severity issues are currently open.'}
            </div>

            {topVulnerabilities.length > 0 && (
              <div>
                <h4 style={{ fontSize: 12, fontWeight: 600, color: 'var(--fg-muted)', textTransform: 'uppercase', margin: '0 0 8px 0' }}>
                  Priority Issues & Remediation
                </h4>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {topVulnerabilities.slice(0, 4).map((v, i) => (
                    <div key={v.id || i} className="panel-inset" style={{ padding: '10px 12px', fontSize: 12 }}>
                      <div style={{ fontWeight: 600, color: 'var(--fg-default)' }}>
                        [{v.severity.toUpperCase()}] {v.title}
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--fg-muted)', marginTop: 3 }}>
                        {v.remediation || 'Apply vendor patch and restrict exposed surface.'}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, borderTop: '1px solid var(--border-default)', paddingTop: 14 }}>
              <button onClick={() => setBriefingOpen(false)} className="btn btn-default">
                Close
              </button>
              <button onClick={() => window.print()} className="btn btn-primary">
                <Printer style={{ width: 13, height: 13 }} />
                Print / Save PDF
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
