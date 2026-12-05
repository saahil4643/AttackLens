import React, { useState, useEffect } from 'react';
import { ArrowLeft } from 'lucide-react';
import { MainLayout } from './layouts/MainLayout';
import { UnifiedScan } from './pages/UnifiedScan';
import { PortScannerDashboard } from './pages/PortScannerDashboard';
import { HttpDetectionDashboard } from './pages/HttpDetectionDashboard';
import { EndpointDiscoveryDashboard } from './pages/EndpointDiscoveryDashboard';
import { TechnologyFingerprintingDashboard } from './pages/TechnologyFingerprintingDashboard';
import { SecurityConfigurationDashboard } from './pages/SecurityConfigurationDashboard';
import { TlsAnalysisDashboard } from './pages/TlsAnalysisDashboard';
import { ApiAnalysisDashboard } from './pages/ApiAnalysisDashboard';
import { WebApplicationAnalysisDashboard } from './pages/WebApplicationAnalysisDashboard';
import { AttackSurfaceDashboard } from './pages/AttackSurfaceDashboard';
import { CodebaseAnalysisDashboard } from './pages/CodebaseAnalysisDashboard';
import { Vulnerabilities } from './pages/Vulnerabilities';
import { Reports } from './pages/Reports';
import { Dashboard } from './pages/Dashboard';

const PAGE_TITLES: Record<string, string> = {
  'unified-scan': 'Forensic Investigation',
  'vulnerabilities': 'Critical Issues Ledger',
  'reports': 'Forensic Reports',
  'attack-surface': 'Attack Surface Map',
  'ports': 'Port Scanner',
  'http': 'HTTP Inspector',
  'endpoints': 'Endpoint Discovery',
  'fingerprint': 'Technology Fingerprinting',
  'security-config': 'Security Configuration',
  'tls': 'TLS / SSL Analysis',
  'api-analysis': 'API Deep Analysis',
  'web-app': 'Web App Crawl & Audit',
  'codebase-analysis': 'Codebase SAST & Secrets',
};

function getInitialPage(): string {
  const path = window.location.pathname.replace(/^\/+|\/+$/g, '');
  if (path === 'dashboard' || path === 'executive' || path === 'overview') return 'dashboard';
  if (path === 'unified-scan' || path === 'investigate') return 'unified-scan';
  if (path === 'vulnerabilities' || path === 'findings' || path === 'issues') return 'vulnerabilities';
  if (path === 'reports' || path === 'report') return 'reports';
  if (path === 'ports') return 'ports';
  if (path === 'http') return 'http';
  if (path === 'endpoints') return 'endpoints';
  if (path === 'fingerprint') return 'fingerprint';
  if (path === 'security-config') return 'security-config';
  if (path === 'tls') return 'tls';
  if (path === 'api-analysis') return 'api-analysis';
  if (path === 'attack-surface') return 'attack-surface';
  if (path === 'web-app') return 'web-app';
  if (path === 'codebase-analysis') return 'codebase-analysis';
  return 'dashboard';
}

function App() {
  const [activePage, setActivePage] = useState<string>(getInitialPage);
  const [highlightFindingId, setHighlightFindingId] = useState<string | null>(null);

  useEffect(() => {
    const expectedPath = `/${activePage}`;
    if (window.location.pathname !== expectedPath) {
      window.history.replaceState(null, '', expectedPath);
    }
  }, [activePage]);

  useEffect(() => {
    const handlePopState = () => {
      setActivePage(getInitialPage());
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  return (
    <MainLayout activePage={activePage} setActivePage={setActivePage}>
      {activePage !== 'dashboard' && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: 18,
          }}
        >
          <button
            onClick={() => setActivePage('dashboard')}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              padding: '5px 10px',
              borderRadius: 6,
              border: '1px solid var(--border-default)',
              background: 'transparent',
              color: 'var(--fg-muted)',
              fontSize: 12,
              fontWeight: 500,
              cursor: 'pointer',
              transition: 'color 0.15s ease, border-color 0.15s ease',
            }}
            onMouseEnter={(e) => {
              e.currentTarget.style.color = 'var(--fg-default)';
              e.currentTarget.style.borderColor = 'var(--border-muted)';
            }}
            onMouseLeave={(e) => {
              e.currentTarget.style.color = 'var(--fg-muted)';
              e.currentTarget.style.borderColor = 'var(--border-default)';
            }}
          >
            <ArrowLeft style={{ width: 13, height: 13 }} />
            Forensic Overview
          </button>

          <span style={{ fontSize: 12, color: 'var(--fg-subtle)', fontWeight: 500 }}>
            AttackLens / {PAGE_TITLES[activePage] || activePage}
          </span>
        </div>
      )}

      {activePage === 'dashboard' && (
        <Dashboard
          setActivePage={setActivePage}
          onSelectFinding={(id) => setHighlightFindingId(id)}
        />
      )}
      {activePage === 'unified-scan' && <UnifiedScan setActivePage={setActivePage} />}
      {activePage === 'vulnerabilities' && (
        <Vulnerabilities
          highlightFindingId={highlightFindingId}
          onClearHighlight={() => setHighlightFindingId(null)}
        />
      )}
      {activePage === 'reports' && <Reports selectedProjectId="all" setActivePage={setActivePage} />}
      {activePage === 'ports' && <PortScannerDashboard />}
      {activePage === 'http' && <HttpDetectionDashboard />}
      {activePage === 'endpoints' && <EndpointDiscoveryDashboard />}
      {activePage === 'fingerprint' && <TechnologyFingerprintingDashboard />}
      {activePage === 'security-config' && <SecurityConfigurationDashboard />}
      {activePage === 'tls' && <TlsAnalysisDashboard />}
      {activePage === 'api-analysis' && <ApiAnalysisDashboard />}
      {activePage === 'web-app' && <WebApplicationAnalysisDashboard />}
      {activePage === 'attack-surface' && (
        <AttackSurfaceDashboard
          setActivePage={setActivePage}
          onSelectFinding={(id) => {
            setHighlightFindingId(id);
            setActivePage('vulnerabilities');
          }}
        />
      )}
      {activePage === 'codebase-analysis' && <CodebaseAnalysisDashboard />}
    </MainLayout>
  );
}

export default App;
