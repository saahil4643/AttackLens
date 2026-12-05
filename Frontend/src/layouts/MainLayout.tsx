import React from 'react';

interface MainLayoutProps {
  activePage: string;
  setActivePage: (page: string) => void;
  children: React.ReactNode;
}

/**
 * Full-width layout without any persistent sidebar or top navigation bar.
 * Keeps every page focused and distraction-free.
 */
export const MainLayout: React.FC<MainLayoutProps> = ({ children }) => {
  return (
    <div style={{ minHeight: '100vh', width: '100%', background: 'var(--bg-canvas)' }}>
      <main style={{ width: '100%', padding: '32px 24px 72px' }}>
        <div style={{ maxWidth: 1120, margin: '0 auto' }}>
          {children}
        </div>
      </main>
    </div>
  );
};
