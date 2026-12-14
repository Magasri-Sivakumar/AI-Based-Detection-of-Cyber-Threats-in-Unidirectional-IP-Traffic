import { useEffect, useState } from 'react';
import {
  apiRequest,
  clearAuth,
  getStoredToken,
  getStoredUser,
  setUnauthorizedHandler,
} from './api/client';
import AuthView from './components/AuthView';
import DashboardView from './components/DashboardView';
import TrafficCollectionView from './components/TrafficCollectionView';
import PreprocessingView from './components/PreprocessingView';
import AiDetectionView from './components/AiDetectionView';
import ClassificationView from './components/ClassificationView';
import AlertsView from './components/AlertsView';
import ReportsAdminView from './components/ReportsAdminView';
import './App.css';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Security Dashboard', badge: 'M2' },
  { id: 'traffic', label: 'IP Traffic Collection', badge: 'M3' },
  { id: 'preprocessing', label: 'Traffic Preprocessing', badge: 'M4' },
  { id: 'detection', label: 'AI Threat Detection', badge: 'M5' },
  { id: 'classification', label: 'Threat Classification', badge: 'M6' },
  { id: 'alerts', label: 'Alert Management', badge: 'M7' },
  { id: 'reports', label: 'Reports & Admin', badge: 'M8' },
];

export default function App() {
  const [user, setUser] = useState(() => getStoredUser());
  const [activeTab, setActiveTab] = useState('dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [health, setHealth] = useState(null);
  const [toast, setToast] = useState(null);

  const notify = (message, type = 'info') => {
    setToast({ message, type, id: Date.now() });
    setTimeout(() => {
      setToast((current) => (current && Date.now() - current.id >= 4400 ? null : current));
    }, 4500);
  };

  const fetchHealth = async () => {
    try {
      const res = await fetch('/api/health');
      if (res.ok) {
        setHealth(await res.json());
      }
    } catch {
      setHealth({ status: 'DOWN', database: 'UNREACHABLE' });
    }
  };

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      notify('Session expired. Please sign in again.', 'error');
    });
    fetchHealth();

    if (getStoredToken()) {
      apiRequest('/api/auth/me')
        .then((u) => setUser(u))
        .catch(() => {
          clearAuth();
          setUser(null);
        });
    }
  }, []);

  const handleLogout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore logout audit failure
    }
    clearAuth();
    setUser(null);
    setActiveTab('dashboard');
  };

  if (!user) {
    return (
      <>
        {toast && <div className={`toast ${toast.type}`}>{toast.message}</div>}
        <AuthView
          health={health}
          onAuthSuccess={(loggedInUser) => {
            setUser(loggedInUser);
            setActiveTab('dashboard');
            notify(`Welcome back, ${loggedInUser.fullName}!`, 'success');
          }}
        />
      </>
    );
  }

  return (
    <div className="soc-layout">
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="sidebar-brand">
          <div className="brand-shield">CT</div>
          <div>
            <div className="brand-title">CyberShield AI</div>
            <div className="brand-sub">Unidirectional IP SOC</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Module Navigation">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
              onClick={() => {
                setActiveTab(item.id);
                setSidebarOpen(false);
              }}
            >
              <span className="nav-code">{item.badge}</span>
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-card">
            <div className="user-name">{user.fullName}</div>
            <div className="user-meta">
              @{user.username} &bull; <span className="pill cat">{user.role}</span>
            </div>
          </div>
          <button type="button" className="btn btn-secondary full-width" onClick={handleLogout}>
            Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="menu-toggle"
              onClick={() => setSidebarOpen((v) => !v)}
              aria-label="Toggle navigation"
            >
              &#9776;
            </button>
            <span className="topbar-title">
              AI-Based Detection of Cyber Threats in Unidirectional IP Traffic
            </span>
          </div>
          <div className="topbar-right">
            <div className="health-pill" onClick={fetchHealth} title="Click to refresh backend/MySQL status">
              <span className={`dot ${health?.database === 'CONNECTED' ? 'green' : 'amber'}`} />
              <span>
                API: {health?.status || '...'} &bull; MySQL: {health?.database || '...'}
              </span>
            </div>
          </div>
        </header>

        {toast && <div className={`toast ${toast.type}`}>{toast.message}</div>}

        <main className="content-area">
          {activeTab === 'dashboard' && (
            <DashboardView health={health} onNavigate={setActiveTab} notify={notify} />
          )}
          {activeTab === 'traffic' && (
            <TrafficCollectionView notify={notify} onNavigate={setActiveTab} />
          )}
          {activeTab === 'preprocessing' && (
            <PreprocessingView notify={notify} onNavigate={setActiveTab} />
          )}
          {activeTab === 'detection' && (
            <AiDetectionView notify={notify} onNavigate={setActiveTab} />
          )}
          {activeTab === 'classification' && <ClassificationView notify={notify} />}
          {activeTab === 'alerts' && <AlertsView notify={notify} />}
          {activeTab === 'reports' && <ReportsAdminView currentUser={user} notify={notify} />}
        </main>
      </div>
    </div>
  );
}
