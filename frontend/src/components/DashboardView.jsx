import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

const CATEGORY_COLORS = {
  BENIGN: '#22c55e',
  PORT_SCAN: '#38bdf8',
  DOS_FLOOD: '#ef4444',
  BRUTE_FORCE: '#f97316',
  DATA_EXFILTRATION: '#a855f7',
  BOTNET_BEACON: '#eab308',
};

export default function DashboardView({ health, onNavigate, notify }) {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadSummary = async () => {
    setLoading(true);
    try {
      const data = await apiRequest('/api/dashboard/summary');
      setSummary(data);
    } catch (err) {
      notify(err.message, 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSummary();
  }, []);

  if (loading && !summary) {
    return <div className="panel">Loading security telemetry...</div>;
  }

  const total = summary?.totalTrafficRecords || 0;
  const normal = summary?.normalTrafficCount || 0;
  const malicious = summary?.maliciousTrafficCount || 0;
  const classified = normal + malicious;
  const normalPct = classified > 0 ? Math.round((normal / classified) * 100) : 0;
  const maliciousPct = classified > 0 ? 100 - normalPct : 0;

  const categories = Object.entries(summary?.categoryBreakdown || {});
  const maxCatCount = Math.max(1, ...categories.map(([, v]) => v));
  const protocols = Object.entries(summary?.protocolBreakdown || {});
  const severities = Object.entries(summary?.severityBreakdown || {});

  const donutRadius = 54;
  const circumference = 2 * Math.PI * donutRadius;
  const maliciousArc = classified > 0 ? (malicious / classified) * circumference : 0;

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>Security Operations Dashboard</h2>
          <p className="muted">
            Real-time overview of unidirectional IP traffic, Tribuo ML classifications, and active alerts
          </p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={loadSummary}>
            Refresh Telemetry
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('traffic')}>
            Upload IP Dataset
          </button>
        </div>
      </div>

      {health && health.database !== 'CONNECTED' && (
        <div className="alert-banner warn">
          MySQL status: <strong>{health.database}</strong> — {health.databaseError || 'Check MYSQL_PASSWORD configuration.'}
        </div>
      )}

      <div className="kpi-grid">
        <div className="kpi-card">
          <span className="kpi-label">Total Traffic Records</span>
          <strong className="kpi-value">{total}</strong>
          <span className="kpi-sub">{summary?.preprocessedCount || 0} preprocessed</span>
        </div>
        <div className="kpi-card accent-green">
          <span className="kpi-label">Normal Traffic</span>
          <strong className="kpi-value">{normal}</strong>
          <span className="kpi-sub">{normalPct}% of classified</span>
        </div>
        <div className="kpi-card accent-red">
          <span className="kpi-label">Malicious Traffic</span>
          <strong className="kpi-value">{malicious}</strong>
          <span className="kpi-sub">{summary?.threatRatePercent || 0}% threat ratio</span>
        </div>
        <div className="kpi-card accent-amber">
          <span className="kpi-label">Security Alerts</span>
          <strong className="kpi-value">{summary?.totalAlerts || 0}</strong>
          <span className="kpi-sub">{summary?.openAlerts || 0} open / active</span>
        </div>
      </div>

      <div className="two-col-grid">
        <section className="panel">
          <h3>Traffic Classification Ratio</h3>
          <div className="donut-wrap">
            <svg width="148" height="148" viewBox="0 0 148 148" aria-label="Traffic ratio chart">
              <circle
                cx="74"
                cy="74"
                r={donutRadius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="18"
              />
              {classified > 0 && (
                <>
                  <circle
                    cx="74"
                    cy="74"
                    r={donutRadius}
                    fill="none"
                    stroke="#22c55e"
                    strokeWidth="18"
                    strokeDasharray={`${circumference} ${circumference}`}
                    transform="rotate(-90 74 74)"
                  />
                  <circle
                    cx="74"
                    cy="74"
                    r={donutRadius}
                    fill="none"
                    stroke="#ef4444"
                    strokeWidth="18"
                    strokeDasharray={`${maliciousArc} ${circumference}`}
                    transform="rotate(-90 74 74)"
                  />
                </>
              )}
              <text x="74" y="70" textAnchor="middle" className="donut-total">
                {classified}
              </text>
              <text x="74" y="88" textAnchor="middle" className="donut-sub">
                classified
              </text>
            </svg>
            <div className="legend-stack">
              <div className="legend-item">
                <span className="dot green" />
                <span>Normal (BENIGN): <strong>{normal}</strong> ({normalPct}%)</span>
              </div>
              <div className="legend-item">
                <span className="dot red" />
                <span>Malicious Threats: <strong>{malicious}</strong> ({maliciousPct}%)</span>
              </div>
              <div className="legend-item">
                <span className="dot slate" />
                <span>Unclassified: <strong>{summary?.unclassifiedCount || 0}</strong></span>
              </div>
            </div>
          </div>
        </section>

        <section className="panel">
          <h3>Threat Detection Breakdown (Tribuo ML)</h3>
          <div className="bar-chart">
            {categories.map(([cat, count]) => (
              <div key={cat} className="bar-row">
                <div className="bar-meta">
                  <span>{cat}</span>
                  <strong>{count}</strong>
                </div>
                <div className="bar-track">
                  <div
                    className="bar-fill"
                    style={{
                      width: `${Math.round((count / maxCatCount) * 100)}%`,
                      backgroundColor: CATEGORY_COLORS[cat] || '#38bdf8',
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      <div className="two-col-grid">
        <section className="panel">
          <h3>Protocol &amp; Alert Severity Distribution</h3>
          <div className="split-metrics">
            <div>
              <h4 className="subhead">Protocols</h4>
              {protocols.length === 0 ? (
                <p className="muted small">No traffic uploaded yet.</p>
              ) : (
                <ul className="metric-list">
                  {protocols.map(([proto, cnt]) => (
                    <li key={proto}>
                      <span>{proto}</span>
                      <strong>{cnt}</strong>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h4 className="subhead">Alert Severities</h4>
              <ul className="metric-list">
                {severities.map(([sev, cnt]) => (
                  <li key={sev}>
                    <span className={`pill sev-${sev.toLowerCase()}`}>{sev}</span>
                    <strong>{cnt}</strong>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        <section className="panel">
          <h3>Active Tribuo Classifier</h3>
          {summary?.activeModel ? (
            <div className="model-mini">
              <p><strong>Algorithm:</strong> {summary.activeModel.algorithm}</p>
              <p><strong>Version:</strong> {summary.activeModel.version}</p>
              <div className="mini-stats">
                <div>
                  <span>Accuracy</span>
                  <strong>{(summary.activeModel.accuracy * 100).toFixed(2)}%</strong>
                </div>
                <div>
                  <span>Macro F1</span>
                  <strong>{(summary.activeModel.macroF1 * 100).toFixed(2)}%</strong>
                </div>
                <div>
                  <span>Train / Test</span>
                  <strong>{summary.activeModel.trainingSamples} / {summary.activeModel.testSamples}</strong>
                </div>
              </div>
              <button className="btn btn-secondary" onClick={() => onNavigate('detection')}>
                Manage &amp; Run AI Model
              </button>
            </div>
          ) : (
            <p className="muted">No model metadata available.</p>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h3>Recent Security Alerts</h3>
          <button className="btn btn-link" onClick={() => onNavigate('alerts')}>
            View All Alerts &rarr;
          </button>
        </div>
        {(summary?.recentAlerts || []).length === 0 ? (
          <p className="muted">No security alerts generated yet. Upload traffic and run AI Threat Detection.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Flow</th>
                  <th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {summary.recentAlerts.map((a) => (
                  <tr key={a.id}>
                    <td>#{a.id}</td>
                    <td>{a.title}</td>
                    <td><span className="pill cat">{a.threatCategory}</span></td>
                    <td><span className={`pill sev-${a.severity.toLowerCase()}`}>{a.severity}</span></td>
                    <td><span className={`pill status-${a.status.toLowerCase()}`}>{a.status}</span></td>
                    <td className="mono">{a.sourceIp} &rarr; {a.destinationIp}:{a.destinationPort}</td>
                    <td>{(a.confidenceScore * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
