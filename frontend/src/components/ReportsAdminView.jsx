import { useEffect, useState } from 'react';
import { apiRequest, downloadFile } from '../api/client';

export default function ReportsAdminView({ currentUser, notify }) {
  const [report, setReport] = useState(null);
  const [users, setUsers] = useState([]);
  const [activities, setActivities] = useState([]);
  const [actPage, setActPage] = useState(0);
  const [actTotalPages, setActTotalPages] = useState(0);

  const isAdmin = currentUser?.role === 'ADMIN';

  const loadAll = async (targetActPage = 0) => {
    try {
      const promises = [
        apiRequest('/api/reports/summary'),
        apiRequest(`/api/admin/activity?page=${targetActPage}&size=10`),
      ];
      if (isAdmin) {
        promises.push(apiRequest('/api/admin/users'));
      }
      const [repData, actData, usersData] = await Promise.all(promises);
      setReport(repData);
      setActivities(actData.content || []);
      setActPage(actData.number || 0);
      setActTotalPages(actData.totalPages || 0);
      if (usersData) {
        setUsers(usersData);
      }
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadAll(0);
  }, []);

  const handleToggleEnabled = async (u) => {
    try {
      await apiRequest(`/api/admin/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !u.enabled }),
      });
      notify(`Updated ${u.username} status.`, 'success');
      await loadAll(actPage);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  const handleRoleChange = async (u, newRole) => {
    try {
      await apiRequest(`/api/admin/users/${u.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ role: newRole }),
      });
      notify(`Changed ${u.username} role to ${newRole}.`, 'success');
      await loadAll(actPage);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  const model = report?.activeModel;

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>Reports &amp; System Administration</h2>
          <p className="muted">Export detection reports in CSV/PDF, inspect Tribuo model metrics, manage users, and audit system activity</p>
        </div>
        <div className="header-actions">
          <button
            className="btn btn-secondary"
            onClick={() => downloadFile('/api/reports/export/csv', 'cyber_threat_detection_report.csv')}
          >
            Export CSV Report
          </button>
          <button
            className="btn btn-primary"
            onClick={() => downloadFile('/api/reports/export/pdf', 'cyber_threat_detection_report.pdf')}
          >
            Export PDF Report
          </button>
        </div>
      </div>

      {report && (
        <div className="two-col-grid">
          <section className="panel">
            <h3>Detection Report Summary</h3>
            <ul className="metric-list">
              <li><span>Total Traffic Records</span><strong>{report.totalTrafficRecords}</strong></li>
              <li><span>Normal Traffic</span><strong>{report.normalTrafficCount}</strong></li>
              <li><span>Malicious Threats</span><strong>{report.maliciousTrafficCount}</strong></li>
              <li><span>Threat Detection Rate</span><strong>{report.threatRatePercent}%</strong></li>
              <li><span>Total Alerts (Open)</span><strong>{report.totalAlerts} ({report.openAlerts})</strong></li>
              <li><span>Registered Users</span><strong>{report.registeredUsersCount}</strong></li>
            </ul>
          </section>

          <section className="panel">
            <h3>Active Model Performance Metrics</h3>
            {model ? (
              <ul className="metric-list">
                <li><span>Algorithm</span><strong>{model.algorithm}</strong></li>
                <li><span>Model Version</span><strong>{model.version}</strong></li>
                <li><span>Accuracy</span><strong>{(model.accuracy * 100).toFixed(2)}%</strong></li>
                <li><span>Macro Precision</span><strong>{(model.macroPrecision * 100).toFixed(2)}%</strong></li>
                <li><span>Macro Recall</span><strong>{(model.macroRecall * 100).toFixed(2)}%</strong></li>
                <li><span>Macro F1 Score</span><strong>{(model.macroF1 * 100).toFixed(2)}%</strong></li>
              </ul>
            ) : (
              <p className="muted">Model metrics unavailable.</p>
            )}
          </section>
        </div>
      )}

      <section className="panel">
        <h3>Registered User Management</h3>
        {!isAdmin ? (
          <p className="muted">Administrator role (ADMIN) is required to view and manage user accounts. Your current role is <strong>{currentUser?.role}</strong>.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Username</th>
                  <th>Full Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last Login</th>
                  <th>Controls</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>#{u.id}</td>
                    <td><strong>{u.username}</strong></td>
                    <td>{u.fullName}</td>
                    <td>{u.email}</td>
                    <td>
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u, e.target.value)}
                        disabled={u.username === currentUser.username}
                      >
                        <option value="ADMIN">ADMIN</option>
                        <option value="ANALYST">ANALYST</option>
                      </select>
                    </td>
                    <td>
                      <span className={`pill ${u.enabled ? 'ok' : 'sev-critical'}`}>
                        {u.enabled ? 'ENABLED' : 'DISABLED'}
                      </span>
                    </td>
                    <td>{u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : '-'}</td>
                    <td>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => handleToggleEnabled(u)}
                        disabled={u.username === currentUser.username}
                      >
                        {u.enabled ? 'Disable' : 'Enable'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <h3>System Activity Audit Log</h3>
        {activities.length === 0 ? (
          <p className="muted">No activity entries recorded yet.</p>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Actor</th>
                    <th>Module</th>
                    <th>Action</th>
                    <th>Details</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {activities.map((act) => (
                    <tr key={act.id}>
                      <td>#{act.id}</td>
                      <td><strong>{act.actorUsername}</strong></td>
                      <td><span className="pill cat">{act.module}</span></td>
                      <td>{act.action}</td>
                      <td>{act.details}</td>
                      <td>{new Date(act.createdAt).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pagination">
              <button className="btn btn-secondary" disabled={actPage <= 0} onClick={() => loadAll(actPage - 1)}>
                Previous
              </button>
              <span className="muted small">Page {actPage + 1} of {Math.max(1, actTotalPages)}</span>
              <button className="btn btn-secondary" disabled={actPage + 1 >= actTotalPages} onClick={() => loadAll(actPage + 1)}>
                Next
              </button>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
