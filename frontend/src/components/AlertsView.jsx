import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function AlertsView({ notify }) {
  const [alerts, setAlerts] = useState([]);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [category, setCategory] = useState('');
  const [page, setPage] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [totalElements, setTotalElements] = useState(0);
  const [editingAlert, setEditingAlert] = useState(null);
  const [editStatus, setEditStatus] = useState('OPEN');
  const [editNotes, setEditNotes] = useState('');

  const loadAlerts = async (targetPage = page) => {
    try {
      const params = new URLSearchParams({ page: String(targetPage), size: '12' });
      if (search.trim()) params.set('search', search.trim());
      if (severity) params.set('severity', severity);
      if (status) params.set('status', status);
      if (category) params.set('category', category);
      const data = await apiRequest(`/api/alerts?${params.toString()}`);
      setAlerts(data.content || []);
      setTotalPages(data.totalPages || 0);
      setTotalElements(data.totalElements || 0);
      setPage(data.number || 0);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadAlerts(0);
  }, [severity, status, category]);

  const openEditor = (alert) => {
    setEditingAlert(alert);
    setEditStatus(alert.status);
    setEditNotes(alert.resolutionNotes || '');
  };

  const handleSaveStatus = async (e) => {
    e.preventDefault();
    if (!editingAlert) return;
    try {
      await apiRequest(`/api/alerts/${editingAlert.id}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status: editStatus, resolutionNotes: editNotes }),
      });
      notify(`Alert #${editingAlert.id} updated to ${editStatus}.`, 'success');
      setEditingAlert(null);
      await loadAlerts(page);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>Security Alert Management</h2>
          <p className="muted">Investigate threats detected in unidirectional IP traffic, filter by severity/status, and update resolution</p>
        </div>
      </div>

      <section className="panel">
        <div className="filter-bar">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, title, category..."
          />
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="INVESTIGATING">INVESTIGATING</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">All Threat Categories</option>
            <option value="PORT_SCAN">PORT_SCAN</option>
            <option value="DOS_FLOOD">DOS_FLOOD</option>
            <option value="BRUTE_FORCE">BRUTE_FORCE</option>
            <option value="DATA_EXFILTRATION">DATA_EXFILTRATION</option>
            <option value="BOTNET_BEACON">BOTNET_BEACON</option>
          </select>
          <button className="btn btn-secondary" onClick={() => loadAlerts(0)}>Search</button>
        </div>
      </section>

      {editingAlert && (
        <section className="panel highlight-panel">
          <h3>Update Alert #{editingAlert.id} — {editingAlert.title}</h3>
          <p className="muted small">{editingAlert.description}</p>
          <form onSubmit={handleSaveStatus} className="form-grid">
            <div className="field">
              <label>Alert Status</label>
              <select value={editStatus} onChange={(e) => setEditStatus(e.target.value)}>
                <option value="OPEN">OPEN</option>
                <option value="INVESTIGATING">INVESTIGATING</option>
                <option value="RESOLVED">RESOLVED</option>
                <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
              </select>
            </div>
            <div className="field span-2">
              <label>Resolution Notes</label>
              <input
                value={editNotes}
                onChange={(e) => setEditNotes(e.target.value)}
                placeholder="Document containment or triage findings..."
              />
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary">Save Status</button>
              <button type="button" className="btn btn-secondary" onClick={() => setEditingAlert(null)}>Cancel</button>
            </div>
          </form>
        </section>
      )}

      <section className="panel">
        <h3>Alert History ({totalElements})</h3>
        {alerts.length === 0 ? (
          <p className="muted">No security alerts match the selected filters.</p>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Alert</th>
                    <th>Category</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Flow</th>
                    <th>Confidence</th>
                    <th>Assigned</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((a) => (
                    <tr key={a.id}>
                      <td>#{a.id}</td>
                      <td>
                        <div><strong>{a.title}</strong></div>
                        {a.resolutionNotes && <div className="muted small">Note: {a.resolutionNotes}</div>}
                      </td>
                      <td><span className="pill cat">{a.threatCategory}</span></td>
                      <td><span className={`pill sev-${a.severity.toLowerCase()}`}>{a.severity}</span></td>
                      <td><span className={`pill status-${a.status.toLowerCase()}`}>{a.status}</span></td>
                      <td className="mono">{a.sourceIp} &rarr; {a.destinationIp}:{a.destinationPort ?? '-'}</td>
                      <td>{(a.confidenceScore * 100).toFixed(1)}%</td>
                      <td>{a.assignedTo || '-'}</td>
                      <td>
                        <button className="btn btn-secondary btn-sm" onClick={() => openEditor(a)}>
                          Update
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pagination">
              <button className="btn btn-secondary" disabled={page <= 0} onClick={() => loadAlerts(page - 1)}>
                Previous
              </button>
              <span className="muted small">Page {page + 1} of {Math.max(1, totalPages)}</span>
              <button className="btn btn-secondary" disabled={page + 1 >= totalPages} onClick={() => loadAlerts(page + 1)}>
                Next
              </button>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
