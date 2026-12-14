import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function ClassificationView({ notify }) {
  const [categories, setCategories] = useState([]);
  const [records, setRecords] = useState([]);
  const [filterCat, setFilterCat] = useState('');
  const [filterMalicious, setFilterMalicious] = useState('');
  const [page, setPage] = useState(0);
  const [totalPages, setTotalPages] = useState(0);

  const [flow, setFlow] = useState({
    sourceIp: '203.0.113.45',
    destinationIp: '10.0.1.15',
    sourcePort: 41022,
    destinationPort: 22,
    protocol: 'TCP',
    packetCount: 120,
    byteCount: 7680,
    durationMs: 15,
    synFlagCount: 118,
    ackFlagCount: 0,
    rstFlagCount: 2,
    finFlagCount: 0,
  });
  const [prediction, setPrediction] = useState(null);
  const [predicting, setPredicting] = useState(false);

  const loadCategories = async () => {
    try {
      const data = await apiRequest('/api/ml/categories');
      setCategories(data);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  const loadClassifiedRecords = async (targetPage = page) => {
    try {
      const params = new URLSearchParams({ page: String(targetPage), size: '10' });
      if (filterCat) params.set('category', filterCat);
      if (filterMalicious !== '') params.set('malicious', filterMalicious);
      const data = await apiRequest(`/api/traffic/records?${params.toString()}`);
      setRecords(data.content || []);
      setTotalPages(data.totalPages || 0);
      setPage(data.number || 0);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadCategories();
  }, []);

  useEffect(() => {
    loadClassifiedRecords(0);
  }, [filterCat, filterMalicious]);

  const handlePredict = async (e) => {
    e.preventDefault();
    setPredicting(true);
    try {
      const res = await apiRequest('/api/ml/predict-single', {
        method: 'POST',
        body: JSON.stringify({
          ...flow,
          sourcePort: Number(flow.sourcePort),
          destinationPort: Number(flow.destinationPort),
          packetCount: Number(flow.packetCount),
          byteCount: Number(flow.byteCount),
          durationMs: Number(flow.durationMs),
          synFlagCount: Number(flow.synFlagCount),
          ackFlagCount: Number(flow.ackFlagCount),
          rstFlagCount: Number(flow.rstFlagCount),
          finFlagCount: Number(flow.finFlagCount),
        }),
      });
      setPrediction(res);
    } catch (err) {
      notify(err.message, 'error');
    } finally {
      setPredicting(false);
    }
  };

  const applyPreset = (preset) => {
    if (preset === 'benign') {
      setFlow({
        sourceIp: '192.168.10.24', destinationIp: '10.0.1.15', sourcePort: 51234, destinationPort: 443,
        protocol: 'TCP', packetCount: 45, byteCount: 38000, durationMs: 850,
        synFlagCount: 1, ackFlagCount: 42, rstFlagCount: 0, finFlagCount: 1,
      });
    } else if (preset === 'dos') {
      setFlow({
        sourceIp: '198.51.100.77', destinationIp: '10.0.1.10', sourcePort: 38210, destinationPort: 80,
        protocol: 'TCP', packetCount: 18500, byteCount: 1480000, durationMs: 900,
        synFlagCount: 18200, ackFlagCount: 12, rstFlagCount: 0, finFlagCount: 0,
      });
    } else if (preset === 'exfil') {
      setFlow({
        sourceIp: '10.0.3.44', destinationIp: '198.18.0.99', sourcePort: 59200, destinationPort: 443,
        protocol: 'TCP', packetCount: 3800, byteCount: 5400000, durationMs: 12500,
        synFlagCount: 2, ackFlagCount: 3790, rstFlagCount: 0, finFlagCount: 1,
      });
    }
  };

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>Threat Classification &amp; Confidence Analysis</h2>
          <p className="muted">Inspect supported threat categories, real-time flow predictions, and confidence scores</p>
        </div>
      </div>

      <section className="panel">
        <h3>Supported Unidirectional IP Threat Categories</h3>
        <div className="category-grid">
          {categories.map((c) => (
            <div key={c.category} className={`cat-card ${c.malicious ? 'malicious' : 'benign'}`}>
              <div className="cat-head">
                <strong>{c.category}</strong>
                <span className={`pill ${c.malicious ? 'sev-high' : 'ok'}`}>
                  {c.malicious ? 'MALICIOUS' : 'NORMAL'}
                </span>
              </div>
              <p className="small">{c.description}</p>
              <p className="muted small">{c.signatureHint}</p>
            </div>
          ))}
        </div>
      </section>

      <div className="two-col-grid">
        <section className="panel">
          <div className="panel-head">
            <h3>Real-Time Single Flow Classifier</h3>
            <div className="header-actions">
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => applyPreset('benign')}>Benign Preset</button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => applyPreset('dos')}>DoS Preset</button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => applyPreset('exfil')}>Exfil Preset</button>
            </div>
          </div>
          <form onSubmit={handlePredict} className="form-grid">
            <div className="field">
              <label>Source IP</label>
              <input value={flow.sourceIp} onChange={(e) => setFlow({ ...flow, sourceIp: e.target.value })} />
            </div>
            <div className="field">
              <label>Destination IP</label>
              <input value={flow.destinationIp} onChange={(e) => setFlow({ ...flow, destinationIp: e.target.value })} />
            </div>
            <div className="field">
              <label>Dst Port</label>
              <input type="number" value={flow.destinationPort} onChange={(e) => setFlow({ ...flow, destinationPort: e.target.value })} />
            </div>
            <div className="field">
              <label>Protocol</label>
              <select value={flow.protocol} onChange={(e) => setFlow({ ...flow, protocol: e.target.value })}>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
              </select>
            </div>
            <div className="field">
              <label>Packets</label>
              <input type="number" min="1" value={flow.packetCount} onChange={(e) => setFlow({ ...flow, packetCount: e.target.value })} required />
            </div>
            <div className="field">
              <label>Bytes</label>
              <input type="number" min="1" value={flow.byteCount} onChange={(e) => setFlow({ ...flow, byteCount: e.target.value })} required />
            </div>
            <div className="field">
              <label>Duration (ms)</label>
              <input type="number" min="1" value={flow.durationMs} onChange={(e) => setFlow({ ...flow, durationMs: e.target.value })} required />
            </div>
            <div className="field">
              <label>SYN Count</label>
              <input type="number" min="0" value={flow.synFlagCount} onChange={(e) => setFlow({ ...flow, synFlagCount: e.target.value })} />
            </div>
            <div className="field">
              <label>ACK Count</label>
              <input type="number" min="0" value={flow.ackFlagCount} onChange={(e) => setFlow({ ...flow, ackFlagCount: e.target.value })} />
            </div>
            <div className="field">
              <label>RST Count</label>
              <input type="number" min="0" value={flow.rstFlagCount} onChange={(e) => setFlow({ ...flow, rstFlagCount: e.target.value })} />
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={predicting}>
                {predicting ? 'Classifying...' : 'Classify Unidirectional Flow'}
              </button>
            </div>
          </form>
        </section>

        <section className="panel">
          <h3>Prediction &amp; Probability Distribution</h3>
          {!prediction ? (
            <p className="muted">Submit a unidirectional IP flow to view Tribuo prediction and confidence probabilities.</p>
          ) : (
            <div className="prediction-result">
              <div className={`status-box ${prediction.malicious ? 'error' : 'success'}`}>
                <p><strong>Predicted Class:</strong> {prediction.predictedCategory}</p>
                <p><strong>Classification:</strong> {prediction.malicious ? 'MALICIOUS THREAT' : 'NORMAL TRAFFIC'}</p>
                <p><strong>Confidence Score:</strong> {(prediction.confidenceScore * 100).toFixed(2)}%</p>
                {prediction.malicious && (
                  <p><strong>Assessed Severity:</strong> {prediction.severityIfMalicious}</p>
                )}
              </div>
              <div className="bar-chart">
                {Object.entries(prediction.categoryProbabilities || {}).map(([cat, prob]) => (
                  <div key={cat} className="bar-row">
                    <div className="bar-meta">
                      <span>{cat}</span>
                      <strong>{(prob * 100).toFixed(1)}%</strong>
                    </div>
                    <div className="bar-track">
                      <div
                        className="bar-fill"
                        style={{
                          width: `${Math.round(prob * 100)}%`,
                          backgroundColor: cat === 'BENIGN' ? '#22c55e' : '#38bdf8',
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h3>Classified Traffic Predictions</h3>
          <div className="filter-bar">
            <select value={filterMalicious} onChange={(e) => setFilterMalicious(e.target.value)}>
              <option value="">All Traffic</option>
              <option value="false">Normal Only</option>
              <option value="true">Malicious Only</option>
            </select>
            <select value={filterCat} onChange={(e) => setFilterCat(e.target.value)}>
              <option value="">All Categories</option>
              {categories.map((c) => (
                <option key={c.category} value={c.category}>{c.category}</option>
              ))}
            </select>
          </div>
        </div>

        {records.length === 0 ? (
          <p className="muted">No records match the current filter.</p>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Flow</th>
                    <th>Protocol</th>
                    <th>Packets / Bytes</th>
                    <th>Predicted Category</th>
                    <th>Status</th>
                    <th>Confidence</th>
                    <th>Model</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((r) => (
                    <tr key={r.id}>
                      <td>#{r.id}</td>
                      <td className="mono">{r.sourceIp} &rarr; {r.destinationIp}:{r.destinationPort ?? '-'}</td>
                      <td>{r.protocol}</td>
                      <td>{r.packetCount} / {r.byteCount}</td>
                      <td>
                        {r.predictedLabel ? (
                          <span className="pill cat">{r.predictedLabel}</span>
                        ) : (
                          <span className="muted small">Unclassified</span>
                        )}
                      </td>
                      <td>
                        {r.isMalicious === null || r.isMalicious === undefined ? (
                          <span className="muted small">-</span>
                        ) : r.isMalicious ? (
                          <span className="pill sev-critical">MALICIOUS</span>
                        ) : (
                          <span className="pill ok">NORMAL</span>
                        )}
                      </td>
                      <td>{r.confidenceScore != null ? `${(r.confidenceScore * 100).toFixed(1)}%` : '-'}</td>
                      <td className="small muted">{r.modelVersion || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pagination">
              <button className="btn btn-secondary" disabled={page <= 0} onClick={() => loadClassifiedRecords(page - 1)}>
                Previous
              </button>
              <span className="muted small">Page {page + 1} of {Math.max(1, totalPages)}</span>
              <button className="btn btn-secondary" disabled={page + 1 >= totalPages} onClick={() => loadClassifiedRecords(page + 1)}>
                Next
              </button>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
