import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function PreprocessingView({ notify, onNavigate }) {
  const [batches, setBatches] = useState([]);
  const [batchId, setBatchId] = useState('');
  const [runs, setRuns] = useState([]);
  const [sampleRecords, setSampleRecords] = useState([]);
  const [running, setRunning] = useState(false);

  const loadData = async () => {
    try {
      const [bData, rData, recData] = await Promise.all([
        apiRequest('/api/traffic/batches'),
        apiRequest('/api/preprocessing/runs'),
        apiRequest('/api/traffic/records?page=0&size=8'),
      ]);
      setBatches(bData);
      setRuns(rData);
      setSampleRecords(recData.content || []);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRun = async () => {
    setRunning(true);
    try {
      const res = await apiRequest('/api/preprocessing/run', {
        method: 'POST',
        body: JSON.stringify({ batchId: batchId ? Number(batchId) : null }),
      });
      notify(res.summary, 'success');
      await loadData();
    } catch (err) {
      notify(err.message, 'error');
    } finally {
      setRunning(false);
    }
  };

  const latest = runs[0];

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>Traffic Data Preprocessing Pipeline</h2>
          <p className="muted">Missing value imputation, duplicate flow removal, Min-Max normalization, and unidirectional feature extraction</p>
        </div>
        <button className="btn btn-primary" onClick={() => onNavigate('detection')}>
          Proceed to AI Detection &rarr;
        </button>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <span className="kpi-label">1. Missing Value Imputation</span>
          <strong className="kpi-value">{latest ? latest.missingValuesImputed : 0}</strong>
          <span className="kpi-sub">Median &amp; protocol defaults (latest run)</span>
        </div>
        <div className="kpi-card accent-amber">
          <span className="kpi-label">2. Duplicate Flows Removed</span>
          <strong className="kpi-value">{latest ? latest.duplicatesRemoved : 0}</strong>
          <span className="kpi-sub">Canonical 8-tuple deduplication</span>
        </div>
        <div className="kpi-card accent-green">
          <span className="kpi-label">3. Normalized Records</span>
          <strong className="kpi-value">{latest ? latest.normalizedRecords : 0}</strong>
          <span className="kpi-sub">Scaled to [0.0, 1.0] range</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">4. Features Extracted</span>
          <strong className="kpi-value">{latest ? latest.featuresExtracted : 0}</strong>
          <span className="kpi-sub">Rate, size, duration, SYN ratio, port risk</span>
        </div>
      </div>

      <section className="panel">
        <h3>Execute Preprocessing Pipeline</h3>
        <div className="filter-bar">
          <select value={batchId} onChange={(e) => setBatchId(e.target.value)}>
            <option value="">All Stored Traffic Records</option>
            {batches.map((b) => (
              <option key={b.id} value={b.id}>Batch #{b.id} — {b.fileName} ({b.validRows} rows)</option>
            ))}
          </select>
          <button className="btn btn-primary" onClick={handleRun} disabled={running}>
            {running ? 'Running Pipeline...' : 'Run Preprocessing'}
          </button>
        </div>
      </section>

      <section className="panel">
        <h3>Normalized &amp; Extracted Feature Preview</h3>
        {sampleRecords.length === 0 ? (
          <p className="muted">No traffic records available.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Flow</th>
                  <th>Imputed Fields</th>
                  <th>Pkts/s</th>
                  <th>Bytes/Pkt</th>
                  <th>Entropy</th>
                  <th>Norm Rate</th>
                  <th>Norm Byte</th>
                  <th>Norm SYN</th>
                  <th>Port Risk</th>
                </tr>
              </thead>
              <tbody>
                {sampleRecords.map((r) => (
                  <tr key={r.id}>
                    <td>#{r.id}</td>
                    <td className="mono">{r.sourceIp} &rarr; {r.destinationIp}:{r.destinationPort ?? '-'}</td>
                    <td>{r.imputedFieldsCount}</td>
                    <td>{r.packetsPerSecond ?? '-'}</td>
                    <td>{r.bytesPerPacket ?? '-'}</td>
                    <td>{r.flowEntropy ?? '-'}</td>
                    <td>{r.normPacketRate ?? '-'}</td>
                    <td>{r.normByteRate ?? '-'}</td>
                    <td>{r.normSynRatio ?? '-'}</td>
                    <td>{r.normPortRisk ?? '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <h3>Preprocessing Execution History</h3>
        {runs.length === 0 ? (
          <p className="muted">No preprocessing runs executed yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Run ID</th>
                  <th>Input</th>
                  <th>Imputed</th>
                  <th>Duplicates Removed</th>
                  <th>Normalized</th>
                  <th>Executed By</th>
                  <th>Executed At</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => (
                  <tr key={run.id}>
                    <td>#{run.id}</td>
                    <td>{run.inputRecords}</td>
                    <td>{run.missingValuesImputed}</td>
                    <td>{run.duplicatesRemoved}</td>
                    <td>{run.normalizedRecords}</td>
                    <td>{run.executedBy}</td>
                    <td>{new Date(run.executedAt).toLocaleString()}</td>
                    <td>{run.summary}</td>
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
