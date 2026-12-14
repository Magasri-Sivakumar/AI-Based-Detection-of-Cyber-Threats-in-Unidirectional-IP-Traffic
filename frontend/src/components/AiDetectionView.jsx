import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function AiDetectionView({ notify, onNavigate }) {
  const [model, setModel] = useState(null);
  const [batches, setBatches] = useState([]);
  const [batchId, setBatchId] = useState('');
  const [onlyUnclassified, setOnlyUnclassified] = useState(false);
  const [lastRun, setLastRun] = useState(null);
  const [training, setTraining] = useState(false);
  const [classifying, setClassifying] = useState(false);

  const loadData = async () => {
    try {
      const [mData, bData] = await Promise.all([
        apiRequest('/api/ml/model'),
        apiRequest('/api/traffic/batches'),
      ]);
      setModel(mData);
      setBatches(bData);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleTrain = async () => {
    setTraining(true);
    try {
      const data = await apiRequest('/api/ml/train', { method: 'POST' });
      setModel(data);
      notify(`Tribuo model trained (${data.version}) — Accuracy ${(data.accuracy * 100).toFixed(2)}%`, 'success');
    } catch (err) {
      notify(err.message, 'error');
    } finally {
      setTraining(false);
    }
  };

  const handleClassify = async () => {
    setClassifying(true);
    try {
      const res = await apiRequest('/api/ml/classify', {
        method: 'POST',
        body: JSON.stringify({
          batchId: batchId ? Number(batchId) : null,
          onlyUnclassified,
        }),
      });
      setLastRun(res);
      notify(
        `Analyzed ${res.processedCount} flows: ${res.maliciousCount} threats detected, ${res.alertsGenerated} alerts generated.`,
        'success'
      );
      await loadData();
    } catch (err) {
      notify(err.message, 'error');
    } finally {
      setClassifying(false);
    }
  };

  const categories = model?.categoryMetrics?.map((c) => c.category) || [];

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>AI-Based Threat Detection (Oracle Tribuo Java ML)</h2>
          <p className="muted">Train and evaluate the Tribuo classification model and execute threat detection on stored traffic</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={handleTrain} disabled={training}>
            {training ? 'Training Tribuo Model...' : 'Train / Retrain Tribuo Model'}
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('classification')}>
            View Classification Results &rarr;
          </button>
        </div>
      </div>

      {model && (
        <div className="kpi-grid">
          <div className="kpi-card">
            <span className="kpi-label">Model Accuracy</span>
            <strong className="kpi-value">{(model.accuracy * 100).toFixed(2)}%</strong>
            <span className="kpi-sub">{model.algorithm}</span>
          </div>
          <div className="kpi-card accent-green">
            <span className="kpi-label">Macro Precision</span>
            <strong className="kpi-value">{(model.macroPrecision * 100).toFixed(2)}%</strong>
            <span className="kpi-sub">Test samples: {model.testSamples}</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Macro Recall</span>
            <strong className="kpi-value">{(model.macroRecall * 100).toFixed(2)}%</strong>
            <span className="kpi-sub">Train samples: {model.trainingSamples}</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Macro F1 Score</span>
            <strong className="kpi-value">{(model.macroF1 * 100).toFixed(2)}%</strong>
            <span className="kpi-sub">Version: {model.version}</span>
          </div>
        </div>
      )}

      <section className="panel">
        <h3>Run AI Threat Detection on Traffic</h3>
        <div className="filter-bar">
          <select value={batchId} onChange={(e) => setBatchId(e.target.value)}>
            <option value="">All Stored Traffic Records</option>
            {batches.map((b) => (
              <option key={b.id} value={b.id}>Batch #{b.id} — {b.fileName} ({b.validRows} rows)</option>
            ))}
          </select>
          <label className="checkbox-inline">
            <input
              type="checkbox"
              checked={onlyUnclassified}
              onChange={(e) => setOnlyUnclassified(e.target.checked)}
            />
            Only unclassified flows
          </label>
          <button className="btn btn-primary" onClick={handleClassify} disabled={classifying}>
            {classifying ? 'Analyzing Flows...' : 'Run Tribuo Threat Detection'}
          </button>
        </div>

        {lastRun && (
          <div className="run-summary-grid">
            <div className="status-box success">
              <p><strong>Processed Flows:</strong> {lastRun.processedCount}</p>
              <p><strong>Normal (BENIGN):</strong> {lastRun.normalCount}</p>
              <p><strong>Malicious Threats:</strong> {lastRun.maliciousCount}</p>
              <p><strong>New Security Alerts:</strong> {lastRun.alertsGenerated}</p>
            </div>
            <div className="status-box">
              <strong>Category Distribution:</strong>
              <ul className="metric-list compact">
                {Object.entries(lastRun.categoryDistribution || {}).map(([k, v]) => (
                  <li key={k}><span>{k}</span><strong>{v}</strong></li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </section>

      {model && (
        <div className="two-col-grid">
          <section className="panel">
            <h3>Per-Category Evaluation Metrics</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Threat Category</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1 Score</th>
                  </tr>
                </thead>
                <tbody>
                  {(model.categoryMetrics || []).map((cm) => (
                    <tr key={cm.category}>
                      <td><span className="pill cat">{cm.category}</span></td>
                      <td>{(cm.precision * 100).toFixed(1)}%</td>
                      <td>{(cm.recall * 100).toFixed(1)}%</td>
                      <td><strong>{(cm.f1 * 100).toFixed(1)}%</strong></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <h3>Confusion Matrix (Evaluation Split)</h3>
            <div className="table-wrap">
              <table className="matrix-table">
                <thead>
                  <tr>
                    <th>Actual \ Pred</th>
                    {categories.map((c) => <th key={c}>{c.replace('_', ' ')}</th>)}
                  </tr>
                </thead>
                <tbody>
                  {categories.map((actual) => (
                    <tr key={actual}>
                      <td><strong>{actual}</strong></td>
                      {categories.map((pred) => {
                        const val = model.confusionMatrix?.[actual]?.[pred] ?? 0;
                        const isDiag = actual === pred;
                        return (
                          <td key={pred} className={isDiag ? 'diag-cell' : val > 0 ? 'err-cell' : ''}>
                            {val}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
