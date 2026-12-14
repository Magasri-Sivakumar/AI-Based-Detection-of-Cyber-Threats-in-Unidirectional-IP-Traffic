import { useEffect, useState } from 'react';
import { apiRequest, downloadFile } from '../api/client';

export default function TrafficCollectionView({ notify, onNavigate }) {
  const [batches, setBatches] = useState([]);
  const [records, setRecords] = useState([]);
  const [page, setPage] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [totalElements, setTotalElements] = useState(0);
  const [selectedBatchId, setSelectedBatchId] = useState('');
  const [search, setSearch] = useState('');
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [showManual, setShowManual] = useState(false);
  const [manual, setManual] = useState({
    sourceIp: '192.168.10.50',
    destinationIp: '10.0.1.15',
    sourcePort: 54321,
    destinationPort: 22,
    protocol: 'TCP',
    packetCount: 350,
    byteCount: 32000,
    durationMs: 1400,
    synFlagCount: 160,
    ackFlagCount: 95,
    rstFlagCount: 40,
    finFlagCount: 0,
  });

  const loadBatches = async () => {
    try {
      const data = await apiRequest('/api/traffic/batches');
      setBatches(data);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  const loadRecords = async (targetPage = page) => {
    try {
      const params = new URLSearchParams({ page: String(targetPage), size: '12' });
      if (selectedBatchId) params.set('batchId', selectedBatchId);
      if (search.trim()) params.set('search', search.trim());
      const data = await apiRequest(`/api/traffic/records?${params.toString()}`);
      setRecords(data.content || []);
      setTotalPages(data.totalPages || 0);
      setTotalElements(data.totalElements || 0);
      setPage(data.number || 0);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  useEffect(() => {
    loadBatches();
  }, []);

  useEffect(() => {
    loadRecords(0);
  }, [selectedBatchId]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) {
      notify('Please select a CSV dataset file first.', 'error');
      return;
    }
    if (!file.name.toLowerCase().endsWith('.csv')) {
      notify('Invalid file type. Only .csv files are accepted.', 'error');
      return;
    }

    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const batch = await apiRequest('/api/traffic/upload', {
        method: 'POST',
        body: formData,
      });
      notify(
        `Uploaded ${batch.fileName}: ${batch.validRows} valid flows saved (${batch.rejectedRows} rejected).`,
        'success'
      );
      setFile(null);
      await loadBatches();
      await loadRecords(0);
    } catch (err) {
      notify(err.message, 'error');
    } finally {
      setUploading(false);
    }
  };

  const handleManualSubmit = async (e) => {
    e.preventDefault();
    try {
      await apiRequest('/api/traffic/records', {
        method: 'POST',
        body: JSON.stringify({
          ...manual,
          sourcePort: Number(manual.sourcePort),
          destinationPort: Number(manual.destinationPort),
          packetCount: Number(manual.packetCount),
          byteCount: Number(manual.byteCount),
          durationMs: Number(manual.durationMs),
          synFlagCount: Number(manual.synFlagCount),
          ackFlagCount: Number(manual.ackFlagCount),
          rstFlagCount: Number(manual.rstFlagCount),
          finFlagCount: Number(manual.finFlagCount),
        }),
      });
      notify('Unidirectional IP flow added to MySQL.', 'success');
      setShowManual(false);
      await loadRecords(0);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h2>Unidirectional IP Traffic Collection</h2>
          <p className="muted">Upload CSV flow captures, validate records, store in MySQL, and inspect upload history</p>
        </div>
        <div className="header-actions">
          <button
            className="btn btn-secondary"
            onClick={() => downloadFile('/api/traffic/sample-csv', 'sample_unidirectional_ip_traffic.csv')}
          >
            Download Sample CSV
          </button>
          <button className="btn btn-secondary" onClick={() => setShowManual((v) => !v)}>
            {showManual ? 'Close Manual Entry' : '+ Add Single Flow'}
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('preprocessing')}>
            Go to Preprocessing &rarr;
          </button>
        </div>
      </div>

      <section className="panel">
        <h3>Upload Unidirectional IP Traffic CSV</h3>
        <form onSubmit={handleUpload} className="upload-row">
          <input
            type="file"
            accept=".csv,text/csv"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
          />
          <button type="submit" className="btn btn-primary" disabled={uploading}>
            {uploading ? 'Validating & Importing...' : 'Upload CSV Dataset'}
          </button>
        </form>
        <p className="muted small">
          Required columns: <code>source_ip</code>, <code>destination_ip</code>. Supported columns: <code>source_port</code>, <code>destination_port</code>, <code>protocol</code>, <code>packet_count</code>, <code>byte_count</code>, <code>duration_ms</code>, <code>syn_count</code>, <code>ack_count</code>, <code>rst_count</code>, <code>fin_count</code>, <code>flow_entropy</code>, <code>label</code>.
        </p>
      </section>

      {showManual && (
        <section className="panel">
          <h3>Add Single Unidirectional IP Flow</h3>
          <form onSubmit={handleManualSubmit} className="form-grid">
            <div className="field">
              <label>Source IP</label>
              <input value={manual.sourceIp} onChange={(e) => setManual({ ...manual, sourceIp: e.target.value })} required />
            </div>
            <div className="field">
              <label>Destination IP</label>
              <input value={manual.destinationIp} onChange={(e) => setManual({ ...manual, destinationIp: e.target.value })} required />
            </div>
            <div className="field">
              <label>Source Port</label>
              <input type="number" value={manual.sourcePort} onChange={(e) => setManual({ ...manual, sourcePort: e.target.value })} />
            </div>
            <div className="field">
              <label>Destination Port</label>
              <input type="number" value={manual.destinationPort} onChange={(e) => setManual({ ...manual, destinationPort: e.target.value })} />
            </div>
            <div className="field">
              <label>Protocol</label>
              <select value={manual.protocol} onChange={(e) => setManual({ ...manual, protocol: e.target.value })}>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
                <option value="OTHER">OTHER</option>
              </select>
            </div>
            <div className="field">
              <label>Packet Count</label>
              <input type="number" min="1" value={manual.packetCount} onChange={(e) => setManual({ ...manual, packetCount: e.target.value })} required />
            </div>
            <div className="field">
              <label>Byte Count</label>
              <input type="number" min="1" value={manual.byteCount} onChange={(e) => setManual({ ...manual, byteCount: e.target.value })} required />
            </div>
            <div className="field">
              <label>Duration (ms)</label>
              <input type="number" min="1" value={manual.durationMs} onChange={(e) => setManual({ ...manual, durationMs: e.target.value })} required />
            </div>
            <div className="field">
              <label>SYN Count</label>
              <input type="number" min="0" value={manual.synFlagCount} onChange={(e) => setManual({ ...manual, synFlagCount: e.target.value })} />
            </div>
            <div className="field">
              <label>ACK Count</label>
              <input type="number" min="0" value={manual.ackFlagCount} onChange={(e) => setManual({ ...manual, ackFlagCount: e.target.value })} />
            </div>
            <div className="field">
              <label>RST Count</label>
              <input type="number" min="0" value={manual.rstFlagCount} onChange={(e) => setManual({ ...manual, rstFlagCount: e.target.value })} />
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary">Save Flow Record</button>
            </div>
          </form>
        </section>
      )}

      <section className="panel">
        <h3>Upload History ({batches.length})</h3>
        {batches.length === 0 ? (
          <p className="muted">No CSV batches uploaded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Batch</th>
                  <th>File Name</th>
                  <th>Valid / Total</th>
                  <th>Rejected</th>
                  <th>Status</th>
                  <th>Uploaded By</th>
                  <th>Uploaded At</th>
                </tr>
              </thead>
              <tbody>
                {batches.map((b) => (
                  <tr key={b.id}>
                    <td>#{b.id}</td>
                    <td>{b.fileName}</td>
                    <td>{b.validRows} / {b.totalRows}</td>
                    <td>{b.rejectedRows}</td>
                    <td><span className="pill cat">{b.status}</span></td>
                    <td>{b.uploadedBy}</td>
                    <td>{new Date(b.uploadedAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h3>Stored Traffic Records ({totalElements})</h3>
          <div className="filter-bar">
            <select value={selectedBatchId} onChange={(e) => setSelectedBatchId(e.target.value)}>
              <option value="">All Batches</option>
              {batches.map((b) => (
                <option key={b.id} value={b.id}>Batch #{b.id} ({b.fileName})</option>
              ))}
            </select>
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search IP, protocol, label..."
            />
            <button className="btn btn-secondary" onClick={() => loadRecords(0)}>Filter</button>
          </div>
        </div>

        {records.length === 0 ? (
          <p className="muted">No traffic records found.</p>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Ports</th>
                    <th>Proto</th>
                    <th>Packets</th>
                    <th>Bytes</th>
                    <th>Duration (ms)</th>
                    <th>Preprocessed</th>
                    <th>Classification</th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((r) => (
                    <tr key={r.id}>
                      <td>#{r.id}</td>
                      <td className="mono">{r.sourceIp}</td>
                      <td className="mono">{r.destinationIp}</td>
                      <td className="mono">{r.sourcePort ?? '-'} &rarr; {r.destinationPort ?? '-'}</td>
                      <td>{r.protocol || '-'}</td>
                      <td>{r.packetCount ?? '-'}</td>
                      <td>{r.byteCount ?? '-'}</td>
                      <td>{r.durationMs ?? '-'}</td>
                      <td>{r.preprocessed ? <span className="pill ok">YES</span> : <span className="pill muted-pill">NO</span>}</td>
                      <td>
                        {r.predictedLabel ? (
                          <span className={`pill ${r.isMalicious ? 'sev-critical' : 'ok'}`}>
                            {r.predictedLabel}
                          </span>
                        ) : (
                          <span className="muted small">Pending</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="pagination">
              <button className="btn btn-secondary" disabled={page <= 0} onClick={() => loadRecords(page - 1)}>
                Previous
              </button>
              <span className="muted small">Page {page + 1} of {Math.max(1, totalPages)}</span>
              <button className="btn btn-secondary" disabled={page + 1 >= totalPages} onClick={() => loadRecords(page + 1)}>
                Next
              </button>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
