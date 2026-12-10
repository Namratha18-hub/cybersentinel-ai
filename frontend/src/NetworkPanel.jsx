import { useState } from 'react'
import { authFetch as fetch } from './api.js'

const DEV = import.meta.env.DEV
const API = DEV ? 'http://127.0.0.1:8000' : ''
const COLORS = { Low: '#22c55e', Medium: '#eab308', High: '#f97316', Critical: '#ef4444' }

export default function NetworkPanel({ onDone }) {
  const [res, setRes] = useState(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  async function call(path, body) {
    setBusy(true); setErr('')
    try {
      const r = await fetch(API + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      const data = await r.json()
      if (!r.ok) throw new Error(data.detail || 'Analysis failed')
      setRes(data)
      if (onDone) onDone()
    } catch (e) {
      setErr(e.message === 'Failed to fetch' ? 'Cannot reach the API. Is the server running?' : e.message)
      setRes(null)
    } finally {
      setBusy(false)
    }
  }

  function onFile(e) {
    const f = e.target.files[0]
    if (!f) return
    const rd = new FileReader()
    rd.onload = () => call('/scan/network', { csv: String(rd.result) })
    rd.readAsText(f.slice(0, 4 * 1024 * 1024))
    e.target.value = ''
  }

  return (
    <section className="card netpanel">
      <h2>Network traffic analysis</h2>
      <p className="muted">Analyze a batch of network flows. Use the demo samples or upload a CIC-IDS2017 style flow CSV.</p>
      <p className="note">The model recognises attack types it was trained on. In testing it caught a median of 64% of attack types it had never seen, so a Low result means no known attack pattern was found, not that the traffic is proven safe.</p>
      <div className="netbtns">
        <button disabled={busy} onClick={() => call('/scan/network/sample', { attack_share: 0.3, n: 200 })}>
          {busy ? 'Analyzing...' : 'Analyze mixed sample (30% attacks)'}
        </button>
        <button className="ghost" disabled={busy} onClick={() => call('/scan/network/sample', { attack_share: 0, n: 200 })}>
          Analyze normal traffic only
        </button>
        <label className="filebtn">Upload flow CSV
          <input type="file" accept=".csv" onChange={onFile} hidden />
        </label>
      </div>
      {err && <p className="error">{err}</p>}
      {res && (
        <div>
          <div className="netsummary">
            <span className="badge" style={{ background: COLORS[res.level] }}>{res.level}</span>
            <b>Risk score {res.risk_score}</b>
            <span className="muted">{res.n_flagged} of {res.n_flows} flows flagged ({Math.round(res.flagged_share * 100)}%)
              {res.skipped_rows > 0 ? ` / ${res.skipped_rows} unusable rows skipped` : ''}</span>
          </div>
          {Object.keys(res.by_type).length > 0 && (
            <div className="chips">
              {Object.entries(res.by_type).map(([t, c]) => <span key={t} className="chip">{t}: {c}</span>)}
            </div>
          )}
          <h3>What this means</h3>
          <ul>{res.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          {res.labels_in_file && (
            <p className="muted">Actual labels in this sample: {Object.entries(res.labels_in_file).map(([k, v]) => `${k} ${v}`).join(', ')}</p>
          )}
          {res.top_flows.length > 0 && (
            <div>
              <h3>Highest-risk flows</h3>
              <table>
                <thead><tr><th>Row</th><th>Type</th><th>Risk</th><th>Dest. port</th><th>Fwd packets</th></tr></thead>
                <tbody>
                  {res.top_flows.map((f) => (
                    <tr key={f.row}><td>{f.row}</td><td>{f.type}</td><td>{f.risk}</td><td>{f.dest_port}</td><td>{f.fwd_packets}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="note">{res.note}</p>
        </div>
      )}
    </section>
  )
}