import { useEffect, useState } from 'react'
import { authFetch as fetch } from './api.js'

const DEV = import.meta.env.DEV
const API = DEV ? 'http://127.0.0.1:8000' : ''
const COLORS = { Low: '#22c55e', Medium: '#eab308', High: '#f97316', Critical: '#ef4444' }
// the API sends UTC times; SQLite drops the timezone, so add it back
const toDate = (t) => new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(t) ? t : t + 'Z')

export default function HistoryPanel({ refreshKey }) {
  const [open, setOpen] = useState(false)
  const [rows, setRows] = useState([])
  const [level, setLevel] = useState('')
  const [kind, setKind] = useState('')
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!open) return
    const q = new URLSearchParams({ limit: '100' })
    if (level) q.set('level', level)
    fetch(`${API}/scans?${q.toString()}`)
      .then((r) => r.json())
      .then((d) => { setRows(Array.isArray(d) ? d : []); setErr('') })
      .catch(() => setErr('Cannot load history. Is the API running?'))
  }, [open, level, refreshKey])

  const shown = kind ? rows.filter((r) => r.kind === kind) : rows
  const source = (r) => (r.kind === 'url' ? r.host : (r.input || '').slice(0, 60))

  return (
    <section className="card histpanel">
      <div className="histbar">
        <h2 style={{ margin: 0, flex: 1 }}>Scan history</h2>
        <button className="ghost small" type="button" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show'}</button>
      </div>
      {open && (
        <div>
          <div className="histbar">
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">All types</option>
              <option value="url">URL</option>
              <option value="email">Email</option>
              <option value="network">Network</option>
            </select>
            <select value={level} onChange={(e) => setLevel(e.target.value)}>
              <option value="">All levels</option>
              <option>Low</option>
              <option>Medium</option>
              <option>High</option>
              <option>Critical</option>
            </select>
            <span className="muted">{shown.length} shown (latest 100)</span>
          </div>
          {err && <p className="error">{err}</p>}
          {shown.length === 0 && !err && <p className="muted">No scans match yet.</p>}
          {shown.length > 0 && (
            <div className="histwrap">
              <table>
                <thead>
                  <tr><th>Time</th><th>Type</th><th>Source</th><th>Level</th><th>Score</th><th>Threat</th></tr>
                </thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.id}>
                      <td>{toDate(r.created_at).toLocaleString()}</td>
                      <td>{r.kind}</td>
                      <td className="host">{source(r)}</td>
                      <td><span className="badge" style={{ background: COLORS[r.level] }}>{r.level}</span></td>
                      <td>{r.risk_score}</td>
                      <td>{r.threat_type || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  )
}