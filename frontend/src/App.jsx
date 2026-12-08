import { useEffect, useState, useCallback } from 'react'
import NetworkPanel from './NetworkPanel.jsx'
import HistoryPanel from './HistoryPanel.jsx'
import Login from './Login.jsx'
import { authFetch as fetch, getToken, clearToken } from './api.js'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, LineChart, Line, CartesianGrid } from 'recharts'

const DEV = import.meta.env.DEV
const API = DEV ? 'http://127.0.0.1:8000' : ''
const WS_URL = (location.protocol === 'https:' ? 'wss://' : 'ws://') + (DEV ? '127.0.0.1:8000' : location.host) + '/ws/alerts'
const COLORS = { Low: '#22c55e', Medium: '#eab308', High: '#f97316', Critical: '#ef4444' }
const LEVELS = ['Low', 'Medium', 'High', 'Critical']
const EXAMPLES = {
  phishing: { subject: 'Urgent: verify your account', body: 'Dear customer, your account has been suspended. Click here to verify your password within 24 hours: http://paypal-secure-login.verify-account.example.top/login.php' },
  normal: { subject: 'Meeting moved', body: "Hi team, tomorrow's project meeting is moved to 3pm. Please bring the updated agenda. Thanks, Priya" },
}

// the API sends UTC times; SQLite drops the timezone, so add it back
const toDate = (t) => new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(t) ? t : t + 'Z')

function Gauge({ score, level }) {
  const arc = Math.PI * 80
  const pct = Math.max(0, Math.min(100, score)) / 100
  const color = COLORS[level] || '#94a3b8'
  return (
    <svg viewBox="0 0 200 125" className="gauge">
      <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke="#1e293b" strokeWidth="16" strokeLinecap="round" />
      <path d="M 20 100 A 80 80 0 0 1 180 100" fill="none" stroke={color} strokeWidth="16"
            strokeLinecap="round" strokeDasharray={`${arc * pct} ${arc}`} />
      <text x="100" y="92" textAnchor="middle" className="gauge-score">{score}</text>
      <text x="100" y="118" textAnchor="middle" className="gauge-level" fill={color}>{level}</text>
    </svg>
  )
}

function Dashboard({ user, onLogout }) {
  const [mode, setMode] = useState('url')
  const [url, setUrl] = useState('')
  const [subject, setSubject] = useState('')
  const [body, setBody] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [sent, setSent] = useState(false)
  const [stats, setStats] = useState(null)
  const [threats, setThreats] = useState([])
  const [online, setOnline] = useState(true)

  const refresh = useCallback(async () => {
    try {
      const [s, t] = await Promise.all([
        fetch(`${API}/stats`).then((r) => r.json()),
        fetch(`${API}/threats?limit=10`).then((r) => r.json()),
      ])
      setStats(s); setThreats(t); setOnline(true)
    } catch {
      setOnline(false)
    }
  }, [])

  useEffect(() => {
    refresh()
    const id = setInterval(refresh, 5000)
    return () => clearInterval(id)
  }, [refresh])

  const [liveAlert, setLiveAlert] = useState(null)
  const [liveOn, setLiveOn] = useState(false)

  useEffect(() => {
    let ws = null
    let timer = null
    let stopped = false
    const connect = () => {
      ws = new WebSocket(WS_URL + '?token=' + encodeURIComponent(getToken() || ''))
      ws.onopen = () => setLiveOn(true)
      ws.onmessage = (e) => {
        try { setLiveAlert(JSON.parse(e.data)) } catch (err) { /* ignore bad message */ }
        refresh()
      }
      ws.onclose = () => {
        setLiveOn(false)
        if (!stopped) timer = setTimeout(connect, 3000)
      }
    }
    connect()
    return () => { stopped = true; clearTimeout(timer); if (ws) ws.close() }
  }, [refresh])

  function switchMode(m) {
    setMode(m); setResult(null); setError(''); setSent(false)
  }

  async function scan(e) {
    e.preventDefault()
    if (mode === 'url' ? !url.trim() : !body.trim()) return
    setLoading(true); setError(''); setSent(false)
    try {
      const res = await fetch(`${API}${mode === 'url' ? '/scan/url' : '/scan/email'}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(mode === 'url' ? { url } : { subject, body }),
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.detail || 'Scan failed')
      setResult(data); refresh()
    } catch (err) {
      setError(err.message === 'Failed to fetch' ? 'Cannot reach the API. Is the server running?' : err.message)
      setResult(null)
    } finally {
      setLoading(false)
    }
  }

  async function reportFalsePositive() {
    if (!result || !result.scan_id) return
    await fetch(`${API}/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scan_id: result.scan_id, is_false_positive: true }),
    })
    setSent(true); refresh()
  }

  const byLevel = LEVELS.map((l) => ({ name: l, count: (stats && stats.by_level && stats.by_level[l]) || 0 }))
  const hourly = ((stats && stats.hourly_scans) || []).map((h) => ({ hour: h.hour.slice(11, 16), count: h.count }))
  const types = Object.entries((stats && stats.by_threat_type) || {})
  const flagged = ((stats && stats.by_level && stats.by_level.High) || 0) + ((stats && stats.by_level && stats.by_level.Critical) || 0)

  return (
    <div className="app">
      <header>
        <h1>CyberSentinel AI</h1>
        <span className={online ? 'dot on' : 'dot off'} />
        <span className="muted">{online ? 'API connected' : 'API offline'}</span>
        <span className="muted">{liveOn ? ' / live alerts on' : ' / live alerts off'}</span>
        <span className="muted"> / {user.email}{user.is_demo ? ' (demo)' : ''}</span>
        <button type="button" className="ghost small" onClick={onLogout}>Log out</button>
      </header>
      {liveAlert && (
        <div className="alertbar" style={{ borderColor: COLORS[liveAlert.level] }}>
          <b style={{ color: COLORS[liveAlert.level] }}>New {liveAlert.level} alert</b>
          <span>{liveAlert.kind}: {liveAlert.kind === 'url' ? liveAlert.host : liveAlert.input} ({liveAlert.threat_type || 'unknown'}, score {liveAlert.risk_score})</span>
          <button type="button" className="ghost small" onClick={() => setLiveAlert(null)}>Dismiss</button>
        </div>
      )}

      <section className="cards">
        <div className="card stat"><div className="muted">Total scans</div><div className="big">{stats ? stats.total_scans : '-'}</div></div>
        <div className="card stat"><div className="muted">Last 24 hours</div><div className="big">{stats ? stats.scans_last_24h : '-'}</div></div>
        <div className="card stat"><div className="muted">Threats flagged</div><div className="big">{stats ? flagged : '-'}</div></div>
        <div className="card stat"><div className="muted">False positives reported</div><div className="big">{stats ? stats.false_positive_reports : '-'}</div></div>
      </section>

      <section className="grid">
        <div className="card">
          <h2>Scan</h2>
          <div className="tabs">
            <button type="button" className={mode === 'url' ? 'tab active' : 'tab'} onClick={() => switchMode('url')}>URL</button>
            <button type="button" className={mode === 'email' ? 'tab active' : 'tab'} onClick={() => switchMode('email')}>Email</button>
          </div>
          <form onSubmit={scan} className={mode === 'url' ? 'row' : 'stack'}>
            {mode === 'url' ? (
              <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="Paste a URL to check" />
            ) : (
              <>
                <input value={subject} onChange={(e) => setSubject(e.target.value)} placeholder="Email subject" />
                <textarea value={body} onChange={(e) => setBody(e.target.value)} placeholder="Paste the email text here" />
              </>
            )}
            <button disabled={loading}>{loading ? 'Scanning...' : 'Scan'}</button>
          </form>
          {mode === 'email' && (
            <div className="examples">
              <button type="button" className="ghost small" onClick={() => { setSubject(EXAMPLES.phishing.subject); setBody(EXAMPLES.phishing.body) }}>Try a phishing example</button>
              <button type="button" className="ghost small" onClick={() => { setSubject(EXAMPLES.normal.subject); setBody(EXAMPLES.normal.body) }}>Try a normal email</button>
            </div>
          )}
          {error && <p className="error">{error}</p>}
          {result && (
            <div>
              <div className="result">
                <Gauge score={result.risk_score} level={result.level} />
                <div className="meta">
                  <div><b>{mode === 'email' ? (result.subject || '(no subject)') : result.host}</b></div>
                  <div className="muted">
                    {result.threat_type ? `Likely ${result.threat_type}` : 'No threat type'}
                    {result.blocklist_hit ? ' / found in a public phishing feed' : ''}
                  </div>
                  <div className="muted">Model confidence: {Math.round(result.model_probability * 100)}%</div>
                </div>
              </div>
              <h3>Why this rating</h3>
              {result.reasons.length === 0 && result.suspicious_fragments.length === 0 && (
                <p className="muted">No suspicious signals found.</p>
              )}
              <ul>{result.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
              {result.suspicious_fragments.length > 0 && (
                <div>
                  <p className="muted">{mode === 'email' ? 'Words that raised the score:' : 'Parts of the address that raised the score:'}</p>
                  <div className="chips">
                    {result.suspicious_fragments.map((f, i) => <code key={i}>{f.text}</code>)}
                  </div>
                </div>
              )}
              {result.links && result.links.length > 0 && (
                <div>
                  <h3>Links found in the email</h3>
                  {result.links.map((l, i) => (
                    <div key={i} className="linkrow">
                      <span className="badge" style={{ background: COLORS[l.level] }}>{l.level}</span>
                      <span>{l.url}</span>
                    </div>
                  ))}
                </div>
              )}
              {result.note && <p className="note">{result.note}</p>}
              <button className="ghost" disabled={sent} onClick={reportFalsePositive}>
                {sent ? 'Thanks, feedback saved' : 'Mark as false positive'}
              </button>
            </div>
          )}
        </div>

        <div className="card">
          <h2>Scans by risk level</h2>
          <div className="chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={byLevel}>
                <XAxis dataKey="name" stroke="#94a3b8" />
                <YAxis allowDecimals={false} stroke="#94a3b8" />
                <Tooltip />
                <Bar dataKey="count" fill="#38bdf8" />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <h2>Scans per hour (UTC)</h2>
          <div className="chart">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={hourly}>
                <CartesianGrid stroke="#1e293b" />
                <XAxis dataKey="hour" stroke="#94a3b8" />
                <YAxis allowDecimals={false} stroke="#94a3b8" />
                <Tooltip />
                <Line type="monotone" dataKey="count" stroke="#38bdf8" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
          {types.length > 0 && (
            <div className="chips">
              {types.map(([t, c]) => <span key={t} className="chip">{t}: {c}</span>)}
            </div>
          )}
        </div>
      </section>

      <NetworkPanel onDone={refresh} />
      <HistoryPanel refreshKey={stats ? stats.total_scans : 0} />

      <section className="card">
        <h2>Live threat feed</h2>
        {threats.length === 0 ? (
          <p className="muted">No threats yet. Scan a suspicious URL or email to see it here.</p>
        ) : (
          <table>
            <thead><tr><th>Time</th><th>Level</th><th>Source</th><th>Type</th><th>Score</th></tr></thead>
            <tbody>
              {threats.map((t) => (
                <tr key={t.id}>
                  <td>{toDate(t.created_at).toLocaleTimeString()}</td>
                  <td><span className="badge" style={{ background: COLORS[t.level] }}>{t.level}</span></td>
                  <td className="host">{t.kind === 'email' ? 'Email: ' + (t.input || '').slice(0, 40) : t.host}</td>
                  <td>{t.threat_type || '-'}</td>
                  <td>{t.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState(null)
  const [checking, setChecking] = useState(!!getToken())

  useEffect(() => {
    if (!getToken()) {
      setChecking(false)
      return
    }
    fetch(`${API}/auth/me`)
      .then((r) => (r.ok ? r.json() : null))
      .then((u) => setUser(u))
      .catch(() => setUser(null))
      .finally(() => setChecking(false))
  }, [])

  useEffect(() => {
    const h = () => setUser(null)
    window.addEventListener('auth-expired', h)
    return () => window.removeEventListener('auth-expired', h)
  }, [])

  function logout() {
    clearToken()
    setUser(null)
  }

  if (checking) return <div className="app"><p className="muted">Loading...</p></div>
  if (!user) return <Login onLogin={setUser} />
  return <Dashboard user={user} onLogout={logout} />
}