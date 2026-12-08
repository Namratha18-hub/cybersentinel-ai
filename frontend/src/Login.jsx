import { useState } from 'react'
import { API, setToken } from './api.js'

const EMAIL_OK = /^[^@\s]+@[^@\s]+\.[^@\s]+$/
const LABELS = ['Use at least 8 characters', 'Weak', 'Fair', 'Good', 'Strong']

const FEATURES = [
  { icon: 'link', title: 'URL scanner', text: 'A character-level model plus a public phishing blocklist, with the risky parts of the address highlighted.' },
  { icon: 'mail', title: 'Email scanner', text: 'Reads the wording and checks every link inside the message.' },
  { icon: 'pulse', title: 'Network analysis', text: 'Flags suspicious traffic flows and names the likely attack type.' },
  { icon: 'bell', title: 'Live alerts', text: 'High and Critical results appear on your dashboard the moment they happen.' },
]

function strength(p) {
  if (p.length < 8) return 0
  let s = 1
  if (p.length >= 12) s++
  if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++
  if (/\d/.test(p) && /[^A-Za-z0-9]/.test(p)) s++
  return s
}

function Icon({ name }) {
  const common = { width: 20, height: 20, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true }
  if (name === 'link') return <svg {...common}><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1" /><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" /></svg>
  if (name === 'mail') return <svg {...common}><rect x="3" y="5" width="18" height="14" rx="2" /><polyline points="3 7 12 13 21 7" /></svg>
  if (name === 'pulse') return <svg {...common}><polyline points="3 12 7 12 10 5 14 19 17 12 21 12" /></svg>
  return <svg {...common}><path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" /><path d="M13.7 21a2 2 0 0 1-3.4 0" /></svg>
}

function Logo({ size = 34 }) {
  return (
    <svg viewBox="0 0 32 32" width={size} height={size} aria-hidden="true">
      <defs>
        <linearGradient id="csg" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#38bdf8" />
          <stop offset="1" stopColor="#6366f1" />
        </linearGradient>
      </defs>
      <path d="M16 2 L27 6 V15 C27 22.2 22.4 27.2 16 30 C9.6 27.2 5 22.2 5 15 V6 Z" fill="url(#csg)" />
      <path d="M11 16 L14.5 19.5 L21.5 12" fill="none" stroke="#0b1220" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

export default function Login({ onLogin }) {
  const [mode, setMode] = useState('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [show, setShow] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const reg = mode === 'register'
  const sc = strength(password)

  async function send(path, body) {
    setBusy(true)
    setErr('')
    try {
      const res = await window.fetch(API + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        const d = data.detail
        throw new Error(Array.isArray(d) ? 'Please check your email and use a password of at least 8 characters.' : d || 'Something went wrong')
      }
      setToken(data.token)
      onLogin({ email: data.email, is_demo: data.is_demo })
    } catch (e) {
      setErr(e.message === 'Failed to fetch' ? 'Cannot reach the server. Is the API running?' : e.message)
    } finally {
      setBusy(false)
    }
  }

  function submit(e) {
    e.preventDefault()
    if (reg) {
      if (!EMAIL_OK.test(email.trim())) return setErr('Please enter a valid email address.')
      if (password.length < 8) return setErr('Use a password of at least 8 characters.')
      if (password !== confirm) return setErr('The two passwords do not match.')
    }
    send(reg ? '/auth/register' : '/auth/login', { email: email.trim(), password })
  }

  function switchMode(m) {
    setMode(m)
    setErr('')
    setConfirm('')
    setShow(false)
  }

  return (
    <div className="auth-page">
      <aside className="auth-brand">
        <div className="auth-logo"><Logo /> CyberSentinel AI</div>
        <div className="auth-hero">
          <h2>Know exactly why something is dangerous.</h2>
          <p>Scan URLs, emails and network traffic. Every verdict comes with a risk score and a plain-language explanation of what raised it.</p>
          <div className="auth-features">
            {FEATURES.map((f) => (
              <div className="auth-feature" key={f.title}>
                <div className="ico"><Icon name={f.icon} /></div>
                <div><b>{f.title}</b><span>{f.text}</span></div>
              </div>
            ))}
          </div>
        </div>
        <div className="auth-foot">A portfolio project. The models are trained on public datasets, and the README reports their results and their weaknesses openly.</div>
      </aside>

      <main className="auth-formside">
        <div className="auth-card">
          <h1>{reg ? 'Create your account' : 'Welcome back'}</h1>
          <p className="auth-sub">{reg ? 'Keep your own scan history and alerts.' : 'Log in to see your scans and alerts.'}</p>

          <div className="auth-seg" role="tablist">
            <button type="button" className={!reg ? 'on' : ''} onClick={() => switchMode('login')}>Log in</button>
            <button type="button" className={reg ? 'on' : ''} onClick={() => switchMode('register')}>Register</button>
          </div>

          <form onSubmit={submit} noValidate>
            <div className="auth-field">
              <label htmlFor="em">Email</label>
              <input id="em" className="auth-input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" autoFocus />
            </div>

            <div className="auth-field">
              <label htmlFor="pw">Password</label>
              <div className="auth-pw">
                <input id="pw" className="auth-input" type={show ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} placeholder={reg ? 'At least 8 characters' : 'Your password'} autoComplete={reg ? 'new-password' : 'current-password'} />
                <button type="button" className="auth-eye" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'}>{show ? 'Hide' : 'Show'}</button>
              </div>
              {reg && password && (
                <div>
                  <div className="auth-meter">
                    {[0, 1, 2, 3].map((i) => <i key={i} className={i < sc ? 'on s' + sc : ''} />)}
                  </div>
                  <div className="auth-hint">{LABELS[sc]}</div>
                </div>
              )}
            </div>

            {reg && (
              <div className="auth-field">
                <label htmlFor="pw2">Confirm password</label>
                <input id="pw2" className="auth-input" type={show ? 'text' : 'password'} value={confirm} onChange={(e) => setConfirm(e.target.value)} placeholder="Type it again" autoComplete="new-password" />
                {confirm && (
                  <div className={'auth-hint ' + (confirm === password ? 'good' : 'bad')}>
                    {confirm === password ? 'Passwords match' : 'Passwords do not match'}
                  </div>
                )}
              </div>
            )}

            <button className="auth-btn" disabled={busy || !email || !password}>
              {busy && <span className="auth-spin" />}
              {busy ? 'Please wait...' : reg ? 'Create account' : 'Log in'}
            </button>
          </form>

          {err && <div className="auth-err" role="alert">{err}</div>}

          <div className="auth-or">or</div>
          <button type="button" className="auth-demo" disabled={busy} onClick={() => send('/auth/demo')}>
            Continue as demo user
            <small>No sign-up needed. A temporary account is created for you.</small>
          </button>

          <p className="auth-note">Demo accounts are deleted after 24 hours. This is a demo project, so please don't reuse a password from another site.</p>
        </div>
      </main>
    </div>
  )
}