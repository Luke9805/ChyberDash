'use client'

// RS-3.1: accesso con credenziali prima di vedere i dati o modificare le soglie.
// TODO: autenticazione reale col backend (sessione + Proxy per proteggere le rotte):
// vedi node_modules/next/dist/docs/app/guides/authentication.md

import { useRouter } from 'next/navigation'
import { type FormEvent, useState } from 'react'
import { Icon } from '@/components/icon'

export default function LoginPage() {
  const router = useRouter()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  function onSubmit(event: FormEvent) {
    event.preventDefault()
    if (!username.trim() || !password) {
      setError('Inserisci nome utente e password.')
      return
    }
    setLoading(true)
    router.push('/')
  }

  return (
    <main className="login-shell">
      <form className="login-card" onSubmit={onSubmit}>
        <div className="brand"><span className="brand-mark"><Icon name="radar" size={19} /></span><span>CyberDash</span></div>
        <p className="eyebrow">Area riservata</p>
        <h1>Accedi</h1>
        <p>Accesso riservato agli amministratori di rete.</p>
        <div className="form-grid">
          <label className="field">
            <span>Nome utente</span>
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoFocus />
          </label>
          <label className="field">
            <span>Password</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          </label>
          {error && <small className="command-hint error" style={{ margin: 0 }}>{error}</small>}
          <button className="run-button" type="submit" disabled={loading}>
            {loading ? <span className="spinner" /> : <Icon name="lock" size={16} />} Accedi
          </button>
        </div>
        <p className="login-foot"><Icon name="shield" size={14} /> Le credenziali restano sul server locale.</p>
      </form>
    </main>
  )
}
