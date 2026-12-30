'use client'

import { useActionState } from 'react'
import { Brand } from '@/components/brand'
import { Icon } from '@/components/icon'
import { createAdmin } from './actions'

export function SetupForm() {
  const [state, action, pending] = useActionState(createAdmin, undefined)

  return (
    <form className="login-card" action={action}>
      <div className="brand"><Brand /></div>
      <p className="eyebrow">Primo avvio</p>
      <h1>Crea l&apos;amministratore</h1>
      <p>Con queste credenziali accederai alla dashboard. Poi potrai scegliere le reti da monitorare.</p>
      <div className="form-grid">
        <label className="field">
          <span>Nome utente</span>
          <input name="username" defaultValue={state?.username ?? 'admin'} key={state?.username} autoComplete="username" maxLength={64} required />
        </label>
        <label className="field">
          <span>Password</span>
          <input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={256} autoFocus required />
          <small>Almeno 12 caratteri.</small>
        </label>
        <label className="field">
          <span>Ripeti la password</span>
          <input name="confirm" type="password" autoComplete="new-password" minLength={12} maxLength={256} required />
        </label>
        {state?.error && <small className="command-hint error" style={{ margin: 0 }} role="alert">{state.error}</small>}
        <button className="run-button" type="submit" disabled={pending}>
          {pending ? <span className="spinner" /> : <Icon name="lock" size={16} />} Crea e accedi
        </button>
      </div>
      <p className="login-foot"><Icon name="shield" size={14} /> Le credenziali restano sul server locale.</p>
    </form>
  )
}
