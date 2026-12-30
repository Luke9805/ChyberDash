'use client'

import { useActionState } from 'react'
import { changePassword } from '@/app/actions'
import { Icon } from './icon'

/** Cambio della password dell'amministratore collegato: le altre sessioni aperte vengono chiuse. */
export function PasswordForm({ username }: { username: string }) {
  const [state, action, pending] = useActionState(changePassword, undefined)

  return (
    <form action={action} className="panel" style={{ marginTop: 18 }}>
      <div className="panel-head"><div><p className="eyebrow">Account · {username}</p><h2>Cambia password</h2></div></div>
      <div className="panel-body form-grid">
        <input type="text" name="username" value={username} autoComplete="username" readOnly hidden />
        <label className="field">
          <span>Password attuale</span>
          <input type="password" name="currentPassword" autoComplete="current-password" required />
        </label>
        <label className="field">
          <span>Nuova password</span>
          <input type="password" name="newPassword" autoComplete="new-password" minLength={12} required />
          <small>Almeno 12 caratteri. Dopo il cambio, le sessioni aperte su altri dispositivi vengono chiuse.</small>
        </label>
        <label className="field">
          <span>Ripeti la nuova password</span>
          <input type="password" name="confirmPassword" autoComplete="new-password" minLength={12} required />
        </label>
        <div className="form-actions" style={{ marginTop: 0 }}>
          {state && <span className={`command-hint ${state.ok ? '' : 'error'}`} role={state.ok ? 'status' : 'alert'} style={{ margin: 0 }}>{state.message}</span>}
          <button type="submit" className="run-button" disabled={pending}>
            {pending ? <span className="spinner" /> : <Icon name="lock" size={16} />} Cambia password
          </button>
        </div>
      </div>
    </form>
  )
}
