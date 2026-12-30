'use server'

// Server Action della dashboard: inoltrano le richieste alle API del backend con il token della
// sessione. Una Server Action si può invocare con una POST diretta, quindi ognuna verifica da sé
// la sessione (getSession). La validazione vera la fa il backend, che restituisce messaggi in italiano.

import { refresh } from 'next/cache'
import { redirect } from 'next/navigation'
import { getSession } from '@/lib/auth'
import { BackendUnavailable, backendFetch, errorDetail } from '@/lib/backend'
import { deleteSessionCookie, setSessionCookie } from '@/lib/session'
import type { ActiveScan, Incident, IncidentAnalysis, IncidentStatus, ScanJob, ScanProfile, Settings } from '@/lib/types'

const UNAVAILABLE = 'Il backend non risponde: controlla che il container sia avviato.'

/** Chiamata autenticata al backend; con il token scaduto si torna al login. */
async function call(path: string, init: RequestInit = {}): Promise<Response> {
  const { token } = await getSession()
  const response = await backendFetch(path, { ...init, token })
  if (response.status === 401) redirect('/login?scaduta=1')
  return response
}

/** Errore di rete → messaggio leggibile; gli altri errori (compreso il redirect) proseguono. */
function unavailable(error: unknown): string {
  if (error instanceof BackendUnavailable) return UNAVAILABLE
  throw error
}

const json = (body: unknown): RequestInit => ({ body: JSON.stringify(body) })

export type ScanResult = { ok: true; job: ScanJob } | { ok: false; error: string }

/**
 * Scansione manuale (EI "avvio scansione manuale"). Il backend accetta solo bersagli dentro le
 * sottoreti autorizzate (RNF-5) e risponde subito con l'id del job: la scansione è asincrona.
 */
export async function runManualScan(target: string, profile: ScanProfile): Promise<ScanResult> {
  if (!target.trim()) return { ok: false, error: 'Inserisci un indirizzo IP o un hostname.' }
  try {
    const response = await call('/scans', { method: 'POST', ...json({ target: target.trim(), profile }) })
    if (response.status === 202) return { ok: true, job: (await response.json()) as ScanJob }
    return { ok: false, error: await errorDetail(response, `Scansione non avviata (errore ${response.status}).`) }
  } catch (error) {
    return { ok: false, error: unavailable(error) }
  }
}

/** Stato di una scansione manuale; quando è completata aggiorna i dati della pagina. */
export async function getScanJob(id: string): Promise<ScanResult> {
  try {
    const response = await call(`/scans/${encodeURIComponent(id)}`)
    if (!response.ok) return { ok: false, error: await errorDetail(response, `Stato non disponibile (errore ${response.status}).`) }
    const job = (await response.json()) as ScanJob
    if (job.status === 'completata') refresh()
    return { ok: true, job }
  } catch (error) {
    return { ok: false, error: unavailable(error) }
  }
}

/** Scansioni in corso e in coda (periodiche, manuali e Nikto); null se il backend non risponde. */
export async function getActiveScans(): Promise<ActiveScan[] | null> {
  try {
    const response = await call('/scans')
    return response.ok ? ((await response.json()) as ActiveScan[]) : null
  } catch (error) {
    unavailable(error) // rilancia tutto ciò che non è un errore di rete, compreso il redirect al login
    return null
  }
}

export type Activity = { scans: ActiveScan[]; analyses: IncidentAnalysis[] }

/** Scansioni attive e incident in analisi, letti insieme; null se il backend non risponde. */
export async function getActivity(): Promise<Activity | null> {
  try {
    const [scans, analyses] = await Promise.all([call('/scans'), call('/incidents/in-progress')])
    return scans.ok && analyses.ok ? { scans: await scans.json(), analyses: await analyses.json() } : null
  } catch (error) {
    unavailable(error)
    return null
  }
}

export type StopResult = { ok: true } | { ok: false; error: string }

/** Blocca una scansione in corso o la toglie dalla coda; i risultati parziali non vengono salvati. */
export async function stopScan(id: string): Promise<StopResult> {
  try {
    const response = await call(`/scans/${encodeURIComponent(id)}/stop`, { method: 'POST' })
    if (response.ok) return { ok: true }
    return { ok: false, error: await errorDetail(response, `Scansione non bloccata (errore ${response.status}).`) }
  } catch (error) {
    return { ok: false, error: unavailable(error) }
  }
}

export type SaveResult =
  | { ok: true; settings: Settings }
  | { ok: false; errors: Partial<Record<keyof Settings, string>>; message?: string }

/** Salvataggio delle impostazioni: il backend valida ogni campo e riallinea subito gli scanner. */
export async function saveSettings(input: Settings): Promise<SaveResult> {
  try {
    const response = await call('/settings', { method: 'PUT', ...json(input) })
    if (response.ok) {
      refresh()
      return { ok: true, settings: (await response.json()) as Settings }
    }
    if (response.status === 422) {
      const body = await response.json().catch(() => null)
      if (body?.errors) return { ok: false, errors: body.errors }
    }
    return { ok: false, errors: {}, message: `Impostazioni non salvate (errore ${response.status}).` }
  } catch (error) {
    return { ok: false, errors: {}, message: unavailable(error) }
  }
}

export type TestEmailResult = { ok: boolean; message: string }

/** Email di prova (pagina Impostazioni): usa il destinatario scritto nel modulo, anche se non ancora salvato. */
export async function sendTestEmail(target: string): Promise<TestEmailResult> {
  try {
    const response = await call('/notifications/test', { method: 'POST', ...json({ target }) })
    if (response.ok) return { ok: true, message: ((await response.json()) as { message: string }).message }
    return { ok: false, message: await errorDetail(response, `Email non inviata (errore ${response.status}).`) }
  } catch (error) {
    return { ok: false, message: unavailable(error) }
  }
}

export type IncidentResult = { ok: true; incident: Incident } | { ok: false; error: string }

/** Cambio di stato di un incident: aperto → in analisi → risolto. */
export async function updateIncidentStatus(id: string, status: IncidentStatus): Promise<IncidentResult> {
  try {
    const response = await call(`/incidents/${encodeURIComponent(id)}`, { method: 'PATCH', ...json({ status }) })
    if (!response.ok) return { ok: false, error: await errorDetail(response, `Stato non aggiornato (errore ${response.status}).`) }
    refresh()
    return { ok: true, incident: (await response.json()) as Incident }
  } catch (error) {
    return { ok: false, error: unavailable(error) }
  }
}

export type RetryResult = { ok: true } | { ok: false; error: string }

/** Ripete Nikto dove è stato interrotto o è fallito: l'incident torna in analisi e il report viene rifatto. */
export async function retryNikto(id: string): Promise<RetryResult> {
  try {
    const response = await call(`/incidents/${encodeURIComponent(id)}/nikto`, { method: 'POST' })
    if (!response.ok) return { ok: false, error: await errorDetail(response, `Nikto non avviato (errore ${response.status}).`) }
    refresh()
    return { ok: true }
  } catch (error) {
    return { ok: false, error: unavailable(error) }
  }
}

/** Analizza le porte già aperte alla prima scansione, che la pipeline non controlla da sola. */
export async function analyzeHost(ip: string): Promise<RetryResult> {
  try {
    const response = await call(`/hosts/${encodeURIComponent(ip)}/analyze`, { method: 'POST' })
    if (!response.ok) return { ok: false, error: await errorDetail(response, `Analisi non avviata (errore ${response.status}).`) }
    refresh()
    return { ok: true }
  } catch (error) {
    return { ok: false, error: unavailable(error) }
  }
}

export type PasswordState = { ok: boolean; message: string } | undefined

/** Cambio password: il backend revoca le sessioni precedenti e rilascia un nuovo token. */
export async function changePassword(_previous: PasswordState, formData: FormData): Promise<PasswordState> {
  const currentPassword = String(formData.get('currentPassword') ?? '')
  const newPassword = String(formData.get('newPassword') ?? '')
  if (!currentPassword || !newPassword) return { ok: false, message: 'Compila tutti i campi.' }
  if (newPassword !== formData.get('confirmPassword')) return { ok: false, message: 'Le due nuove password non coincidono.' }
  try {
    const response = await call('/auth/password', { method: 'POST', ...json({ currentPassword, newPassword }) })
    if (!response.ok) return { ok: false, message: await errorDetail(response, `Password non cambiata (errore ${response.status}).`) }
    const session = (await response.json()) as { token: string; expiresAt: string }
    await setSessionCookie(session.token, session.expiresAt)
    return { ok: true, message: 'Password cambiata: le altre sessioni aperte sono state chiuse.' }
  } catch (error) {
    return { ok: false, message: unavailable(error) }
  }
}

export type ResetState = { error: string } | undefined

/** Ripristino di CyberDash: il backend verifica la password e cancella tutto, utenti compresi. */
export async function resetSystem(_previous: ResetState, formData: FormData): Promise<ResetState> {
  const password = String(formData.get('password') ?? '')
  if (!password) return { error: 'Inserisci la password.' }
  try {
    const response = await call('/system/reset', { method: 'POST', ...json({ password }) })
    if (!response.ok) return { error: await errorDetail(response, `Ripristino non riuscito (errore ${response.status}).`) }
  } catch (error) {
    return { error: unavailable(error) }
  }
  await deleteSessionCookie()
  redirect('/login') // senza utenti il login porta a /setup
}
