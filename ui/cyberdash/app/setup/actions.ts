'use server'

import { redirect } from 'next/navigation'
import { BackendUnavailable, backendFetch, errorDetail } from '@/lib/backend'
import { setSessionCookie } from '@/lib/session'

export type SetupState = { error: string; username: string } | undefined

export async function createAdmin(_previous: SetupState, formData: FormData): Promise<SetupState> {
  const username = String(formData.get('username') ?? '').trim()
  const password = String(formData.get('password') ?? '')
  if (!username || !password) return { error: 'Inserisci nome utente e password.', username }
  if (password !== String(formData.get('confirm') ?? '')) return { error: 'Le due password non coincidono.', username }

  let response: Response
  try {
    response = await backendFetch('/auth/setup', { method: 'POST', body: JSON.stringify({ username, password }) })
  } catch (error) {
    if (error instanceof BackendUnavailable) return { error: 'Il backend non risponde: controlla che il container sia avviato.', username }
    throw error
  }
  if (!response.ok) {
    // 409 amministratore già creato, 422 dati non validi: il messaggio arriva dal backend.
    return { error: await errorDetail(response, `Configurazione non riuscita (errore ${response.status}).`), username }
  }
  const session = (await response.json()) as { token: string; expiresAt: string }
  await setSessionCookie(session.token, session.expiresAt)
  redirect('/') // la Panoramica vuota guida ai passi successivi
}
