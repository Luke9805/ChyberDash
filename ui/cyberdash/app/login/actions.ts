'use server'

import { redirect } from 'next/navigation'
import { BackendUnavailable, backendFetch, errorDetail } from '@/lib/backend'
import { deleteSessionCookie, setSessionCookie } from '@/lib/session'

export type LoginState = { error: string; username: string } | undefined

/** Solo percorsi interni: evita che ?next= porti l'utente su un altro sito dopo il login. */
function safeNext(value: FormDataEntryValue | null): string {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/'
  return value.startsWith('/login') ? '/' : value
}

export async function login(_previous: LoginState, formData: FormData): Promise<LoginState> {
  const username = String(formData.get('username') ?? '').trim()
  const password = String(formData.get('password') ?? '')
  if (!username || !password) return { error: 'Inserisci nome utente e password.', username }

  let response: Response
  try {
    response = await backendFetch('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) })
  } catch (error) {
    if (error instanceof BackendUnavailable) return { error: 'Il backend non risponde: controlla che il container sia avviato.', username }
    throw error
  }
  if (!response.ok) {
    // 401 credenziali errate, 429 troppi tentativi: il backend fornisce già il messaggio in italiano.
    const known = response.status === 401 || response.status === 429
    return { error: known ? await errorDetail(response, 'Accesso non riuscito.') : `Accesso non riuscito (errore ${response.status}).`, username }
  }
  const session = (await response.json()) as { token: string; expiresAt: string }
  await setSessionCookie(session.token, session.expiresAt)
  redirect(safeNext(formData.get('next')))
}

export async function logout(): Promise<void> {
  await deleteSessionCookie()
  redirect('/login')
}
