import 'server-only'

// Cookie di sessione: contiene il token JWT rilasciato dal backend (POST /auth/login).
// httpOnly: il JavaScript della pagina non può leggerlo; sameSite lax: non parte con richieste
// POST da altri siti. Il token è firmato dal backend, che lo verifica a ogni richiesta.

import { cookies } from 'next/headers'
import { SESSION_COOKIE } from './session-cookie'

// La dashboard è pensata per http://127.0.0.1:3000: con Secure il browser scarterebbe il cookie
// su HTTP. Dietro un proxy HTTPS impostare COOKIE_SECURE=true.
const secure = process.env.COOKIE_SECURE === 'true'

export async function getSessionToken(): Promise<string | undefined> {
  return (await cookies()).get(SESSION_COOKIE)?.value
}

export async function setSessionCookie(token: string, expiresAt: string): Promise<void> {
  ;(await cookies()).set(SESSION_COOKIE, token, { httpOnly: true, sameSite: 'lax', secure, path: '/', expires: new Date(expiresAt) })
}

export async function deleteSessionCookie(): Promise<void> {
  ;(await cookies()).delete(SESSION_COOKIE)
}
