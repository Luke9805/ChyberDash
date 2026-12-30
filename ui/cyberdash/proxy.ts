// Controllo ottimistico (RS-3.1): senza cookie di sessione si va al login. Qui non si chiama il
// backend, perché il Proxy gira anche sui prefetch; la validità del token la verificano
// lib/auth.ts (pagine e Server Action) e il backend stesso.

import { NextResponse, type NextRequest } from 'next/server'
import { SESSION_COOKIE } from '@/lib/session-cookie'

export function proxy(request: NextRequest) {
  if (request.cookies.has(SESSION_COOKIE)) return NextResponse.next()
  const login = new URL('/login', request.url)
  const next = request.nextUrl.pathname + request.nextUrl.search
  if (next !== '/') login.searchParams.set('next', next)
  return NextResponse.redirect(login)
}

export const config = {
  // Tutto tranne il login, la configurazione iniziale (/setup), i file di Next e le risorse statiche.
  matcher: ['/((?!login|setup|_next/static|_next/image|favicon\\.ico|.*\\.(?:png|jpg|jpeg|svg|ico|webp|woff2?)$).*)'],
}
