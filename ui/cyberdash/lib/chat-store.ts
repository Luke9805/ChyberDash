// Conversazione con l'LLM locale. Sta in memoria, fuori dai componenti: cambiando pagina la risposta continua
// ad arrivare. Non si salva da nessuna parte: ricaricando la pagina o cambiando utente si cancella.

export type ChatMessage = {
  id: number
  role: 'user' | 'assistant'
  content: string
  model?: string
  durationS?: number
  /** CVE citate dal modello ma assenti dai dati: potrebbero essere inventate. */
  unknownCves?: string[]
  truncated?: boolean
  stopped?: boolean
  error?: string
}

export type ChatPhase =
  | { name: 'invio' | 'lettura' | 'scrittura'; since: number }
  | { name: 'attesa'; since: number; incident: string | null }

export type ChatState = {
  owner: string | null
  /** "" = tutta la rete, altrimenti un IP o il codice di un incident. */
  subject: string
  messages: ChatMessage[]
  /** null: nessuna risposta in arrivo. */
  phase: ChatPhase | null
}

type ChatEvent =
  | { type: 'waiting'; incident: string | null }
  | { type: 'reading' }
  | { type: 'text'; text: string }
  | { type: 'done'; model: string; durationS: number; unknownCves: string[]; truncated: boolean }
  | { type: 'error'; text: string }

const EMPTY: ChatState = { owner: null, subject: '', messages: [], phase: null }

let state = EMPTY
let request: AbortController | null = null
let nextId = 1
const listeners = new Set<() => void>()

function update(patch: Partial<ChatState>) {
  state = { ...state, ...patch }
  listeners.forEach((listener) => listener())
}

export const chatState = () => state
export const emptyChat = () => EMPTY
export function subscribeChat(listener: () => void): () => void {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

/** La conversazione è di chi l'ha iniziata: dopo un cambio di utente si riparte da zero. */
export function openChat(owner: string) {
  if (state.owner === owner) return
  request?.abort()
  request = null
  state = EMPTY
  update({ owner })
}

export const setChatSubject = (subject: string) => update({ subject })

export function clearChat() {
  request?.abort()
  request = null
  update({ messages: [], phase: null })
}

export function stopChat() {
  request?.abort()
}

export async function askModel(question: string) {
  if (state.phase) return
  const controller = new AbortController()
  request = controller
  // Le domande rimaste senza risposta non si rimandano: domande e risposte devono alternarsi.
  const history = state.messages.filter((item, index, all) => (item.role === 'user' ? all[index + 1]?.content : item.content))
  const answer: ChatMessage = { id: nextId + 1, role: 'assistant', content: '' }
  update({
    messages: [...state.messages, { id: nextId, role: 'user', content: question }, answer],
    phase: { name: 'invio', since: Date.now() },
  })
  nextId += 2

  // Una risposta vecchia non deve toccare una conversazione nuova.
  const current = () => request === controller
  const edit = (patch: Partial<ChatMessage>) => {
    Object.assign(answer, patch)
    if (current()) update({ messages: state.messages.map((item) => (item.id === answer.id ? { ...answer } : item)) })
  }
  const enter = (phase: ChatPhase) => {
    if (current() && state.phase?.name !== phase.name) update({ phase })
  }

  let finished = false
  const handle = (event: ChatEvent) => {
    if (event.type === 'waiting') enter({ name: 'attesa', since: Date.now(), incident: event.incident })
    else if (event.type === 'reading') enter({ name: 'lettura', since: Date.now() })
    else if (event.type === 'text') {
      enter({ name: 'scrittura', since: Date.now() })
      if (event.text) edit({ content: answer.content + event.text })
    } else {
      finished = true
      if (event.type === 'error') edit({ error: event.text })
      else edit({ model: event.model, durationS: event.durationS, unknownCves: event.unknownCves, truncated: event.truncated })
    }
  }

  try {
    const messages = [...history.map(({ role, content }) => ({ role, content })), { role: 'user', content: question }]
    const response = await fetch('/api/chat', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subject: state.subject, messages: messages.slice(-20) }), signal: controller.signal,
    })
    if (!response.ok || !response.body || !response.headers.get('content-type')?.includes('ndjson')) {
      const body = await response.json().catch(() => null)
      edit({ error: typeof body?.detail === 'string' ? body.detail : 'Domanda non inviata: ricarica la pagina e accedi di nuovo.' })
      return
    }
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
    let rest = ''
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      const lines = (rest + value).split('\n')
      rest = lines.pop() ?? ''
      for (const line of lines) if (line) handle(JSON.parse(line) as ChatEvent)
    }
    if (!finished) edit({ error: 'La risposta si è interrotta: riprova.' })
  } catch {
    edit(controller.signal.aborted ? { stopped: true } : { error: 'Collegamento interrotto: riprova.' })
  } finally {
    if (current()) {
      request = null
      update({ phase: null })
    }
  }
}
