'use client'

import { useSearchParams } from 'next/navigation'
import { type FormEvent, type KeyboardEvent, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { askModel, type ChatMessage, type ChatPhase, chatState, clearChat, emptyChat, openChat, setChatSubject, stopChat, subscribeChat } from '@/lib/chat-store'
import { formatDuration, hostLabel } from '@/lib/format'
import { Icon } from './icon'

const MAX_CHARS = 1500

function suggestions(subject: string): string[] {
  if (subject.startsWith('INC-')) return ['Spiegami questo incident in parole semplici', 'Cosa devo fare per prima cosa?', 'Come verifico di averlo risolto?']
  if (subject) return ['A cosa servono le porte aperte di questo dispositivo?', 'Quali porte potrei chiudere?', 'Cosa non è ancora stato controllato?']
  return ['Da quale problema mi conviene partire?', 'Quali dispositivi hanno più porte aperte?', 'Cosa significa "non analizzata"?']
}

function phaseText(phase: ChatPhase): string {
  switch (phase.name) {
    case 'attesa': return phase.incident ? `Il modello sta valutando ${phase.incident}: risponde subito dopo` : "Il modello sta rispondendo a un'altra domanda"
    case 'lettura': return 'Il modello legge i dati: senza scheda grafica può servire un minuto o più'
    case 'scrittura': return 'In risposta'
    default: return 'Invio della domanda'
  }
}

/** Fase della risposta, con i secondi trascorsi. */
function Phase({ phase }: { phase: ChatPhase }) {
  const [now, setNow] = useState(phase.since)
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])
  return (
    <p className="chat-phase">
      <span className="spinner" /> <span role="status">{phaseText(phase)}</span> <span aria-hidden="true">· {formatDuration(Math.max(0, now - phase.since) / 1000)}</span>
    </p>
  )
}

function Message({ message, phase }: { message: ChatMessage; phase: ChatPhase | null }) {
  if (message.role === 'user') return <div className="chat-message user"><p>{message.content}</p></div>
  return (
    <div className="chat-message assistant">
      {/* Si mostra come testo semplice: qualche modello mette comunque gli asterischi del grassetto. */}
      {message.content && <p>{message.content.replaceAll('**', '')}</p>}
      {phase && <Phase key={phase.name} phase={phase} />}
      {message.error && <p className="command-hint error" role="alert">{message.error}</p>}
      {message.unknownCves && message.unknownCves.length > 0 && (
        <p className="chat-warning"><Icon name="alert" size={14} /> <span>{message.unknownCves.join(', ')}: non {message.unknownCves.length === 1 ? 'risulta' : 'risultano'} nei dati di CyberDash. Il modello potrebbe sbagliarsi.</span></p>
      )}
      {(message.stopped || message.truncated || message.model) && (
        <small>
          {[
            message.stopped && 'Risposta fermata',
            message.truncated && 'Risposta tagliata: era troppo lunga',
            message.model, message.durationS != null && formatDuration(message.durationS),
          ].filter(Boolean).join(' · ')}
        </small>
      )}
    </div>
  )
}

type ModelChatProps = {
  username: string
  model: string
  hosts: { ip: string; hostname?: string }[]
  incidents: { id: string; title: string }[]
}

/** Domande libere all'LLM locale su incident, host e porte. */
export function ModelChat({ username, model, hosts, incidents }: ModelChatProps) {
  const { subject, messages, phase } = useSyncExternalStore(subscribeChat, chatState, emptyChat)
  const requested = useSearchParams().get('su')
  const [text, setText] = useState('')
  const list = useRef<HTMLDivElement>(null)
  const follow = useRef(true) // resta sull'ultima riga, finché l'utente non torna indietro

  useEffect(() => openChat(username), [username])
  useEffect(() => {
    if (requested !== null) setChatSubject(requested)
  }, [requested])
  useEffect(() => {
    if (list.current && follow.current) list.current.scrollTop = list.current.scrollHeight
  }, [messages, phase])

  const known = !subject || hosts.some((host) => host.ip === subject) || incidents.some((item) => item.id === subject)

  function send(question: string) {
    const value = question.trim()
    if (!value || phase) return
    follow.current = true
    setText('')
    void askModel(value)
  }

  function onSubmit(event: FormEvent) {
    event.preventDefault()
    send(text)
  }

  function onKeyDown(event: KeyboardEvent) {
    if (event.key !== 'Enter' || event.shiftKey || event.nativeEvent.isComposing) return
    event.preventDefault()
    send(text)
  }

  return (
    <div className="content">
      <div className="intro">
        <div>
          <p className="eyebrow">LLM locale · {model}</p>
          <h1>Chiedi al modello</h1>
          <p>Spiegazioni su incident, dispositivi e porte aperte. Domande e risposte restano su questo PC.</p>
        </div>
        {messages.length > 0 && (
          <button type="button" className="compare-button" onClick={clearChat}><Icon name="trash" size={14} /> Nuova conversazione</button>
        )}
      </div>

      <section className="panel chat">
        <label className="field chat-subject">
          <span>Argomento</span>
          <select value={subject} onChange={(event) => setChatSubject(event.target.value)} disabled={phase !== null}>
            <option value="">Tutta la rete</option>
            {!known && <option value={subject}>{subject}</option>}
            {incidents.length > 0 && (
              <optgroup label="Incident">
                {incidents.map((item) => <option key={item.id} value={item.id}>{item.id} · {item.title}</option>)}
              </optgroup>
            )}
            {hosts.length > 0 && (
              <optgroup label="Dispositivi">
                {hosts.map((host) => <option key={host.ip} value={host.ip}>{hostLabel(host.ip, host.hostname)}</option>)}
              </optgroup>
            )}
          </select>
        </label>

        <div
          className="chat-messages"
          ref={list}
          onScroll={({ currentTarget: el }) => { follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40 }}
        >
          {messages.length === 0 ? (
            <div className="chat-empty">
              <Icon name="sparkle" size={22} />
              <p>Scegli un argomento e fai una domanda, oppure parti da qui:</p>
              <div>
                {suggestions(subject).map((item) => <button type="button" className="compare-button" key={item} onClick={() => send(item)}>{item}</button>)}
              </div>
            </div>
          ) : messages.map((message, index) => (
            <Message key={message.id} message={message} phase={index === messages.length - 1 ? phase : null} />
          ))}
        </div>

        <form className="chat-form" onSubmit={onSubmit}>
          <textarea
            value={text} onChange={(event) => setText(event.target.value)} onKeyDown={onKeyDown}
            maxLength={MAX_CHARS} rows={2} aria-label="Domanda" placeholder="Scrivi una domanda (Invio per inviare, Maiusc+Invio per andare a capo)"
          />
          {phase
            ? <button key="stop" type="button" className="run-button danger" onClick={stopChat}><Icon name="stop" size={16} /> Ferma</button>
            : <button key="send" type="submit" className="run-button" disabled={!text.trim()}><Icon name="arrow" size={16} /> Chiedi</button>}
        </form>
      </section>
      <footer className="page-footer"><span>La conversazione non viene salvata</span><span>Il modello può sbagliare: verifica prima di agire</span></footer>
    </div>
  )
}
