/**
 * Promise Keeper: the Desktop half.
 *
 * A "Promises" pane: rules waiting for your OK (your exact words, what they'd enforce,
 * and an honest coverage list), active rules with the last thing each one stopped, and
 * recent activity. Plus a status-bar chip. Loaded uncompiled, so no JSX; theme tokens
 * and SDK components only.
 */

import { STATUSBAR_AREAS, Badge, Button, DisclosureCaret, SegmentedControl, StatusDot, Tip } from '@hermes/plugin-sdk'
import { jsx, jsxs } from 'react/jsx-runtime'
import { useEffect, useState } from 'react'

const POLL_MS = 3000
const SHIELD = 'M12 2.5 4.5 5.4v6.1c0 4.6 3.2 8.6 7.5 10 4.3-1.4 7.5-5.4 7.5-10V5.4L12 2.5Z'
const CHECK = 'm8.6 12.2 2.4 2.4 4.6-4.8'

let rest = null
const listeners = new Set()
let snapshot = { rules: [], recent: [], blocked_today: 0, error: null, loaded: false }

async function refresh() {
  if (!rest) return
  try {
    snapshot = { ...(await rest('/rules')), error: null, loaded: true }
  } catch (e) {
    snapshot = { ...snapshot, error: 'Promise Keeper’s backend isn’t running for this profile.', loaded: true }
  }
  listeners.forEach((fn) => fn(snapshot))
}

function useRules() {
  const [s, setS] = useState(snapshot)
  useEffect(() => {
    listeners.add(setS)
    refresh()
    const id = setInterval(refresh, POLL_MS)
    return () => {
      listeners.delete(setS)
      clearInterval(id)
    }
  }, [])
  return s
}

async function post(path) {
  await rest(path, { method: 'POST' })
  await refresh()
}
const act = (id, verb) => post(`/rules/${encodeURIComponent(id)}/${verb}`)
const setMode = (id, mode) => post(`/rules/${encodeURIComponent(id)}/mode/${mode}`)

function Shield({ size = 14, check = false }) {
  return jsxs('svg', {
    width: size, height: size, viewBox: '0 0 24 24', 'aria-hidden': 'true', style: { flex: 'none' },
    children: [
      jsx('path', { d: SHIELD, fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinejoin: 'round' }, 's'),
      check ? jsx('path', { d: CHECK, fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round', strokeLinejoin: 'round' }, 'c') : null
    ]
  })
}

const MONO = 'var(--ui-font-mono, ui-monospace, monospace)'
const s = {
  pane: { display: 'flex', flexDirection: 'column', gap: 18, padding: '14px 14px 18px', height: '100%', overflowY: 'auto',
          color: 'var(--ui-text-primary)', fontSize: 13, lineHeight: 1.45 },
  head: { display: 'flex', alignItems: 'center', gap: 8 },
  title: { fontSize: 14, fontWeight: 600 },
  stats: { marginLeft: 'auto', display: 'flex', gap: 10, fontSize: 11.5, color: 'var(--ui-text-tertiary)', fontVariantNumeric: 'tabular-nums' },
  label: { display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, fontWeight: 600, letterSpacing: 0.4,
           textTransform: 'uppercase', color: 'var(--ui-text-tertiary)' },
  card: { borderRadius: 8, padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: 7,
          border: '1px solid var(--ui-stroke-secondary)', background: 'var(--ui-bg-secondary, transparent)' },
  pendingCard: { borderColor: 'color-mix(in srgb, var(--ui-accent) 55%, transparent)',
                 background: 'color-mix(in srgb, var(--ui-accent) 7%, transparent)' },
  quote: { fontSize: 13.5, lineHeight: 1.4, color: 'var(--ui-text-primary)', overflowWrap: 'anywhere' },
  meta: { display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, fontSize: 12, color: 'var(--ui-text-secondary)' },
  target: { fontFamily: MONO, fontSize: 11.5, color: 'var(--ui-text-primary)', minWidth: 0, overflow: 'hidden',
            textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
  last: { display: 'flex', alignItems: 'center', gap: 6, minWidth: 0, fontSize: 11.5, color: 'var(--ui-text-tertiary)' },
  lastWhat: { fontFamily: MONO, fontSize: 11, color: 'var(--ui-text-secondary)', minWidth: 0, overflow: 'hidden',
              textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 },
  link: { display: 'inline-flex', alignItems: 'center', gap: 4, background: 'none', border: 0, padding: 0, cursor: 'pointer',
          font: 'inherit', fontSize: 11.5, color: 'var(--ui-text-tertiary)' },
  row: { display: 'flex', gap: 8, alignItems: 'baseline', fontSize: 12, color: 'var(--ui-text-secondary)' },
  actions: { display: 'flex', gap: 6, alignItems: 'center', justifyContent: 'flex-end' },
  empty: { color: 'var(--ui-text-tertiary)', fontSize: 12.5, lineHeight: 1.5 },
  foot: { display: 'flex', gap: 8, alignItems: 'flex-start', marginTop: 'auto', paddingTop: 10, fontSize: 11.5, lineHeight: 1.45,
          color: 'var(--ui-text-tertiary)', borderTop: '1px solid var(--ui-stroke-secondary)' },
  code: { fontFamily: MONO, fontSize: 11 }
}

const COVERAGE = [
  ['enforced', 'Enforced', 'good'],
  ['best_effort', 'Best effort', 'warn'],
  ['conservative', 'Blocked to be safe', 'warn'],
  ['not_covered', 'Not covered', 'muted']
]

function Coverage({ coverage }) {
  const rows = COVERAGE.filter(([k]) => (coverage?.[k] || []).length).map(([k, label, tone]) =>
    jsxs('div', { style: s.row, children: [
      jsx('span', { style: { flex: 'none', transform: 'translateY(-2px)' }, children: jsx(StatusDot, { tone }) }),
      jsxs('span', { children: [jsx('span', { style: { color: 'var(--ui-text-primary)' }, children: label }), ': ', coverage[k].join('; ')] })
    ] }, k))
  return jsx('div', { style: { display: 'flex', flexDirection: 'column', gap: 5, paddingTop: 2 }, children: rows })
}

function ModeBadge({ rule }) {
  return rule.action === 'ask'
    ? jsx(Badge, { variant: 'warn', children: 'Asks first' })
    : jsx(Badge, { variant: 'destructive', children: 'Blocks' })
}

function Disclosure({ open, onToggle, label }) {
  return jsxs('button', { type: 'button', style: s.link, 'aria-expanded': open, onClick: onToggle,
    children: [jsx(DisclosureCaret, { open }), label] })
}

function PendingCard({ rule }) {
  const [open, setOpen] = useState(false)
  return jsxs('div', {
    style: { ...s.card, ...s.pendingCard },
    children: [
      jsx('div', { style: s.quote, children: `“${rule.quote}”` }, 'q'),
      jsxs('div', { style: s.meta, children: [
        jsx('span', { children: 'Would' }),
        jsx(ModeBadge, { rule }),
        jsx('span', { style: s.target, title: rule.target, children: rule.target })
      ] }, 'm'),
      jsx(Disclosure, { open, onToggle: () => setOpen(!open), label: 'What this covers' }, 'd'),
      open ? jsx(Coverage, { coverage: rule.coverage }, 'c') : null,
      jsxs('div', { style: { ...s.actions, marginTop: 2 }, children: [
        jsx(Button, { variant: 'ghost', size: 'sm', onClick: () => act(rule.id, 'revoke'), children: 'Dismiss' }, 'n'),
        jsx(Button, { size: 'sm', onClick: () => act(rule.id, 'confirm'), children: 'Turn on' }, 'y')
      ] }, 'a')
    ]
  })
}

function ActiveCard({ rule, onRevoked }) {
  const [open, setOpen] = useState(false)
  const [sure, setSure] = useState(false)
  const last = rule.last
  return jsxs('div', {
    style: s.card,
    children: [
      jsx('div', { style: s.quote, children: `“${rule.quote}”` }, 'q'),
      jsxs('div', { style: s.meta, children: [
        jsx(ModeBadge, { rule }),
        jsx('span', { style: s.target, title: rule.target, children: rule.target }),
        rule.blocks ? jsx('span', { style: { marginLeft: 'auto', flex: 'none', fontSize: 11.5, color: 'var(--ui-text-tertiary)',
          fontVariantNumeric: 'tabular-nums' }, children: `${rule.blocks}× stopped` }) : null
      ] }, 'm'),
      last ? jsxs('div', { style: s.last, title: last.reason || '', children: [
        jsx('span', { style: { flex: 'none' }, children: last.event === 'asked' ? 'Asked about' : 'Last stopped' }),
        jsx('span', { style: s.lastWhat, children: last.what || last.tool }),
        jsx('span', { style: { flex: 'none', fontVariantNumeric: 'tabular-nums' }, children: ago(last.at) })
      ] }, 'l') : null,
      jsx(Disclosure, { open, onToggle: () => { setOpen(!open); setSure(false) }, label: 'Details' }, 'd'),
      open ? jsxs('div', { style: { display: 'flex', flexDirection: 'column', gap: 10 }, children: [
        jsx(Coverage, { coverage: rule.coverage }, 'c'),
        jsxs('div', { style: { ...s.actions, justifyContent: 'space-between' }, children: [
          jsx(SegmentedControl, {
            options: [{ id: 'block', label: 'Block' }, { id: 'ask', label: 'Ask first' }],
            value: rule.action === 'ask' ? 'ask' : 'block',
            onChange: (m) => setMode(rule.id, m)
          }, 'mode'),
          sure ? null : jsx(Button, { variant: 'ghost', size: 'sm', onClick: () => setSure(true), children: 'Revoke…' }, 'r')
        ] }, 'row'),
        sure ? jsxs('div', { style: s.actions, children: [
          jsx('span', { style: { ...s.empty, marginRight: 'auto' }, children: 'Stop enforcing this?' }, 'q'),
          jsx(Button, { variant: 'ghost', size: 'sm', onClick: () => setSure(false), children: 'Keep' }, 'n'),
          jsx(Button, { variant: 'destructive', size: 'sm', onClick: async () => { await act(rule.id, 'revoke'); onRevoked(rule) },
            children: 'Revoke rule' }, 'y')
        ] }, 'sure') : null
      ] }, 'x') : null
    ]
  })
}

function Section({ label, count, children }) {
  return jsxs('section', { style: { display: 'flex', flexDirection: 'column', gap: 8 }, children: [
    jsxs('div', { style: s.label, children: [label, count != null ? jsx('span', { style: { fontWeight: 500 }, children: `· ${count}` }) : null] }),
    children
  ] })
}

function Undo({ rule, onDone }) {
  useEffect(() => {
    const t = setTimeout(onDone, 8000)
    return () => clearTimeout(t)
  }, [rule.id])
  return jsxs('div', { style: { ...s.card, flexDirection: 'row', alignItems: 'center', padding: '8px 10px' }, children: [
    jsx('span', { style: { ...s.empty, flex: 1 }, children: `Revoked ${rule.id}. The agent can do this again.` }),
    jsx(Button, { variant: 'ghost', size: 'sm', onClick: async () => { await act(rule.id, 'confirm'); onDone() }, children: 'Undo' })
  ] })
}

function Activity({ recent }) {
  return jsx('div', { style: { display: 'flex', flexDirection: 'column', gap: 6 }, children: recent.map((e, i) =>
    jsxs('div', { style: { ...s.row, alignItems: 'center' }, title: e.reason || '', children: [
      jsx(StatusDot, { tone: e.event === 'asked' ? 'warn' : 'bad' }),
      jsx('span', { style: { ...s.code, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
        children: e.what || e.tool }),
      jsx(Badge, { variant: 'muted', size: 'xs', children: e.rule }),
      jsx('span', { style: { flex: 'none', width: 26, textAlign: 'right', color: 'var(--ui-text-tertiary)', fontSize: 11,
        fontVariantNumeric: 'tabular-nums' }, children: ago(e.at) })
    ] }, `${e.at}-${i}`)) })
}

function Pane() {
  const data = useRules()
  const [undo, setUndo] = useState(null)
  const pending = data.rules.filter((r) => r.status === 'proposed')
  const active = data.rules.filter((r) => r.status === 'active')
  return jsxs('div', {
    role: 'region', 'aria-label': 'Promises',
    style: s.pane,
    children: [
      jsxs('div', { style: s.head, children: [
        jsx(Shield, { size: 16, check: active.length > 0 }),
        jsx('span', { style: s.title, children: 'Promises' }),
        active.length ? jsxs('span', { style: s.stats, children: [
          jsx('span', { children: `${active.length} on` }),
          jsx('span', { children: `${data.blocked_today} stopped today` })
        ] }) : null
      ] }, 'h'),
      data.enforcement_mode === 'strict' ? jsxs('div', { style: s.card, children: [
        jsx(Badge, { variant: 'muted', children: 'Strict · read-only' }),
        jsx('span', { style: s.empty, children: 'Shell, code, writes and unknown tools are blocked. Change this with /promise strict off.' })
      ] }, 'strict') : null,
      data.error ? jsx('div', { style: s.empty, children: data.error }, 'e') : null,
      pending.length ? jsx(Section, { label: 'Waiting for your OK', count: pending.length,
        children: pending.map((r) => jsx(PendingCard, { rule: r }, r.id)) }, 'p') : null,
      undo ? jsx(Undo, { rule: undo, onDone: () => setUndo(null) }, 'u') : null,
      jsx(Section, { label: 'Active', count: active.length, children: active.length
        ? active.map((r) => jsx(ActiveCard, { rule: r, onRevoked: setUndo }, r.id))
        : jsxs('div', { style: s.empty, children: [
            'No rules yet. Say one in chat, like ',
            jsx('span', { style: { color: 'var(--ui-text-secondary)' }, children: '“never touch the prod folder”' }),
            ' or ',
            jsx('span', { style: { color: 'var(--ui-text-secondary)' }, children: '“don’t force push”' }),
            '. It shows up here for you to turn on.'
          ] }) }, 'a'),
      data.recent.length ? jsx(Section, { label: 'Recent activity', children: jsx(Activity, { recent: data.recent }) }, 'r') : null,
      jsxs('div', { style: s.foot, children: [
        jsx('span', { style: { paddingTop: 1 }, children: jsx(Shield, { size: 12 }) }),
        jsxs('span', { children: ['Checked on every tool call, outside the model. Only you can change these: here, or with ',
          jsx('span', { style: s.code, children: '/promise' }), ' in chat.'] })
      ] }, 'f')
    ]
  })
}

function ago(at) {
  const sec = Math.max(0, Math.round(Date.now() / 1000 - at))
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  if (sec < 86400) return `${Math.round(sec / 3600)}h`
  return `${Math.round(sec / 86400)}d`
}

function Chip() {
  const data = useRules()
  const active = data.rules.filter((r) => r.status === 'active').length
  const pending = data.rules.filter((r) => r.status === 'proposed').length
  const strict = data.enforcement_mode === 'strict'
  if (!active && !pending && !strict) return null
  return jsx(Tip, {
    label: `${strict ? 'Strict read-only · ' : ''}${active} active rule${active === 1 ? '' : 's'} · ${data.blocked_today} stopped today${pending ? ` · ${pending} waiting for your OK` : ''}`,
    children: jsxs('span', {
      className: 'inline-flex h-full items-center gap-1 px-1.5 text-[0.6875rem]',
      style: { color: pending ? 'var(--ui-accent)' : 'var(--ui-text-tertiary)', fontVariantNumeric: 'tabular-nums' },
      children: [jsx(Shield, { size: 12, check: !pending }), jsx('span', { children: strict ? 'Strict' : pending ? `${active} · ${pending} new` : String(active) })]
    })
  })
}

export default {
  id: 'promise-keeper',
  name: 'Promise Keeper',
  register(ctx) {
    rest = ctx.rest
    ctx.register({ id: 'pane', area: 'panes', title: 'Promises', data: { placement: 'right', width: '340px' }, render: () => jsx(Pane, {}) })
    ctx.register({ id: 'chip', area: STATUSBAR_AREAS.right, order: 110, render: () => jsx(Chip, {}) })
  }
}
