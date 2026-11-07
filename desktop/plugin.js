/**
 * Promise Keeper — Desktop half.
 *
 * A "Promises" pane: rules waiting for your OK (with your exact words and an honest
 * coverage list), active rules with how often they blocked something, and recent blocks.
 * Plus a status-bar chip. Loaded uncompiled, so no JSX; theme tokens only.
 */

import { STATUSBAR_AREAS, Button, Tip } from '@hermes/plugin-sdk'
import { jsx, jsxs } from 'react/jsx-runtime'
import { useEffect, useState } from 'react'

const POLL_MS = 3000
const SHIELD = 'M12 2.5 4.5 5.4v6.1c0 4.6 3.2 8.6 7.5 10 4.3-1.4 7.5-5.4 7.5-10V5.4L12 2.5Z'

let rest = null
const listeners = new Set()
let snapshot = { rules: [], recent: [], blocked_today: 0, error: null }

async function refresh() {
  if (!rest) return
  try {
    snapshot = { ...(await rest('/rules')), error: null }
  } catch (e) {
    snapshot = { ...snapshot, error: 'Promise Keeper backend is not enabled for this profile.' }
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

async function act(id, verb) {
  await rest(`/rules/${encodeURIComponent(id)}/${verb}`, { method: 'POST' })
  await refresh()
}

function Shield({ size = 14 }) {
  return jsx('svg', {
    width: size, height: size, viewBox: '0 0 24 24', 'aria-hidden': 'true',
    children: jsx('path', { d: SHIELD, fill: 'none', stroke: 'currentColor', strokeWidth: 1.8, strokeLinejoin: 'round' })
  })
}

const s = {
  pane: { display: 'flex', flexDirection: 'column', gap: 16, padding: '14px 14px 20px', height: '100%', overflowY: 'auto',
          color: 'var(--ui-text-primary)', fontSize: 13, lineHeight: 1.45 },
  head: { display: 'flex', alignItems: 'center', gap: 8 },
  title: { fontSize: 14, fontWeight: 600 },
  sub: { color: 'var(--ui-text-tertiary)', fontSize: 12 },
  label: { fontSize: 11, fontWeight: 600, letterSpacing: 0.4, textTransform: 'uppercase', color: 'var(--ui-text-tertiary)' },
  card: { borderWidth: 1, borderStyle: 'solid', borderRadius: 10, padding: 12, display: 'flex', flexDirection: 'column', gap: 8 },
  quote: { fontSize: 13.5, color: 'var(--ui-text-primary)', borderLeft: '2px solid var(--ui-stroke-primary)', paddingLeft: 10 },
  meta: { display: 'flex', alignItems: 'center', gap: 8, color: 'var(--ui-text-secondary)', fontSize: 12 },
  row: { display: 'flex', gap: 8, alignItems: 'baseline', fontSize: 12, color: 'var(--ui-text-secondary)' },
  dot: (c) => ({ width: 6, height: 6, borderRadius: 3, background: c, flex: 'none', transform: 'translateY(-1px)' }),
  actions: { display: 'flex', gap: 8, justifyContent: 'flex-end' },
  empty: { color: 'var(--ui-text-tertiary)', fontSize: 12.5, padding: '6px 0' },
  mono: { fontFamily: 'var(--ui-font-mono, ui-monospace, monospace)', fontSize: 11.5 }
}

const COVERAGE = [
  ['enforced', 'Enforced', 'var(--ui-green)'],
  ['best_effort', 'Best effort', 'var(--ui-yellow)'],
  ['conservative', 'Blocked to be safe', 'var(--ui-yellow)'],
  ['not_covered', 'Not covered', 'var(--ui-text-quaternary)']
]

function Coverage({ coverage }) {
  const rows = COVERAGE.filter(([k]) => (coverage?.[k] || []).length).map(([k, label, color]) =>
    jsxs('div', { style: s.row, children: [jsx('span', { style: s.dot(color) }),
      jsxs('span', { children: [jsx('span', { style: { color: 'var(--ui-text-primary)' }, children: label }), ' — ',
        coverage[k].join('; ')] })] }, k))
  return jsx('div', { style: { display: 'flex', flexDirection: 'column', gap: 5 }, children: rows })
}

function RuleCard({ rule }) {
  const [sure, setSure] = useState(false)
  const pending = rule.status === 'proposed'
  const small = { size: 'xs' }
  return jsxs('div', {
    style: { ...s.card, borderColor: pending ? 'var(--ui-accent)' : 'var(--ui-stroke-secondary)' },
    children: [
      jsx('div', { style: s.quote, children: `“${rule.quote}”` }),
      jsxs('div', { style: s.meta, children: [jsx('span', { style: { flex: 'none', display: 'inline-flex' }, children: jsx(Shield, { size: 12 }) }),
        jsx('span', { style: { flex: 1, minWidth: 0 }, children: rule.summary }),
        rule.blocks ? jsx('span', { style: { flex: 'none', whiteSpace: 'nowrap', ...s.mono }, children: `${rule.blocks} blocked` }) : null,
        !pending && !sure ? jsx(Button, { ...small, variant: 'ghost', onClick: () => setSure(true), children: 'Revoke…' }, 'r') : null] }),
      pending ? jsx(Coverage, { coverage: rule.coverage }) : null,
      pending || sure ? jsxs('div', {
        style: s.actions,
        children: pending
          ? [jsx(Button, { variant: 'ghost', onClick: () => act(rule.id, 'revoke'), children: 'Dismiss' }, 'd'),
             jsx(Button, { onClick: () => act(rule.id, 'confirm'), children: 'Turn on' }, 'c')]
          : [jsx('span', { style: { ...s.sub, marginRight: 'auto', alignSelf: 'center' }, children: 'Stop enforcing this?' }, 'q'),
             jsx(Button, { variant: 'ghost', onClick: () => setSure(false), children: 'Keep' }, 'n'),
             jsx(Button, { variant: 'destructive', onClick: () => act(rule.id, 'revoke'), children: 'Revoke rule' }, 'y')]
      }) : null
    ]
  })
}

function Section({ label, children }) {
  return jsxs('section', { style: { display: 'flex', flexDirection: 'column', gap: 8 }, children: [jsx('div', { style: s.label, children: label }), children] })
}

function Pane() {
  const data = useRules()
  const pending = data.rules.filter((r) => r.status === 'proposed')
  const active = data.rules.filter((r) => r.status === 'active')
  return jsxs('div', {
    style: s.pane,
    children: [
      jsxs('div', { children: [
        jsxs('div', { style: s.head, children: [jsx(Shield, { size: 16 }), jsx('span', { style: s.title, children: 'Promises' })] }),
        jsx('div', { style: s.sub, children: 'Rules you gave Hermes, checked on every tool call. Only you can change them.' })
      ] }),
      data.error ? jsx('div', { style: s.empty, children: data.error }) : null,
      pending.length ? jsx(Section, { label: `Waiting for your OK · ${pending.length}`, children: pending.map((r) => jsx(RuleCard, { rule: r }, r.id)) }) : null,
      jsx(Section, { label: `Active · ${active.length}`, children: active.length
        ? active.map((r) => jsx(RuleCard, { rule: r }, r.id))
        : jsx('div', { style: s.empty, children: 'No rules yet. Tell Hermes one, like “never touch the prod folder”.' }) }),
      data.recent.length ? jsx(Section, { label: 'Recent blocks', children: data.recent.map((e, i) =>
        jsxs('div', { style: s.row, title: e.reason || '', children: [jsx('span', { style: s.dot(e.event === 'asked' ? 'var(--ui-yellow)' : 'var(--ui-red)') }),
          jsx('span', { style: { ...s.mono, flex: 'none' }, children: e.rule }),
          jsx('span', { style: { flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', ...s.mono },
            children: e.what || e.tool }),
          jsx('span', { style: { flex: 'none', ...s.mono, color: 'var(--ui-text-tertiary)' }, children: ago(e.at) })] }, i)) }) : null
    ]
  })
}

function ago(at) {
  const sec = Math.max(0, Math.round(Date.now() / 1000 - at))
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.round(sec / 60)}m`
  return `${Math.round(sec / 3600)}h`
}

function Chip() {
  const data = useRules()
  const active = data.rules.filter((r) => r.status === 'active').length
  const pending = data.rules.filter((r) => r.status === 'proposed').length
  if (!active && !pending) return null
  return jsx(Tip, {
    label: `${active} active rule${active === 1 ? '' : 's'} · ${data.blocked_today} blocked today${pending ? ` · ${pending} waiting for you` : ''}`,
    children: jsxs('span', {
      className: 'inline-flex h-full items-center gap-1 px-1.5 text-[0.6875rem]',
      style: { color: pending ? 'var(--ui-accent)' : 'var(--ui-text-tertiary)', fontVariantNumeric: 'tabular-nums' },
      children: [jsx(Shield, { size: 12 }), jsx('span', { children: pending ? `${active} · ${pending} new` : String(active) })]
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
