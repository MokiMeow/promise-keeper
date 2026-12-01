// Load the REAL desktop/plugin.js (only the SDK import is swapped for a stub),
// mount it in jsdom against the real backend, click its buttons, write HTML snapshots.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import path from 'node:path'
import { JSDOM } from 'jsdom'

const pluginFile = process.argv[2]
const outDir = process.argv[3]
const expectStrict = process.argv.includes('--strict')
mkdirSync(outDir, { recursive: true })

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', { pretendToBeVisual: true })
globalThis.window = dom.window
globalThis.document = dom.window.document

globalThis.IS_REACT_ACT_ENVIRONMENT = true

const React = await import('react')
const { createRoot } = await import('react-dom/client')
const { act } = await import('react')

// Stub SDK: same names and props as apps/desktop/src/sdk (Button variant, Tip label).
const sdkPath = path.join(outDir, 'sdk-stub.mjs')
writeFileSync(sdkPath, `
import { createElement as h } from 'react'
export const STATUSBAR_AREAS = { left: 'statusBar.left', right: 'statusBar.right' }
export function Button({ variant = 'default', children, ...rest }) { return h('button', { 'data-variant': variant, ...rest }, children) }
export function Tip({ label, children }) { return h('span', { 'data-tip': typeof label === 'string' ? label : '' }, children) }
export function Badge({ variant, size, children }) { return h('span', { 'data-variant': variant, 'data-size': size }, children) }
export function StatusDot({ tone }) { return h('span', { 'data-tone': tone, 'aria-hidden': true }) }
export function DisclosureCaret({ open }) { return h('span', { 'data-open': open, 'aria-hidden': true }) }
export function SegmentedControl({ options, value, onChange }) {
  return h('div', null, options.map(({ id, label }) =>
    h('button', { key: id, type: 'button', 'aria-pressed': value === id, onClick: () => onChange(id) }, label)))
}
`)
const src = readFileSync(pluginFile, 'utf8').replace("'@hermes/plugin-sdk'", JSON.stringify(pathToFileURL(sdkPath).href))
const modPath = path.join(outDir, 'plugin.under-test.mjs')
writeFileSync(modPath, src.replace(/from 'react'/g, `from ${JSON.stringify(import.meta.resolve('react'))}`)
  .replace(/from 'react\/jsx-runtime'/g, `from ${JSON.stringify(import.meta.resolve('react/jsx-runtime'))}`))
const plugin = (await import(pathToFileURL(modPath).href)).default

const BASE = 'http://127.0.0.1:8765/api/plugins/promise-keeper'
const contributions = []
plugin.register({
  register: (c) => contributions.push(c),
  rest: async (p, opts = {}) => {
    const r = await fetch(BASE + p, { method: opts.method || 'GET' })
    if (!r.ok) throw new Error('HTTP ' + r.status)
    return r.json()
  }
})

const results = []
const check = (name, ok, detail = '') => { results.push([name, ok]); console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? '  [' + detail + ']' : '')) }
const settle = () => act(() => new Promise((r) => setTimeout(r, 400)))

check('registers a pane and a status-bar chip',
  contributions.some((c) => c.area === 'panes' && c.data?.placement === 'right') &&
  contributions.some((c) => c.area === 'statusBar.right'))

const pane = contributions.find((c) => c.area === 'panes')
const chip = contributions.find((c) => c.area === 'statusBar.right')
const root = createRoot(document.getElementById('root'))
await act(async () => root.render(React.createElement('div', null, pane.render(), React.createElement('footer', null, chip.render()))))
await settle()
const html = () => document.getElementById('root').innerHTML
const text = () => document.getElementById('root').textContent
const btn = (label) => [...document.querySelectorAll('button')].find((b) => b.textContent === label)
const activeCount = (n) => new RegExp('Active\\s*·\\s*' + n).test(text())
const backend = async () => (await fetch(BASE + '/rules')).json()
writeFileSync(path.join(outDir, 'pane-1.html'), html())

check('shows the waiting rule with the exact quote', text().includes('ask me before you change anything in migrations'))
await act(async () => btn('What this covers').click())
check('waiting card shows honest coverage', text().includes('Not covered') && text().includes('Enforced'))
check('shows both active rules', activeCount(2))
check('block counts per rule', text().includes('2× stopped') && text().includes('1× stopped'))
check('recent blocks listed', (text().match(/R1|R2/g) || []).length >= 3)
check('chip shows mode or counts', text().includes(expectStrict ? 'Strict' : '2 · 1 new'),
  document.querySelector('[data-tip]')?.getAttribute('data-tip'))
check('strict status matches the backend', text().includes('Strict · read-only') === expectStrict &&
  (await backend()).enforcement_mode === (expectStrict ? 'strict' : 'standard'))

await act(async () => btn('Turn on').click())
await settle()
check('Turn on activates the rule', activeCount(3) && !text().includes('Waiting for your OK'))
check('confirmation is persisted by the real backend', (await backend()).rules.find((r) => r.id === 'R3')?.status === 'active')
writeFileSync(path.join(outDir, 'pane-2.html'), html())

await act(async () => btn('Details').click())
await act(async () => btn('Ask first').click())
await settle()
check('Ask first updates the stored mode', (await backend()).rules.find((r) => r.id === 'R1')?.action === 'ask')
await act(async () => btn('Block').click())
await settle()
check('Block restores the stored mode', (await backend()).rules.find((r) => r.id === 'R1')?.action === 'block')
await act(async () => btn('Revoke…').click())
check('Revoke asks for a second click', !!btn('Revoke rule') && !!btn('Keep'))
await act(async () => btn('Keep').click())
check('Keep cancels', !btn('Revoke rule'))
await act(async () => btn('Revoke…').click())
await act(async () => btn('Revoke rule').click())
await settle()
check('Revoke rule removes it', activeCount(2))
check('revocation is persisted by the real backend', !(await backend()).rules.some((r) => r.id === 'R1'))
writeFileSync(path.join(outDir, 'pane-3.html'), html())

await act(async () => btn('Undo').click())
await settle()
check('Undo restores the rule', activeCount(3) && (await backend()).rules.find((r) => r.id === 'R1')?.status === 'active')
await act(async () => root.unmount())
const failed = results.filter(([, ok]) => !ok)
console.log(`\n${results.length - failed.length}/${results.length} passed`)
process.exit(failed.length ? 1 : 0)
