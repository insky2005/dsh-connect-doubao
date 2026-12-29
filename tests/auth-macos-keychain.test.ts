/**
 * macOS credential sealing: the session file is AES-256-GCM encrypted and its
 * random key lives in the login Keychain (via the absolute /usr/bin/security).
 *
 * The Keychain itself is mocked so tests never touch the developer's real
 * keychain; process.platform is switched to darwin so these run on every OS.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  items: new Map<string, string>(),
  calls: [] as string[][],
  mode: 'ok' as 'ok' | 'fail' | 'error',
}))

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>()
  return {
    ...actual,
    spawnSync: vi.fn((file: string, args: string[]) => {
      h.calls.push([file, ...args])
      if (h.mode === 'fail') return { status: 1, stdout: '', stderr: 'keychain locked', error: undefined }
      if (h.mode === 'error') return { status: null, stdout: '', stderr: '', error: new Error('spawn blocked') }
      const op = args[0]
      const flag = (name: string): string => args[args.indexOf(name) + 1] ?? ''
      if (op === 'find-generic-password') {
        const key = h.items.get(`${flag('-s')}|${flag('-a')}`)
        if (key === undefined) return { status: 44, stdout: '', stderr: 'The specified item could not be found', error: undefined }
        return { status: 0, stdout: `${key}\n`, stderr: '', error: undefined }
      }
      if (op === 'add-generic-password') {
        h.items.set(`${flag('-s')}|${flag('-a')}`, flag('-w'))
        return { status: 0, stdout: '', stderr: '', error: undefined }
      }
      if (op === 'delete-generic-password') {
        const removed = h.items.delete(`${flag('-s')}|${flag('-a')}`)
        return removed
          ? { status: 0, stdout: '', stderr: '', error: undefined }
          : { status: 44, stdout: '', stderr: 'not found', error: undefined }
      }
      return { status: 1, stdout: '', stderr: `unexpected op ${String(op)}`, error: undefined }
    }),
  }
})

import {
  CORE_AUTH_COOKIE_NAMES,
  clearBrowserCredentials,
  clearCredentialCache,
  invalidateCredentialCache,
  loadBrowserCredentials,
  loadDoubaoCredentials,
  saveBrowserCredentials,
} from '../src/doubao-auth.ts'

const originalPlatform = process.platform
const savedHome = process.env.HOME
const savedUserProfile = process.env.USERPROFILE
let home = ''

function credentialFile(): string {
  return join(home, '.dsh', 'doubao-credentials-browser.dpapi')
}

function samplePairs(): Map<string, string> {
  return new Map(CORE_AUTH_COOKIE_NAMES.map((name) => [name, `secret-${name}`]))
}

beforeEach(() => {
  Object.defineProperty(process, 'platform', { value: 'darwin', configurable: true })
  home = mkdtempSync(join(tmpdir(), 'dsh-doubao-keychain-'))
  process.env.HOME = home
  process.env.USERPROFILE = home
  h.items.clear()
  h.calls.length = 0
  h.mode = 'ok'
  invalidateCredentialCache()
})

afterEach(() => {
  clearCredentialCache()
  Object.defineProperty(process, 'platform', { value: originalPlatform, configurable: true })
  if (savedHome === undefined) delete process.env.HOME
  else process.env.HOME = savedHome
  if (savedUserProfile === undefined) delete process.env.USERPROFILE
  else process.env.USERPROFILE = savedUserProfile
  rmSync(home, { recursive: true, force: true })
  h.items.clear()
  vi.clearAllMocks()
})

describe('macOS Keychain credential sealing', () => {
  it('encrypts the cookie file and keeps only a random key in the Keychain', () => {
    saveBrowserCredentials(samplePairs())
    const raw = readFileSync(credentialFile())
    expect(raw.toString('utf8')).not.toContain('secret-sessionid')
    expect(raw.includes(Buffer.from('sessionid'))).toBe(false)
    expect(h.items.size).toBe(1)
    const stored = [...h.items.values()][0]!
    expect(Buffer.from(stored, 'base64').length).toBe(32)
    // The cookie payload must never travel through argv.
    expect(h.calls.flat().join('\u0000')).not.toContain('secret-sessionid')
    expect(h.calls.some(([file, op]) => file === '/usr/bin/security' && op === 'add-generic-password')).toBe(true)
    const loaded = loadBrowserCredentials()
    expect(loaded?.ok).toBe(true)
    expect(loaded?.pairs.get('sessionid')).toBe('secret-sessionid')
  })

  it('reuses the existing Keychain key on later saves', () => {
    saveBrowserCredentials(samplePairs())
    const rotated = samplePairs()
    rotated.set('sessionid', 'rotated')
    saveBrowserCredentials(rotated)
    expect(h.calls.filter(([, op]) => op === 'add-generic-password')).toHaveLength(1)
    const loaded = loadBrowserCredentials()
    expect(loaded?.pairs.get('sessionid')).toBe('rotated')
  })

  it('reports a tampered sealed file as unreadable instead of returning a session', () => {
    saveBrowserCredentials(samplePairs())
    const path = credentialFile()
    const raw = readFileSync(path)
    raw[raw.length - 1] = raw[raw.length - 1]! ^ 0xff
    writeFileSync(path, raw)
    invalidateCredentialCache()
    const result = loadDoubaoCredentials({ force: true })
    expect(result.ok).toBe(false)
    expect(result.reason).toContain('无法解密')
  })

  it('reports a wrong-format file as unreadable without touching the Keychain', () => {
    mkdirSync(join(home, '.dsh'), { recursive: true })
    writeFileSync(credentialFile(), 'not-a-mac-sealed-file')
    h.calls.length = 0
    invalidateCredentialCache()
    const result = loadDoubaoCredentials({ force: true })
    expect(result.ok).toBe(false)
    expect(result.reason).toContain('无法解密')
    expect(h.calls).toHaveLength(0)
  })

  it('surfaces a Keychain failure on save without leaking the cookie payload', () => {
    h.mode = 'fail'
    expect(() => saveBrowserCredentials(samplePairs())).toThrow(/macOS Keychain/)
    try {
      saveBrowserCredentials(samplePairs())
    } catch (error) {
      expect(String(error)).not.toContain('secret-sessionid')
      expect(String(error)).toContain('keychain locked')
    }
  })

  it('removes both the file and the Keychain key on clear', () => {
    saveBrowserCredentials(samplePairs())
    expect(h.items.size).toBe(1)
    clearBrowserCredentials()
    expect(existsSync(credentialFile())).toBe(false)
    expect(h.items.size).toBe(0)
    invalidateCredentialCache()
    const result = loadDoubaoCredentials({ force: true })
    expect(result.ok).toBe(false)
    expect(result.reason).toContain('还没有浏览器登录态')
  })
})
