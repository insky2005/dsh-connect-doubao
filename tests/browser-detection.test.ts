/**
 * Browser detection and spawned-browser cleanup.
 *
 * The bug these lock down (issue #59): `browserCandidates` only knew Windows
 * paths, so on macOS `findBrowser()` always returned undefined and sign-in died
 * with "没找到 Chrome 或 Edge" even when Chrome was installed.
 */
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { describe, expect, it } from 'vitest'
import { browserCandidates, terminate } from '../src/doubao-auth-browser.ts'

describe('browserCandidates on macOS', () => {
  const home = '/Users/alice'
  const candidates = browserCandidates({ HOME: home }, 'darwin')

  it('finds system-wide Chrome and Edge app bundles', () => {
    expect(candidates).toContain('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
    expect(candidates).toContain('/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge')
  })

  it('finds per-user installs under ~/Applications', () => {
    expect(candidates).toContain('/Users/alice/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
    expect(candidates).toContain('/Users/alice/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge')
  })

  it('also covers other Chromium browsers', () => {
    expect(candidates).toContain('/Applications/Chromium.app/Contents/MacOS/Chromium')
    expect(candidates).toContain('/Applications/Brave Browser.app/Contents/MacOS/Brave Browser')
  })

  it('never returns Windows executables on macOS', () => {
    expect(candidates.some((candidate) => candidate.endsWith('.exe'))).toBe(false)
  })
})

describe('terminate', () => {
  it('closes the spawned browser process on every platform', async () => {
    const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 60_000)'], { stdio: 'ignore' })
    const exited = once(child, 'exit')
    let timer: ReturnType<typeof setTimeout> | undefined
    const timeout = new Promise<'timeout'>((resolve) => {
      timer = setTimeout(() => resolve('timeout'), 5_000)
    })
    try {
      terminate(child)
      const result = await Promise.race([exited.then(() => 'exited' as const), timeout])
      expect(result).toBe('exited')
    } finally {
      clearTimeout(timer)
      if (child.exitCode === null) child.kill('SIGKILL')
    }
  })
})
