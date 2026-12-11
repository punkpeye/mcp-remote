import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { spawn, type ChildProcess } from 'child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import path from 'path'
import { fileURLToPath } from 'url'
import { startOAuthSimulator, type OAuthSimulator } from './oauth-simulator/server'

const here = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(here, '..')

/**
 * What a host that goes away mid sign-in leaves behind.
 *
 * The stdio binding has a server exit when its standard input closes. That held once the proxy was
 * running, but not while the first sign-in was pending: nothing read stdin yet, so the instance
 * outlived its host, kept the callback port, and made the next instance for the same server wait on
 * a sign-in nobody was running.
 */
describe('a host that closes stdin during the first sign-in', () => {
  let auth: OAuthSimulator
  let configDir: string
  const children: ChildProcess[] = []

  beforeEach(async () => {
    auth = await startOAuthSimulator()
    configDir = mkdtempSync(path.join(tmpdir(), 'mcp-remote-stdin-'))
  })

  afterEach(async () => {
    for (const child of children.splice(0)) child.kill('SIGKILL')
    await auth?.close()
    rmSync(configDir, { recursive: true, force: true })
  })

  function startInstance(): {
    child: ChildProcess
    tabs: () => number
    firstTabUrl: () => string
    exited: () => Promise<number | null>
  } {
    const tabLog = path.join(configDir, 'tabs.log')
    if (!existsSync(tabLog)) writeFileSync(tabLog, '')
    // `node --import tsx` rather than the `tsx` launcher, so that killing this pid kills the instance
    const child = spawn(
      process.execPath,
      ['--import', 'tsx', path.join(repoRoot, 'src/proxy.ts'), `${auth.url}/mcp`, '--transport', 'http-only'],
      {
        cwd: repoRoot,
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
          ...process.env,
          MCP_REMOTE_CONFIG_DIR: configDir,
          MCP_TEST_TAB_LOG: tabLog,
          // The tab is recorded but never completed: the person has not signed in
          MCP_TEST_TABS_APPROVED_EXTERNALLY: '1',
          NODE_OPTIONS: `--import ${new URL(`file://${path.join(here, 'oauth-simulator/browser-hook.mjs')}`).href}`,
        },
      },
    )
    children.push(child)
    const exited = new Promise<number | null>((resolve) => child.once('exit', (code) => resolve(code)))
    const tabs = () => readFileSync(tabLog, 'utf-8').split('\n').filter(Boolean).length
    const firstTabUrl = () => readFileSync(tabLog, 'utf-8').split('\n').find(Boolean)!.split(' ').slice(2).join(' ')
    return { child, tabs, firstTabUrl, exited: () => exited }
  }

  async function until(condition: () => boolean, timeoutMs: number): Promise<boolean> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (condition()) return true
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    return condition()
  }

  it('exits instead of holding the callback port for a sign-in nobody is running', async () => {
    const instance = startInstance()
    expect(await until(() => instance.tabs() === 1, 30_000)).toBe(true)

    // The host goes away without signalling: it quit, or crashed, and its pipes were closed
    instance.child.stdin!.end()

    const outcome = await Promise.race([
      instance.exited().then(() => 'exited'),
      new Promise((resolve) => setTimeout(() => resolve('still running'), 10_000)),
    ])
    expect(outcome).toBe('exited')
  }, 60_000)

  it('still answers what the host sent while the sign-in was pending', async () => {
    const instance = startInstance()
    let stdout = ''
    instance.child.stdout!.on('data', (chunk) => (stdout += String(chunk)))
    expect(await until(() => instance.tabs() === 1, 30_000)).toBe(true)

    // A host sends its handshake as soon as it has started the server, long before anyone has signed in
    instance.child.stdin!.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 0,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test-host', version: '1.0.0' } },
      }) + '\n',
    )

    // The person finishes signing in
    await auth.completeAuthorization(instance.firstTabUrl())

    expect(await until(() => stdout.includes('"id":0'), 20_000)).toBe(true)
    expect(JSON.parse(stdout.split('\n').find((line) => line.includes('"id":0'))!).result.serverInfo).toBeDefined()
  }, 60_000)
})
