import { describe, expect, it, vi } from 'vitest'
import { PassThrough } from 'node:stream'
import { watchStdinClose } from './stdin-watch'

vi.mock('./utils', () => ({ log: vi.fn() }))

const mockedFs = vi.hoisted(() => ({ fstatSync: vi.fn() }))
vi.mock('node:fs', () => mockedFs)

const stats = (kind: 'pipe' | 'socket' | 'tty' | 'null') => ({
  isFIFO: () => kind === 'pipe',
  isSocket: () => kind === 'socket',
})

const tick = () => new Promise((resolve) => setImmediate(resolve))

describe('watchStdinClose', () => {
  it('Scenario: The host closes stdin before the proxy is running', async () => {
    // Given a stream being watched
    const stdin = new PassThrough()
    const onClosed = vi.fn()
    watchStdinClose(onClosed, stdin)

    // When the host ends it
    stdin.end()
    await tick()

    // Then the caller is told, once
    expect(onClosed).toHaveBeenCalledTimes(1)
  })

  it('Scenario: A stream that is destroyed without ending is a closed stdin too', async () => {
    const stdin = new PassThrough()
    const onClosed = vi.fn()
    watchStdinClose(onClosed, stdin)

    stdin.destroy()
    await tick()

    expect(onClosed).toHaveBeenCalledTimes(1)
  })

  it('Scenario: Nothing the host sent is lost, and it reaches the transport that starts next', async () => {
    // Given a host that sends before the proxy is ready to read
    const stdin = new PassThrough()
    const watch = watchStdinClose(vi.fn(), stdin)
    stdin.write('{"id":0}\n')
    stdin.write('{"id":1}\n')
    await tick()

    // When the watch is handed off and a reader attaches the way the local transport does
    watch.handOff()
    const received: string[] = []
    stdin.on('data', (chunk) => received.push(String(chunk)))
    stdin.resume()
    await tick()

    // Then it sees everything, in order
    expect(received.join('')).toBe('{"id":0}\n{"id":1}\n')
  })

  it('Scenario: Closing stdin after the hand-off is the running proxy business, not this watch', async () => {
    const stdin = new PassThrough()
    const onClosed = vi.fn()
    const watch = watchStdinClose(onClosed, stdin)

    watch.handOff()
    stdin.resume()
    stdin.end()
    await tick()

    expect(onClosed).not.toHaveBeenCalled()
  })

  it.each(['pipe', 'socket'] as const)('Scenario: The process stdin is watched when it is a %s', (kind) => {
    mockedFs.fstatSync.mockReturnValue(stats(kind))
    const before = process.stdin.listenerCount('data')

    const watch = watchStdinClose(vi.fn())
    expect(process.stdin.listenerCount('data')).toBe(before + 1)

    watch.handOff()
    expect(process.stdin.listenerCount('data')).toBe(before)
  })

  it.each(['tty', 'null'] as const)('Scenario: The process stdin is left alone when it is a terminal or /dev/null (%s)', (kind) => {
    // A terminal ends on Ctrl-D, and /dev/null ends at once, which is how a cron job or a container
    // started without -i signs in and leaves its tokens behind
    mockedFs.fstatSync.mockReturnValue(stats(kind))
    const before = process.stdin.listenerCount('data')

    watchStdinClose(vi.fn())

    expect(process.stdin.listenerCount('data')).toBe(before)
  })

  it('Scenario: Stdin that cannot be inspected is left alone', () => {
    mockedFs.fstatSync.mockImplementation(() => {
      throw new Error('EBADF')
    })
    const before = process.stdin.listenerCount('data')

    watchStdinClose(vi.fn())

    expect(process.stdin.listenerCount('data')).toBe(before)
  })
})
