import { fstatSync } from 'node:fs'
import type { Readable } from 'node:stream'
import { log } from './utils'

/**
 * Notices the host going away while the proxy is still starting up.
 *
 * The MCP stdio binding has a server exit when its standard input closes, and `setupSignalHandlers`
 * does that once the proxy is running. Before that, nothing reads stdin: the local transport is only
 * started after the remote connection is up, and a first sign-in can sit in that gap for as long as
 * the person takes to finish it. A host that goes away in the meantime - it quit, it crashed, it
 * closed our stdin and moved on - leaves the process behind, still holding the callback port. The
 * next instance for the same server finds that port taken, takes the other instance for a sign-in
 * that is under way, and opens no tab of its own.
 *
 * Reading stdin to see it end would consume whatever the host has already sent, which the local
 * transport has to see later. So what arrives is held, and handed back with `handOff` just before
 * that transport starts.
 *
 * Only a pipe or a socket is watched. Those are what a host connects to a server it spawns. A
 * terminal ends on Ctrl-D, which has never meant "stop signing in", and `/dev/null` - a container
 * started without `-i`, signing in once to leave tokens behind - ends immediately. Cron and CI
 * runners start a process on a pipe that is already closed, which is why `runProxy` does not watch
 * the sign-ins they run: the ones that bind no callback port.
 */
interface StdinWatch {
  /** Stops watching and puts back what was read, ready for the local transport to start. */
  handOff(): void
}

const NOT_WATCHING: StdinWatch = { handOff() {} }

/** Whether this process's stdin is the kind of stream a host closes to say it is finished. */
function isHostPipe(): boolean {
  try {
    const stats = fstatSync(0)
    return stats.isFIFO() || stats.isSocket()
  } catch {
    return false
  }
}

/**
 * @param onClosed Called once if stdin ends before `handOff` is called
 * @param stdin The stream to watch; anything but the process's own stdin is always watched
 */
export function watchStdinClose(onClosed: () => void, stdin: Readable = process.stdin): StdinWatch {
  if (stdin === process.stdin && !isHostPipe()) return NOT_WATCHING

  const held: Buffer[] = []
  const onData = (chunk: Buffer | string) => {
    held.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk)
  }
  const stop = () => {
    stdin.off('data', onData)
    stdin.off('end', onEnd)
    stdin.off('close', onEnd)
  }
  const onEnd = () => {
    stop()
    log('The host closed standard input before the proxy was running; shutting down')
    onClosed()
  }

  stdin.on('data', onData)
  stdin.once('end', onEnd)
  stdin.once('close', onEnd)

  return {
    handOff() {
      stop()
      // Paused so nothing is emitted to nobody, then refilled: the transport's own `data` listener
      // and the `resume()` in `setupSignalHandlers` pick the stream up from here
      stdin.pause()
      if (held.length > 0) stdin.unshift(Buffer.concat(held))
      held.length = 0
    },
  }
}
