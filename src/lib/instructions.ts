import { readFile } from 'node:fs/promises'
import path from 'node:path'

/**
 * Instructions the person running mcp-remote wants the local client to receive, read from the file
 * named with `--instructions-file`.
 *
 * An MCP server describes how to use it in the `instructions` field of its `initialize` result, and
 * a client hands that text to the model. Whoever runs the proxy often knows things the server does
 * not - which of its tools are worth reaching for in this deployment, which conventions a team has
 * settled on - and has no way to say so short of changing the server. This puts their text into the
 * same field, on the way through.
 *
 * Global for the same reason the header command is: it is one decision the command line already
 * made, and the two places that answer a handshake - a forwarded `initialize` result and the one
 * synthesized for a 2026-07-28 server - are a long way from where the arguments are read.
 */
let localInstructions: string | undefined

type Logger = (message: string, ...rest: unknown[]) => void

/**
 * Reads `--instructions-file <path>` out of the arguments, and remembers what the file says.
 *
 * The flag and its value are removed from `args`, as `--header-file` is, so a path can never be
 * mistaken for the callback port. Parsing again without the flag clears what an earlier parse
 * loaded.
 *
 * A file named but unreadable is fatal, as a header file is: carrying on would start a session
 * without the guidance it was configured to have, and nothing would say so. An empty file is only
 * worth a warning, since there is nothing in it to lose.
 *
 * @param args The command line arguments, which this removes the flag from
 * @param log Where to report what was loaded
 */
export async function loadInstructionsFile(args: string[], log: Logger = () => {}): Promise<void> {
  localInstructions = undefined

  const flagIndex = args.indexOf('--instructions-file')
  if (flagIndex === -1) return

  const value = args[flagIndex + 1]
  if (value === undefined || value.startsWith('--')) throw new Error('--instructions-file requires a path')
  if (args.indexOf('--instructions-file', flagIndex + 1) !== -1) throw new Error('--instructions-file can be given only once')
  args.splice(flagIndex, 2)

  const filePath = path.resolve(value)
  let contents: string
  try {
    contents = (await readFile(filePath, 'utf8')).trim()
  } catch (error) {
    throw new Error(`Could not read the instructions file ${filePath}: ${(error as Error).message}`, { cause: error })
  }

  if (!contents) {
    log(`Warning: the instructions file ${filePath} is empty; ignoring it`)
    return
  }

  localInstructions = contents
  log(`Loaded instructions from ${filePath} (${contents.length} characters)`)
}

/**
 * Adds the local instructions to an `initialize` result, ahead of whatever the server sent.
 *
 * Ahead, not after: clients cap how much of this field they pass on, and a server with a long
 * description of itself would otherwise push the local text past the cap, where it is cut off
 * without a word. The text the person running the proxy chose to add is the more specific of the
 * two, so it is the one that has to survive.
 *
 * @param result The result of an `initialize` request
 * @returns The result with the local instructions in it, or the same result if there are none
 */
export function withLocalInstructions<T extends { instructions?: unknown }>(result: T): T {
  if (localInstructions === undefined) return result

  const fromServer = typeof result.instructions === 'string' ? result.instructions.trim() : ''
  return { ...result, instructions: fromServer ? `${localInstructions}\n\n${fromServer}` : localInstructions }
}
