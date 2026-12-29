/**
 * Mirroring tool arguments into `Mcp-Param-*` headers, as the 2026-07-28 Streamable HTTP transport asks.
 *
 * A server can mark an argument in a tool's `inputSchema` with `x-mcp-header`, so that gateways can
 * route on its value without parsing the body. The client then has to repeat that argument as a
 * header, and the server refuses a call that lacks one with `-32020 HeaderMismatch`.
 * See https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http.
 */

/** The error a server answers with when the headers and the body of a request disagree. */
export const HEADER_MISMATCH_ERROR_CODE = -32020

const ANNOTATION = 'x-mcp-header'

/** An argument to mirror: the header it goes in, and the chain of `properties` keys that leads to it. */
export type ParamHeader = { name: string; path: string[] }

/** Header names are RFC 9110 tokens. */
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

/** Keywords that hold data rather than schemas, where an `x-mcp-header` key means nothing. */
const DATA_KEYWORDS = new Set(['const', 'default', 'enum', 'examples', ANNOTATION])

/** Keywords that hold a map of names to schemas, so the keys one level down are not keywords. */
const NAMED_SCHEMA_KEYWORDS = new Set(['properties', 'patternProperties', 'dependentSchemas', '$defs', 'definitions'])

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null

/** `string`, `integer` or `boolean`. One that may also be `null` counts: a `null` argument has no header. */
function isMirrorableType(type: unknown): boolean {
  const types = (Array.isArray(type) ? type : [type]).filter((entry) => entry !== 'null')
  return types.length === 1 && ['string', 'integer', 'boolean'].includes(types[0])
}

/**
 * Finds the arguments a tool wants mirrored.
 *
 * @param inputSchema The tool's `inputSchema`
 * @returns The arguments to mirror, or the reason the spec has the client reject the whole tool
 */
export function readParamHeaders(inputSchema: unknown): { headers: ParamHeader[] } | { invalid: string } {
  const headers: ParamHeader[] = []

  // `path` is undefined once the walk has gone through anything other than `properties`, where no
  // annotation is allowed because the value could not be found without evaluating the schema
  const visit = (schema: unknown, path: string[] | undefined): string | undefined => {
    if (!isObject(schema)) return undefined

    if (Object.hasOwn(schema, ANNOTATION)) {
      const name = schema[ANNOTATION]
      if (!path?.length) return `${ANNOTATION} is only allowed on a property reached through "properties" alone`
      if (typeof name !== 'string' || !TOKEN.test(name)) return `${ANNOTATION} ${JSON.stringify(name)} is not a valid header name`
      if (headers.some((header) => header.name.toLowerCase() === name.toLowerCase())) return `${ANNOTATION} "${name}" is used twice`
      if (!isMirrorableType(schema.type)) return `${ANNOTATION} "${name}" is on a parameter that is not a string, integer or boolean`
      headers.push({ name, path })
    }

    for (const [keyword, value] of Object.entries(schema)) {
      if (DATA_KEYWORDS.has(keyword) || !isObject(value)) continue

      const children = NAMED_SCHEMA_KEYWORDS.has(keyword) || Array.isArray(value) ? Object.entries(value) : [[keyword, value] as const]
      for (const [key, child] of children) {
        const invalid = visit(child, keyword === 'properties' && path ? [...path, key] : undefined)
        if (invalid) return invalid
      }
    }
    return undefined
  }

  const invalid = visit(inputSchema, [])
  return invalid ? { invalid } : { headers }
}

/**
 * Reads the values to mirror out of a call's arguments.
 *
 * An argument that is absent or `null` has no header. Neither has one that is not a primitive, or an
 * integer too large to be written exactly: the server is the one to refuse those, by its own schema.
 *
 * @param headers The arguments the tool wants mirrored
 * @param args The `arguments` of the call
 * @param encode Makes a value safe to put in a header
 * @returns The headers to add to the request
 */
export function paramHeadersFor(headers: ParamHeader[], args: unknown, encode: (value: string) => string): Record<string, string> {
  const values: Record<string, string> = {}

  for (const { name, path } of headers) {
    const value = path.reduce<unknown>((node, key) => (isObject(node) && Object.hasOwn(node, key) ? node[key] : undefined), args)
    const mirrorable =
      typeof value === 'string' ||
      typeof value === 'boolean' ||
      (typeof value === 'number' && (Number.isSafeInteger(value) || !Number.isInteger(value)))
    if (mirrorable) values[`Mcp-Param-${name}`] = encode(String(value))
  }

  return values
}
