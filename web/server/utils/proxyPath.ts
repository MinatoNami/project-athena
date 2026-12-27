// The BFF builds `${core}/api/v1/${path}` and hands it to fetch. The WHATWG URL parser
// resolves `.` and `..` segments, including percent-encoded ones such as `%2e%2e`, and
// treats `\` as `/`. Without this check a path like `%2e%2e/%2e%2e/metrics` would leave
// /api/v1 and reach core routes that are not meant for browsers.
//
// Returns the path unchanged when every segment is safe, or null to refuse it.

const MAX_PATH_LENGTH = 2048

function decoded(segment: string): string | null {
  try {
    return decodeURIComponent(segment)
  } catch {
    return null
  }
}

export function safeProxyPath(path: string): string | null {
  if (path.length > MAX_PATH_LENGTH) return null
  if (path === '') return path
  for (const segment of path.split('/')) {
    if (segment === '') return null
    const plain = decoded(segment)
    if (plain === null) return null
    if (plain === '.' || plain === '..') return null
    if (plain.includes('/') || plain.includes('\\')) return null
    if (/[\u0000-\u001f\u007f]/.test(plain)) return null
  }
  return path
}
