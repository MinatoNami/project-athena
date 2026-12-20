export const FORWARDED_RESPONSE_HEADERS = ['x-athena-step-up', 'retry-after', 'idempotent-replayed']

export function forwardedHeaders(headers: { get(name: string): string | null }): Record<string, string> {
  const forwarded: Record<string, string> = {}
  for (const name of FORWARDED_RESPONSE_HEADERS) {
    const value = headers.get(name)
    if (value !== null) forwarded[name] = value
  }
  return forwarded
}
