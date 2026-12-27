import { CLIENT_IP_HEADER } from './clientAddress.ts'

export interface UpstreamHeaderInput {
  contentType?: string
  cookie?: string
  idempotencyKey?: string
  clientIp: string | null
}

export function upstreamHeaders(input: UpstreamHeaderInput): Record<string, string> {
  return {
    'content-type': input.contentType || 'application/json',
    ...(input.cookie ? { cookie: input.cookie } : {}),
    ...(input.idempotencyKey ? { 'idempotency-key': input.idempotencyKey } : {}),
    ...(input.clientIp ? { [CLIENT_IP_HEADER]: input.clientIp } : {}),
  }
}
