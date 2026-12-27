export const CLIENT_IP_HEADER = 'x-athena-client-ip'

const MAPPED_IPV4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
const HEX_GROUP = /^[0-9a-f]{1,4}$/i

interface ParsedAddress {
  bits: 32 | 128
  value: bigint
}

function parseIpv4(text: string): bigint | null {
  const match = IPV4.exec(text)
  if (!match) return null
  let value = 0n
  for (const octet of match.slice(1)) {
    const n = Number(octet)
    if (n > 255) return null
    value = (value << 8n) | BigInt(n)
  }
  return value
}

function parseIpv6(text: string): bigint | null {
  const halves = text.split('::')
  if (halves.length > 2) return null
  const groupsOf = (part: string): string[] => (part === '' ? [] : part.split(':'))
  const head = groupsOf(halves[0] ?? '')
  const tail = groupsOf(halves[1] ?? '')
  const words: number[] = []
  const pushGroups = (groups: string[], into: number[]): boolean => {
    for (const [i, group] of groups.entries()) {
      const isLast = i === groups.length - 1
      if (isLast && group.includes('.')) {
        const v4 = parseIpv4(group)
        if (v4 === null) return false
        into.push(Number(v4 >> 16n), Number(v4 & 0xffffn))
      } else if (HEX_GROUP.test(group)) {
        into.push(parseInt(group, 16))
      } else {
        return false
      }
    }
    return true
  }
  const headWords: number[] = []
  const tailWords: number[] = []
  if (halves.length === 2 && head.some((g) => g.includes('.'))) return null
  if (!pushGroups(head, headWords) || !pushGroups(tail, tailWords)) return null
  const missing = 8 - headWords.length - tailWords.length
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null
  words.push(...headWords, ...new Array<number>(missing).fill(0), ...tailWords)
  return words.reduce((value, word) => (value << 16n) | BigInt(word), 0n)
}

function parseAddress(text: string): ParsedAddress | null {
  const v4 = parseIpv4(text)
  if (v4 !== null) return { bits: 32, value: v4 }
  const v6 = text.includes(':') ? parseIpv6(text) : null
  return v6 === null ? null : { bits: 128, value: v6 }
}

export function normaliseAddress(value: string | undefined | null): string | null {
  if (!value) return null
  const trimmed = value.trim()
  const mapped = MAPPED_IPV4.exec(trimmed)
  const address = mapped ? mapped[1] : trimmed
  return address && parseAddress(address) ? address : null
}

export interface TrustedProxies {
  contains(address: string | null): boolean
}

interface Subnet {
  bits: 32 | 128
  network: bigint
  mask: bigint
}

function maskFor(bits: 32 | 128, prefix: number): bigint {
  const all = (1n << BigInt(bits)) - 1n
  return prefix === 0 ? 0n : (all >> BigInt(bits - prefix)) << BigInt(bits - prefix)
}

export function parseTrustedProxies(list: string): TrustedProxies {
  const subnets: Subnet[] = []
  for (const raw of list.split(',')) {
    const [base, prefix, ...rest] = raw.trim().split('/')
    const address = normaliseAddress(base)
    const parsed = address ? parseAddress(address) : null
    if (!parsed || rest.length > 0) continue
    if (prefix !== undefined && !/^\d+$/.test(prefix)) continue
    const bits = prefix === undefined ? parsed.bits : Number(prefix)
    if (bits > parsed.bits) continue
    const mask = maskFor(parsed.bits, bits)
    subnets.push({ bits: parsed.bits, network: parsed.value & mask, mask })
  }
  return {
    contains(address) {
      const parsed = address ? parseAddress(address) : null
      if (!parsed) return false
      return subnets.some((s) => s.bits === parsed.bits && (parsed.value & s.mask) === s.network)
    },
  }
}

export interface ClientAddressInput {
  peer: string | undefined | null
  forwardedFor: string | undefined | null
  trusted: TrustedProxies
}

export function clientAddress({ peer, forwardedFor, trusted }: ClientAddressInput): string | null {
  const peerAddress = normaliseAddress(peer)
  if (!trusted.contains(peerAddress) || !forwardedFor) return peerAddress
  const hops = forwardedFor.split(',')
  for (let i = hops.length - 1; i >= 0; i -= 1) {
    const hop = normaliseAddress(hops[i])
    if (!hop) return peerAddress
    if (!trusted.contains(hop)) return hop
  }
  return peerAddress
}

let cachedList: string | null = null
let cachedProxies: TrustedProxies = parseTrustedProxies('')

export function trustedProxiesFor(list: string): TrustedProxies {
  if (list !== cachedList) {
    cachedProxies = parseTrustedProxies(list)
    cachedList = list
  }
  return cachedProxies
}
