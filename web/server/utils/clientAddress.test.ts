import assert from 'node:assert/strict'
import { test } from 'node:test'
import { clientAddress, normaliseAddress, parseTrustedProxies, trustedProxiesFor } from './clientAddress.ts'

const CLIENT = '203.0.113.9'
const PROXY = '172.18.0.1'

test('with no trusted proxies the socket peer is the client', () => {
  const trusted = parseTrustedProxies('')
  assert.equal(clientAddress({ peer: PROXY, forwardedFor: CLIENT, trusted }), PROXY)
})

test('X-Forwarded-For from an untrusted peer is ignored', () => {
  const trusted = parseTrustedProxies('10.0.0.0/8')
  assert.equal(clientAddress({ peer: '198.51.100.4', forwardedFor: CLIENT, trusted }), '198.51.100.4')
})

test('a trusted proxy supplies the rightmost untrusted hop', () => {
  const trusted = parseTrustedProxies(`${PROXY}, 10.0.0.0/8`)
  const forwardedFor = `1.1.1.1, ${CLIENT}, 10.1.2.3`
  assert.equal(clientAddress({ peer: PROXY, forwardedFor, trusted }), CLIENT)
})

test('a malformed hop falls back to the peer', () => {
  const trusted = parseTrustedProxies(PROXY)
  assert.equal(clientAddress({ peer: PROXY, forwardedFor: `${CLIENT}, nonsense`, trusted }), PROXY)
})

test('a chain of only trusted hops falls back to the peer', () => {
  const trusted = parseTrustedProxies('172.18.0.0/16')
  assert.equal(clientAddress({ peer: PROXY, forwardedFor: '172.18.0.5', trusted }), PROXY)
})

test('a trusted proxy without X-Forwarded-For is the client', () => {
  const trusted = parseTrustedProxies(PROXY)
  assert.equal(clientAddress({ peer: PROXY, forwardedFor: undefined, trusted }), PROXY)
})

test('IPv4-mapped IPv6 peers are normalised before matching', () => {
  const trusted = parseTrustedProxies(PROXY)
  assert.equal(normaliseAddress(`::ffff:${PROXY}`), PROXY)
  assert.equal(clientAddress({ peer: `::ffff:${PROXY}`, forwardedFor: CLIENT, trusted }), CLIENT)
})

test('IPv6 subnets are honoured', () => {
  const trusted = parseTrustedProxies('fd00::/8')
  assert.equal(clientAddress({ peer: 'fd00::1', forwardedFor: '2001:db8::7', trusted }), '2001:db8::7')
})

test('invalid trusted entries are skipped rather than trusting everyone', () => {
  const trusted = parseTrustedProxies('web, 10.0.0.0/99, *')
  assert.equal(trusted.contains('10.0.0.1'), false)
  assert.equal(clientAddress({ peer: PROXY, forwardedFor: CLIENT, trusted }), PROXY)
})

test('an unknown peer yields no address', () => {
  assert.equal(clientAddress({ peer: undefined, forwardedFor: CLIENT, trusted: parseTrustedProxies(PROXY) }), null)
})

test('the parsed list is reused until the setting changes', () => {
  const first = trustedProxiesFor(PROXY)
  assert.equal(trustedProxiesFor(PROXY), first)
  assert.notEqual(trustedProxiesFor('10.0.0.0/8'), first)
})

test('addresses are validated, not just pattern matched', () => {
  assert.equal(normaliseAddress('256.0.0.1'), null)
  assert.equal(normaliseAddress('1:2:3:4:5:6:7:8:9'), null)
  assert.equal(normaliseAddress('1::2::3'), null)
  assert.equal(normaliseAddress('example.com'), null)
  assert.equal(normaliseAddress('::1'), '::1')
  assert.equal(normaliseAddress('::ffff:10.0.0.1'), '10.0.0.1')
  assert.equal(normaliseAddress('64:ff9b::192.0.2.33'), '64:ff9b::192.0.2.33')
})

test('subnet boundaries are exact', () => {
  const trusted = parseTrustedProxies('172.16.0.0/12, 2001:db8::/32, 0.0.0.0/0')
  assert.equal(parseTrustedProxies('172.16.0.0/12').contains('172.31.255.255'), true)
  assert.equal(parseTrustedProxies('172.16.0.0/12').contains('172.32.0.0'), false)
  assert.equal(parseTrustedProxies('2001:db8::/32').contains('2001:db8:ffff::1'), true)
  assert.equal(parseTrustedProxies('2001:db8::/32').contains('2001:db9::1'), false)
  assert.equal(trusted.contains('8.8.8.8'), true)
  assert.equal(trusted.contains('2001:db9::1'), false)
})
