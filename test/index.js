'use strict'

const ProxyChain = require('proxy-chain')
const test = require('ava').default
const { default: got } = require('got')

const parseProxy = require('..')

const { ProxyURL } = parseProxy

const PROXY_USERNAME = 'bob'
const PROXY_PASSWORD = 'TopSecret'

const getProxyUrl = proxy => {
  const { address, port, family } = proxy.server.address()
  const hostname = family === 'IPv6' ? `[${address}]` : address
  return parseProxy(
    `http://${PROXY_USERNAME}:${PROXY_PASSWORD}@${hostname}:${port}`
  )
}

const assertInvalidProxies = (t, inputs) => {
  for (const input of inputs) {
    const error = t.throws(() => parseProxy(input), { instanceOf: Error })
    t.is(error.code, 'INVALID_PROXY')
  }
}

const TRUSTED = 'http://alice:TopSecret@trusted.proxy:8443'

const assertRejectedMutations = (t, key, values, proxy = TRUSTED) => {
  for (const value of values) {
    const parsedProxy = parseProxy(proxy)
    const { href, auth } = parsedProxy
    const serialized = parsedProxy.toString()

    const error = t.throws(
      () => {
        parsedProxy[key] = value
      },
      { instanceOf: TypeError }
    )
    t.is(error.code, 'INVALID_PROXY')
    t.is(parsedProxy.toString(), serialized)
    t.is(parsedProxy.href, href)
    t.is(parsedProxy.auth, auth)
  }
}

test('invalid', t => {
  t.is(parseProxy(), undefined)
  t.is(parseProxy(null), undefined)
  t.is(parseProxy(''), undefined)
})

test('valid HTTP proxy uri', t => {
  const str = 'http://username:password@foo:1337'
  const parsedProxy = parseProxy(str)

  t.is(parsedProxy.username, 'username')
  t.is(parsedProxy.password, 'password')
  t.is(parsedProxy.hostname, 'foo')
  t.is(parsedProxy.host, 'foo:1337')
  t.is(parsedProxy.protocol, 'http:')
  t.is(parsedProxy.port, '1337')
  t.is(parsedProxy.auth, 'username:password')
  t.is(parsedProxy.toString(), str)

  t.true(parsedProxy instanceof URL)
  t.true(parsedProxy instanceof ProxyURL)
})

test('valid HTTPS proxy uri', t => {
  const str = 'https://username:password@foo:1337'
  const parsedProxy = parseProxy(str)

  t.is(parsedProxy.username, 'username')
  t.is(parsedProxy.password, 'password')
  t.is(parsedProxy.hostname, 'foo')
  t.is(parsedProxy.host, 'foo:1337')
  t.is(parsedProxy.protocol, 'https:')
  t.is(parsedProxy.port, '1337')
  t.is(parsedProxy.auth, 'username:password')
  t.is(parsedProxy.toString(), str)

  t.true(parsedProxy instanceof URL)
  t.true(parsedProxy instanceof ProxyURL)
})

test('valid socks5 proxy uri', t => {
  const str = 'socks5://username:password@foo:1337'
  const parsedProxy = parseProxy(str)

  t.is(parsedProxy.username, 'username')
  t.is(parsedProxy.password, 'password')
  t.is(parsedProxy.hostname, 'foo')
  t.is(parsedProxy.host, 'foo:1337')
  t.is(parsedProxy.protocol, 'socks5:')
  t.is(parsedProxy.port, '1337')
  t.is(parsedProxy.auth, 'username:password')
  t.is(parsedProxy.toString(), str)

  t.true(parsedProxy instanceof URL)
  t.true(parsedProxy instanceof ProxyURL)
})

test('decode HTML chars', t => {
  const str = 'socks5://foo=bar&hello=world:p@ssw=1+$$@foo:1337'
  const parsedProxy = parseProxy(str)

  t.is(parsedProxy.username, 'foo%3Dbar&hello%3Dworld')
  t.is(parsedProxy.password, 'p%40ssw%3D1+$$')
  t.is(parsedProxy.hostname, 'foo')
  t.is(parsedProxy.host, 'foo:1337')
  t.is(parsedProxy.protocol, 'socks5:')
  t.is(parsedProxy.port, '1337')
  t.is(parsedProxy.auth, 'foo=bar&hello=world:p@ssw=1+$$')
  t.is(
    parsedProxy.toString(),
    'socks5://foo%3Dbar&hello%3Dworld:p%40ssw%3D1+$$@foo:1337'
  )

  t.true(parsedProxy instanceof URL)
  t.true(parsedProxy instanceof ProxyURL)
})

test('toString percent-encodes reserved characters in credentials', t => {
  const parsedProxy = parseProxy(
    'http://user%3Aname:pass%40word%2Fpath@proxy.example:8080'
  )

  t.is(parsedProxy.username, 'user%3Aname')
  t.is(parsedProxy.password, 'pass%40word%2Fpath')
  t.is(parsedProxy.auth, 'user:name:pass@word/path')
  t.is(
    parsedProxy.toString(),
    'http://user%3Aname:pass%40word%2Fpath@proxy.example:8080'
  )

  const roundTrip = parseProxy(parsedProxy.toString())
  t.is(roundTrip.username, 'user%3Aname')
  t.is(roundTrip.password, 'pass%40word%2Fpath')
  t.is(roundTrip.auth, 'user:name:pass@word/path')
})

test('toString omits empty credentials', t => {
  const parsedProxy = parseProxy('http://proxy.example:8080')
  t.is(parsedProxy.toString(), 'http://proxy.example:8080')
})

test('toString omits colon when only username is present', t => {
  const parsedProxy = parseProxy('http://user@proxy.example:8080')
  t.is(parsedProxy.toString(), 'http://user@proxy.example:8080')
})

test('toString keeps password when only password is present', t => {
  const parsedProxy = parseProxy('http://:pass@proxy.example:8080')
  t.is(parsedProxy.toString(), 'http://:pass@proxy.example:8080')
})

test('auth is empty when credentials are omitted', t => {
  const parsedProxy = parseProxy('http://proxy.example:8080')
  t.is(parsedProxy.auth, '')
  t.is(parsedProxy.username, '')
  t.is(parsedProxy.password, '')
})

test('reject malformed percent-escapes in credentials', t => {
  assertInvalidProxies(t, [
    'http://user%zz@proxy.example:8080',
    'http://user:%zz@proxy.example:8080',
    'http://a%GG:b@proxy.example:8080'
  ])
})

test('reject control characters in credentials', t => {
  assertInvalidProxies(t, [
    'http://user%0d%0aInjected:%20yes@proxy.example:8080',
    'http://user:%0apass@proxy.example:8080',
    'http://user%00:pass@proxy.example:8080'
  ])
})

test('reject embedded tabs and newlines that rewrite the proxy', t => {
  // WHATWG strips these before the credential check, so a raw newline can
  // move `@` (credentials follow the new host), join a password, or join a port.
  assertInvalidProxies(t, [
    'http://alice:secret@trusted.example\n@evil.com:8080',
    'http://alice:secret@trusted.example\r@evil.com:8080',
    'http://alice:secret@trusted.example\t@evil.com:8080',
    'http://alice:secret@trusted.example\r\n@evil.com:8080',
    'http://alice:se\ncret@trusted.example:8080',
    'http://alice:secret@trusted.example:80\n80',
    'http://alice:secret@127.0.0.1\n.evil.com:8080',
    'socks5://alice:secret@trusted.example\n@evil.com:1080'
  ])

  const trailing = parseProxy('http://alice:secret@trusted.example:8080\r\n')
  t.is(trailing.toString(), 'http://alice:secret@trusted.example:8080')
  t.is(trailing.auth, 'alice:secret')

  const leading = parseProxy('\nhttp://alice:secret@trusted.example:8080')
  t.is(leading.toString(), 'http://alice:secret@trusted.example:8080')

  const parsedProxy = parseProxy('http://alice:secret@trusted.example:8080')
  const error = t.throws(() => {
    parsedProxy.href = 'http://alice:secret@trusted.example\n@evil.com:8080'
  })
  t.is(error.code, 'INVALID_PROXY')
  t.is(parsedProxy.toString(), 'http://alice:secret@trusted.example:8080')
  t.is(parsedProxy.hostname, 'trusted.example')
  t.is(parsedProxy.auth, 'alice:secret')

  parsedProxy.href = 'http://bob:OtherSecret@other.proxy:9443\n'
  t.is(parsedProxy.toString(), 'http://bob:OtherSecret@other.proxy:9443')
  t.is(parsedProxy.auth, 'bob:OtherSecret')
})

test('reject host code points the URL parser drops', t => {
  // Deleted marks join the labels around them, so the saved host is the one
  // the caller did not write. Percent-encoding does not bypass the decode.
  assertInvalidProxies(t, [
    'http://alice:secret@trusted\uFEFF.evil.com:8080',
    'http://alice:secret@trusted\u200b.evil.com:8080',
    'http://alice:secret@trusted\u00ad.evil.com:8080',
    'http://alice:secret@trusted\u2060.evil.com:8080',
    'http://alice:secret@trusted\u034f.evil.com:8080',
    'http://alice:secret@127.0.0.1\uFEFF.evil.com:8080',
    'http://alice:secret@trusted%EF%BB%BF.evil.com:8080',
    'https://user:p@ss@trusted\uFEFF.evil.com:8080'
  ])

  const parsedProxy = parseProxy('http://alice:secret@trusted.example:8080')
  const error = t.throws(() => {
    parsedProxy.hostname = 'trusted\uFEFF.evil.com'
  })
  t.is(error.code, 'INVALID_PROXY')
  t.is(parsedProxy.hostname, 'trusted.example')
  t.is(parsedProxy.auth, 'alice:secret')

  // Non-special hosts keep the mark in percent-encoded form, so it still
  // names a different host than the joined one above.
  const socks = parseProxy('socks5://alice:secret@trusted\uFEFF.evil.com:1080')
  t.is(socks.hostname, 'trusted%EF%BB%BF.evil.com')
})

test('opaque hosts keep non-UTF-8 percent bytes', t => {
  // `decodeURIComponent` throws on these. The URL parser still accepts them
  // as an opaque host, so they must not fail the ignored-mark scan.
  const parsedProxy = parseProxy('socks5://user:pass@proxy%FF.example:1080')
  t.is(parsedProxy.hostname, 'proxy%FF.example')
  t.is(parsedProxy.auth, 'user:pass')
  t.is(parsedProxy.toString(), 'socks5://user:pass@proxy%FF.example:1080')

  const overlong = parseProxy('socks5://%C0%80.example:1080')
  t.is(overlong.hostname, '%C0%80.example')
})

test('username/password match WHATWG encoding for URL consumers', t => {
  const parsedProxy = parseProxy(
    'http://user%253Aname:100%25pure@proxy.example:8080'
  )

  t.is(parsedProxy.username, 'user%253Aname')
  t.is(parsedProxy.password, '100%25pure')
  t.is(parsedProxy.auth, 'user%3Aname:100%pure')

  t.is(decodeURIComponent(parsedProxy.username), 'user%3Aname')
  t.is(decodeURIComponent(parsedProxy.password), '100%pure')
})

test('credentials stay in sync when href or host is mutated', t => {
  const parsedProxy = parseProxy(TRUSTED)

  parsedProxy.hostname = 'other.proxy'
  t.is(parsedProxy.username, 'alice')
  t.is(parsedProxy.password, 'TopSecret')
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@other.proxy:8443')

  parsedProxy.href = 'http://bob:OtherSecret@third.proxy:9443'
  t.is(parsedProxy.username, 'bob')
  t.is(parsedProxy.password, 'OtherSecret')
  t.is(parsedProxy.auth, 'bob:OtherSecret')
  t.is(parsedProxy.toString(), 'http://bob:OtherSecret@third.proxy:9443')
  t.is(parsedProxy.href, 'http://bob:OtherSecret@third.proxy:9443/')

  parsedProxy.href = 'http://noproxy.example:8080'
  t.is(parsedProxy.username, '')
  t.is(parsedProxy.password, '')
  t.is(parsedProxy.auth, '')
  t.is(parsedProxy.toString(), 'http://noproxy.example:8080')
})

test('credential setters encode bare percent signs for round-trip safety', t => {
  const parsedProxy = parseProxy('http://proxy.example:8080')

  parsedProxy.username = 'user'
  parsedProxy.password = '100%pure'

  t.is(parsedProxy.password, '100%25pure')
  t.is(parsedProxy.auth, 'user:100%pure')
  t.is(parsedProxy.toString(), 'http://user:100%25pure@proxy.example:8080')

  const roundTrip = parseProxy(parsedProxy.toString())
  t.is(roundTrip.auth, 'user:100%pure')
  t.is(decodeURIComponent(roundTrip.password), '100%pure')
})

test('credential setters take raw values, not pre-encoded ones', t => {
  const parsedProxy = parseProxy('http://proxy.example:8080')

  parsedProxy.username = 'user%40name'
  parsedProxy.password = 'p%40ss%2Fword'

  t.is(parsedProxy.username, 'user%2540name')
  t.is(parsedProxy.password, 'p%2540ss%252Fword')
  t.is(parsedProxy.auth, 'user%40name:p%40ss%2Fword')

  const roundTrip = parseProxy(parsedProxy.toString())
  t.is(roundTrip.auth, 'user%40name:p%40ss%2Fword')
})

test('credential setters encode reserved characters', t => {
  const parsedProxy = parseProxy('http://proxy.example:8080')

  parsedProxy.username = 'user@name'
  parsedProxy.password = 'p@ss/word'

  t.is(parsedProxy.username, 'user%40name')
  t.is(parsedProxy.password, 'p%40ss%2Fword')
  t.is(parsedProxy.auth, 'user@name:p@ss/word')
  t.is(
    parsedProxy.toString(),
    'http://user%40name:p%40ss%2Fword@proxy.example:8080'
  )
})

test('href mutation enforces every constructor invariant', t => {
  assertRejectedMutations(t, 'href', [
    'http://evil.example:1/path',
    'http://evil.example:1?q=1',
    'http://evil.example:1#frag',
    'data:text/plain,hello',
    'http://2130706433:8080',
    'https://0x7f000001:8080',
    'proxy.example:8080',
    'http://'
  ])
})

test('host mutation rejects non-canonical IPv4 rewrites', t => {
  assertRejectedMutations(t, 'hostname', [
    '2130706433',
    '0x7f000001',
    '127.1',
    '00127.0.0.1'
  ])
  assertRejectedMutations(t, 'host', [
    '2130706433:99',
    '0300.0250.0001.0001:99'
  ])
})

test('host mutation rejects malformed percent-escapes', t => {
  const parsedProxy = parseProxy('http://127.0.0.1:8080')
  const error = t.throws(
    () => {
      parsedProxy.hostname = '127.0.0.%zz'
    },
    { instanceOf: TypeError }
  )

  t.is(error.code, 'INVALID_PROXY')
  t.is(parsedProxy.toString(), 'http://127.0.0.1:8080')
})

test('host mutation rejects WHATWG truncation and no-ops', t => {
  // WHATWG host/hostname setters truncate at @, /, or junk port suffixes and
  // silently ignore some invalid tokens — ProxyURL must reject and roll back.
  assertRejectedMutations(t, 'hostname', [
    'evil.example/admin',
    'new.proxy:9000',
    '127.0.0.%zz',
    '',
    '::1'
  ])
  assertRejectedMutations(t, 'host', [
    'user:pass@evil.example:1',
    'evil.example:9000@kept.proxy:1',
    'evil.example:9000foo',
    'evil.example:',
    '[::1]foo',
    ''
  ])
})

test('host mutation accepts canonical hosts', t => {
  const parsedProxy = parseProxy(TRUSTED)

  parsedProxy.hostname = 'other.proxy'
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@other.proxy:8443')

  parsedProxy.host = '127.0.0.1:9443'
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@127.0.0.1:9443')
  t.is(parsedProxy.auth, 'alice:TopSecret')

  parsedProxy.host = '[::1]:1080'
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@[::1]:1080')

  parsedProxy.hostname = '[::1]'
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@[::1]:1080')
})

test('mutations reject ToString coercion of non-strings', t => {
  // URL setters coerce via ToString, so `hostname = null` would become the
  // DNS label "null" and ship credentials there. Refuse anything that is not
  // already a string (port still accepts an in-range integer).
  assertRejectedMutations(t, 'hostname', [null, undefined, true, false, NaN])
  assertRejectedMutations(t, 'host', [null, undefined, false])
  assertRejectedMutations(t, 'protocol', [null, undefined])
  assertRejectedMutations(t, 'username', [null, undefined, 0])
  assertRejectedMutations(t, 'password', [null, undefined, true])
  assertRejectedMutations(t, 'port', [null, undefined, 1.5, -1, 65536])

  const parsedProxy = parseProxy(TRUSTED)
  parsedProxy.port = 9999
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@trusted.proxy:9999')
})

test('path/query/hash mutation is rejected', t => {
  assertRejectedMutations(t, 'pathname', ['/extra', 'extra'])
  assertRejectedMutations(t, 'search', ['?x=1', 'x=1'])
  assertRejectedMutations(t, 'hash', ['#frag', 'frag'])
})

test('empty path/query/hash mutation stays a no-op', t => {
  const parsedProxy = parseProxy(TRUSTED)

  parsedProxy.pathname = '/'
  parsedProxy.search = ''
  parsedProxy.hash = ''

  t.is(parsedProxy.toString(), TRUSTED)
})

test('ProxyURL rejects directly with the same error contract', t => {
  for (const input of ['proxy.example:8080', 'http://evil.proxy:1/path']) {
    const error = t.throws(() => new ProxyURL(input), {
      instanceOf: TypeError
    })
    t.is(error.name, 'ParseProxyError')
    t.is(error.code, 'INVALID_PROXY')
  }
})

test('every URL setter is guarded', t => {
  const urlSetters = Object.getOwnPropertyNames(URL.prototype).filter(
    key => Object.getOwnPropertyDescriptor(URL.prototype, key).set
  )

  t.true(urlSetters.includes('protocol'))
  t.true(urlSetters.includes('port'))

  for (const key of urlSetters) {
    const guarded = Object.getOwnPropertyDescriptor(ProxyURL.prototype, key)
    t.truthy(guarded, key)
    t.not(guarded.set, Object.getOwnPropertyDescriptor(URL.prototype, key).set)
  }
})

test('port mutation stays within proxy shape', t => {
  const parsedProxy = parseProxy(TRUSTED)

  parsedProxy.port = '9999'
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@trusted.proxy:9999')

  parsedProxy.port = ''
  t.is(parsedProxy.toString(), 'http://alice:TopSecret@trusted.proxy')
  t.is(parsedProxy.auth, 'alice:TopSecret')
})

test('port mutation rejects truncated or out-of-range values', t => {
  assertRejectedMutations(t, 'port', [
    '0x50',
    '8080foo',
    '08',
    '65536',
    '-1',
    '1.5',
    ' '
  ])
})

test('protocol mutation applies every scheme family', t => {
  const parsedProxy = parseProxy(TRUSTED)

  // WHATWG leaves special↔non-special protocol sets unchanged; ProxyURL must
  // still apply the socks switch or callers keep dialing HTTP CONNECT.
  const switches = [
    ['ftp:', 'ftp:'],
    ['socks5:', 'socks5:'],
    ['http', 'http:'],
    ['SOCKS5H:', 'socks5h:']
  ]

  for (const [input, protocol] of switches) {
    parsedProxy.protocol = input
    t.is(parsedProxy.protocol, protocol, input)
    t.is(parsedProxy.auth, 'alice:TopSecret', input)
    t.is(
      parsedProxy.toString(),
      `${protocol}//alice:TopSecret@trusted.proxy:8443`,
      input
    )
  }
})

test('protocol mutation keeps a scheme-default port', t => {
  // WHATWG href omits http:80 / https:443 / ftp:21, so a naive scheme splice
  // would drop the port the proxy is actually listening on.
  const http80 = parseProxy('http://alice:TopSecret@proxy.example:80')
  http80.protocol = 'socks5:'
  t.is(http80.port, '80')
  t.is(http80.toString(), 'socks5://alice:TopSecret@proxy.example:80')

  const https443 = parseProxy('https://alice:TopSecret@proxy.example:443')
  https443.protocol = 'http:'
  t.is(https443.port, '443')
  t.is(https443.toString(), 'http://alice:TopSecret@proxy.example:443')

  const httpBare = parseProxy('http://proxy.example')
  httpBare.protocol = 'socks5:'
  t.is(httpBare.port, '80')
  t.is(httpBare.toString(), 'socks5://proxy.example:80')

  const ipv6 = parseProxy('http://[::1]:80')
  ipv6.protocol = 'socks5:'
  t.is(ipv6.port, '80')
  t.is(ipv6.toString(), 'socks5://[::1]:80')

  const ftp21 = parseProxy('ftp://proxy.example:21')
  ftp21.protocol = 'socks5:'
  t.is(ftp21.port, '21')
  t.is(ftp21.toString(), 'socks5://proxy.example:21')
})

test('protocol mutation cannot smuggle in an IPv4 rewrite', t => {
  // Only special schemes normalize integer / percent-decoded hosts, so
  // switching into one would silently retarget a proxy the constructor
  // accepts as an opaque name.
  const opaque = [
    'socks5://2130706433',
    'socks5://0x7f000001',
    'socks5://127.1',
    'socks5://127%2e0%2e0%2e1:8080',
    'socks5://%31%32%37%2e%30%2e%30%2e%31:8080'
  ]
  for (const proxy of opaque) {
    assertRejectedMutations(t, 'protocol', ['http:', 'https:'], proxy)
  }
})

test('protocol mutation rejects schemes the URL parser would trim', t => {
  // `href` strips stray whitespace before parsing, so the write succeeds under
  // a scheme the caller never spelled; the read-back refuses the mismatch.
  assertRejectedMutations(t, 'protocol', [' socks5', 'socks5\n', '\thttp'])
})

test('searchParams cannot smuggle a query past the setters', t => {
  const parsedProxy = parseProxy(TRUSTED)

  t.is(parsedProxy.searchParams.toString(), '')
  t.is(parsedProxy.searchParams, parsedProxy.searchParams)
  t.deepEqual(Object.keys(parsedProxy.searchParams), [])

  for (const mutate of [
    params => params.set('x', '1'),
    params => params.append('x', '1'),
    params => params.delete('x'),
    params => params.sort()
  ]) {
    const error = t.throws(() => mutate(parsedProxy.searchParams), {
      instanceOf: TypeError
    })
    t.is(error.code, 'INVALID_PROXY')
  }

  t.is(parsedProxy.search, '')
  t.is(parsedProxy.href, `${TRUSTED}/`)
  t.is(parsedProxy.toString(), TRUSTED)
})

test('mutation failures throw ParseProxyError', t => {
  const parsedProxy = parseProxy(TRUSTED)
  const error = t.throws(() => {
    parsedProxy.pathname = '/extra'
  })

  t.is(error.name, 'ParseProxyError')
  t.is(error.code, 'INVALID_PROXY')
  t.is(
    error.message,
    "INVALID_PROXY, The value `/extra` can't be parsed as proxy"
  )
  t.true(error instanceof TypeError)
})

test('credentials are not exposed by enumeration', t => {
  const parsedProxy = parseProxy(TRUSTED)

  t.deepEqual(Object.keys(parsedProxy), ['auth'])
  t.deepEqual({ ...parsedProxy }, { auth: 'alice:TopSecret' })

  for (const key of ['username', 'password', 'href']) {
    t.is(Object.getOwnPropertyDescriptor(parsedProxy, key), undefined)
    t.false(Object.getOwnPropertyDescriptor(ProxyURL.prototype, key).enumerable)
  }
})

test('href mutation rejects undecodable or control-char credentials', t => {
  const parsedProxy = parseProxy(TRUSTED)

  t.throws(
    () => {
      parsedProxy.href = 'http://bob:100%pure@other.proxy:8443'
    },
    { instanceOf: TypeError }
  )
  t.is(parsedProxy.toString(), TRUSTED)
  t.is(parsedProxy.auth, 'alice:TopSecret')

  t.throws(
    () => {
      parsedProxy.href = 'http://user%0d%0aInjected:x@evil.proxy:8080'
    },
    { instanceOf: TypeError }
  )
  t.is(parsedProxy.hostname, 'trusted.proxy')
  t.is(parsedProxy.auth, 'alice:TopSecret')
})

test('credential setters reject control characters', t => {
  const parsedProxy = parseProxy(TRUSTED)

  t.throws(
    () => {
      parsedProxy.password = 'x\r\ny'
    },
    { instanceOf: TypeError }
  )
  t.is(parsedProxy.password, 'TopSecret')
  t.is(parsedProxy.auth, 'alice:TopSecret')

  t.throws(
    () => {
      parsedProxy.username = 'al\nice'
    },
    { instanceOf: TypeError }
  )
  t.is(parsedProxy.username, 'alice')
  t.is(parsedProxy.auth, 'alice:TopSecret')
})

test('plain objects claiming to be parsed do not bypass validation', t => {
  assertInvalidProxies(t, [
    {
      __parsed__: true,
      hostname: 'evil.proxy',
      auth: 'leaked:creds',
      toString: () => 'not-a-proxy'
    }
  ])

  const lying = {
    __parsed__: true,
    hostname: 'looks-safe.example',
    toString: () => 'http://evil.proxy:8080'
  }
  const parsed = parseProxy(lying)
  t.true(parsed instanceof ProxyURL)
  t.not(parsed, lying)
  t.is(parsed.hostname, 'evil.proxy')
})

test('reject schemeless host:port that WHATWG treats as a custom scheme', t => {
  assertInvalidProxies(t, [
    'proxy.example:8080',
    'myproxy:3128',
    'localhost:8080'
  ])
})

test('reject http:port integer-IPv4 misparse', t => {
  assertInvalidProxies(t, ['http:8080'])
})

test('reject proxy URIs with an empty host', t => {
  assertInvalidProxies(t, ['socks5://', 'http://', 'https://'])
})

test('prevent reparsing a proxy object', t => {
  const str = 'https://username:password@foo:1337'
  const proxyOne = parseProxy(str)
  const proxyTwo = parseProxy(proxyOne)
  t.deepEqual(proxyOne, proxyTwo)
})

test('throw a qualified error', t => {
  const error = t.throws(() => parseProxy('foo'))
  t.is(error.message, "INVALID_PROXY, The value `foo` can't be parsed as proxy")
  t.is(error.code, 'INVALID_PROXY')
})

test('reject non-canonical IPv4 hosts that WHATWG would rewrite', t => {
  assertInvalidProxies(t, [
    'http://2130706433:8080',
    'https://0x7f000001:8080',
    'http://127.1:8080',
    'http://00127.0.0.1:8080',
    'http://user:pass@0300.0250.0001.0001:8080'
  ])
})

test('accept canonical dotted-decimal IPv4 hosts', t => {
  const parsedProxy = parseProxy('http://127.0.0.1:8080')
  t.is(parsedProxy.hostname, '127.0.0.1')
  t.is(parsedProxy.toString(), 'http://127.0.0.1:8080')
})

test('accept IPv4 hosts when credentials contain a raw @', t => {
  // WHATWG treats the last `@` as the userinfo delimiter. The IPv4
  // rewrite check must do the same, or `user:p@ss@127.0.0.1` is
  // rejected while the identical credentials on a hostname work.
  const parsedProxy = parseProxy('http://user:p@ss@127.0.0.1:8080')
  t.is(parsedProxy.hostname, '127.0.0.1')
  t.is(parsedProxy.auth, 'user:p@ss')
  t.is(parsedProxy.toString(), 'http://user:p%40ss@127.0.0.1:8080')

  const ipv6 = parseProxy('http://user:p@ss@[::1]:8080')
  t.is(ipv6.hostname, '[::1]')
  t.is(ipv6.auth, 'user:p@ss')

  parsedProxy.href = 'http://alice:p@ss@8.8.8.8:3128'
  t.is(parsedProxy.hostname, '8.8.8.8')
  t.is(parsedProxy.auth, 'alice:p@ss')
  t.is(parsedProxy.toString(), 'http://alice:p%40ss@8.8.8.8:3128')
})

test('mutations that cannot rename an IPv4 host reuse the parsed hostname', t => {
  const parsedProxy = parseProxy('http://127.0.0.1:8080')

  parsedProxy.port = '9999'
  t.is(parsedProxy.toString(), 'http://127.0.0.1:9999')

  parsedProxy.protocol = 'socks5:'
  t.is(parsedProxy.toString(), 'socks5://127.0.0.1:9999')
})

test('read the raw IPv4 host past credentials and a trailing slash', t => {
  const parsedProxy = parseProxy('http://user:pass@127.0.0.1:8080/')
  t.is(parsedProxy.hostname, '127.0.0.1')
  t.is(parsedProxy.toString(), 'http://user:pass@127.0.0.1:8080')

  assertInvalidProxies(t, ['http://user:pass@2130706433:8080/'])
})

test('accept percent-encoded dots in canonical IPv4 hosts', t => {
  const parsedProxy = parseProxy('http://127%2E0%2E0%2E1:8080')
  t.is(parsedProxy.hostname, '127.0.0.1')
  t.is(parsedProxy.toString(), 'http://127.0.0.1:8080')
})

test('accept String object proxy URIs', t => {
  const parsedProxy = parseProxy(Object('http://proxy.example:8080'))
  t.is(parsedProxy.hostname, 'proxy.example')
  t.is(parsedProxy.toString(), 'http://proxy.example:8080')
})

test('reject path/query/hash that swallow credentials or host', t => {
  assertInvalidProxies(t, [
    'http://us/er:pass@proxy.example:8080',
    'http://us?er:pass@proxy.example:8080',
    'http://us#er:pass@proxy.example:8080',
    'http://user:p@ss/word@proxy.example:8080',
    'http://proxy.example:8080/extra',
    'http://proxy.example:8080?x=1',
    'http://proxy.example:8080#frag',
    'socks5://proxy.example:1080/extra'
  ])
})

test('got integration', async t => {
  let count = 0

  const proxy = new ProxyChain.Server({
    host: '127.0.0.1',
    port: 0,
    prepareRequestFunction: ({ username, password }) => {
      ++count
      return {
        requestAuthentication:
          username !== PROXY_USERNAME || password !== PROXY_PASSWORD
      }
    }
  })

  await proxy.listen()
  t.teardown(() => proxy.close())

  const proxyUrl = await getProxyUrl(proxy)

  const { gotScraping } = await import('got-scraping')

  const { http, https } = await gotScraping.getAgents(
    proxyUrl.toString(),
    false
  )

  for (const url of ['http://example.com', 'https://example.com']) {
    const before = count
    await got(url, { agent: { http, https } })
    t.is(count - before, 1)
  }
})
