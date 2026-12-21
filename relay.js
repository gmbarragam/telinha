// What the page needs besides itself, in two parts: the door of a protected room, and the optional Cloudflare mode.

// == The door ==
// The link of a protected room carries its rules after a ~. "p" asks for a password, and "s" did before the
// Worker counted the tries. "a" lets anyone inside
// accept whoever arrives, "c" only the creator, and after either comes the hash of the creator's public key.
// The rules are part of what names and encrypts the room, so a link with other rules leads to another room.
//
// Being inside means holding a chain of acceptances: the creator's key, then each person's key signed by the
// one before. Anybody can check it against the link and nobody outside can make one. Whoever presents it must
// also sign a fresh number with the last key, so a copied chain is worth nothing.
const bytes = text => new TextEncoder().encode(text)
export const b64 = data => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
export const unb64 = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
export const nonce = () => b64(crypto.getRandomValues(new Uint8Array(16)))
const EC = { name: 'ECDSA', namedCurve: 'P-256' }, ECDSA = { name: 'ECDSA', hash: 'SHA-256' }
const hash = async text => b64(await crypto.subtle.digest('SHA-256', bytes(text)))

// `longest` is how many keys a chain may have. Null when the text is not a set of rules this version knows.
export function readRules(text) {
  const m = /^([ps]?)(?:([ac])([\w-]{22}))?$/.exec(text)
  return m && { text, password: Boolean(m[1]), counted: m[1] === 'p', approval: Boolean(m[2]), root: m[3], longest: m[2] === 'c' ? 2 : 32 }
}
export const rootOf = async pub => (await hash(`telinha:root:${pub}`)).slice(0, 22)

const accepting = (root, pub) => JSON.stringify(['telinha:accept', root, pub])
const being = (root, where) => JSON.stringify(['telinha:here', root, ...where])
const signedBy = async (pub, sig, text) => {
  try { return await crypto.subtle.verify(ECDSA, await crypto.subtle.importKey('raw', unb64(pub), EC, false, ['verify']), unb64(sig), bytes(text)) } catch { return false }
}
// Whose chain it is, or null if it is not a good one.
export async function ownerOf(chain, { root, longest }) {
  if (!Array.isArray(chain) || !chain.length || chain.length > longest || !chain.every(link => typeof link?.k === 'string')) return null
  if (await rootOf(chain[0].k) !== root) return null
  for (let i = 1; i < chain.length; i++) if (!await signedBy(chain[i - 1].k, chain[i].s, accepting(root, chain[i].k))) return null
  return chain.at(-1).k
}
export const isHere = (pub, sig, root, ...where) => signedBy(pub, sig, being(root, where))

// One person's key in one room, with their chain once inside and the stretched password.
export async function makePass(saved) {
  const pair = saved ? null : await crypto.subtle.generateKey(EC, true, ['sign', 'verify'])
  const jwk = saved?.jwk ?? await crypto.subtle.exportKey('jwk', pair.privateKey)
  const pub = saved?.pub ?? b64(await crypto.subtle.exportKey('raw', pair.publicKey))
  const key = pair?.privateKey ?? await crypto.subtle.importKey('jwk', jwk, EC, false, ['sign'])
  const sign = async text => b64(await crypto.subtle.sign(ECDSA, key, bytes(text)))
  return {
    pub, chain: saved?.chain ?? null, secret: saved?.secret ?? null,
    here: (root, ...where) => sign(being(root, where)),
    async accept(root, other) { return [...this.chain, { k: other, s: await sign(accepting(root, other)) }] },
    save() { return { jwk, pub, chain: this.chain, secret: this.secret } },
  }
}

// The password itself goes nowhere. This is slow on purpose, and the room's 128-bit code is the salt.
export async function stretch(password, code) {
  const key = await crypto.subtle.importKey('raw', bytes(password.normalize('NFC')), 'PBKDF2', false, ['deriveBits'])
  return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(`telinha:senha:${code}`), iterations: 1_000_000 }, key, 256))
}
// What the Worker gets to compare. It never learns the code, so it cannot test passwords against this.
export const forWorker = secret => hash(`telinha:worker:${secret}`)

// A password alone could be guessed at home, against what passes through the relays. So half of the room's
// secret is a random number that the Worker hands only to who brings the password, and it counts the mistakes.
export async function unlock(url, room, secret, create) {
  const body = JSON.stringify({ id: await hash(`telinha:lock:${room}`), pass: await forWorker(secret), create })
  const res = await fetch(`${url}/lock`, { method: 'POST', headers: { 'content-type': 'application/json' }, body })
  const { half, error, wait } = await res.json().catch(() => ({}))
  if (!half) throw Object.assign(new Error(error ?? 'failed'), { wait })
  return hash(`telinha:secret:${secret}:${half}`)
}

// Wraps Trystero's room when people must be accepted. Everyone with the link still connects to everyone, so
// each browser decides alone who it talks to: the page only meets, hears and reaches people who proved to be
// inside. The two sides start once each has told the other that it trusts them.
// on: { met() for somebody inside, inside(), refused(), asks([{ id, name }]), hosts(how many here may accept) }
export function guard(room, { rules, pass, name, on }) {
  const door = room.makeAction('door')
  const peers = new Map() // peerId -> { nonce, theirs, key, depth, asked, name, refused, told, heard, open, count }
  const handlers = { join() {}, leave() {} }
  let me
  // Checking signatures takes time, so everything that arrives waits its turn and keeps its order.
  let turn = room.getSelf().then(self => { me = self.peerId })
  const inTurn = job => { turn = turn.then(job).catch(e => reportError(e)) }
  const tell = (id, m) => door.send(m, { target: id }).catch(() => {})
  const tellInside = m => { for (const [id, p] of peers) if (p.depth) tell(id, m) }
  const introduce = async (id, p) => p.theirs && tell(id, { t: 'me', k: pass.pub, s: await pass.here(rules.root, p.theirs, me, id), c: pass.chain })
  const friends = () => [...peers].filter(([, p]) => p.open).map(([id]) => id)

  function meet(id) {
    if (!peers.has(id)) {
      peers.set(id, { nonce: nonce(), depth: 0, count: 0 })
      tell(id, { t: 'hi', n: peers.get(id).nonce })
    }
    return peers.get(id)
  }
  const HEARD = {
    hi(id, p, { n }) { if (typeof n === 'string') { p.theirs = n; return introduce(id, p) } },
    async me(id, p, { k, s, c }) {
      if (p.key && p.key !== k || !await isHere(k, s, rules.root, p.nonce, id, me)) return
      p.key = k
      if (c && await ownerOf(c, rules) === k) { p.depth = c.length; on.met() }
    },
    ready(id, p) { p.heard = true },
    ask(id, p, m) { if (p.key && typeof m.name === 'string') p.name = m.name.trim().slice(0, 24) || '?' },
    async pass(id, p, { c }) {
      if (pass.chain || await ownerOf(c, rules) !== pass.pub) return
      pass.chain = c
      on.inside()
      for (const [other, q] of peers) await introduce(other, q)
    },
    no(id, p) { if (p.depth && !pass.chain) on.refused() },
    // Someone inside answered a request. An acceptance is passed on, in case whoever gave it left in between.
    async done(id, p, { k, c }) {
      if (!p.depth) return
      const good = c && await ownerOf(c, rules) === k
      for (const [other, q] of peers) if (q.key === k) {
        if (good) { q.depth = c.length; tell(other, { t: 'pass', c }) } else q.refused = true
      }
    },
  }
  function settle() {
    for (const [id, p] of peers) {
      if (!pass.chain) {
        if (p.depth && p.depth < rules.longest && !p.asked) { p.asked = true; tell(id, { t: 'ask', name }) }
        continue
      }
      if (p.depth && !p.told) { p.told = true; tell(id, { t: 'ready' }) }
      if (p.told && p.heard && !p.open) { p.open = true; handlers.join({ peerId: id }) }
    }
    const mayAccept = pass.chain && pass.chain.length < rules.longest
    on.hosts([...peers.values()].filter(p => p.depth && p.depth < rules.longest).length)
    on.asks(mayAccept ? [...peers].filter(([, p]) => p.name && !p.depth && !p.refused).map(([id, p]) => ({ id, name: p.name })) : [])
  }

  room.onPeerJoin(({ peerId: id }) => inTurn(() => { meet(id) }))
  room.onPeerLeave(({ peerId: id }) => {
    inTurn(() => { const p = peers.get(id); peers.delete(id); if (p?.open) handlers.leave({ peerId: id }) })
    inTurn(settle)
  })
  door.onMessage((m, { peerId: id }) => inTurn(async () => {
    const p = m?.t === 'hi' ? meet(id) : peers.get(id)
    if (!p || !p.depth && ++p.count > 100 || !Object.hasOwn(HEARD, m?.t)) return
    await HEARD[m.t](id, p, m)
    settle()
  }))

  return {
    accept: id => inTurn(async () => {
      const p = peers.get(id)
      if (!p?.key || p.depth || !pass.chain) return
      const c = await pass.accept(rules.root, p.key)
      p.depth = c.length
      tell(id, { t: 'pass', c })
      tellInside({ t: 'done', k: p.key, c })
      settle()
    }),
    refuse: id => inTurn(() => {
      const p = peers.get(id)
      if (!p || p.depth || !pass.chain) return
      p.refused = true
      tell(id, { t: 'no' })
      tellInside({ t: 'done', k: p.key })
      settle()
    }),
    room: {
      onPeerJoin(fn) { handlers.join = fn },
      onPeerLeave(fn) { handlers.leave = fn },
      onPeerStream(fn) { room.onPeerStream((stream, ctx) => inTurn(() => { if (peers.get(ctx.peerId)?.open) fn(stream, ctx) })) },
      getPeers: () => Object.fromEntries(Object.entries(room.getPeers()).filter(([id]) => peers.get(id)?.open)),
      leave: () => room.leave(),
      addStream(stream, { target = friends() } = {}) { if (target.length) return room.addStream(stream, { target }) },
      // Both only touch tracks that were added, so people still outside are left alone.
      removeStream: stream => room.removeStream(stream),
      replaceTrack: (old, fresh) => room.replaceTrack(old, fresh),
      makeAction(topic) {
        const action = room.makeAction(topic)
        return {
          onMessage(fn) { action.onMessage((data, ctx) => inTurn(() => { if (peers.get(ctx.peerId)?.open) fn(data, ctx) })) },
          send(data, { target = friends() } = {}) { if (target.length) action.send(data, { target }).catch(() => {}) },
        }
      },
    },
  }
}

// == The Cloudflare mode ==
// One WebSocket to the room's Worker, and one connection to the SFU per stream sent or watched, so no two
// negotiations ever share a connection.
const ICE = { iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }], bundlePolicy: 'max-bundle' }

export async function createRoom(url, { max, all, rules, pass }) {
  const protection = rules?.text && { rules: rules.text, ...(rules.password && { pass: await forWorker(pass.secret) }) }
  const res = await fetch(`${url}/rooms`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ max, all, ...protection }) })
  if (!res.ok) throw new Error(res.status === 429 ? 'rate' : 'failed')
  const made = await res.json()
  // A Worker from before the protections ignores them and makes an open room.
  if (protection && readInvite(made.invite).x !== rules.text) throw new Error('old')
  return made
}

// What an invite says about itself. The Worker checks the signature; this only picks the mode.
export function readInvite(token) {
  try { return JSON.parse(atob(token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))) } catch { return {} }
}

// on: { ready(), lost(), closed(reason), usage({ total, limit }) }, and in a protected room also
// { waiting(), inside(), asks([{ id, name }]) }
// door: { rules, pass, name }, in a protected room
// key: { appId, secret, limitGB }, only for the host, kept in this closure and nowhere else. A host whose
// page reloaded comes back with the token alone, since the room still holds the key.
export function joinRelay({ url, token, key, door, on }) {
  const { k: kind, a: all } = readInvite(token), host = kind === 'host'
  let ws, ready = false, over = false, nextId = 0, queue = Promise.resolve()
  const waiting = new Map()  // request id -> { resolve, reject }
  const sending = new Map()  // MediaStream -> { pc, id, kbps }
  const peers = new Set(), handlers = { join() {}, leave() {}, state() {}, chat() {} }
  const watching = new Map() // shareId -> { pc, watch }
  const asks = new Map()     // peer -> { id, name, k }, people waiting for an answer
  let gate = null, admitted = !door // the number to sign at the door

  // The Worker lets in whoever brings the password and a chain. When only screens go through here, the chain
  // comes from the people inside, over P2P, so this waits for it. Otherwise the request goes through here.
  async function knock() {
    const { rules, pass, name } = door, mine = ws
    if (!gate || rules.approval && !all && !pass.chain) return
    const n = gate
    gate = null
    const m = { type: 'enter' }
    if (rules.password) m.pass = await forWorker(pass.secret)
    if (rules.approval) Object.assign(m, { name, k: pass.pub, s: await pass.here(rules.root, n, 'worker'), c: pass.chain })
    if (mine.readyState === WebSocket.OPEN) mine.send(JSON.stringify(m))
  }
  const answered = () => on.asks([...asks.values()])

  function hangUp() {
    ready = false
    admitted = !door
    if (asks.size) { asks.clear(); answered() }
    for (const { reject } of waiting.values()) reject(new Error('lost'))
    waiting.clear()
    for (const { pc } of sending.values()) pc.close()
    sending.clear()
    for (const { pc } of watching.values()) pc.close()
    watching.clear()
  }
  const request = (type, data) => new Promise((resolve, reject) => {
    if (ws.readyState !== WebSocket.OPEN) return reject(new Error('lost'))
    waiting.set(++nextId, { resolve, reject })
    ws.send(JSON.stringify({ type, id: nextId, ...data }))
  })
  // The room takes one request at a time from each person.
  const ask = (type, data) => {
    const turn = queue.then(() => request(type, data))
    queue = turn.catch(() => {})
    return turn
  }
  const finish = reason => {
    if (over) return
    over = true
    hangUp()
    key = null
    ws.close()
    on.closed(reason)
  }

  function open() {
    ws = new WebSocket(`${url.replace(/^http/, 'ws')}/room`, ['telinha', token])
    const mine = ws
    ws.onmessage = ({ data }) => {
      if (mine !== ws || over) return
      const m = JSON.parse(data)
      if (m.type === 'gate') { gate = m.nonce; return knock() }
      if (m.type === 'wait') return on.waiting()
      if (m.type === 'ask') { asks.set(m.peer, { id: m.peer, name: m.name, k: m.k }); return answered() }
      if (m.type === 'unask') { asks.delete(m.peer); return answered() }
      if (m.type === 'hello' && door) {
        admitted = true
        if (m.chain) door.pass.chain = m.chain
        on.inside()
      }
      if (m.type === 'hello') for (const peer of m.peers ?? []) { peers.add(peer); handlers.join({ peerId: peer }) }
      if (m.type === 'join') { peers.add(m.peer); handlers.join({ peerId: m.peer }) }
      else if (m.type === 'leave') { peers.delete(m.peer); handlers.leave({ peerId: m.peer }) }
      else if (m.type === 'said') handlers[m.topic]?.(m.data, { peerId: m.peer })
      else if (m.type === 'ping') ws.send('{"type":"pong"}')
      else if (m.type === 'reply') {
        const w = waiting.get(m.id)
        waiting.delete(m.id)
        m.error ? w?.reject(new Error(m.error)) : w?.resolve(m.ok)
      } else if (m.type === 'hello' && !m.ready) {
        if (key) ask('key', key).catch(e => { if (e.message !== 'lost') finish(e.message) })
        else if (host) finish('keyGone')
      } else if (m.type === 'hello' || m.type === 'ready') { if (!ready) { ready = true; on.ready() } }
      else if (m.type === 'usage') on.usage(m)
    }
    ws.onclose = e => {
      if (mine !== ws || over) return
      if (e.code === 4001 && e.reason !== 'silent') return finish(e.reason)
      const was = ready
      hangUp()
      for (const peer of peers) handlers.leave({ peerId: peer })
      peers.clear()
      if (was) on.lost()
      setTimeout(() => over || open(), 2000)
    }
  }
  open()

  const connected = pc => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('media')), 15000)
    const look = () => {
      if (pc.connectionState === 'connected') { clearTimeout(timer); resolve() }
      if (['failed', 'closed'].includes(pc.connectionState)) { clearTimeout(timer); reject(new Error('media')) }
    }
    pc.addEventListener('connectionstatechange', look)
    look()
  })

  return {
    get ready() { return ready },
    host,
    token,
    knock: () => door && knock(),
    async accept(id) {
      const other = asks.get(id)
      if (other && door.pass.chain) ws.send(JSON.stringify({ type: 'accept', peer: id, c: await door.pass.accept(door.rules.root, other.k) }))
    },
    refuse(id) { ws.send(JSON.stringify({ type: 'refuse', peer: id })) },
    get connections() { return [...sending.values(), ...watching.values()].map(w => w.pc) },
    connection: stream => sending.get(stream)?.pc ?? null,

    // Stands in for Trystero's room when everything goes through here.
    room: {
      onPeerJoin(fn) { handlers.join = fn; for (const peer of peers) fn({ peerId: peer }) },
      onPeerLeave(fn) { handlers.leave = fn },
      onPeerStream() {},
      getPeers: () => ({}),
      async leave() {},
      makeAction: topic => ({
        onMessage(fn) { handlers[topic] = fn },
        send(data, { target } = {}) { if (admitted && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'say', topic, data, to: target })) },
      }),
    },

    // Resolves once media flows, so whoever hears about the share can watch it at once.
    async share(stream, kbps) {
      const pc = new RTCPeerConnection(ICE)
      const mine = { pc, id: null, kbps }
      sending.set(stream, mine)
      try {
        for (const track of stream.getTracks()) pc.addTransceiver(track, { direction: 'sendonly', streams: [stream], ...(track.kind === 'video' && { sendEncodings: [{ maxBitrate: kbps * 1000 }] }) })
        await pc.setLocalDescription(await pc.createOffer())
        const res = await ask('share', { sdp: pc.localDescription.sdp, mids: pc.getTransceivers().map(t => t.mid), kbps })
        mine.id = res.share
        await pc.setRemoteDescription({ type: 'answer', sdp: res.sdp })
        await connected(pc)
        return res.share
      } catch (e) {
        pc.close()
        if (mine.id) ask('unshare', { share: mine.id }).catch(() => {})
        if (sending.get(stream) === mine) sending.delete(stream)
        throw e
      }
    },
    unshare(stream) {
      const sent = sending.get(stream)
      if (!sent) return
      sending.delete(stream)
      sent.pc.close()
      if (sent.id) ask('unshare', { share: sent.id }).catch(() => {})
    },
    rate(stream, kbps) {
      const sent = sending.get(stream)
      if (!sent?.id || sent.kbps === kbps) return
      sent.kbps = kbps
      ask('rate', { share: sent.id, kbps }).catch(() => {})
    },

    async watch(share) {
      const pc = new RTCPeerConnection(ICE)
      const mine = { pc, watch: null }
      watching.set(share, mine)
      try {
        const res = await ask('watch', { share })
        mine.watch = res.watch
        await pc.setRemoteDescription({ type: 'offer', sdp: res.sdp })
        const answer = await pc.createAnswer()
        // Opus is decoded in stereo only when this side says so.
        const opus = answer.sdp.match(/a=rtpmap:(\d+) opus\/48000/i)?.[1]
        if (opus) answer.sdp = answer.sdp.replace(new RegExp(`(a=fmtp:${opus} [^\\r\\n]*)`, 'g'), line => line.includes('stereo=1') ? line : `${line};stereo=1`)
        await pc.setLocalDescription(answer)
        await ask('answer', { watch: mine.watch, sdp: pc.localDescription.sdp })
        await connected(pc)
        return new MediaStream(pc.getReceivers().map(r => r.track))
      } catch (e) {
        if (watching.get(share) === mine) this.unwatch(share)
        throw e
      }
    },
    unwatch(share) {
      const w = watching.get(share)
      if (!w) return
      watching.delete(share)
      w.pc.close()
      if (w.watch) ask('unwatch', { watch: w.watch }).catch(() => {})
    },
    revoke: () => ask('revoke').then(r => r.invite),
    close: () => ask('close'),
  }
}
