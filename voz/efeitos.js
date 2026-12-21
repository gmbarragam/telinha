// The voice effects. The page imports this file only when someone picks or tries one.
// `level` brings each effect to the loudness of the normal voice.
const series = (...nodes) => nodes.reduce((a, b) => (a.connect(b), b))
const curve = shape => Float32Array.from({ length: 4097 }, (_, i) => shape(i / 2048 - 1))

async function pitch(ctx, input, broken, ratio) {
  // Both files come from the same version of the page.
  await ctx.audioWorklet.addModule(new URL(`./tom.js${new URL(import.meta.url).search}`, import.meta.url))
  const node = new AudioWorkletNode(ctx, 'tom', { channelCount: 1, channelCountMode: 'explicit', outputChannelCount: [1], processorOptions: { ratio } })
  node.onprocessorerror = broken
  input.connect(node)
  return { output: node, stop: () => node.port.postMessage('stop') }
}

const EFFECTS = {
  grave: { level: 1.04, build: (ctx, input, broken) => pitch(ctx, input, broken, 0.75) },
  agudo: { level: 0.97, build: (ctx, input, broken) => pitch(ctx, input, broken, 1.5) },
  // The voice multiplied by a low hum, inside a short metal tube.
  robo: { level: 1.2, build(ctx, input) {
    const hum = new OscillatorNode(ctx, { frequency: 50 }), ring = new GainNode(ctx, { gain: 0 })
    const tube = new DelayNode(ctx, { delayTime: 0.007 }), again = new GainNode(ctx, { gain: 0.5 }), output = new GainNode(ctx)
    hum.connect(ring.gain)
    hum.start()
    input.connect(ring).connect(output)
    series(ring, tube, again, tube)
    again.connect(output)
    return { output, stop: () => hum.stop() }
  } },
  // A walkie-talkie: only the middle of the voice, through a small speaker that distorts.
  radio: { level: 0.42, build(ctx, input) {
    const cut = (type, frequency, Q) => new BiquadFilterNode(ctx, { type, frequency, Q })
    const speaker = new WaveShaperNode(ctx, { curve: curve(x => Math.tanh(3 * x)) })
    return { output: series(input, cut('highpass', 450, 0), cut('highpass', 450, 0), speaker, cut('lowpass', 2800, 0), cut('lowpass', 2800, 3)), stop() {} }
  } },
  eco: { level: 0.95, build(ctx, input) {
    const output = new GainNode(ctx), later = new DelayNode(ctx, { delayTime: 0.24 }), softer = new BiquadFilterNode(ctx, { type: 'lowpass', frequency: 2500, Q: 0 }), again = new GainNode(ctx, { gain: 0.45 })
    input.connect(output)
    series(input, later, softer, again, output)
    again.connect(later)
    return { output, stop() {} }
  } },
}

// Straight up to 0.6 and bending from there, so a shout never reaches 1.
const LIMIT = curve(x => { const y = Math.abs(x) * 4; return Math.sign(x) * (y < 0.6 ? y : 0.6 + 0.35 * Math.tanh((y - 0.6) / 0.35)) })

const FADE = 0.02
// One effect between `source` and `out`. It starts silent.
export async function build(ctx, name, source, out, broken) {
  const { level, build } = EFFECTS[name]
  const input = new GainNode(ctx, { channelCount: 1, channelCountMode: 'explicit' })
  const { output, stop } = await build(ctx, input, broken)
  const volume = new GainNode(ctx, { gain: level / 4 }), limiter = new WaveShaperNode(ctx, { curve: LIMIT }), fader = new GainNode(ctx, { gain: 0 })
  source.connect(input)
  series(output, volume, limiter, fader, out)
  const fade = to => { fader.gain.setValueAtTime(1 - to, ctx.currentTime); fader.gain.linearRampToValueAtTime(to, ctx.currentTime + FADE) }
  return { fade, stop() { source.disconnect(input); fader.disconnect(); stop() } }
}

// What the page puts between its mic and the call. Changing the effect keeps the same track.
export async function wear(ctx, source, name, broken) {
  if (ctx.state !== 'running') await ctx.resume()
  const out = new MediaStreamAudioDestinationNode(ctx, { channelCount: 1 }), [track] = out.stream.getAudioTracks()
  const input = new GainNode(ctx)
  let effect = null, closed = false
  const fail = () => { if (!closed) broken() }
  const set = async name => {
    const old = effect, next = await build(ctx, name, input, out, fail)
    if (closed) return next.stop()
    effect = next
    next.fade(1)
    old?.fade(0)
    setTimeout(() => old?.stop(), FADE * 5000)
  }
  // A stopped context sends silence.
  const watch = () => {
    if (ctx.state === 'running') return
    ctx.resume().catch(() => {})
    setTimeout(() => { if (ctx.state !== 'running') fail() }, 1000)
  }
  await set(name)
  source.connect(input)
  ctx.addEventListener('statechange', watch)
  return { track, set, close() { closed = true; ctx.removeEventListener('statechange', watch); source.disconnect(input); effect.stop(); track.stop() } }
}
