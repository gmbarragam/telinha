// Deeper or higher voice, on the audio thread: the recent past is read back slower or faster than it
// arrives. When the reading point gets too late or too early, it jumps to where the wave repeats itself.
const SIZE = 8192, STEP = 4
const REST_AFTER = SIZE // a muted mic sends zeros, and by then nothing of the voice is left here

registerProcessor('tom', class extends AudioWorkletProcessor {
  ring = new Float32Array(SIZE)
  write = 0
  zeros = REST_AFTER
  over = false
  fade = 0
  old = 0
  minJump = Math.round(sampleRate * 0.0025)
  maxJump = Math.round(sampleRate * 0.015) // one period of a 67 Hz voice
  fadeLength = Math.round(sampleRate * 0.005)
  compare = Math.round(sampleRate * 0.01)

  constructor({ processorOptions: { ratio } }) {
    super()
    this.port.onmessage = () => { this.over = true }
    this.drift = 1 - ratio
    // The delay grows until `limit` for a deeper voice, and shrinks until it for a higher one.
    this.limit = ratio < 1 ? this.maxJump + 4 : Math.ceil(this.fadeLength * -this.drift) + 4
    this.delay = this.limit
  }

  at(delay) {
    const p = this.write - 1 - delay, i = Math.floor(p), f = p - i, { ring } = this
    const a = ring[(i - 1) & (SIZE - 1)], b = ring[i & (SIZE - 1)], c = ring[(i + 1) & (SIZE - 1)], d = ring[(i + 2) & (SIZE - 1)]
    return b + f * ((c - a) / 2 + f * (a - 2.5 * b + 2 * c - d / 2 + f * ((d - a) / 2 + 1.5 * (b - c))))
  }

  // How much the 10 ms before the reading point look like the 10 ms before `jump` samples from it.
  likeness(jump) {
    const here = this.write - 1 - Math.round(this.delay), there = here - jump
    let both = 0, energy = 1e-9
    for (let k = 0; k < this.compare; k += STEP) {
      const x = this.ring[(here - k) & (SIZE - 1)], y = this.ring[(there - k) & (SIZE - 1)]
      both += x * y
      energy += y * y
    }
    return both / Math.sqrt(energy)
  }

  jump() {
    const way = -Math.sign(this.drift)
    let best = this.maxJump, score = this.likeness(way * best)
    const look = (from, to, step, margin) => {
      for (let j = from; j >= to; j -= step) {
        const s = this.likeness(way * j)
        if (s > score * margin) { score = s; best = j }
      }
    }
    look(this.maxJump - STEP, this.minJump, STEP, 1.02)
    look(Math.min(best + STEP - 1, this.maxJump), Math.max(best - STEP + 1, this.minJump), 1, 1)
    return way * best
  }

  process([[samples]], [[out]]) {
    if (this.over) return false
    this.zeros = samples?.some(x => x !== 0) ? 0 : this.zeros + out.length
    if (this.zeros > REST_AFTER) return true
    for (let i = 0; i < out.length; i++) {
      this.ring[this.write++ & (SIZE - 1)] = samples ? samples[i] : 0
      if (!this.fade && (this.drift > 0 ? this.delay >= this.limit : this.delay <= this.limit)) {
        this.old = this.delay
        this.delay += this.jump()
        this.fade = this.fadeLength
      }
      out[i] = this.at(this.delay)
      if (this.fade) {
        out[i] += (this.at(this.old) - out[i]) * this.fade-- / this.fadeLength
        this.old += this.drift
      }
      this.delay += this.drift
    }
    return true
  }
})
