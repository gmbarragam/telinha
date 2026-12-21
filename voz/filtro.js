// The noise filter, on the audio thread: RNNoise takes 10 ms frames at 48 kHz, and the browser
// hands over 128 samples at a time. To try another model, change this block and the .wasm file.
const FRAME = 480, SCALE = 32767
async function loadModel(wasm) {
  let memory
  const { instance: { exports } } = await WebAssembly.instantiate(wasm, { env: {
    emscripten_memcpy_big: (to, from, size) => { new Uint8Array(memory.buffer).copyWithin(to, from, from + size) },
    emscripten_resize_heap: () => 0,
    __assert_fail: () => { throw new Error('rnnoise') },
  } })
  memory = exports.memory
  exports.__wasm_call_ctors()
  const state = exports.rnnoise_create(0), input = exports.malloc(FRAME * 4), output = exports.malloc(FRAME * 4)
  if (!state || !input || !output || exports.rnnoise_get_frame_size() !== FRAME) throw new Error('rnnoise')
  return { input: new Float32Array(memory.buffer, input, FRAME), output: new Float32Array(memory.buffer, output, FRAME), run: () => exports.rnnoise_process_frame(state, output, input) }
}

const gcd = (a, b) => b ? gcd(b, a % b) : a
const RING = FRAME * 4
// A muted mic sends zeros. After this many, nothing of the voice is left in the model, and it rests.
const REST_AFTER = 4800

registerProcessor('filtro', class extends AudioWorkletProcessor {
  model = null
  over = false
  filled = 0
  ring = new Float32Array(RING)
  read = 0
  write = FRAME - gcd(FRAME, 128) // the shortest delay that never runs out of cleaned samples
  zeros = 0

  constructor({ processorOptions: { wasm } }) {
    super()
    this.port.onmessage = () => { this.over = true }
    loadModel(wasm).then(model => { this.model = model; this.port.postMessage('ready') }, () => { this.over = true; this.port.postMessage('failed') })
  }

  process([[samples]], [[out]]) {
    if (this.over) return false
    if (!this.model) return true
    this.zeros = samples?.some(x => x !== 0) ? 0 : this.zeros + out.length
    if (this.zeros > REST_AFTER) return true
    const { input, output } = this.model
    for (let i = 0; i < out.length; i++) {
      input[this.filled++] = samples ? samples[i] * SCALE : 0
      if (this.filled < FRAME) continue
      this.filled = 0
      this.model.run()
      for (let j = 0; j < FRAME; j++) this.ring[(this.write + j) % RING] = output[j] / SCALE
      this.write = (this.write + FRAME) % RING
    }
    for (let i = 0; i < out.length; i++) out[i] = this.ring[(this.read + i) % RING]
    this.read = (this.read + out.length) % RING
    return true
  }
})
