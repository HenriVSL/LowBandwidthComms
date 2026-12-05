// LBC audio worklet: mic -> low-pass -> resample to 8 kHz -> 20 ms s16le frames (prefixed 0x01),
// and 8 kHz s16le playback frames -> ring buffer -> resample to native rate -> low-pass -> speaker.
const RATE = 8000;
const FRAME = 160;              // 20 ms @ 8 kHz
const PRE = 480;                // start playback with 60 ms buffered
const MAX = 2400;               // > 300 ms buffered: drop old audio ...
const KEEP = 640;               // ... down to 80 ms
const RING = 8192;

// RBJ biquad low-pass, transposed direct form II.
class Biquad {
  constructor(fc, fs, q) {
    const w = 2 * Math.PI * fc / fs, c = Math.cos(w), al = Math.sin(w) / (2 * q), a0 = 1 + al;
    this.b0 = (1 - c) / 2 / a0; this.b1 = (1 - c) / a0; this.b2 = this.b0;
    this.a1 = -2 * c / a0; this.a2 = (1 - al) / a0; this.z1 = 0; this.z2 = 0;
  }
  run(x) {
    const y = this.b0 * x + this.z1;
    this.z1 = this.b1 * x - this.a1 * y + this.z2;
    this.z2 = this.b2 * x - this.a2 * y;
    return y;
  }
}
// Butterworth low-pass as cascaded biquads (4th / 6th order Qs).
const lp4 = (fc, fs) => [new Biquad(fc, fs, 0.5412), new Biquad(fc, fs, 1.3066)];
const lp6 = (fc, fs) => [new Biquad(fc, fs, 0.5176), new Biquad(fc, fs, 0.7071), new Biquad(fc, fs, 1.9319)];

class LbcAudio extends AudioWorkletProcessor {
  constructor() {
    super();
    const fs = sampleRate;
    this.dn = lp6(Math.min(3400, fs * 0.42), fs);   // anti-alias before decimation
    this.up = lp4(Math.min(3700, fs * 0.45), fs);   // anti-image after interpolation
    // downsampler state (linear interpolation on the filtered signal)
    this.dStep = fs / RATE; this.dPos = 1; this.dPrev = 0;
    this.newFrame(); this.tx = false;
    // playback state
    this.ring = new Float32Array(RING); this.rr = 0; this.rw = 0; this.rn = 0; this.playing = false;
    this.uStep = RATE / fs; this.uPos = 1; this.uPrev = 0; this.uCur = 0;
    this.port.onmessage = (e) => {
      const d = e.data;
      if (d.type === 'tx') { this.tx = !!d.on; this.fi = 0; this.sq = 0; }
      else if (d.type === 'play') this.push(d.buf);
      else if (d.type === 'flush') { this.rn = 0; this.rr = this.rw; this.playing = false; }
    };
  }
  newFrame() {
    this.frame = new ArrayBuffer(1 + FRAME * 2); this.fv = new DataView(this.frame);
    this.fv.setUint8(0, 0x01); this.fi = 0; this.sq = 0;
  }
  emit(v) {
    v = v > 1 ? 1 : v < -1 ? -1 : v;
    this.fv.setInt16(1 + this.fi * 2, Math.round(v * 32767), true);
    this.sq += v * v;
    if (++this.fi === FRAME) {
      if (this.tx) {
        this.port.postMessage({ pcm: this.frame, level: Math.sqrt(this.sq / FRAME) }, [this.frame]);
        this.newFrame();
      } else { this.fi = 0; this.sq = 0; }
    }
  }
  down(x) {
    const s = this.dn[2].run(this.dn[1].run(this.dn[0].run(x)));
    while (this.dPos <= 1) { this.emit(this.dPrev + (s - this.dPrev) * this.dPos); this.dPos += this.dStep; }
    this.dPos -= 1; this.dPrev = s;
  }
  push(buf) {
    const dv = new DataView(buf), n = buf.byteLength >> 1;
    for (let i = 0; i < n; i++) {
      if (this.rn === RING) { this.rr = (this.rr + 1) % RING; this.rn--; }
      this.ring[this.rw] = dv.getInt16(i * 2, true) / 32768;
      this.rw = (this.rw + 1) % RING; this.rn++;
    }
    if (this.rn > MAX) { const drop = this.rn - KEEP; this.rr = (this.rr + drop) % RING; this.rn = KEEP; }
    if (!this.playing && this.rn >= PRE) { this.playing = true; this.uPos = 1; this.uPrev = 0; this.uCur = 0; }
  }
  pop() {
    if (this.rn === 0) { this.playing = false; return 0; }   // underrun: re-buffer
    const v = this.ring[this.rr]; this.rr = (this.rr + 1) % RING; this.rn--; return v;
  }
  process(inputs, outputs) {
    const inp = inputs[0] && inputs[0][0];
    if (inp) for (let i = 0; i < inp.length; i++) this.down(inp[i]);
    const out = outputs[0] && outputs[0][0];
    if (out) {
      for (let i = 0; i < out.length; i++) {
        let y = 0;
        if (this.playing) {
          while (this.uPos >= 1) { this.uPrev = this.uCur; this.uCur = this.pop(); this.uPos -= 1; }
          y = this.uPrev + (this.uCur - this.uPrev) * this.uPos;
          this.uPos += this.uStep;
        }
        out[i] = this.up[1].run(this.up[0].run(y));
      }
      for (let c = 1; c < outputs[0].length; c++) outputs[0][c].set(out);
    }
    return true;
  }
}
registerProcessor('lbc-audio', LbcAudio);
