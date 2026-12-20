// Small dependency-free crypto shared by the page and the sealing script.
// The baby's name is stored only as ciphertext; the host PIN derives the key.
(function (root) {
  const K = new Uint32Array(64);
  (function () {
    let n = 0;
    for (let c = 2; n < 64; c++) {
      let prime = true;
      for (let d = 2; d * d <= c; d++) if (c % d === 0) { prime = false; break; }
      if (prime) K[n++] = (Math.cbrt(c) % 1) * 4294967296 | 0;
    }
  })();
  function sha256(bytes) {
    const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const len = bytes.length, total = ((len + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(total); m.set(bytes); m[len] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(total - 8, Math.floor(len / 536870912)); dv.setUint32(total - 4, (len << 3) >>> 0);
    const w = new Uint32Array(64);
    for (let o = 0; o < total; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], b = w[i - 2];
        w[i] = (w[i - 16] + ((a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ (a >>> 3)) + w[i - 7] + ((b >>> 17 | b << 15) ^ (b >>> 19 | b << 13) ^ (b >>> 10))) | 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
        const t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    const out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, h[i]);
    return out;
  }
  const enc = s => new TextEncoder().encode(s);
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  const unhex = s => new Uint8Array((s.match(/../g) || []).map(x => parseInt(x, 16)));
  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  const norm = s => String(s).trim().toLowerCase().replace(/\s+/g, '');
  function stretch(secret, salt) {
    let k = sha256(enc(salt + '|' + norm(secret)));
    for (let i = 0; i < 20000; i++) k = sha256(k);
    return k;
  }
  function xor(key, data) {
    const o = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      if (i % 32 === 0) var block = sha256(cat(key, enc('ks' + i / 32)));
      o[i] = data[i] ^ block[i % 32];
    }
    return o;
  }
  const api = {
    sha256, hex,
    passHash: (pass, salt) => hex(sha256(enc(salt + '|pass|' + norm(pass)))),
    seal(name, pin, salt) {
      const k = stretch(pin, salt);
      return { check: hex(sha256(cat(k, enc('check')))), cipher: hex(xor(k, enc(name))) };
    },
    // Returns the name, or null when the PIN is wrong.
    open(cfg, pin) {
      const k = stretch(pin, cfg.salt);
      if (hex(sha256(cat(k, enc('check')))) !== cfg.check) return null;
      return new TextDecoder().decode(xor(k, unhex(cfg.cipher)));
    }
  };
  if (typeof module !== 'undefined') module.exports = api; else root.Seal = api;
})(this);
