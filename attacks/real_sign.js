// REAL-WORLD TEST HARNESS — indutny/elliptic@6.6.1, exactly as installed from npm.
// Synthetic P-521 key; signs SHA-512 digests (the CVE-active combo: 528-bit DRBG
// draws vs 521-bit order). Exports: private key (for final grading ONLY),
// public key, and per-message elliptic signatures.
'use strict';
const elliptic = require('elliptic');
const crypto = require('crypto');
const fs = require('fs');

const EC = elliptic.ec;
const ec = new EC('p521');

// synthetic key: random 521-bit scalar < n
let privHex;
do {
  privHex = crypto.randomBytes(66).toString('hex');   // 528 bits
  // mask to 521-bit range: keep low 65 bytes + zero top bit of high byte
} while (false);
// construct directly: 0x01 then 65 random bytes, truncated to n-1
const nMinus1 = BigInt('0x' + Buffer.from([
  0x01,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
  0xFA,0x51,0x86,0x87,0x83,0xBF,0x2F,0x96,0x6B,0x7F,0xCC,0x01,0x48,0xF7,0x09,0xA5,
  0xD0,0x3B,0xB5,0xC9,0xB8,0x89,0x9C,0x47,0xAE,0xBB,0x6F,0xB7,0x1E,0x91,0x38,0x64,
  0x09,
]).toString('hex'));
let privBig;
do {
  const buf = crypto.randomBytes(66);
  buf[0] &= 0x01;                 // keep < 2^521
  privBig = BigInt('0x' + buf.toString('hex'));
} while (privBig <= 1n || privBig >= nMinus1);
privHex = privBig.toString(16).padStart(132, '0');

const key = ec.keyFromPrivate(privHex, 'hex');
const pub = key.getPublic();

const N_MSGS = 2048;
const records = [];
for (let i = 0; i < N_MSGS; i++) {
  const msg = crypto.randomBytes(16);
  const digest = crypto.createHash('sha512').update(msg).digest(); // 64 bytes
  // pass digest AS BYTE ARRAY (msg-side truncation inactive for 512<521)
  const sig = key.sign(Array.from(digest));
  records.push({
    i,
    msg: msg.toString('hex'),
    digest: digest.toString('hex'),
    r: sig.r.toString(16),
    s: sig.s.toString(16),
    der: sig.toDER('hex'),
  });
}

fs.writeFileSync('real_signatures.json', JSON.stringify({
  curve: 'p521',
  priv_hex: privHex,
  pub_x: pub.getX().toString(16),
  pub_y: pub.getY().toString(16),
  n_msgs: N_MSGS,
  sigs: records,
}, null, 1));

console.log(`elliptic@${require('elliptic/package.json').version} signed ${N_MSGS} real signatures.`);
console.log('pub_x head:', pub.getX().toString(16).slice(0, 24), '...');
