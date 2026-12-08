// QUBIT launch key: the one-time hash-based key that signs a coin's launch.
//
// The launcher's wallet signs WALLET_MESSAGE (its UTF-8 bytes) once. ed25519 signatures (RFC 8032) are deterministic, so
// the same wallet gets the same signature again, and every launch key of that wallet comes from it: nothing is stored.
// That signature and the seed made from it are the launcher's secrets: whoever has either can make every launch key of
// that wallet, so neither goes to a server or a log.
//
//   seed            = SHA-256("QUBIT-v1" || 0x10 || the wallet's 64-byte signature of WALLET_MESSAGE)
//   key             = the WOTS+ key of vault = the coin's mint (32 bytes) and key index 0, secret elements from the seed
//   digest          = SHA-256("QUBIT-v1" || 0x11 || mint || launcher || u16le(len name) || name
//                             || u16le(len symbol) || symbol || imageSha256)
//   signature       = the key's WOTS+ signature of the digest: 67 chains of 32 bytes = 2144 bytes
//   public key hash = 32 bytes: what a verifier compares the signature against
//
// mint, launcher (the launcher's wallet address) and imageSha256 are 32 bytes each. name and symbol are UTF-8 exactly as
// the coin carries them, with no trimming and no normalization, each at most 65535 bytes, and the lengths count bytes.
//
// WOTS+ is the one of vault/tests/reference/wots_ref.py: n = 32, w = 16, 64 message digits and 3 checksum digits, SHA-256.
// Every hash input starts with "QUBIT-v1" and a domain byte (0x01 chain step, 0x02 public key, 0x05 secret key), and a
// chain step also carries the vault, the key index (8 bytes, little endian), the chain and the step. The test vectors in
// vault/crates/wots/tests/vectors.json pin that core; `wots` below is it, with an explicit key index.
//
// A mint is launched once, so its key signs once. A second signature under the same key reveals more of the key and lets
// others forge, so call signLaunch at most once per mint.
//
// The Python verifier, standard library only, is launchpad/verify_token.py (the launchKey of a proof).
//
//   const launchKey = require("./launchkey.cjs");
//   const seed = launchKey.seedFromWalletSignature(walletSignature);   // walletSignature: signMessage(WALLET_MESSAGE)
//   const digest = launchKey.launchDigest({ mint, launcher, name, symbol, imageSha256 });
//   const { publicKeyHash, signature } = launchKey.signLaunch(seed, mint, digest);
//   launchKey.publicKeyHashFromSignature(mint, digest, signature).equals(publicKeyHash);   // true when it verifies

"use strict";

const crypto = require("node:crypto");

// Changing one character of this changes every key.
const WALLET_MESSAGE =
  "QUBIT launchpad launch key v1\n\nSign to create the one-time keys that sign your launches. This is not a transaction and costs nothing.";

const PREFIX = Buffer.from("QUBIT-v1");
const DOMAIN_CHAIN = 0x01;
const DOMAIN_PUBLIC_KEY = 0x02;
const DOMAIN_SECRET_KEY = 0x05;
const DOMAIN_WALLET_SEED = 0x10;
const DOMAIN_LAUNCH_DIGEST = 0x11;
const N = 32; // bytes of a hash, an address and a chain element
const W = 16; // Winternitz parameter: digits run 0..15
const LEN = 67; // chains: 64 message digits + 3 checksum digits
const SIGNATURE_BYTES = LEN * N;
const WALLET_SIGNATURE_BYTES = 64;
const LAUNCH_KEY_INDEX = 0;

const sha256 = (...parts) => {
  const hash = crypto.createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
};
const byte = (value) => Buffer.from([value]);

// `value` (a Buffer or any Uint8Array) as a Buffer of exactly `length` bytes.
function bytes(value, length, what) {
  if (!(value instanceof Uint8Array) || value.length !== length) throw new TypeError(`${what} must be ${length} bytes`);
  return Buffer.from(value.buffer, value.byteOffset, value.length);
}

// `text` as UTF-8, exactly as given. A lone surrogate has no UTF-8 form, and the length must fit the u16 that precedes it.
function utf8(text, what) {
  if (typeof text !== "string" || !text.isWellFormed()) throw new TypeError(`${what} must be a string without lone surrogates`);
  const out = Buffer.from(text, "utf8");
  if (out.length > 0xffff) throw new RangeError(`${what} is longer than 65535 bytes`);
  return out;
}

function u16le(value) {
  const out = Buffer.alloc(2);
  out.writeUInt16LE(value);
  return out;
}

function keyIndexBytes(keyIndex) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(BigInt(keyIndex));
  return out;
}

// WOTS+ core, as in vault/tests/reference/wots_ref.py. A key, a public key and a signature are 67 Buffers of 32 bytes. The
// inputs are not checked here: the launch functions below check theirs.

// Steps start .. start + count - 1 of hash chain `index`, applied to `value`. `key` is the 8-byte key index.
function chain(vault, key, index, start, count, value) {
  for (let step = start; step < start + count; step++) {
    value = sha256(PREFIX, byte(DOMAIN_CHAIN), vault, key, Buffer.from([index, step]), value);
  }
  return value;
}

// The 64 digits of a 32-byte message (high nibble first), then 3 checksum digits.
function digits(message) {
  if (message.length !== N) throw new TypeError(`message must be ${N} bytes`);
  const out = [];
  for (const value of message) out.push(value >> 4, value & 0x0f);
  const checksum = out.reduce((sum, digit) => sum + W - 1 - digit, 0);
  out.push((checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f);
  return out;
}

function secretKey(seed, vault, keyIndex) {
  const key = keyIndexBytes(keyIndex);
  return Array.from({ length: LEN }, (_, j) => sha256(PREFIX, byte(DOMAIN_SECRET_KEY), seed, vault, key, byte(j)));
}

function publicKey(vault, keyIndex, secret) {
  const key = keyIndexBytes(keyIndex);
  return secret.map((element, j) => chain(vault, key, j, 0, W - 1, element));
}

function publicKeyHash(vault, keyIndex, elements) {
  return sha256(PREFIX, byte(DOMAIN_PUBLIC_KEY), vault, keyIndexBytes(keyIndex), Buffer.concat(elements));
}

function sign(vault, keyIndex, secret, message) {
  const key = keyIndexBytes(keyIndex);
  const d = digits(message);
  return secret.map((element, j) => chain(vault, key, j, 0, d[j], element));
}

// The public key a signature of `message` leads to; the signature is right if its hash is the key's public key hash.
function publicKeyFromSignature(vault, keyIndex, message, signature) {
  const key = keyIndexBytes(keyIndex);
  return digits(message).map((digit, j) => chain(vault, key, j, digit, W - 1 - digit, signature.subarray(j * N, (j + 1) * N)));
}

// The seed of every launch key of a wallet, from its 64-byte signature of WALLET_MESSAGE.
function seedFromWalletSignature(signature) {
  return sha256(PREFIX, byte(DOMAIN_WALLET_SEED), bytes(signature, WALLET_SIGNATURE_BYTES, "wallet signature"));
}

// The 32-byte message a launch key signs. mint, launcher and imageSha256 are 32 bytes; name and symbol are strings.
function launchDigest({ mint, launcher, name, symbol, imageSha256 }) {
  const nameUtf8 = utf8(name, "name");
  const symbolUtf8 = utf8(symbol, "symbol");
  return sha256(
    PREFIX, byte(DOMAIN_LAUNCH_DIGEST), bytes(mint, N, "mint"), bytes(launcher, N, "launcher"),
    u16le(nameUtf8.length), nameUtf8, u16le(symbolUtf8.length), symbolUtf8, bytes(imageSha256, N, "imageSha256"),
  );
}

// Signs `digest` with the mint's key. Call it once per mint.
function signLaunch(seed, mint, digest) {
  const vault = bytes(mint, N, "mint");
  const message = bytes(digest, N, "digest");
  const secret = secretKey(bytes(seed, N, "seed"), vault, LAUNCH_KEY_INDEX);
  return {
    publicKeyHash: publicKeyHash(vault, LAUNCH_KEY_INDEX, publicKey(vault, LAUNCH_KEY_INDEX, secret)),
    signature: Buffer.concat(sign(vault, LAUNCH_KEY_INDEX, secret, message)),
  };
}

// The public key hash a signature of `digest` leads to. The signature verifies if this equals the key's public key hash.
function publicKeyHashFromSignature(mint, digest, signature) {
  const vault = bytes(mint, N, "mint");
  const message = bytes(digest, N, "digest");
  const elements = publicKeyFromSignature(vault, LAUNCH_KEY_INDEX, message, bytes(signature, SIGNATURE_BYTES, "signature"));
  return publicKeyHash(vault, LAUNCH_KEY_INDEX, elements);
}

module.exports = {
  WALLET_MESSAGE,
  seedFromWalletSignature,
  launchDigest,
  signLaunch,
  publicKeyHashFromSignature,
  wots: { digits, secretKey, publicKey, publicKeyHash, sign, publicKeyFromSignature },
};
