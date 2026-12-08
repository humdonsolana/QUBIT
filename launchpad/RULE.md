# QUBIT launchpad rule

Every coin launched on the QUBIT launchpad gets a mint address derived from
IBM quantum computer output, by the same method as the QUBIT coin.

1. **Job.** One IBM Quantum job measures 16 qubits, each after a Hadamard gate,
   over many shots on real hardware.
2. **Seal.** Before any coin uses the job, all of its slices are sealed under
   one SHA-256 Merkle root, published in `seals.json` and in a Solana memo
   transaction. From that moment the bits behind every future coin are fixed.
3. **Slice.** Shots `16k` to `16k + 15` form slice `k`: 16 bitstrings of 16
   bits, exactly as returned by `result[0].data.meas.get_bitstrings()`. Each
   coin uses one slice, and no slice is ever used twice.
4. **Entropy.** The slice's 256 bits, concatenated in shot order and packed
   most-significant-bit first into 32 bytes.
5. **Seed.** `SHA-256(entropy || n)`, where `n` is an 8-byte big-endian
   counter: the smallest one, starting from 0, whose address ends in `qbit`
   (lowercase).
6. **Mint.** The ed25519 keypair from the seed (RFC 8032, the same derivation
   as Solana's `Keypair::from_seed`); its base58 public key is the mint address.

## Sealed pool

Leaf `k` is `SHA-256(0x00 || entropy of slice k)`. The leaves are padded with
32 zero bytes up to the next power of two, and every node above them is
`SHA-256(0x01 || left || right)`. The top node is the pool root.

The launch transaction carries a memo with the job, the slice and the
counter; the pool root is in the seal transaction. After the coin exists, its
token page publishes the slice's bits and its Merkle path: the sibling hashes
from the leaf up to the root, where bit `i` of the slice number set means
sibling `i` is on the left. The sibling hashes reveal nothing about other
slices. Unused slices stay private, because each one is a future mint's
private key.

Check a launched coin with nothing but Python. The verifier recomputes the
mint, walks the Merkle path up to the root and compares it with `seals.json`:

```bash
python3 launchpad/verify_token.py proof.json
```

## Launch key

Every coin can carry a launch key: a one-time, hash-based signature by the
launcher over the coin's mint, the launcher's wallet, the name, the symbol and
the image. It is made in the launcher's browser. The launchpad only checks and
publishes it.

1. **Seed.** The launcher's wallet signs this message once (its UTF-8 bytes):

   ```
   QUBIT launchpad launch key v1

   Sign to create the one-time keys that sign your launches. This is not a transaction and costs nothing.
   ```

   The seed is `SHA-256("QUBIT-v1" || 0x10 || the 64-byte ed25519 signature)`.
   The wallet signature and the seed never leave the browser.
2. **Key.** One WOTS+ key per coin, the scheme of the QUBIT Vault
   (`vault/tests/reference/wots_ref.py`): `n = 32`, `w = 16`, 67 chains. Every
   hash input starts with `"QUBIT-v1"` and a domain byte: `0x01` chain step,
   `0x02` public key, `0x05` secret key. The vault value is the coin's 32-byte
   mint address and the key index is 0. A mint launches once, so its key signs
   once.
3. **Digest.** `SHA-256("QUBIT-v1" || 0x11 || mint || launcher ||
   u16le(len name) || name || u16le(len symbol) || symbol || SHA-256(image))`,
   with the name and symbol as the UTF-8 bytes of the trimmed text and the
   image as the uploaded bytes.
4. **Signature.** The key's WOTS+ signature of the digest: 67 x 32 = 2,144
   bytes.

The launch transaction's memo carries the key's public key hash in base58, so
the launcher's wallet commits to it on chain when it signs the launch. The
proof's `launchKey` holds the hash, the signature, the image hash and the
digest. `verify_token.py` recomputes the digest and the public key hash from
the signature, prints `Launch key` only if both match, and shows the key to
compare with the launch memo.

## Pairs

A coin trades against SOL by default, or against another token pump.fun
accepts as a quote, such as USDC or an eligible pump.fun coin like QUBIT. On a
custom pair the launcher can set a creator fee of up to 3%. Custom pairs
launch with holder rewards. A dev buy is available on SOL launches.

## Rewards

QUBIT's fee rides in the launch transaction itself. Each launcher picks one of
pump.fun's reward modes:

- **Creator rewards** (default, SOL): the creator fees are shared, 90% to the
  launcher's wallet and 10% to QUBIT. The split is set through pump.fun's fee
  sharing inside the launch transaction and locked in the same step, so nobody
  can change it afterwards, QUBIT included.
- **Holder rewards** (SOL or a custom pair): the creator fees go to holders.
  pump.fun makes such a coin's creator a program address, so its fees cannot
  be split; the launch transaction pays QUBIT a flat fee instead (the API's
  `/stats` gives it as `flatFeeLamports`).
- **Creator rewards in a QUBIT Vault** (optional, SOL): the creator fees are
  shared like creator rewards, 90% to the treasury of the launcher's QUBIT
  Vault and 10% to QUBIT. The treasury is a program address derived from the
  seeds `"treasury"` and the vault address under the vault program
  `3kQoxmBhrQztTBRVhqkGbMbUcpQpK64cbadrt2y9kbjX`. It has no private key. Anyone
  can trigger fee collection, but the vault's part can only land in the vault,
  and taking it out takes the vault's one-time hash-based key (`qubit send`).

A launch with a dev buy has no room for the split (it would take 1405 bytes,
past Solana's 1232): it pays the flat fee when that fits in the transaction,
and otherwise no QUBIT fee. Any other launch too large to carry QUBIT's fee (a
very long name and ticker) is refused; the launcher shortens them. Coins launched before these rules keep
the terms they launched with: each coin's split is locked at launch.

The launcher's wallet signs the launch transaction, so who launched each coin
is on chain. For a vault coin, the proof names the vault and its treasury, and
`verify_token.py` prints `fees locked in QUBIT Vault` only if the treasury
matches. On an explorer, the coin's pump.fun creator is its fee sharing
config, and the treasury must hold the rest of the split (on vault coins
launched before the split, the creator must be the treasury itself).
