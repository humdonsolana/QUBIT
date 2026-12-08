#!/usr/bin/env python3
"""Verify a QUBIT launchpad token from its published proof, standard library only.

The proof (from the token page) holds the token's 16 bitstrings from the IBM
job, the counter, the mint and the slice's Merkle path. This recomputes the
mint with the rule in RULE.md, walks the path up to the pool root and compares
that root with the seal published in launchpad/seals.json before any coin
launched. The root must also equal the one in the seal transaction on chain.

If the proof says the creator rewards are locked in a QUBIT Vault, this also
recomputes the vault's treasury (the program address that must be the coin's
pump.fun creator).

If the proof has a launch key, this also recomputes the digest of the coin's
mint, launcher, name, symbol and image, and checks that the key's one-time
hash-based signature (WOTS+, SHA-256) of that digest leads to the public key
hash the proof states.

Usage:
    python3 launchpad/verify_token.py proof.json
    python3 launchpad/verify_token.py https://<launchpad-api>/token/<MINT>
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import verify  # noqa: E402

SUFFIX = "qbit"
SEALS_PATH = os.path.join(HERE, "seals.json")
VAULT_PROGRAM_ID = "3kQoxmBhrQztTBRVhqkGbMbUcpQpK64cbadrt2y9kbjX"
# Launch key: WOTS+ as in vault/tests/reference/wots_ref.py, one key per mint (the vault), key index 0.
WOTS_PREFIX = b"QUBIT-v1"
WOTS_N = 32  # bytes of a hash, an address and a chain element
WOTS_W = 16  # Winternitz parameter: digits run 0..15
WOTS_LEN = 67  # chains: 64 message digits + 3 checksum digits
LAUNCH_KEY_INDEX = 0


def leaf_hash(entropy: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entropy).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Pool root: leaves padded with 32 zero bytes up to a power of two, then hashed in pairs to the top."""
    level = leaves + [bytes(32)] * ((1 << (len(leaves) - 1).bit_length()) - len(leaves))
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def root_from_path(leaf: bytes, index: int, path: list[bytes]) -> bytes:
    """Walk from a leaf to the root. Bit i of the slice number set means sibling i is on the left."""
    node = leaf
    for i, sibling in enumerate(path):
        node = node_hash(sibling, node) if index >> i & 1 else node_hash(node, sibling)
    return node


def b58decode(s: str) -> bytes:
    """Inverse of verify.b58encode: Bitcoin/Solana alphabet, no checksum. Each leading '1' is a leading zero byte."""
    n = 0
    for char in s:
        digit = verify.B58_ALPHABET.find(char)
        if digit < 0:
            raise ValueError(f"{char!r} is not a base58 character")
        n = n * 58 + digit
    return bytes(len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def is_on_curve(point: bytes) -> bool:
    """True if 32 bytes are the y coordinate of an ed25519 point, the test Solana applies to a program address.

    Solana runs dalek's decompress on the hash. It ignores the sign bit (that only picks which of the two x to use)
    and reduces y mod p, so this does the same around the RFC 8032 square root in src/verify.py.
    """
    if len(point) != 32:
        return False
    y = int.from_bytes(point, "little") & ((1 << 255) - 1)
    return verify.recover_x(y % verify.p, 0) is not None


def find_program_address(seeds: list[bytes], program_id: bytes) -> tuple[bytes, int]:
    """Solana's find_program_address: the first bump from 255 down for which
    SHA-256(seeds || bump || program id || "ProgramDerivedAddress") is not an ed25519 point."""
    if len(program_id) != 32 or len(seeds) > 15 or any(len(seed) > 32 for seed in seeds):
        raise ValueError("a program address takes a 32-byte program id and at most 15 seeds of at most 32 bytes")
    for bump in range(255, 0, -1):
        address = hashlib.sha256(b"".join(seeds) + bytes([bump]) + program_id + b"ProgramDerivedAddress").digest()
        if not is_on_curve(address):
            return address, bump
    raise ValueError("no bump seed gives an address off the curve")


def treasury_of(vault: str) -> str:
    """The vault's treasury: the program address of ["treasury", vault] under the vault program, with no private key."""
    key = b58decode(vault)
    if len(key) != 32:
        raise ValueError(f"{vault[:64]!r} is not a Solana address")
    address, _ = find_program_address([b"treasury", key], b58decode(VAULT_PROGRAM_ID))
    return verify.b58encode(address)


def sha256(*parts: bytes) -> bytes:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(part)
    return digest.digest()


def wots_chain(vault: bytes, key_index: int, index: int, start: int, count: int, value: bytes) -> bytes:
    """Steps start .. start + count - 1 of hash chain `index` of one WOTS+ key, applied to `value`."""
    for step in range(start, start + count):
        value = sha256(WOTS_PREFIX, b"\x01", vault, key_index.to_bytes(8, "little"), bytes([index, step]), value)
    return value


def wots_digits(message: bytes) -> list[int]:
    """The 64 digits of a 32-byte message (high nibble first), then 3 checksum digits."""
    out: list[int] = []
    for byte in message:
        out.extend((byte >> 4, byte & 0x0F))
    checksum = sum(WOTS_W - 1 - digit for digit in out)
    out.extend(((checksum >> 8) & 0x0F, (checksum >> 4) & 0x0F, checksum & 0x0F))
    return out


def wots_public_key_hash(vault: bytes, key_index: int, message: bytes, signature: bytes) -> bytes:
    """The public key hash that a WOTS+ signature of `message` leads to. The signature is right if the key has this hash.

    The rule is wots_ref.py's verify: n = 32, w = 16, SHA-256, every input starts with "QUBIT-v1" and a domain byte
    (0x01 chain step, 0x02 public key), and a chain step also carries the vault, the key index, the chain and the step.
    """
    if len(vault) != WOTS_N or len(message) != WOTS_N or len(signature) != WOTS_LEN * WOTS_N:
        raise ValueError("a WOTS+ check takes a 32-byte vault, a 32-byte message and a 2144-byte signature")
    public = [
        wots_chain(vault, key_index, j, digit, WOTS_W - 1 - digit, signature[j * WOTS_N:(j + 1) * WOTS_N])
        for j, digit in enumerate(wots_digits(message))
    ]
    return sha256(WOTS_PREFIX, b"\x02", vault, key_index.to_bytes(8, "little"), b"".join(public))


def launch_digest(mint: bytes, launcher: bytes, name: str, symbol: str, image_sha256: bytes) -> bytes:
    """The 32-byte message a coin's launch key signs.

    SHA-256("QUBIT-v1" || 0x11 || mint || launcher || u16le(len name) || name || u16le(len symbol) || symbol || image_sha256).
    The mint, the launcher's wallet address and the image hash are 32 bytes each. The name and the symbol are UTF-8 exactly
    as the coin carries them (no trimming, no normalization), and the lengths count bytes. ValueError if a text has no
    UTF-8 form (a lone surrogate) or is longer than 65535 bytes.
    """
    name_utf8, symbol_utf8 = name.encode("utf-8"), symbol.encode("utf-8")
    if len(name_utf8) > 0xFFFF or len(symbol_utf8) > 0xFFFF:
        raise ValueError("the name and the symbol are at most 65535 bytes each")
    return sha256(WOTS_PREFIX, b"\x11", mint, launcher, len(name_utf8).to_bytes(2, "little"), name_utf8,
                  len(symbol_utf8).to_bytes(2, "little"), symbol_utf8, image_sha256)


def hex_bytes(value: object, length: int) -> bytes | None:
    """`value` as exactly `length` bytes from a hex string (no spaces), or None."""
    if not isinstance(value, str) or len(value) != 2 * length:
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    return raw if len(raw) == length else None


def address_bytes(value: object) -> bytes | None:
    """A Solana address (base58) as its 32 bytes, or None if `value` is not one."""
    if not isinstance(value, str):
        return None
    try:
        key = b58decode(value)
    except ValueError:
        return None
    return key if len(key) == 32 else None


def load(source: str) -> dict:
    if source.startswith("https://"):
        with urllib.request.urlopen(source, timeout=30) as response:
            return json.load(response)
    with open(source) as fh:
        return json.load(fh)


def report_fee_share(fee_share: object) -> None:
    """Print QUBIT's fee on the coin as the token page states it (feeShare). What pump.fun pays is an on-chain fact: a
    shared coin's pump.fun creator is its fee sharing config, which lists the shares; a flat fee is a transfer in the launch."""
    if not isinstance(fee_share, dict):
        return
    wallet, status = fee_share.get("wallet"), fee_share.get("status")
    if status == "flat":
        print(f"QUBIT fee   : a flat fee to {wallet}, paid in the launch transaction")
    elif isinstance(fee_share.get("bps"), int):
        print(f"QUBIT fee   : {fee_share['bps'] / 100:g}% of the creator fees to {wallet}, the rest to "
              f"{fee_share.get('beneficiary')} ({status}); on an explorer, the coin's pump.fun creator is its fee sharing config")


def report_creator(creator: object, fee_share: object = None) -> bool:
    """Print what the proof says about the creator rewards. False if it does not check out.

    A vault claim is checked here: its treasury must be the program address derived from its vault. That the coin's
    pump.fun creator is the treasury (or, on a coin that shares its fees, that the treasury holds the rest of the split)
    is an on-chain fact to read on an explorer.
    """
    report_fee_share(fee_share)
    if creator is None:
        return True
    if not isinstance(creator, dict):
        print("Rewards     : not verified, the creator entry is not an object")
        return False
    rewards = creator.get("rewards")
    print(f"Launcher    : {creator.get('wallet') or 'not recorded'}")
    if rewards is None:
        print("Rewards     : not recorded")
        return True
    if rewards == "creator":
        print("Rewards     : creator rewards, the fees go to the launcher's wallet")
        return True
    if rewards == "holders":
        print("Rewards     : holder rewards, the fees go to holders")
        return True
    if rewards != "vault":
        print(f"Rewards     : not verified, unknown rewards mode {rewards!r}")
        return False
    vault, treasury = creator.get("vault"), creator.get("treasury")
    try:
        expected = treasury_of(vault) if isinstance(vault, str) else None
    except ValueError:
        expected = None
    if expected is None:
        print(f"Rewards     : not verified, the proof has no valid vault address ({vault!r})")
        return False
    if treasury != expected:
        print(f"Rewards     : not verified, treasury {treasury!r} is not the program address of vault {vault}, "
              f"which is {expected}")
        return False
    print(f"Rewards     : fees locked in QUBIT Vault {vault}")
    print(f"Treasury    : {treasury} (the vault's program address, it has no private key)")
    if isinstance(fee_share, dict) and fee_share.get("bps"):
        print("Check       : on an explorer, this treasury must hold the rest of the coin's fee sharing config")
    else:
        print("Check       : on an explorer, the coin's pump.fun creator must be this treasury")
    return True


def report_launch_key(proof: dict) -> bool:
    """Print what the proof says about the coin's launch key. False if it does not check out.

    The launch key is a one-time hash-based key (WOTS+) made from the launcher's wallet, one key per mint. Its signature must be
    a signature of the digest of this coin's mint, launcher, name, symbol and image, and must lead to the public key hash the
    proof states. A proof without a launchKey is an older coin: nothing to check, nothing printed.
    """
    launch_key = proof.get("launchKey")
    if launch_key is None:
        return True
    if not isinstance(launch_key, dict):
        print("Launch key  : not verified, the launchKey entry is not an object")
        return False
    creator, name, symbol = proof.get("creator"), proof.get("name"), proof.get("symbol")
    mint = address_bytes(proof.get("mint"))
    launcher = address_bytes(creator.get("wallet")) if isinstance(creator, dict) else None
    claimed = hex_bytes(launch_key.get("publicKeyHash"), WOTS_N)
    signature = hex_bytes(launch_key.get("signature"), WOTS_LEN * WOTS_N)
    image = hex_bytes(launch_key.get("imageSha256"), 32)
    digest = hex_bytes(launch_key.get("digest"), 32)
    invalid = [label for label, value in (
        ("mint", mint), ("launcher wallet", launcher),
        ("name", name if isinstance(name, str) else None), ("symbol", symbol if isinstance(symbol, str) else None),
        ("publicKeyHash", claimed), ("signature", signature), ("imageSha256", image), ("digest", digest),
    ) if value is None]
    if invalid:
        print(f"Launch key  : not verified, the proof has no valid {', '.join(invalid)}")
        return False
    try:
        expected = launch_digest(mint, launcher, name, symbol, image)
    except ValueError as error:
        print(f"Launch key  : not verified, the name and symbol cannot be hashed ({error})")
        return False
    if digest != expected:
        print(f"Launch key  : not verified, digest {digest.hex()} is not the digest of this coin's mint, launcher, name, "
              f"symbol and image, which is {expected.hex()}")
        return False
    derived = wots_public_key_hash(mint, LAUNCH_KEY_INDEX, expected, signature)
    if derived != claimed:
        print(f"Launch key  : not verified, the signature leads to public key hash {derived.hex()}, "
              f"not to the stated {claimed.hex()}")
        return False
    print(f"Launch key  : signed by a one-time hash-based key (WOTS+, SHA-256), key {verify.b58encode(derived)} "
          "(must equal the key in the launch memo)")
    return True


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python3 launchpad/verify_token.py <proof.json | https://.../token/MINT>", file=sys.stderr)
        return 2
    proof = load(argv[1])
    entropy = verify.bits_to_entropy(proof["bitstrings"])
    derived = verify.b58encode(verify.secret_to_public(verify.counter_seed(entropy, int(proof["counter"]))))
    job, pool, index = proof["job"], proof["pool"], int(proof["slice"])
    slices, path = int(pool["slices"]), [bytes.fromhex(h) for h in pool["path"]]
    fits = 0 <= index < slices and len(path) == (slices - 1).bit_length()
    root = root_from_path(leaf_hash(entropy), index, path).hex() if fits else None
    seals = load(SEALS_PATH) if os.path.exists(SEALS_PATH) else {}
    seal = seals.get(job["id"])

    print(f"IBM job     : {job['id']} on {job['backend']}, slice {index} of {slices}")
    print(f"Counter     : {proof['counter']}")
    print(f"Derived     : {derived}")
    print(f"Mint        : {proof['mint']}")
    print(f"Pool root   : {root or 'none, the slice number or path length does not fit the pool'} "
          "(from the Merkle path, must equal the root in seals.json and in the seal transaction on chain)")
    if seal:
        print(f"Sealed root : {seal['root']} (launchpad/seals.json, seal transaction {seal.get('sealTx') or 'not recorded'})")
        print(f"Launch      : {proof.get('launchSignature')} (must come after the seal transaction)")
    else:
        print(f"Sealed root : none, job {job['id']} is not in launchpad/seals.json")
    creator_ok = report_creator(proof.get("creator"), proof.get("feeShare"))
    launch_key_ok = report_launch_key(proof)
    if job.get("dryRun"):
        print("WARNING     : DRY RUN proof from a local simulator, not quantum hardware")

    failed = [name for name, ok in (
        ("mint", derived == proof["mint"] and derived.endswith(SUFFIX)),
        ("Merkle path", root is not None and root == pool["root"]),
        ("seal", seal is not None and seal["root"] == root and int(seal["slices"]) == slices),
        ("creator", creator_ok),
        ("launch key", launch_key_ok),
    ) if not ok]
    if failed:
        print(f"RESULT      : NO MATCH ({', '.join(failed)})")
        return 1
    print(f"RESULT      : MATCH (the mint comes from these bits, ends in {SUFFIX}, and the bits are slice {index} "
          "of the sealed pool)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
