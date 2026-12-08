#!/usr/bin/env node
// QUBIT launchpad API. Listens on 127.0.0.1 only; nginx publishes it.
//
// Every token's mint address comes from one slice of IBM quantum output (see
// RULE.md). Unused slices are future private keys: they never leave this
// process, and only launched slices are revealed through /token/<mint>. Only
// sealed jobs are served: their slices are fixed by a published SHA-256 Merkle
// root, and every token's proof carries its slice's path to that root.
//
//   POST /launch/reserve   reserve a ready mint for a launcher's wallet, so its launch key can sign the launch
//   POST /launch/prepare   build create_v2 (+ dev buy) of the reserved mint (or of the next ready one) for the launcher's
//                          wallet to sign first; launchKey: the launch key's signature (launchkey.cjs); rewards
//                          "creator" (fees to the launcher's wallet), "holders", or "vault" (the launcher's QUBIT Vault
//                          treasury is the pump creator); quote: SOL or another pair pump.fun accepts; with fee sharing
//                          on, the QUBIT share of a "creator" or "vault" launch rides in it when it fits, or (a "creator"
//                          launch, FEE_SHARE_SEPARATE) comes as feeShareTransaction
//   POST /launch/submit    check the wallet-signed transaction against the prepared one, add the mint signature, send it;
//                          a feeShareTransaction (signed with it) is checked too and sent once the launch confirms
//   POST /launch/confirm   record a launch after checking it on-chain
//   POST /fees/collect     unsigned transaction that collects a vault token's creator fees into its treasury (a vault token
//                          that shares its fees: pays them out to the treasury and QUBIT)
//   GET  /token/<mint>     proof of a launched token, its creator and its top holders
//   GET  /launch-tx/<sig>  a launched token's launch transaction by its signature, as signed (base64), from an RPC with history
//   GET  /tokens           launched tokens of this pool, newest first (?cursor=&limit=)
//
// Per-launch lookup tables (LAUNCH_TABLE_KEYPAIR): a launch too large to carry QUBIT's fee (a dev buy with the split
// takes 1405 bytes) gets a lookup table of its own, made and paid for by the table authority, holding that coin's
// accounts, so the launch with its fee fits one transaction. A sweep deactivates each table once no launch can use it
// and closes it after the cool-down, which returns its rent to the authority.
//   GET  /stats            pool stock and sealed roots

"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");
const {
  AddressLookupTableAccount, AddressLookupTableProgram, ComputeBudgetProgram, Connection, Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram,
  TransactionInstruction, TransactionMessage, VersionedTransaction,
} = require("@solana/web3.js");
const {
  NATIVE_MINT, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID, createAssociatedTokenAccountIdempotentInstruction, getAssociatedTokenAddressSync,
} = require("@solana/spl-token");
const BN = require("bn.js");
// The ed25519 and base58 that @solana/web3.js itself uses, pinned to its versions in package.json.
const { ed25519 } = require("@noble/curves/ed25519");
const bs58 = require("bs58");
const {
  OnlinePumpSdk, PUMP_FEE_PROGRAM_ID, PUMP_PROGRAM_ID, PUMP_SDK, ammCreatorVaultPda, bondingCurvePda, canonicalPumpPoolPda,
  creatorVaultPda, feeSharingConfigPda, getBuyTokenAmountFromSolAmount, isLegacyQuoteMint,
} = require("@pump-fun/pump-sdk");
const launchKey = require("./launchkey.cjs");
const ipfs = require("./ipfs.cjs");

const PORT = Number(process.env.PORT || 8787);
const DB_PATH = process.env.POOL_DB || path.join(__dirname, "..", "private", "launchpad", "pool.db");
const RPC_URL = process.env.RPC_URL || "https://solana-rpc.publicnode.com";
// RPC that serves indexed token queries (largest accounts, supply, holder scan). Its URL carries an API key: it is never
// logged or returned. Without it, token pages show no holder data.
const INDEX_RPC_URL = process.env.INDEX_RPC_URL || "";
const HOLDERS_TTL_MS = 30_000;
const SERVE_DRY = process.env.SERVE_DRY === "1";
// Exact origins, or patterns where "*" stands for one run of [a-z0-9-] (e.g. https://qubit-*-team.vercel.app).
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "https://bornfromqubit.com").split(",").map((origin) => origin.trim()).filter(Boolean)
  .map((origin) => (origin.includes("*")
    ? new RegExp(`^${origin.split("*").map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("[a-z0-9-]+")}$`)
    : origin));
const MICRO_LAMPORTS = Number(process.env.CU_PRICE || 1_000_000);
const SUFFIX = "qbit";
const MEMO_PROGRAM_ID = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
// Wallets (Phantom) may add assertion instructions of this program to a launch before signing it.
const LIGHTHOUSE_PROGRAM_ID = new PublicKey("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95");
const MAX_TX_BYTES = 1232;
// Phantom adds its Lighthouse safety checks (about 62 bytes) only to transactions under 1170 bytes and warns on the
// rest, so an unsigned launch never goes past this.
const MAX_LAUNCH_TX_BYTES = 1150;
// QUBIT Vault program (vault/crates/interface/src/lib.rs): an 80-byte vault account, and a treasury PDA that holds its funds.
const VAULT_PROGRAM_ID = new PublicKey("3kQoxmBhrQztTBRVhqkGbMbUcpQpK64cbadrt2y9kbjX");
const VAULT_LEN = 80;
const TREASURY_SEED = Buffer.from("treasury");
// PumpSwap pool account: coin_creator pubkey at byte 211, and at byte 279 the u64 creator-fee bucket that v3 trades fill
// (newer than the pool decoder in @pump-fun/pump-swap-sdk, so it is read directly).
const POOL_COIN_CREATOR = 211;
const POOL_CREATOR_FEE = 279;
// pump.fun's own lookup table; without it create_v2 + buy does not fit in one transaction.
const PUMP_LOOKUP_TABLE = new PublicKey("Hyif6eWb8x88RVrvjPfabsgRYnwkVnyByEXTVTXbUcyP");
const RESERVATION_MS = 10 * 60_000;
const MAX_BODY_BYTES = 6 * 1024 * 1024;
const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
const MAX_DEV_BUY_SOL = 50;
const MAX_CREATOR_FEE_BPS = 300;
const PREPARES_PER_HOUR = 10;
const IMAGE_TYPES = { "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp" };
// Fee sharing, off unless both are set: FEE_SHARE_BPS basis points (1 to 9999) of the creator fees of a "creator" or
// "vault" launch go to FEE_SHARE_WALLET through the coin's pump.fun sharing config, and its one update locks the split.
const FEE_SHARE = feeShareSetting(process.env.FEE_SHARE_BPS, process.env.FEE_SHARE_WALLET);
// A launch too large to carry the split goes out without it, as before fee sharing, unless FEE_SHARE_SEPARATE=1 sends
// the split as a second transaction (wallets preview that one before the coin exists, which can show a warning).
const FEE_SHARE_SEPARATE = process.env.FEE_SHARE_SEPARATE === "1";
// Vault launches share too only with FEE_SHARE_VAULT=1; otherwise they stay classic vault coins (treasury as creator).
const FEE_SHARE_VAULT = process.env.FEE_SHARE_VAULT === "1";
// While sharing is on, a "holders" launch (whose creator is pump.fun's holder-rewards PDA, so it can never carry a split)
// pays FLAT_FEE_SOL to FEE_SHARE_WALLET inside the launch transaction instead.
const FLAT_FEE_LAMPORTS = FEE_SHARE ? Math.round(Number(process.env.FLAT_FEE_SOL || 0) * LAMPORTS_PER_SOL) : 0;
if (!Number.isSafeInteger(FLAT_FEE_LAMPORTS) || FLAT_FEE_LAMPORTS < 0) throw new Error("FLAT_FEE_SOL must be an amount of 0 or more");
// Compute budget of a separate fee share transaction, which cannot be simulated before its coin exists (measured: about
// 160k units on SOL, 220k on a token pair).
const FEE_SHARE_COMPUTE_UNITS = 300_000;
// What a separate fee share transaction pays rent for: the sharing config, and on a token pair the quote account of its
// creator vault (170 bytes on Token-2022, 165 on SPL Token).
const SHARING_CONFIG_LEN = 1024;
// The table authority: payer and authority of every per-launch lookup table, from the keypair file LAUNCH_TABLE_KEYPAIR
// (a JSON array of the 64 secret key bytes, kept outside the repo). Only its address is ever logged. Without it, a
// launch too large for its fee goes as before (a dev buy: flat fee when it fits, else none; otherwise refused).
const TABLE_AUTHORITY = tableAuthority(process.env.LAUNCH_TABLE_KEYPAIR);
// A table serves the launches prepared in its first TABLE_REUSE_MS, is deactivated after TABLE_LIFETIME_MS (any
// transaction that uses it has long expired: a blockhash lasts about 90 s) and closed TABLE_COOLDOWN_MS later (a
// deactivated table can be closed once its deactivation slot leaves the 512 recent slot hashes, about 3.5 minutes).
const TABLE_REUSE_MS = 3 * 60_000;
const TABLE_LIFETIME_MS = 5 * 60_000;
const TABLE_COOLDOWN_MS = 5 * 60_000;
const TABLE_COMPUTE_UNITS = 25_000; // create + extend of 13 accounts measured 20,115
// What the authority keeps on top of a table's rent before it makes one: the fees of making, deactivating and closing it.
const TABLE_FEE_RESERVE = 100_000;
const U64_MAX = 18446744073709551615n;
const QUOTE_ACCOUNT_LEN = 170;

const db = new DatabaseSync(DB_PATH);
db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;");
// fee_share_status of a sharing launch: "locked" (the share rode in the launch, or its own transaction confirmed),
// "pending" (sent after the launch confirms) or "failed". Added the first time sharing is on.
if (FEE_SHARE && !db.prepare("PRAGMA table_info(slots)").all().some(({ name }) => name === "fee_share_status")) {
  db.exec("ALTER TABLE slots ADD COLUMN fee_share_status TEXT");
}
// Per-launch lookup tables: status "active" (made, possibly in use), "deactivating" (cooling down) or "closed".
if (TABLE_AUTHORITY) {
  db.exec("CREATE TABLE IF NOT EXISTS launch_tables (address TEXT PRIMARY KEY, slot_id INTEGER NOT NULL, created_at TEXT NOT NULL, " +
    "status TEXT NOT NULL, deactivated_at TEXT, signature TEXT)");
}
const connection = new Connection(RPC_URL, "confirmed");
const online = new OnlinePumpSdk(connection);
const reserves = new Map();
const prepares = new Map();
const submits = new Map();
const collects = new Map();
const trees = new Map();
const treasuries = new Map();
const holderCache = new Map();
const launchTxCache = new Map();

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const sha256 = (data) => crypto.createHash("sha256").update(data).digest();
const nowIso = () => new Date().toISOString();
const originAllowed = (origin) => ALLOWED_ORIGINS.some((allowed) => (typeof allowed === "string" ? allowed === origin : allowed.test(origin)));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The keypair of LAUNCH_TABLE_KEYPAIR, or null when it is not set; an unreadable file stops the server. The secret never
// appears in an error or a log.
function tableAuthority(file) {
  if (!file?.trim()) return null;
  let secret;
  try {
    secret = Uint8Array.from(JSON.parse(fs.readFileSync(file.trim(), "utf8")));
  } catch {
    throw new Error("LAUNCH_TABLE_KEYPAIR must name a readable JSON keypair file");
  }
  if (secret.length !== 64) throw new Error("LAUNCH_TABLE_KEYPAIR must hold a 64-byte secret key");
  return Keypair.fromSecretKey(secret);
}

// FEE_SHARE from its two settings: null (off) while either is missing or the share is 0; a malformed one stops the server.
function feeShareSetting(bps, wallet) {
  const share = Number(bps || 0);
  if (share === 0 || !wallet?.trim()) return null;
  if (!Number.isInteger(share) || share < 1 || share > 9999) throw new Error("FEE_SHARE_BPS must be a whole number from 1 to 9999");
  try {
    return { bps: share, wallet: new PublicKey(wallet.trim()) };
  } catch {
    throw new Error("FEE_SHARE_WALLET must be a Solana address");
  }
}

// Who holds the rest of a launch's fee split (all but FEE_SHARE.bps): the launcher's wallet on a "creator" launch, the
// vault treasury on a "vault" one. Null while sharing is off, on holder rewards (no creator fees to share), and when that
// holder would be the share wallet itself.
function feeShareBeneficiary(launcher, rewards, treasury) {
  if (!FEE_SHARE) return null;
  const beneficiary = { creator: launcher, vault: FEE_SHARE_VAULT ? treasury : null }[rewards];
  return beneficiary && !beneficiary.equals(FEE_SHARE.wallet) ? beneficiary : null;
}

// The treasury PDA of a vault address, derived the way the vault program does when it creates the vault.
function treasuryOf(vault) {
  if (!treasuries.has(vault)) {
    treasuries.set(vault, PublicKey.findProgramAddressSync([TREASURY_SEED, new PublicKey(vault).toBuffer()], VAULT_PROGRAM_ID)[0]);
  }
  return treasuries.get(vault);
}

// A QUBIT Vault account (owner, length, discriminator and version checked) and the treasury it controls.
async function loadVault(address) {
  const refusal = new HttpError(400, "vault must be a QUBIT Vault address (the vault: line of `qubit address`)");
  let vault;
  try {
    vault = new PublicKey(address);
  } catch {
    throw refusal;
  }
  const account = await connection.getAccountInfo(vault, "confirmed");
  if (!account?.owner.equals(VAULT_PROGRAM_ID) || account.data.length !== VAULT_LEN || account.data[0] !== 1 || account.data[1] !== 1) {
    throw refusal;
  }
  try {
    const treasury = PublicKey.createProgramAddressSync([TREASURY_SEED, vault.toBuffer(), Buffer.from([account.data[3]])], VAULT_PROGRAM_ID);
    return { vault, treasury };
  } catch {
    throw refusal;
  }
}

function entropyOf(slot) {
  const bits = JSON.parse(slot.bitstrings).join("");
  if (bits.length < 256 || /[^01]/.test(bits)) throw new Error(`slot ${slot.id} has malformed bits`);
  return Buffer.from(BigInt("0b" + bits.slice(0, 256)).toString(16).padStart(64, "0"), "hex");
}

function slotSecrets(slot) {
  const entropy = entropyOf(slot);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(slot.counter));
  const keypair = Keypair.fromSeed(sha256(Buffer.concat([entropy, counter])));
  if (keypair.publicKey.toBase58() !== slot.mint || !slot.mint.endsWith(SUFFIX)) {
    throw new Error(`slot ${slot.id} does not derive its stored mint`);
  }
  return keypair;
}

// Merkle tree over a job's slices, rebuilt from the bits and checked against the root sealed by pool.py.
function poolTree(jobId) {
  if (trees.has(jobId)) return trees.get(jobId);
  const job = db.prepare("SELECT merkle_root FROM jobs WHERE job_id = ?").get(jobId);
  const slots = db.prepare("SELECT id, slice_index, bitstrings FROM slots WHERE job_id = ? ORDER BY slice_index").all(jobId);
  let level = slots.map((slot, k) => {
    if (slot.slice_index !== k) throw new Error(`job ${jobId} is missing slice ${k}`);
    return sha256(Buffer.concat([Buffer.from([0]), entropyOf(slot)]));
  });
  const slices = level.length;
  while (level.length & (level.length - 1)) level.push(Buffer.alloc(32));
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256(Buffer.concat([Buffer.from([1]), level[i], level[i + 1]])));
    levels.push(level = next);
  }
  const root = level[0].toString("hex");
  if (!job?.merkle_root || root !== job.merkle_root) throw new Error(`job ${jobId} does not match its sealed root`);
  const tree = { root, slices, levels };
  trees.set(jobId, tree);
  return tree;
}

const merklePath = (tree, index) => tree.levels.slice(0, -1).map((level, i) => level[(index >> i) ^ 1].toString("hex"));

// The pool root is not repeated here: the seal transaction carries it for this job, and confirm() finds the launch by
// its "slice k, counter n". keyHash: the launch key's public key hash, in base58 to save bytes.
function proofMemo(slot, job, keyHash = null) {
  const key = keyHash ? `, key ${bs58.encode(keyHash)}` : "";
  const facts = `job ${slot.job_id}, slice ${slot.slice_index}, counter ${slot.counter}${key}`;
  return job.dry_run ? `QUBIT launchpad DRY RUN: ${facts}` : `QUBIT launchpad: ${facts}`;
}

function text(value, field, max, required = true) {
  const out = typeof value === "string" ? value.trim() : "";
  if (required && !out) throw new HttpError(400, `${field} is required`);
  if (out.length > max) throw new HttpError(400, `${field} is longer than ${max} characters`);
  return out;
}

function link(value, field) {
  const out = text(value, field, 200, false);
  if (out && !/^https:\/\/\S+$/.test(out)) throw new HttpError(400, `${field} must be an https:// link`);
  return out;
}

function parseLaunch(body) {
  let creator;
  try {
    creator = new PublicKey(text(body.creator, "creator", 64));
  } catch {
    throw new HttpError(400, "creator must be a Solana address");
  }
  // The mint /launch/reserve gave this wallet; without it, prepare takes the next ready mint (launches without a launch key).
  let mint = null;
  if (body.mint !== undefined && body.mint !== null && body.mint !== "") {
    try {
      mint = new PublicKey(text(body.mint, "mint", 64));
    } catch {
      throw new HttpError(400, "mint must be a Solana address");
    }
  }
  let key = null;
  if (body.launchKey !== undefined && body.launchKey !== null) {
    const { publicKeyHash, signature } = body.launchKey;
    if (!mint) throw new HttpError(400, "a launch key signs a reserved mint: reserve one with /launch/reserve first");
    if (!/^[0-9a-f]{64}$/.test(publicKeyHash) || !/^[0-9a-f]{4288}$/.test(signature)) {
      throw new HttpError(400, "launchKey must be { publicKeyHash: 64 lowercase hex digits, signature: 4288 lowercase hex digits }");
    }
    key = { publicKeyHash: Buffer.from(publicKeyHash, "hex"), signature: Buffer.from(signature, "hex") };
  }
  // The pair's quote mint; missing, WSOL or the zero key mean SOL (null).
  let quote = null;
  if (body.quote !== undefined && body.quote !== null && body.quote !== "") {
    try {
      quote = new PublicKey(text(body.quote, "quote", 64));
    } catch {
      throw new HttpError(400, "quote must be a token mint address");
    }
    if (isLegacyQuoteMint(quote)) quote = null;
  }
  // A SOL dev buy comes as devBuySol (or devBuy); a dev buy on another pair, in that token, as devBuy.
  const devBuySol = Number(body.devBuySol ?? 0);
  const devBuy = Number(body.devBuy ?? 0);
  if (![devBuySol, devBuy].every((amount) => Number.isFinite(amount) && amount >= 0)) {
    throw new HttpError(400, "devBuySol and devBuy must be amounts of 0 or more");
  }
  if (quote && devBuySol > 0) throw new HttpError(400, "devBuySol is for SOL launches; a dev buy on another pair is devBuy");
  // Measured: create_v2 + buy_v2 on a token quote does not fit one v0 transaction with room left for the wallet.
  if (quote && devBuy > 0) throw new HttpError(400, "dev buy does not fit one transaction with this pair; launch without a dev buy");
  if (devBuySol > 0 && devBuy > 0) throw new HttpError(400, "give the SOL dev buy as devBuySol or devBuy, not both");
  const solBuy = devBuySol || devBuy;
  if (solBuy > MAX_DEV_BUY_SOL) throw new HttpError(400, `devBuySol must be between 0 and ${MAX_DEV_BUY_SOL}`);
  const creatorFeeBps = Number(body.creatorFeeBps ?? 0);
  if (!Number.isInteger(creatorFeeBps) || creatorFeeBps < 0 || creatorFeeBps > MAX_CREATOR_FEE_BPS) {
    throw new HttpError(400, `creatorFeeBps must be a whole number from 0 to ${MAX_CREATOR_FEE_BPS}`);
  }
  if (creatorFeeBps > 0 && !quote) throw new HttpError(400, "creatorFeeBps can only be set on a custom pair; SOL pays the pump.fun fee schedule");
  if (!["creator", "holders", "vault"].includes(body.rewards)) throw new HttpError(400, 'rewards must be "creator", "holders" or "vault"');
  if (body.rewards === "vault" && quote) throw new HttpError(400, "vault rewards need a SOL pair: vault fee collection is SOL only");
  // QUBIT's fee rides in the launch transaction itself, and a token pair leaves no room for the creator fee split
  // (measured: 1360 bytes and more on a pair, past the 1232-byte limit; 1405 with a SOL dev buy, see prepare).
  if (FEE_SHARE && quote && body.rewards !== "holders") {
    throw new HttpError(400, "a custom pair launches with holder rewards; creator and vault rewards trade against SOL");
  }
  const params = {
    creator,
    mint,
    launchKey: key,
    quote,
    creatorFeeBps,
    name: text(body.name, "name", 32),
    symbol: text(body.symbol, "symbol", 10),
    description: text(body.description, "description", 500, false),
    twitter: link(body.twitter, "twitter"),
    telegram: link(body.telegram, "telegram"),
    website: link(body.website, "website"),
    devBuyLamports: Math.round(solBuy * LAMPORTS_PER_SOL),
    rewards: body.rewards,
    vault: body.rewards === "vault" ? text(body.vault, "vault", 64) : null,
  };
  if (SERVE_DRY && typeof body.metadataUri === "string") return { ...params, metadataUri: body.metadataUri };
  const match = /^data:(image\/[a-z]+);base64,([A-Za-z0-9+/=]+)$/.exec(body.image || "");
  if (!match || !IMAGE_TYPES[match[1]]) throw new HttpError(400, "image must be a png, jpeg, gif or webp data URL");
  const image = Buffer.from(match[2], "base64");
  if (image.length > MAX_IMAGE_BYTES) throw new HttpError(400, "image is larger than 4 MB");
  // Pinned to our own IPFS node and served from our domain, so the bytes must really be one of the four picture types.
  const imageType = ipfs.imageType(image);
  if (!imageType) throw new HttpError(400, "image must be a png, jpeg, gif or webp picture");
  return { ...params, image, imageType };
}

// The coin's picture and metadata JSON, pinned to our own IPFS node (ipfs.cjs); pump.fun's upload endpoint is gone.
async function uploadMetadata(p) {
  try {
    return await ipfs.pinCoinMetadata(p);
  } catch (error) {
    throw new HttpError(502, `metadata upload failed: ${error.message}`);
  }
}

function reserveSlot(creator) {
  return db.prepare(
    "UPDATE slots SET status = 'reserved', reserved_at = ?, reserved_for = ? WHERE id = (" +
    "SELECT slots.id FROM slots JOIN jobs USING (job_id) WHERE slots.status = 'ready' AND jobs.dry_run = ? " +
    "AND jobs.merkle_root IS NOT NULL ORDER BY slots.id LIMIT 1) RETURNING *",
  ).get(nowIso(), creator, SERVE_DRY ? 1 : 0);
}

// A mint for `creator` to launch: its launch key signs the launch before /launch/prepare builds it.
function reserve(body, ip) {
  throttle(reserves, ip, "mint reservations");
  let creator;
  try {
    creator = new PublicKey(text(body.creator, "creator", 64));
  } catch {
    throw new HttpError(400, "creator must be a Solana address");
  }
  const slot = reserveSlot(creator.toBase58());
  if (!slot) throw new HttpError(503, "no quantum mint is ready right now, try again in a few minutes");
  slotSecrets(slot); // throws unless the bits derive the stored mint, before the mint is handed out
  console.log(`reserved ${slot.mint} for ${slot.reserved_for} (slot ${slot.id})`);
  return { mint: slot.mint, expiresAt: new Date(Date.parse(slot.reserved_at) + RESERVATION_MS).toISOString() };
}

// The slot of a mint /launch/reserve gave `creator`: 404 unless it is reserved for that wallet in this server's pool, 410
// once the reservation has run out (the expiry sweep retires it).
function reservedSlot(mint, creator) {
  const slot = db.prepare("SELECT slots.* FROM slots JOIN jobs USING (job_id) WHERE slots.mint = ? AND jobs.dry_run = ?")
    .get(mint.toBase58(), SERVE_DRY ? 1 : 0);
  if (!["reserved", "retired"].includes(slot?.status) || slot.reserved_for !== creator.toBase58()) {
    throw new HttpError(404, "this mint is not reserved for this wallet");
  }
  if (slot.status === "retired" || Date.parse(slot.reserved_at) + RESERVATION_MS <= Date.now()) {
    throw new HttpError(410, "the reservation of this mint has expired, reserve a new one");
  }
  return slot;
}

// Checks the launch key's signature of this launch, records it and returns the key's public key hash (null without a
// launch key). A WOTS+ key signs one digest only: once a mint holds a signature of one digest, a launch with another
// digest or without a launch key is refused with 409, while the same digest may come again (a retried prepare). The image
// is the uploaded one; a dry-run launch without one hashes as 32 zero bytes.
function recordLaunchKey(slot, p) {
  const refusal = new HttpError(409, "this mint already has a different launch signature");
  if (!p.launchKey) {
    if (slot.launch_digest) throw refusal;
    return null;
  }
  const mint = new PublicKey(slot.mint).toBuffer();
  const imageSha256 = p.image ? sha256(p.image) : Buffer.alloc(32);
  let digest;
  try {
    digest = launchKey.launchDigest({ mint, launcher: p.creator.toBuffer(), name: p.name, symbol: p.symbol, imageSha256 });
  } catch {
    // launchkey.cjs refuses lone surrogates (TypeError) and names or symbols past 65535 bytes (RangeError).
    throw new HttpError(400, "name and symbol must be valid text");
  }
  if (slot.launch_digest && slot.launch_digest !== digest.toString("hex")) throw refusal;
  if (!launchKey.publicKeyHashFromSignature(mint, digest, p.launchKey.signature).equals(p.launchKey.publicKeyHash)) {
    throw new HttpError(400, "launch key signature does not match");
  }
  const recorded = db.prepare(
    "UPDATE slots SET launch_digest = ?, launch_key_hash = ?, launch_key_sig = ?, image_sha256 = ? " +
    "WHERE id = ? AND (launch_digest IS NULL OR launch_digest = ?)",
  ).run(digest.toString("hex"), p.launchKey.publicKeyHash.toString("hex"), p.launchKey.signature.toString("hex"),
    imageSha256.toString("hex"), slot.id, digest.toString("hex"));
  if (!recorded.changes) throw refusal;
  return p.launchKey.publicKeyHash;
}

// The SDK's refusals of a quote mint (create_v2's admission rules). Any other error is ours or the RPC's.
const QUOTE_REFUSALS = new Set([
  "UnsupportedQuoteMintError", "CurveDepthExceededError", "QuoteBondingCurveNotEligibleError",
  "QuoteCurveAwaitingMigrationError", "QuoteReservesOutOfRangeError", "QuotePoolNotFoundError",
]);

// The pair as the SDK resolves it (SOL, Global whitelist, QuoteControl list or pump coin), or null for SOL. Only a custom
// pair (QuoteControl or pump coin) stores its own creator fee rate.
async function resolveQuote(p) {
  if (!p.quote) return null;
  let quote;
  try {
    quote = await online.resolveQuoteMint(p.quote);
  } catch (error) {
    if (QUOTE_REFUSALS.has(error.name) || /^(Quote mint|Pool|Pump coin) /.test(error.message)) {
      throw new HttpError(400, `pump.fun does not accept this quote: ${error.message}`);
    }
    throw error;
  }
  if (p.creatorFeeBps > 0 && quote.source !== "quoteControl" && quote.source !== "pumpCoin") {
    throw new HttpError(400, "creatorFeeBps can only be set on a custom pair; this pair pays the pump.fun fee schedule");
  }
  return quote;
}

// treasury: the vault treasury that becomes the pump creator ("vault" rewards); otherwise the launcher wallet is the creator.
// quote: the resolved pair (resolveQuote), or null for SOL. feeShare: fee share instructions that ride in the launch.
// tables: lookup tables beyond pump.fun's, such as the launch's own (launchTable).
async function buildTransaction({ p, uri, mint, memo, computeUnits, treasury, quote, feeShare = [], tables = [] }) {
  const [global, feeConfig, { value: table }] = await Promise.all([
    online.fetchGlobal(), online.fetchFeeConfig(), connection.getAddressLookupTable(PUMP_LOOKUP_TABLE),
  ]);
  if (!table?.isActive()) throw new HttpError(503, "pump.fun lookup table is unavailable");
  const base = {
    global, mint, name: p.name, symbol: p.symbol, uri,
    creator: treasury || p.creator, user: p.creator, mayhemMode: false, holderReward: p.rewards === "holders",
  };
  let instructions;
  try {
    if (quote) {
      // createV2Instruction encodes any rate; refuse the ones create_v2 would (6077, 6078) up front, as the buy builders do.
      if (p.creatorFeeBps > 0 && (!global.creatorFeeConfigurable || global.maxConfigurableCreatorFeeBps.ltn(p.creatorFeeBps))) {
        throw new Error(`a creator fee of ${p.creatorFeeBps} bps is outside what pump.fun allows now`);
      }
      instructions = [await PUMP_SDK.createV2Instruction({
        ...base, quoteMint: quote.mint, quoteTokenProgram: quote.quoteTokenProgram,
        creatorFeeBps: new BN(p.creatorFeeBps), pumpQuote: quote.pumpQuote?.accounts,
      })];
    } else if (p.devBuyLamports > 0) {
      const solAmount = new BN(p.devBuyLamports);
      const amount = getBuyTokenAmountFromSolAmount({
        global, feeConfig, mintSupply: null, bondingCurve: null, amount: solAmount, quoteMint: NATIVE_MINT,
      });
      instructions = await PUMP_SDK.createV2AndBuyInstructions({ ...base, amount, solAmount });
    } else {
      instructions = [await PUMP_SDK.createV2Instruction(base)];
    }
  } catch (error) {
    throw new HttpError(400, `pump.fun refused these settings: ${error.message}`);
  }
  const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
  // The quote mint stays a static key (create_v2's remaining account 0), readable without the table: in our copy of the
  // table its entry is replaced by the table's own address, which no launch uses, so the compiler cannot pick it.
  const lookup = quote
    ? new AddressLookupTableAccount({
      key: table.key,
      state: { ...table.state, addresses: table.state.addresses.map((address) => (address.equals(quote.mint) ? table.key : address)) },
    })
    : table;
  const message = new TransactionMessage({
    payerKey: p.creator,
    recentBlockhash: blockhash,
    instructions: [
      ComputeBudgetProgram.setComputeUnitLimit({ units: computeUnits }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: MICRO_LAMPORTS }),
      ...instructions,
      ...feeShare,
      new TransactionInstruction({ programId: MEMO_PROGRAM_ID, keys: [], data: Buffer.from(memo, "utf8") }),
    ],
  }).compileToV0Message([lookup, ...tables]);
  return { tx: new VersionedTransaction(message), lastValidBlockHeight };
}

// Sends instructions signed and paid by the table authority, and waits until they are confirmed. Returns the signature
// and the slot it landed in.
async function sendAuthorityTx(instructions, units = TABLE_COMPUTE_UNITS) {
  const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
  const tx = new VersionedTransaction(new TransactionMessage({
    payerKey: TABLE_AUTHORITY.publicKey,
    recentBlockhash: blockhash,
    instructions: [
      ComputeBudgetProgram.setComputeUnitLimit({ units }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: MICRO_LAMPORTS }),
      ...instructions,
    ],
  }).compileToV0Message());
  tx.sign([TABLE_AUTHORITY]);
  const signature = await connection.sendRawTransaction(tx.serialize(), { skipPreflight: false, preflightCommitment: "confirmed" });
  const { value } = await connection.confirmTransaction({ signature, blockhash, lastValidBlockHeight }, "confirmed");
  if (value.err) throw new Error(`transaction ${signature} failed: ${JSON.stringify(value.err)}`);
  const status = (await connection.getSignatureStatuses([signature])).value[0];
  return { signature, slot: status?.slot ?? 0 };
}

// The accounts of a compiled launch that a lookup table can hold: every static key but the signers and the programs
// it calls (a program id must be a static key).
function tableAddresses(message) {
  const signers = message.header.numRequiredSignatures;
  const programs = new Set(message.compiledInstructions.map((ix) => ix.programIdIndex));
  return message.staticAccountKeys.filter((key, i) => i >= signers && !programs.has(i));
}

// A lookup table for a slot's launch that holds every account `addresses` names: an active one this slot already has
// from the last TABLE_REUSE_MS, or a new one the authority makes and pays for. Waits until the table is usable (one
// slot after it was filled). Throws when the authority cannot afford one or the chain refuses it; the caller then
// launches without it.
async function launchTable(slotId, addresses) {
  const recent = new Date(Date.now() - TABLE_REUSE_MS).toISOString();
  for (const row of db.prepare("SELECT address FROM launch_tables WHERE slot_id = ? AND status = 'active' AND created_at > ?").all(slotId, recent)) {
    const { value } = await connection.getAddressLookupTable(new PublicKey(row.address));
    if (value?.isActive() && addresses.every((address) => value.state.addresses.some((held) => held.equals(address)))) return value;
  }
  const rent = await connection.getMinimumBalanceForRentExemption(56 + 32 * addresses.length);
  if (await connection.getBalance(TABLE_AUTHORITY.publicKey, "confirmed") < rent + TABLE_FEE_RESERVE) {
    throw new Error(`the table authority ${TABLE_AUTHORITY.publicKey.toBase58()} is low on SOL`);
  }
  const authority = TABLE_AUTHORITY.publicKey;
  // One retry with a fresh recent slot: the first table made on a fresh test fork failed its preflight once.
  let made = null;
  let address;
  for (let attempt = 0; attempt < 2 && !made; attempt++) {
    const recentSlot = await connection.getSlot("finalized");
    let create;
    [create, address] = AddressLookupTableProgram.createLookupTable({ authority, payer: authority, recentSlot });
    const extend = AddressLookupTableProgram.extendLookupTable({ lookupTable: address, authority, payer: authority, addresses });
    // Recorded before it is sent, so the sweep closes it whatever happens next (one never made is marked closed).
    db.prepare("INSERT OR IGNORE INTO launch_tables (address, slot_id, created_at, status) VALUES (?, ?, ?, 'active')")
      .run(address.toBase58(), slotId, nowIso());
    made = await sendAuthorityTx([create, extend]).catch((error) => {
      if (attempt === 1) throw error;
      console.error(`making a launch table for slot ${slotId} failed, retrying: ${error.message}`);
      return null;
    });
  }
  const { signature, slot } = made;
  db.prepare("UPDATE launch_tables SET signature = ? WHERE address = ?").run(signature, address.toBase58());
  console.log(`launch table ${address.toBase58()} for slot ${slotId} (${addresses.length} accounts) in ${signature}`);
  for (let i = 0; i < 40; i++) {
    const [{ value }, now] = await Promise.all([connection.getAddressLookupTable(address), connection.getSlot("confirmed")]);
    if (value && now > Math.max(slot, Number(value.state.lastExtendedSlot))) return value;
    await sleep(400);
  }
  throw new Error(`launch table ${address.toBase58()} did not become usable`);
}

// Deactivates the tables no launch can use any more (TABLE_LIFETIME_MS old), and closes the cooled-down ones into the
// authority. A table that is not on chain (its creation failed) is marked closed. Each failure is retried next sweep.
async function sweepTables() {
  const before = (ms) => new Date(Date.now() - ms).toISOString();
  const authority = TABLE_AUTHORITY.publicKey;
  for (const row of db.prepare("SELECT * FROM launch_tables WHERE status = 'active' AND created_at < ?").all(before(TABLE_LIFETIME_MS))) {
    try {
      const lookupTable = new PublicKey(row.address);
      const { value } = await connection.getAddressLookupTable(lookupTable);
      if (!value) {
        db.prepare("UPDATE launch_tables SET status = 'closed' WHERE address = ?").run(row.address);
        continue;
      }
      if (value.state.deactivationSlot === U64_MAX) {
        await sendAuthorityTx([AddressLookupTableProgram.deactivateLookupTable({ lookupTable, authority })], 5_000);
      }
      db.prepare("UPDATE launch_tables SET status = 'deactivating', deactivated_at = ? WHERE address = ?").run(nowIso(), row.address);
      console.log(`deactivated launch table ${row.address}`);
    } catch (error) {
      console.error(`deactivating launch table ${row.address}: ${error.message}`);
    }
  }
  for (const row of db.prepare("SELECT * FROM launch_tables WHERE status = 'deactivating' AND deactivated_at < ?").all(before(TABLE_COOLDOWN_MS))) {
    try {
      const lookupTable = new PublicKey(row.address);
      if (await connection.getAccountInfo(lookupTable, "confirmed")) {
        await sendAuthorityTx([AddressLookupTableProgram.closeLookupTable({ lookupTable, authority, recipient: authority })], 5_000);
      }
      db.prepare("UPDATE launch_tables SET status = 'closed' WHERE address = ?").run(row.address);
      console.log(`closed launch table ${row.address}`);
    } catch (error) {
      console.error(`closing launch table ${row.address} (retried next sweep): ${error.message}`);
    }
  }
}

// The flat fee of a "holders" launch, or of any launch with a dev buy (which leaves no room for the split), while sharing
// is on: a transfer of FLAT_FEE_LAMPORTS from the launcher to FEE_SHARE.wallet, or nothing (no flat fee set, a "creator"
// or "vault" launch without a dev buy, or the share wallet's own launch).
function flatFeeInstructions(launcher, rewards, devBuy) {
  if (!FLAT_FEE_LAMPORTS || (rewards !== "holders" && !devBuy) || launcher.equals(FEE_SHARE.wallet)) return [];
  return [SystemProgram.transfer({ fromPubkey: launcher, toPubkey: FEE_SHARE.wallet, lamports: FLAT_FEE_LAMPORTS })];
}

// The instructions that give FEE_SHARE.bps of `mint`'s creator fees to FEE_SHARE.wallet and the rest to `beneficiary`
// (feeShareBeneficiary), after the create (and dev buy): create_fee_sharing_config, which only the pump creator (the
// launcher's wallet, also on a "vault" launch that shares) may pay for and which makes it the admin, then the one update
// of the shares, which revokes the admin and so locks the split. A token pair's update needs the quote account of the
// sharing config's creator vault. On their own after the launch (`separate`), a sweep goes first: creator fees that v3
// trades left on the curve meanwhile block the config (6095 CreatorFeesNotSwept).
async function feeShareInstructions({ launcher, beneficiary, mint, quote, separate }) {
  const shares = {
    authority: launcher, mint, currentShareholders: [launcher], bondingCurveComplete: false,
    newShareholders: [{ address: beneficiary, shareBps: 10_000 - FEE_SHARE.bps }, { address: FEE_SHARE.wallet, shareBps: FEE_SHARE.bps }],
  };
  const sweep = separate
    ? [await PUMP_SDK.sweepCreatorFeeInstruction({
      payer: launcher, mint, creator: launcher, quoteMint: quote ? quote.mint : PublicKey.default, quoteTokenProgram: quote ? quote.quoteTokenProgram : TOKEN_PROGRAM_ID,
    })]
    : [];
  const config = await PUMP_SDK.createFeeSharingConfig({ creator: launcher, mint, pool: null });
  if (!quote) return [...sweep, config, await PUMP_SDK.updateFeeShares(shares)];
  const vault = creatorVaultPda(feeSharingConfigPda(mint));
  return [
    ...sweep,
    config,
    createAssociatedTokenAccountIdempotentInstruction(
      launcher, getAssociatedTokenAddressSync(quote.mint, vault, true, quote.quoteTokenProgram), vault, quote.mint, quote.quoteTokenProgram,
    ),
    await PUMP_SDK.updateFeeSharesV2({ ...shares, quoteMint: quote.mint, quoteTokenProgram: quote.quoteTokenProgram }),
  ];
}

// The fee share of a "creator" launch as a transaction of its own (feeShareTransaction), for a launch too large to carry
// it. The wallet signs it with the launch: same blockhash, so the two expire together.
async function buildFeeShareTransaction({ launcher, mint, quote, blockhash }) {
  const { value: table } = await connection.getAddressLookupTable(PUMP_LOOKUP_TABLE);
  if (!table?.isActive()) throw new HttpError(503, "pump.fun lookup table is unavailable");
  return new VersionedTransaction(new TransactionMessage({
    payerKey: launcher,
    recentBlockhash: blockhash,
    instructions: [
      ComputeBudgetProgram.setComputeUnitLimit({ units: FEE_SHARE_COMPUTE_UNITS }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: MICRO_LAMPORTS }),
      ...await feeShareInstructions({ launcher, beneficiary: launcher, mint, quote, separate: true }),
    ],
  }).compileToV0Message([table]));
}

// Lamports a separate fee share transaction spends: the rent of the sharing config (and of its creator vault's quote
// account on a token pair), its signature fee and its priority fee.
async function feeShareCost(quoted) {
  const rents = await Promise.all([SHARING_CONFIG_LEN, ...(quoted ? [QUOTE_ACCOUNT_LEN] : [])]
    .map((length) => connection.getMinimumBalanceForRentExemption(length)));
  return rents.reduce((sum, rent) => sum + rent, 5000 + Math.ceil((FEE_SHARE_COMPUTE_UNITS * MICRO_LAMPORTS) / 1_000_000));
}

// Serialized length of a transaction; web3.js throws instead once the message alone passes 1232 bytes.
function serializedSize(tx) {
  try {
    return tx.serialize().length;
  } catch {
    return Infinity;
  }
}

// action: what the wallet is asked to do, for the error messages ("launch", "fee collection" or "fee share"). signed: every
// signature is in place, so the simulation checks them and keeps the transaction's own blockhash. watch: accounts whose
// state after the transaction comes back in `accounts`.
async function simulate(tx, action = "launch", signed = false, watch = []) {
  const config = signed ? { sigVerify: true } : { sigVerify: false, replaceRecentBlockhash: true };
  const { value } = await connection.simulateTransaction(
    tx, watch.length ? { ...config, accounts: { encoding: "base64", addresses: watch.map(String) } } : config,
  );
  if (value.err) {
    const logs = (value.logs || []).join("\n");
    if (value.err === "BlockhashNotFound") throw new HttpError(400, `the ${action} transaction expired before it was submitted, prepare it again`);
    if (/insufficient lamports|insufficient funds|no record of a prior credit/i.test(logs + JSON.stringify(value.err))) {
      throw new HttpError(400, `the ${action === "launch" ? "launcher" : "payer"} wallet does not have enough SOL for this ${action}`);
    }
    throw new HttpError(400, `${action} would fail: ${(value.logs || []).slice(-1)[0] || JSON.stringify(value.err)}`);
  }
  return value;
}

// At most PREPARES_PER_HOUR calls per address per hour in `store`.
function throttle(store, ip, what) {
  const hits = (store.get(ip) || []).filter((t) => Date.now() - t < 3_600_000);
  if (hits.length >= PREPARES_PER_HOUR) throw new HttpError(429, `too many ${what}, try again later`);
  store.set(ip, [...hits, Date.now()]);
}

async function prepare(body, ip) {
  throttle(prepares, ip, "launch attempts");

  const p = parseLaunch(body);
  // Checked before a slot is reserved, so a bad vault or quote leaves the pool untouched.
  const vault = p.rewards === "vault" ? await loadVault(p.vault) : null;
  const quote = await resolveQuote(p);
  const slot = p.mint ? reservedSlot(p.mint, p.creator) : reserveSlot(p.creator.toBase58());
  if (!slot) throw new HttpError(503, "no quantum mint is ready right now, try again in a few minutes");
  // A mint from /launch/reserve is already known to its launcher, so it stays reserved for them whatever happens here.
  let handedOut = Boolean(p.mint);
  try {
    const job = db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(slot.job_id);
    const mint = slotSecrets(slot).publicKey;
    const { root } = poolTree(slot.job_id);
    const keyHash = recordLaunchKey(slot, p);
    const { metadataUri: uri, image } = p.metadataUri ? { metadataUri: p.metadataUri, image: null } : await uploadMetadata(p);
    const launch = { p, uri, mint, memo: proofMemo(slot, job, keyHash), treasury: vault?.treasury, quote };
    // QUBIT's fee rides in the launch, atomic with it: the split of the creator fees (pump.fun's fee sharing, locked in
    // the same transaction) on a "creator" or "vault" launch, the flat fee on a "holders" one, whose creator fees cannot be
    // split. A "vault" launch that carries the split has the launcher's wallet as pump creator until the sharing config
    // takes over in the same transaction, with the treasury holding the rest. When the launch with its fee is too large
    // for the wallet's size limit, it gets a lookup table of its own (launchTable, with LAUNCH_TABLE_KEYPAIR). Still too
    // large: a launch with a dev buy tries the flat fee instead and otherwise goes without a QUBIT fee (dev buys come
    // first); a "creator" launch may send the split as its own transaction (FEE_SHARE_SEPARATE); any other is refused.
    const devBuy = p.devBuyLamports > 0;
    const beneficiary = feeShareBeneficiary(p.creator, p.rewards, vault?.treasury);
    const options = [];
    if (beneficiary) {
      options.push({ kind: "split", fee: await feeShareInstructions({ launcher: p.creator, beneficiary, mint, quote, separate: false }) });
    }
    const flat = FEE_SHARE ? flatFeeInstructions(p.creator, p.rewards, devBuy) : [];
    if (flat.length > 0 && (!beneficiary || devBuy)) options.push({ kind: "flat", fee: flat });
    const plan = (option) => (option ? { ...launch, treasury: option.kind === "split" ? undefined : launch.treasury, feeShare: option.fee } : launch);
    const fits = (built) => serializedSize(built.tx) <= MAX_LAUNCH_TX_BYTES;
    let chosen = null;
    let table = null;
    let probe;
    for (const option of options) {
      probe = await buildTransaction({ ...plan(option), computeUnits: 1_400_000 });
      if (fits(probe)) {
        chosen = option;
        break;
      }
      if (!TABLE_AUTHORITY) continue;
      const own = await launchTable(slot.id, tableAddresses(probe.tx.message))
        .catch((error) => console.error(`no launch table for slot ${slot.id}: ${error.message}`));
      if (!own) continue;
      const tabled = await buildTransaction({ ...plan(option), computeUnits: 1_400_000, tables: [own] });
      if (fits(tabled)) {
        [chosen, table, probe] = [option, own, tabled];
        break;
      }
    }
    const tooLarge = options.length > 0 && !chosen;
    const separate = tooLarge && !devBuy && Boolean(beneficiary) && FEE_SHARE_SEPARATE && p.rewards === "creator";
    if (tooLarge && !separate && !devBuy) {
      throw new HttpError(400, "this name and ticker make the launch too large to carry QUBIT's fee; use a shorter name or ticker");
    }
    if (!chosen) probe = await buildTransaction({ ...launch, computeUnits: 1_400_000 });
    if (!fits(probe)) {
      throw new HttpError(400, "this name and ticker make the launch too large for wallet safety checks; use a shorter name or ticker");
    }
    const { unitsConsumed: units } = await simulate(probe.tx);
    // Unsigned: the wallet signs first (and may add Lighthouse assertions), then /launch/submit adds the mint's signature.
    const built = await buildTransaction({ ...plan(chosen), computeUnits: Math.ceil(units * 1.25), tables: table ? [table] : [] });
    if (!fits(built)) throw new Error(`slot ${slot.id}: the final launch outgrew the size its probe had`);
    const transaction = Buffer.from(built.tx.serialize()).toString("base64");
    const feeShareTransaction = separate
      ? Buffer.from((await buildFeeShareTransaction({ launcher: p.creator, mint, quote, blockhash: built.tx.message.recentBlockhash }))
        .serialize()).toString("base64")
      : null;
    db.prepare("UPDATE slots SET name = ?, symbol = ?, rewards = ?, vault = ?, uri = ?, image = ?, quote = ?, prepared_tx = ? WHERE id = ?")
      .run(p.name, p.symbol, p.rewards, vault ? vault.vault.toBase58() : null, uri, image, quote ? quote.mint.toBase58() : null, transaction, slot.id);
    handedOut = true;
    const fee = chosen ? `${chosen.kind}${table ? `, table ${table.key.toBase58()}` : ""}` : separate ? "separate split" : "no QUBIT fee";
    console.log(`prepared ${slot.mint} for ${p.creator.toBase58()} (slot ${slot.id}, ${p.rewards} rewards, quote ${quote ? quote.mint.toBase58() : "SOL"}, ${fee})`);
    return {
      mint: slot.mint,
      transaction,
      lastValidBlockHeight: built.lastValidBlockHeight,
      expiresAt: new Date(Date.parse(slot.reserved_at) + RESERVATION_MS).toISOString(),
      rewards: p.rewards,
      quote: quote ? quote.mint.toBase58() : null,
      proof: { job: slot.job_id, slice: slot.slice_index, root, dryRun: Boolean(job.dry_run) },
      ...(feeShareTransaction && { feeShareTransaction }),
      ...(FEE_SHARE && {
        feeShareBps: chosen?.kind === "split" || separate ? FEE_SHARE.bps : 0,
        flatFeeLamports: chosen?.kind === "flat" ? FLAT_FEE_LAMPORTS : 0,
      }),
    };
  } finally {
    // Nothing left the server: the mint is still unknown to anyone, so it can be offered again.
    if (!handedOut) db.prepare("UPDATE slots SET status = 'ready', reserved_at = NULL, reserved_for = NULL WHERE id = ?").run(slot.id);
  }
}

// A base64 version 0 transaction of at most 1232 bytes.
function readTransaction(value) {
  const raw = typeof value === "string" && value.length <= 2 * MAX_TX_BYTES && /^[A-Za-z0-9+/]+={0,2}$/.test(value)
    ? Buffer.from(value, "base64")
    : null;
  if (!raw || raw.length > MAX_TX_BYTES) throw new HttpError(400, "transaction must be a base64 transaction of at most 1232 bytes");
  let tx;
  try {
    tx = VersionedTransaction.deserialize(raw);
  } catch {
    throw new HttpError(400, "transaction does not decode");
  }
  if (tx.version !== 0) throw new HttpError(400, "transaction must be a version 0 transaction");
  return tx;
}

const sameInstruction = (a, b) => a.programId.equals(b.programId) && a.data.equals(b.data) && a.keys.length === b.keys.length &&
  a.keys.every((key, i) => key.pubkey.equals(b.keys[i].pubkey) && key.isSigner === b.keys[i].isSigner && key.isWritable === b.keys[i].isWritable);

// Why the wallet-signed `submitted` transaction is not the `prepared` launch, or null when it is. The wallet may only add
// Lighthouse assertions that leave the mint alone, and add or change compute budget instructions; every other
// instruction must match in order, down to each account's signer and writable flags (set per message, so a Lighthouse
// instruction that lists the mint at all lists it as a signer). `tables`: the lookup tables of the prepared launch.
// A fee share transaction (`what` "fee share") is checked the same way, except that only the wallet signs it.
// Whether a Lighthouse instruction the wallet added could use the mint's signature; null when it cannot. A transaction's
// signer and writable flags belong to the account, not the instruction, so the mint (a signer of the launch) shows as
// signer and writable in every instruction that lists it, even a read-only check (Phantom's checks now read the new
// mint). What matters is how Lighthouse uses it. Lighthouse (immutable on mainnet: no upgrade authority) reads its first
// data byte as the instruction: MemoryWrite (0) takes a payer that signs and pays and a writable memory account, then
// copies account 4 into memory; MemoryClose (1) takes a payer and a memory account; the assertions (2 to 17) only read
// their accounts and call nothing that could use a signature.
function lighthouseMintProblem(ix, mint) {
  const at = ix.keys.flatMap(({ pubkey }, i) => (pubkey.equals(mint) ? [i] : []));
  if (at.length === 0) return null;
  const kind = ix.data.length > 0 ? ix.data[0] : -1;
  if (kind >= 2 && kind <= 17) return null;
  if (kind === 0 && at.every((i) => i === 4)) return null;
  return kind === 0 || kind === 1
    ? "a Lighthouse memory instruction uses the mint as its payer or memory account"
    : "an unknown Lighthouse instruction lists the mint";
}

function submissionProblem({ prepared, submitted, tables, payer, mint, what = "launch" }) {
  const message = submitted.message;
  if (!message.staticAccountKeys[0]?.equals(payer)) return "the fee payer is not the wallet this mint is reserved for";
  if (message.recentBlockhash !== prepared.message.recentBlockhash) return "the blockhash is not the one of the prepared transaction";
  if (what !== "launch") {
    if (message.header.numRequiredSignatures !== 1) return "the transaction must need exactly one signature, the wallet's";
  } else if (message.header.numRequiredSignatures !== 2 || !message.staticAccountKeys[1]?.equals(mint)) {
    return "the transaction must need exactly two signatures, the wallet's and the mint's";
  }
  const known = new Set(prepared.message.addressTableLookups.map(({ accountKey }) => accountKey.toBase58()));
  if (message.addressTableLookups.some(({ accountKey }) => !known.has(accountKey.toBase58()))) {
    return `the transaction loads accounts from a lookup table the ${what} does not use`;
  }
  let instructions;
  try {
    instructions = TransactionMessage.decompile(message, { addressLookupTableAccounts: tables }).instructions;
  } catch {
    return "the transaction refers to accounts it does not contain";
  }
  const isBudget = (ix) => ix.programId.equals(ComputeBudgetProgram.programId);
  const launch = TransactionMessage.decompile(prepared.message, { addressLookupTableAccounts: tables }).instructions.filter((ix) => !isBudget(ix));
  const kept = [];
  for (const ix of instructions) {
    if (isBudget(ix)) {
      if (ix.keys.length) return "a compute budget instruction lists accounts";
    } else if (ix.programId.equals(LIGHTHOUSE_PROGRAM_ID)) {
      const problem = lighthouseMintProblem(ix, mint);
      if (problem) return problem;
    } else if (!launch.some((ours) => ours.programId.equals(ix.programId))) {
      return `the transaction adds an instruction for program ${ix.programId.toBase58()}; only Lighthouse and compute budget instructions may be added`;
    } else kept.push(ix);
  }
  if (kept.length !== launch.length) return `the transaction adds or leaves out ${what} instructions`;
  const changed = kept.findIndex((ix, i) => !sameInstruction(ix, launch[i]));
  return changed < 0 ? null : `${what} instruction ${changed + 1} differs from the prepared transaction`;
}

// Whether signature 0, the fee payer's (the wallet's), signs exactly this message.
function walletSigned(tx) {
  try {
    return ed25519.verify(tx.signatures[0], tx.message.serialize(), tx.message.staticAccountKeys[0].toBytes(), { zip215: false });
  } catch {
    return false;
  }
}

// The launch the wallet signed: checked against the prepared transaction, then signed by the mint, simulated with every
// signature checked and sent. A dry-run server only simulates and returns the logs.
async function submit(body, ip) {
  throttle(submits, ip, "launch submissions");
  let mint;
  try {
    mint = new PublicKey(String(body.mint));
  } catch {
    throw new HttpError(400, "mint must be a Solana address");
  }
  const slot = db.prepare("SELECT slots.* FROM slots JOIN jobs USING (job_id) WHERE slots.mint = ? AND jobs.dry_run = ?")
    .get(mint.toBase58(), SERVE_DRY ? 1 : 0);
  if (!slot) throw new HttpError(404, "unknown mint");
  if (slot.status === "retired" || (slot.status === "reserved" && Date.parse(slot.reserved_at) + RESERVATION_MS <= Date.now())) {
    throw new HttpError(410, "the reservation of this mint has expired, prepare the launch again");
  }
  if (slot.status !== "reserved" || !slot.prepared_tx) throw new HttpError(400, `mint is ${slot.status}, not a prepared launch`);
  const tx = readTransaction(body.transaction);
  const prepared = VersionedTransaction.deserialize(Buffer.from(slot.prepared_tx, "base64"));
  const tables = await Promise.all(prepared.message.addressTableLookups.map(async ({ accountKey }) => {
    const { value } = await connection.getAddressLookupTable(accountKey);
    if (!value) throw new HttpError(503, `lookup table ${accountKey.toBase58()} is unavailable`);
    return value;
  }));
  const problem = submissionProblem({ prepared, submitted: tx, tables, payer: new PublicKey(slot.reserved_for), mint });
  if (problem) throw new HttpError(400, problem);
  if (!walletSigned(tx)) throw new HttpError(400, "the wallet signature is missing or does not sign this transaction");
  const share = await checkedFeeShare(slot, prepared, tables, body.feeShareTransaction);
  tx.sign([slotSecrets(slot)]);
  const { logs, accounts } = await simulate(tx, "launch", true, share?.tx ? [slot.reserved_for] : []);
  if (share?.tx && (accounts?.[0]?.lamports ?? 0) < await feeShareCost(share.quoted)) {
    throw new HttpError(400, "the launcher wallet would not have enough SOL left for the fee share transaction after this launch");
  }
  if (SERVE_DRY) return { logs };
  const signature = bs58.encode(tx.signatures[0]);
  if (share) db.prepare("UPDATE slots SET fee_share_status = ? WHERE id = ?").run(share.tx ? "pending" : share.flat ? "flat" : "locked", slot.id);
  await connection.sendRawTransaction(tx.serialize(), { skipPreflight: true });
  console.log(`submitted ${slot.mint} for ${slot.reserved_for} in ${signature}`);
  watchLaunch(slot.id, signature).catch((error) => console.error(`watching ${signature}:`, error.message));
  if (!share?.tx) return { signature };
  sendFeeShare(slot, signature, share.tx).catch((error) => console.error(`FEE SHARE FAILED for ${slot.mint}:`, error.message));
  return { signature, feeShareSignature: bs58.encode(share.tx.signatures[0]) };
}

// The fee share a launch carries while sharing is on: { tx: null } when the prepared launch holds it (submissionProblem
// has checked it with the rest of the launch); for a "creator" launch prepared without it under FEE_SHARE_SEPARATE, the
// request's feeShareTransaction, signed by the wallet and checked like the launch against a rebuild of the prepared one:
// { tx, quoted }; otherwise null.
async function checkedFeeShare(slot, prepared, tables, value) {
  if (!FEE_SHARE) return null;
  const launcher = new PublicKey(slot.reserved_for);
  const launch = TransactionMessage.decompile(prepared.message, { addressLookupTableAccounts: tables }).instructions;
  if (launch.some((ix) => ix.programId.equals(PUMP_FEE_PROGRAM_ID))) return { tx: null };
  // A "holders" launch that pays the flat fee (submissionProblem has checked the transfer with the rest of the launch).
  if (launch.some((ix) => ix.programId.equals(SystemProgram.programId) && ix.keys[1]?.pubkey.equals(FEE_SHARE.wallet))) {
    return { tx: null, flat: true };
  }
  // Prepared without the split: it did not fit, or nothing is shared (holder rewards, the share wallet's own launch).
  if (!FEE_SHARE_SEPARATE || !feeShareBeneficiary(launcher, slot.rewards)) return null;
  if (value === undefined || value === null) {
    throw new HttpError(400, "this launch needs the feeShareTransaction of /launch/prepare, signed by the wallet with it; prepare it again");
  }
  let submitted;
  try {
    submitted = readTransaction(value);
  } catch (error) {
    throw new HttpError(400, `feeShareTransaction: ${error.message}`);
  }
  const mint = new PublicKey(slot.mint);
  const quote = slot.quote ? { mint: new PublicKey(slot.quote), quoteTokenProgram: await online.fetchQuoteTokenProgram(new PublicKey(slot.quote)) } : null;
  const expected = await buildFeeShareTransaction({ launcher, mint, quote, blockhash: prepared.message.recentBlockhash });
  const problem = submissionProblem({ prepared: expected, submitted, tables, payer: launcher, mint, what: "fee share" });
  if (problem) throw new HttpError(400, `feeShareTransaction: ${problem}`);
  if (!walletSigned(submitted)) throw new HttpError(400, "the wallet signature is missing or does not sign the feeShareTransaction");
  return { tx: submitted, quoted: Boolean(quote) };
}

// Sends a launch's own fee share transaction once the launch has confirmed (the sharing config needs the coin), re-sending
// it until it confirms or its blockhash, the launch's, runs out. fee_share_status keeps the outcome; a coin that ends up
// without its share is logged as FEE SHARE FAILED.
async function sendFeeShare(slot, launchSignature, feeTx) {
  const signature = bs58.encode(feeTx.signatures[0]);
  const statusOf = async (sig, history = false) => (await connection.getSignatureStatuses([sig], { searchTransactionHistory: history })).value[0];
  const landed = (status) => status?.confirmationStatus === "confirmed" || status?.confirmationStatus === "finalized";
  const expired = async () => !(await connection.isBlockhashValid(feeTx.message.recentBlockhash, { commitment: "confirmed" })).value;
  try {
    for (;;) {
      const launch = await statusOf(launchSignature);
      if (landed(launch)) break;
      if (launch?.err) return; // no coin, nothing to share; the expiry sweep returns the mint to stock
      if (await expired()) {
        // A launch processed in its last valid block still confirms after its blockhash has expired, and so would be
        // left without its share.
        await sleep(5000);
        if (landed(await statusOf(launchSignature, true))) throw new Error("the launch confirmed only as its blockhash expired");
        return;
      }
      await sleep(400);
    }
    await simulate(feeTx, "fee share", true);
    const raw = feeTx.serialize();
    for (;;) {
      await connection.sendRawTransaction(raw, { skipPreflight: true }).catch(() => {});
      await sleep(2000);
      const fee = await statusOf(signature);
      if (fee?.err) throw new Error(`it failed on-chain: ${JSON.stringify(fee.err)}`);
      if (landed(fee)) break;
      if (await expired()) {
        await sleep(5000);
        if (landed(await statusOf(signature, true))) break;
        throw new Error("its blockhash expired before it landed");
      }
    }
    db.prepare("UPDATE slots SET fee_share_status = 'locked' WHERE id = ?").run(slot.id);
    console.log(`fee share of ${slot.mint} locked in ${signature}`);
  } catch (error) {
    console.error(`FEE SHARE FAILED for ${slot.mint} (launch ${launchSignature}, fee share ${signature}): ${error.message}`);
    db.prepare("UPDATE slots SET fee_share_status = 'failed' WHERE id = ?").run(slot.id);
  }
}

// Lists a submitted launch as soon as it confirms, instead of waiting for /launch/confirm or the expiry sweep.
async function watchLaunch(id, signature) {
  for (let i = 0; i < 45; i++) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const status = (await connection.getSignatureStatuses([signature], { searchTransactionHistory: true })).value[0];
    if (status?.err) return;
    if (status?.confirmationStatus === "confirmed" || status?.confirmationStatus === "finalized") {
      const tx = await connection.getTransaction(signature, { maxSupportedTransactionVersion: 0, commitment: "confirmed" });
      const launchedAt = tx?.blockTime ? new Date(tx.blockTime * 1000).toISOString() : nowIso();
      if (db.prepare("SELECT status FROM slots WHERE id = ?").get(id)?.status === "reserved") markLaunched(id, signature, launchedAt);
      return;
    }
  }
}

// Why a fetched transaction is not the on-chain launch of this slot, or null when it is: a successful transaction paid by
// the launcher, signed by the mint, creating the coin on pump.fun, with this slot's proof in its memo.
function launchProblem(slot, tx) {
  if (tx.meta?.err) return "the transaction failed on-chain";
  const keys = tx.transaction.message.staticAccountKeys.map(String);
  const signers = keys.slice(0, tx.transaction.message.header.numRequiredSignatures);
  const logs = (tx.meta?.logMessages || []).join("\n");
  if (keys[0] !== slot.reserved_for) return "its fee payer is not the launcher";
  if (!signers.includes(slot.mint)) return "the mint did not sign it";
  if (!logs.includes(`Program ${PUMP_PROGRAM_ID.toBase58()} invoke`) || !logs.includes("Instruction: CreateV2")) {
    return "it does not create a pump.fun coin";
  }
  if (!logs.includes(`slice ${slot.slice_index}, counter ${slot.counter}`)) return "its memo does not carry this slot's proof";
  return null;
}

async function confirm(body) {
  let mint;
  try {
    mint = new PublicKey(String(body.mint)).toBase58();
  } catch {
    throw new HttpError(400, "mint must be a Solana address");
  }
  const slot = db.prepare("SELECT * FROM slots WHERE mint = ?").get(mint);
  if (!slot) throw new HttpError(404, "unknown mint");
  if (slot.status === "launched") return proof(slot);
  if (slot.status !== "reserved") throw new HttpError(409, `mint is ${slot.status}`);
  const signature = text(body.signature, "signature", 120);
  const tx = await connection.getTransaction(signature, { maxSupportedTransactionVersion: 0, commitment: "confirmed" });
  if (!tx) throw new HttpError(404, "transaction not found yet, try again in a few seconds");
  const problem = launchProblem(slot, tx);
  if (problem) throw new HttpError(400, `transaction is not the launch of this mint: ${problem}`);
  const account = await connection.getAccountInfo(new PublicKey(mint), "confirmed");
  if (!account?.owner.equals(TOKEN_2022_PROGRAM_ID)) throw new HttpError(400, "mint does not exist on-chain");
  markLaunched(slot.id, signature, new Date(tx.blockTime * 1000).toISOString());
  return proof(db.prepare("SELECT * FROM slots WHERE id = ?").get(slot.id));
}

// Clears a reservation and everything the launcher sent for it; the slot's bits, counter and mint stay as ground.
function returnToStock(id, from) {
  const done = db.prepare(
    "UPDATE slots SET status = 'ready', reserved_at = NULL, reserved_for = NULL, name = NULL, symbol = NULL, rewards = NULL, " +
    "vault = NULL, uri = NULL, image = NULL, quote = NULL, prepared_tx = NULL, launch_digest = NULL, launch_key_hash = NULL, " +
    "launch_key_sig = NULL, image_sha256 = NULL WHERE id = ? AND status = ?",
  ).run(id, from).changes;
  if (done && FEE_SHARE) db.prepare("UPDATE slots SET fee_share_status = NULL WHERE id = ?").run(id);
  if (done) console.log(`returned unused reservation ${id} to stock`);
}

function markLaunched(id, signature, launchedAt) {
  db.prepare("UPDATE slots SET status = 'launched', launch_sig = ?, launched_at = ? WHERE id = ?").run(signature, launchedAt, id);
  console.log(`launched slot ${id} in ${signature}`);
}

function proof(slot) {
  const job = db.prepare("SELECT * FROM jobs WHERE job_id = ?").get(slot.job_id);
  slotSecrets(slot); // throws unless the bits still derive the stored mint
  const tree = poolTree(slot.job_id);
  const vault = slot.rewards === "vault" ? slot.vault : null;
  return {
    mint: slot.mint, name: slot.name, symbol: slot.symbol, quote: slot.quote ?? null,
    launchSignature: slot.launch_sig, launchedAt: slot.launched_at,
    creator: {
      rewards: slot.rewards ?? null, wallet: slot.reserved_for, vault, treasury: vault ? treasuryOf(vault).toBase58() : null,
    },
    // The one-time WOTS+ key (launchkey.cjs) that signed the digest of mint, launcher, name, symbol and image; null for
    // coins launched without one.
    launchKey: slot.launch_key_hash
      ? { publicKeyHash: slot.launch_key_hash, signature: slot.launch_key_sig, imageSha256: slot.image_sha256, digest: slot.launch_digest }
      : null,
    job: { id: job.job_id, backend: job.backend, shots: job.shots, dryRun: Boolean(job.dry_run) },
    slice: slot.slice_index,
    bitstrings: JSON.parse(slot.bitstrings),
    counter: slot.counter,
    pool: {
      root: tree.root, slices: tree.slices, sealedAt: job.sealed_utc, path: merklePath(tree, slot.slice_index),
      rule: "leaf = SHA-256(0x00 || entropy), node = SHA-256(0x01 || left || right), leaves padded with 32 zero " +
        "bytes to a power of two; the path runs from leaf to root, and bit i of the slice number set means sibling i is on the left",
    },
    rule: `seed = SHA-256(first 256 bits of the 16 bitstrings, MSB-first || n as 8-byte big-endian); ` +
      `mint = base58(ed25519 public key); n is the smallest counter whose mint ends in "${SUFFIX}"`,
  };
}

async function token(mint) {
  const slot = db.prepare("SELECT * FROM slots WHERE mint = ? AND status = 'launched'").get(mint);
  if (!slot) throw new HttpError(404, "no launched token with this mint");
  // While sharing is on, feeShare: the QUBIT share this launch carries (fee_share_status) and the beneficiary that holds the
  // rest of the split (the vault treasury of a "vault" launch, else the launcher's wallet), or null for one that shares nothing.
  // A "holders" launch that paid the flat fee has status "flat", no share and no beneficiary.
  const feeShare = FEE_SHARE && {
    feeShare: slot.fee_share_status === "flat"
      ? { wallet: FEE_SHARE.wallet.toBase58(), bps: 0, status: "flat", beneficiary: null }
      : slot.fee_share_status
      ? {
        wallet: FEE_SHARE.wallet.toBase58(), bps: FEE_SHARE.bps, status: slot.fee_share_status,
        beneficiary: slot.rewards === "vault" ? treasuryOf(slot.vault).toBase58() : slot.reserved_for,
      }
      : null,
  };
  return { ...proof(slot), ...await holders(mint), ...feeShare };
}

// A launched token's launch transaction as the chain stores it, so a browser whose RPC has pruned it (publicnode keeps a
// few days) can still check the launch key. The bytes prove themselves: the browser checks that the launcher's signature,
// the launch signature, signs their message. Read through INDEX_RPC_URL (full history) when set; cached, as it never changes.
async function launchTx(signature) {
  if (launchTxCache.has(signature)) return launchTxCache.get(signature);
  const slot = db.prepare("SELECT launch_sig FROM slots WHERE launch_sig = ? AND status = 'launched'").get(signature);
  if (!slot) throw new HttpError(404, "no token launched here with this launch signature");
  const tx = await rpc("getTransaction", [slot.launch_sig, { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: 0 }],
    INDEX_RPC_URL || RPC_URL);
  if (!tx) throw new HttpError(404, "the launch transaction is not available yet, try again shortly");
  // loadedAddresses: what the launch's lookup tables resolved to, so it reads after a per-launch table is closed.
  const value = { signature: slot.launch_sig, transaction: tx.transaction[0], err: tx.meta?.err ?? null, loadedAddresses: tx.meta?.loadedAddresses ?? null };
  launchTxCache.set(signature, value);
  return value;
}

// Top ten holders ({owner, percent, curve}) and the number of accounts holding any of the token, cached HOLDERS_TTL_MS.
// `curve` marks the pump.fun bonding curve or its PumpSwap pool, which hold the unsold supply rather than a person.
async function holders(mint) {
  if (!INDEX_RPC_URL) return { holders: null, holderCount: null };
  const hit = holderCache.get(mint);
  if (hit && Date.now() - hit.at < HOLDERS_TTL_MS) return hit.value;
  try {
    const key = new PublicKey(mint);
    const [largest, supply, accounts] = await Promise.all([
      rpc("getTokenLargestAccounts", [mint, { commitment: "confirmed" }], INDEX_RPC_URL),
      rpc("getTokenSupply", [mint, { commitment: "confirmed" }], INDEX_RPC_URL),
      rpc("getProgramAccounts", [TOKEN_2022_PROGRAM_ID.toBase58(), {
        encoding: "base64", commitment: "confirmed", dataSlice: { offset: 64, length: 8 }, filters: [{ memcmp: { offset: 0, bytes: mint } }],
      }], INDEX_RPC_URL),
    ]);
    const total = BigInt(supply.value.amount);
    const top = largest.value.filter((account) => BigInt(account.amount) > 0n);
    const owners = top.length
      ? (await rpc("getMultipleAccounts", [top.map((account) => account.address), { encoding: "jsonParsed", commitment: "confirmed" }], INDEX_RPC_URL)).value
      : [];
    const market = new Set([bondingCurvePda(key).toBase58(), canonicalPumpPoolPda(key).toBase58()]);
    const value = {
      holders: top.map((account, i) => {
        const owner = owners[i]?.data?.parsed?.info?.owner;
        return owner && { owner, percent: total ? Number(BigInt(account.amount) * 1_000_000n / total) / 10_000 : 0, curve: market.has(owner) };
      }).filter(Boolean).slice(0, 10),
      holderCount: accounts.filter((account) => Buffer.from(account.account.data[0], "base64").readBigUInt64LE(0) > 0n).length,
    };
    holderCache.set(mint, { at: Date.now(), value });
    return value;
  } catch (error) {
    console.error(`holders of ${mint}: ${error.message}`);
    const value = { holders: null, holderCount: null };
    holderCache.set(mint, { at: Date.now(), value });
    return value;
  }
}

async function rpc(method, params, url = RPC_URL) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "Mozilla/5.0" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const body = await res.json();
  if (body.error) throw new Error(`${method}: ${body.error.message}`);
  return body.result;
}

// Launched tokens of this pool, newest first. `cursor` is the launchedAt that ended the previous page (strictly older
// tokens follow). Equal timestamps cannot be told apart by such a cursor, so a page never ends inside a tie: it may run
// past `limit` by the tokens sharing its last timestamp.
function tokens(params) {
  const asked = Number(params.get("limit") ?? 50);
  const limit = Number.isFinite(asked) ? Math.min(Math.max(Math.trunc(asked), 1), 100) : 50;
  const cursor = params.get("cursor");
  if (cursor !== null && Number.isNaN(Date.parse(cursor))) throw new HttpError(400, "cursor must be the launchedAt of the last token of the previous page");
  const dry = SERVE_DRY ? 1 : 0;
  const select = "SELECT slots.*, jobs.backend AS backend, jobs.shots AS shots, jobs.dry_run AS dry_run FROM slots " +
    "JOIN jobs USING (job_id) WHERE slots.status = 'launched' AND jobs.dry_run = ?";
  const order = " ORDER BY slots.launched_at DESC, slots.id DESC";
  const rows = cursor === null
    ? db.prepare(`${select}${order} LIMIT ?`).all(dry, limit + 1)
    : db.prepare(`${select} AND slots.launched_at < ?${order} LIMIT ?`).all(dry, cursor, limit + 1);
  const page = rows.slice(0, limit);
  let next = null;
  if (rows.length > limit) {
    const last = page[page.length - 1];
    page.push(...db.prepare(`${select} AND slots.launched_at = ? AND slots.id < ? ORDER BY slots.id DESC`).all(dry, last.launched_at, last.id));
    if (db.prepare(`${select} AND slots.launched_at < ? LIMIT 1`).get(dry, last.launched_at)) next = last.launched_at;
  }
  return {
    tokens: page.map((r) => ({
      mint: r.mint, name: r.name, symbol: r.symbol, quote: r.quote ?? null, image: r.image ?? null, uri: r.uri ?? null,
      launchedAt: r.launched_at, launchSignature: r.launch_sig, creator: r.reserved_for,
      rewards: r.rewards ?? null, vault: r.vault ?? null, slice: r.slice_index,
      job: { id: r.job_id, backend: r.backend, shots: r.shots, dryRun: Boolean(r.dry_run) },
    })),
    next,
  };
}

// Everything a vault treasury is owed on `mint`, as instructions only the payer signs (nobody signs for the creator):
// first the fee buckets that v3 trades leave on the curve and in the PumpSwap pool are swept into the creator vaults,
// then the SDK's collect pays the pump creator vault to the treasury in SOL and the PumpSwap vault into its WSOL account.
async function collectInstructions(mint, creator, payer) {
  const ammVault = getAssociatedTokenAddressSync(NATIVE_MINT, ammCreatorVaultPda(creator), true, TOKEN_PROGRAM_ID);
  const [curveInfo, poolInfo, vaultInfo, ammVaultInfo] = await connection.getMultipleAccountsInfo(
    [bondingCurvePda(mint), canonicalPumpPoolPda(mint), creatorVaultPda(creator), ammVault], "confirmed",
  );
  const sweeps = [];
  let pending = 0n;
  if (curveInfo) {
    const curve = PUMP_SDK.decodeBondingCurve(curveInfo);
    // A vault token that shares its fees has its sharing config as pump creator: a distribution pays the treasury its part
    // and QUBIT its own (sweeps first, as the SDK builds it).
    if (curve.creator.equals(feeSharingConfigPda(mint))) return (await online.buildDistributeCreatorFeesInstructions(mint, { payer })).instructions;
    if (!curve.creator.equals(creator)) throw new HttpError(409, "the creator of this token on pump.fun is not its vault treasury");
    if (!curve.quoteMint.equals(PublicKey.default)) throw new HttpError(409, "this token is not quoted in SOL");
    const bucket = BigInt(curve.creatorFee.toString());
    if (bucket > 0n) {
      sweeps.push(await PUMP_SDK.sweepCreatorFeeInstruction({ payer, mint, creator, quoteMint: curve.quoteMint }));
      pending += bucket;
    }
  }
  if (poolInfo && poolInfo.data.length >= POOL_CREATOR_FEE + 8 &&
      new PublicKey(poolInfo.data.subarray(POOL_COIN_CREATOR, POOL_COIN_CREATOR + 32)).equals(creator)) {
    const bucket = poolInfo.data.readBigUInt64LE(POOL_CREATOR_FEE);
    if (bucket > 0n) {
      sweeps.push(await PUMP_SDK.sweepPoolCreatorFeeInstruction({ payer, mint, coinCreator: creator, quoteMint: NATIVE_MINT }));
      pending += bucket;
    }
  }
  if (vaultInfo) pending += BigInt(Math.max(0, vaultInfo.lamports - await connection.getMinimumBalanceForRentExemption(vaultInfo.data.length)));
  if (ammVaultInfo?.owner.equals(TOKEN_PROGRAM_ID) && ammVaultInfo.data.length >= 72) pending += ammVaultInfo.data.readBigUInt64LE(64);
  if (pending === 0n) throw new HttpError(409, "no creator fees to collect yet");
  return [...sweeps, ...await online.collectCoinCreatorFeeInstructions(creator, payer)];
}

async function collectFees(body, ip) {
  throttle(collects, ip, "fee collections");
  let mint, payer;
  try {
    mint = new PublicKey(String(body.mint));
  } catch {
    throw new HttpError(400, "mint must be a Solana address");
  }
  try {
    payer = new PublicKey(String(body.payer));
  } catch {
    throw new HttpError(400, "payer must be a Solana address");
  }
  const slot = db.prepare(
    "SELECT slots.* FROM slots JOIN jobs USING (job_id) WHERE slots.mint = ? AND slots.status = 'launched' AND jobs.dry_run = ?",
  ).get(mint.toBase58(), SERVE_DRY ? 1 : 0);
  if (slot?.rewards !== "vault") throw new HttpError(400, "mint is not a vault token launched here");
  const instructions = await collectInstructions(mint, treasuryOf(slot.vault), payer);
  const build = async (units) => {
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
    const message = new TransactionMessage({
      payerKey: payer,
      recentBlockhash: blockhash,
      instructions: [
        ComputeBudgetProgram.setComputeUnitLimit({ units }),
        ComputeBudgetProgram.setComputeUnitPrice({ microLamports: MICRO_LAMPORTS }),
        ...instructions,
      ],
    }).compileToV0Message();
    return { tx: new VersionedTransaction(message), lastValidBlockHeight };
  };
  const { unitsConsumed: units } = await simulate((await build(1_400_000)).tx, "fee collection");
  const { tx, lastValidBlockHeight } = await build(Math.ceil(units * 1.25));
  if (tx.serialize().length > 1232) throw new HttpError(400, "the fee collection does not fit one transaction");
  console.log(`fee collection for ${mint.toBase58()} by ${payer.toBase58()}`);
  return { transaction: Buffer.from(tx.serialize()).toString("base64"), lastValidBlockHeight };
}

function stats() {
  const rows = db.prepare(
    "SELECT slots.status AS status, COUNT(*) AS count FROM slots JOIN jobs USING (job_id) " +
    "WHERE jobs.dry_run = ? GROUP BY slots.status",
  ).all(SERVE_DRY ? 1 : 0);
  const seals = db.prepare(
    "SELECT job_id AS job, backend, shots, merkle_root AS root, sealed_utc AS sealedAt FROM jobs " +
    "WHERE dry_run = ? AND merkle_root IS NOT NULL ORDER BY sealed_utc",
  ).all(SERVE_DRY ? 1 : 0);
  return {
    pool: SERVE_DRY ? "dry-run" : "ibm", ...Object.fromEntries(rows.map((r) => [r.status, r.count])), seals,
    // submit: prepare leaves the mint unsigned for /launch/submit; quote: prepare takes a pair other than SOL;
    // launchKey: /launch/reserve, then prepare takes the mint and its launch key signature; feeShare: "creator" launches
    // share their creator fees with QUBIT (prepare may return a feeShareTransaction for the wallet to sign too);
    // vaultFeeShare: so do "vault" launches that fit one transaction with the split, their treasury its main shareholder.
    // flatFee: "holders" launches pay flatFeeLamports to QUBIT, and so does a launch with a dev buy when the transfer fits.
    features: ["submit", "quote", "launchKey", ...(FEE_SHARE ? ["feeShare"] : []), ...(FEE_SHARE && FEE_SHARE_VAULT ? ["vaultFeeShare"] : []),
      ...(FLAT_FEE_LAMPORTS ? ["flatFee"] : []),
      // devBuyFeeShare: launches too large for their fee (a dev buy with the split) get a lookup table of their own.
      ...(FEE_SHARE && TABLE_AUTHORITY ? ["devBuyFeeShare"] : [])],
    ...(FLAT_FEE_LAMPORTS && { flatFeeLamports: FLAT_FEE_LAMPORTS }),
  };
}

async function expireReservations() {
  const stale = db.prepare("SELECT * FROM slots WHERE status = 'reserved' AND reserved_at < ?")
    .all(new Date(Date.now() - RESERVATION_MS).toISOString());
  for (const slot of stale) {
    try {
      const mint = new PublicKey(slot.mint);
      if (await connection.getAccountInfo(mint, "confirmed")) {
        // Only a verified launch is recorded; anything else stays reserved and is reported every sweep.
        const signature = await firstSuccessfulSignature(mint);
        const tx = signature && await connection.getTransaction(signature, { maxSupportedTransactionVersion: 0, commitment: "confirmed" });
        const problem = !signature ? "no successful transaction touches the mint" : !tx ? "transaction not found" : launchProblem(slot, tx);
        if (problem) console.error(`LAUNCH RECORD UNVERIFIED for slot ${slot.id} (${slot.mint}), ${signature}: ${problem}`);
        else markLaunched(slot.id, signature, new Date(tx.blockTime * 1000).toISOString());
      } else {
        // The mint key never left this server and any signed launch has long expired, so the mint goes back to stock.
        returnToStock(slot.id, "reserved");
      }
    } catch (error) {
      console.error(`expiry sweep of slot ${slot.id}:`, error.message);
    }
  }
}

// The oldest successful transaction that touches a mint, which for a launched mint is its launch. A traded coin can
// have more signatures than one page holds, so this pages back to the first.
async function firstSuccessfulSignature(mint) {
  let before;
  let first = null;
  for (;;) {
    const page = await connection.getSignaturesForAddress(mint, { before, limit: 1000 }, "confirmed");
    first = page.filter((entry) => !entry.err).pop()?.signature ?? first;
    if (page.length < 1000) return first;
    before = page[page.length - 1].signature;
  }
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new HttpError(413, "request too large"));
        req.destroy();
      } else chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"));
      } catch {
        reject(new HttpError(400, "body must be JSON"));
      }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin;
  const headers = { "Content-Type": "application/json", "Cache-Control": "no-store" };
  if (origin && originAllowed(origin)) {
    Object.assign(headers, { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Headers": "Content-Type", Vary: "Origin" });
  }
  if (req.method === "OPTIONS") {
    res.writeHead(204, { ...headers, "Access-Control-Allow-Methods": "GET, POST" });
    return res.end();
  }
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress).split(",")[0].trim();
  const url = new URL(req.url, "http://localhost");
  try {
    let out;
    if (req.method === "POST" && url.pathname === "/launch/reserve") out = reserve(await readBody(req), ip);
    else if (req.method === "POST" && url.pathname === "/launch/prepare") out = await prepare(await readBody(req), ip);
    else if (req.method === "POST" && url.pathname === "/launch/submit") out = await submit(await readBody(req), ip);
    else if (req.method === "POST" && url.pathname === "/launch/confirm") out = await confirm(await readBody(req));
    else if (req.method === "POST" && url.pathname === "/fees/collect") out = await collectFees(await readBody(req), ip);
    else if (req.method === "GET" && url.pathname.startsWith("/token/")) out = await token(decodeURIComponent(url.pathname.slice(7)));
    else if (req.method === "GET" && url.pathname.startsWith("/launch-tx/")) out = await launchTx(decodeURIComponent(url.pathname.slice(11)));
    else if (req.method === "GET" && url.pathname === "/tokens") out = tokens(url.searchParams);
    else if (req.method === "GET" && url.pathname === "/stats") out = stats();
    else throw new HttpError(404, "not found");
    res.writeHead(200, headers);
    res.end(JSON.stringify(out));
  } catch (error) {
    const status = error instanceof HttpError ? error.status : 500;
    if (status === 500) console.error(error);
    else if (req.method === "POST" && status !== 429 && /^\/(launch|fees)\//.test(url.pathname)) {
      console.log(`rejected ${url.pathname} from ${ip}: ${status} ${error.message}`);
    }
    res.writeHead(status, headers);
    res.end(JSON.stringify({ error: status === 500 ? "internal error" : error.message }));
  }
});

if (require.main === module) {
  server.listen(PORT, "127.0.0.1", () => {
    console.log(`QUBIT launchpad API on 127.0.0.1:${PORT} (${SERVE_DRY ? "DRY-RUN pool, test only" : "IBM pool"})`);
  });
  setInterval(() => expireReservations().catch((error) => console.error("expiry sweep:", error.message)), 60_000);
  if (TABLE_AUTHORITY) {
    console.log(`launch tables on, authority ${TABLE_AUTHORITY.publicKey.toBase58()}`);
    setInterval(() => sweepTables().catch((error) => console.error("table sweep:", error.message)), 60_000);
  }
}

// For tests and size checks, which load this file without starting the server.
module.exports = { buildTransaction, proof, proofMemo, resolveQuote, submissionProblem, sweepTables, tableAddresses };
