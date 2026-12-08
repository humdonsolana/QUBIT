// Coin pictures and metadata on our own IPFS node: kubo on this box (systemd unit ipfs.service).
//
// pump.fun's upload endpoint (https://pump.fun/api/ipfs) is gone: by December 2026 a POST there lands on its web app,
// which answers "400 Invalid Server Action request.". So the launchpad pins each coin's picture, then its metadata JSON
// (the fields pump.fun used to write), to the kubo node, and links both through our own gateway: nginx serves the kubo
// gateway at https://launch.bornfromqubit.com/ipfs/<cid>. A CID names its exact bytes, so any IPFS gateway that reaches
// this node serves the same files.
//
// Settings: IPFS_API_URL (default http://127.0.0.1:5001) and IPFS_GATEWAY_URL (default
// https://launch.bornfromqubit.com/ipfs/).

const API_URL = (process.env.IPFS_API_URL || "http://127.0.0.1:5001").replace(/\/+$/, "");
const GATEWAY_URL = (process.env.IPFS_GATEWAY_URL || "https://launch.bornfromqubit.com/ipfs/").replace(/\/*$/, "/");

// How each accepted picture type starts. The gateway serves pinned bytes as they are, under our domain, so only real
// pictures get pinned. The type comes from the bytes, not from the data URL: browsers label a file by its extension.
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const SIGNATURES = [
  ["image/png", (b) => b.subarray(0, 8).equals(PNG)],
  ["image/jpeg", (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff],
  ["image/gif", (b) => ["GIF87a", "GIF89a"].includes(b.subarray(0, 6).toString("latin1"))],
  ["image/webp", (b) => b.subarray(0, 4).toString("latin1") === "RIFF" && b.subarray(8, 12).toString("latin1") === "WEBP"],
];

/** The picture type the bytes really are (image/png, image/jpeg, image/gif or image/webp), or null. */
function imageType(bytes) {
  if (bytes.length < 12) return null;
  return SIGNATURES.find(([, matches]) => matches(bytes))?.[0] ?? null;
}

/** Pins `bytes` on the node as CIDv1 and returns the file's link on our gateway. */
async function pin(bytes, filename, type) {
  const form = new FormData();
  form.append("file", new Blob([bytes], { type }), filename);
  let res;
  try {
    res = await fetch(`${API_URL}/api/v0/add?pin=true&cid-version=1`, { method: "POST", body: form, signal: AbortSignal.timeout(60_000) });
  } catch (error) {
    throw new Error(`IPFS node unreachable (${error.cause?.code ?? error.message})`);
  }
  const body = await res.text();
  if (!res.ok) throw new Error(`IPFS node answered HTTP ${res.status}: ${body.trim().slice(0, 160)}`);
  const cid = JSON.parse(body.trim().split("\n").pop()).Hash;
  if (typeof cid !== "string" || !cid) throw new Error("IPFS node returned no CID");
  return `${GATEWAY_URL}${cid}`;
}

/**
 * Pins a coin's picture, then its metadata JSON pointing at it, and returns both links. `coin` has name, symbol,
 * description, twitter, telegram and website (empty strings when not given), image (bytes, already checked with
 * imageType) and imageType. The JSON has the fields and order of pump.fun's own uploads; empty links are left out.
 */
async function pinCoinMetadata(coin) {
  const image = await pin(coin.image, `image.${coin.imageType.slice("image/".length)}`, coin.imageType);
  const metadata = { name: coin.name, symbol: coin.symbol, description: coin.description, image, showName: true, createdOn: "https://pump.fun" };
  for (const key of ["twitter", "telegram", "website"]) if (coin[key]) metadata[key] = coin[key];
  const metadataUri = await pin(Buffer.from(JSON.stringify(metadata)), "metadata.json", "application/json");
  return { metadataUri, image };
}

module.exports = { imageType, pinCoinMetadata, GATEWAY_URL };
