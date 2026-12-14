// Dialled shared storage. Paul and Skye's devices send what they have, this merges it
// with what is stored, and sends the combined result back. Guarded by a family passcode
// kept in the DIALLED_PASSCODE environment variable in Netlify. After the first sign-in a
// device is remembered with a long-lived cookie, so nobody has to sign in again.

const MAX_BYTES = 5_000_000;

export function merge(cur, inc) {
  const out = { brews: {}, grinds: {}, beans: {}, tombs: { ...(cur.tombs || {}) } };
  // Deleted entries stay deleted on every device.
  for (const [id, ts] of Object.entries(inc.tombs || {})) {
    if (!(id in out.tombs)) out.tombs[id] = Number(ts) || Date.now();
  }
  for (const kind of ["brews", "grinds", "beans"]) {
    const map = { ...(cur[kind] || {}) };
    for (const rec of Array.isArray(inc[kind]) ? inc[kind] : []) {
      if (rec && typeof rec === "object" && typeof rec.id === "string" && rec.id.length < 200) map[rec.id] = rec;
    }
    for (const id of Object.keys(map)) if (id in out.tombs) delete map[id];
    out[kind] = map;
  }
  return out;
}

async function tokenFor(pass) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(pass), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode("dialled-v1"));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function readCookies(header) {
  const out = {};
  for (const part of (header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

const YEAR = 60 * 60 * 24 * 365;

export function makeHandler(store, getPass) {
  return async (req) => {
    const headers = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
    const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers });
    if (req.method !== "POST") return reply({ error: "POST only" }, 405);
    const pass = getPass();
    if (!pass) return reply({ error: "DIALLED_PASSCODE is not set in Netlify" }, 500);

    // A device proves itself with the passcode (first sign-in) or with the cookie set last time.
    const token = await tokenFor(pass);
    const cookies = readCookies(req.headers.get("cookie"));
    const sentPass = req.headers.get("x-passcode");
    const ok = (sentPass !== null && sentPass === encodeURIComponent(pass)) || cookies.dialled_auth === token;
    if (!ok) {
      await new Promise((r) => setTimeout(r, 700));
      return reply({ error: "Wrong passcode" }, 401);
    }

    let incoming;
    try {
      const text = await req.text();
      if (text.length > MAX_BYTES) return reply({ error: "Too large" }, 413);
      incoming = JSON.parse(text);
    } catch {
      return reply({ error: "Bad request" }, 400);
    }

    // Renew the year-long sign-in on every sync so an active device stays signed in for good.
    headers.append("set-cookie", `dialled_auth=${token}; Max-Age=${YEAR}; Path=/; HttpOnly; Secure; SameSite=Lax`);
    const name = typeof incoming?.name === "string" ? incoming.name.replace(/[^A-Za-z]/g, "").slice(0, 20) : "";
    if (name) headers.append("set-cookie", `dialled_name=${name}; Max-Age=${YEAR}; Path=/; Secure; SameSite=Lax`);

    const current = (await store.get("data", { type: "json" })) || {};
    const merged = merge(current, incoming || {});
    await store.setJSON("data", merged);
    return reply(merged);
  };
}

export default async (req) => {
  const { getStore } = await import("@netlify/blobs");
  return makeHandler(getStore("dialled"), () => process.env.DIALLED_PASSCODE)(req);
};

export const config = { path: "/api/sync" };
