// Dialled shared storage. Paul and Skye's devices send what they have, this merges it
// with what is stored, and sends the combined result back. Guarded by a family passcode
// kept in the DIALLED_PASSCODE environment variable in Netlify.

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

export function makeHandler(store, getPass) {
  return async (req) => {
    const reply = (body, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
    if (req.method !== "POST") return reply({ error: "POST only" }, 405);
    const pass = getPass();
    if (!pass) return reply({ error: "DIALLED_PASSCODE is not set in Netlify" }, 500);
    if (req.headers.get("x-passcode") !== encodeURIComponent(pass)) {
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
