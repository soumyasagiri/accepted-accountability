// A second verifier in JavaScript, written from the text of the draft. Usage: node verify.mjs
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const deny = (s, r) => { throw Object.assign(new Error(r), { deny: [s, r] }); };
const sha = (b) => createHash("sha256").update(b).digest();
const enc = (b) => Buffer.from(b).toString("base64url");
const dec = (s) => { const b = Buffer.from(s, "base64url"); if (enc(b) !== s) throw Error("base64url"); return b; };
const eq = (a, b) => canon(a) === canon(b);
const own = (o, k) => (o != null && Object.hasOwn(o, k) ? o[k] : undefined);

function canon(x) { // JCS, RFC 8785
  if (Array.isArray(x)) return "[" + x.map(canon).join(",") + "]";
  if (x && typeof x === "object") return "{" + Object.keys(x).sort().map((k) => JSON.stringify(k) + ":" + canon(x[k])).join(",") + "}";
  return JSON.stringify(x);
}
function read(token) {
  const p = token.split(".");
  if (p.length !== 3) throw Error("jws");
  return { head: JSON.parse(dec(p[0])), body: JSON.parse(dec(p[1])), sig: dec(p[2]), input: Buffer.from(p[0] + "." + p[1]) };
}
function open(token, typ, jwk) {
  const t = read(token);
  if (t.head.alg !== "EdDSA" || t.head.typ !== typ || "crit" in t.head) throw Error("header");
  if (!verify(null, t.input, createPublicKey({ key: jwk, format: "jwk" }), t.sig)) throw Error("signature");
  return t.body;
}
const thumb = (j) => enc(sha(canon({ crv: j.crv, kty: j.kty, x: j.x })));
const input = (t) => t.slice(0, t.lastIndexOf("."));

function included(token, ev, man) { // RFC 9162, 2.1.3.2
  if (!ev || !eq(Object.keys(ev).sort(), ["index", "path"]) || ev.path.length > 64) return false;
  let fn = ev.index, sn = man.size - 1, r = sha(Buffer.concat([Buffer.from([0]), Buffer.from(input(token))]));
  if (!Number.isSafeInteger(fn) || fn < 0 || fn > sn) return false;
  const node = (a, b) => sha(Buffer.concat([Buffer.from([1]), a, b]));
  for (const p of ev.path.map(dec)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = node(p, r);
      while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
    } else r = node(r, p);
    fn = Math.floor(fn / 2); sn = Math.floor(sn / 2);
  }
  return sn === 0 && enc(r) === man.root;
}
function limitOf(details, power) {
  const d = details.filter((d) => d.type === "delegrant_power" && d.power === power);
  return d.length === 1 && Number.isSafeInteger(d[0].limit) ? d[0] : null;
}
const blank = (x) => x == null || (typeof x === "string" ? x.trim() === "" : typeof x === "object" && (Object.keys(x).length === 0 || Object.values(x).some(blank)));
const attempt = (s, r, f) => { try { return f(); } catch (e) { if (e.deny) throw e; deny(s, r); } };

function decide(q, cfg, now, used, spent, statusToken) {
  const h = q.headers, chain = JSON.parse(dec(h["WIMSE-Delegation-Chain"]));
  if (!Array.isArray(chain) || !chain.length || chain.length > 32 || chain.some((t) => typeof t !== "string")
    || new Set(chain).size !== chain.length) throw Error("chain");
  if (!h["Delegrant-Lease"]) deny(401, "lease_required");
  // 1
  const L = attempt(401, "lease_invalid", () => {
    const l = open(h["Delegrant-Lease"], "delegrant-lease+jwt", own(cfg.registries, read(h["Delegrant-Lease"]).body.iss));
    const known = ["epoch", "manifest", "former", "guard", "live", "totals", "status_uri", "closed"];
    if (!l.dgr.epoch || !eq(Object.keys(l.dgr.manifest).sort(), ["root", "size"]) || Object.keys(l.dgr).some((k) => !known.includes(k)) || ("closed" in l.dgr && l.dgr.closed !== true)) throw Error("dgr");
    return l;
  });
  const G = L.dgr;
  if (L.aud !== cfg.audience) deny(401, "lease_audience");
  if (L.exp - L.iat > 3600) deny(401, "lease_invalid");
  if (!(L.nbf - 5 <= now && now < L.exp)) deny(401, "lease_expired");
  // 2
  const [C, D, holder] = attempt(401, "chain_invalid", () => {
    let key = cfg.chain_issuer; const C = [];
    chain.forEach((t, i) => {
      const c = open(t, "application/at+jwt", key), p = C[i - 1];
      let ok = c.del_depth === i && c.aud === cfg.audience && c.nbf - 5 <= now && now < c.exp;
      ok &&= i === 0 ? !("par_hash" in c) : c.par_hash === enc(sha(input(chain[i - 1]))) && c.sub === p.sub && c.exp <= p.exp;
      if (!ok) throw Error("chain");
      C.push(c); key = c.cnf.jwk;
    });
    const jwk = read(h.DPoP).head.jwk, D = open(h.DPoP, "dpop+jwt", jwk), leaf = chain.at(-1);
    const ok = thumb(jwk) === thumb(key) && D.htm === q.method && D.htu === q.url && h.Authorization === "DPoP " + leaf
      && D.ath === enc(sha(leaf)) && Math.abs(now - D.iat) <= 60;
    if (!ok) throw Error("dpop");
    return [C, D, thumb(key)];
  });
  // 3
  const root = thumb(C[0].cnf.jwk), former = (G.former ?? []).includes(root) && chain.length > 1;
  if (C[0].client_id !== L.sub || !(root === L.cnf.jkt || former)) deny(403, "agent_mismatch");
  // 4
  const ev = h["Delegrant-Evidence"] ? JSON.parse(dec(h["Delegrant-Evidence"])) : Array(chain.length - 1).fill(null);
  if (!Array.isArray(ev) || ev.length !== chain.length - 1) throw Error("evidence");
  C.slice(1).forEach((c, i) => {
    const fresh = own(c.dgr_epoch, L.iss) === G.epoch && !G.closed && !(former && i === 0);
    if (!fresh && !included(chain[i + 1], ev[i], G.manifest)) deny(403, "undisclosed");
  });
  // 5
  const rule = own(cfg.rules, q.method + " " + q.url), body = JSON.parse(q.body);
  if (!eq(Object.keys(body).sort(), [rule.amount, ...rule.details].sort())) deny(403, "unmapped_field");
  const details = Object.fromEntries(rule.details.map((f) => [f, body[f]])), amount = body[rule.amount];
  if (!Number.isSafeInteger(amount) || amount < 0 || blank(details)) deny(403, "unmapped_field");
  const act = { power: rule.power, amount, unit: rule.unit, details };
  if (D.dgr_act !== enc(sha(canon(act)))) deny(401, "action_mismatch");
  // 6
  if (!limitOf(L.authorization_details, act.power)) deny(403, "not_accepted");
  for (const c of [L, ...C]) {
    const d = limitOf(c.authorization_details, act.power);
    if (!d || d.unit !== act.unit || amount > d.limit) deny(403, "over_limit");
  }
  // 7
  const guard = own(G.guard, act.power); let O;
  if (guard) {
    if (!h["Delegrant-Order"]) deny(403, "order_required");
    O = attempt(403, "order_invalid", () => {
      const jwk = read(h["Delegrant-Order"]).head.jwk, o = open(h["Delegrant-Order"], "delegrant-order+jwt", jwk);
      const ok = guard.includes(thumb(jwk)) && thumb(jwk) !== holder && eq(o.dgr, { epoch: G.epoch, act })
        && o.aud === cfg.audience && o.sub === C.at(-1).client_id && now < o.exp && o.exp <= now + 86400;
      if (!ok) throw Error("order");
      return o;
    });
  }
  // 8
  if ((G.live ?? []).includes(act.power)) {
    const S = attempt(503, "status_unavailable", () => {
      const s = open(statusToken, "delegrant-status+jwt", cfg.registries[L.iss]);
      const ok = s.iss === L.iss && s.sub === L.sub && s.aud === cfg.audience && s.nonce === cfg.status_nonce && now < s.exp && s.exp <= now + 60;
      if (!ok) throw Error("status");
      return s;
    });
    const d = limitOf(S.authorization_details, act.power);
    if (S.dgr.epoch !== G.epoch || !d || amount > d.limit) deny(403, "superseded");
  }
  // 9
  const once = "proof " + holder + " " + D.jti, orderKey = O && "order " + O.iss + " " + O.jti;
  if (used.has(once)) deny(401, "replayed");
  if (O && used.has(orderKey)) deny(403, "order_used");
  const total = own(G.totals, act.power);
  if (total) {
    const key = [L.iss, L.sub, act.power].join(" "), past = (spent.get(key) ?? []).filter(([t]) => t > now - total.period);
    if (past.reduce((s, [, x]) => s + x, amount) > total.limit) deny(403, "total_exceeded");
    spent.set(key, [...past, [now, amount]]);
  }
  used.add(once); if (O) used.add(orderKey);
  return [200, "ok"];
}

let bad = 0;
const cases = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url)));
for (const v of cases) {
  const used = new Set(), spent = new Map();
  let failed = false;
  for (const s of v.steps) {
    let got;
    try { got = decide(s.request, v.config, s.now, used, spent, s.status_token); } catch (e) { got = e.deny ?? [400, "malformed"]; }
    if (got[0] !== s.expect.status || got[1] !== s.expect.reason) { failed = true; console.log("FAIL", v.id, s.expect, got); }
  }
  bad += failed;
}
console.log(`javascript: ${cases.length - bad} of ${cases.length} cases passed`);
process.exit(bad ? 1 : 0);
