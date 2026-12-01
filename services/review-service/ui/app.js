"use strict";

// Keycloak login with the authorization code flow and PKCE. Tokens are kept
// in sessionStorage, so they are gone when the tab is closed.

const $ = (id) => document.getElementById(id);
let cfg, oidc;
let tokens = load("tokens");
let status = "PENDING_REVIEW";
let selected = null;
let imageURL = null;

function load(k) {
  try { return JSON.parse(sessionStorage.getItem(k)); } catch { return null; }
}
function save(k, v) {
  try { v == null ? sessionStorage.removeItem(k) : sessionStorage.setItem(k, JSON.stringify(v)); } catch {}
}

function b64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function randomString() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}
function claims(jwt) {
  const p = jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(decodeURIComponent(escape(atob(p))));
}
function redirectURI() {
  return location.origin + "/";
}

async function login() {
  const verifier = randomString();
  const state = randomString();
  save("pkce", { verifier, state });
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const q = new URLSearchParams({
    client_id: cfg.client_id,
    redirect_uri: redirectURI(),
    response_type: "code",
    scope: "openid",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  location.assign(oidc + "/auth?" + q);
}

function logout() {
  const idToken = tokens && tokens.id_token;
  save("tokens", null);
  const q = new URLSearchParams({ client_id: cfg.client_id, post_logout_redirect_uri: redirectURI() });
  if (idToken) q.set("id_token_hint", idToken);
  location.assign(oidc + "/logout?" + q);
}

async function tokenRequest(params) {
  const res = await fetch(oidc + "/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: cfg.client_id, ...params }),
  });
  if (!res.ok) throw new Error("token request failed: " + res.status);
  const t = await res.json();
  t.expires_at = Date.now() + t.expires_in * 1000;
  return t;
}

async function finishLogin() {
  const q = new URLSearchParams(location.search);
  if (!q.has("code")) return false;
  const pkce = load("pkce");
  save("pkce", null);
  history.replaceState(null, "", "/");
  if (!pkce || q.get("state") !== pkce.state) throw new Error("login state does not match, try again");
  tokens = await tokenRequest({
    grant_type: "authorization_code",
    code: q.get("code"),
    redirect_uri: redirectURI(),
    code_verifier: pkce.verifier,
  });
  save("tokens", tokens);
  return true;
}

async function accessToken() {
  if (!tokens) return login();
  if (tokens.expires_at - Date.now() < 30000) {
    try {
      tokens = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
      save("tokens", tokens);
    } catch {
      save("tokens", null);
      return login();
    }
  }
  return tokens.access_token;
}

async function api(path, opts = {}) {
  const token = await accessToken();
  const res = await fetch(path, { ...opts, headers: { ...(opts.headers || {}), Authorization: "Bearer " + token } });
  if (res.status === 401) {
    save("tokens", null);
    await login();
    throw new Error("login required");
  }
  if (res.status === 403) {
    notice("Your account does not have the operator role. Ask an administrator, or log in as someone else.", true);
    throw new Error("forbidden");
  }
  return res;
}

function notice(text, withLogout) {
  const n = $("notice");
  n.textContent = text + " ";
  if (withLogout) {
    const b = document.createElement("button");
    b.className = "link";
    b.textContent = "Log out";
    b.onclick = logout;
    n.append(b);
  }
  n.hidden = false;
  $("app").hidden = true;
}

function fmtTime(s) {
  return new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text != null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
function label(s) {
  return { PENDING_REVIEW: "Pending review", APPROVED: "Approved", REJECTED: "Rejected" }[s] || s;
}

async function refreshList() {
  const res = await api("/v1/reports?status=" + status);
  const reports = await res.json();
  const list = $("list");
  list.replaceChildren();
  for (const r of reports) {
    const li = el("li");
    const l1 = el("div", null, "l1");
    l1.append(el("span", `${r.sat_id} · seq ${r.seq}`), el("span", "#" + r.id));
    const counts = {};
    for (const d of r.detections) counts[d.label] = (counts[d.label] || 0) + 1;
    const what = Object.entries(counts).map(([l, n]) => `${n} ${l}`).join(", ");
    li.append(l1, el("div", `${what} · ${fmtTime(r.captured_at)}`, "l2"));
    li.dataset.id = r.id;
    if (r.id === selected) li.classList.add("selected");
    li.onclick = () => show(r.id);
    list.append(li);
  }
  $("list-empty").hidden = reports.length > 0;
  if (status === "PENDING_REVIEW") $("pending-count").textContent = reports.length || "";
}

async function show(id) {
  selected = id;
  for (const li of $("list").children) li.classList.toggle("selected", Number(li.dataset.id) === id);
  const r = await (await api("/v1/reports/" + id)).json();

  $("detail-empty").hidden = true;
  $("report").hidden = false;
  $("r-title").textContent = `${r.sat_id} · seq ${r.seq}`;
  $("r-meta").textContent = `Report #${r.id} · captured ${fmtTime(r.captured_at)} · model ${r.model} · sha256 ${r.sha256.slice(0, 12)}…`;
  $("r-status").textContent = label(r.status);
  $("r-status").className = "badge " + r.status;
  $("r-summary").textContent = r.summary;

  const tbody = $("r-dets");
  tbody.replaceChildren();
  const uncertain = r.uncertain || [];
  for (const [d, unsure] of [...r.detections.map((d) => [d, false]), ...uncertain.map((d) => [d, true])]) {
    const tr = el("tr", null, unsure ? "unsure" : "");
    const name = el("td", d.label);
    if (unsure) name.append(el("span", "uncertain", "tag"));
    tr.append(name, el("td", d.confidence.toFixed(2)), el("td", d.box.map((v) => Math.round(v)).join(", ")));
    tbody.append(tr);
  }

  const audit = $("r-audit");
  audit.replaceChildren();
  for (const a of r.audit || []) {
    const li = el("li");
    li.append(el("div", `${a.action} by ${a.actor}`), el("div", fmtTime(a.at), "when"));
    if (a.note) li.append(el("div", a.note, "note"));
    audit.append(li);
  }
  if (r.alert_sent_at) {
    const li = el("li");
    li.append(el("div", "alert sent"), el("div", fmtTime(r.alert_sent_at), "when"));
    audit.append(li);
  }

  $("decide").hidden = r.status !== "PENDING_REVIEW";
  $("note").value = "";
  $("decide-error").hidden = true;
  await showImage(r);
}

async function showImage(r) {
  const img = $("r-img");
  const svg = $("r-boxes");
  svg.replaceChildren();
  $("r-imgnote").textContent = "";
  if (imageURL) URL.revokeObjectURL(imageURL);
  imageURL = null;
  img.removeAttribute("src");

  const res = await api(`/v1/reports/${r.id}/image`);
  if (!res.ok) {
    $("frame").hidden = true;
    $("r-imgnote").textContent = "Image not available: " + (await res.text()).trim();
    return;
  }
  $("frame").hidden = false;
  imageURL = URL.createObjectURL(await res.blob());
  img.onload = () => {
    const w = img.naturalWidth, h = img.naturalHeight;
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const ns = "http://www.w3.org/2000/svg";
    const scale = w / img.clientWidth;
    const uncertain = r.uncertain || [];
    const all = [...uncertain.map((d) => [d, true]), ...r.detections.map((d) => [d, false])];
    for (const [d, unsure] of all) {
      const [x1, y1, x2, y2] = d.box;
      const g = document.createElementNS(ns, "g");
      if (unsure) g.setAttribute("class", "unsure");
      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("x", x1);
      rect.setAttribute("y", y1);
      rect.setAttribute("width", x2 - x1);
      rect.setAttribute("height", y2 - y1);
      const t = document.createElementNS(ns, "text");
      t.setAttribute("x", x1 + 4 * scale);
      t.setAttribute("y", Math.max(y1 - 6 * scale, 14 * scale));
      t.setAttribute("font-size", 13 * scale);
      t.setAttribute("stroke-width", 6 * scale);
      t.textContent = `${d.label} ${d.confidence.toFixed(2)}`;
      g.append(rect, t);
      svg.append(g);
    }
    let note = `${w} × ${h} px · red: ${r.detections.length} detected`;
    if (uncertain.length) note += ` · yellow dashed: ${uncertain.length} uncertain, check by eye`;
    $("r-imgnote").textContent = note;
  };
  img.src = imageURL;
}

async function decide(decision) {
  const buttons = [$("approve"), $("reject")];
  buttons.forEach((b) => (b.disabled = true));
  $("decide-error").hidden = true;
  try {
    const res = await api(`/v1/reports/${selected}/decision`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision, note: $("note").value.trim() }),
    });
    if (!res.ok) throw new Error((await res.text()).trim());
    await show(selected);
    await refreshList();
  } catch (e) {
    if (e.message !== "forbidden" && e.message !== "login required") {
      $("decide-error").textContent = "Could not save: " + e.message;
      $("decide-error").hidden = false;
    }
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}

async function main() {
  cfg = await (await fetch("/config.json")).json();
  oidc = cfg.issuer + "/protocol/openid-connect";
  try {
    await finishLogin();
  } catch (e) {
    notice(e.message);
    return;
  }
  if (!tokens) return login();

  $("username").textContent = claims(tokens.access_token).preferred_username || "";
  $("who").hidden = false;
  $("logout").onclick = logout;
  $("approve").onclick = () => decide("approve");
  $("reject").onclick = () => decide("reject");
  for (const b of $("tabs").children) {
    b.onclick = () => {
      status = b.dataset.status;
      for (const o of $("tabs").children) o.classList.toggle("active", o === b);
      refreshList();
    };
  }
  $("app").hidden = false;
  await refreshList();
  const first = $("list").firstElementChild;
  if (first) show(Number(first.dataset.id));
  setInterval(() => refreshList().catch(() => {}), 15000);
}

main().catch((e) => {
  if (e.message !== "forbidden" && e.message !== "login required") notice("Something went wrong: " + e.message);
});
