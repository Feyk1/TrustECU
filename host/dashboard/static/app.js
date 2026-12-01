const el = (id) => document.getElementById(id);

function kv(pairs) {
  return pairs.map(([k, v]) => `<div><span>${k}</span><b>${v ?? "—"}</b></div>`).join("");
}

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return response.json();
}

function renderState(state) {
  const connected = state.connection === "connected";
  const conn = el("conn");
  conn.textContent = connected ? "device online" : "device offline";
  conn.className = "badge " + (connected ? "ok" : "bad");
  const attested = state.attestation && state.attestation.attested;
  const badge = el("attest-badge");
  badge.textContent = attested ? "attestation open" : "attestation closed";
  badge.className = "badge " + (attested ? "ok" : "warn");

  const c = state.counters || {};
  const ota = state.ota || {};
  const fmt = (info) => info && !info.error
    ? `${info.state} · v${info.version}` : `— (${(info && info.error) || "n/a"})`;

  el("stats").innerHTML = kv([
    ["VIN", state.vin],
    ["SW version", state.sw_version],
    ["allowed", c.allowed],
    ["denied", c.denied],
    ["last counter", c.last_counter],
    ["hardware ID", state.panels?.hardware_id],
  ]);

  el("ota").innerHTML = kv([
    ["secure (S)", fmt(ota.secure)],
    ["non-secure (NS)", fmt(ota.non_secure)],
    ["encryption", state.panels?.encryption],
    ["hardware ID", state.panels?.hardware_id],
  ]);

  const a = state.attestation || {};
  const claims = a.claims || {};
  const measurements = a.measurements || state.measurements || {};
  const mv = Object.entries(measurements)
    .map(([type, value]) => `${type}: ${(value.measurement_value || value).slice(0, 16)}…`)
    .join("<br>");
  el("attest").innerHTML = kv([
    ["gate", a.attested ? "open" : "closed"],
    ["instance id", (claims.instance_id || "—").slice(0, 24)],
    ["boot seed", (claims.boot_seed || "—").slice(0, 24)],
    ["lifecycle", claims.lifecycle],
    ["IAK", state.panels?.iak],
  ]) + `<div class="kv wide"><div><span>measurements</span><b>${mv || "—"}</b></div></div>`;
}

async function refresh() {
  try {
    renderState(await (await fetch("/api/state")).json());
  } catch (error) {
    el("conn").textContent = "dashboard error";
    el("conn").className = "badge bad";
  }
}

function bind(selector, handler) {
  document.querySelectorAll(selector).forEach((button) => {
    button.addEventListener("click", () => handler(button));
  });
}

bind("[data-cmd]", async (button) => {
  const action = button.dataset.cmd;
  const out = action === "force_replay" || action === "forge"
    ? el("attack-out") : el("cmd-out");
  out.textContent = "…";
  try {
    out.textContent = JSON.stringify(await post("/api/command", { action }), null, 2);
  } catch (error) {
    out.textContent = String(error);
  }
  refresh();
});

bind("[data-attack]", async (button) => {
  const out = el("attack-out");
  out.textContent = "…";
  try {
    out.textContent = JSON.stringify(await post("/api/attack", { action: button.dataset.attack }), null, 2);
  } catch (error) {
    out.textContent = String(error);
  }
  refresh();
  loadAttackReport();
});

async function loadAttackReport() {
  try {
    const document = await (await fetch("/api/attack/report")).json();
    if (!document.available) {
      el("attack-report").textContent = "No batch report yet. Run `make attack`.";
      return;
    }
    const rows = document.attacks.map((item) =>
      `${item.attack}  ${item.passed ? "PASS" : "FAIL"}  expected=${item.expected}  observed=${item.observed}`
    ).join("\\n");
    el("attack-report").textContent =
      `total=${document.summary.total} passed=${document.summary.passed} failed=${document.summary.failed}\\n` + rows;
  } catch (error) {
    el("attack-report").textContent = String(error);
  }
}

bind("[data-ota]", async (button) => {
  el("ota-out").textContent = "working… (stage + install + reboot)";
  try {
    const result = await post("/api/ota", { action: button.dataset.ota });
    el("ota-out").textContent = JSON.stringify(result, null, 2);
  } catch (error) {
    el("ota-out").textContent = String(error);
  }
  refresh();
});

function connectLog() {
  const socket = new WebSocket(`ws://${location.host}/api/ws`);
  socket.onmessage = (event) => {
    const log = el("log");
    log.textContent = (log.textContent + event.data + "\n").slice(-8000);
    log.scrollTop = log.scrollHeight;
  };
  socket.onclose = () => setTimeout(connectLog, 2000);
}

refresh();
loadAttackReport();
setInterval(refresh, 2000);
connectLog();
