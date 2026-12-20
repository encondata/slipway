/*
 * The instance Shell page (instance_shell.html): an xterm.js terminal on a WebSocket to
 * /api/v1/instances/{id}/shell, which runs `docker exec -it` in the chosen container over SSH.
 * Binary frames from Slipway are the terminal's output; text frames are JSON ({type: "error"|"exit"}).
 * Keystrokes and resizes go back as JSON text frames ({type: "input", data} and {type: "resize", cols, rows}).
 */
(() => {
  "use strict";
  const root = document.getElementById("shell");
  if (!root) return;
  const screen = document.getElementById("shell-screen");
  const select = document.getElementById("shell-container");
  const button = document.getElementById("shell-connect");
  const state = document.getElementById("shell-state");
  const id = root.dataset.instance;

  if (!window.Terminal || !window.FitAddon) {
    setState("Terminal didn't load", "error");
    return;
  }

  const term = new window.Terminal({
    cursorBlink: true,
    convertEol: false,
    fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--mono").trim() || "monospace",
    fontSize: 13,
    scrollback: 5000,
    theme: { background: "#0B0B0D", foreground: "#E2E8F0", cursor: "#E2E8F0", selectionBackground: "#334155" },
  });
  const fit = new window.FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(screen);
  fit.fit();

  let ws = null;

  function setState(text, kind = "") {
    state.textContent = text;
    state.className = "badge" + (kind ? " " + kind : "");
  }

  function setButton(connected) {
    button.querySelector("span").textContent = connected ? "Disconnect" : "Connect";
    button.classList.toggle("btn-primary", !connected);
    button.disabled = !select.value;
  }

  function send(frame) {
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(frame));
  }

  function connect() {
    const container = select.value;
    if (!container) return;
    term.reset();
    fit.fit();
    const params = new URLSearchParams({ container, cols: String(term.cols), rows: String(term.rows) });
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(`${scheme}//${location.host}/api/v1/instances/${encodeURIComponent(id)}/shell?${params}`);
    socket.binaryType = "arraybuffer";
    ws = socket;
    let ended = false;
    setState("Connecting…", "warning spin");
    setButton(true);
    select.disabled = true;

    socket.addEventListener("open", () => {
      if (ws !== socket) return;
      setState(`Connected to ${container}`, "success");
      term.focus();
    });
    socket.addEventListener("message", (event) => {
      if (ws !== socket) return;
      if (typeof event.data !== "string") {
        term.write(new Uint8Array(event.data));
        return;
      }
      let msg = null;
      try { msg = JSON.parse(event.data); } catch (e) { return; }
      if (msg.type === "error") {
        ended = true;
        term.write(`\r\n\x1b[31m${msg.message}\x1b[0m\r\n`);
        setState("Not connected", "error");
      } else if (msg.type === "exit") {
        ended = true;
        term.write(`\r\n\x1b[90m[The shell ended${msg.status === null || msg.status === undefined ? "" : ` with status ${msg.status}`}]\x1b[0m\r\n`);
        setState("Shell ended");
      }
    });
    socket.addEventListener("close", () => {
      if (ws !== socket) return;
      ws = null;
      if (!ended) {
        term.write("\r\n\x1b[90m[Disconnected]\x1b[0m\r\n");
        setState("Disconnected");
      }
      select.disabled = false;
      setButton(false);
    });
  }

  function disconnect() {
    const socket = ws;
    if (!socket) return;
    socket.close();
  }

  term.onData((data) => send({ type: "input", data }));
  term.onResize(({ cols, rows }) => send({ type: "resize", cols, rows }));

  let pending = null;
  new ResizeObserver(() => {
    clearTimeout(pending);
    pending = setTimeout(() => { try { fit.fit(); } catch (e) { /* hidden */ } }, 60);
  }).observe(screen);

  button.addEventListener("click", () => (ws ? disconnect() : connect()));
  select.addEventListener("change", () => setButton(false));

  // The running containers, from the same listing as the instance page's Containers card.
  (async () => {
    let rows = [];
    try {
      const res = await fetch(`/api/v1/instances/${encodeURIComponent(id)}/containers`, {
        headers: { Accept: "application/json" }, credentials: "same-origin",
      });
      if (res.status === 401) {
        location.href = "/login?next=" + encodeURIComponent(location.pathname + location.search);
        return;
      }
      const body = await res.json().catch(() => null);
      if (!res.ok) throw new Error((body && body.detail) || `Error ${res.status}`);
      rows = body || [];
    } catch (err) {
      select.innerHTML = "";
      select.append(new Option("Couldn't read the containers", ""));
      setState("Not connected", "error");
      term.write(`\x1b[31m${err.message}\x1b[0m\r\n`);
      return;
    }
    const running = rows.filter((r) => r.State === "running").map((r) => String(r.Names).split(",")[0]);
    select.innerHTML = "";
    if (!running.length) {
      select.append(new Option("No running containers", ""));
      setState("Nothing to connect to");
      return;
    }
    const wanted = root.dataset.container;
    const missing = wanted && !running.includes(wanted);
    if (missing) {
      select.append(new Option("Choose a container", ""));
      setState("Requested container unavailable", "warning");
    }
    for (const name of running) select.append(new Option(name, name));
    select.disabled = false;
    // A stale row link must never start a shell in a different container.
    if (wanted) select.value = missing ? "" : wanted;
    setButton(false);
    if (!missing && (wanted || running.length === 1)) connect();
  })();

})();
