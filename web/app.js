(function () {
  const badge = document.getElementById("wasmStatus");
  const term = document.getElementById("terminalOut");
  const inboxBody = document.getElementById("inboxBody");
  const inboxCount = document.getElementById("inboxCount");
  const domainEl = document.getElementById("allowedDomain");
  const maxSizeEl = document.getElementById("maxSize");
  const reqAuthEl = document.getElementById("reqAuth");
  const txEl = document.getElementById("transcript");

  // Base64("\0mailer\0smtp2026") => AG1haWxlcgBzbXRwMjAyNg==
  const presets = {
    deliver: {
      auth: "false",
      size: 4096,
      tx: "EHLO workstation.local\nMAIL FROM:<architect@jinto.dev>\nRCPT TO:<ops@jmjlabs.local>\nDATA\nSubject: Systems Check\n\nHello from net-smtp-server!\n..Leading dot preserved\n.\nQUIT"
    },
    "auth-ok": {
      auth: "true",
      size: 4096,
      tx: "EHLO client.local\nAUTH PLAIN AG1haWxlcgBzbXRwMjAyNg==\nMAIL FROM:<mailer@jmjlabs.local>\nRCPT TO:<partner@external.io>\nDATA\nSubject: Authenticated Relay\n\noutbound relay permitted after AUTH 235.\n.\nQUIT"
    },
    relay550: {
      auth: "false",
      size: 4096,
      tx: "EHLO unknown.peer\nMAIL FROM:<probe@remote.org>\nRCPT TO:<victim@thirdparty.com>\nQUIT"
    },
    seq503: {
      auth: "false",
      size: 4096,
      tx: "DATA\nMAIL FROM:<early@peer.org>\nEHLO peer.org\nRCPT TO:<ops@jmjlabs.local>\nQUIT"
    },
    size552: {
      auth: "false",
      size: 64,
      tx: "EHLO peer.org\nMAIL FROM:<big@peer.org> SIZE=2048\nQUIT"
    }
  };

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = presets[btn.dataset.preset];
      if (!p) return;
      reqAuthEl.value = p.auth;
      maxSizeEl.value = String(p.size);
      txEl.value = p.tx;
      executeSession(false);
    });
  });

  function executeSession(clearInbox) {
    if (typeof window.jmjDemoDispatch !== "function") return;
    const raw = window.jmjDemoDispatch(JSON.stringify({
      require_auth: reqAuthEl.value === "true",
      max_message_size: parseInt(maxSizeEl.value || "4096", 10),
      allowed_domain: domainEl.value,
      transcript: txEl.value,
      clear_inbox: Boolean(clearInbox)
    }));
    const res = JSON.parse(raw);
    term.textContent = res.dialogue;

    const msgs = res.inbox || [];
    inboxCount.textContent = "Inbox: " + msgs.length;
    inboxBody.innerHTML = "";
    msgs.slice().reverse().forEach((m) => {
      const tr = document.createElement("tr");
      tr.innerHTML =
        "<td>" + m.id + "</td>" +
        "<td>" + (m.from || "&lt;&gt;") + "</td>" +
        "<td>" + (m.recipients || []).join(", ") + "</td>" +
        "<td>" + m.size_bytes + "</td>";
      inboxBody.appendChild(tr);
    });
  }

  document.getElementById("runBtn").addEventListener("click", () => executeSession(false));
  document.getElementById("clearBtn").addEventListener("click", () => executeSession(true));

  async function bootWasm() {
    try {
      const go = new Go();
      const result = await WebAssembly.instantiateStreaming(fetch("./demo.wasm"), go.importObject);
      go.run(result.instance);
      badge.textContent = "Go 1.27 WASM Active";
      badge.classList.add("ready");
      executeSession(false);
    } catch (err) {
      badge.textContent = "WASM Load Failed";
      term.textContent = "Unable to load demo.wasm: " + err.message;
    }
  }

  bootWasm();
})();
