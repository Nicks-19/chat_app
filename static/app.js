(() => {
  "use strict";

  const subtle = window.crypto && window.crypto.subtle;
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  // DOM References
  const cryptoWarning = document.getElementById("crypto-warning");
  const lobbyScreen = document.getElementById("lobby-screen");
  const chatScreen = document.getElementById("chat-screen");

  const displayNameInput = document.getElementById("display-name");
  const roomCodeInput = document.getElementById("room-code-input");
  const createRoomBtn = document.getElementById("create-room-btn");
  const joinRoomBtn = document.getElementById("join-room-btn");
  const lobbyError = document.getElementById("lobby-error");

  const copyRoomBtn = document.getElementById("copy-room-btn");
  const topbarRoomCode = document.getElementById("topbar-room-code");
  const copyRoomFeedback = document.getElementById("copy-room-feedback");
  const statusPill = document.getElementById("status-pill");
  const statusText = document.getElementById("status-text");
  const fingerprintPill = document.getElementById("fingerprint-pill");
  const fingerprintValue = document.getElementById("fingerprint-value");
  const rekeyBtn = document.getElementById("rekey-btn");
  const serverViewBtn = document.getElementById("server-view-btn");

  const messageFeed = document.getElementById("message-feed");
  const waitingCard = document.getElementById("waiting-card");
  const waitingRoomCode = document.getElementById("waiting-room-code");
  const waitingCopyBtn = document.getElementById("waiting-copy-btn");

  const composerForm = document.getElementById("composer-form");
  const messageInput = document.getElementById("message-input");
  const sendBtn = document.getElementById("send-btn");

  const drawerBackdrop = document.getElementById("drawer-backdrop");
  const serverDrawer = document.getElementById("server-drawer");
  const closeDrawerBtn = document.getElementById("close-drawer-btn");
  const serverKeysList = document.getElementById("server-keys-list");
  const packetCountEl = document.getElementById("packet-count");
  const tamperBtn = document.getElementById("tamper-btn");
  const tamperFeedback = document.getElementById("tamper-feedback");
  const serverPacketsList = document.getElementById("server-packets-list");

  // Session State (private keys never leave browser memory)
  const state = {
    clientId: generateRandomId(12),
    displayName: "",
    roomCode: "",
    slot: null,
    currentMyKeyId: null,
    currentPeerKeyId: null,
    peerName: null,
    activeFingerprint: null,
    myKeys: new Map(), // keyId -> { privateKey, publicKeyB64 }
    peerKeys: new Map(), // keyId -> { publicKey, publicKeyB64, name }
    derivedPairCache: new Map(), // `${myKeyId}:${peerKeyId}` -> { kEnc, kMac, fingerprint }
    renderedMessages: new Map(), // index -> { revision, el }
    rawPackets: new Map(), // index -> raw server packet
    participants: { A: null, B: null },
    seenEventIndexes: new Set(),
    nextIndex: 0,
    tamperCount: 0,
    pollTimer: null,
    handshakeAnnounced: false,
  };

  if (!subtle) {
    cryptoWarning.classList.remove("hidden");
  }

  // Prefill room code from ?room=CODE
  const urlParams = new URLSearchParams(window.location.search);
  const initialRoom = (urlParams.get("room") || "").trim().toUpperCase();
  if (initialRoom) {
    roomCodeInput.value = initialRoom;
  }

  // --- Utility Helpers ---
  function generateRandomId(byteLen = 4) {
    const bytes = new Uint8Array(byteLen);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function bytesToBase64(bytes) {
    let bin = "";
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    for (let i = 0; i < arr.length; i++) {
      bin += String.fromCharCode(arr[i]);
    }
    return btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function bytesToHex(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function base64ToHex(b64) {
    try {
      return bytesToHex(base64ToBytes(b64));
    } catch {
      return b64;
    }
  }

  function formatTime(ms) {
    return new Date(ms).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  }

  function showLobbyError(msg) {
    lobbyError.textContent = msg;
    lobbyError.classList.remove("hidden");
  }

  function clearLobbyError() {
    lobbyError.textContent = "";
    lobbyError.classList.add("hidden");
  }

  // --- Web Crypto E2EE Primitives ---
  async function generateEcdhKeyPair() {
    // Private key is non-extractable so it cannot be exported out of Web Crypto
    const keyPair = await subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    );
    const spkiBuf = await subtle.exportKey("spki", keyPair.publicKey);
    const publicKeyB64 = bytesToBase64(spkiBuf);
    const keyId = generateRandomId(4);
    state.myKeys.set(keyId, {
      privateKey: keyPair.privateKey,
      publicKeyB64,
    });
    return { keyId, publicKeyB64 };
  }

  async function importPeerPublicKey(publicKeyB64) {
    const spkiBytes = base64ToBytes(publicKeyB64);
    return subtle.importKey(
      "spki",
      spkiBytes,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      []
    );
  }

  async function getOrDeriveKeyMaterial(myKeyId, peerKeyId) {
    const cacheKey = `${myKeyId}:${peerKeyId}`;
    if (state.derivedPairCache.has(cacheKey)) {
      return state.derivedPairCache.get(cacheKey);
    }

    const myEntry = state.myKeys.get(myKeyId);
    const peerEntry = state.peerKeys.get(peerKeyId);
    if (!myEntry || !peerEntry) {
      throw new Error("Missing ECDH key material for derivation");
    }

    // 1. ECDH P-256 Shared Secret (256 bits)
    const sharedBits = await subtle.deriveBits(
      { name: "ECDH", public: peerEntry.publicKey },
      myEntry.privateKey,
      256
    );

    // 2. 8-character SHA-256 Fingerprint of the shared secret
    const fpDigest = new Uint8Array(await subtle.digest("SHA-256", sharedBits));
    const fingerprint = bytesToHex(fpDigest.slice(0, 4)).toUpperCase();

    // 3. HKDF-SHA256 Key Derivation into separate K_enc (AES-256-CBC) & K_mac (HMAC-SHA256)
    const hkdfBase = await subtle.importKey("raw", sharedBits, "HKDF", false, [
      "deriveKey",
    ]);
    const salt = textEncoder.encode(`zk-e2ee-chat:${state.roomCode}`);

    const kEnc = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: textEncoder.encode("aes-256-cbc-enc"),
      },
      hkdfBase,
      { name: "AES-CBC", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );

    const kMac = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: textEncoder.encode("hmac-sha256-auth"),
      },
      hkdfBase,
      { name: "HMAC", hash: "SHA-256", length: 256 },
      false,
      ["sign", "verify"]
    );

    const derived = { kEnc, kMac, fingerprint };
    state.derivedPairCache.set(cacheKey, derived);
    return derived;
  }

  async function encryptAndMac(plaintext) {
    const { kEnc, kMac } = await getOrDeriveKeyMaterial(
      state.currentMyKeyId,
      state.currentPeerKeyId
    );
    const iv = new Uint8Array(16);
    window.crypto.getRandomValues(iv);

    const ptBytes = textEncoder.encode(plaintext);
    const ctBuf = await subtle.encrypt({ name: "AES-CBC", iv }, kEnc, ptBytes);
    const ctBytes = new Uint8Array(ctBuf);

    // Encrypt-then-MAC over iv || ciphertext
    const macInput = new Uint8Array(iv.length + ctBytes.length);
    macInput.set(iv, 0);
    macInput.set(ctBytes, iv.length);

    const hmacBuf = await subtle.sign("HMAC", kMac, macInput);
    return {
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(ctBytes),
      hmac: bytesToBase64(new Uint8Array(hmacBuf)),
    };
  }

  async function verifyAndDecrypt(msg) {
    // Determine which keyId is ours and which is peer's
    let myKid = state.currentMyKeyId;
    let peerKid = state.currentPeerKeyId;

    if (msg.sender_key_id && msg.recipient_key_id) {
      if (state.myKeys.has(msg.sender_key_id) && state.peerKeys.has(msg.recipient_key_id)) {
        myKid = msg.sender_key_id;
        peerKid = msg.recipient_key_id;
      } else if (
        state.myKeys.has(msg.recipient_key_id) &&
        state.peerKeys.has(msg.sender_key_id)
      ) {
        myKid = msg.recipient_key_id;
        peerKid = msg.sender_key_id;
      }
    }

    const { kEnc, kMac } = await getOrDeriveKeyMaterial(myKid, peerKid);
    const ivBytes = base64ToBytes(msg.iv);
    const ctBytes = base64ToBytes(msg.ciphertext);
    const hmacBytes = base64ToBytes(msg.hmac);

    const macInput = new Uint8Array(ivBytes.length + ctBytes.length);
    macInput.set(ivBytes, 0);
    macInput.set(ctBytes, ivBytes.length);

    // Constant-time HMAC verification inside Web Crypto before decryption
    const isAuthentic = await subtle.verify("HMAC", kMac, hmacBytes, macInput);
    if (!isAuthentic) {
      return { ok: false, tampered: true };
    }

    const ptBuf = await subtle.decrypt({ name: "AES-CBC", iv: ivBytes }, kEnc, ctBytes);
    return { ok: true, text: textDecoder.decode(ptBuf) };
  }

  // --- API Helpers ---
  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  // --- Room Lifecycle ---
  async function enterRoom(roomCode, displayName) {
    const { keyId, publicKeyB64 } = await generateEcdhKeyPair();
    state.roomCode = roomCode;
    state.displayName = displayName;
    state.currentMyKeyId = keyId;

    const joinRes = await apiJson(`/api/rooms/${encodeURIComponent(roomCode)}/join`, {
      method: "POST",
      body: JSON.stringify({
        client_id: state.clientId,
        name: displayName,
        public_key: publicKeyB64,
        key_id: keyId,
      }),
    });

    state.slot = joinRes.slot;
    state.participants = joinRes.participants || { A: null, B: null };

    // Update URL cleanly so link sharing matches current room
    const nextUrl = new URL(window.location.href);
    nextUrl.searchParams.set("room", roomCode);
    window.history.replaceState({}, "", nextUrl.toString());

    lobbyScreen.classList.add("hidden");
    chatScreen.classList.remove("hidden");
    topbarRoomCode.textContent = roomCode;
    waitingRoomCode.textContent = roomCode;

    if (joinRes.peer) {
      await handlePeerUpdate(joinRes.peer, false);
    }
    renderServerView();
    await pollMessages();

    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(pollMessages, 1500);
  }

  async function handlePeerUpdate(peer, announceRotation) {
    if (!peer || !peer.public_key) return;
    state.peerName = peer.name;

    const isNewKey =
      !state.peerKeys.has(peer.key_id) ||
      state.currentPeerKeyId !== peer.key_id;

    if (!state.peerKeys.has(peer.key_id)) {
      const pubKey = await importPeerPublicKey(peer.public_key);
      state.peerKeys.set(peer.key_id, {
        publicKey: pubKey,
        publicKeyB64: peer.public_key,
        name: peer.name,
      });
    }

    if (isNewKey) {
      state.currentPeerKeyId = peer.key_id;
      const { fingerprint } = await getOrDeriveKeyMaterial(
        state.currentMyKeyId,
        state.currentPeerKeyId
      );
      updateActiveConnectionUI(fingerprint);
      if (announceRotation) {
        appendSystemEvent(`↻ ${peer.name} rotated DH key — Fingerprint: ${fingerprint}`);
      }
    }
  }

  function updateActiveConnectionUI(fingerprint) {
    state.activeFingerprint = fingerprint;
    statusPill.classList.remove("waiting");
    statusPill.classList.add("active");
    statusText.textContent = `🔐 E2EE Active · ${state.peerName}`;

    fingerprintValue.textContent = fingerprint;
    fingerprintPill.classList.remove("hidden");

    waitingCard.classList.add("hidden");
    messageInput.disabled = false;
    messageInput.placeholder = `Message ${state.peerName} (AES-256 + HMAC)...`;
    sendBtn.disabled = false;
    rekeyBtn.disabled = false;

    if (!state.handshakeAnnounced) {
      state.handshakeAnnounced = true;
      appendSystemEvent(`🔐 E2EE Active — Safety Fingerprint: ${fingerprint}`);
    }
  }

  function appendSystemEvent(label) {
    const el = document.createElement("div");
    el.className = "system-event";
    el.textContent = label;
    messageFeed.appendChild(el);
    scrollFeedToBottom();
  }

  function scrollFeedToBottom() {
    messageFeed.scrollTop = messageFeed.scrollHeight;
  }

  function renderMessageBubble(msg, result) {
    const isSelf = msg.sender_slot
      ? msg.sender_slot === state.slot
      : msg.sender === state.displayName;

    const existing = state.renderedMessages.get(msg.index);
    const row = existing ? existing.el : document.createElement("div");
    row.className = `bubble-row ${isSelf ? "self" : "peer"}`;
    row.innerHTML = "";

    const bubble = document.createElement("div");
    if (!result.ok) {
      bubble.className = "bubble tampered";
      bubble.textContent = "⚠ Message Tampered — HMAC Verification Failed (Blocked)";
    } else {
      bubble.className = "bubble";
      bubble.textContent = result.text;
    }

    const meta = document.createElement("div");
    meta.className = "bubble-meta";
    const senderSpan = document.createElement("span");
    senderSpan.textContent = isSelf ? "You" : msg.sender;
    meta.appendChild(senderSpan);
    if (!result.ok) {
      const errTag = document.createElement("span");
      errTag.textContent = "Authentication Failed (HMAC Mismatch)";
      meta.appendChild(errTag);
    }
    const timeSpan = document.createElement("span");
    timeSpan.textContent = formatTime(msg.timestamp);
    meta.appendChild(timeSpan);

    row.appendChild(bubble);
    row.appendChild(meta);

    if (!existing) {
      messageFeed.appendChild(row);
    }
    state.renderedMessages.set(msg.index, {
      revision: msg.revision || 0,
      el: row,
    });
    scrollFeedToBottom();
  }

  async function pollMessages() {
    if (!state.roomCode) return;
    try {
      let url = `/api/rooms/${encodeURIComponent(state.roomCode)}/messages?since=${state.nextIndex}&client_id=${encodeURIComponent(state.clientId)}`;
      let data = await apiJson(url);

      // If server tampered with an older packet, re-fetch from 0 to re-verify all packets
      if (data.tamper_count !== state.tamperCount) {
        state.tamperCount = data.tamper_count;
        data = await apiJson(
          `/api/rooms/${encodeURIComponent(state.roomCode)}/messages?since=0&client_id=${encodeURIComponent(state.clientId)}`
        );
      }

      state.participants = data.participants || state.participants;

      if (data.peer) {
        const prevPeerKey = state.currentPeerKeyId;
        await handlePeerUpdate(
          data.peer,
          Boolean(prevPeerKey && prevPeerKey !== data.peer.key_id)
        );
      }

      // Process key rotation events for any self/peer notice
      for (const ev of data.key_events || []) {
        if (!state.seenEventIndexes.has(ev.index)) {
          state.seenEventIndexes.add(ev.index);
          if (ev.type === "rekey" && ev.slot === state.slot) {
            // Already announced locally on click
          }
        }
      }

      if (state.currentMyKeyId && state.currentPeerKeyId) {
        for (const msg of data.messages || []) {
          state.rawPackets.set(msg.index, msg);
          const cached = state.renderedMessages.get(msg.index);
          const rev = msg.revision || 0;
          if (!cached || cached.revision !== rev) {
            const result = await verifyAndDecrypt(msg);
            renderMessageBubble(msg, result);
          }
        }
      } else {
        for (const msg of data.messages || []) {
          state.rawPackets.set(msg.index, msg);
        }
      }

      if (typeof data.total_messages === "number") {
        state.nextIndex = data.total_messages;
      }

      renderServerView();
    } catch {
      // Transient polling errors are ignored silently until next tick
    }
  }

  function renderServerView() {
    // Public Keys section
    serverKeysList.innerHTML = "";
    const slots = ["A", "B"];
    let anyKey = false;
    for (const slot of slots) {
      const part = state.participants[slot];
      if (!part) continue;
      anyKey = true;
      const card = document.createElement("div");
      card.className = "raw-card";

      const head = document.createElement("div");
      head.className = "raw-card-head";
      head.innerHTML = `<span>Slot ${slot} · ${escapeHtml(part.name)}</span><span>key_id: ${escapeHtml(part.key_id)}</span>`;

      const kv = document.createElement("div");
      kv.className = "raw-kv";
      kv.innerHTML = `<span class="raw-k">SPKI Public Key (Base64)</span><span class="raw-v">${escapeHtml(part.public_key)}</span>`;

      card.appendChild(head);
      card.appendChild(kv);
      serverKeysList.appendChild(card);
    }
    if (!anyKey) {
      serverKeysList.innerHTML = `<div class="empty-raw">No public keys registered yet.</div>`;
    }

    // Stored Encrypted Packets section
    const packets = Array.from(state.rawPackets.values()).sort(
      (a, b) => a.index - b.index
    );
    packetCountEl.textContent = String(packets.length);
    tamperBtn.disabled = packets.length === 0;

    serverPacketsList.innerHTML = "";
    if (packets.length === 0) {
      serverPacketsList.innerHTML = `<div class="empty-raw">No encrypted packets relayed yet.</div>`;
      return;
    }

    for (const pkt of packets.slice().reverse()) {
      const card = document.createElement("div");
      card.className = `raw-card${pkt.tampered ? " tampered-card" : ""}`;

      const head = document.createElement("div");
      head.className = "raw-card-head";
      head.textContent = `#${pkt.index} · From ${pkt.sender}${pkt.tampered ? " · [1-BYTE MUTATED]" : ""}`;

      const ivDiv = document.createElement("div");
      ivDiv.className = "raw-kv";
      ivDiv.innerHTML = `<span class="raw-k">IV (16 bytes hex)</span><span class="raw-v">${escapeHtml(base64ToHex(pkt.iv))}</span>`;

      const ctDiv = document.createElement("div");
      ctDiv.className = "raw-kv";
      ctDiv.innerHTML = `<span class="raw-k">Ciphertext (AES-256-CBC hex)</span><span class="raw-v${pkt.tampered ? " tampered-val" : ""}">${escapeHtml(base64ToHex(pkt.ciphertext))}</span>`;

      const macDiv = document.createElement("div");
      macDiv.className = "raw-kv";
      macDiv.innerHTML = `<span class="raw-k">HMAC-SHA256 Tag (hex)</span><span class="raw-v mac">${escapeHtml(base64ToHex(pkt.hmac))}</span>`;

      card.appendChild(head);
      card.appendChild(ivDiv);
      card.appendChild(ctDiv);
      card.appendChild(macDiv);
      serverPacketsList.appendChild(card);
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // --- Event Handlers ---
  createRoomBtn.addEventListener("click", async () => {
    clearLobbyError();
    const name = displayNameInput.value.trim();
    if (!name) {
      showLobbyError("Enter your display name first.");
      displayNameInput.focus();
      return;
    }
    if (!subtle) {
      showLobbyError("Web Crypto API is unavailable in this browser context.");
      return;
    }

    createRoomBtn.disabled = true;
    try {
      const { room_code } = await apiJson("/api/rooms", { method: "POST" });
      await enterRoom(room_code, name);
    } catch (err) {
      showLobbyError(err.message);
    } finally {
      createRoomBtn.disabled = false;
    }
  });

  joinRoomBtn.addEventListener("click", async () => {
    clearLobbyError();
    const name = displayNameInput.value.trim();
    const code = roomCodeInput.value.trim().toUpperCase();
    if (!name) {
      showLobbyError("Enter your display name first.");
      displayNameInput.focus();
      return;
    }
    if (!code) {
      showLobbyError("Enter a room code to join.");
      roomCodeInput.focus();
      return;
    }
    if (!subtle) {
      showLobbyError("Web Crypto API is unavailable in this browser context.");
      return;
    }

    joinRoomBtn.disabled = true;
    try {
      await enterRoom(code, name);
    } catch (err) {
      showLobbyError(err.message);
    } finally {
      joinRoomBtn.disabled = false;
    }
  });

  async function copyJoinLink(targetLabelEl) {
    const shareUrl = `${window.location.origin}/?room=${encodeURIComponent(state.roomCode)}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
    } catch {
      const tmp = document.createElement("input");
      tmp.value = shareUrl;
      document.body.appendChild(tmp);
      tmp.select();
      document.execCommand("copy");
      document.body.removeChild(tmp);
    }
    const prev = targetLabelEl.textContent;
    targetLabelEl.textContent = "Copied!";
    setTimeout(() => {
      targetLabelEl.textContent = prev;
    }, 1500);
  }

  copyRoomBtn.addEventListener("click", () => copyJoinLink(copyRoomFeedback));
  waitingCopyBtn.addEventListener("click", () => copyJoinLink(waitingCopyBtn));

  composerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = messageInput.value.trim();
    if (!text || !state.currentPeerKeyId) return;

    messageInput.value = "";
    sendBtn.disabled = true;
    try {
      const encrypted = await encryptAndMac(text);
      await apiJson(`/api/rooms/${encodeURIComponent(state.roomCode)}/messages`, {
        method: "POST",
        body: JSON.stringify({
          sender: state.displayName,
          sender_slot: state.slot,
          sender_key_id: state.currentMyKeyId,
          recipient_key_id: state.currentPeerKeyId,
          iv: encrypted.iv,
          ciphertext: encrypted.ciphertext,
          hmac: encrypted.hmac,
          timestamp: Date.now(),
        }),
      });
      await pollMessages();
    } catch (err) {
      appendSystemEvent(`⚠ Send error: ${err.message}`);
    } finally {
      sendBtn.disabled = false;
      messageInput.focus();
    }
  });

  rekeyBtn.addEventListener("click", async () => {
    if (!state.roomCode || !state.currentPeerKeyId) return;
    rekeyBtn.disabled = true;
    try {
      const { keyId, publicKeyB64 } = await generateEcdhKeyPair();
      state.currentMyKeyId = keyId;

      await apiJson(`/api/rooms/${encodeURIComponent(state.roomCode)}/join`, {
        method: "POST",
        body: JSON.stringify({
          client_id: state.clientId,
          name: state.displayName,
          public_key: publicKeyB64,
          key_id: keyId,
          rekey: true,
        }),
      });

      const { fingerprint } = await getOrDeriveKeyMaterial(
        state.currentMyKeyId,
        state.currentPeerKeyId
      );
      updateActiveConnectionUI(fingerprint);
      appendSystemEvent(`↻ You rotated DH key — Fingerprint: ${fingerprint}`);
      await pollMessages();
    } catch (err) {
      appendSystemEvent(`⚠ Re-Key failed: ${err.message}`);
    } finally {
      rekeyBtn.disabled = false;
    }
  });

  function openServerDrawer() {
    renderServerView();
    drawerBackdrop.classList.remove("hidden");
    serverDrawer.classList.remove("hidden");
    serverViewBtn.classList.add("active");
  }

  function closeServerDrawer() {
    drawerBackdrop.classList.add("hidden");
    serverDrawer.classList.add("hidden");
    serverViewBtn.classList.remove("active");
  }

  serverViewBtn.addEventListener("click", () => {
    if (serverDrawer.classList.contains("hidden")) {
      openServerDrawer();
    } else {
      closeServerDrawer();
    }
  });
  closeDrawerBtn.addEventListener("click", closeServerDrawer);
  drawerBackdrop.addEventListener("click", closeServerDrawer);

  tamperBtn.addEventListener("click", async () => {
    if (!state.roomCode) return;
    tamperBtn.disabled = true;
    try {
      const res = await apiJson(
        `/api/rooms/${encodeURIComponent(state.roomCode)}/tamper-last`,
        { method: "POST" }
      );
      tamperFeedback.textContent = `Modified byte #${res.byte_offset} of packet #${res.message_index} (0x${res.before_byte.toString(16).padStart(2, "0")} -> 0x${res.after_byte.toString(16).padStart(2, "0")})`;
      tamperFeedback.classList.remove("hidden");
      await pollMessages();
    } catch (err) {
      tamperFeedback.textContent = err.message;
      tamperFeedback.classList.remove("hidden");
    } finally {
      tamperBtn.disabled = state.rawPackets.size === 0;
    }
  });
})();
