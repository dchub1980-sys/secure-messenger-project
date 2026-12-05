const form = document.querySelector("#message-form");
const input = document.querySelector("#message-input");
const sendButton = form.querySelector("button[type='submit']");
const messages = document.querySelector("#messages");
const statusLabel = document.querySelector("#connection-status");
const statusDot = document.querySelector("#connection-dot");
const keyStatus = document.querySelector("#key-status");
const localFingerprint = document.querySelector("#local-fingerprint");
const peerFingerprint = document.querySelector("#peer-fingerprint");
const chatTitle = document.querySelector("#chat-title");
const chatPreviewTitle = document.querySelector("#chat-preview-title");
const conversation = document.querySelector(".conversation");

const CLOSE_CHAT_FULL = 1008;
const CLOSE_REPLACED = 4000;
const MAX_SEND_ATTEMPTS = 6;
const BASE_RETRY_DELAY_MS = 2000;
const MAX_RETRY_DELAY_MS = 15000;
const MAX_RECONNECT_DELAY_MS = 15000;

const query = new URLSearchParams(window.location.search);
const requestedName = query.get("user")?.trim().slice(0, 32);
const username = requestedName || "Гость-" + Math.floor(Math.random() * 900 + 100);
document.querySelector("#current-username").textContent = username;
document.querySelector("#user-avatar").textContent = username.slice(0, 1).toUpperCase();

function randomHex(byteCount) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteCount));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function uuidv4() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

// Идентификатор живет в sessionStorage вкладки: после переподключения и перезагрузки
// страницы сервер узнает участника и выдаст ему накопленные сообщения.
function loadClientId() {
  const storageKey = "messenger.client_id." + username;
  try {
    const saved = sessionStorage.getItem(storageKey);
    if (saved && /^[0-9a-f]{32}$/.test(saved)) return saved;
  } catch {
    // sessionStorage может быть недоступен: тогда идентификатор будет новым.
  }
  const created = randomHex(16);
  try {
    sessionStorage.setItem(storageKey, created);
  } catch {
    // Не критично.
  }
  return created;
}

const clientId = loadClientId();
const scheme = window.location.protocol === "https:" ? "wss" : "ws";

let socket = null;
let reconnectAttempts = 0;
let reconnectTimer = null;
let reconnectAllowed = true;

let cryptoSession = null;
let publicKeySent = false;

let peer = null; // { id, name }
let peerOnline = false;
let peerPublicKey = null;

// Исходящие сообщения: message_id -> запись со статусом pending | stored | delivered | failed.
const outbox = new Map();
// Входящие: уже показанные message_id (защита от дубликатов) и ожидающие ключ.
const seenIncoming = new Set();
let waitingForKey = [];
let incomingChain = Promise.resolve();

// --- статусы интерфейса -------------------------------------------------

function setConnectionStatus(text, connected = false) {
  statusLabel.textContent = text;
  statusDot.classList.toggle("online", connected);
}

function setKeyStatus(text, state = "pending") {
  keyStatus.textContent = text;
  keyStatus.dataset.state = state;
}

function setChatPeerName(name) {
  const title = name ? "Чат с " + name : "Ожидание собеседника";
  chatTitle.textContent = title;
  chatPreviewTitle.textContent = title;
  conversation.setAttribute("aria-label", "Переписка: " + title);
}

function updateComposer() {
  const ready = Boolean(cryptoSession?.hasKey() && peer);
  sendButton.disabled = !ready;
  input.placeholder = ready
    ? "Напишите сообщение…"
    : "Отправка станет доступна после согласования ключа…";
}

function describeKeyState() {
  if (!cryptoSession) return;
  if (!cryptoSession.hasKey() || !peer) {
    setKeyStatus("Ключ ECDH создан. Ожидаем собеседника.");
    return;
  }
  if (peerOnline) {
    setKeyStatus("ECDH согласован с " + peer.name + ". Сообщения шифруются AES-GCM.", "success");
  } else {
    setKeyStatus(
      peer.name + " не в сети. Сообщения будут доставлены, когда он вернется.",
      "pending",
    );
  }
}

// --- криптография и ключи ----------------------------------------------

function publishPublicKey() {
  if (!cryptoSession || publicKeySent || socket?.readyState !== WebSocket.OPEN) return;

  try {
    socket.send(JSON.stringify({ type: "public_key", public_key: cryptoSession.publicKey }));
    publicKeySent = true;
    if (!cryptoSession.hasKey()) setKeyStatus("Открытый ключ отправлен. Ожидаем собеседника.");
  } catch (error) {
    setKeyStatus("Не удалось отправить открытый ключ: " + error.message, "error");
  }
}

async function initializeCrypto() {
  try {
    if (!window.MessengerCrypto?.createSession) {
      throw new Error("Модуль криптографии не загрузился. Обновите страницу.");
    }

    cryptoSession = await window.MessengerCrypto.createSession();
    localFingerprint.textContent = cryptoSession.fingerprint;
    setKeyStatus("Ключ ECDH создан. Ожидаем собеседника.");
    updateComposer();
    publishPublicKey();
  } catch (error) {
    localFingerprint.textContent = "Не удалось создать ключ";
    setKeyStatus(error instanceof Error ? error.message : String(error), "error");
  }
}

function resetPeerSession(reason) {
  if (cryptoSession) cryptoSession.clearSharedSecret();
  peerPublicKey = null;
  peerFingerprint.textContent = "Ожидание публичного ключа…";
  failUndelivered(reason, false);
}

function setPeer(next) {
  if (peer && peer.id !== next.id) resetPeerSession("Собеседник сменился");
  peer = next;
  peerOnline = true;
  setChatPeerName(peer.name);
}

async function handlePeerPublicKey(event) {
  if (!cryptoSession || typeof event.public_key !== "string") return;

  const peerName = typeof event.username === "string" && event.username.trim()
    ? event.username
    : "собеседник";
  setPeer({ id: String(event.client_id), name: peerName });

  if (event.public_key === peerPublicKey && cryptoSession.hasKey()) {
    describeKeyState();
    return;
  }

  const hadKey = cryptoSession.hasKey();
  try {
    const fingerprint = await cryptoSession.deriveFromPeer(event.public_key);
    peerPublicKey = event.public_key;
    peerFingerprint.textContent = peerName + ": " + fingerprint;

    if (hadKey) {
      // Ключ изменился (например, собеседник перезагрузил страницу): старые сообщения
      // были зашифрованы для прежнего ключа и не будут прочитаны.
      failUndelivered("Ключ собеседника изменился", false);
      setKeyStatus("Ключ собеседника изменился. Сверьте отпечатки заново.", "error");
    } else {
      describeKeyState();
    }
  } catch (error) {
    peerFingerprint.textContent = "Не удалось проверить публичный ключ.";
    const reason = error instanceof Error ? error.message : String(error);
    setKeyStatus("Ошибка согласования ECDH: " + reason, "error");
    return;
  }

  updateComposer();
  flushWaitingIncoming();
}

// --- отображение сообщений ---------------------------------------------

function formatTime(value) {
  return new Intl.DateTimeFormat("ru", {
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

function scrollMessagesToBottom() {
  messages.scrollTop = messages.scrollHeight;
}

function appendSystemEvent(text) {
  const notice = document.createElement("p");
  notice.className = "system-message";
  notice.textContent = text;
  messages.append(notice);
  scrollMessagesToBottom();
}

function createMessageElement({ outgoing, author, text, timestamp, failed = false }) {
  document.querySelector("#empty-state")?.remove();

  const message = document.createElement("article");
  message.className = "message " + (outgoing ? "message-outgoing" : "message-incoming");
  if (failed) message.classList.add("message-error");

  if (!outgoing) {
    const authorLabel = document.createElement("span");
    authorLabel.className = "message-author";
    authorLabel.textContent = author;
    message.append(authorLabel);
  }

  const body = document.createElement("p");
  body.textContent = text;

  const time = document.createElement("time");
  time.dateTime = timestamp;
  time.textContent = formatTime(timestamp);

  message.append(body, time);
  messages.append(message);
  scrollMessagesToBottom();
  return message;
}

const STATUS_LABELS = {
  pending: "Отправляется…",
  stored: "Отправлено",
  delivered: "Доставлено ✓",
  failed: "Не доставлено",
};

function renderStatus(entry) {
  const retryable = entry.status === "failed" && entry.retryable;
  entry.statusElement.textContent = retryable
    ? "Не отправлено · повторить"
    : STATUS_LABELS[entry.status];
  entry.statusElement.dataset.status = entry.status;
  entry.statusElement.disabled = !retryable;
  entry.statusElement.title = entry.failReason || "";
}

// --- отправка: шифрование, повторы, подтверждения -----------------------

function clearRetryTimer(entry) {
  if (entry.timer !== null) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
}

function transmit(entry, { armRetry = true } = {}) {
  if (socket?.readyState !== WebSocket.OPEN) return;

  try {
    socket.send(JSON.stringify({
      type: "message",
      message_id: entry.id,
      recipient_id: entry.recipientId,
      iv: entry.iv,
      ciphertext: entry.ciphertext,
    }));
  } catch {
    return;
  }

  if (!armRetry) return;
  entry.attempts += 1;
  clearRetryTimer(entry);
  const delay = Math.min(BASE_RETRY_DELAY_MS * 2 ** (entry.attempts - 1), MAX_RETRY_DELAY_MS);
  entry.timer = setTimeout(() => {
    entry.timer = null;
    if (entry.status !== "pending") return;
    if (socket?.readyState !== WebSocket.OPEN) return; // повторим после переподключения
    if (entry.attempts >= MAX_SEND_ATTEMPTS) {
      markFailed(entry, "Сервер не подтвердил получение", true);
      return;
    }
    transmit(entry);
  }, delay);
}

function markFailed(entry, reason, retryable) {
  clearRetryTimer(entry);
  entry.status = "failed";
  entry.failReason = reason;
  entry.retryable = retryable;
  renderStatus(entry);
}

function failUndelivered(reason, retryable) {
  let failed = 0;
  for (const entry of outbox.values()) {
    if (entry.status === "delivered" || entry.status === "failed") continue;
    markFailed(entry, reason, retryable);
    failed += 1;
  }
  if (failed > 0) appendSystemEvent(reason + ": недоставленных сообщений — " + failed + ".");
}

// После переподключения повторяем всё, что не подтверждено получателем. Если
// подтверждение потерялось, сервер ответит на повтор сразу (дубликат не создается).
function resendUnconfirmed() {
  for (const entry of outbox.values()) {
    if (entry.status === "pending") {
      entry.attempts = 0;
      transmit(entry);
    } else if (entry.status === "stored") {
      transmit(entry, { armRetry: false });
    }
  }
}

async function sendMessage(text) {
  if (!cryptoSession?.hasKey() || !peer) return;

  const id = uuidv4();
  const recipientId = peer.id;
  const context = window.MessengerCrypto.messageContext(id, clientId, recipientId);
  const sealed = await cryptoSession.encrypt(text, context);

  const timestamp = new Date().toISOString();
  const element = createMessageElement({ outgoing: true, text, timestamp });
  const statusElement = document.createElement("button");
  statusElement.type = "button";
  statusElement.className = "message-status";
  element.append(statusElement);

  const entry = {
    id,
    recipientId,
    iv: sealed.iv,
    ciphertext: sealed.ciphertext,
    status: "pending",
    attempts: 0,
    timer: null,
    retryable: false,
    failReason: "",
    statusElement,
  };
  statusElement.addEventListener("click", () => {
    if (entry.status !== "failed" || !entry.retryable) return;
    entry.status = "pending";
    entry.attempts = 0;
    entry.failReason = "";
    renderStatus(entry);
    transmit(entry);
  });

  outbox.set(id, entry);
  renderStatus(entry);
  transmit(entry);
}

function handleStored(messageId) {
  const entry = outbox.get(messageId);
  if (!entry || entry.status !== "pending") return;
  clearRetryTimer(entry);
  entry.status = "stored";
  renderStatus(entry);
}

function handleAck(messageId) {
  const entry = outbox.get(messageId);
  if (!entry || entry.status === "delivered") return;
  clearRetryTimer(entry);
  entry.status = "delivered";
  entry.failReason = "";
  renderStatus(entry);
}

// --- прием: расшифровка, подтверждение, защита от дубликатов -------------

function sendAck(messageId) {
  if (socket?.readyState !== WebSocket.OPEN) return; // сервер повторит выдачу позже
  try {
    socket.send(JSON.stringify({ type: "ack", message_id: messageId }));
  } catch {
    // Подтверждение будет отправлено при повторной выдаче.
  }
}

async function processIncoming(event) {
  if (seenIncoming.has(event.message_id)) {
    sendAck(event.message_id); // дубликат: не показываем, но подтверждаем снова
    return;
  }
  if (!cryptoSession?.hasKey()) {
    waitingForKey.push(event);
    return;
  }

  seenIncoming.add(event.message_id);
  const author = event.username || (peer && peer.name) || "Собеседник";
  const context = window.MessengerCrypto.messageContext(
    event.message_id,
    event.sender_id,
    clientId,
  );

  try {
    const text = await cryptoSession.decrypt(event.iv, event.ciphertext, context);
    createMessageElement({ outgoing: false, author, text, timestamp: event.timestamp });
  } catch {
    createMessageElement({
      outgoing: false,
      author,
      text: "Не удалось расшифровать сообщение (ключ изменился или данные повреждены).",
      timestamp: event.timestamp,
      failed: true,
    });
  }
  sendAck(event.message_id);
}

function enqueueIncoming(event) {
  incomingChain = incomingChain
    .then(() => processIncoming(event))
    .catch((error) => console.error("Ошибка обработки сообщения:", error));
}

function flushWaitingIncoming() {
  const pending = waitingForKey;
  waitingForKey = [];
  for (const event of pending) enqueueIncoming(event);
}

function isValidMessageEvent(event) {
  return ["message_id", "sender_id", "iv", "ciphertext", "timestamp"]
    .every((field) => typeof event[field] === "string");
}

// --- соединение и переподключение ---------------------------------------

function scheduleReconnect() {
  if (!reconnectAllowed || reconnectTimer !== null) return;
  const delay = Math.min(1000 * 2 ** reconnectAttempts, MAX_RECONNECT_DELAY_MS);
  reconnectAttempts += 1;
  setConnectionStatus("Нет соединения. Переподключение…");
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connect();
  }, delay);
}

function handleServerEvent(event) {
  switch (event.type) {
    case "message":
      if (isValidMessageEvent(event)) enqueueIncoming(event);
      break;
    case "stored":
      handleStored(event.message_id);
      break;
    case "ack":
      handleAck(event.message_id);
      break;
    case "system":
      appendSystemEvent(event.text);
      break;
    case "error":
      appendSystemEvent("Ошибка сервера: " + event.text);
      break;
    case "peer":
      setPeer({ id: String(event.client_id), name: event.username });
      describeKeyState();
      updateComposer();
      break;
    case "public_key":
      void handlePeerPublicKey(event);
      break;
    case "peer_left":
      peerOnline = false;
      describeKeyState();
      break;
    default:
      break;
  }
}

function connect() {
  const url = scheme + "://" + window.location.host + "/ws"
    + "?username=" + encodeURIComponent(username)
    + "&client_id=" + clientId;
  const ws = new WebSocket(url);
  socket = ws;

  ws.addEventListener("open", () => {
    if (ws !== socket) return;
    reconnectAttempts = 0;
    setConnectionStatus("Подключено", true);
    publicKeySent = false;
    publishPublicKey();
    resendUnconfirmed();
  });

  ws.addEventListener("close", (event) => {
    if (ws !== socket) return;
    peerOnline = false;
    if (event.code === CLOSE_CHAT_FULL) {
      reconnectAllowed = false;
      setConnectionStatus("Чат уже занят");
      setKeyStatus("В чате уже подключены два участника.", "error");
      return;
    }
    if (event.code === CLOSE_REPLACED) {
      reconnectAllowed = false;
      setConnectionStatus("Открыто в другом окне");
      setKeyStatus("Этот чат открыт в другой вкладке с тем же именем.", "error");
      return;
    }
    scheduleReconnect();
  });

  ws.addEventListener("error", () => {
    if (ws === socket) setConnectionStatus("Ошибка соединения");
  });

  ws.addEventListener("message", (messageEvent) => {
    if (ws !== socket) return;
    let event;
    try {
      event = JSON.parse(messageEvent.data);
    } catch {
      appendSystemEvent("Получено сообщение в неизвестном формате.");
      return;
    }
    if (event && typeof event === "object") handleServerEvent(event);
  });
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const text = input.value.trim();
  if (!text || sendButton.disabled) return;

  input.value = "";
  input.focus();
  sendMessage(text).catch((error) => {
    appendSystemEvent("Не удалось зашифровать сообщение: " + (error?.message || error));
  });
});

setConnectionStatus("Подключение…");
updateComposer();
connect();
void initializeCrypto();
