const Crypto = window.MessengerCrypto;
const $ = (selector) => document.querySelector(selector);

const authScreen = $("#auth-screen");
const appShell = $("#app-shell");
const registerForm = $("#register-form");
const registerIdInput = $("#register-id");
const registerNickname = $("#register-nickname");
const registerPassword = $("#register-password");
const registerError = $("#register-error");
const loginForm = $("#login-form");
const loginIdInput = $("#login-id");
const loginPassword = $("#login-password");
const loginError = $("#login-error");

const chatListElement = $("#chat-list");
const chatSearch = $("#chat-search");
const newChatButton = $("#new-chat-button");
const userAvatar = $("#user-avatar");
const currentUsername = $("#current-username");
const copyIdButton = $("#copy-id-button");
const ownEmoji = $("#own-emoji");
const logoutButton = $("#logout-button");

const chatAvatar = $("#chat-avatar");
const chatTitle = $("#chat-title");
const connectionDot = $("#connection-dot");
const connectionStatus = $("#connection-status");
const keyPanel = $("#key-panel");
const keySummary = $("#key-summary");
const keyBody = $("#key-body");
const messagesElement = $("#messages");
const form = $("#message-form");
const input = $("#message-input");
const sendButton = form.querySelector("button[type='submit']");

const newChatDialog = $("#new-chat-dialog");
const newChatForm = $("#new-chat-form");
const groupTitleField = $("#group-title-field");
const groupTitleInput = $("#group-title");
const membersLabel = $("#members-label");
const memberIdsInput = $("#member-ids");
const newChatError = $("#new-chat-error");

const CLOSE_REPLACED = 4000;
const CLOSE_UNAUTHORIZED = 4401;
const MAX_SEND_ATTEMPTS = 6;
const BASE_RETRY_DELAY_MS = 2000;
const MAX_RETRY_DELAY_MS = 15000;
const MAX_RECONNECT_DELAY_MS = 15000;
const SESSION_STORAGE_KEY = "messenger.session";
const ID_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const scheme = window.location.protocol === "https:" ? "wss" : "ws";
const metricsEnabled = new URLSearchParams(window.location.search).get("metrics") === "1";
const baselineMode = new URLSearchParams(window.location.search).get("baseline") === "1";
if (metricsEnabled) window.__events = [];

function recordMetric(type, messageId, extra = {}) {
  if (!metricsEnabled) return;
  window.__events.push({ type, message_id: messageId, time: Date.now(), ...extra });
}

let session = null; // { token, user: { user_id, nickname, public_key } }
let identity = null; // { privateKey, publicKey } - ключ аккаунта из IndexedDB
const chats = new Map(); // chat_id -> чат
let activeChatId = null;

const pairKeys = new Map(); // открытый ключ собеседника -> Promise<CryptoKey AES>
const outbox = new Map(); // message_id -> запись отправки
const seenMessages = new Set(); // показанные message_id (защита от дубликатов)
let incomingChain = Promise.resolve();
let sendChain = Promise.resolve();
let keyPanelVersion = 0;

let socket = null;
let connectionReady = false;
let reconnectAllowed = false;
let reconnectAttempts = 0;
let reconnectTimer = null;

function me() {
  return session.user;
}

function randomUserId() {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return Array.from(bytes, (byte) => ID_ALPHABET[byte & 31]).join("");
}

function formatUserId(id) {
  return id.match(/.{1,4}/g).join("-");
}

function normalizeUserId(text) {
  return text.replace(/[\s-]/g, "").toUpperCase();
}

function parseUserIds(text) {
  return text.split(/[\s,;]+/).map(normalizeUserId).filter(Boolean);
}

function uuidv4() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

function formatTime(value) {
  return new Intl.DateTimeFormat("ru", { hour: "2-digit", minute: "2-digit" }).format(new Date(value));
}

function initialOf(text) {
  return (text || "?").trim().slice(0, 1).toUpperCase();
}

function setError(element, text) {
  element.textContent = text || "";
}

async function api(path, { method = "GET", body, token = session?.token } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = "Bearer " + token;

  const response = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (response.status === 204) return null;

  let data = null;
  try {
    data = await response.json();
  } catch {
    // Ответ без JSON.
  }
  if (!response.ok) {
    const detail = data?.detail;
    const error = new Error(
      typeof detail === "string" ? detail : Array.isArray(detail) ? "Проверьте введенные данные" : "Ошибка " + response.status,
    );
    error.status = response.status;
    throw error;
  }
  return data;
}

function loadVerified() {
  try {
    return JSON.parse(localStorage.getItem("messenger.verified." + me().user_id) || "{}");
  } catch {
    return {};
  }
}

function saveVerified(verified) {
  try {
    localStorage.setItem("messenger.verified." + me().user_id, JSON.stringify(verified));
  } catch {

  }
}


function setAuthMode(mode) {
  authScreen.querySelectorAll(".auth-tabs button").forEach((button) => {
    button.classList.toggle("active", button.dataset.mode === mode);
  });
  registerForm.hidden = mode !== "register";
  loginForm.hidden = mode !== "login";
  setError(registerError, "");
  setError(loginError, "");
}

function newRegisterId() {
  const id = randomUserId();
  registerIdInput.dataset.id = id;
  registerIdInput.value = formatUserId(id);
}

function showAuth(message = "") {
  appShell.hidden = true;
  authScreen.hidden = false;
  newRegisterId();
  let lastId = "";
  try {
    lastId = localStorage.getItem("messenger.last_id") || "";
  } catch {

  }
  loginIdInput.value = lastId ? formatUserId(lastId) : "";
  if (message) {
    setAuthMode("login");
    setError(loginError, message);
  } else {
    setAuthMode(lastId ? "login" : "register");
  }
}

authScreen.querySelectorAll(".auth-tabs button").forEach((button) => {
  button.addEventListener("click", () => setAuthMode(button.dataset.mode));
});
$("#regenerate-id").addEventListener("click", newRegisterId);

registerForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setError(registerError, "");
  const submit = registerForm.querySelector("button[type='submit']");
  submit.disabled = true;
  try {
    const keyPair = await Crypto.generateIdentity();
    const result = await api("/api/register", {
      method: "POST",
      token: null,
      body: {
        user_id: registerIdInput.dataset.id,
        nickname: registerNickname.value,
        password: registerPassword.value,
        public_key: keyPair.publicKey,
      },
    });
    await Crypto.saveIdentity(result.user.user_id, keyPair);
    registerPassword.value = "";
    await beginSession(result.token, result.user, keyPair);
  } catch (error) {
    if (error.status === 409) {
      newRegisterId();
      setError(registerError, "Этот ID уже занят. Выдан другой, нажмите «Создать аккаунт» еще раз.");
    } else {
      setError(registerError, error.message);
    }
  } finally {
    submit.disabled = false;
  }
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setError(loginError, "");
  const submit = loginForm.querySelector("button[type='submit']");
  submit.disabled = true;
  try {
    const userId = normalizeUserId(loginIdInput.value);
    let keyPair = null;
    try {
      keyPair = await Crypto.loadIdentity(userId);
    } catch {
      keyPair = null;
    }
    const hadKey = Boolean(keyPair);
    // На новом устройстве ключа нет: создаем новый, он станет ключом аккаунта
    if (!keyPair) keyPair = await Crypto.generateIdentity();

    const result = await api("/api/login", {
      method: "POST",
      token: null,
      body: { user_id: userId, password: loginPassword.value, public_key: keyPair.publicKey },
    });
    if (!hadKey) await Crypto.saveIdentity(userId, keyPair);
    loginPassword.value = "";
    await beginSession(result.token, result.user, keyPair, result.key_changed);
  } catch (error) {
    setError(loginError, error.message);
  } finally {
    submit.disabled = false;
  }
});

async function beginSession(token, user, keyPair, keyChanged = false) {
  session = { token, user };
  identity = keyPair;
  try {
    sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify({ token }));
    localStorage.setItem("messenger.last_id", user.user_id);
  } catch {
    // Без хранилища вход придется повторять после перезагрузки
  }
  await enterApp(null, keyChanged);
}

async function resumeSession() {
  let saved = null;
  try {
    saved = JSON.parse(sessionStorage.getItem(SESSION_STORAGE_KEY));
  } catch {
    saved = null;
  }
  if (!saved?.token) return false;

  try {
    const data = await api("/api/me", { token: saved.token });
    const keyPair = await Crypto.loadIdentity(data.user.user_id);
    if (!keyPair) throw new Error("no key");
    if (keyPair.publicKey !== data.user.public_key) {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
      showAuth("Ключ аккаунта изменился на другом устройстве. Войдите снова.");
      return true;
    }
    session = { token: saved.token, user: data.user };
    identity = keyPair;
    await enterApp(data, false);
    return true;
  } catch {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
    return false;
  }
}

async function enterApp(prefetched, keyChanged) {
  const data = prefetched || (await api("/api/me"));
  session.user = data.user;
  chats.clear();
  data.chats.forEach(upsertChat);

  authScreen.hidden = true;
  appShell.hidden = false;
  currentUsername.textContent = me().nickname;
  userAvatar.textContent = initialOf(me().nickname);
  copyIdButton.textContent = formatUserId(me().user_id);
  ownEmoji.textContent = (await Crypto.emojiFingerprint([identity.publicKey])).join("");

  activeChatId = null;
  setConnectionStatus("Подключение…");
  renderChatList();
  renderActiveChat();
  if (keyChanged) {
    setConnectionStatus("Ключ аккаунта обновлен на этом устройстве");
  }
  connect();
}

async function logout(message = "") {
  reconnectAllowed = false;
  clearTimeout(reconnectTimer);
  reconnectTimer = null;
  const closing = socket;
  socket = null;
  if (closing) closing.close(1000);

  if (session && !message) {
    try {
      await api("/api/logout", { method: "POST" });
    } catch {

    }
  }

  for (const entry of outbox.values()) clearTimeout(entry.timer);
  outbox.clear();
  chats.clear();
  pairKeys.clear();
  seenMessages.clear();
  session = null;
  identity = null;
  activeChatId = null;
  connectionReady = false;
  try {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
  } catch {

  }
  showAuth(message);
}

logoutButton.addEventListener("click", () => logout());

copyIdButton.addEventListener("click", async () => {
  const text = formatUserId(me().user_id);
  try {
    await navigator.clipboard.writeText(text);
    copyIdButton.textContent = "Скопировано";
    setTimeout(() => {
      copyIdButton.textContent = text;
    }, 1200);
  } catch {
    // Буфер обмена недоступен: ID остается на экране.
  }
});


function otherMembers(chat) {
  return [...chat.members.values()].filter((member) => member.id !== me().user_id);
}

function chatName(chat) {
  if (chat.kind === "group") return chat.title || "Группа";
  return otherMembers(chat)[0]?.nickname || "Чат";
}

function activeChat() {
  return activeChatId ? chats.get(activeChatId) || null : null;
}

function addSystemItem(chat, text) {
  chat.items.push({ system: true, text });
  if (chat.id === activeChatId) renderMessages();
}

// Создает чат или обновляет состав и ключи, сохраняя сообщения. Возвращает чат и список
// участников, чей ключ изменился
function upsertChat(raw) {
  const members = new Map(
    raw.members.map((member) => [
      member.user_id,
      { id: member.user_id, nickname: member.nickname, publicKey: member.public_key },
    ]),
  );
  const existing = chats.get(raw.chat_id);
  if (!existing) {
    const chat = {
      id: raw.chat_id, kind: raw.kind, title: raw.title, members, items: [], unread: 0, lastTimestamp: "",
    };
    chats.set(chat.id, chat);
    return { chat, changedKeys: [] };
  }

  const changedKeys = [];
  for (const [id, member] of members) {
    const previous = existing.members.get(id);
    if (previous && previous.publicKey !== member.publicKey) changedKeys.push(member.nickname);
  }
  existing.kind = raw.kind;
  existing.title = raw.title;
  existing.members = members;
  for (const nickname of changedKeys) {
    addSystemItem(existing, "Ключ участника " + nickname + " изменился. Проверьте его заново.");
  }
  return { chat: existing, changedKeys };
}

async function loadChats() {
  const data = await api("/api/me");
  data.chats.forEach(upsertChat);
  renderChatList();
  if (activeChat()) void renderKeyPanel();
}

// Подтягивает актуальный состав и ключи. Возвращает true, если чей-то ключ изменился
async function refreshChat(chatId) {
  const data = await api("/api/chats/" + chatId);
  const { changedKeys } = upsertChat(data.chat);
  if (chatId === activeChatId) void renderKeyPanel();
  return changedKeys.length > 0;
}

function renderChatList() {
  const filter = chatSearch.value.trim().toLowerCase();
  const visible = [...chats.values()]
    .filter((chat) => chatName(chat).toLowerCase().includes(filter))
    .sort((a, b) => b.lastTimestamp.localeCompare(a.lastTimestamp));

  chatListElement.replaceChildren();
  if (chats.size === 0) {
    const empty = document.createElement("p");
    empty.className = "chat-empty";
    empty.textContent = "Чатов пока нет. Нажмите ＋, чтобы начать.";
    chatListElement.append(empty);
    return;
  }

  for (const chat of visible) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "chat-preview" + (chat.id === activeChatId ? " active" : "");

    const avatar = document.createElement("span");
    avatar.className = "avatar avatar-blue";
    avatar.textContent = chat.kind === "group" ? "👥" : initialOf(chatName(chat));

    const copy = document.createElement("span");
    copy.className = "chat-preview-copy";

    const top = document.createElement("span");
    top.className = "chat-preview-top";
    const name = document.createElement("strong");
    name.textContent = chatName(chat);
    top.append(name);
    if (chat.lastTimestamp) {
      const time = document.createElement("time");
      time.textContent = formatTime(chat.lastTimestamp);
      top.append(time);
    }

    const bottom = document.createElement("span");
    bottom.className = "chat-preview-bottom";
    const preview = document.createElement("span");
    const last = [...chat.items].reverse().find((item) => !item.system);
    preview.textContent = last ? (last.failed ? "Сообщение не расшифровано" : last.text) : "Нет сообщений";
    bottom.append(preview);
    if (chat.unread > 0) {
      const badge = document.createElement("span");
      badge.className = "unread-badge";
      badge.textContent = String(chat.unread);
      bottom.append(badge);
    }

    copy.append(top, bottom);
    button.append(avatar, copy);
    button.addEventListener("click", () => openChat(chat.id));
    chatListElement.append(button);
  }
}

chatSearch.addEventListener("input", renderChatList);

function openChat(chatId) {
  activeChatId = chatId;
  const chat = chats.get(chatId);
  chat.unread = 0;
  renderChatList();
  renderActiveChat();
  input.focus();
  refreshChat(chatId).catch(() => {});
}

function renderActiveChat() {
  const chat = activeChat();
  if (chat) {
    chatTitle.textContent = chatName(chat);
    chatAvatar.textContent = chat.kind === "group" ? "👥" : initialOf(chatName(chat));
    input.disabled = false;
    sendButton.disabled = false;
    input.placeholder = "Напишите сообщение…";
  } else {
    chatTitle.textContent = "Выберите чат";
    chatAvatar.textContent = "";
    input.disabled = true;
    sendButton.disabled = true;
    input.placeholder = "Выберите чат слева";
  }
  renderMessages();
  void renderKeyPanel();
}

async function renderKeyPanel() {
  const version = ++keyPanelVersion;
  const chat = activeChat();
  if (!chat) {
    keyPanel.hidden = true;
    return;
  }

  const verified = loadVerified();
  const rows = [];
  for (const member of otherMembers(chat)) {
    const hex = await Crypto.fingerprintHex(member.publicKey);
    const emoji = await Crypto.emojiFingerprint(
      chat.kind === "direct" ? [identity.publicKey, member.publicKey] : [member.publicKey],
    );
    const state = !verified[member.id] ? "new" : verified[member.id] === hex ? "ok" : "changed";
    rows.push({ member, hex, emoji, state });
  }
  if (version !== keyPanelVersion) return; // выбран другой чат, пока считались значки

  const okCount = rows.filter((row) => row.state === "ok").length;
  const changed = rows.some((row) => row.state === "changed");
  keyPanel.hidden = false;
  if (chat.kind === "direct") {
    const row = rows[0];
    keySummary.textContent = row.state === "ok"
      ? "🔒 Ключ проверен"
      : row.state === "changed"
        ? "⚠ Ключ изменился. Сверьте значки заново"
        : "🔒 Ключ не проверен. Сверьте значки с собеседником";
  } else {
    keySummary.textContent = (changed ? "⚠ " : "🔒 ") + "Проверено ключей: " + okCount + " из " + rows.length;
  }
  keySummary.dataset.state = changed ? "error" : okCount === rows.length ? "success" : "pending";

  keyBody.replaceChildren();
  const verifiedStore = loadVerified();
  for (const row of rows) {
    const element = document.createElement("div");
    element.className = "key-row";

    const who = document.createElement("div");
    who.className = "key-who";
    const name = document.createElement("strong");
    name.textContent = row.member.nickname;
    const id = document.createElement("small");
    id.textContent = formatUserId(row.member.id);
    who.append(name, id);

    const emoji = document.createElement("span");
    emoji.className = "emoji-big";
    emoji.textContent = row.emoji.join("");
    emoji.title = "SHA-256: " + row.hex;

    const actions = document.createElement("div");
    actions.className = "key-actions";
    const stateLabel = document.createElement("span");
    stateLabel.className = "key-state";
    stateLabel.dataset.state = row.state === "ok" ? "success" : row.state === "changed" ? "error" : "pending";
    stateLabel.textContent = row.state === "ok" ? "Проверен" : row.state === "changed" ? "Ключ изменился" : "Не проверен";

    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary-button";
    button.textContent = row.state === "ok" ? "Снять отметку" : "Совпадает";
    button.addEventListener("click", () => {
      if (row.state === "ok") delete verifiedStore[row.member.id];
      else verifiedStore[row.member.id] = row.hex;
      saveVerified(verifiedStore);
      void renderKeyPanel();
    });

    actions.append(stateLabel, button);
    element.append(who, emoji, actions);
    keyBody.append(element);
  }
}

const STATUS_FAILED_RETRY = "Не отправлено · повторить";

function statusLabel(item) {
  switch (item.status) {
    case "pending":
      return "Отправляется…";
    case "stored":
      return item.recipients.size > 1
        ? "Отправлено · " + item.acked.size + "/" + item.recipients.size
        : "Отправлено";
    case "delivered":
      return "Доставлено ✓";
    case "failed":
      return item.retryable ? STATUS_FAILED_RETRY : "Не доставлено";
    default:
      return "";
  }
}

function buildMessageElement(item) {
  if (item.system) {
    const notice = document.createElement("p");
    notice.className = "system-message";
    notice.textContent = item.text;
    return notice;
  }

  const message = document.createElement("article");
  message.className = "message " + (item.outgoing ? "message-outgoing" : "message-incoming");
  if (item.id) message.dataset.messageId = item.id;
  if (item.failed) message.classList.add("message-error");

  if (!item.outgoing) {
    const author = document.createElement("span");
    author.className = "message-author";
    author.textContent = item.author;
    message.append(author);
  }

  const body = document.createElement("p");
  body.textContent = item.text;
  const time = document.createElement("time");
  time.dateTime = item.timestamp;
  time.textContent = formatTime(item.timestamp);
  message.append(body, time);

  if (item.outgoing && item.status) {
    const status = document.createElement("button");
    status.type = "button";
    status.className = "message-status";
    status.dataset.status = item.status;
    status.textContent = statusLabel(item);
    status.title = item.failReason || "";
    status.disabled = !(item.status === "failed" && item.retryable);
    status.addEventListener("click", () => retryManually(item.id));
    message.append(status);
  }
  return message;
}

function renderMessages() {
  const chat = activeChat();
  const nearBottom = messagesElement.scrollHeight - messagesElement.scrollTop - messagesElement.clientHeight < 80;
  const previousTop = messagesElement.scrollTop;

  messagesElement.replaceChildren();
  if (!chat) {
    const hint = document.createElement("p");
    hint.className = "system-message";
    hint.textContent = "Выберите чат слева или создайте новый.";
    messagesElement.append(hint);
    return;
  }
  for (const item of chat.items) messagesElement.append(buildMessageElement(item));
  messagesElement.scrollTop = nearBottom ? messagesElement.scrollHeight : previousTop;
}

function addMessageItem(chat, item) {
  chat.items.push(item);
  if (!item.system) {
    if (item.timestamp > chat.lastTimestamp) chat.lastTimestamp = item.timestamp;
    if (!item.outgoing && !item.delivered && chat.id !== activeChatId) chat.unread += 1;
  }
  if (chat.id === activeChatId) {
    renderMessages();
    messagesElement.scrollTop = messagesElement.scrollHeight;
  }
  renderChatList();
}

function updateItem(item) {
  renderMessages();
  renderChatList();
}

function pairKey(peerPublicKey) {
  if (!pairKeys.has(peerPublicKey)) {
    pairKeys.set(
      peerPublicKey,
      Crypto.deriveKey(identity.privateKey, identity.publicKey, peerPublicKey).catch((error) => {
        pairKeys.delete(peerPublicKey);
        throw error;
      }),
    );
  }
  return pairKeys.get(peerPublicKey);
}

function clearRetryTimer(entry) {
  if (entry.timer !== null) {
    clearTimeout(entry.timer);
    entry.timer = null;
  }
}

function canTransmit() {
  return socket?.readyState === WebSocket.OPEN && connectionReady;
}

function transmit(entry, { armRetry = true } = {}) {
  if (!canTransmit()) return;
  try {
    socket.send(JSON.stringify({
      type: "message",
      chat_id: entry.chatId,
      message_id: entry.id,
      envelopes: entry.envelopes,
    }));
  } catch {
    return;
  }

  recordMetric("sent", entry.id);
  if (!armRetry || baselineMode) return;
  entry.attempts += 1;
  clearRetryTimer(entry);
  const delay = Math.min(BASE_RETRY_DELAY_MS * 2 ** (entry.attempts - 1), MAX_RETRY_DELAY_MS);
  entry.timer = setTimeout(() => {
    entry.timer = null;
    if (entry.item.status !== "pending" || !canTransmit()) return; // повторим после переподключения
    if (entry.attempts >= MAX_SEND_ATTEMPTS) {
      markFailed(entry.item, "Сервер не подтвердил получение", true);
      return;
    }
    transmit(entry);
  }, delay);
}

function markFailed(item, reason, retryable) {
  const entry = outbox.get(item.id);
  if (entry) clearRetryTimer(entry);
  item.status = "failed";
  item.failReason = reason;
  item.retryable = retryable;
  updateItem(item);
}

function retryManually(messageId) {
  const entry = outbox.get(messageId);
  if (!entry || entry.item.status !== "failed" || !entry.item.retryable) return;
  entry.item.status = "pending";
  entry.item.failReason = "";
  entry.attempts = 0;
  updateItem(entry.item);
  transmit(entry);
}

// После переподключения повторяем всё, что не подтверждено. Если подтверждение
// потерялось, сервер ответит на повтор сразу (дубликат не создается)
function resendUnconfirmed() {
  if (baselineMode) return;
  for (const entry of outbox.values()) {
    if (entry.item.status === "pending") {
      entry.attempts = 0;
      transmit(entry);
    } else if (entry.item.status === "stored") {
      transmit(entry, { armRetry: false });
    }
  }
}

async function sendMessage(chat, text) {
  // Подтягиваем актуальные ключи участников; без сети используем сохраненные
  try {
    await refreshChat(chat.id);
  } catch {
    // Офлайн: шифруем для известных ключей
  }

  const messageId = uuidv4();
  const envelopes = [];
  for (const member of chat.members.values()) {
    const key = await pairKey(member.publicKey);
    const sealed = await Crypto.encrypt(
      key, text, Crypto.messageContext(messageId, chat.id, me().user_id, member.id),
    );
    envelopes.push({ recipient_id: member.id, iv: sealed.iv, ciphertext: sealed.ciphertext });
  }

  const item = {
    id: messageId,
    outgoing: true,
    author: me().nickname,
    text,
    timestamp: new Date().toISOString(),
    status: "pending",
    recipients: new Set(otherMembers(chat).map((member) => member.id)),
    acked: new Set(),
    retryable: false,
    failReason: "",
    delivered: false,
  };
  const entry = { id: messageId, chatId: chat.id, envelopes, item, attempts: 0, timer: null };
  outbox.set(messageId, entry);
  seenMessages.add(messageId); // собственная копия из истории не должна показаться дважды
  addMessageItem(chat, item);
  transmit(entry);
}

function handleStored(messageId) {
  recordMetric("stored", messageId);
  const entry = outbox.get(messageId);
  if (!entry || entry.item.status !== "pending") return;
  clearRetryTimer(entry);
  entry.item.status = "stored";
  updateItem(entry.item);
}

function handleAck(messageId, userId) {
  recordMetric("ack", messageId, { user_id: userId });
  const entry = outbox.get(messageId);
  if (!entry) return;
  const item = entry.item;
  item.acked.add(userId);
  clearRetryTimer(entry);
  if ([...item.recipients].every((id) => item.acked.has(id))) {
    item.status = "delivered";
    item.failReason = "";
  } else if (item.status === "pending") {
    item.status = "stored";
  }
  updateItem(item);
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const chat = activeChat();
  const text = input.value.trim();
  if (!chat || !text) return;

  input.value = "";
  input.focus();
  sendChain = sendChain
    .then(() => sendMessage(chat, text))
    .catch((error) => addSystemItem(chat, "Не удалось зашифровать сообщение: " + (error?.message || error)));
});

function sendAck(messageId) {
  if (!canTransmit()) return; // сервер повторит выдачу позже
  try {
    socket.send(JSON.stringify({ type: "ack", message_id: messageId }));
  } catch {
    // Подтверждение будет отправлено при повторной выдаче
  }
}

async function decryptEnvelope(chat, event) {
  const attempt = async () => {
    const sender = chat.members.get(event.sender_id);
    if (!sender) throw new Error("Неизвестный отправитель");
    const key = await pairKey(sender.publicKey);
    return Crypto.decrypt(
      key,
      event.iv,
      event.ciphertext,
      Crypto.messageContext(event.message_id, event.chat_id, event.sender_id, me().user_id),
    );
  };

  try {
    return await attempt();
  } catch (firstError) {
    // Возможно, ключ отправителя сменился: обновляем состав и пробуем еще раз
    let changed = false;
    try {
      changed = await refreshChat(chat.id);
    } catch {
      changed = false;
    }
    if (!changed) throw firstError;
    return attempt();
  }
}

async function processIncoming(event) {
  if (!chats.has(event.chat_id)) {
    try {
      await loadChats();
    } catch {
      return;
    }
  }
  const chat = chats.get(event.chat_id);
  if (!chat) return;

  const outgoing = event.sender_id === me().user_id;
  if (seenMessages.has(event.message_id)) {
    if (!outgoing && !event.delivered) sendAck(event.message_id); // дубликат: подтверждаем снова
    return;
  }
  seenMessages.add(event.message_id);

  const sender = chat.members.get(event.sender_id);
  const item = {
    id: event.message_id,
    outgoing,
    author: sender ? sender.nickname : "Участник",
    timestamp: event.timestamp,
    delivered: Boolean(event.delivered),
    text: "",
    failed: false,
  };
  try {
    item.text = await decryptEnvelope(chat, event);
  } catch {
    item.failed = true;
    item.text = "Не удалось расшифровать сообщение (ключ изменился или данные повреждены).";
  }
  addMessageItem(chat, item);
  if (!outgoing) sendAck(event.message_id);
}

function enqueueIncoming(event) {
  incomingChain = incomingChain
    .then(() => processIncoming(event))
    .catch((error) => console.error("Ошибка обработки сообщения:", error));
}

function setConnectionStatus(text, connected = false) {
  connectionStatus.textContent = text;
  connectionDot.classList.toggle("online", connected);
}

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
    case "ready":
      connectionReady = true;
      reconnectAttempts = 0;
      setConnectionStatus("Подключено", true);
      resendUnconfirmed();
      loadChats().catch(() => {});
      break;
    case "message":
      if (["chat_id", "message_id", "sender_id", "iv", "ciphertext", "timestamp"]
        .every((field) => typeof event[field] === "string")) {
        recordMetric("recv", event.message_id);
        enqueueIncoming(event);
      }
      break;
    case "stored":
      handleStored(event.message_id);
      break;
    case "ack":
      handleAck(event.message_id, event.user_id);
      break;
    case "chat":
      upsertChat(event.chat);
      renderChatList();
      if (event.chat.chat_id === activeChatId) void renderKeyPanel();
      break;
    case "error": {
      const chat = activeChat();
      if (chat) addSystemItem(chat, "Ошибка сервера: " + event.text);
      break;
    }
    default:
      break;
  }
}

function connect() {
  if (!session) return;
  reconnectAllowed = true;
  const ws = new WebSocket(scheme + "://" + window.location.host + "/ws");
  socket = ws;
  connectionReady = false;

  ws.addEventListener("open", () => {
    if (ws !== socket) return;
    // Токен передается первым сообщением, а не в адресе: адреса попадают в журналы
    const authEvent = { type: "auth", token: session.token };
    if (baselineMode) authEvent.baseline = true;
    ws.send(JSON.stringify(authEvent));
  });

  ws.addEventListener("message", (messageEvent) => {
    if (ws !== socket) return;
    let event;
    try {
      event = JSON.parse(messageEvent.data);
    } catch {
      return;
    }
    if (event && typeof event === "object") handleServerEvent(event);
  });

  ws.addEventListener("close", (closeEvent) => {
    if (ws !== socket) return;
    connectionReady = false;
    if (closeEvent.code === CLOSE_REPLACED) {
      reconnectAllowed = false;
      setConnectionStatus("Открыто в другом окне");
      return;
    }
    if (closeEvent.code === CLOSE_UNAUTHORIZED) {
      logout("Сессия истекла. Войдите снова.");
      return;
    }
    scheduleReconnect();
  });

  ws.addEventListener("error", () => {
    if (ws === socket) setConnectionStatus("Ошибка соединения");
  });
}

let newChatKind = "direct";

function setNewChatKind(kind) {
  newChatKind = kind;
  newChatDialog.querySelectorAll(".auth-tabs button").forEach((button) => {
    button.classList.toggle("active", button.dataset.kind === kind);
  });
  groupTitleField.hidden = kind !== "group";
  membersLabel.textContent = kind === "group" ? "ID участников (через пробел или запятую)" : "ID собеседника";
  setError(newChatError, "");
}

newChatButton.addEventListener("click", () => {
  groupTitleInput.value = "";
  memberIdsInput.value = "";
  setNewChatKind("direct");
  newChatDialog.showModal();
  memberIdsInput.focus();
});

newChatDialog.querySelectorAll(".auth-tabs button").forEach((button) => {
  button.addEventListener("click", () => setNewChatKind(button.dataset.kind));
});
$("#new-chat-cancel").addEventListener("click", () => newChatDialog.close());

newChatForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  setError(newChatError, "");
  const submit = newChatForm.querySelector("button[type='submit']");
  submit.disabled = true;
  try {
    const data = await api("/api/chats", {
      method: "POST",
      body: {
        kind: newChatKind,
        title: newChatKind === "group" ? groupTitleInput.value : null,
        member_ids: parseUserIds(memberIdsInput.value),
      },
    });
    const { chat } = upsertChat(data.chat);
    newChatDialog.close();
    renderChatList();
    openChat(chat.id);
  } catch (error) {
    setError(newChatError, error.message);
  } finally {
    submit.disabled = false;
  }
});

(async function boot() {
  if (!Crypto || !globalThis.crypto?.subtle) {
    document.body.textContent = "Web Crypto недоступен. Откройте приложение на localhost или по HTTPS.";
    return;
  }
  try {
    if (await resumeSession()) return;
  } catch {
    // Переходим к экрану входа
  }
  showAuth();
})();
