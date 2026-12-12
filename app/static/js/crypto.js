(function () {
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const KEY_INFO_LABEL = "secure-messenger/aes-gcm/v1";
  const IV_LENGTH = 12;
  const DB_NAME = "messenger-keys";
  const STORE_NAME = "identities";
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });

  // 64 значка, по 6 бит на значок; из хэша ключа берутся первые 10 (60 бит)
  const EMOJI = [
    "🐶", "🐱", "🐭", "🐹", "🐰", "🦊", "🐻", "🐼", "🐨", "🐯", "🦁", "🐮", "🐷", "🐸", "🐵", "🐔",
    "🐧", "🐦", "🦆", "🦉", "🐺", "🐗", "🐴", "🦄", "🐝", "🐛", "🦋", "🐌", "🐞", "🐢", "🐍", "🐙",
    "🦀", "🐠", "🐬", "🐳", "🦈", "🐘", "🦒", "🐪", "🍎", "🍌", "🍇", "🍓", "🍒", "🍑", "🍍", "🥝",
    "🍅", "🥕", "🌽", "🍄", "🌵", "🌲", "🌻", "🌹", "🔥", "🌙", "🍀", "🎈", "🎁", "🔑", "🔔", "⚽",
  ];
  const EMOJI_COUNT = 10;

  function toBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary);
  }

  function fromBase64(value) {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  }

  function requireWebCrypto() {
    if (!globalThis.crypto?.subtle) {
      throw new Error("Web Crypto недоступен. Откройте приложение на localhost или HTTPS.");
    }
  }

  // Закрытый ключ создается неизвлекаемым: даже код страницы не может его прочитать,
  // а в IndexedDB он сохраняется как объект CryptoKey.
  async function generateIdentity() {
    requireWebCrypto();
    const pair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
    const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
    return { privateKey: pair.privateKey, publicKey: toBase64(spki) };
  }

  function openKeyDatabase() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async function runStoreRequest(mode, action) {
    const database = await openKeyDatabase();
    try {
      return await new Promise((resolve, reject) => {
        const transaction = database.transaction(STORE_NAME, mode);
        const request = action(transaction.objectStore(STORE_NAME));
        transaction.oncomplete = () => resolve(request.result);
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(transaction.error);
      });
    } finally {
      database.close();
    }
  }

  async function saveIdentity(userId, identity) {
    await runStoreRequest("readwrite", (store) => store.put(identity, userId));
  }

  async function loadIdentity(userId) {
    return (await runStoreRequest("readonly", (store) => store.get(userId))) || null;
  }


  // ECDH -> HKDF-SHA-256 -> неизвлекаемый ключ AES-256-GCM для пары (вы, собеседник).
  // Для копии «себе» собеседник - вы сами, ключ выводится так же.
  async function deriveKey(privateKey, ownPublicKey, peerPublicKey) {
    const peerKey = await crypto.subtle.importKey(
      "spki", fromBase64(peerPublicKey), curve, false, [],
    );
    const secretBits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: peerKey }, privateKey, 256,
    );
    const info = encoder.encode(
      KEY_INFO_LABEL + "|" + [ownPublicKey, peerPublicKey].sort().join("|"),
    );
    const hkdfKey = await crypto.subtle.importKey("raw", secretBits, "HKDF", false, ["deriveKey"]);
    const aesKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    new Uint8Array(secretBits).fill(0);
    return aesKey;
  }

  // Контекст попадает в AES-GCM как additionalData: сервер не сможет незаметно
  // перенести шифртекст в другой чат или подменить отправителя и получателя.
  function messageContext(messageId, chatId, senderId, recipientId) {
    return [messageId, chatId, senderId, recipientId].join("|");
  }

  // Для каждого сообщения генерируется новый случайный 96-битный nonce.
  async function encrypt(aesKey, text, context) {
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode(context) },
      aesKey,
      encoder.encode(text),
    );
    return { iv: toBase64(iv), ciphertext: toBase64(encrypted) };
  }

  // Бросает исключение, если сообщение повреждено, подменено или ключ другой.
  async function decrypt(aesKey, iv, ciphertext, context) {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64(iv), additionalData: encoder.encode(context) },
      aesKey,
      fromBase64(ciphertext),
    );
    return decoder.decode(decrypted);
  }

  async function fingerprintHex(publicKey) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", fromBase64(publicKey)));
    return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0").toUpperCase()).join(":");
  }

  // Набор значков из хэша одного или нескольких ключей. Порядок ключей не важен, поэтому
  // для личного чата у обоих собеседников получается одинаковая последовательность.
  async function emojiFingerprint(publicKeys) {
    const data = encoder.encode("emoji-fp/v1|" + [...publicKeys].sort().join("|"));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    let bits = 0n;
    for (let index = 0; index < 8; index += 1) bits = (bits << 8n) | BigInt(digest[index]);

    const result = [];
    for (let index = 0; index < EMOJI_COUNT; index += 1) {
      result.push(EMOJI[Number((bits >> BigInt(58 - 6 * index)) & 63n)]);
    }
    return result;
  }

  async function selfTest() {
    requireWebCrypto();

    const alice = await generateIdentity();
    const bob = await generateIdentity();
    const aliceKey = await deriveKey(alice.privateKey, alice.publicKey, bob.publicKey);
    const bobKey = await deriveKey(bob.privateKey, bob.publicKey, alice.publicKey);

    // Проверка шифрования: сообщение расшифровывается, а подмена контекста отклоняется.
    const context = messageContext("test-id", "chat", "alice", "bob");
    const sealed = await encrypt(aliceKey, "проверка шифрования", context);
    const opened = await decrypt(bobKey, sealed.iv, sealed.ciphertext, context);
    const matches = opened === "проверка шифрования";
    if (!matches) throw new Error("Сообщение расшифровано неверно.");

    let tamperRejected = false;
    try {
      await decrypt(bobKey, sealed.iv, sealed.ciphertext, messageContext("test-id", "chat", "eve", "bob"));
    } catch {
      tamperRejected = true;
    }
    if (!tamperRejected) throw new Error("Подмена контекста не была отклонена.");

    const pairA = (await emojiFingerprint([alice.publicKey, bob.publicKey])).join("");
    const pairB = (await emojiFingerprint([bob.publicKey, alice.publicKey])).join("");
    if (pairA !== pairB) throw new Error("Значки для пары ключей не совпали.");

    return {
      matches,
      encryptionWorks: true,
      aliceFingerprint: await fingerprintHex(alice.publicKey),
      bobFingerprint: await fingerprintHex(bob.publicKey),
    };
  }

  window.MessengerCrypto = {
    generateIdentity,
    saveIdentity,
    loadIdentity,
    deriveKey,
    messageContext,
    encrypt,
    decrypt,
    fingerprintHex,
    emojiFingerprint,
    selfTest,
    EMOJI,
  };
})();
