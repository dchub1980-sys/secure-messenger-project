(function () {
  const curve = { name: "ECDH", namedCurve: "P-256" };
  const KEY_INFO_LABEL = "secure-messenger/aes-gcm/v1";
  const IV_LENGTH = 12;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });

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

  async function fingerprint(spki) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki));
    return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0").toUpperCase()).join(":");
  }

  // Контекст попадает в AES-GCM как additionalData: сервер не сможет незаметно
  // подменить отправителя, получателя или message_id у чужого шифртекста.
  function messageContext(messageId, senderId, recipientId) {
    return [messageId, senderId, recipientId].join("|");
  }

  async function createSession() {
    if (!globalThis.crypto?.subtle) {
      throw new Error("Web Crypto недоступен. Откройте приложение на localhost или HTTPS.");
    }

    const keyPair = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
    const publicSpki = await crypto.subtle.exportKey("spki", keyPair.publicKey);
    const publicKey = toBase64(publicSpki);
    let aesKey = null;

    return {
      publicKey,
      fingerprint: await fingerprint(publicSpki),

      // ECDH -> HKDF-SHA-256 -> неизвлекаемый ключ AES-256-GCM.
      async deriveFromPeer(encodedPublicKey) {
        const publicBytes = fromBase64(encodedPublicKey);
        const peerPublicKey = await crypto.subtle.importKey("spki", publicBytes, curve, false, []);
        const secretBits = await crypto.subtle.deriveBits(
          { name: "ECDH", public: peerPublicKey },
          keyPair.privateKey,
          256,
        );
        const info = encoder.encode(
          KEY_INFO_LABEL + "|" + [publicKey, encodedPublicKey].sort().join("|"),
        );
        const hkdfKey = await crypto.subtle.importKey("raw", secretBits, "HKDF", false, ["deriveKey"]);
        aesKey = await crypto.subtle.deriveKey(
          { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info },
          hkdfKey,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"],
        );
        new Uint8Array(secretBits).fill(0);
        return fingerprint(publicBytes);
      },

      hasKey() {
        return aesKey !== null;
      },

      // Для каждого сообщения генерируется новый случайный 96-битный nonce.
      async encrypt(text, context) {
        if (!aesKey) throw new Error("Ключ шифрования еще не согласован.");
        const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
        const encrypted = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: encoder.encode(context) },
          aesKey,
          encoder.encode(text),
        );
        return { iv: toBase64(iv), ciphertext: toBase64(encrypted) };
      },

      // Бросает исключение, если сообщение повреждено, подменено или ключ другой.
      async decrypt(iv, ciphertext, context) {
        if (!aesKey) throw new Error("Ключ шифрования еще не согласован.");
        const decrypted = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: fromBase64(iv), additionalData: encoder.encode(context) },
          aesKey,
          fromBase64(ciphertext),
        );
        return decoder.decode(decrypted);
      },

      clearSharedSecret() {
        aesKey = null;
      },
    };
  }

  async function selfTest() {
    if (!globalThis.crypto?.subtle) {
      throw new Error("Web Crypto недоступен. Откройте эту страницу через localhost или HTTPS.");
    }

    const alice = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
    const bob = await crypto.subtle.generateKey(curve, false, ["deriveBits"]);
    const aliceSpki = await crypto.subtle.exportKey("spki", alice.publicKey);
    const bobSpki = await crypto.subtle.exportKey("spki", bob.publicKey);
    const aliceImportedBob = await crypto.subtle.importKey("spki", bobSpki, curve, false, []);
    const bobImportedAlice = await crypto.subtle.importKey("spki", aliceSpki, curve, false, []);
    const aliceSecret = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "ECDH", public: aliceImportedBob }, alice.privateKey, 256,
    ));
    const bobSecret = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "ECDH", public: bobImportedAlice }, bob.privateKey, 256,
    ));

    const matches = aliceSecret.length === 32
      && bobSecret.length === 32
      && aliceSecret.every((byte, index) => byte === bobSecret[index]);
    aliceSecret.fill(0);
    bobSecret.fill(0);
    if (!matches) throw new Error("Обе стороны получили разные секреты.");

    // Проверка шифрования: сообщение расшифровывается, а подмена контекста отклоняется.
    const first = await createSession();
    const second = await createSession();
    await first.deriveFromPeer(second.publicKey);
    await second.deriveFromPeer(first.publicKey);
    const context = messageContext("test-id", "alice", "bob");
    const sealed = await first.encrypt("проверка шифрования", context);
    const opened = await second.decrypt(sealed.iv, sealed.ciphertext, context);
    if (opened !== "проверка шифрования") throw new Error("Сообщение расшифровано неверно.");
    let tamperRejected = false;
    try {
      await second.decrypt(sealed.iv, sealed.ciphertext, messageContext("test-id", "alice", "eve"));
    } catch {
      tamperRejected = true;
    }
    if (!tamperRejected) throw new Error("Подмена контекста не была отклонена.");

    return {
      matches,
      encryptionWorks: true,
      aliceFingerprint: await fingerprint(aliceSpki),
      bobFingerprint: await fingerprint(bobSpki),
    };
  }

  window.MessengerCrypto = { createSession, selfTest, messageContext };
})();
