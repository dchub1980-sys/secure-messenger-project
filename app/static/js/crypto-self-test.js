"use strict";

const Crypto = window.MessengerCrypto;
const resultsBody = document.querySelector("#results");
const summary = document.querySelector("#summary");
const substitutionWarning = document.querySelector("#substitution-warning");
const FIXED_SPKI_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";
const FIXED_SPKI_SHA256 = "5C:D2:52:FB:0C:E8:93:24:36:FA:F8:CC:D1:04:09:81:B8:9E:E4:AD:6B:9F:E9:E2:A2:B7:E7:1A:AC:B2:7C:D3";
document.querySelector("#reference-spki").textContent = FIXED_SPKI_B64;

const checks = [
  ["C1", "SHA-256, эталонный вектор abc", "crypto.subtle.digest"],
  ["C2", "Отпечаток SPKI и независимый SHA-256", "Браузер против hashlib.sha256"],
  ["C3", "AES-256-GCM, NIST CAVP", "Эталонные шифрование и расшифрование"],
  ["C4", "ECDH P-256, RFC 5903 §8.1", "Импорт фиксированных JWK"],
  ["C5", "HKDF-SHA-256, RFC 5869 Test Case 1", "crypto.subtle.deriveBits"],
  ["C6", "Согласование ключей Alice, Bob и Eve", "100 случайных наборов ключей"],
  ["C7", "Целостность шифртекста и AAD", "1000 попыток подмены"],
  ["C8", "Уникальность nonce", "10 000 шифрований на одном ключе"],
  ["C9", "Подмена ключа Bob ключом Eve", "Сравнение отпечатков"],
  ["C10", "Открытый ключ не на P-256", "Импорт некорректного JWK"],
];

for (const [id, title, method] of checks) {
  const row = document.createElement("tr");
  row.dataset.testId = id;
  row.innerHTML = "<td></td><td></td><td></td><td></td><td class=\"status pending\">Ожидание</td>";
  row.children[0].textContent = id;
  row.children[1].textContent = title;
  row.children[2].textContent = method;
  row.children[3].className = "detail";
  resultsBody.append(row);
}

function bytesFromHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(hex)) throw new Error("Некорректная hex-строка.");
  return Uint8Array.from(hex.match(/.{2}/g) || [], (pair) => Number.parseInt(pair, 16));
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  const binary = atob(value);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function base64UrlFromHex(hex) {
  return bytesToBase64(bytesFromHex(hex)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function flipBit(bytes, index) {
  const changed = new Uint8Array(bytes);
  changed[index] ^= 1;
  return changed;
}

function assertEqual(actual, expected, message) {
  if (actual !== expected) throw new Error(message + " Получено: " + actual);
}

async function runCheck(id, test) {
  const row = resultsBody.querySelector('[data-test-id="' + id + '"]');
  const statusCell = row.querySelector(".status");
  const detailCell = row.querySelector(".detail");
  statusCell.textContent = "Выполняется…";
  summary.textContent = "Проверка " + id + "…";
  try {
    detailCell.textContent = await test();
    statusCell.textContent = "ПРОЙДЕНА";
    statusCell.className = "status pass";
    row.dataset.result = "pass";
  } catch (error) {
    detailCell.textContent = error && error.message ? error.message : String(error);
    statusCell.textContent = "ОШИБКА";
    statusCell.className = "status fail";
    row.dataset.result = "fail";
  }
  const passed = resultsBody.querySelectorAll('[data-result="pass"]').length;
  const failed = resultsBody.querySelectorAll('[data-result="fail"]').length;
  summary.textContent = "Готово: " + passed + " из 10 пройдено" + (failed ? ", ошибок: " + failed : "") + ".";
}

async function c1() {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("abc")));
  const actual = bytesToHex(digest);
  const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  assertEqual(actual, expected, "SHA-256 не совпал с FIPS 180-4.");
  return "SHA-256(abc) = " + actual.toUpperCase();
}

async function c2() {
  const actual = await Crypto.fingerprintHex(FIXED_SPKI_B64);
  assertEqual(actual, FIXED_SPKI_SHA256, "Отпечаток браузера не совпал с результатом hashlib.sha256.");
  return "Совпадение: " + actual + " (эталон посчитан Python hashlib.sha256).";
}

async function c3() {
  // Эталонные векторы NIST CAVP GCM; Web Crypto возвращает ciphertext || tag.
  const vectors = [
    {
      key: "eebc1f57487f51921c0465665f8ae6d1658bb26de6f8a069a3520293a572078f",
      iv: "99aa3e68ed8173a0eed06684",
      plaintext: "f56e87055bc32d0eeb31b2eacc2bf2a5",
      aad: "4d23c3cec334b49bdb370c437fec78de",
      ciphertext: "f7264413a84c0e7cd536867eb9f21736",
      tag: "67ba0510262ae487d737ee6298f77e0c",
    },
    {
      key: "4c8ebfe1444ec1b2d503c6986659af2c94fafe945f72c1e8486a5acfedb8a0f8",
      iv: "473360e0ad24889959858995",
      plaintext: "7789b41cb3ee548814ca0b388c10b343",
      aad: "",
      ciphertext: "d2c78110ac7e8f107c0df0570bd7c90c",
      tag: "c26a379b6d98ef2852ead8ce83a833a7",
    },
    {
      key: "f5a2b27c74355872eb3ef6c5feafaa740e6ae990d9d48c3bd9bb8235e589f010",
      iv: "58d2240f580a31c1d24948e9",
      plaintext: "",
      aad: "",
      ciphertext: "",
      tag: "15e051a5e4a5f5da6cea92e2ebee5bac",
    },
  ];

  let passed = 0;
  for (const vector of vectors) {
    const key = await crypto.subtle.importKey("raw", bytesFromHex(vector.key), "AES-GCM", false, ["encrypt", "decrypt"]);
    const iv = bytesFromHex(vector.iv);
    const plaintext = bytesFromHex(vector.plaintext);
    const aad = bytesFromHex(vector.aad);
    const actual = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, key, plaintext));
    const expected = bytesFromHex(vector.ciphertext + vector.tag);
    assertEqual(bytesToHex(actual), bytesToHex(expected), "AES-256-GCM: неверный шифртекст или тег.");
    const opened = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, key, actual));
    assertEqual(bytesToHex(opened), vector.plaintext, "AES-256-GCM: расшифрованный текст не совпал.");
    passed += 1;
  }
  return passed + " из " + vectors.length + " эталонных векторов совпали.";
}

async function c4() {
  const algorithm = { name: "ECDH", namedCurve: "P-256" };
  const alice = {
    kty: "EC", crv: "P-256",
    x: base64UrlFromHex("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180"),
    y: base64UrlFromHex("5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3"),
    d: base64UrlFromHex("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433"),
    ext: true, key_ops: ["deriveBits"],
  };
  const bob = {
    kty: "EC", crv: "P-256",
    x: base64UrlFromHex("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"),
    y: base64UrlFromHex("56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"),
    d: base64UrlFromHex("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53"),
    ext: true, key_ops: ["deriveBits"],
  };
  const alicePrivate = await crypto.subtle.importKey("jwk", alice, algorithm, false, ["deriveBits"]);
  const bobPrivate = await crypto.subtle.importKey("jwk", bob, algorithm, false, ["deriveBits"]);
  const alicePublic = await crypto.subtle.importKey("jwk", { kty: alice.kty, crv: alice.crv, x: alice.x, y: alice.y, ext: true, key_ops: [] }, algorithm, false, []);
  const bobPublic = await crypto.subtle.importKey("jwk", { kty: bob.kty, crv: bob.crv, x: bob.x, y: bob.y, ext: true, key_ops: [] }, algorithm, false, []);
  const aliceSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: bobPublic }, alicePrivate, 256));
  const bobSecret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: alicePublic }, bobPrivate, 256));
  const expected = "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE";
  assertEqual(bytesToHex(aliceSecret).toUpperCase(), expected, "Общий секрет RFC 5903 §8.1 не совпал.");
  assertEqual(bytesToHex(bobSecret).toUpperCase(), expected, "Общий секрет Bob не совпал.");
  return "Alice = Bob = " + expected;
}

async function c5() {
  const ikm = new Uint8Array(22).fill(0x0b);
  const salt = bytesFromHex("000102030405060708090a0b0c");
  const info = bytesFromHex("f0f1f2f3f4f5f6f7f8f9");
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const output = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, 42 * 8));
  const expected = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
  assertEqual(bytesToHex(output), expected, "HKDF RFC 5869 Test Case 1 не совпал.");
  return "OKM совпал с RFC 5869 A.1: " + bytesToHex(output);
}

async function c6() {
  for (let index = 0; index < 100; index += 1) {
    const alice = await Crypto.generateIdentity();
    const bob = await Crypto.generateIdentity();
    const eve = await Crypto.generateIdentity();
    const aliceKey = await Crypto.deriveKey(alice.privateKey, alice.publicKey, bob.publicKey);
    const bobKey = await Crypto.deriveKey(bob.privateKey, bob.publicKey, alice.publicKey);
    const eveKey = await Crypto.deriveKey(eve.privateKey, eve.publicKey, bob.publicKey);
    const context = Crypto.messageContext("msg-" + index, "chat-1", "alice", "bob");
    const sealed = await Crypto.encrypt(aliceKey, "сообщение " + index, context);
    const opened = await Crypto.decrypt(bobKey, sealed.iv, sealed.ciphertext, context);
    assertEqual(opened, "сообщение " + index, "Bob не расшифровал сообщение " + index + ".");
    let eveRejected = false;
    try {
      await Crypto.decrypt(eveKey, sealed.iv, sealed.ciphertext, context);
    } catch {
      eveRejected = true;
    }
    if (!eveRejected) throw new Error("Eve расшифровала сообщение в паре " + index + ".");
    if (index === 0) {
      const first = (await Crypto.emojiFingerprint([alice.publicKey, bob.publicKey])).join("");
      const second = (await Crypto.emojiFingerprint([bob.publicKey, alice.publicKey])).join("");
      if (first !== second) throw new Error("Отпечаток пары Alice/Bob не совпал.");
    }
  }
  return "Alice/Bob: 100 из 100; Eve отклонена 100 из 100; отпечаток пары совпал.";
}

async function c7() {
  const alice = await Crypto.generateIdentity();
  const bob = await Crypto.generateIdentity();
  const eve = await Crypto.generateIdentity();
  const aliceKey = await Crypto.deriveKey(alice.privateKey, alice.publicKey, bob.publicKey);
  const bobKey = await Crypto.deriveKey(bob.privateKey, bob.publicKey, alice.publicKey);
  const eveKey = await Crypto.deriveKey(eve.privateKey, eve.publicKey, bob.publicKey);
  const messageId = "message-7";
  const chatId = "chat-7";
  const senderId = "alice";
  const recipientId = "bob";
  const context = Crypto.messageContext(messageId, chatId, senderId, recipientId);
  const sealed = await Crypto.encrypt(aliceKey, "проверка целостности", context);
  const sealedBytes = base64ToBytes(sealed.ciphertext);
  const ivBytes = base64ToBytes(sealed.iv);
  const variants = [
    { key: bobKey, iv: sealed.iv, ciphertext: bytesToBase64(flipBit(sealedBytes, 0)), context },
    { key: bobKey, iv: bytesToBase64(flipBit(ivBytes, 0)), ciphertext: sealed.ciphertext, context },
    { key: bobKey, iv: sealed.iv, ciphertext: bytesToBase64(flipBit(sealedBytes, sealedBytes.length - 1)), context },
    { key: bobKey, iv: sealed.iv, ciphertext: sealed.ciphertext, context: Crypto.messageContext("message-7-changed", chatId, senderId, recipientId) },
    { key: bobKey, iv: sealed.iv, ciphertext: sealed.ciphertext, context: Crypto.messageContext(messageId, "chat-7-changed", senderId, recipientId) },
    { key: bobKey, iv: sealed.iv, ciphertext: sealed.ciphertext, context: Crypto.messageContext(messageId, chatId, "eve", recipientId) },
    { key: bobKey, iv: sealed.iv, ciphertext: sealed.ciphertext, context: Crypto.messageContext(messageId, chatId, senderId, "eve") },
    { key: eveKey, iv: sealed.iv, ciphertext: sealed.ciphertext, context },
  ];

  let rejected = 0;
  for (let index = 0; index < 1000; index += 1) {
    const variant = variants[index % variants.length];
    let wasRejected = false;
    try {
      await Crypto.decrypt(variant.key, variant.iv, variant.ciphertext, variant.context);
    } catch {
      wasRejected = true;
    }
    if (!wasRejected) throw new Error("Подмена принята на попытке " + (index + 1) + ".");
    rejected += 1;
  }
  return rejected + " из 1000 отклонено: шифртекст, IV, тег, 4 поля AAD и чужой ключ.";
}

async function c8() {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt", "decrypt"]);
  rawKey.fill(0);
  const nonces = new Set();
  for (let index = 0; index < 10000; index += 1) {
    const sealed = await Crypto.encrypt(key, "nonce " + index, "nonce-test");
    if (nonces.has(sealed.iv)) throw new Error("Повтор nonce на шифровании " + (index + 1) + ".");
    nonces.add(sealed.iv);
  }
  return "10 000 шифрований; повторов: 0.";
}

async function c9() {
  const bob = await Crypto.generateIdentity();
  const eve = await Crypto.generateIdentity();
  const expectedFingerprint = await Crypto.fingerprintHex(bob.publicKey);
  const observedFingerprint = await Crypto.fingerprintHex(eve.publicKey);
  if (expectedFingerprint === observedFingerprint) throw new Error("Подмену ключа не удалось отличить по отпечатку.");
  substitutionWarning.hidden = false;
  substitutionWarning.textContent = "ТЕСТОВОЕ ПРЕДУПРЕЖДЕНИЕ: вместо ключа Bob подставлен ключ Eve. Отпечатки различаются. Bob: " + expectedFingerprint + " | подменённый ключ: " + observedFingerprint;
  return "Подмена обнаружена: отпечатки различаются (" + expectedFingerprint + " ≠ " + observedFingerprint + ").";
}

async function c10() {
  const invalidPublicJwk = {
    kty: "EC",
    crv: "P-256",
    x: base64UrlFromHex("00".repeat(32)),
    y: base64UrlFromHex("00".repeat(32)),
    ext: true,
    key_ops: [],
  };
  let rejected = false;
  try {
    await crypto.subtle.importKey("jwk", invalidPublicJwk, { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    rejected = true;
  }
  if (!rejected) throw new Error("Браузер импортировал точку, не лежащую на P-256.");
  return "Некорректная точка (0, 0) отклонена при импорте.";
}

(async function runAll() {
  const tests = [c1, c2, c3, c4, c5, c6, c7, c8, c9, c10];
  for (let index = 0; index < tests.length; index += 1) {
    await runCheck("C" + (index + 1), tests[index]);
  }
  const passed = resultsBody.querySelectorAll('[data-result="pass"]').length;
  const failed = resultsBody.querySelectorAll('[data-result="fail"]').length;
  summary.textContent = "Итог: " + passed + " из 10 пройдено" + (failed ? ", ошибок: " + failed : "") + ".";
})();