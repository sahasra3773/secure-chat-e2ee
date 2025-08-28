// Web Crypto helpers for RSA-OAEP and AES-GCM E2EE
const STORAGE_KEY = "e2ee_rsa_keypair";

export async function generateRSA() {
  const keyPair = await window.crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["encrypt", "decrypt"]
  );
  await saveKeyPair(keyPair);
  return keyPair;
}

export async function saveKeyPair(keyPair) {
  const pkcs8 = await window.crypto.subtle.exportKey("pkcs8", keyPair.privateKey);
  const jwkPub = await window.crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const b64priv = arrayBufferToBase64(pkcs8);
  const data = { privateKeyPkcs8_b64: b64priv, publicKeyJwk: jwkPub };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
  return data;
}

export function getStoredKeypair() {
  const raw = localStorage.getItem(STORAGE_KEY);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export async function importStoredPrivateKey() {
  const stored = getStoredKeypair();
  if (!stored) return null;
  const privBuf = base64ToArrayBuffer(stored.privateKeyPkcs8_b64);
  const priv = await window.crypto.subtle.importKey(
    "pkcs8",
    privBuf,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["decrypt"]
  );
  const pub = await window.crypto.subtle.importKey(
    "jwk",
    stored.publicKeyJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"]
  );
  return { privateKey: priv, publicKey: pub, publicKeyJwk: stored.publicKeyJwk };
}

export async function importPublicKeyJwk(jwk) {
  return await window.crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true,
    ["encrypt"]
  );
}

export async function exportPrivateForDownload() {
  const stored = getStoredKeypair();
  if (!stored) throw new Error("No stored keypair.");
  const blob = new Blob([JSON.stringify(stored, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "private_key_backup.json";
  a.click();
  URL.revokeObjectURL(url);
}

export async function importPrivateFromFile(file) {
  const text = await file.text();
  const obj = JSON.parse(text);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(obj));
  return obj;
}

export async function encryptForRecipient(plaintext, recipientPublicKeyJwk) {
  // 1) generate AES-GCM key
  const aesKey = await window.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const cipherBuf = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    enc.encode(plaintext)
  );
  const iv_b64 = arrayBufferToBase64(iv.buffer);
  const ciphertext_b64 = arrayBufferToBase64(cipherBuf);

  // 2) wrap AES key with recipient RSA-OAEP
  const recipientPub = await importPublicKeyJwk(recipientPublicKeyJwk);
  const rawAesKey = await window.crypto.subtle.exportKey("raw", aesKey);
  const wrapped = await window.crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    recipientPub,
    rawAesKey
  );
  const wrapped_b64 = arrayBufferToBase64(wrapped);
  return { iv_b64, ciphertext_b64, wrapped_key_b64: wrapped_b64 };
}

export async function decryptFromSender(payload, myPrivateKey) {
  const { iv_b64, ciphertext_b64, wrapped_key_b64 } = payload;
  const wrapped = base64ToArrayBuffer(wrapped_key_b64);
  const rawAes = await window.crypto.subtle.decrypt({ name: "RSA-OAEP" }, myPrivateKey, wrapped);
  const aesKey = await window.crypto.subtle.importKey("raw", rawAes, { name: "AES-GCM" }, true, ["decrypt"]);
  const iv = base64ToArrayBuffer(iv_b64);
  const cipherBuf = base64ToArrayBuffer(ciphertext_b64);
  const plainBuf = await window.crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(iv) }, aesKey, cipherBuf);
  return new TextDecoder().decode(plainBuf);
}

// utils
export function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function base64ToArrayBuffer(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}
