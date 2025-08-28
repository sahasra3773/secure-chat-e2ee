const socket = io();

// State
let myUsername = null;
let myKeyPair = null;

// Helpers
const $ = id => document.getElementById(id);
const toB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64 = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

// --- 1) Generate / Import / Export keys and REGISTER on server ---

$("generateKeys").onclick = async () => {
  myUsername = $("username").value.trim();
  if (!myUsername) return alert("Enter a username first.");

  // Generate RSA-OAEP keypair
  myKeyPair = await crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: "SHA-256" },
    true,
    ["encrypt","decrypt"]
  );
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", myKeyPair.publicKey);

  // Save private key to localStorage (demo)
  const pkExport = await crypto.subtle.exportKey("jwk", myKeyPair.privateKey);
  localStorage.setItem("securechat.username", myUsername);
  localStorage.setItem("securechat.privateKeyJwk", JSON.stringify(pkExport));

  $("keyStatus").textContent = "RSA keypair loaded in localStorage.\nPublic key JWK: " + JSON.stringify(publicKeyJwk);

  // Register on backend (this is the critical step to avoid 'Recipient not found')
  const res = await fetch("/api/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: myUsername, publicKeyJwk })
  });
  const data = await res.json();
  if (data.error) return alert("Register failed: " + data.error);

  socket.emit("join", { username: myUsername });
  alert(`Registered as ${myUsername} and joined your room.`);
};

$("exportPriv").onclick = async () => {
  if (!myKeyPair) {
    const saved = localStorage.getItem("securechat.privateKeyJwk");
    if (!saved) return alert("No private key to export.");
    const blob = new Blob([saved], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "private_key_backup.json";
    a.click();
    return;
  }
  const pk = await crypto.subtle.exportKey("jwk", myKeyPair.privateKey);
  const blob = new Blob([JSON.stringify(pk)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "private_key_backup.json";
  a.click();
};

$("importPriv").onclick = () => $("importFile").click();
$("importFile").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const text = await file.text();
  const jwk = JSON.parse(text);

  myUsername = $("username").value.trim();
  if (!myUsername) return alert("Enter your username before importing.");

  const priv = await crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"]);
  // derive public key from backend (already stored) or ask user to regenerate later
  localStorage.setItem("securechat.username", myUsername);
  localStorage.setItem("securechat.privateKeyJwk", JSON.stringify(jwk));
  $("keyStatus").textContent = "Private key imported from backup.";
  socket.emit("join", { username: myUsername });
};

// Load any saved private key on page load (optional convenience)
window.addEventListener("load", async () => {
  const savedUser = localStorage.getItem("securechat.username");
  const savedPk = localStorage.getItem("securechat.privateKeyJwk");
  if (savedUser && savedPk) {
    $("username").value = savedUser;
    const jwk = JSON.parse(savedPk);
    myUsername = savedUser;
    const priv = await crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"]);
    myKeyPair = { privateKey: priv }; // we only need private key to decrypt
    $("keyStatus").textContent = "Private key loaded from localStorage for " + savedUser;
    socket.emit("join", { username: myUsername });
  }
});

// --- 2) Load history ---
$("loadHistory").onclick = async () => {
  const recipient = $("recipient").value.trim();
  if (!myUsername || !recipient) return alert("Enter your username and recipient.");
  const res = await fetch(`/api/history?me=${encodeURIComponent(myUsername)}&with=${encodeURIComponent(recipient)}`);
  const items = await res.json();
  $("chatLog").textContent = "";
  for (const msg of items) await showDecrypted(msg);
};

// --- 3) Send encrypted message ---
$("sendBtn").onclick = async () => {
  const recipient = $("recipient").value.trim();
  const text = $("messageBox").value;
  if (!myUsername) return alert("Register / Load keys first.");
  if (!recipient || !text) return alert("Enter recipient and message.");

  // fetch recipient public key JWK
  const res = await fetch("/api/pubkey/" + encodeURIComponent(recipient));
  const data = await res.json();
  if (data.error) return alert(data.error);

  const recPub = await crypto.subtle.importKey(
    "jwk", data.publicKeyJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    true, ["encrypt"]
  );

  // AES-GCM encrypt
  const aesKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, new TextEncoder().encode(text));

  // Wrap AES key with recipient RSA
  const wrapped = await crypto.subtle.wrapKey("raw", aesKey, recPub, { name: "RSA-OAEP" });

  const payload = {
    sender: myUsername,
    recipient,
    ciphertext_b64: toB64(ciphertext),
    iv_b64: toB64(iv),
    wrapped_key_b64: toB64(wrapped),
    timestamp: new Date().toISOString(),
  };
  socket.emit("send_encrypted", payload);
  $("messageBox").value = "";
};

// --- 4) Receive + decrypt ---
socket.on("receive_encrypted", async (msg) => { await showDecrypted(msg); });

async function showDecrypted(msg) {
  try {
    // ensure we have a private key
    if (!myKeyPair || !myKeyPair.privateKey) {
      const savedPk = localStorage.getItem("securechat.privateKeyJwk");
      if (!savedPk) return;
      const jwk = JSON.parse(savedPk);
      myKeyPair = {
        privateKey: await crypto.subtle.importKey("jwk", jwk, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["decrypt"])
      };
    }

    const wrapped = fromB64(msg.wrapped_key_b64);
    const aesKey = await crypto.subtle.unwrapKey(
      "raw", wrapped, myKeyPair.privateKey, { name: "RSA-OAEP" },
      { name: "AES-GCM", length: 256 }, true, ["decrypt"]
    );
    const iv = fromB64(msg.iv_b64);
    const ct = fromB64(msg.ciphertext_b64);
    const ptBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
    const plaintext = new TextDecoder().decode(ptBuf);

    $("chatLog").textContent += `${msg.sender}: ${plaintext}\n`;
  } catch (e) {
    console.error("Decrypt failed", e);
  }
}
