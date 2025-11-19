// lib.js
// Helper functions used by password-manager.js

// Use WebCrypto via Node's subtle crypto
const { webcrypto } = require("crypto");
const subtle = webcrypto.subtle;

// Convert a JS string → ArrayBuffer (UTF-8)
function stringToBuffer(str) {
  return new TextEncoder().encode(str);
}

// Convert ArrayBuffer → JS string (UTF-8)
function bufferToString(buf) {
  return new TextDecoder().decode(buf);
}

// Convert ArrayBuffer/Uint8Array → Base64 encoded string
function encodeBuffer(buf) {
  if (buf instanceof ArrayBuffer) {
    buf = new Uint8Array(buf);
  }
  return Buffer.from(buf).toString("base64");
}

// Convert Base64 → Uint8Array buffer
function decodeBuffer(b64) {
  return new Uint8Array(Buffer.from(b64, "base64"));
}

// Generate secure random bytes
function getRandomBytes(n) {
  return webcrypto.getRandomValues(new Uint8Array(n));
}

module.exports = {
  subtle,
  stringToBuffer,
  bufferToString,
  encodeBuffer,
  decodeBuffer,
  getRandomBytes,
};
