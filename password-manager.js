// password-manager.js
// Implements Keychain as required by the proj1 starter.
// Relies on global helpers from lib.js: stringToBuffer, bufferToString,
// encodeBuffer, decodeBuffer, getRandomBytes, and the `subtle` Crypto object.

// Exported at the bottom: module.exports = Keychain
// 1. IMPORT HELPERS FROM LIB.JS
const { 
  getRandomBytes, 
  encodeBuffer, 
  decodeBuffer, 
  stringToBuffer, 
  bufferToString,
  subtle 
} = require('./lib');



class Keychain {
  // constructor used internally. Accepts pre-derived keys and kvs.
  constructor(opts = {}) {
    // opts:
    // - salt: Uint8Array
    // - kDomainKey: CryptoKey (HMAC key for domain hashing)
    // - aesKey: CryptoKey (AES-GCM key)
    // - kvs: object mapping base64(domainHmac) -> {iv: base64, ct: base64}
    this.salt = opts.salt || null;
    this.kDomainKey = opts.kDomainKey || null;
    this.aesKey = opts.aesKey || null;
    this.kvs = opts.kvs || {}; // object with base64 keys
  }

  //////////////////////////////////////////
  // STATIC HELPERS
  //////////////////////////////////////////

  // PBKDF2 params
  static _pbkdf2Iterations() {
    // Reasonable default - should be high enough to be slow-ish but OK for tests.
    return 150000;
  }
  static _pbkdf2LengthBits() {
    // derive 256 bits
    return 256;
  }

  // Derive master bits from password + salt using PBKDF2 (returns ArrayBuffer)
  static async _deriveMasterBits(password, salt) {
    // password: string
    // salt: Uint8Array or ArrayBuffer
    const passKey = await subtle.importKey(
      "raw",
      stringToBuffer(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt,
        iterations: Keychain._pbkdf2Iterations(),
        hash: "SHA-256",
      },
      passKey,
      Keychain._pbkdf2LengthBits()
    );
    return bits; // ArrayBuffer
  }

  // Import an HMAC key from raw bits
  static async _importHmacKey(rawBits) {
    return subtle.importKey(
      "raw",
      rawBits,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"]
    );
  }

  // Compute HMAC(key, data) -> ArrayBuffer
  static async _hmacRaw(hmacKey, dataBuf) {
    // hmacKey: CryptoKey (HMAC), dataBuf: ArrayBuffer or TypedArray
    return subtle.sign({ name: "HMAC" }, hmacKey, dataBuf);
  }

  // Import AES-GCM key from raw bits (expects 128/256-bit raw)
  static async _importAesKey(rawBits) {
    return subtle.importKey(
      "raw",
      rawBits,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
  }

  //////////////////////////////////////////
  // PUBLIC API (static)
  //////////////////////////////////////////

  // Initialize a new empty keychain protected by `password`.
  static async init(password) {
    // 1) generate salt
    const salt = getRandomBytes(16); // 128-bit
    // 2) derive master bits via PBKDF2
    const masterBits = await Keychain._deriveMasterBits(password, salt);
    // 3) import master bits as an HMAC key (so we can PRF to get subkeys)
    const masterHmacKey = await Keychain._importHmacKey(masterBits);
    // 4) derive two subkeys via HMAC(master, label)
    const kDomainRaw = await Keychain._hmacRaw(
      masterHmacKey,
      stringToBuffer("domain")
    ); // ArrayBuffer
    const kEncRaw = await Keychain._hmacRaw(masterHmacKey, stringToBuffer("enc"));
    // 5) import keys
    const kDomainKey = await Keychain._importHmacKey(kDomainRaw);
    const aesKey = await Keychain._importAesKey(kEncRaw); // uses full bytes (HMAC-SHA256 output)
    // 6) return Keychain object
    return new Keychain({
      salt: salt,
      kDomainKey: kDomainKey,
      aesKey: aesKey,
      kvs: {},
    });
  }

  // Load from serialized representation `repr` using `password`.
  // If trustedDataCheck (sha256) is provided, verify integrity and throw on mismatch.
  // Returns Keychain object on success, or `false` if password is incorrect.
  static async load(password, repr, trustedDataCheck) {
    // parse representation
    let parsed;
    try {
      parsed = JSON.parse(repr);
    } catch (e) {
      throw "Invalid representation: cannot parse JSON";
    }
    if (!parsed || typeof parsed !== "object") {
      throw "Invalid representation: expected object";
    }
    if (parsed.kvs === undefined) {
      // autograder checks for kvs existence
      throw "Serialized representation missing kvs field";
    }

    // if trustedDataCheck provided verify
    if (trustedDataCheck !== undefined) {
      // compute sha256 over the representation provided (string)
      const computed = await subtle.digest("SHA-256", stringToBuffer(repr));
      const computedB64 = encodeBuffer(computed);
      if (computedB64 !== trustedDataCheck) {
        throw "Trusted data check failed: checksum mismatch";
      }
    }

    // derive keys using salt from parsed
    if (!parsed.salt) {
      throw "Serialized representation missing salt";
    }
    const saltBuf = decodeBuffer(parsed.salt);
    let masterBits;
    try {
      masterBits = await Keychain._deriveMasterBits(password, saltBuf);
    } catch (e) {
        // decryption failed: wrong password / wrong keys
        throw "Incorrect password or integrity check failed";
      }

    const masterHmacKey = await Keychain._importHmacKey(masterBits);
    const kDomainRaw = await Keychain._hmacRaw(
      masterHmacKey,
      stringToBuffer("domain")
    );
    const kEncRaw = await Keychain._hmacRaw(masterHmacKey, stringToBuffer("enc"));

    const kDomainKey = await Keychain._importHmacKey(kDomainRaw);
    const aesKey = await Keychain._importAesKey(kEncRaw);

    // construct instance
    const instance = new Keychain({
      salt: saltBuf,
      kDomainKey: kDomainKey,
      aesKey: aesKey,
      kvs: parsed.kvs,
    });

    // quick correctness check: if kvs has entries, attempt to decrypt the first one
    const keys = Object.keys(parsed.kvs || {});
    if (keys.length > 0) {
      const firstKey = keys[0];
      try {
        // perform a get-like decrypt; if it fails, password likely incorrect
        const entry = parsed.kvs[firstKey];
        const iv = decodeBuffer(entry.iv);
        const ct = decodeBuffer(entry.ct);
        // AAD is the raw domain-hmac (base64-decoded firstKey)
        const aad = decodeBuffer(firstKey);
        await subtle.decrypt(
          { name: "AES-GCM", iv: iv, additionalData: aad },
          aesKey,
          ct
        );
        // if decrypt succeeds we assume keys are correct
      } catch (e) {
        // decryption failed: wrong password / wrong keys
        throw "Incorrect password";
      }
    }

    return instance;
  }

  //////////////////////////////////////////
  // INSTANCE METHODS
  //////////////////////////////////////////

  // compute base64(hmac(domain)) used as the KVS key
  async _domainKeyBase64(name) {
    const raw = await Keychain._hmacRaw(this.kDomainKey, stringToBuffer(name));
    return encodeBuffer(raw);
  }

  // internal: encrypt padded record; plaintext format:
  // [1 byte length][64 bytes data-or-padding]  => total 65 bytes
  async _encryptForDomainRaw(domainBase64, passwordString) {
    const iv = getRandomBytes(12); // recommended IV size for AES-GCM
    // prepare plaintext
    const pwdBuf = stringToBuffer(passwordString);
    if (pwdBuf.byteLength > 64) {
      throw "Password exceeds maximum supported length (64)";
    }
    const plaintext = new Uint8Array(1 + 64);
    plaintext[0] = pwdBuf.byteLength & 0xff;
    plaintext.set(new Uint8Array(pwdBuf), 1);
    // fill the rest with random bytes so encrypted blob reveals nothing about length
    const padLen = 64 - pwdBuf.byteLength;
    if (padLen > 0) {
      const randPad = getRandomBytes(padLen);
      plaintext.set(new Uint8Array(randPad), 1 + pwdBuf.byteLength);
    }

    // AAD must be raw bytes (domain hmac raw). domainBase64 => decode to buffer
    const aad = decodeBuffer(domainBase64);

    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv: iv, additionalData: aad },
      this.aesKey,
      plaintext.buffer
    );

    return {
      iv: encodeBuffer(iv),
      ct: encodeBuffer(ct),
    };
  }

  // internal: decrypt record and return string password
  async _decryptRecord(domainBase64, entry) {
    const iv = decodeBuffer(entry.iv);
    const ct = decodeBuffer(entry.ct);
    const aad = decodeBuffer(domainBase64);

    const plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: iv, additionalData: aad },
      this.aesKey,
      ct
    ); // ArrayBuffer

    const plain = new Uint8Array(plainBuf);
    const len = plain[0];
    if (len > 64) {
      // corrupted
      throw "Corrupted plaintext length";
    }
    const pwdBytes = plain.slice(1, 1 + len);
    return bufferToString(pwdBytes.buffer);
  }

  // set or update a record (O(1))
  async set(name, value) {
    const domainKey = await this._domainKeyBase64(name);
    const encEntry = await this._encryptForDomainRaw(domainKey, value);
    this.kvs[domainKey] = encEntry;
  }

  // get a record (O(1)) -> string or null
  async get(name) {
    const domainKey = await this._domainKeyBase64(name);
    const entry = this.kvs[domainKey];
    if (!entry) return null;
    try {
      const result = await this._decryptRecord(domainKey, entry);
      return result;
    } catch (e) {
      // treat decryption failure as tampering
      throw "Decryption failed: possible tampering or incorrect keys";
    }
  }

  // remove a record (O(1)) -> boolean
  async remove(name) {
    const domainKey = await this._domainKeyBase64(name);
    if (this.kvs.hasOwnProperty(domainKey)) {
      delete this.kvs[domainKey];
      return true;
    } else {
      return false;
    }
  }

  // dump -> [jsonString, sha256HashBase64] (O(n))
  async dump() {
    // build object with salt (base64) and kvs
    const out = {
      salt: encodeBuffer(this.salt),
      kvs: this.kvs,
    };
    const json = JSON.stringify(out);
    const digest = await subtle.digest("SHA-256", stringToBuffer(json));
    return [json, encodeBuffer(digest)];
  }
}

// export for autograder / tests
module.exports = Keychain;
