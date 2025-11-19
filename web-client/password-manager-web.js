// Browser-compatible implementation of the Password Manager Library
// This mirrors the functionality of your Node.js implementation but uses window.crypto

const subtle = window.crypto.subtle;

// --- Helpers (from lib.js adapted for browser) ---

function stringToBuffer(str) {
    return new TextEncoder().encode(str);
}

function bufferToString(buf) {
    return new TextDecoder().decode(buf);
}

function encodeBuffer(buf) {
    // Browser-native base64 encoding
    let binary = '';
    const bytes = new Uint8Array(buf);
    const len = bytes.byteLength;
    for (let i = 0; i < len; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
}

function decodeBuffer(base64) {
    // Browser-native base64 decoding
    const binary_string = window.atob(base64);
    const len = binary_string.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = binary_string.charCodeAt(i);
    }
    return bytes;
}

function getRandomBytes(n) {
    return window.crypto.getRandomValues(new Uint8Array(n));
}

// --- Keychain Class (Adapted from your password-manager.js) ---

class Keychain {
    constructor(opts = {}) {
        this.salt = opts.salt || null;
        this.kDomainKey = opts.kDomainKey || null;
        this.aesKey = opts.aesKey || null;
        this.kvs = opts.kvs || {}; 
    }

    static _pbkdf2Iterations() { return 150000; }
    static _pbkdf2LengthBits() { return 256; }

    static async _deriveMasterBits(password, salt) {
        const passKey = await subtle.importKey(
            "raw", stringToBuffer(password), "PBKDF2", false, ["deriveBits"]
        );
        return await subtle.deriveBits(
            { name: "PBKDF2", salt: salt, iterations: Keychain._pbkdf2Iterations(), hash: "SHA-256" },
            passKey, Keychain._pbkdf2LengthBits()
        );
    }

    static async _importHmacKey(rawBits) {
        return subtle.importKey("raw", rawBits, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
    }

    static async _hmacRaw(hmacKey, dataBuf) {
        return subtle.sign({ name: "HMAC" }, hmacKey, dataBuf);
    }

    static async _importAesKey(rawBits) {
        return subtle.importKey("raw", rawBits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    }

    static async init(password) {
        const salt = getRandomBytes(16);
        const masterBits = await Keychain._deriveMasterBits(password, salt);
        const masterHmacKey = await Keychain._importHmacKey(masterBits);
        const kDomainRaw = await Keychain._hmacRaw(masterHmacKey, stringToBuffer("domain"));
        const kEncRaw = await Keychain._hmacRaw(masterHmacKey, stringToBuffer("enc"));
        
        const kDomainKey = await Keychain._importHmacKey(kDomainRaw);
        const aesKey = await Keychain._importAesKey(kEncRaw);

        return new Keychain({ salt, kDomainKey, aesKey, kvs: {} });
    }

    static async load(password, repr, trustedDataCheck) {
        let parsed;
        try { parsed = JSON.parse(repr); } catch (e) { throw "Invalid JSON"; }
        
        if (trustedDataCheck !== undefined && trustedDataCheck !== "") {
            const computed = await subtle.digest("SHA-256", stringToBuffer(repr));
            if (encodeBuffer(computed) !== trustedDataCheck) {
                throw "Integrity check failed!";
            }
        }

        const saltBuf = decodeBuffer(parsed.salt);
        const masterBits = await Keychain._deriveMasterBits(password, saltBuf);
        
        const masterHmacKey = await Keychain._importHmacKey(masterBits);
        const kDomainRaw = await Keychain._hmacRaw(masterHmacKey, stringToBuffer("domain"));
        const kEncRaw = await Keychain._hmacRaw(masterHmacKey, stringToBuffer("enc"));

        const kDomainKey = await Keychain._importHmacKey(kDomainRaw);
        const aesKey = await Keychain._importAesKey(kEncRaw);

        const instance = new Keychain({ salt: saltBuf, kDomainKey, aesKey, kvs: parsed.kvs });

        // Validation check
        const keys = Object.keys(parsed.kvs || {});
        if (keys.length > 0) {
            try {
                const entry = parsed.kvs[keys[0]];
                await subtle.decrypt(
                    { name: "AES-GCM", iv: decodeBuffer(entry.iv), additionalData: decodeBuffer(keys[0]) },
                    aesKey, decodeBuffer(entry.ct)
                );
            } catch (e) { throw "Incorrect Password"; }
        }
        return instance;
    }

    async _domainKeyBase64(name) {
        const raw = await Keychain._hmacRaw(this.kDomainKey, stringToBuffer(name));
        return encodeBuffer(raw);
    }

    async _encryptForDomainRaw(domainBase64, passwordString) {
        const iv = getRandomBytes(12);
        const pwdBuf = stringToBuffer(passwordString);
        const plaintext = new Uint8Array(65);
        plaintext[0] = pwdBuf.byteLength;
        plaintext.set(new Uint8Array(pwdBuf), 1);
        
        const padLen = 64 - pwdBuf.byteLength;
        if (padLen > 0) plaintext.set(getRandomBytes(padLen), 1 + pwdBuf.byteLength);

        const ct = await subtle.encrypt(
            { name: "AES-GCM", iv: iv, additionalData: decodeBuffer(domainBase64) },
            this.aesKey, plaintext.buffer
        );

        return { iv: encodeBuffer(iv), ct: encodeBuffer(ct) };
    }

    async _decryptRecord(domainBase64, entry) {
        const plainBuf = await subtle.decrypt(
            { name: "AES-GCM", iv: decodeBuffer(entry.iv), additionalData: decodeBuffer(domainBase64) },
            this.aesKey, decodeBuffer(entry.ct)
        );
        const plain = new Uint8Array(plainBuf);
        const len = plain[0];
        return bufferToString(plain.slice(1, 1 + len));
    }

    async set(name, value) {
        const domainKey = await this._domainKeyBase64(name);
        const encEntry = await this._encryptForDomainRaw(domainKey, value);
        this.kvs[domainKey] = encEntry;
    }

    async get(name) {
        const domainKey = await this._domainKeyBase64(name);
        const entry = this.kvs[domainKey];
        if (!entry) return null;
        return await this._decryptRecord(domainKey, entry);
    }

    async remove(name) {
        const domainKey = await this._domainKeyBase64(name);
        if (this.kvs[domainKey]) {
            delete this.kvs[domainKey];
            return true;
        }
        return false;
    }

    async dump() {
        const out = { salt: encodeBuffer(this.salt), kvs: this.kvs };
        const json = JSON.stringify(out);
        const digest = await subtle.digest("SHA-256", stringToBuffer(json));
        return [json, encodeBuffer(digest)];
    }
}

// Expose to window
window.Keychain = Keychain;