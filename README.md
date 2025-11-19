# Secure Password Manager (JS + React)

A cryptographic password manager implementation featuring a Node.js-compatible core library and a React-based web client.

## Features

* **Zero-Knowledge Architecture:** The server (or local file) never sees the master password or unencrypted data.
* **Strong Cryptography:**
    * **Encryption:** AES-GCM (256-bit) with random IVs.
    * **Key Derivation:** PBKDF2 (SHA-256, 150,000 iterations) with random salt.
    * **Integrity:** SHA-256 hash verification to prevent rollback attacks.
    * **Privacy:** Domain names are hashed (HMAC-SHA256) to prevent metadata leakage.
    * **Length Hiding:** All passwords are padded to 64 bytes to hide length information.
* **Web Client:** A React-based SPA for managing the keychain in the browser.

## Project Structure

* `password-manager.js`: Core crypto logic (Node.js compatible).
* `web-client/`: Front-end application.
    * `password-manager-web.js`: Core crypto logic adapter for browser (WebCrypto API).
    * `App.js`: React UI logic.

## How to Run

1.  Navigate to the `web-client` directory.
2.  Start a local web server (required for WebCrypto API):
    ```bash
    python -m http.server 8000
    # or
    npx http-server
    ```
3.  Open `http://localhost:8000` in your browser.

## Security Details

* **Swap Attack Defense:** Uses the domain hash as Associated Data (AAD) in AES-GCM to bind ciphertext to its specific record.
* **Rollback Protection:** Generates a detached SHA-256 hash of the database state upon saving, which must be verified upon loading.
