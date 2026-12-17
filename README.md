# Go Secure Protocol

An educational cryptographic communication protocol built in Go, demonstrating authenticated key exchange, encrypted TCP messaging, and adversarial security testing.

The project was developed in two phases: an intentionally insecure Diffie–Hellman implementation vulnerable to man-in-the-middle (MITM) attacks, followed by an authenticated and encrypted implementation designed to prevent those attacks.

## Features

- **TCP networking:** Custom 4-byte length-prefixed binary framing, connection timeouts, and incomplete-frame handling.
- **X25519:** Ephemeral Diffie–Hellman key exchange.
- **Ed25519:** Mutual authentication using persistent identity keys and pinned public keys.
- **Handshake authentication:** Transcript binding, protocol identification, and role-separated digital signatures.
- **HKDF-SHA256:** Independent client-to-server and server-to-client AES encryption keys.
- **AES-256-GCM:** Authenticated encryption of application messages.
- **Replay protection:** Sequence counters, deterministic nonces, and authenticated record headers.
- **Persistent server:** Continues accepting new client connections after previous connections terminate.
- **Security demonstrations:** MITM public-key substitution, handshake tampering, ciphertext modification, and replay rejection.

## Protocol architecture

### 1. Authenticated handshake

1. The client generates an ephemeral X25519 key pair and transmits its public key.
2. The server generates its own ephemeral X25519 key pair and transmits its public key.
3. Both parties independently calculate the same shared secret.
4. Both construct a handshake transcript containing the protocol identifier and both X25519 public keys.
5. The server signs its role-specific transcript using its long-term Ed25519 private key.
6. The client verifies the signature using its pinned server identity public key.
7. The client signs its role-specific transcript, and the server verifies it using the pinned client identity public key.

### 2. Key derivation

HKDF-SHA256 derives two 32-byte encryption keys from the shared X25519 secret. The transcript hash is used as the salt, and separate context identifiers distinguish traffic directions.

Both participants independently derive the same two keys:

- Client → Server: encryption by the client, decryption by the server.
- Server → Client: encryption by the server, decryption by the client.

### 3. Encrypted communication

Application messages are protected with AES-256-GCM.

The encrypted record format is:

`[8-byte sequence number][ciphertext][16-byte authentication tag]`

Each nonce consists of four zero bytes followed by the 8-byte sequence number. The sequence number is also authenticated as Additional Authenticated Data (AAD).

Session objects manage outgoing and incoming counters independently. Records with unexpected sequence numbers or invalid authentication tags are rejected.

## MITM attack demonstration

The deliberately insecure implementation demonstrates how unauthenticated Diffie–Hellman permits an attacker to substitute public values and establish separate shared secrets with the client and server.

A second attack program modifies an X25519 public key during the authenticated handshake while forwarding the legitimate server's signature unchanged.

The secure client rejects this modified handshake because the received signature does not verify against its reconstructed transcript.

## Project structure

- `cmd/client/` — Insecure demonstration client
- `cmd/server/` — Insecure demonstration server
- `cmd/mitm/` — Original MITM attack
- `cmd/secure_client/` — Authenticated, encrypted client
- `cmd/secure_server/` — Authenticated, encrypted TCP server
- `cmd/secure_mitm/` — Authenticated-handshake tampering demonstration
- `cmd/keygen/` — Ed25519 identity-key generator
- `internal/dh/` — Educational Diffie–Hellman implementation
- `internal/wire/` — Binary TCP framing
- `internal/handshake/` — X25519, Ed25519, transcript binding and HKDF
- `internal/record/` — AES-GCM records and session management

## Running the project

Requires Go with support for the standard-library cryptographic packages used by the project.

Generate local Ed25519 identity keys once:

`go run ./cmd/keygen`

Start the authenticated server:

`go run ./cmd/secure_server`

In a second terminal, start the client:

`go run ./cmd/secure_client`

For direct communication, configure the client to connect to the server's listening port, `9001`.

The server handles one client at a time and continues listening after that connection ends.

### Testing

Run all tests:

`go test -count=1 ./...`

Run static checks:

`go vet ./...`

The tests cover binary framing, cryptographic operations, encryption/decryption correctness, ciphertext tampering, replay rejection, and sequence-number tampering.

## Security considerations and limitations

This is an educational protocol implementation, not production-ready or independently audited cryptographic software.

- Cryptographic primitives use Go's standard library.
- Identity private keys are stored locally and must never be committed to version control.
- Connections are processed sequentially rather than concurrently.
- Automated rekeying and long-lived session management are not implemented.
- The implementation has not undergone formal verification, or production hardening.
