# End-to-End Encrypted Chat

A terminal chat where the **server only relays ciphertext**. Clients generate their own keys, encrypt and authenticate every message end to end, and the server never has access to plaintext or private keys.

Built with Python `asyncio` and [PyNaCl](https://pynacl.readthedocs.io/) (libsodium bindings).

## Project layout

```
client.py            client: keys, encryption, fingerprints, groups, commands
server.py            relay server: key directory, mailbox, optional --evil mode
requirements.txt     dependencies
Dockerfile           image with server.py and client.py
compose.yaml         server + on-demand client
pytest.ini           test configuration
tests/               unit, integration and end-to-end tests
.github/workflows/   CI pipeline
```

## Features at a glance

| Feature                                                                             | Where to look |
|-------------------------------------------------------------------------------------|---|
| **MVP:** relay-only server, X25519 key exchange, encrypted + authenticated messages | [MVP](#mvp-relay-only-server-with-end-to-end-encryption) |
| **Extension:** identity verification via key fingerprints (MITM protection)         | [Fingerprint verification](#extension-1-key-fingerprint-verification-mitm-protection) |
| **Extension:** group chat                                                           | [Group chat](#extension-2-group-chat) |
| **Extension:** messages kept encrypted for offline users                            | [Offline messages](#extension-3-encrypted-offline-messages) |

---

## MVP: relay-only server with end-to-end encryption

### How it works

1. Each client generates an **X25519 key pair** on first run and stores the private key in `<name>.key` (file mode `0600`). The same identity is reused on every later run.
2. On connecting, the client sends only its **public key** to the server (`hello`).
3. The server keeps a directory of public keys and broadcasts it (`user_status`) so clients can find each other.
4. To message someone, the sender builds a NaCl `Box(sender_private, recipient_public)`. This performs the X25519 Diffie-Hellman exchange and encrypts with **XSalsa20-Poly1305**, which gives confidentiality *and* authentication in one step.
5. The server receives `{type, from, to, body}` where `body` is opaque base64 ciphertext, and forwards it unchanged.
6. The recipient builds the mirror `Box` and decrypts. If the ciphertext was tampered with, or was not produced by the claimed sender's key, decryption fails with `CryptoError` and the client prints `failed authentication`.

### Why the server can't see anything

The server holds **public keys only**. It cannot derive any shared secret, because that requires one of the two private keys, and those never leave the clients. All it ever sees is metadata (who talks to whom, and when) plus ciphertext.

### Proof: server logs

When Alice sends `hello bob` to Bob, the server log shows only this:

```
[server] alice joined, public key: 3yq0...=
[server] bob joined, public key: Zk8s...=
[server] alice -> bob: gX4tM0xk2u...<base64 ciphertext>...
```

> ![Recipient sees plaintext](/examples/server_encrypted_example.png)

### Wire protocol

All frames are newline-delimited JSON.

| Direction                    | Frame | Purpose |
|------------------------------|---|---|
| client -> server             | `{"type":"hello","name":…,"pk":…}` | register name and public key |
| server -> client             | `{"type":"user_status","users":{…},"offline":{…}}` | public-key directory (online + offline users) |
| client <-> server <-> client | `{"type":"msg","from":…,"to":…,"body":<ciphertext>}` | encrypted message, relayed untouched |
| client -> server             | `{"type":"chat_command","from":…,"cmd":…}` | server-side commands such as `list` |
| server -> client             | `{"type":"notice","body":…}` | server notices (name taken, unknown user, mailbox full) |

The decrypted `body` is itself JSON (`{"text": …}` for direct messages, `{"group", "members", "text"}` for group messages), so routing metadata for groups stays inside the encryption.

---

## Extension 1: key fingerprint verification (MITM protection)

Encryption alone doesn't help if the server hands you the wrong public key. A malicious server could give each side *its own* key and silently read everything. Fingerprints let users detect that.

### How to solve this

- **Fingerprints:** SHA-256 of the public key, truncated to 128 bits and shown in groups of 4 hex characters (`a1b2 c3d4 …`).
- **`/fingerprint`** shows your own fingerprint.
- **`/verify <user>`** shows your fingerprint and the other user's side by side, so the two of you can compare them over a separate channel (phone call, in person).
- **`/trust <user>`** pins that user's current key in `trusted_<name>.json`.
- **Automatic detection:** every time the server sends the user directory, the client compares it with the pinned keys. If a pinned user's key changed, it prints a loud warning with both fingerprints:

  ```
  [client] WARNING: bob's key CHANGED. Possible attack.
  [client] trusted: a1b2 c3d4 ...
  [client] now:     9f8e 7d6c ...
  ```
- **Hard stop:** `send_to` **refuses to send** to a user whose key doesn't match the pinned one, so no message is encrypted to an attacker's key.

### Demonstrating the attack and the defense

The server has a built-in attacker mode used for the demo:

```bash
python server.py --evil
```

In this mode the server:
- shows every client a **fake key** (the attacker's) for everyone else,
- **decrypts** each message with the attacker's key, logs it (`[EVIL] alice -> bob: …`),
- **re-encrypts** it to the real recipient and forwards it.

Without verification, neither user notices anything, and the evil server reads all traffic. With verification:

1. Alice and Bob connect to an honest server, compare fingerprints, and run `/trust`.
2. The server is switched to `--evil` and they reconnect.
3. Both see the **key CHANGED** warning, and sending is refused.

This flow is covered by an automated test (`test_trusted_key_detects_evil_server`).

> ![Server sees plaintext](/examples/evil_server_example.png)

---

## Extension 2: group chat

Groups are implemented **entirely on the clients**. The server doesn't know groups exist.

### Design

- A group message is **encrypted separately for each member** with the normal pairwise `Box`. The server sees ordinary one-to-one ciphertexts and can't tell them apart from direct messages.
- Each message carries `{group, members, text}` *inside* the encrypted payload, so group membership is also hidden from the server.
- Membership is kept in `groups_<name>.json` and survives restarts.
- **Access control on the receiving side:** if you already know a group, messages from senders who aren't members are ignored (`ignored message for group … from non-member`).
- **Membership changes propagate through messages:** when someone is added or removed, a message with the new member list goes to everyone, including the removed person. Their client sees it no longer appears in the list, drops the group, and prints `you were removed from group #…`.

### Commands

| Command | Effect |
|---|---|
| `/group create <group> <users...>` | create a group with online users |
| `/group add <group> <user>` | add a member |
| `/group remove <group> <user>` | remove a member |
| `/group leave <group>` | leave the group |
| `/groups` | list your groups and members |
| `#<group>: <text>` | send a message to a group |
| `<user>: <text>` | send a direct message |

---

## Extension 3: encrypted offline messages

Users can message people who are offline, and the server never sees plaintext.

### Design (store-and-forward)

- The server keeps a **registry** of every public key it has seen, so a sender can encrypt to someone who isn't connected. `user_status` lists both online and offline users.
- If the recipient is offline, the server stores the **ciphertext** in a per-user **mailbox** with a timestamp and an `offline` flag.
- When the recipient reconnects, the server sends the fresh `user_status` first (so the client has the senders' keys), then flushes the mailbox in order.
- The client prints a banner for queued messages:

  ```
  [client] (sent 2026-11-29 16:47, while you were offline)
  [received] alice: are you there?
  ```
- The sender is told when the recipient is offline: `bob is offline, message queued`.
- The mailbox is capped at 100 messages per user. Beyond that, the message is dropped and the sender is notified.
- Because messages are authenticated, the server can't forge or alter queued messages. It can only withhold them.

> ![Offline](/examples/offline_example.png)

---

## Running it

### Locally (Python 3.12+)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# terminal 1
python server.py

# terminals 2 and 3
python client.py alice
python client.py bob
```

Message format inside the client:

```
bob: hello          # direct message
#team: hi all       # group message
/fingerprint        # show your fingerprint
/verify bob         # compare fingerprints with bob
/trust bob          # pin bob's key
/group create team bob carol
/quit
```

### With Docker Compose

```bash
docker compose up --build              # start the server
docker compose run --rm client alice   # in another terminal
docker compose run --rm client bob     # in a third terminal
docker compose down                    # stop everything
docker compose down -v                 # also delete saved client keys
```

- `server` is published on port 9000.
- `client` uses the same image and reaches the server at the hostname `server` on Compose's private network. Its keys, trust file, and groups live in the `client-data` volume, so identities persist between runs.
- The client address can be overridden with the `SERVER_HOST` and `SERVER_PORT` environment variables.

To demonstrate the attack:

```bash
python server.py --evil
```

---

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

They use fake readers and writers to drive the real `handle()` and `receive()` code.

| File                     | Covers |
|--------------------------|---|
| `tests/test_server.py`   | presence, duplicate names, relaying, offline queue (ordering, clearing, limit), commands, evil-server relaying |
| `tests/test_client.py`   | fingerprints, key file permissions, trust and group persistence, encryption on send, decryption and authentication failures, slash commands, group commands |
| `tests/test_endtoend.py` | real clients through the real server: online and offline round trips, and MITM detection with a pinned key |

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request:

1. **`test`** installs the dependencies and runs `pytest`.
2. **`docker`** runs only on pushes to `main` after `test` passes. It builds the image and pushes it to Docker Hub as `latest` and as the commit SHA.


## Security notes and limitations

- **Fingerprints must be compared out of band.** Verification only protects you if you actually compare them over a channel the server doesn't control.
- **Static keys:** each identity uses a long-term key, so a stolen private key exposes past traffic recorded for that identity.
- **Metadata is visible to the server:** who talks to whom, when, and message sizes.
- **Replay and withholding:** the server can drop, delay, or replay queued ciphertexts. Detecting replay would need sequence numbers inside the encrypted payload.
- **In-memory server state:** the registry and mailboxes are lost when the server restarts.
- **Group sends are N pairwise messages,** which is simple and keeps the server blind to groups, but costs more as groups grow.

### How I used AI
I used it to learn about running a server with asyncio, the cryptography functions necessary for proper key exchanges between peers,
as well as writing tests, CI and Docker push, some helper functions and part of this readme.

What it got wrong: various logic errors for both the client and server scripts, dockerfile config, pytest config