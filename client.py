import asyncio
import base64
import hashlib
import json
import sys
import os

from nacl.encoding import Base64Encoder
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, Box

def load_or_create_key(name):
    path = f"{name}.key"
    if os.path.exists(path):
        with open(path, "rb") as f:
            return PrivateKey(f.read())

    sk = PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)

    with os.fdopen(fd, "wb") as f:
        f.write(bytes(sk))

    return sk

def load_trusted():
    try:
        with open(TRUST_FILE) as f:
            return json.load(f)

    except FileNotFoundError:
        return {}

    except json.JSONDecodeError:
        print(f"[client] {TRUST_FILE} is corrupted, starting empty")
        return {}

def save_trusted():
    with open(TRUST_FILE, "w") as f:
        json.dump(trusted, f, indent=4)

name = sys.argv[1]
TRUST_FILE = f"trusted_{name}.json"
sk = load_or_create_key(name)
pk = sk.public_key.encode(Base64Encoder).decode()
peers = {}
trusted = load_trusted()

def box_for(peer):
    return Box(sk, PublicKey(peers[peer].encode(), encoder=Base64Encoder))

def fingerprint(pk_b64):
    h = hashlib.sha256(base64.b64encode(pk_b64)).hexdigest()[:32]

    return " ".join(h[i:i+4] for i in range(0, 32, 4))

def safety_number(pk_b64_a, pk_b64_b):
    a, b = sorted([base64.b64encode(pk_b64_a), base64.b64encode(pk_b64_b)])
    h = hashlib.sha256(a + b).hexdigest()[:30]

    return " ".join(h[i:i+5] for i in range(0, 30, 5))

async def receive(reader):
    async for line in reader:
        message = json.loads(line)

        if message["type"] == "user_status":
            peers.clear()
            peers.update(
                {
                    n: k for n, k in message["users"].items() if n != name
                }
            )

            for n, k in peers.items():
                if n in trusted and trusted[n] != k:
                    print(f"[client] WARNING: {n}'s key CHANGED. Possible attack.")
                    print(f"[client] trusted: {fingerprint(trusted[n])}")
                    print(f"[client] now: {k}")

            print(f"[client] online: {', '.join(peers) or 'none'}")

        elif message["type"] == "msg":
            try:
                text = box_for(message["from"]).decrypt(message["body"].encode(), encoder=Base64Encoder).decode()
                print(f"[received] {message['from']}: {text}")
            except CryptoError:
                print(f"[error] message from {message['from']} failed authentication")

        elif message["type"] == "notice":
            print(f"[received from server] {message["body"]}")

    exit_chat()

async def send_loop(writer):
    if writer.is_closing():
        print("[client] connection closed")
        exit_chat()
        # return

    loop = asyncio.get_running_loop()

    while True:
        line = await loop.run_in_executor(None, input)

        if line.startswith("/"):
            await handle_chat_command(line, writer)
            continue

        if ':' not in line:
            print("[client] message format: \"<online user>: <message>\"")
            continue

        to, text = [s.strip() for s in line.split(':', 1)]
        if to not in peers:
            print(f"[client] unknown user: {to}")
            continue

        if to in trusted and trusted[to] != peers[to]:
            print(f"[client] refusing to send: {to}'s key does not match the trusted one")
            continue

        ct = box_for(to).encrypt(text.encode(), encoder=Base64Encoder).decode()
        payload = json.dumps(
            {
                "type": "msg",
                "from": name,
                "to": to,
                "body": ct
            }) + "\n"
        writer.write(payload.encode())

        await writer.drain()

def exit_chat():
    print("[client] exiting chat")
    os._exit(0)

async def handle_chat_command(line, writer):
    line = line.lstrip("/").lower()

    # first search for them locally, if not then send to the server
    if line == "fingerprint":
        print(f"[client] your fingerprint: {fingerprint(pk.encode())}")

    elif line.startswith("verify"):
        target = line.split(" ")[1]

        if target in peers:
            print(f"[client] your fingerprint: {fingerprint(pk.encode())}")
            print(f"[client] {target}'s fingerprint: {fingerprint(peers[target].encode())}")
        else:
            print(f"[client] unknown client: {target}")

    elif line.startswith("trust"):
        target = line.split(" ")[1]

        if target in peers:
            trusted[target] = peers[target]
            save_trusted()
            print(f"[client] trusted {target}'s key")
        else:
            print(f"[client] unknown client: {target}")

    else:
        payload = json.dumps(
            {
                "type": "chat_command",
                "from": name,
                "cmd": line
            }) + "\n"

        writer.write(payload.encode())
        await writer.drain()


async def main():
    reader, writer = await asyncio.open_connection("127.0.0.1", 9000)
    payload = json.dumps(
        {
            "type": "hello",
            "name": name,
            "pk": pk
        }) + "\n"

    writer.write(payload.encode())

    await writer.drain()
    await asyncio.gather(receive(reader), send_loop(writer))

asyncio.run(main())