import asyncio
import json
import sys
import os

from nacl.encoding import Base64Encoder
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, Box

name = sys.argv[1]
sk = PrivateKey.generate()
pk = sk.public_key.encode(Base64Encoder).decode()
peers = {}

def box_for(peer):
    return Box(sk, PublicKey(peers[peer].encode(), encoder=Base64Encoder))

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

            print(f"online: {', '.join(peers) or 'none'}")

        elif message["type"] == "msg":
            try:
                text = box_for(message["from"]).decrypt(message["body"].encode(), encoder=Base64Encoder).decode()
                print(f"[received] {message['from']}: {text}")
            except CryptoError:
                print(f"ERROR: message from {message['from']} failed authentication")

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
            await handle_server_command(line, writer)
            continue

        if ':' not in line:
            print("Message format: \"<online user>: <message>\"")
            continue

        to, text = [s.strip() for s in line.split(':', 1)]
        if to not in peers:
            print(f"Unknown user: {to}")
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

async def handle_server_command(line, writer):
    line = line.lstrip("/")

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