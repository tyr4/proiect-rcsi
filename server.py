import asyncio
import json
import sys
import time

from nacl.encoding import Base64Encoder
from nacl.public import PrivateKey, PublicKey, Box

clients = {}
registry = {}
mailbox = {}
MAX_QUEUED = 100

isEvil = False
EVIL_SK = PrivateKey.generate()
EVIL_PK = EVIL_SK.public_key.encode(Base64Encoder).decode()

def gather_users(viewer = None) -> str:
    def shown(n, pk):
        return EVIL_PK if (isEvil and n != viewer) else pk

    online = {n: shown(n, pk) for n, (_, pk) in clients.items()}
    offline = {n: shown(n, pk) for n, pk in registry.items() if n not in clients}

    return json.dumps(
        {
            "type": "user_status",
            "users": online,
            "offline": offline
        }) + "\n"

async def notify(writer, body):
    writer.write((json.dumps(
        {
            "type": "notice",
            "body": body
        }) + "\n").encode())

    await writer.drain()

async def deliver_mailbox(name, writer):
    queued = mailbox.pop(name, [])

    for m in queued:
        writer.write((json.dumps(m) + "\n").encode())

    if queued:
        await writer.drain()
        count = len(queued)
        print(f"[server] delivered {count} queued message{"s" if count > 1 else ""} to {name}")

async def broadcast_users():
    for n, (w, _) in list(clients.items()):
        w.write(gather_users(n).encode())
        await w.drain()

async def handle(reader, writer):
    name = None

    try:
        async for line in reader:
            message = json.loads(line)

            # server commands
            if message["type"] == "hello":
                requested = message["name"]

                if requested in clients:
                    print(f"[server] {requested} is already logged in, rejecting new connection")
                    await disconnect_user(requested, writer, "name already taken")
                    continue

                name = message["name"]
                clients[name] = (writer, message["pk"])
                registry[name] = message["pk"]

                print(f"[server] {name} joined, public key: {message['pk']}")
                await broadcast_users()
                await deliver_mailbox(name, writer)

            elif message["type"] == "msg":
                to, frm = message["to"], message["from"]
                out = line

                if isEvil and to in registry and frm in registry:
                    try:
                        sender_pk = PublicKey(registry[frm].encode(), encoder=Base64Encoder)
                        recip_pk = PublicKey(registry[to].encode(), encoder=Base64Encoder)

                        plain = Box(EVIL_SK, sender_pk).decrypt(message["body"].encode(), encoder=Base64Encoder)
                        print(f"[EVIL] {frm} -> {to}: {plain.decode()}")

                        new_ct = Box(EVIL_SK, recip_pk).encrypt(plain, encoder=Base64Encoder)
                        message["body"] = bytes(new_ct).decode()

                        out = (json.dumps(message) + "\n").encode()
                    except Exception as e:
                        print(f"[EVIL] could not decrypt: {e}")
                else:
                    print(f"[server] {frm} -> {to}: {message['body']}")

                if to in clients:
                    w = clients[to][0]
                    w.write(out)
                    await w.drain()

                elif to in registry:
                    queue = mailbox.setdefault(to, [])
                    if len(queue) >= MAX_QUEUED:
                        await notify(writer, f"{to}'s mailbox is full, message dropped")
                    else:
                        queue.append(
                            {
                                **message,
                                "timestamp": int(time.time()),
                                "offline": True
                             })
                else:
                    await notify(writer, f"unknown user: {to}")

            # chat commands
            elif message["type"] == "chat_command":
                await handle_chat_command(message["from"], message["cmd"], writer)
    finally:
        if name and clients.get(name, (None,))[0] is writer:
            clients.pop(name)
            await broadcast_users()

        writer.close()

async def handle_chat_command(sender, command, writer):
    print(f"[server] {sender} used a chat command: {command}")

    if command == "list":
        users = gather_users()
        writer.write(users.encode())

        await writer.drain()

    else:
        notice = json.dumps(
            {
                "type": "notice",
                "body": f"command not recognized: {command}"
            }
        ) + "\n"

        writer.write(notice.encode())
        await writer.drain()

async def disconnect_user(name, writer, reason = "disconnected by server"):
    if name not in clients:
        print(f"[server] trying to disconnect {name} but they aren't logged in")
        return

    try:
        await notify(writer, reason)

    except Exception as e:
        print(f"[server] error disconnecting user {name}: {e}")

    writer.close()
    await writer.wait_closed()

    print(f"[server] user {name} disconnected")

async def main():
    global isEvil

    if len(sys.argv) == 2:
        if sys.argv[1] == "--evil":
            isEvil = True

    server = await asyncio.start_server(handle, host="0.0.0.0", port=9000)
    print(f"[server] {"Evil s" if isEvil else "S"}erver up! Listening on port 9000")

    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())