import asyncio
import json

clients = {}

def gather_users():
    message = json.dumps(
        {
            "type": "user_status",
            "users":
                {
                    n: pk for n, (_, pk) in clients.items()
                }
        }
    ) + "\n"

    return message

async def broadcast_users():
    message = gather_users()

    for writer, _ in clients.values():
        writer.write(message.encode())

        await writer.drain()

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

                print(f"[server] {name} joined, public key: {message['pk']}")
                await broadcast_users()

            elif message["type"] == "msg":
                print(f"[server] {message["from"]} -> {message["to"]}: {message["body"]}")

                if message["to"] in clients:
                    w = clients[message["to"]][0]
                    w.write(line)
                    await w.drain()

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

async def disconnect_user(name, writer, reason = "disconnected by server"):
    if name not in clients:
        print(f"[server] trying to disconnect {name} but they aren't logged in")
        return

    try:
        notice = json.dumps(
            {
                "type": "notice",
                "body": reason
            }
        ) + "\n"

        writer.write(notice.encode())
        await writer.drain()

    except Exception as e:
        print(f"[server] error disconnecting user {name}: {e}")

    writer.close()
    await writer.wait_closed()

    print(f"[server] user {name} disconnected")

async def main():
    server = await asyncio.start_server(handle, host="0.0.0.0", port=9000)
    print("[server] Server up! Listening on port 9000")

    async with server:
        await server.serve_forever()

asyncio.run(main())