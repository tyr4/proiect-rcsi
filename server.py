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

            if message["type"] == "hello":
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
    finally:
        if name:
            clients.pop(name, None)
            await broadcast_users()

        writer.close()

async def main():
    server = await asyncio.start_server(handle, host="0.0.0.0", port=9000)
    print("[server] Server up! Listening on port 9000")

    async with server:
        await server.serve_forever()

asyncio.run(main())