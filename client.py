import asyncio
import base64
import hashlib
import json
import sys
import os
import time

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

def load_groups():
    try:
        with open(GROUPS_FILE) as f:
            data = json.load(f)
        return {g: set(members) for g, members in data.items()}

    except FileNotFoundError:
        return {}

    except (json.JSONDecodeError, AttributeError, TypeError):
        print(f"[client] {GROUPS_FILE} is corrupted, starting empty")
        return {}

def save_groups():
    with open(GROUPS_FILE, "w") as f:
        json.dump({g: sorted(members) for g, members in groups.items()}, f, indent=4)

name = sys.argv[1]
TRUST_FILE = f"trusted_{name}.json"
GROUPS_FILE = f"groups_{name}.json"
sk = load_or_create_key(name)
pk = sk.public_key.encode(Base64Encoder).decode()
peers = {}
online = set()
groups = load_groups()
trusted = load_trusted()

SERVER_HOST = os.environ.get("SERVER_HOST", "127.0.0.1")
SERVER_PORT = int(os.environ.get("SERVER_PORT", "9000"))

def box_for(peer):
    return Box(sk, PublicKey(peers[peer].encode(), encoder=Base64Encoder))

def fingerprint(pk_b64):
    h = hashlib.sha256(base64.b64decode(pk_b64)).hexdigest()[:32]

    return " ".join(h[i:i+4] for i in range(0, 32, 4))

def safety_number(pk_b64_a, pk_b64_b):
    a, b = sorted([base64.b64decode(pk_b64_a), base64.b64decode(pk_b64_b)])
    h = hashlib.sha256(a + b).hexdigest()[:30]

    return " ".join(h[i:i+5] for i in range(0, 30, 5))

async def send_to(writer, to, inner):
    if to in trusted and trusted[to] != peers[to]:
        print(f"[client] refusing to send to {to}: key does not match the trusted one")
        return

    ct = bytes(box_for(to).encrypt(json.dumps(inner).encode(), encoder=Base64Encoder)).decode()
    payload = json.dumps(
        {
            "type": "msg",
            "from": name,
            "to": to,
            "body": ct
        }) + "\n"

    writer.write(payload.encode())
    await writer.drain()

    if to not in online:
        print(f"[client] {to} is offline, message queued")

async def send_group(writer, group, text, members = None, recipients = None):
    members = members if members is not None else groups[group]
    recipients = recipients if recipients is not None else members
    inner = {"group": group, "members": sorted(members), "text": text}

    for member in sorted(recipients - {name}):
        if member not in peers:
            print(f"[client] {member} is offline, skipped")
            continue

        await send_to(writer, member, inner)

def handle_inner(sender, inner):
    group = inner.get("group")

    if group is None:
        print(f"[received] {sender}: {inner["text"]}")
        return

    members = set(inner["members"])

    if group in groups:
        if sender not in groups[group]:
            print(f"[client] ignored message for group {group} from non-member {sender}")
            return
    elif sender not in members:
        return

    if name not in members:
        if group in groups:
            del groups[group]
            save_groups()
            print(f"[client] you were removed from group #{group}")

        return

    if group not in groups:
        print(f"[client] you were added to group #{group}: {', '.join(sorted(members))}")

    groups[group] = members
    save_groups()
    print(f"[#{group}] {sender}: {inner["text"]}")

async def receive(reader):
    async for line in reader:
        message = json.loads(line)

        if message["type"] == "user_status":
            online_users = message["users"]
            offline_users = message.get("offline", {})

            peers.clear()
            peers.update({n: k for n, k in {**offline_users, **online_users}.items() if n != name})

            online.clear()
            online.update(n for n in online_users if n != name)

            for n, k in peers.items():
                if n in trusted and trusted[n] != k:
                    print(f"[client] WARNING: {n}'s key CHANGED. Possible attack.")
                    print(f"[client] trusted: {fingerprint(trusted[n])}")
                    print(f"[client] now: {fingerprint(k)}")

            print(f"[client] online: {', '.join(sorted(online)) or 'none'}")
            offline_names = sorted(set(peers) - online)
            if offline_names:
                print(f"[client] offline: {', '.join(offline_names)}")

        elif message["type"] == "msg":
            sender = message["from"]

            if message.get("offline"):
                when = time.strftime("%Y-%m-%d %H:%M", time.localtime(message.get("timestamp", 0)))
                print(f"[client] (sent {when}, while you were offline)")

            try:
                text = box_for(sender).decrypt(message["body"].encode(), encoder=Base64Encoder).decode()
                handle_inner(sender, json.loads(text))
            except CryptoError:
                print(f"[error] message from {sender} failed authentication")
            except KeyError:
                print(f"[error] no known key for {sender}, cannot decrypt")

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

        if line.startswith("#"):
            group, _, text = line[1:].partition(":")
            group, text = group.strip(), text.strip()

            if group not in groups:
                print(f"[client] you are not in group #{group}")
            elif text:
                await send_group(writer, group, text)
            continue

        if ':' not in line:
            print("[client] message format: \"<online user>: <message>\" or \"#<group>: <message>\"")
            continue

        to, text = [s.strip() for s in line.split(':', 1)]
        if to not in peers:
            print(f"[client] unknown user: {to}")
            continue

        await send_to(writer, to, {"text": text})

def exit_chat():
    print("[client] exiting chat")
    os._exit(0)

async def handle_chat_command(line, writer):
    line = line.lstrip("/")
    parts = line.split(" ")

    # first search for them locally, if not then send to the server
    if line == "fingerprint":
        print(f"[client] your fingerprint: {fingerprint(pk)}")

    elif line.startswith("verify"):
        if len(parts) == 1:
            print("[client] command must be called with at least one argument")
            return

        target = line.split(" ")[1]

        if target in peers:
            print(f"[client] your fingerprint: {fingerprint(pk)}")
            print(f"[client] {target}'s fingerprint: {fingerprint(peers[target])}")
        else:
            print(f"[client] unknown client: {target}")

    elif line.startswith("trust"):
        if len(parts) == 1:
            print("[client] command must be called with at least one argument")
            return

        target = line.split(" ")[1]

        if target in peers:
            trusted[target] = peers[target]
            save_trusted()
            print(f"[client] trusted {target}'s key")
        else:
            print(f"[client] unknown client: {target}")

    elif line in ("quit", "exit"):
        writer.close()
        exit_chat()

    elif line == "groups":
        if not groups:
            print("[client] no groups")
        for group, members in groups.items():
            print(f"[client] {group}: {', '.join(sorted(members))}")

    elif parts[0] == "group":
        await group_command(parts[1:], writer)

    else:
        payload = json.dumps(
            {
                "type": "chat_command",
                "from": name,
                "cmd": line
            }) + "\n"

        writer.write(payload.encode())
        await writer.drain()

async def group_command(args, writer):
    usage = "/group create <group> <users...> | add <group> <user> | remove <group> <user> | leave <group>"
    if len(args) < 2:
        print(f"[client] usage: {usage}")
        return

    sub, group = args[0].lower(), args[1]

    if sub == "create":
        users = set(args[2:])
        missing = [user for user in users if user not in peers]
        if not users or missing:
            print(f"[client] need at least one online user, unknown: {missing}")
            return

        groups[group] = users | {name}
        save_groups()
        print(f"[client] created group #{group}")
        await send_group(writer, group, f"{name} created the group")

    elif group not in groups:
        print(f"[client] you are not in group {group}")

    elif sub == "add" and len(args) == 3:
        if args[2] not in peers:
            print(f"[client] unknown user: {args[2]}")
            return

        groups[group].add(args[2])
        save_groups()
        await send_group(writer, group, f"{name} added {args[2]}")

    elif sub == "remove" and len(args) == 3:
        old = set(groups[group])
        groups[group].discard(args[2])
        save_groups()

        print(f"[client] removed user {args[2]} from group #{group}")
        await send_group(writer, group, f"{name} removed {args[2]}", recipients=old)

    elif sub == "leave":
        old = groups.pop(group)
        save_groups()
        await send_group(writer, group, f"{name} left", members=old - {name}, recipients=old)

    else:
        print(f"[client] usage: {usage}")

async def main():
    reader, writer = await asyncio.open_connection(SERVER_HOST, SERVER_PORT)
    payload = json.dumps(
        {
            "type": "hello",
            "name": name,
            "pk": pk
        }) + "\n"

    writer.write(payload.encode())

    await writer.drain()
    await asyncio.gather(receive(reader), send_loop(writer))

if __name__ == "__main__":
    asyncio.run(main())