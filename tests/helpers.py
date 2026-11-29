import asyncio
import importlib.util
import json
import sys
from pathlib import Path

from nacl.encoding import Base64Encoder
from nacl.public import Box, PrivateKey, PublicKey

ROOT = Path(__file__).resolve().parent.parent


def load_module(filename, mod_name, argv):
    """Import a script as a fresh module so its globals start clean."""
    old_argv = sys.argv
    sys.argv = argv
    try:
        spec = importlib.util.spec_from_file_location(mod_name, ROOT / filename)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.argv = old_argv
    return module


# ---------- crypto helpers ----------

def keypair():
    sk = PrivateKey.generate()
    return sk, sk.public_key.encode(Base64Encoder).decode()


def encrypt_for(sk_sender, pk_recipient_b64, inner):
    box = Box(sk_sender, PublicKey(pk_recipient_b64.encode(), encoder=Base64Encoder))
    return bytes(box.encrypt(json.dumps(inner).encode(), encoder=Base64Encoder)).decode()


def decrypt_from(sk_recipient, pk_sender_b64, body):
    box = Box(sk_recipient, PublicKey(pk_sender_b64.encode(), encoder=Base64Encoder))
    return json.loads(box.decrypt(body.encode(), encoder=Base64Encoder))


# ---------- fake network objects ----------

class FakeWriter:
    def __init__(self):
        self.chunks = []
        self.closed = False

    def write(self, data):
        self.chunks.append(data)

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass

    def is_closing(self):
        return self.closed

    def messages(self):
        return [
            json.loads(line)
            for chunk in self.chunks
            for line in chunk.decode().splitlines()
        ]


class FakeReader:
    """Async-iterable of JSON lines. Stays open until close() is called."""

    def __init__(self):
        self._queue = asyncio.Queue()

    def feed(self, obj):
        self._queue.put_nowait((json.dumps(obj) + "\n").encode())

    def close(self):
        self._queue.put_nowait(None)

    def __aiter__(self):
        return self

    async def __anext__(self):
        item = await self._queue.get()
        if item is None:
            raise StopAsyncIteration
        return item


async def settle():
    """Let pending tasks run until they block again."""
    for _ in range(20):
        await asyncio.sleep(0)


class Conn:
    """A fake client connection driving server.handle()."""

    def __init__(self, server):
        self.reader = FakeReader()
        self.writer = FakeWriter()
        self.task = asyncio.create_task(server.handle(self.reader, self.writer))

    async def send(self, obj):
        self.reader.feed(obj)
        await settle()

    async def hello(self, name, pk):
        await self.send({"type": "hello", "name": name, "pk": pk})

    async def disconnect(self):
        self.reader.close()
        await self.task


async def deliver(client_module, *messages):
    """Run client.receive() over the given server messages, then EOF."""
    reader = FakeReader()
    for m in messages:
        reader.feed(m)
    reader.close()
    await client_module.receive(reader)