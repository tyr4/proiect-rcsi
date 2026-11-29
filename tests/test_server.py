import json

from helpers import Conn, FakeWriter, decrypt_from, encrypt_for, keypair

PK_A = "pk-alice"
PK_B = "pk-bob"


def msg(frm, to, body):
    return {"type": "msg", "from": frm, "to": to, "body": body}


# ---------- gather_users ----------

def test_gather_users_splits_online_and_offline(server):
    server.registry.update(alice=PK_A, bob=PK_B)
    server.clients["alice"] = (FakeWriter(), PK_A)

    status = json.loads(server.gather_users())

    assert status["type"] == "user_status"
    assert status["users"] == {"alice": PK_A}
    assert status["offline"] == {"bob": PK_B}


def test_gather_users_evil_hides_real_keys_from_other_viewers(server):
    server.isEvil = True
    server.registry.update(alice=PK_A, bob=PK_B, carol="pk-carol")
    server.clients["alice"] = (FakeWriter(), PK_A)
    server.clients["bob"] = (FakeWriter(), PK_B)

    status = json.loads(server.gather_users("alice"))

    assert status["users"]["alice"] == PK_A            # viewer sees own key
    assert status["users"]["bob"] == server.EVIL_PK    # others are swapped
    assert status["offline"]["carol"] == server.EVIL_PK


# ---------- hello / presence ----------

async def test_hello_registers_user_and_sends_status(server):
    a = Conn(server)
    await a.hello("alice", PK_A)

    assert server.registry == {"alice": PK_A}
    assert "alice" in server.clients
    assert a.writer.messages()[0] == {
        "type": "user_status",
        "users": {"alice": PK_A},
        "offline": {},
    }


async def test_duplicate_name_is_rejected(server):
    a = Conn(server)
    await a.hello("alice", PK_A)
    b = Conn(server)
    await b.hello("alice", "pk-impostor")

    assert b.writer.closed
    assert {"type": "notice", "body": "name already taken"} in b.writer.messages()
    assert server.clients["alice"][1] == PK_A
    assert server.registry["alice"] == PK_A


async def test_disconnect_moves_user_to_offline_and_broadcasts(server):
    a, b = Conn(server), Conn(server)
    await a.hello("alice", PK_A)
    await b.hello("bob", PK_B)
    await b.disconnect()
    await a.send({"type": "chat_command", "from": "alice", "cmd": "list"})

    assert "bob" not in server.clients
    assert "bob" in server.registry
    status = [m for m in a.writer.messages() if m["type"] == "user_status"][-1]
    assert status["users"] == {"alice": PK_A}
    assert status["offline"] == {"bob": PK_B}


# ---------- message routing ----------

async def test_message_to_online_user_is_forwarded_verbatim(server):
    a, b = Conn(server), Conn(server)
    await a.hello("alice", PK_A)
    await b.hello("bob", PK_B)

    await a.send(msg("alice", "bob", "ct"))

    assert b.writer.messages()[-1] == msg("alice", "bob", "ct")
    assert "bob" not in server.mailbox


async def test_message_to_unknown_user_notifies_sender(server):
    a = Conn(server)
    await a.hello("alice", PK_A)

    await a.send(msg("alice", "carol", "ct"))

    assert a.writer.messages()[-1] == {"type": "notice", "body": "unknown user: carol"}


# ---------- offline mailbox ----------

async def test_message_to_offline_user_is_queued(server):
    a, b = Conn(server), Conn(server)
    await a.hello("alice", PK_A)
    await b.hello("bob", PK_B)
    await b.disconnect()

    await a.send(msg("alice", "bob", "ct"))

    queued = server.mailbox["bob"]
    assert len(queued) == 1
    assert queued[0]["body"] == "ct"
    assert queued[0]["from"] == "alice"
    assert queued[0]["offline"] is True
    assert isinstance(queued[0]["timestamp"], int)


async def test_queued_messages_delivered_in_order_after_user_status(server):
    a, b = Conn(server), Conn(server)
    await a.hello("alice", PK_A)
    await b.hello("bob", PK_B)
    await b.disconnect()
    await a.send(msg("alice", "bob", "ct-1"))
    await a.send(msg("alice", "bob", "ct-2"))

    b2 = Conn(server)
    await b2.hello("bob", PK_B)

    received = b2.writer.messages()
    assert [m["type"] for m in received] == ["user_status", "msg", "msg"]
    assert [m["body"] for m in received[1:]] == ["ct-1", "ct-2"]
    assert all(m["offline"] for m in received[1:])
    assert "bob" not in server.mailbox


async def test_mailbox_is_cleared_after_delivery(server):
    a, b = Conn(server), Conn(server)
    await a.hello("alice", PK_A)
    await b.hello("bob", PK_B)
    await b.disconnect()
    await a.send(msg("alice", "bob", "ct"))

    b2 = Conn(server)
    await b2.hello("bob", PK_B)
    await b2.disconnect()
    b3 = Conn(server)
    await b3.hello("bob", PK_B)

    assert [m["type"] for m in b3.writer.messages()] == ["user_status"]


async def test_full_mailbox_drops_message_and_notifies_sender(server, monkeypatch):
    monkeypatch.setattr(server, "MAX_QUEUED", 2)
    a, b = Conn(server), Conn(server)
    await a.hello("alice", PK_A)
    await b.hello("bob", PK_B)
    await b.disconnect()

    for i in range(3):
        await a.send(msg("alice", "bob", f"ct-{i}"))

    assert [m["body"] for m in server.mailbox["bob"]] == ["ct-0", "ct-1"]
    assert "mailbox is full" in a.writer.messages()[-1]["body"]


# ---------- chat commands ----------

async def test_list_command_returns_user_status(server):
    a = Conn(server)
    await a.hello("alice", PK_A)
    await a.send({"type": "chat_command", "from": "alice", "cmd": "list"})

    assert a.writer.messages()[-1]["type"] == "user_status"


async def test_unknown_command_gets_notice(server):
    a = Conn(server)
    await a.hello("alice", PK_A)
    await a.send({"type": "chat_command", "from": "alice", "cmd": "bogus"})

    assert a.writer.messages()[-1] == {
        "type": "notice",
        "body": "command not recognized: bogus",
    }


# ---------- evil mode ----------

async def test_evil_server_decrypts_and_reencrypts(server, capsys):
    server.isEvil = True
    ska, pka = keypair()
    skb, pkb = keypair()
    a, b = Conn(server), Conn(server)
    await a.hello("alice", pka)
    await b.hello("bob", pkb)

    # Alice was shown EVIL_PK as "bob's key", so she encrypts to that.
    body = encrypt_for(ska, server.EVIL_PK, {"text": "secret"})
    await a.send(msg("alice", "bob", body))

    relayed = b.writer.messages()[-1]
    assert relayed["body"] != body
    assert decrypt_from(skb, server.EVIL_PK, relayed["body"]) == {"text": "secret"}
    assert "[EVIL] alice -> bob" in capsys.readouterr().out


async def test_evil_server_cannot_read_message_encrypted_to_real_key(server, capsys):
    server.isEvil = True
    ska, pka = keypair()
    skb, pkb = keypair()
    a, b = Conn(server), Conn(server)
    await a.hello("alice", pka)
    await b.hello("bob", pkb)

    body = encrypt_for(ska, pkb, {"text": "secret"})   # encrypted to Bob's real key
    await a.send(msg("alice", "bob", body))

    assert "could not decrypt" in capsys.readouterr().out
    relayed = b.writer.messages()[-1]
    assert relayed["body"] == body                       # forwarded untouched
    assert decrypt_from(skb, pka, relayed["body"]) == {"text": "secret"}