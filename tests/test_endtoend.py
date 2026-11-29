from helpers import Conn, FakeReader, FakeWriter, deliver, settle


def last_status(conn):
    return [m for m in conn.writer.messages() if m["type"] == "user_status"][-1]


async def test_offline_message_round_trip(server, make_client, capsys):
    alice, bob = make_client("alice"), make_client("bob")
    sa, sb = Conn(server), Conn(server)
    await sa.hello("alice", alice.pk)
    await sb.hello("bob", bob.pk)
    await sb.disconnect()                                   # bob goes offline

    # Alice learns Bob's key (as an offline user) from the server.
    await deliver(alice, last_status(sa))
    assert "bob" in alice.peers and "bob" not in alice.online

    # Alice sends; her outgoing wire message is handed to the server.
    out = FakeWriter()
    await alice.send_to(out, "bob", {"text": "are you there?"})
    sa.reader.feed(out.messages()[0])
    await settle()
    assert len(server.mailbox["bob"]) == 1

    # Bob reconnects and processes everything the server sends him.
    sb2 = Conn(server)
    await sb2.hello("bob", bob.pk)
    await deliver(bob, *sb2.writer.messages())

    printed = capsys.readouterr().out
    assert "while you were offline" in printed
    assert "[received] alice: are you there?" in printed


async def test_online_message_round_trip(server, make_client, capsys):
    alice, bob = make_client("alice"), make_client("bob")
    sa, sb = Conn(server), Conn(server)
    await sa.hello("alice", alice.pk)
    await sb.hello("bob", bob.pk)
    await deliver(alice, last_status(sa))
    await deliver(bob, last_status(sb))

    out = FakeWriter()
    await alice.send_to(out, "bob", {"text": "hi bob"})
    sa.reader.feed(out.messages()[0])
    await settle()
    await deliver(bob, sb.writer.messages()[-1])

    printed = capsys.readouterr().out
    assert "[received] alice: hi bob" in printed
    assert "while you were offline" not in printed


async def test_trusted_key_detects_evil_server(server, make_client, capsys):
    server.isEvil = True
    alice, bob = make_client("alice"), make_client("bob")
    alice.trusted["bob"] = bob.pk                           # pinned beforehand
    sa, sb = Conn(server), Conn(server)
    await sa.hello("alice", alice.pk)
    await sb.hello("bob", bob.pk)

    await deliver(alice, last_status(sa))                   # server shows EVIL_PK for bob

    assert "WARNING: bob's key CHANGED" in capsys.readouterr().out
    w = FakeWriter()
    await alice.send_to(w, "bob", {"text": "secret"})
    assert w.messages() == []                               # send is refused