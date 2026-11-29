import json
import os
import stat
from pathlib import Path

import pytest

from helpers import FakeWriter, decrypt_from, deliver, encrypt_for, keypair


# ====================== crypto / identity helpers ======================

def test_fingerprint_format(client):
    _, pk = keypair()
    parts = client.fingerprint(pk).split(" ")

    assert len(parts) == 8
    assert all(len(p) == 4 for p in parts)
    int("".join(parts), 16)  # valid hex


def test_fingerprint_is_deterministic_and_key_specific(client):
    _, pk1 = keypair()
    _, pk2 = keypair()

    assert client.fingerprint(pk1) == client.fingerprint(pk1)
    assert client.fingerprint(pk1) != client.fingerprint(pk2)


def test_safety_number_is_symmetric(client):
    _, pk1 = keypair()
    _, pk2 = keypair()

    number = client.safety_number(pk1, pk2)
    assert number == client.safety_number(pk2, pk1)
    parts = number.split(" ")
    assert len(parts) == 6 and all(len(p) == 5 for p in parts)


def test_load_or_create_key_persists(client):
    first = client.load_or_create_key("carol")
    second = client.load_or_create_key("carol")

    assert bytes(first) == bytes(second)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions only")
def test_key_file_is_owner_only(client):
    client.load_or_create_key("carol")

    assert stat.S_IMODE(os.stat("carol.key").st_mode) == 0o600


# ====================== trust + group persistence ======================

def test_load_trusted_missing_file(client):
    assert client.load_trusted() == {}


def test_load_trusted_corrupt_file(client, capsys):
    Path(client.TRUST_FILE).write_text("{nope")

    assert client.load_trusted() == {}
    assert "corrupted" in capsys.readouterr().out


def test_trusted_round_trip(client):
    client.trusted["bob"] = "pk-bob"
    client.save_trusted()

    assert client.load_trusted() == {"bob": "pk-bob"}


def test_load_groups_missing_file(client):
    assert client.load_groups() == {}


@pytest.mark.parametrize("content", ["{nope", "[1, 2]", '{"g": 5}'])
def test_load_groups_corrupt_variants(client, content, capsys):
    Path(client.GROUPS_FILE).write_text(content)

    assert client.load_groups() == {}
    assert "corrupted" in capsys.readouterr().out


def test_groups_round_trip_and_sorted_on_disk(client):
    client.groups["g"] = {"bob", "alice"}
    client.save_groups()

    assert json.loads(Path(client.GROUPS_FILE).read_text()) == {"g": ["alice", "bob"]}
    assert client.load_groups() == {"g": {"alice", "bob"}}


# ====================== send_to / send_group ======================

async def test_send_to_encrypts_for_recipient(client, bob_keys):
    skb, pkb = bob_keys
    client.peers["bob"] = pkb
    client.online.add("bob")
    w = FakeWriter()

    await client.send_to(w, "bob", {"text": "hi"})

    [m] = w.messages()
    assert (m["type"], m["from"], m["to"]) == ("msg", "alice", "bob")
    assert decrypt_from(skb, client.pk, m["body"]) == {"text": "hi"}


async def test_send_to_refuses_when_trusted_key_changed(client, bob_keys, capsys):
    _, pkb = bob_keys
    _, other = keypair()
    client.peers["bob"] = pkb
    client.trusted["bob"] = other
    w = FakeWriter()

    await client.send_to(w, "bob", {"text": "hi"})

    assert w.messages() == []
    assert "refusing to send to bob" in capsys.readouterr().out


async def test_send_to_offline_user_prints_queued_note(client, bob_keys, capsys):
    _, pkb = bob_keys
    client.peers["bob"] = pkb          # known but not in client.online
    w = FakeWriter()

    await client.send_to(w, "bob", {"text": "hi"})

    assert len(w.messages()) == 1
    assert "offline, message queued" in capsys.readouterr().out


async def test_send_to_online_user_has_no_queued_note(client, bob_keys, capsys):
    _, pkb = bob_keys
    client.peers["bob"] = pkb
    client.online.add("bob")

    await client.send_to(FakeWriter(), "bob", {"text": "hi"})

    assert "queued" not in capsys.readouterr().out


async def test_send_group_encrypts_for_each_member_except_self(client, bob_keys):
    skb, pkb = bob_keys
    skc, pkc = keypair()
    client.peers.update(bob=pkb, carol=pkc)
    client.online.update({"bob", "carol"})
    client.groups["g"] = {"alice", "bob", "carol"}
    w = FakeWriter()

    await client.send_group(w, "g", "hello")

    sent = {m["to"]: m for m in w.messages()}
    assert set(sent) == {"bob", "carol"}
    expected = {"group": "g", "members": ["alice", "bob", "carol"], "text": "hello"}
    assert decrypt_from(skb, client.pk, sent["bob"]["body"]) == expected
    assert decrypt_from(skc, client.pk, sent["carol"]["body"]) == expected


async def test_send_group_skips_unknown_members(client, bob_keys, capsys):
    _, pkb = bob_keys
    client.peers["bob"] = pkb
    client.online.add("bob")
    client.groups["g"] = {"alice", "bob", "dave"}
    w = FakeWriter()

    await client.send_group(w, "g", "hello")

    assert [m["to"] for m in w.messages()] == ["bob"]
    out = capsys.readouterr().out
    assert "dave" in out and "skipped" in out


# ====================== handle_inner ======================

def test_direct_message_is_printed(client, capsys):
    client.handle_inner("bob", {"text": "hey"})

    assert "[received] bob: hey" in capsys.readouterr().out


def test_group_message_creates_and_persists_group(client, capsys):
    client.handle_inner("bob", {"group": "g", "members": ["alice", "bob"], "text": "yo"})

    out = capsys.readouterr().out
    assert client.groups["g"] == {"alice", "bob"}
    assert "you were added to group #g" in out
    assert "[#g] bob: yo" in out
    assert client.load_groups() == {"g": {"alice", "bob"}}


def test_group_message_from_non_member_is_ignored(client, capsys):
    client.groups["g"] = {"alice", "bob"}

    client.handle_inner(
        "mallory", {"group": "g", "members": ["alice", "bob", "mallory"], "text": "x"}
    )

    assert client.groups["g"] == {"alice", "bob"}
    assert "ignored" in capsys.readouterr().out


def test_unknown_group_from_sender_outside_member_list_is_dropped(client, capsys):
    client.handle_inner("mallory", {"group": "g", "members": ["alice"], "text": "x"})

    assert "g" not in client.groups
    assert capsys.readouterr().out == ""


def test_membership_update_is_applied(client):
    client.groups["g"] = {"alice", "bob"}

    client.handle_inner(
        "bob", {"group": "g", "members": ["alice", "bob", "carol"], "text": "added carol"}
    )

    assert client.groups["g"] == {"alice", "bob", "carol"}


def test_being_removed_deletes_group_locally(client, capsys):
    client.groups["g"] = {"alice", "bob"}

    client.handle_inner("bob", {"group": "g", "members": ["bob"], "text": "bob removed alice"})

    assert "g" not in client.groups
    assert "you were removed from group #g" in capsys.readouterr().out


def test_removal_from_group_is_persisted(client):
    client.groups["g"] = {"alice", "bob"}
    client.save_groups()

    client.handle_inner("bob", {"group": "g", "members": ["bob"], "text": "bob removed alice"})

    assert client.load_groups() == {}


# ====================== receive() ======================

async def test_user_status_updates_peers_and_online(client, bob_keys, capsys):
    _, pkb = bob_keys
    _, pkc = keypair()

    await deliver(client, {
        "type": "user_status",
        "users": {"alice": client.pk, "bob": pkb},
        "offline": {"carol": pkc},
    })

    assert client.peers == {"bob": pkb, "carol": pkc}   # self excluded
    assert client.online == {"bob"}
    out = capsys.readouterr().out
    assert "online: bob" in out
    assert "offline: carol" in out


async def test_user_status_warns_when_trusted_key_changes(client, bob_keys, capsys):
    _, new_pk = bob_keys
    _, old_pk = keypair()
    client.trusted["bob"] = old_pk

    await deliver(client, {"type": "user_status", "users": {"bob": new_pk}, "offline": {}})

    out = capsys.readouterr().out
    assert "WARNING: bob's key CHANGED" in out
    assert client.fingerprint(old_pk) in out
    assert client.fingerprint(new_pk) in out


async def test_incoming_message_is_decrypted_and_printed(client, bob_keys, capsys):
    skb, pkb = bob_keys
    client.peers["bob"] = pkb
    body = encrypt_for(skb, client.pk, {"text": "hello alice"})

    await deliver(client, {"type": "msg", "from": "bob", "to": "alice", "body": body})

    assert "[received] bob: hello alice" in capsys.readouterr().out


async def test_offline_message_shows_timestamp_banner(client, bob_keys, capsys):
    skb, pkb = bob_keys
    client.peers["bob"] = pkb
    body = encrypt_for(skb, client.pk, {"text": "while you were away"})

    await deliver(client, {
        "type": "msg", "from": "bob", "to": "alice", "body": body,
        "timestamp": 1700000000, "offline": True,
    })

    out = capsys.readouterr().out
    assert "while you were offline" in out
    assert "2023-11-" in out
    assert "[received] bob: while you were away" in out


async def test_forged_message_fails_authentication(client, bob_keys, capsys):
    _, pkb = bob_keys
    skm, _ = keypair()                      # Mallory's key, claiming to be Bob
    client.peers["bob"] = pkb
    body = encrypt_for(skm, client.pk, {"text": "i am bob"})

    await deliver(client, {"type": "msg", "from": "bob", "to": "alice", "body": body})

    out = capsys.readouterr().out
    assert "failed authentication" in out
    assert "i am bob" not in out


async def test_message_from_unknown_sender_is_reported(client, capsys):
    await deliver(client, {"type": "msg", "from": "ghost", "to": "alice", "body": "AAAA"})

    assert "no known key for ghost" in capsys.readouterr().out


async def test_server_notice_is_printed(client, capsys):
    await deliver(client, {"type": "notice", "body": "name already taken"})

    assert "[received from server] name already taken" in capsys.readouterr().out


async def test_receive_exits_chat_when_connection_closes(client):
    await deliver(client)

    assert client.exit_calls == [True]


# ====================== slash commands ======================

async def test_fingerprint_command(client, capsys):
    await client.handle_chat_command("/fingerprint", FakeWriter())

    assert client.fingerprint(client.pk) in capsys.readouterr().out


async def test_verify_command_shows_both_fingerprints(client, bob_keys, capsys):
    _, pkb = bob_keys
    client.peers["bob"] = pkb

    await client.handle_chat_command("/verify bob", FakeWriter())

    out = capsys.readouterr().out
    assert client.fingerprint(client.pk) in out
    assert client.fingerprint(pkb) in out


async def test_verify_unknown_client(client, capsys):
    await client.handle_chat_command("/verify nobody", FakeWriter())

    assert "unknown client: nobody" in capsys.readouterr().out


async def test_trust_command_pins_and_persists_key(client, bob_keys):
    _, pkb = bob_keys
    client.peers["bob"] = pkb

    await client.handle_chat_command("/trust bob", FakeWriter())

    assert client.trusted["bob"] == pkb
    assert client.load_trusted() == {"bob": pkb}


async def test_trust_unknown_client(client, capsys):
    await client.handle_chat_command("/trust nobody", FakeWriter())

    assert client.trusted == {}
    assert "unknown client: nobody" in capsys.readouterr().out


async def test_groups_command(client, capsys):
    await client.handle_chat_command("/groups", FakeWriter())
    assert "no groups" in capsys.readouterr().out

    client.groups["team"] = {"bob", "alice"}
    await client.handle_chat_command("/groups", FakeWriter())
    assert "team: alice, bob" in capsys.readouterr().out


async def test_unrecognized_command_is_forwarded_to_server(client):
    w = FakeWriter()

    await client.handle_chat_command("/list", w)

    assert w.messages() == [{"type": "chat_command", "from": "alice", "cmd": "list"}]


async def test_quit_closes_writer_and_exits(client):
    w = FakeWriter()

    await client.handle_chat_command("/quit", w)

    assert w.closed
    assert client.exit_calls == [True]


async def test_trust_command_preserves_name_case(client, bob_keys):
    _, pkb = bob_keys
    client.peers["Bob"] = pkb

    await client.handle_chat_command("/trust Bob", FakeWriter())

    assert client.trusted.get("Bob") == pkb


async def test_verify_without_argument_does_not_crash(client):
    await client.handle_chat_command("/verify", FakeWriter())


# ====================== /group ======================

async def test_group_create(client, bob_keys):
    skb, pkb = bob_keys
    client.peers["bob"] = pkb
    client.online.add("bob")
    w = FakeWriter()

    await client.group_command(["create", "team", "bob"], w)

    assert client.groups["team"] == {"alice", "bob"}
    assert client.load_groups() == {"team": {"alice", "bob"}}
    [m] = w.messages()
    assert m["to"] == "bob"
    assert decrypt_from(skb, client.pk, m["body"]) == {
        "group": "team",
        "members": ["alice", "bob"],
        "text": "alice created the group",
    }


async def test_group_create_with_unknown_user_is_rejected(client, capsys):
    w = FakeWriter()

    await client.group_command(["create", "team", "ghost"], w)

    assert "team" not in client.groups
    assert w.messages() == []
    assert "ghost" in capsys.readouterr().out


async def test_group_create_without_users_is_rejected(client):
    await client.group_command(["create", "team"], FakeWriter())

    assert "team" not in client.groups


async def test_group_add_notifies_everyone_including_new_member(client, bob_keys):
    _, pkb = bob_keys
    _, pkc = keypair()
    client.peers.update(bob=pkb, carol=pkc)
    client.online.update({"bob", "carol"})
    client.groups["team"] = {"alice", "bob"}
    w = FakeWriter()

    await client.group_command(["add", "team", "carol"], w)

    assert client.groups["team"] == {"alice", "bob", "carol"}
    assert client.load_groups()["team"] == {"alice", "bob", "carol"}
    assert {m["to"] for m in w.messages()} == {"bob", "carol"}


async def test_group_add_unknown_user(client, capsys):
    client.groups["team"] = {"alice"}

    await client.group_command(["add", "team", "ghost"], FakeWriter())

    assert client.groups["team"] == {"alice"}
    assert "unknown user: ghost" in capsys.readouterr().out


async def test_group_remove_tells_removed_member_they_are_out(client, bob_keys):
    skb, pkb = bob_keys
    skc, pkc = keypair()
    client.peers.update(bob=pkb, carol=pkc)
    client.online.update({"bob", "carol"})
    client.groups["team"] = {"alice", "bob", "carol"}
    w = FakeWriter()

    await client.group_command(["remove", "team", "carol"], w)

    assert client.groups["team"] == {"alice", "bob"}
    sent = {m["to"]: m for m in w.messages()}
    assert set(sent) == {"bob", "carol"}
    inner = decrypt_from(skc, client.pk, sent["carol"]["body"])
    assert inner["members"] == ["alice", "bob"]          # carol no longer listed
    assert inner["text"] == "alice removed carol"


async def test_group_leave(client, bob_keys):
    skb, pkb = bob_keys
    client.peers["bob"] = pkb
    client.online.add("bob")
    client.groups["team"] = {"alice", "bob"}
    w = FakeWriter()

    await client.group_command(["leave", "team"], w)

    assert "team" not in client.groups
    assert client.load_groups() == {}
    [m] = w.messages()
    inner = decrypt_from(skb, client.pk, m["body"])
    assert inner == {"group": "team", "members": ["bob"], "text": "alice left"}


async def test_group_command_on_group_you_are_not_in(client, capsys):
    await client.group_command(["add", "nope", "bob"], FakeWriter())

    assert "you are not in group nope" in capsys.readouterr().out


@pytest.mark.parametrize("args", [[], ["create"], ["add", "team"]])
async def test_group_command_usage(client, args, capsys):
    client.groups["team"] = {"alice"}

    await client.group_command(args, FakeWriter())

    assert "usage" in capsys.readouterr().out