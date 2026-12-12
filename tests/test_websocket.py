import base64
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import database
from app.main import app, manager

ALICE_ID = "AAAAAAAAAAAA"
BOB_ID = "BBBBBBBBBBBB"
IV = base64.b64encode(b"n" * 12).decode()
CIPHERTEXT = base64.b64encode(b"encrypted test payload").decode()


@pytest.fixture
def client():
    manager.connections.clear()
    with TestClient(app) as test_client:
        yield test_client
    manager.connections.clear()


def register(client, user_id, nickname):
    response = client.post("/api/register", json={
        "user_id": user_id,
        "nickname": nickname,
        "password": "correct horse battery staple",
        "public_key": base64.b64encode((nickname + " public key").encode()).decode(),
    })
    assert response.status_code == 201
    return response.json()


def create_direct_chat(client, alice, bob):
    response = client.post(
        "/api/chats",
        headers={"Authorization": "Bearer " + alice["token"]},
        json={"kind": "direct", "member_ids": [bob["user"]["user_id"]]},
    )
    assert response.status_code == 201
    return response.json()["chat"]


def authenticate(websocket, token):
    websocket.send_json({"type": "auth", "token": token})
    ready = websocket.receive_json()
    assert ready["type"] == "ready"
    return ready


def make_message(chat_id, message_id=None):
    return {
        "type": "message",
        "chat_id": chat_id,
        "message_id": message_id or str(uuid4()),
        "envelopes": [
            {"recipient_id": ALICE_ID, "iv": IV, "ciphertext": CIPHERTEXT},
            {"recipient_id": BOB_ID, "iv": IV, "ciphertext": CIPHERTEXT},
        ],
    }


def create_pair_and_chat(client):
    alice = register(client, ALICE_ID, "Алиса")
    bob = register(client, BOB_ID, "Боб")
    chat = create_direct_chat(client, alice, bob)
    return alice, bob, chat


def test_register_and_create_chat(client):
    alice = register(client, ALICE_ID, "Alice")
    bob = register(client, BOB_ID, "Bob")

    chat = create_direct_chat(client, alice, bob)

    assert {member["user_id"] for member in chat["members"]} == {ALICE_ID, BOB_ID}


def test_send_stored_ack_and_duplicate_message_id_is_idempotent(client):
    alice, bob, chat = create_pair_and_chat(client)
    message = make_message(chat["chat_id"])

    with client.websocket_connect("/ws") as bob_socket:
        authenticate(bob_socket, bob["token"])
        with client.websocket_connect("/ws") as alice_socket:
            authenticate(alice_socket, alice["token"])
            alice_socket.send_json(message)

            stored = alice_socket.receive_json()
            received = bob_socket.receive_json()
            assert stored == {"type": "stored", "message_id": message["message_id"]}
            assert received["type"] == "message"
            assert received["message_id"] == message["message_id"]

            bob_socket.send_json({"type": "ack", "message_id": message["message_id"]})
            ack = alice_socket.receive_json()
            assert ack == {
                "type": "ack",
                "message_id": message["message_id"],
                "user_id": BOB_ID,
            }

            # Повтор получает подтверждение, но не создает и не выдает копию заново.
            alice_socket.send_json(message)
            assert alice_socket.receive_json()["type"] == "stored"
            assert alice_socket.receive_json() == ack

    assert len(database.get_history(recipient_id=BOB_ID)) == 1
    assert len(database.get_history(recipient_id=ALICE_ID)) == 1


def test_undelivered_message_arrives_after_recipient_reconnects(client):
    alice, bob, chat = create_pair_and_chat(client)

    with client.websocket_connect("/ws") as alice_socket:
        authenticate(alice_socket, alice["token"])
        with client.websocket_connect("/ws") as bob_socket:
            authenticate(bob_socket, bob["token"])
        # Боб отключен, сообщение сохраняется на сервере.
        message = make_message(chat["chat_id"])
        alice_socket.send_json(message)
        assert alice_socket.receive_json() == {
            "type": "stored",
            "message_id": message["message_id"],
        }

        with client.websocket_connect("/ws") as reconnected_bob:
            authenticate(reconnected_bob, bob["token"])
            received = reconnected_bob.receive_json()
            assert received["type"] == "message"
            assert received["message_id"] == message["message_id"]
            reconnected_bob.send_json({"type": "ack", "message_id": message["message_id"]})

        assert alice_socket.receive_json() == {
            "type": "ack",
            "message_id": message["message_id"],
            "user_id": BOB_ID,
        }


def test_invalid_websocket_token_closes_with_4401(client):
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws") as websocket:
            websocket.send_json({"type": "auth", "token": "invalid-token"})
            websocket.receive_json()

    assert closed.value.code == 4401


def test_malformed_json_returns_error_and_connection_continues(client):
    alice, bob, chat = create_pair_and_chat(client)
    message = make_message(chat["chat_id"])

    with client.websocket_connect("/ws") as websocket:
        authenticate(websocket, alice["token"])
        websocket.send_text("{malformed json")
        error = websocket.receive_json()
        assert error["type"] == "error"

        websocket.send_json(message)
        assert websocket.receive_json() == {
            "type": "stored",
            "message_id": message["message_id"],
        }

    assert len(database.get_history(recipient_id=BOB_ID, only_undelivered=True)) == 1


def test_baseline_auth_skips_server_history_delivery(client, monkeypatch):
    alice, bob, chat = create_pair_and_chat(client)
    message = make_message(chat["chat_id"])

    with client.websocket_connect("/ws") as alice_socket:
        authenticate(alice_socket, alice["token"])
        alice_socket.send_json(message)
        assert alice_socket.receive_json()["type"] == "stored"

        async def unexpected_history(*args, **kwargs):
            raise AssertionError("deliver_history must be disabled in baseline mode")

        monkeypatch.setattr(manager, "deliver_history", unexpected_history)
        with client.websocket_connect("/ws") as bob_socket:
            bob_socket.send_json({"type": "auth", "token": bob["token"], "baseline": True})
            assert bob_socket.receive_json()["type"] == "ready"

        assert len(database.get_history(recipient_id=BOB_ID, only_undelivered=True)) == 1
