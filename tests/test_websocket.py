import asyncio
import base64
import json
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


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    database.configure(f"sqlite:///{tmp_path_factory.mktemp('websocket') / 'test.db'}")
    manager.connections.clear()
    manager.lock = asyncio.Lock()
    with TestClient(app) as test_client:
        yield test_client
    manager.connections.clear()


@pytest.fixture(autouse=True)
def reset_connections():
    manager.connections.clear()
    manager.lock = asyncio.Lock()
    yield
    manager.connections.clear()



async def _receive_frame(websocket, timeout):
    return await asyncio.wait_for(websocket._send_rx.receive(), timeout=timeout)


def receive_json(websocket, timeout=15):
    try:
        message = websocket.portal.call(_receive_frame, websocket, timeout)
    except TimeoutError as error:
        raise AssertionError(f"Timed out waiting for a WebSocket event after {timeout}s") from error
    websocket._raise_on_close(message)
    return json.loads(message["text"])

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
    ready = receive_json(websocket)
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

            stored = receive_json(alice_socket)
            received = receive_json(bob_socket)
            assert stored == {"type": "stored", "message_id": message["message_id"]}
            assert received["type"] == "message"
            assert received["message_id"] == message["message_id"]

            bob_socket.send_json({"type": "ack", "message_id": message["message_id"]})
            ack = receive_json(alice_socket)
            assert ack == {
                "type": "ack",
                "message_id": message["message_id"],
                "user_id": BOB_ID,
            }

            # Повтор получает подтверждение, но не создает и не выдает копию заново.
            alice_socket.send_json(message)
            assert receive_json(alice_socket)["type"] == "stored"
            assert receive_json(alice_socket) == ack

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
        assert receive_json(alice_socket) == {
            "type": "stored",
            "message_id": message["message_id"],
        }

        with client.websocket_connect("/ws") as reconnected_bob:
            authenticate(reconnected_bob, bob["token"])
            received = receive_json(reconnected_bob)
            assert received["type"] == "message"
            assert received["message_id"] == message["message_id"]
            reconnected_bob.send_json({"type": "ack", "message_id": message["message_id"]})

            # Ответ ждем до выхода из блока: TestClient при выходе отменяет задачу
            # обработчика на сервере, и непрочитанный ack был бы потерян.
            assert receive_json(alice_socket) == {
                "type": "ack",
                "message_id": message["message_id"],
                "user_id": BOB_ID,
            }


def test_invalid_websocket_token_closes_with_4401(client):
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws") as websocket:
            websocket.send_json({"type": "auth", "token": "invalid-token"})
            receive_json(websocket)

    assert closed.value.code == 4401


def test_malformed_json_returns_error_and_connection_continues(client):
    alice, bob, chat = create_pair_and_chat(client)
    message = make_message(chat["chat_id"])

    with client.websocket_connect("/ws") as websocket:
        authenticate(websocket, alice["token"])
        websocket.send_text("{malformed json")
        error = receive_json(websocket)
        assert error["type"] == "error"

        websocket.send_json(message)
        assert receive_json(websocket) == {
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
        assert receive_json(alice_socket)["type"] == "stored"

        async def unexpected_history(*args, **kwargs):
            raise AssertionError("deliver_history must be disabled in baseline mode")

        monkeypatch.setattr(manager, "deliver_history", unexpected_history)
        with client.websocket_connect("/ws") as bob_socket:
            bob_socket.send_json({"type": "auth", "token": bob["token"], "baseline": True})
            assert receive_json(bob_socket)["type"] == "ready"

        assert len(database.get_history(recipient_id=BOB_ID, only_undelivered=True)) == 1
