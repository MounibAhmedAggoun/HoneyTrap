import socket
import threading
import time

from honeytrap.config import ServerConfig
from honeytrap.event_types import EventType
from honeytrap.events import Event
from honeytrap.server import TCPServer
from honeytrap.session import Session
from honeytrap.storage import EventStorage


def get_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_server(port, timeout=3):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)

    raise TimeoutError("Server did not start in time")


def test_server_accepts_connection_and_tracks_session():
    port = get_free_port()
    server = TCPServer(config=ServerConfig(port=port))

    thread = threading.Thread(target=server.start, daemon=True)
    thread.start()

    wait_for_server(port)

    client = socket.create_connection(("127.0.0.1", port))
    client.close()

    deadline = time.monotonic() + 3

    while time.monotonic() < deadline:
        if server.sessions and any(not s.is_active for s in server.sessions.values()):
            break
        time.sleep(0.05)

    server.stop()
    thread.join(timeout=3)

    assert len(server.sessions) >= 1
    assert any(not session.is_active for session in server.sessions.values())
    assert any(event.event_type == "connection_opened" for event in server.events)
    assert any(event.event_type == "connection_closed" for event in server.events)


def test_server_stops_cleanly():
    port = get_free_port()
    server = TCPServer(config=ServerConfig(port=port))

    thread = threading.Thread(target=server.start, daemon=True)
    thread.start()

    wait_for_server(port)

    server.stop()
    thread.join(timeout=3)

    assert not server.running
    assert not thread.is_alive()


def test_server_persists_events(tmp_path):
    port = get_free_port()
    storage = EventStorage(tmp_path / "events.jsonl")

    server = TCPServer(
        config=ServerConfig(port=port),
        storage=storage,
    )

    thread = threading.Thread(target=server.start, daemon=True)
    thread.start()

    wait_for_server(port)

    client = socket.create_connection(("127.0.0.1", port))
    client.close()

    deadline = time.monotonic() + 3

    while time.monotonic() < deadline:
        saved_events = storage.load_all()

        if any(event["event_type"] == "connection_closed" for event in saved_events):
            break

        time.sleep(0.05)

    server.stop()
    thread.join(timeout=3)

    saved_events = storage.load_all()

    assert any(event["event_type"] == "connection_opened" for event in saved_events)
    assert any(event["event_type"] == "connection_closed" for event in saved_events)

def test_snapshot_live_state_returns_safe_snapshot(tmp_path):
    storage = EventStorage(tmp_path / "events.jsonl")
    server = TCPServer(storage=storage)

    session = Session(client_ip="127.0.0.1", client_port=50000)
    server.sessions[session.session_id] = session

    event = Event(
        event_type=EventType.CONNECTION_OPENED,
        session_id=session.session_id,
        details={"client_ip": "127.0.0.1"},
    )
    server._record_event(event)

    snapshot = server.snapshot_live_state()

    assert snapshot["stats"] == {
        "total_connections": 0,
        "active_connections": 0,
        "rejected_connections": 0,
    }

    assert len(snapshot["sessions"]) == 1
    assert snapshot["sessions"][0]["session_id"] == session.session_id
    assert snapshot["sessions"][0]["is_active"] is True

    assert snapshot["events"] == [event.to_dict()]

    snapshot["sessions"].clear()
    snapshot["events"].clear()

    assert len(server.sessions) == 1
    assert len(server.events) == 1