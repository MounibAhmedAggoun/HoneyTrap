import logging
import socket
import threading

from honeytrap.config import ServerConfig
from honeytrap.event_types import EventType
from honeytrap.events import Event
from honeytrap.session import Session
from honeytrap.stats import ServerStats
from honeytrap.storage import EventStorage, SQLiteEventStorage

logger = logging.getLogger(__name__)


class TCPServer:
    def __init__(
        self,
        config: ServerConfig | None = None,
        storage: EventStorage | SQLiteEventStorage | None = None,
    ):
        self.config = config or ServerConfig()

        self.host = self.config.host
        self.port = self.config.port
        self.max_connections = self.config.max_connections
        self.timeout = self.config.timeout

        self.storage = storage or EventStorage()
        self.stats = ServerStats()

        self.server_socket: socket.socket | None = None
        self.running = False

        self.sessions: dict[str, Session] = {}
        self.events: list[Event] = []

        self._lock = threading.Lock()

    def _record_event(self, event: Event) -> None:
        with self._lock:
            self.events.append(event)

        self.storage.save(event)

    def start(self) -> None:
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(self.max_connections)
        self.server_socket.settimeout(1.0)

        self.running = True

        logger.info("HoneyTrap listening on %s:%s", self.host, self.port)

        try:
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()
                except TimeoutError:
                    continue
                except OSError:
                    if self.running:
                        raise
                    break

                with self._lock:
                    if self.stats.active_connections >= self.max_connections:
                        self.stats.connection_rejected()
                        client_socket.close()
                        continue

                    self.stats.connection_opened()

                thread = threading.Thread(
                    target=self._handle_client,
                    args=(client_socket, client_address),
                    daemon=True,
                )
                thread.start()

        finally:
            self.stop()

    def _handle_client(
        self,
        client_socket: socket.socket,
        client_address: tuple[str, int],
    ) -> None:
        session = Session(
            client_ip=client_address[0],
            client_port=client_address[1],
        )

        with self._lock:
            self.sessions[session.session_id] = session

        self._record_event(
            Event(
                event_type=EventType.CONNECTION_OPENED,
                session_id=session.session_id,
                details={
                    "client_ip": session.client_ip,
                    "client_port": session.client_port,
                },
            )
        )

        client_socket.settimeout(self.timeout)

        try:
            while self.running:
                try:
                    data = client_socket.recv(1024)
                except TimeoutError:
                    break

                if not data:
                    break

        except OSError as exc:
            logger.debug("Connection error: %s", exc)

        finally:
            client_socket.close()

            with self._lock:
                session.close()
                duration = session.duration
                self.stats.connection_closed()

            self._record_event(
                Event(
                    event_type=EventType.CONNECTION_CLOSED,
                    session_id=session.session_id,
                    details={"duration": duration},
                )
            )

    def snapshot_live_state(self) -> dict:
        with self._lock:
            sessions = [
                {
                    "session_id": session.session_id,
                    "client_ip": session.client_ip,
                    "client_port": session.client_port,
                    "connected_at": session.connected_at.isoformat(),
                    "disconnected_at": (
                        session.disconnected_at.isoformat()
                        if session.disconnected_at
                        else None
                    ),
                    "duration": session.duration,
                    "is_active": session.is_active,
                }
                for session in self.sessions.values()
            ]

            events = [event.to_dict() for event in self.events]

            return {
                "stats": self.stats.snapshot(),
                "sessions": sessions,
                "events": events,
            }

    def stop(self) -> None:
        with self._lock:
            if not self.running:
                return

            self.running = False
            server_socket = self.server_socket
            self.server_socket = None

        if server_socket:
            try:
                server_socket.close()
            except OSError:
                pass

        stats = self.stats.snapshot()

        logger.info("HoneyTrap stopped")
        logger.info("Total connections: %s", stats["total_connections"])
        logger.info("Active connections: %s", stats["active_connections"])
        logger.info("Rejected connections: %s", stats["rejected_connections"])