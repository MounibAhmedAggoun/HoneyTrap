
import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 2222
    max_connections: int = 50
    timeout: float = 30.0
    storage_backend: str = "jsonl"
    storage_path: str = "data/events.jsonl"
    retention_days: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.host, str):
            raise ValueError("host must be a string.")

        if self.host != "127.0.0.1":
            raise ValueError("HoneyTrap v0.1 is restricted to localhost.")

        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Port must be an integer between 1 and 65535.")

        if (
            type(self.max_connections) is not int
            or self.max_connections < 1
        ):
            raise ValueError("max_connections must be a positive integer.")

        if isinstance(self.timeout, bool) or not isinstance(
            self.timeout, (int, float)
        ):
            raise ValueError("timeout must be a positive finite number.")

        try:
            valid_timeout = math.isfinite(self.timeout) and self.timeout > 0
        except OverflowError:
            valid_timeout = False

        if not valid_timeout:
            raise ValueError("timeout must be a positive finite number.")

        if self.storage_backend not in ("jsonl", "sqlite"):
            raise ValueError("storage_backend must be 'jsonl' or 'sqlite'.")

        if not isinstance(self.storage_path, str) or not self.storage_path.strip():
            raise ValueError("storage_path must be a non-empty string.")

        if self.retention_days is not None and (
            type(self.retention_days) is not int or self.retention_days < 1
        ):
            raise ValueError("retention_days must be a positive integer or None.")