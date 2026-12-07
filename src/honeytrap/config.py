import math
from dataclasses import dataclass


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 2222
    max_connections: int = 50
    timeout: float = 30.0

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