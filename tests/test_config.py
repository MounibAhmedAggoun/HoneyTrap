import pytest

from honeytrap.config import ServerConfig


def test_default_config():
    config = ServerConfig()

    assert config.host == "127.0.0.1"
    assert config.port == 2222
    assert config.max_connections == 50
    assert config.timeout == 30.0


def test_custom_config():
    config = ServerConfig(port=8080, max_connections=10, timeout=5.0)

    assert config.port == 8080
    assert config.max_connections == 10
    assert config.timeout == 5.0


def test_non_localhost_rejected():
    with pytest.raises(ValueError):
        ServerConfig(host="0.0.0.0")


def test_invalid_port_rejected():
    with pytest.raises(ValueError):
        ServerConfig(port=70000)


def test_zero_connections_rejected():
    with pytest.raises(ValueError):
        ServerConfig(max_connections=0)


def test_invalid_timeout_rejected():
    with pytest.raises(ValueError):
        ServerConfig(timeout=0)


def test_config_is_immutable():
    config = ServerConfig()

    with pytest.raises(AttributeError):
        config.port = 8080

def test_minimum_valid_port():
    config = ServerConfig(port=1)

    assert config.port == 1


def test_maximum_valid_port():
    config = ServerConfig(port=65535)

    assert config.port == 65535


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_out_of_range_ports_rejected(port):
    with pytest.raises(ValueError):
        ServerConfig(port=port)


@pytest.mark.parametrize("connections", [0, -1])
def test_invalid_connection_limits_rejected(connections):
    with pytest.raises(ValueError):
        ServerConfig(max_connections=connections)


@pytest.mark.parametrize("timeout", [0, -1, -0.5])
def test_non_positive_timeouts_rejected(timeout):
    with pytest.raises(ValueError):
        ServerConfig(timeout=timeout)

@pytest.mark.parametrize("port", ["2222", 22.5, True, None])
def test_invalid_port_types_rejected(port):
    with pytest.raises(ValueError):
        ServerConfig(port=port)


@pytest.mark.parametrize("connections", ["10", 2.5, True, None])
def test_invalid_connection_limit_types_rejected(connections):
    with pytest.raises(ValueError):
        ServerConfig(max_connections=connections)


@pytest.mark.parametrize("timeout", ["30", None, True, float("inf"), float("nan")])
def test_invalid_timeout_types_rejected(timeout):
    with pytest.raises(ValueError):
        ServerConfig(timeout=timeout)


def test_non_string_host_rejected():
    with pytest.raises(ValueError):
        ServerConfig(host=None)

def test_extremely_large_timeout_rejected():
    with pytest.raises(ValueError, match="positive finite number"):
        ServerConfig(timeout=10**10000)

def test_default_retention_is_disabled():
    config = ServerConfig()

    assert config.retention_days is None


def test_custom_retention_days():
    config = ServerConfig(retention_days=30)

    assert config.retention_days == 30


@pytest.mark.parametrize("days", [0, -1, True, 1.5, "30"])
def test_invalid_retention_days_rejected(days):
    with pytest.raises(ValueError, match="retention_days"):
        ServerConfig(retention_days=days)