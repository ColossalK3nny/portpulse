import logging
import os
import signal
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from detector import classify_event, service_for_port


DEFAULT_PORTS = "9001,9002,1433,1443,3306,3389,6379,8080,8443"
HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "PATCH",
}


def positive_int_from_env(name, default, minimum=1, maximum=None):
    """Read and validate a positive integer setting."""
    raw_value = os.getenv(name, str(default))

    try:
        value = int(raw_value)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer, got {raw_value!r}") from error

    if value < minimum or (maximum is not None and value > maximum):
        upper_bound = f" and at most {maximum}" if maximum is not None else ""
        raise ValueError(
            f"{name} must be at least {minimum}{upper_bound}, got {value}"
        )

    return value


def parse_ports(value):
    """Convert a comma-separated setting into unique, validated TCP ports."""
    ports = []
    seen = set()

    for item in value.split(","):
        item = item.strip()
        if not item:
            continue

        try:
            port = int(item)
        except ValueError as error:
            raise ValueError(f"Invalid port value: {item!r}") from error

        if not 1 <= port <= 65535:
            raise ValueError(f"Port must be between 1 and 65535: {port}")

        if port not in seen:
            ports.append(port)
            seen.add(port)

    if not ports:
        raise ValueError("LISTENER_PORTS must contain at least one port")

    return ports


HOST = os.getenv("LISTENER_HOST", "0.0.0.0")
PORTS = parse_ports(os.getenv("LISTENER_PORTS", DEFAULT_PORTS))
READ_TIMEOUT_SECONDS = float(os.getenv("READ_TIMEOUT_SECONDS", "2.0"))
MAX_PAYLOAD_BYTES = positive_int_from_env(
    "MAX_PAYLOAD_BYTES", 4096, maximum=65536
)
MAX_CLIENT_WORKERS = positive_int_from_env(
    "MAX_CLIENT_WORKERS", 32, maximum=512
)
MAX_PENDING_CLIENTS = positive_int_from_env(
    "MAX_PENDING_CLIENTS", 64, minimum=0, maximum=4096
)
LISTEN_BACKLOG = positive_int_from_env("LISTEN_BACKLOG", 128, maximum=4096)


logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(threadName)s %(message)s",
)
LOGGER = logging.getLogger("portpulse.collector")


def parse_payload(raw_data):
    """Recognize the small protocol subset supported by the MVP."""
    service = None
    event_type = "connection_attempt"
    action = None
    target = None

    if not raw_data:
        return service, event_type, action, target

    lines = raw_data.splitlines()
    if not lines:
        return service, event_type, action, target

    first_line = lines[0]
    parts = first_line.split()

    if len(parts) >= 3:
        possible_action = parts[0].upper()
        possible_target = parts[1]
        possible_protocol = parts[2]

        if (
            possible_action in HTTP_METHODS
            and possible_protocol.startswith("HTTP/")
        ):
            return "HTTP", "http_request", possible_action, possible_target

    if first_line.startswith("SSH-"):
        return "SSH", "protocol_banner", None, None

    return service, event_type, action, target


def handle_client(client_socket, client_address, port):
    """Read one bounded payload and persist the observed event."""
    # Import here so the pure parser tests do not require a running DB driver.
    from db import insert_event

    source_ip, source_port = client_address

    with client_socket:
        client_socket.settimeout(READ_TIMEOUT_SECONDS)

        try:
            data = client_socket.recv(MAX_PAYLOAD_BYTES)
        except socket.timeout:
            data = b""
        except OSError as error:
            LOGGER.warning(
                "[%s] read failed for %s:%s: %s",
                port,
                source_ip,
                source_port,
                error,
            )
            data = b""

        # PostgreSQL TEXT cannot store NUL bytes, so keep them visible as text.
        raw_data = data.decode("utf-8", errors="replace").replace("\x00", "\\x00")
        service, event_type, action, target = parse_payload(raw_data)
        service = service or service_for_port(port)
        risk_score, bot_category, score_reasons = classify_event(
            source_kind="listener",
            destination_port=port,
            event_type=event_type,
            target=target,
            raw_data=raw_data,
        )

        LOGGER.info(
            "[%s] %s:%s service=%s event=%s action=%s target=%s",
            port,
            source_ip,
            source_port,
            service,
            event_type,
            action,
            target,
        )

        try:
            insert_event(
                source_ip=source_ip,
                source_port=source_port,
                destination_port=port,
                protocol="TCP",
                event_type=event_type,
                service=service,
                action=action,
                target=target,
                raw_data=raw_data or None,
                risk_score=risk_score,
                bot_category=bot_category,
                score_reasons=score_reasons,
            )
        except Exception:
            LOGGER.exception(
                "[%s] database write failed for %s:%s",
                port,
                source_ip,
                source_port,
            )


def handle_client_with_capacity(
    capacity,
    client_socket,
    client_address,
    port,
):
    """Always return one capacity slot after a client has been handled."""
    try:
        handle_client(client_socket, client_address, port)
    finally:
        capacity.release()


def listen_on_port(port, stop_event, executor, capacity):
    """Listen on one port until shutdown is requested."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.settimeout(1.0)
            server_socket.bind((HOST, port))
            server_socket.listen(LISTEN_BACKLOG)
            LOGGER.info("[%s] listening on %s:%s", port, HOST, port)

            while not stop_event.is_set():
                try:
                    client_socket, client_address = server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if stop_event.is_set():
                        break
                    LOGGER.exception("[%s] accept failed", port)
                    break

                if not capacity.acquire(blocking=False):
                    LOGGER.warning(
                        "[%s] client limit reached; dropping %s:%s",
                        port,
                        client_address[0],
                        client_address[1],
                    )
                    client_socket.close()
                    continue

                try:
                    executor.submit(
                        handle_client_with_capacity,
                        capacity,
                        client_socket,
                        client_address,
                        port,
                    )
                except RuntimeError:
                    capacity.release()
                    client_socket.close()
                    if not stop_event.is_set():
                        LOGGER.exception("[%s] could not schedule client", port)
                    break
    except OSError:
        LOGGER.exception("[%s] listener could not start", port)


def main():
    stop_event = threading.Event()
    capacity = threading.BoundedSemaphore(
        MAX_CLIENT_WORKERS + MAX_PENDING_CLIENTS
    )

    def request_stop(signum=None, _frame=None):
        if signum is not None:
            LOGGER.info("received signal %s; shutting down", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    LOGGER.info("PortPulse collector starting; ports=%s", PORTS)

    with ThreadPoolExecutor(
        max_workers=MAX_CLIENT_WORKERS,
        thread_name_prefix="client",
    ) as executor:
        listener_threads = [
            threading.Thread(
                target=listen_on_port,
                args=(port, stop_event, executor, capacity),
                name=f"listener-{port}",
            )
            for port in PORTS
        ]

        for thread in listener_threads:
            thread.start()

        while any(thread.is_alive() for thread in listener_threads):
            for thread in listener_threads:
                thread.join(timeout=0.5)

        stop_event.set()

    LOGGER.info("PortPulse collector stopped")


if __name__ == "__main__":
    main()
