import socket

from db import insert_event


HOST = "0.0.0.0"
PORT = 9000


server_socket = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM,
)

server_socket.bind((HOST, PORT))
server_socket.listen()

print(f"Figyelés a {PORT} porton")


while True:
    client_socket, client_address = server_socket.accept()

    source_ip, source_port = client_address

    print(
        f"Kapcsolódva: {source_ip}:{source_port}"
    )

    insert_event(
        source_ip=source_ip,
        source_port=source_port,
        destination_port=PORT,
        protocol="TCP",
        event_type="connection_attempt",
    )

    client_socket.close()