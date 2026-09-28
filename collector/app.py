from db import get_connection
from db import insert_event  

conn = get_connection ()

print("Kapcsolódva a PostgreSQL-hez!")

insert_event(
    source_ip="1.2.3.4",
    source_port=45123,
    destination_port=5432,
    protocol="TCP",
    event_type="connection_attempt",
)

print("Teszt elmentve")

conn.close()


    