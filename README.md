# PortPulse

A PortPulse több TCP portot figyel, az első beérkező adatból megpróbálja felismerni
az eseményt, majd PostgreSQL-be menti. A külön frontend image egy egyszerű élő
dashboardot szolgál ki; az API és a collector ugyanabból a backend image-ből fut.

## Felépítés

```text
Internet -> collector -> PostgreSQL
                       -> API -> frontend
```

- `collector/listener.py`: a többportos TCP collector
- `collector/app.py`: csak olvasó HTTP API a dashboardhoz
- `frontend/`: statikus dashboard és Nginx reverse proxy
- `postgres/schema.sql`: új adatbázishoz használható séma
- `docker-compose.yml`: kizárólag a PortPulse szolgáltatásai
- `Jenkinsfile`: külön backend/frontend build és célzott deploy

## Helyi indítás Dockerrel

1. Másold le a környezeti változók mintáját:

   ```bash
   cp .env.example .env
   ```

2. Töltsd ki az adatbázis adatait a `.env` fájlban. Ha a PostgreSQL a Docker
   hoston fut, a `POSTGRES_HOST=host.docker.internal` maradhat.

3. Indítsd el a projektet:

   ```bash
   docker compose -p portpulse up -d --build
   ```

A dashboard alapértelmezetten a `http://localhost:8090` címen érhető el.

## Miért két backend szolgáltatás?

A `collector` és az `api` ugyanazt a backend image-et használja, de más parancsot
futtat. Így csak egyszer kell buildelni, miközben a hálózati listener és a webes
API külön folyamatban marad. Ez megakadályozza, hogy több API worker véletlenül
ugyanazokra a listener portokra próbáljon kapcsolódni.

## Collector beállítások

A figyelt portok vesszővel elválasztva adhatók meg:

```dotenv
LISTENER_PORTS=9001,9002,1433,3306,8080
```

A `MAX_CLIENT_WORKERS` szabja meg, egyszerre hány kapcsolatot dolgozunk fel. A
`MAX_PENDING_CLIENTS` további várakozó helyeket enged. Ha mindkettő betelik, a
collector eldobja az új kapcsolatot ahelyett, hogy korlátlan számú Python threadet
és memóriát használna.

## Jenkins beállítás

A pipeline környezetenként két Jenkins credentialt vár:

- `portpulse-dev-ssh-key`, `portpulse-uat-ssh-key`, `portpulse-prod-ssh-key`
- `portpulse-dev-host`, `portpulse-uat-host`, `portpulse-prod-host`

Az első SSH private key credential, a második secret textként tárolt hostname vagy
IP-cím. A szerveren a `/home/debian/portpulse/.env` fájlt egyszer, kézzel kell
létrehozni. A pipeline ezt szándékosan nem írja felül.

A `COMPONENT` paraméter hatása:

- `frontend`: csak a frontend image készül, csak a `frontend` service indul újra;
- `backend`: egy backend image készül, csak a `collector` és `api` indul újra;
- `both`: mindkét image elkészül és mindhárom service frissül.

A pipeline nem futtat globális `docker system prune` parancsot. Csak a
`project=portpulse` címkével ellátott, már nem használt image-eket takarítja, a
tömörített átviteli fájlokat pedig siker és hiba esetén is eltávolítja.

## Gyors Python-teszt

```bash
cd collector
python -m unittest test_listener.py
```
