# PortPulse

A PortPulse több TCP portot figyel, az első beérkező adatból megpróbálja felismerni
az eseményt, majd PostgreSQL-be menti. A külön frontend image egy egyszerű élő
dashboardot szolgál ki; az API és a collector ugyanabból a backend image-ből fut.

## Felépítés

```text
Internet -> nyitott csaliportok -> collector ----> PostgreSQL
Internet -> UFW által blokkolt portok -> firewall -> API -> frontend
```

- `collector/listener.py`: a többportos TCP collector
- `collector/ufw_ingester.py`: a blokkolt UFW események kötegelt beolvasója
- `collector/detector.py`: egyszerű, magyarázható bot- és kockázati pontozás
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

Az API 20-as oldalakat ad a frontendnek. A keresés szerveroldali, ezért a teljes
adatbázisban keres, nem csak az éppen megjelenített sorok között.

## UFW események megfigyelése

A zárt portokra érkező próbálkozásokhoz nem kell minden portot kinyitni. Kapcsold
be az UFW naplózását a VPS-en:

```bash
sudo ufw logging on
sudo tail -f /var/log/ufw.log
```

A `firewall` konténer a host `/var/log` könyvtárát csak olvashatóan kapja meg.
Az `ufw.log` pozícióját az adatbázisban tárolja, így újraindítás után nem importálja
újra ugyanazokat a sorokat. Első induláskor legfeljebb az utolsó 1 MiB-ot olvassa
be; ez az `UFW_INITIAL_TAIL_BYTES` értékkel állítható.

Az Ubuntu/Debian `adm` csoportjának GID-je rendszerint 4, de telepítés előtt
ellenőrizd:

```bash
getent group adm
```

Ha más számot kapsz, írd a VPS-en lévő `.env` fájlba:

```dotenv
UFW_LOG_GID=AZ_ITT_KAPOTT_SZAM
```

A bot-pontszám heurisztika, nem bizonyíték. A `detector.py` minden pont mellé
emberileg olvasható indokot is ment; a dashboardon a pontszám fölé állva ez
megjelenik. Tipikus szolgáltatásport, TCP SYN, protokoll-banner és ismert webes
keresési útvonal emeli a pontszámot.

A pontozás két részből áll:

- az eseménypontozás az adott kapcsolatot vizsgálja (`/.env`, webes crawler,
  Redis/MongoDB parancs, protokoll-banner);
- a viselkedéspontozás az adott IP elmúlt 5 percét vizsgálja. Sok különböző
  célport esetén `port_scanner`, sok SSH-eseménynél `brute_force` címkét ad.

A kettőt az API válaszadáskor összefésüli, ezért a pontszám képes követni az IP
aktuális aktivitását anélkül, hogy a régi adatbázis-rekordokat átírná.

## Dashboard és API

A dashboard tartalmaz 24 órás idővonalat, port/IP/eseménytípus toplistát,
10 másodpercenként frissülő eseményfolyamot és külön UFW/listener jelölést.
Egy forrás IP-re kattintva megnyílik a lapozható IP-adatlap a teljes eltárolt
aktivitási előzménnyel.

- `GET /api/events?page=1&page_size=20&q=`: lapozott eseményfolyam
- `GET /api/stats`: összesítések, idővonal és toplisták
- `GET /api/sources/<ip>?page=1&page_size=20`: IP-adatlap és előzmények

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
- `backend`: egy backend image készül, a `collector`, `api` és `firewall` indul újra;
- `both`: mindkét image elkészül és mind a négy service frissül.

A pipeline nem futtat globális `docker system prune` parancsot. Csak a
`project=portpulse` címkével ellátott, már nem használt image-eket takarítja, a
tömörített átviteli fájlokat pedig siker és hiba esetén is eltávolítja.

## Gyors Python-teszt

```bash
cd collector
python -m unittest discover -p 'test_*.py'
```
