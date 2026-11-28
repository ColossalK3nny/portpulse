# PortPulse

A PortPulse hálózati megfigyelő alkalmazás, amely egy kiszolgáló kijelölt TCP-portjaira érkező kapcsolódási kísérleteket gyűjt. A collector az első beérkező adatból megpróbálja azonosítani a protokollt és a kérés típusát. Ha az UFW naplózása aktív, a rendszer a tűzfal által blokkolt próbálkozásokat is feldolgozza. Az eseményeket PostgreSQL-adatbázisban tárolja.

A webes dashboard idővonalon és toplistákon mutatja a forgalmat. Az események forrás-IP, célport és kérési cél alapján kereshetők. A rendszer indoklással ellátott heurisztikus pontszámmal jelzi a portszkennelésre vagy más automatizált tevékenységre utaló mintákat.

## Felépítés

```text
TCP-kapcsolódási kísérletek → collector ─┐
                                        ├→ PostgreSQL → HTTP API → dashboard
UFW által naplózott blokkolások → firewall ┘
```

| Komponens | Feladat |
| --- | --- |
| `collector/listener.py` | Fogadja a TCP-kapcsolatokat a kijelölt portokon és rögzíti az észlelt eseményeket. |
| `collector/ufw_ingester.py` | Kötegelve beolvassa az UFW naplózott blokkolásait. |
| `collector/detector.py` | Címkézi és pontozza az automatizált tevékenységre utaló eseményeket és viselkedési mintákat. |
| `collector/app.py` | Olvasási HTTP API-t biztosít a dashboard számára. |
| `frontend/` | A statikus dashboardot és a hozzá tartozó Nginx-konfigurációt tartalmazza. |
| `postgres/schema.sql` | Az események és a naplóolvasási pozíció tárolásához szükséges adatbázisséma. |
| `docker-compose.yml` | A PortPulse alkalmazásszolgáltatásainak konfigurációja. |
| `jenkinsfile` | A Docker-image-ek buildelését és a kiválasztott komponensek telepítését vezérli. |

A `collector`, az `api` és a `firewall` ugyanabból a backend image-ből indul, külön parancsokkal. A TCP-figyelés, a tűzfalnapló feldolgozása és a HTTP API külön konténerben fut. A frontend saját image-et használ.

## Helyi indítás

A futtatáshoz Docker, Docker Compose és az alkalmazáskonténerekből elérhető PostgreSQL-adatbázis szükséges.

1. A projekt gyökérkönyvtárában hozd létre a helyi konfigurációt.

   ```bash
   cp .env.example .env
   ```

2. A `.env` fájlban add meg a PostgreSQL címét, portját, az adatbázis nevét és a csatlakozási adatokat. Ha az adatbázis a Docker gazdagépén fut, a `POSTGRES_HOST=host.docker.internal` beállítás a gazdagépre mutat. Az adatbázisnak erről az útvonalról is fogadnia kell a kapcsolatokat.

3. Építsd fel az image-eket és indítsd el a szolgáltatásokat.

   ```bash
   docker compose -p portpulse up -d --build
   ```

A dashboard alapértelmezett címe `http://localhost:8090`. A gazdagépen használt port a `.env` fájl `FRONTEND_PORT` változójával állítható.

## Dashboard és API

A dashboard 24 órás idővonalat, célport, forrás-IP és eseménytípus szerinti toplistákat, valamint tíz másodpercenként frissülő eseménylistát jelenít meg. A lista külön jelöli a collector által észlelt kapcsolatokat és az UFW által blokkolt próbálkozásokat.

Az alapértelmezett oldalméret 20 esemény. A keresés szerveroldalon, a tárolt eseményeken fut. Egy forrás-IP kiválasztásával megnyitható az adott cím lapozható aktivitási előzménye.

| Végpont | Funkció |
| --- | --- |
| `GET /api/health` | Az API és az adatbázis-kapcsolat állapotának ellenőrzése. |
| `GET /api/events?page=1&page_size=20&q=` | Lapozható, kereshető eseménylista. |
| `GET /api/stats` | Összesítések, idővonal és toplisták. |
| `GET /api/sources/<ip>?page=1&page_size=20` | Egy forrás-IP eseményei. |

## Események és pontozás

Az eseményszintű pontozás többek között a célportot, a protokollra utaló adatokat és az ismert keresési mintákat vizsgálja. A viselkedésszintű pontozás az adott forrás-IP előző öt percének aktivitásából dolgozik. A rövid időn belül megcélzott sok különböző port például `port_scanner` címkét eredményezhet.

Az API lekérdezéskor egyesíti a két szempontot. A dashboard a pontszám mellett az azt befolyásoló megfigyeléseket is megjeleníti. A címkék vizsgálatra érdemes mintákat jeleznek, a forrás szándékát önmagukban nem igazolják.

## Üzemeltetés

### TCP-figyelés

A collector által figyelt TCP-portokat a `LISTENER_PORTS` változó adja meg, vesszővel elválasztva.

```dotenv
LISTENER_PORTS=9001,9002,1433,3306,8080
```

A `LISTENER_PORTS` a konténeren belüli figyelést szabályozza. A gazdagép felől elérhető portokat a Compose-fájl `ports` szakasza adja meg. Portlista módosításakor mindkét beállítást ellenőrizni kell.

A `MAX_CLIENT_WORKERS` a párhuzamos feldolgozás, a `MAX_PENDING_CLIENTS` a várakozó kapcsolatok felső határát adja meg. Telített feldolgozási kapacitás esetén a collector eldobja az új kapcsolatot.

### UFW-napló feldolgozása

A `firewall` konténer a gazdagép `/var/log` könyvtárát csak olvashatóan csatolja. A feldolgozáshoz a gazdagépen aktív UFW-naplózás és olvasható `/var/log/ufw.log` szükséges. A napló megléte és tartalma a Debian gazdagépen az alábbi parancsokkal ellenőrizhető.

```bash
sudo ufw status verbose
sudo tail -n 30 /var/log/ufw.log
getent group adm
```

A napló olvasásához használt csoportazonosító a `.env` fájlban állítható.

```dotenv
UFW_LOG_GID=4
```

A `4` a szokásos Debian/Ubuntu `adm` csoportazonosító. Eltérés esetén a célgép értékét kell megadni. Az ingester az olvasási pozíciót PostgreSQL-ben tárolja, és újraindítás után onnan folytatja a feldolgozást. Első induláskor alapértelmezés szerint a napló utolsó legfeljebb 1 MiB-ját olvassa be. Ez a határ az `UFW_INITIAL_TAIL_BYTES` változóval módosítható.

### Állapotellenőrzés

A projekt könyvtárából lekérdezhető a konténerek állapota és az egyes komponensek naplója.

```bash
docker compose -p portpulse ps
docker compose -p portpulse logs --tail 100 api
docker compose -p portpulse logs --tail 100 collector
docker compose -p portpulse logs --tail 100 firewall
```

Ha a dashboard betöltődik, de az adatok nem jelennek meg, az API naplója segít az adatbázis-kapcsolat ellenőrzésében. A `POSTGRES_HOST` értékének a konténerekből elérhető PostgreSQL-kiszolgálóra kell mutatnia. Ha csak az UFW-események hiányoznak, a `firewall` naplójában ellenőrizhető a forrásfájl elérése.

## Telepítés Jenkinsből

A pipeline a Git-tároló gyökerében lévő `jenkinsfile` fájlból fut. A Jenkins futtatókörnyezetében Docker, `gzip` és OpenSSH kliens szükséges. A célgépen Docker és Docker Compose fut, a telepítéshez használt `debian` felhasználónak pedig hozzáféréssel kell rendelkeznie ezekhez.

### Hitelesítő adatok és célgép

| Jenkins-azonosító | Típus | Szerep |
| --- | --- | --- |
| `vps-ssh-key` | SSH Username with private key | A telepítéshez használt SSH-kulcs. |
| `portpulse-dev-host` | Secret text | A fejlesztői célgép neve vagy IP-címe. |
| `portpulse-uat-host` | Secret text | A tesztelési célgép neve vagy IP-címe. |
| `portpulse-prod-host` | Secret text | Az éles célgép neve vagy IP-címe. |

Az alkalmazás környezeti változóit a célgépen a `/home/debian/portpulse/.env` fájl tartalmazza. Ezt az első telepítés előtt kell létrehozni. A pipeline az image-eket és a Compose-fájlt továbbítja, a `.env` fájlt a célgépen kezeli az üzemeltető.

### Futtatási paraméterek

A Jenkins felületén a **Build with Parameters** menüpontból indítható a pipeline. Az `ENVIRONMENT` paraméter a célgépet és az image-ek címkéjét határozza meg. A választható környezetek `dev`, `uat` és `prod`.

| `COMPONENT` | Mely szolgáltatások jönnek létre újra |
| --- | --- |
| `frontend` | `frontend` |
| `backend` | `collector`, `api`, `firewall` |
| `both` | `collector`, `api`, `firewall`, `frontend` |

A Jenkins elkészíti a kiválasztott Docker-image-eket, tömörített archívumként átmásolja őket SSH-n keresztül, majd a célgépen betölti az image-eket és a `portpulse` Compose-projektben újra létrehozza a kijelölt szolgáltatásokat. Az image-takarítás a `project=portpulse` címkére szűr. A Jenkins munkakönyvtárában létrejött ideiglenes állományokat a pipeline a futás végén eltávolítja.

## Fejlesztői tesztek

A backend egységtesztjei telepített Python-függőségekkel futtathatók.

```bash
cd collector
python -m pip install -r requirements.txt
python -m unittest discover -p 'test_*.py'
```
