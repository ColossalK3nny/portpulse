const state = {
  events: [],
  loading: false,
};

const elements = {
  connection: document.querySelector("#connectionState"),
  connectionLabel: document.querySelector("#connectionLabel"),
  totalEvents: document.querySelector("#totalEvents"),
  events24h: document.querySelector("#events24h"),
  uniqueSources: document.querySelector("#uniqueSources"),
  topPort: document.querySelector("#topPort"),
  topPortCount: document.querySelector("#topPortCount"),
  body: document.querySelector("#eventsBody"),
  filter: document.querySelector("#eventFilter"),
  refresh: document.querySelector("#refreshButton"),
  resultCount: document.querySelector("#resultCount"),
  lastUpdated: document.querySelector("#lastUpdated"),
  error: document.querySelector("#errorNotice"),
};

const numberFormatter = new Intl.NumberFormat("hu-HU");
const dateFormatter = new Intl.DateTimeFormat("hu-HU", {
  dateStyle: "short",
  timeStyle: "medium",
});

function setConnection(status, label) {
  elements.connection.classList.remove("online", "offline");
  elements.connection.classList.add(status);
  elements.connectionLabel.textContent = label;
}

function setError(message = "") {
  elements.error.textContent = message;
  elements.error.classList.toggle("hidden", !message);
}

function display(value, fallback = "—") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}

function createCell(value, className = "") {
  const cell = document.createElement("td");
  cell.textContent = value;
  if (className) cell.className = className;
  return cell;
}

function matchesFilter(event, query) {
  if (!query) return true;
  const searchable = [
    event.source_ip,
    event.source_port,
    event.destination_port,
    event.service,
    event.event_type,
    event.action,
    event.target,
  ]
    .filter((value) => value !== null && value !== undefined)
    .join(" ")
    .toLowerCase();

  return searchable.includes(query);
}

function renderEvents() {
  const query = elements.filter.value.trim().toLowerCase();
  const events = state.events.filter((event) => matchesFilter(event, query));
  elements.body.replaceChildren();

  if (!events.length) {
    const row = document.createElement("tr");
    row.className = "empty-row";
    const cell = createCell(
      state.events.length ? "Nincs találat erre a szűrésre." : "Még nincs megjeleníthető esemény."
    );
    cell.colSpan = 6;
    row.append(cell);
    elements.body.append(row);
  }

  events.forEach((event) => {
    const row = document.createElement("tr");
    const observedAt = event.observed_at
      ? dateFormatter.format(new Date(event.observed_at))
      : "—";

    row.append(createCell(observedAt, "muted"));

    const sourceCell = document.createElement("td");
    const source = document.createElement("code");
    source.textContent = `${display(event.source_ip)}:${display(event.source_port)}`;
    sourceCell.append(source);
    row.append(sourceCell);

    const portCell = document.createElement("td");
    const port = document.createElement("code");
    port.textContent = display(event.destination_port);
    portCell.append(port);
    row.append(portCell);

    row.append(createCell(display(event.service, "Ismeretlen")));

    const eventCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `badge ${display(event.event_type, "unknown")}`;
    badge.textContent = display(event.event_type, "ismeretlen");
    eventCell.append(badge);
    row.append(eventCell);

    const target = [event.action, event.target].filter(Boolean).join(" ");
    row.append(createCell(display(target), "target muted"));
    elements.body.append(row);
  });

  elements.resultCount.textContent = `${numberFormatter.format(events.length)} esemény`;
}

function renderStats(stats) {
  elements.totalEvents.textContent = numberFormatter.format(stats.total_events ?? 0);
  elements.events24h.textContent = numberFormatter.format(stats.events_last_24h ?? 0);
  elements.uniqueSources.textContent = numberFormatter.format(stats.unique_sources ?? 0);

  const topPort = stats.top_ports?.[0];
  elements.topPort.textContent = topPort ? `:${topPort.port}` : "—";
  elements.topPortCount.textContent = topPort
    ? `${numberFormatter.format(topPort.event_count)} esemény`
    : "még nincs adat";
}

async function requestJson(url) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.json();
  } finally {
    window.clearTimeout(timeout);
  }
}

async function refreshDashboard() {
  if (state.loading) return;
  state.loading = true;
  elements.refresh.disabled = true;
  elements.refresh.textContent = "Frissítés…";
  setError();

  try {
    const [stats, events] = await Promise.all([
      requestJson("/api/stats"),
      requestJson("/api/events?limit=100"),
    ]);
    state.events = events.events ?? [];
    renderStats(stats);
    renderEvents();
    setConnection("online", "Collector online");
    elements.lastUpdated.textContent = `Frissítve: ${dateFormatter.format(new Date())}`;
  } catch (error) {
    console.error(error);
    setConnection("offline", "Adatforrás nem elérhető");
    setError("A friss adatok most nem tölthetők be. A már betöltött események megmaradtak.");
    renderEvents();
  } finally {
    state.loading = false;
    elements.refresh.disabled = false;
    elements.refresh.textContent = "Frissítés";
  }
}

elements.filter.addEventListener("input", renderEvents);
elements.refresh.addEventListener("click", refreshDashboard);

refreshDashboard();
window.setInterval(refreshDashboard, 10_000);
