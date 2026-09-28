const state = {
  events: [], loading: false, page: 1, pageSize: 20, total: 0, totalPages: 1,
  knownIds: new Set(), initialized: false, sourceIp: null, sourcePage: 1,
};

const elements = {
  connection: document.querySelector("#connectionState"),
  connectionLabel: document.querySelector("#connectionLabel"),
  totalEvents: document.querySelector("#totalEvents"),
  events24h: document.querySelector("#events24h"),
  uniqueSources: document.querySelector("#uniqueSources"),
  topPort: document.querySelector("#topPort"),
  topPortCount: document.querySelector("#topPortCount"),
  timeline: document.querySelector("#timelineChart"),
  sensorLegend: document.querySelector("#sensorLegend"),
  topPorts: document.querySelector("#topPorts"),
  topSources: document.querySelector("#topSources"),
  eventTypes: document.querySelector("#eventTypes"),
  body: document.querySelector("#eventsBody"),
  filter: document.querySelector("#eventFilter"),
  refresh: document.querySelector("#refreshButton"),
  resultCount: document.querySelector("#resultCount"),
  pageLabel: document.querySelector("#pageLabel"),
  previousPage: document.querySelector("#previousPage"),
  nextPage: document.querySelector("#nextPage"),
  lastUpdated: document.querySelector("#lastUpdated"),
  error: document.querySelector("#errorNotice"),
  sourceDialog: document.querySelector("#sourceDialog"),
  sourceDialogTitle: document.querySelector("#sourceDialogTitle"),
  sourceDialogContent: document.querySelector("#sourceDialogContent"),
  closeSourceDialog: document.querySelector("#closeSourceDialog"),
};

const categoryLabels = {
  unclassified: "ismeretlen",
  blocked_probe: "blokkolt próba",
  automated_client: "automatizált kliens",
  crawler: "crawler",
  service_scanner: "szolgáltatáskereső",
  web_scanner: "web scanner",
  port_scanner: "port scanner",
  brute_force: "brute force",
  database_scanner: "adatbázis-kereső",
  exploit_scanner: "exploit scanner",
};

const numberFormatter = new Intl.NumberFormat("hu-HU");
const dateFormatter = new Intl.DateTimeFormat("hu-HU", {
  dateStyle: "short", timeStyle: "medium",
});
const hourFormatter = new Intl.DateTimeFormat("hu-HU", { hour: "2-digit" });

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

function makeBadge(text, className = "") {
  const badge = document.createElement("span");
  badge.className = `badge ${className}`;
  badge.textContent = text;
  return badge;
}

function riskClass(score) {
  if (score >= 70) return "risk-high";
  if (score >= 35) return "risk-medium";
  return "risk-low";
}

function sourceButton(ip) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "source-link";
  button.textContent = display(ip);
  button.addEventListener("click", () => openSource(ip));
  return button;
}

function riskDisplay(event) {
  const wrapper = document.createElement("div");
  wrapper.className = "risk-stack";
  const score = Number(event.risk_score || 0);
  const scoreBadge = makeBadge(`${score}/100`, riskClass(score));
  scoreBadge.title = event.score_reasons?.join(", ") || "Nincs még besorolási indok";
  const category = display(event.bot_category, "unclassified");
  wrapper.append(scoreBadge, makeBadge(categoryLabels[category] || category, `category-${category}`));
  return wrapper;
}

function renderEvents() {
  elements.body.replaceChildren();
  if (!state.events.length) {
    const row = document.createElement("tr");
    row.className = "empty-row";
    const cell = createCell(elements.filter.value.trim()
      ? "Nincs találat erre a szűrésre."
      : "Még nincs megjeleníthető esemény.");
    cell.colSpan = 8;
    row.append(cell);
    elements.body.append(row);
  }

  state.events.forEach((event) => {
    const row = document.createElement("tr");
    if (event.is_new) row.classList.add("new-event");
    row.append(createCell(event.observed_at ? dateFormatter.format(new Date(event.observed_at)) : "—", "muted"));

    const sourceCell = document.createElement("td");
    const source = sourceButton(event.source_ip);
    if (event.source_port) source.append(document.createTextNode(`:${event.source_port}`));
    sourceCell.append(source);
    row.append(sourceCell);

    const portCell = document.createElement("td");
    const port = document.createElement("code");
    port.textContent = display(event.destination_port);
    portCell.append(port);
    row.append(portCell);

    const sensorCell = document.createElement("td");
    const sensorName = event.source_kind === "ufw" ? "Tűzfal" : "Listener";
    sensorCell.append(makeBadge(sensorName, `sensor-${display(event.source_kind, "listener")}`));
    row.append(sensorCell);
    row.append(createCell(display(event.service, event.protocol || "Ismeretlen")));

    const eventCell = document.createElement("td");
    eventCell.append(makeBadge(display(event.event_type, "ismeretlen"), display(event.event_type, "unknown")));
    row.append(eventCell);

    const riskCell = document.createElement("td");
    riskCell.append(riskDisplay(event));
    row.append(riskCell);

    const target = [event.action, event.target].filter(Boolean).join(" ");
    row.append(createCell(display(target), "target muted"));
    elements.body.append(row);
  });

  const first = state.total ? (state.page - 1) * state.pageSize + 1 : 0;
  const last = Math.min(state.page * state.pageSize, state.total);
  elements.resultCount.textContent = `${numberFormatter.format(first)}–${numberFormatter.format(last)} / ${numberFormatter.format(state.total)} esemény`;
  elements.pageLabel.textContent = `${state.page} / ${state.totalPages}. oldal`;
  elements.previousPage.disabled = state.loading || state.page <= 1;
  elements.nextPage.disabled = state.loading || state.page >= state.totalPages;
}

function renderTimeline(items = []) {
  elements.timeline.replaceChildren();
  const maximum = Math.max(1, ...items.map((item) => Number(item.event_count)));
  items.forEach((item, index) => {
    const column = document.createElement("div");
    column.className = "timeline-column";
    const bar = document.createElement("span");
    const count = Number(item.event_count);
    bar.className = "timeline-bar";
    bar.style.height = `${Math.max(count ? 5 : 1, (count / maximum) * 100)}%`;
    bar.title = `${dateFormatter.format(new Date(item.bucket))}: ${numberFormatter.format(count)} esemény`;
    column.append(bar);
    if (index % 4 === 0 || index === items.length - 1) {
      const label = document.createElement("small");
      label.textContent = hourFormatter.format(new Date(item.bucket));
      column.append(label);
    }
    elements.timeline.append(column);
  });
}

function renderRanking(container, items, { label, value, detail, onClick } = {}) {
  container.replaceChildren();
  const maximum = Math.max(1, ...items.map((item) => Number(value(item))));
  if (!items.length) {
    const empty = document.createElement("p");
    empty.className = "ranking-empty";
    empty.textContent = "Még nincs adat.";
    container.append(empty);
    return;
  }

  items.forEach((item) => {
    const row = document.createElement(onClick ? "button" : "div");
    if (onClick) row.type = "button";
    row.className = "ranking-row";
    if (onClick) row.addEventListener("click", () => onClick(item));

    const heading = document.createElement("span");
    heading.className = "ranking-heading";
    const name = document.createElement("strong");
    name.textContent = label(item);
    const count = document.createElement("span");
    count.textContent = numberFormatter.format(value(item));
    heading.append(name, count);

    const track = document.createElement("span");
    track.className = "ranking-track";
    const fill = document.createElement("i");
    fill.style.width = `${Math.max(3, (Number(value(item)) / maximum) * 100)}%`;
    track.append(fill);
    row.append(heading, track);

    if (detail) {
      const small = document.createElement("small");
      small.textContent = detail(item);
      row.append(small);
    }
    container.append(row);
  });
}

function renderStats(stats) {
  elements.totalEvents.textContent = numberFormatter.format(stats.total_events ?? 0);
  elements.events24h.textContent = numberFormatter.format(stats.events_last_24h ?? 0);
  elements.uniqueSources.textContent = numberFormatter.format(stats.unique_sources ?? 0);
  const topPort = stats.top_ports?.[0];
  elements.topPort.textContent = topPort ? `:${topPort.port}` : "—";
  elements.topPortCount.textContent = topPort
    ? `${numberFormatter.format(topPort.event_count)} esemény` : "még nincs adat";

  renderTimeline(stats.timeline ?? []);
  renderRanking(elements.topPorts, stats.top_ports ?? [], {
    label: (item) => `:${item.port}`,
    value: (item) => item.event_count,
  });
  renderRanking(elements.topSources, stats.top_sources ?? [], {
    label: (item) => item.source_ip,
    value: (item) => item.event_count,
    detail: (item) => `${categoryLabels[item.bot_category] || item.bot_category} · ${item.distinct_ports} port`,
    onClick: (item) => openSource(item.source_ip),
  });
  renderRanking(elements.eventTypes, stats.event_types ?? [], {
    label: (item) => item.event_type,
    value: (item) => item.event_count,
  });

  elements.sensorLegend.replaceChildren();
  (stats.sensors ?? []).forEach((sensor) => {
    const item = document.createElement("span");
    item.className = `legend-item sensor-${sensor.source_kind}`;
    item.textContent = `${sensor.source_kind === "ufw" ? "Tűzfal" : "Listener"}: ${numberFormatter.format(sensor.event_count)}`;
    elements.sensorLegend.append(item);
  });
}

function appendSourceSummary(container, summary) {
  const grid = document.createElement("div");
  grid.className = "source-metrics";
  const values = [
    ["Kockázat", `${summary.risk_score}/100`],
    ["Besorolás", categoryLabels[summary.bot_category] || summary.bot_category],
    ["Összes esemény", numberFormatter.format(summary.total_events)],
    ["Különböző port", numberFormatter.format(summary.distinct_ports)],
    ["Első észlelés", dateFormatter.format(new Date(summary.first_seen))],
    ["Utolsó észlelés", dateFormatter.format(new Date(summary.last_seen))],
  ];
  values.forEach(([name, value]) => {
    const box = document.createElement("div");
    const label = document.createElement("small");
    const strong = document.createElement("strong");
    label.textContent = name;
    strong.textContent = value;
    box.append(label, strong);
    grid.append(box);
  });
  container.append(grid);

  if (summary.score_reasons?.length) {
    const reasons = document.createElement("p");
    reasons.className = "source-reasons";
    reasons.textContent = summary.score_reasons.join(" · ");
    container.append(reasons);
  }
}

function appendSourceHistory(container, data) {
  const title = document.createElement("h3");
  title.textContent = "Teljes aktivitási előzmény";
  container.append(title);

  const tableWrap = document.createElement("div");
  tableWrap.className = "source-history";
  const table = document.createElement("table");
  const head = document.createElement("thead");
  const headRow = document.createElement("tr");
  ["Időpont", "Port", "Érzékelő", "Esemény", "Kockázat"].forEach((name) => {
    const cell = document.createElement("th");
    cell.textContent = name;
    headRow.append(cell);
  });
  head.append(headRow);
  const body = document.createElement("tbody");
  data.events.forEach((event) => {
    const row = document.createElement("tr");
    row.append(
      createCell(dateFormatter.format(new Date(event.observed_at)), "muted"),
      createCell(display(event.destination_port)),
      createCell(event.source_kind === "ufw" ? "Tűzfal" : "Listener"),
      createCell(event.event_type),
      createCell(`${event.risk_score}/100`),
    );
    body.append(row);
  });
  table.append(head, body);
  tableWrap.append(table);
  container.append(tableWrap);

  const pager = document.createElement("div");
  pager.className = "dialog-pagination";
  const previous = document.createElement("button");
  const label = document.createElement("span");
  const next = document.createElement("button");
  previous.type = next.type = "button";
  previous.textContent = "← Előző";
  next.textContent = "Következő →";
  label.textContent = `${data.pagination.page} / ${data.pagination.total_pages}. oldal`;
  previous.disabled = data.pagination.page <= 1;
  next.disabled = data.pagination.page >= data.pagination.total_pages;
  previous.addEventListener("click", () => openSource(state.sourceIp, data.pagination.page - 1));
  next.addEventListener("click", () => openSource(state.sourceIp, data.pagination.page + 1));
  pager.append(previous, label, next);
  container.append(pager);
}

async function openSource(ip, page = 1) {
  state.sourceIp = ip;
  state.sourcePage = page;
  elements.sourceDialogTitle.textContent = ip;
  elements.sourceDialogContent.replaceChildren();
  const loading = document.createElement("p");
  loading.className = "dialog-loading";
  loading.textContent = "Adatok betöltése…";
  elements.sourceDialogContent.append(loading);
  if (!elements.sourceDialog.open) elements.sourceDialog.showModal();

  try {
    const data = await requestJson(`/api/sources/${encodeURIComponent(ip)}?page=${page}&page_size=20`);
    if (state.sourceIp !== ip || state.sourcePage !== page) return;
    elements.sourceDialogContent.replaceChildren();
    appendSourceSummary(elements.sourceDialogContent, data.summary);
    const portTitle = document.createElement("h3");
    portTitle.textContent = "Leggyakoribb célportok";
    const ports = document.createElement("div");
    ports.className = "dialog-ranking";
    elements.sourceDialogContent.append(portTitle, ports);
    renderRanking(ports, data.ports, {
      label: (item) => `:${item.port}`,
      value: (item) => item.event_count,
    });
    appendSourceHistory(elements.sourceDialogContent, data);
  } catch (error) {
    elements.sourceDialogContent.replaceChildren();
    const message = document.createElement("p");
    message.className = "notice";
    message.textContent = "Az IP-adatlap most nem tölthető be.";
    elements.sourceDialogContent.append(message);
  }
}

async function requestJson(url) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 8000);
  try {
    const response = await fetch(url, {
      headers: { Accept: "application/json" }, signal: controller.signal,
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
  renderEvents();
  const query = encodeURIComponent(elements.filter.value.trim());

  try {
    const [stats, events] = await Promise.all([
      requestJson("/api/stats"),
      requestJson(`/api/events?page=${state.page}&page_size=${state.pageSize}&q=${query}`),
    ]);
    const incoming = events.events ?? [];
    if (state.initialized && state.page === 1 && !query) {
      incoming.forEach((event) => { event.is_new = !state.knownIds.has(event.id); });
    }
    incoming.forEach((event) => state.knownIds.add(event.id));
    if (state.knownIds.size > 500) state.knownIds = new Set(incoming.map((event) => event.id));
    state.initialized = true;
    state.events = incoming;
    state.page = events.pagination?.page ?? 1;
    state.total = events.pagination?.total ?? 0;
    state.totalPages = events.pagination?.total_pages ?? 1;
    renderStats(stats);
    setConnection("online", "Collector online");
    elements.lastUpdated.textContent = `Frissítve: ${dateFormatter.format(new Date())}`;
  } catch (error) {
    console.error(error);
    setConnection("offline", "Adatforrás nem elérhető");
    setError("A friss adatok most nem tölthetők be. A már betöltött események megmaradtak.");
  } finally {
    state.loading = false;
    elements.refresh.disabled = false;
    elements.refresh.textContent = "Frissítés";
    renderEvents();
  }
}

let filterTimer;
elements.filter.addEventListener("input", () => {
  window.clearTimeout(filterTimer);
  filterTimer = window.setTimeout(() => { state.page = 1; refreshDashboard(); }, 300);
});
elements.refresh.addEventListener("click", refreshDashboard);
elements.previousPage.addEventListener("click", () => {
  if (state.page > 1) { state.page -= 1; refreshDashboard(); }
});
elements.nextPage.addEventListener("click", () => {
  if (state.page < state.totalPages) { state.page += 1; refreshDashboard(); }
});
elements.closeSourceDialog.addEventListener("click", () => elements.sourceDialog.close());
elements.sourceDialog.addEventListener("click", (event) => {
  if (event.target === elements.sourceDialog) elements.sourceDialog.close();
});

refreshDashboard();
window.setInterval(refreshDashboard, 10_000);
