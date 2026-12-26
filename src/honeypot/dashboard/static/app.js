import {el, formatDate, formatDuration, getJSON} from "../static/common.js"
"use strict";

const REFRESH_SECONDS = 30;

const SUMMARY_LABELS = {
  sessions: "Sesiones",
  unique_ips: "IPs únicas",
  login_attempts: "Intentos de login",
  successful_logins: "Logins exitosos",
  honeytoken_uses: "Honeytoken usado",
  commands: "Comandos",
};

const SOURCE_LABELS = {
  llm: "Gemini",
  cache: "Caché",
  error: "Error / timeout",
  limit: "Límite alcanzado",
};

function renderSummary(data) {
  const tiles = Object.entries(SUMMARY_LABELS).map(([key, label]) => {
    const tile = el("div", undefined, "tile");
    tile.append(el("span", data[key] ?? 0, "value"), el("span", label, "label"));
    return tile;
  });
  document.getElementById("summary").replaceChildren(...tiles);
}

function renderBars(id, rows, labelKey, valueKey) {
  const list = document.getElementById(id);
  if (rows.length === 0) {
    list.replaceChildren(el("li", "Sin datos todavía", "muted"));
    return;
  }
  const max = Math.max(...rows.map((row) => row[valueKey]));
  const items = rows.map((row) => {
    const item = el("li");
    item.title = `${row[labelKey]}: ${row[valueKey]}`;

    const track = el("span", undefined, "track");
    const bar = el("span", undefined, "bar");
    bar.style.width = `${(row[valueKey] / max) * 100}%`;
    track.append(bar);

    item.append(el("code", row[labelKey], "name"), track, el("span", row[valueKey], "count"));
    return item;
  });
  list.replaceChildren(...items);
}

function renderRows(id, rows, cells) {
  const body = document.getElementById(id);
  if (rows.length === 0) {
    const row = el("tr");
    const cell = el("td", "Sin datos todavía", "muted");
    cell.colSpan = cells.length;
    row.append(cell);
    body.replaceChildren(row);
    return;
  }
  body.replaceChildren(
    ...rows.map((data) => {
      const row = el("tr");
      row.append(
        ...cells.map((cell) => {
          const value = cell(data);
          const td = el("td");
          if (value instanceof Node) td.append(value);
          else td.textContent = String(value);
          return td;
        }),
      );
      return row;
    }),
  );
}

async function load() {
  const status = document.getElementById("status");
  try {
    const [summary, passwords, commands, llm, sessions] = await Promise.all([
      getJSON("/api/summary"),
      getJSON("/api/top-passwords"),
      getJSON("/api/top-commands"),
      getJSON("/api/llm-stats"),
      getJSON("/api/sessions?limit=20"),
    ]);

    renderSummary(summary);
    renderBars("passwords", passwords, "password", "attempts");
    renderBars("commands", commands, "command", "uses");
    renderRows("llm", llm, [
      (r) => SOURCE_LABELS[r.source] ?? r.source,
      (r) => r.calls,
      (r) => (r.avg_latency_ms === null ? "—" : `${r.avg_latency_ms} ms`),
    ]);
    renderRows("sessions", sessions, [
      (r) => {
        const link = el("a", formatDate(r.started_at));
        link.href = `/sessions/${encodeURIComponent(r.id)}`;
        return link;
      },
      (r) => r.ip,
      (r) => formatDuration(r.started_at, r.ended_at),
      (r) => r.login_attempts,
      (r) => r.commands,
    ]);

    status.textContent = `Actualizado: ${new Date().toLocaleTimeString("es-CO")}`;
  } catch (error) {
    status.textContent = `Error al cargar los datos: ${error.message}`;
  }
}

load();
setInterval(load, REFRESH_SECONDS * 1000);