"use strict";

import { el, formatDate, formatDuration, getJSON } from "/static/common.js";

function secondsBetween(startIso, iso) {
  return Math.round((new Date(iso) - new Date(startIso)) / 1000);
}

// Mezcla logins y comandos en una sola lista ordenada por hora
function buildTimeline(session) {
  const events = [
    ...session.logins.map((login) => ({ at: login.created_at, kind: "login", login })),
    ...session.commands.map((c) => ({ at: c.created_at, kind: "command", command: c.command })),
  ];
  return events.sort((a, b) => a.at.localeCompare(b.at));
}

function loginResult({ success, honeytoken }) {
  if (honeytoken) return "🚨 honeytoken";
  return success ? "aceptado" : "rechazado";
}

function renderEvent(event, startedAt) {
  const item = el("li", undefined, event.kind);
  item.append(el("span", `+${secondsBetween(startedAt, event.at)} s`, "time"));

  if (event.kind === "login") {
    const { username, password } = event.login;
    item.append(
      el("span", "login", "tag"),
      el("code", `${username} / ${password}`),
      el("span", loginResult(event.login), "muted"),
    );
  } else {
    item.append(el("span", "$", "tag"), el("code", event.command));
  }
  return item;
}

function renderMeta(session) {
  const fields = [
    ["IP", session.ip],
    ["Inicio", formatDate(session.started_at)],
    ["Duración", formatDuration(session.started_at, session.ended_at)],
    ["Intentos de login", session.logins.length],
    ["Comandos", session.commands.length],
  ];
  const tiles = fields.map(([label, value]) => {
    const tile = el("div", undefined, "tile");
    tile.append(el("span", value, "value small"), el("span", label, "label"));
    return tile;
  });
  document.getElementById("meta").replaceChildren(...tiles);
}

async function main() {
  const status = document.getElementById("status");
  const sessionId = decodeURIComponent(location.pathname.split("/").pop());

  try {
    const session = await getJSON(`/api/sessions/${encodeURIComponent(sessionId)}`);
    renderMeta(session);

    const events = buildTimeline(session);
    const timeline = document.getElementById("timeline");
    if (events.length === 0) {
      timeline.replaceChildren(el("li", "Esta sesión no tiene eventos", "muted"));
    } else {
      timeline.replaceChildren(...events.map((event) => renderEvent(event, session.started_at)));
    }
    status.textContent = `ID: ${session.id}`;
  } catch (error) {
    status.textContent = `No se pudo cargar la sesión: ${error.message}`;
  }
}

main();