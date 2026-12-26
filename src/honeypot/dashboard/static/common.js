// Funciones compartidas por todas las páginas del dashboard.

export async function getJSON(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`${path} respondió ${response.status}`);
  return response.json();
}

// Crea un elemento con texto. Usa textContent, NUNCA innerHTML:
// los datos vienen de atacantes y deben mostrarse como texto, no ejecutarse.
export function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

export function formatDate(iso) {
  return new Date(iso).toLocaleString("es-CO", { dateStyle: "short", timeStyle: "medium" });
}

export function formatDuration(start, end) {
  if (!end) return "en curso";
  const seconds = Math.round((new Date(end) - new Date(start)) / 1000);
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
}