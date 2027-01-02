"use strict";
// Names come from the device's traffic, so they are only ever set as text.
const $ = (id) => document.getElementById(id);
let data = null;

function size(bytes) {
  let unit = 0;
  while (bytes >= 1000 && unit < 4) { bytes /= 1000; unit++; }
  return `${unit ? bytes.toFixed(1) : bytes} ${["B", "KB", "MB", "GB", "TB"][unit]}`;
}
// What usually answers at a port. The page says only the number for others.
const USES = { 21: "FTP", 22: "SSH", 445: "file sharing", 3389: "Remote Desktop", 5900: "VNC" };
const where = (one) => `${one.address}, ${one.kind}${one.port ? ` ${one.port}` : ""}${one.kind === "TCP" && USES[one.port] ? ` (${USES[one.port]})` : ""}`;
const time = (seconds) => new Date(seconds * 1000).toLocaleTimeString();

function rows(id, lines, numbers) {
  $(id).replaceChildren(...lines.map((cells) => {
    const row = document.createElement("tr");
    cells.forEach((text, index) => {
      const cell = document.createElement("td");
      cell.textContent = text;
      if (index >= numbers) cell.className = "n";
      row.append(cell);
    });
    return row;
  }));
}

function shape(name, attributes, text) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, value);
  if (text !== undefined) element.textContent = text;
  return element;
}

// Joins bars until they fit, so that an hour is as readable as a minute.
function joined(device) {
  if (!device.bars.length) return { bars: [], step: device.seconds };
  const first = device.bars[0].time;
  const span = device.bars[device.bars.length - 1].time + device.seconds - first;
  const step = [10, 30, 60, 300, 600, 1800].find((s) => span / s <= 60) || 3600;
  const start = Math.floor(first / step) * step;
  const bars = [];
  for (let t = start; t < first + span; t += step) bars.push({ time: t, sent: 0, received: 0 });
  for (const bar of device.bars) {
    const target = bars[Math.floor((bar.time - start) / step)];
    target.sent += bar.sent;
    target.received += bar.received;
  }
  return { bars, step };
}

function draw(bars, step) {
  const svg = $("chart"), width = svg.clientWidth || 800, height = 130, top = 18, base = 108;
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  $("tip").hidden = true;
  const most = Math.max(1, ...bars.map((bar) => bar.sent + bar.received));
  const room = Math.min(24, width / Math.max(1, bars.length));
  const parts = [shape("line", { x1: 0, x2: width, y1: base, y2: base }), shape("line", { x1: 0, x2: width, y1: top, y2: top }),
    shape("text", { x: 0, y: top - 5 }, size(most))];
  bars.forEach((bar, index) => {
    const total = bar.sent + bar.received, x = index * room;
    const tall = total ? Math.max(2, (base - top) * total / most) : 0, r = Math.min(4, tall, (room - 2) / 2);
    const text = `${time(bar.time)}: ${size(bar.sent)} sent, ${size(bar.received)} received`;
    const hit = shape("rect", { class: "hit", x, y: top, width: room, height: base - top, tabindex: 0, "aria-label": text });
    const show = () => {
      const tip = $("tip");
      tip.textContent = text;
      tip.hidden = false;
      tip.style.left = `${Math.max(0, Math.min(x, width - tip.offsetWidth))}px`;
    };
    hit.addEventListener("pointerenter", show);
    hit.addEventListener("focus", show);
    for (const event of ["pointerleave", "blur"]) hit.addEventListener(event, () => { $("tip").hidden = true; });
    const right = x + room - 2, y = base - tall;
    parts.push(hit, shape("path", { class: "bar", "pointer-events": "none",
      d: tall ? `M${x} ${base}V${y + r}Q${x} ${y} ${x + r} ${y}H${right - r}Q${right} ${y} ${right} ${y + r}V${base}Z` : "" }));
  });
  if (bars.length) {
    parts.push(shape("text", { x: 0, y: height - 5 }, time(bars[0].time)));
    const end = bars.length * room;
    if (end > 200) parts.push(shape("text", { x: end, y: height - 5, "text-anchor": "end" }, time(bars[bars.length - 1].time + step)));
  }
  svg.replaceChildren(...parts);
}

function render() {
  const device = data.devices.find((one) => one.name === $("device").value);
  if (!device) return;
  $("sent").textContent = size(device.total.sent);
  $("received").textContent = size(device.total.received);
  $("packets").textContent = device.total.packets.toLocaleString();
  const { bars, step } = joined(device);
  draw(bars, step);
  rows("bars", bars.map((bar) => [time(bar.time), size(bar.sent), size(bar.received)]), 1);
  const find = $("find").value.trim().toLowerCase();
  const wanted = (...texts) => texts.some((text) => text && text.toLowerCase().includes(find));
  for (const [id, inside] of [["places", false], ["inside", true]]) {
    rows(id, device.places.filter((one) => one.inside === inside && wanted(one.name, where(one))).sort((a, b) => b.last - a.last)
      .map((one) => [(one.name || "No name") + (one.said_by === "lookup" ? " *" : ""), where(one), time(one.first), time(one.last),
        one.connections || "", size(one.sent), size(one.received)]), 4);
  }
  rows("lookups", device.lookups.filter((one) => wanted(one.name)).sort((a, b) => b.last - a.last)
    .map((one) => [one.name, time(one.first), time(one.last), one.count]), 3);
}

async function load() {
  try {
    const reply = await fetch("outside.json");
    if (!reply.ok) throw new Error(reply.status === 403 ? "Open this page again with the complete link." : await reply.text());
    data = await reply.json();
    const names = data.devices.map((device) => device.name), select = $("device");
    if (names.join("\n") !== [...select.options].map((option) => option.value).join("\n")) {
      const old = select.value;
      select.replaceChildren(...names.map((name) => new Option(name)));
      if (names.includes(old)) select.value = old;
    }
    $("choose").hidden = names.length < 2;
    if (data.relay) $("relay").textContent = data.relay;
    document.querySelector("main").hidden = !names.length;
    const device = data.devices.find((one) => one.name === select.value);
    $("state").textContent = !device ? "Nobody has been watched yet."
      : (device.watched ? `Watching ${device.name}.` : `${device.name} is no longer watched. This is what was seen.`)
        + (data.missed ? ` ${data.missed.toLocaleString()} packets came too fast and are missing here.` : "");
    render();
  } catch (error) {
    $("state").textContent = `Cannot update: ${error.message}`;
  }
}

$("device").addEventListener("change", load);
$("find").addEventListener("input", () => data && render());
addEventListener("resize", () => data && render());
load();
setInterval(load, 3000);
