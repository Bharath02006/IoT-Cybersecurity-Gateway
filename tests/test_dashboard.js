const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

class Element {
  constructor(tag = "div") {
    this.tagName = tag;
    this.children = [];
    this.attributes = {};
    this.className = "";
    this.hidden = false;
    this.textContent = "";
  }
  append(...items) { this.children.push(...items); }
  replaceChildren(...items) { this.children = [...items]; }
  setAttribute(name, value) { this.attributes[name] = value; }
}

function textOf(element) {
  return [element.textContent, ...element.children.map(textOf)].join(" ");
}

function alertHistoryBody(elements) {
  const host = elements.get("security-alerts");
  if (host.tagName.toLowerCase() === "tbody") return host;
  const wrapper = host.children.find((child) => child.className === "security-alert-table-wrap");
  const table = wrapper.children.find((child) => child.tagName === "table");
  return table.children.find((child) => child.tagName === "tbody");
}

function createDashboard(payload) {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, new Element());
      return elements.get(id);
    },
    createElement(tag) { return new Element(tag); },
    createElementNS(_namespace, tag) { return new Element(tag); },
  };
  const context = {
    document,
    window: { setInterval() { return 1; } },
    fetch: async () => ({ ok: true, json: async () => payload }),
    URL,
    Date,
    Number,
    String,
    Array,
    Object,
    JSON,
    console,
  };
  const script = fs.readFileSync(path.join(__dirname, "..", "static", "dashboard.js"), "utf8");
  vm.runInNewContext(script, context);
  return { elements, context };
}

test("dashboard renders live metrics, verified identities, findings, and measured traffic windows", async () => {
  const now = Date.now();
  const olderTime = new Date(now - 15_000).toISOString();
  const spikeTime = new Date(now - 10_000).toISOString();
  const incompleteTime = new Date(now - 5_000).toISOString();
  const payload = {
    gateway: { status: "online", server_time: new Date(now).toISOString() },
    network_inventory: {
      source: "verified_ethernet2_observations",
      device_count: 1,
      devices: [{
        device_id: "ESP32-1", name: "ESP32-1", ip_addresses: ["192.0.2.10"],
        mac_addresses: ["02:45:53:50:31:01"],
      }],
    },
    esp32_2: { device: "ESP32-2", connection_status: "connected", port: "TCP bridge" },
    security_alerts: [{
      detection_type: "traffic_flood", title: "Traffic flood", timestamp: olderTime,
      severity: "SUSPICIOUS", risk_score: 42, source_ip: null, button: 1,
      measured_value: 200, threshold: 100, evidence: { metric: "packets_per_second" },
    }],
    traffic_demo: {
      button: 1, status: "completed", packets_sent: 20,
      transmission_status: "all_send_calls_returned", detection_status: "detected",
      detection_results: [{ rule_name: "traffic_flood", status: "suspicious", measured_value: 200, threshold: 100 }],
    },
    monitoring: {
      status: "running",
      window_seconds: 5,
      current_risk_assessment: {
        assessment_status: "complete", overall_score: 20, risk_level: "SUSPICIOUS",
        capture_id: "older-valid-window", signals: [{ signal: "flow_traffic_anomaly_family", detection_names: ["traffic_flood"] }],
      },
      latest_window: { capture_id: "newer-incomplete-window" },
      live_packet_events: [{
        timestamp_epoch: now / 1000, source_mac: "02:45:53:50:31:01",
        destination_mac: "02:00:00:00:00:01", packet_size: 300,
      }],
      live_packet_event_count: 57,
      live_packet_capture_status: { status: "available", interface: "Test Ethernet Adapter" },
      flow_traffic_measurement: { status: "incomplete", packets_per_second: null, bytes_per_second: null },
      windows: [
        {
          capture_id: "older-valid-window", timestamp_utc: olderTime,
          flow_traffic_measurement: { status: "measured", packets_per_second: 20, bytes_per_second: 2000 },
        },
        {
          capture_id: "spike-window", timestamp_utc: spikeTime,
          flow_traffic_measurement: { status: "measured", packets_per_second: 200, bytes_per_second: 20000 },
        },
        {
          capture_id: "newer-incomplete-window", timestamp_utc: incompleteTime,
          flow_traffic_measurement: { status: "incomplete", packets_per_second: null, bytes_per_second: null },
        },
      ],
      flow_traffic_rule_analysis: { status: "evaluated", baseline_status: "available" },
    },
  };
  const { elements, context } = createDashboard(payload);
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(elements.get("summary-risk-score").textContent, "20.00 / 100");
  assert.equal(elements.get("summary-risk-level").textContent, "SUSPICIOUS");
  assert.match(elements.get("summary-risk-note").textContent, /last valid score retained/);
  assert.equal(elements.get("summary-devices").textContent, "1");
  assert.equal(elements.get("summary-packet-rate").textContent, "200.00 pkt/s");
  assert.equal(elements.get("summary-data-rate").textContent, "19.53 KB/s");
  assert.equal(elements.get("sidebar-system-state").textContent, "System Online");
  assert.equal(elements.get("esp32-2-status").textContent, "ESP32-2 connected");
  assert.match(textOf(elements.get("network-device-list")), /192\.0\.2\.10/);
  assert.match(textOf(elements.get("network-device-list")), /1 packets in retained capture/);
  assert.match(textOf(elements.get("network-device-list")), /300\.00 captured bytes/);
  assert.match(textOf(elements.get("hardware-device-activity")), /TCP bridge/);
  assert.match(textOf(elements.get("latest-security-alert")), /Traffic flood/);
  assert.match(textOf(elements.get("latest-security-alert")), /threshold 100/);
  assert.match(textOf(elements.get("latest-security-alert")), /200\.00 packets\/s observed/);
  assert.match(textOf(elements.get("latest-security-alert")), /threshold 100\.00 packets\/s/);
  assert.doesNotMatch(textOf(elements.get("latest-security-alert")), /Source IP:|undefined|null/);
  const alerts = textOf(elements.get("security-alerts"));
  assert.match(alerts, /Traffic flood/);
  assert.doesNotMatch(alerts, /Source IP:|undefined|null/);
  const historyBody = alertHistoryBody(elements);
  assert.equal(historyBody.tagName, "tbody");
  const table = elements.get("security-alerts").children[0].children[0];
  assert.equal(table.tagName, "table");
  const headerCells = table.children[0].children[0].children;
  assert.equal(headerCells.map((cell) => cell.textContent).join(" | "),
    "Time | Detection Reason | Risk Level | Risk Score | Observed Value | Threshold | Status");
  const historyRow = historyBody.children[0];
  assert.equal(historyRow.tagName, "tr");
  assert.equal(historyRow.children.map((cell) => textOf(cell).trim()).join(" | "),
    `${new Date(olderTime).getDate().toString().padStart(2, "0")}/${(new Date(olderTime).getMonth() + 1).toString().padStart(2, "0")}/${new Date(olderTime).getFullYear()}, `
    + `${((new Date(olderTime).getHours() % 12) || 12).toString().padStart(2, "0")}:${new Date(olderTime).getMinutes().toString().padStart(2, "0")}:${new Date(olderTime).getSeconds().toString().padStart(2, "0")} ${new Date(olderTime).getHours() >= 12 ? "PM" : "AM"}`
    + " | Traffic flood | SUSPICIOUS | 42.00 / 100 | 200.00 packets/s | 100.00 packets/s | \u2014");
  assert.match(textOf(elements.get("traffic-demo-activity")), /traffic_flood: suspicious/);
  assert.match(textOf(elements.get("traffic-demo-activity")), /measured 200\.00 packets\/s/);
  assert.match(textOf(elements.get("traffic-demo-activity")), /threshold 100\.00 packets\/s/);
  assert.equal(elements.get("traffic-rate").textContent, "200.00 pkt/s · 19.53 KB/s");
  assert.equal(elements.get("traffic-event-count").textContent, "57");
  assert.match(textOf(elements.get("attack-statistics-content")), /traffic flood/);
  assert.match(textOf(elements.get("detection-summary")), /Scapy Packet Monitoring/);
  assert.match(textOf(elements.get("detection-summary")), /Rule-Based Detection/);
  assert.match(textOf(elements.get("detection-summary")), /Baseline Analysis/);

  const graph = elements.get("traffic-chart");
  const paths = graph.children.filter((child) => child.tagName === "path");
  assert.equal(paths.length, 2);
  assert.ok(paths.every((line) => /^M .* L /.test(line.attributes.d)));
  assert.equal(graph.children.filter((child) => child.tagName === "circle").length, 4);
  assert.equal(graph.children.filter((child) => child.tagName === "rect").length, 0);
  assert.equal(graph.children.filter((child) => child.attributes.class === "chart-gridline").length, 5);
  const axisLabels = graph.children.filter((child) =>
    child.tagName === "text" && child.attributes.class === "chart-axis-text");
  assert.equal(axisLabels.length, 13); // ten rate ticks and three actual timestamps
  const rateAxisLabels = axisLabels.filter((label) => ["57", "939"].includes(label.attributes.x));
  assert.equal(rateAxisLabels.length, 10);
  assert.ok(rateAxisLabels.every((label) => /\d+\.\d{2}/.test(label.textContent)));
  const graphPoints = graph.children.filter((child) => child.tagName === "circle");
  assert.ok(graphPoints.every((point) => /\d+\.\d{2} (packets\/s|KB\/s)/.test(point.attributes["aria-label"])));
  assert.ok(graphPoints.every((point) => /^\d+\.\d{2} (packets\/s|KB\/s)$/.test(point.children[0].textContent)));
  assert.ok(axisLabels.some((label) => label.textContent === new Date(olderTime).toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  })));
  assert.ok(axisLabels.some((label) => label.textContent === new Date(spikeTime).toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  })));

  context.renderTraffic({
    windows: [], live_packet_event_count: 0,
    live_packet_capture_status: { status: "available" },
  });
  assert.equal(graph.children.filter((child) => child.tagName === "path").length, 0);
  assert.equal(graph.children.filter((child) => child.tagName === "circle").length, 0);
  assert.match(textOf(graph), /Monitoring network traffic/);
  assert.equal(elements.get("traffic-rate").textContent, "Measurement pending");
  assert.equal(elements.get("traffic-event-count").textContent, "0");

  context.renderTraffic({
    windows: [{
      timestamp_utc: new Date(now).toISOString(),
      flow_traffic_measurement: { status: "measured", packets_per_second: 0, bytes_per_second: 0 },
    }],
    live_packet_event_count: 0,
    live_packet_capture_status: { status: "available" },
  });
  assert.equal(graph.children.filter((child) => child.tagName === "path").length, 2);
  assert.ok(graph.children.filter((child) => child.tagName === "path")
    .every((line) => /^M /.test(line.attributes.d)));
  assert.equal(graph.children.filter((child) => child.tagName === "circle").length, 2);
  assert.equal(elements.get("traffic-rate").textContent, "0.00 pkt/s · 0.00 KB/s");
  assert.ok(graph.children.filter((child) => child.tagName === "text" && child.attributes.class === "chart-axis-text")
    .filter((label) => ["57", "939"].includes(label.attributes.x))
    .every((label) => /\d+\.\d{2}/.test(label.textContent)));
  context.renderSettings({ monitoring: { window_seconds: 5 } });
  assert.match(textOf(elements.get("settings-summary")), /5\.00 seconds/);
});

test("traffic graph scrolls newest-to-oldest from left to right", () => {
  const { elements, context } = createDashboard({});
  const start = Date.UTC(2026, 10, 14, 12, 0, 0);
  const windowAt = (index) => ({
    timestamp_utc: new Date(start + index * 5_000).toISOString(),
    flow_traffic_measurement: {
      status: "measured", packets_per_second: index + 1, bytes_per_second: (index + 1) * 100,
    },
  });
  let graph;
  const packetPoints = () => graph.children.filter((child) =>
    child.tagName === "circle" && child.attributes.class === "chart-point packet-rate-point");

  context.renderTraffic({ window_seconds: 5, windows: [windowAt(0)] });
  graph = elements.get("traffic-chart");
  assert.equal(Number(packetPoints()[0].attributes.cx), 66);

  context.renderTraffic({ window_seconds: 5, windows: [windowAt(0), windowAt(1), windowAt(2)] });
  const fillingPositions = packetPoints().map((point) => Number(point.attributes.cx));
  assert.equal(fillingPositions[0], 66);
  assert.ok(fillingPositions[0] < fillingPositions[1]);
  assert.ok(fillingPositions[1] < fillingPositions[2]);
  assert.ok(fillingPositions[2] < 100);

  const fullWindow = Array.from({ length: 64 }, (_value, index) => windowAt(index));
  context.renderTraffic({ window_seconds: 5, windows: fullWindow });
  let positions = packetPoints().map((point) => Number(point.attributes.cx));
  assert.equal(positions.length, 64);
  assert.equal(positions[0], 66);
  assert.equal(positions[63], 930);

  const scrolledWindow = Array.from({ length: 64 }, (_value, index) => windowAt(index + 1));
  context.renderTraffic({ window_seconds: 5, windows: scrolledWindow });
  positions = packetPoints().map((point) => Number(point.attributes.cx));
  assert.equal(positions.length, 64);
  assert.equal(positions[0], 66);
  assert.equal(positions[63], 930);
  const timestampLabels = graph.children.filter((child) =>
    child.tagName === "text" && child.attributes.class === "chart-axis-text");
  const newestLabel = new Date(start + 64 * 5_000).toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });
  const oldestLabel = new Date(start + 5_000).toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  });
  assert.equal(Number(timestampLabels.find((label) => label.textContent === newestLabel).attributes.x), 66);
  assert.equal(Number(timestampLabels.find((label) => label.textContent === oldestLabel).attributes.x), 930);
  assert.ok(timestampLabels.some((label) => label.textContent === new Date(start + 5_000).toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  })));
  assert.ok(!timestampLabels.some((label) => label.textContent === new Date(start).toLocaleTimeString([], {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  })));
});

test("security alert history is a newest-first table using backend fields and local 12-hour time", () => {
  const { elements, context } = createDashboard({});
  const alerts = [
    {
      timestamp: "2026-11-14T17:28:08.765Z", detection_type: "traffic_flood",
      title: "Traffic flood", severity: "SUSPICIOUS", risk_score: 20,
      measured_value: 4.796500664964226, threshold: 3.219554635907562,
      evidence: { metric: "traffic_flood" },
    },
    {
      timestamp: "2026-11-14T17:33:03.857Z", detection_type: "traffic_volume_spike",
      title: "Traffic volume spike", severity: "SUSPICIOUS", risk_score: 20,
      measured_value: 441.2169339038871, threshold: 277.1417049665416,
      evidence: { metric: "traffic_volume_spike" },
    },
  ];
  context.renderAlerts(alerts, {});
  const rows = alertHistoryBody(elements).children;
  assert.equal(rows.length, 2);
  const localDate = new Date(alerts[1].timestamp);
  const twoDigits = (value) => String(value).padStart(2, "0");
  const localTime = `${twoDigits(localDate.getDate())}/${twoDigits(localDate.getMonth() + 1)}/${localDate.getFullYear()}, `
    + `${twoDigits((localDate.getHours() % 12) || 12)}:${twoDigits(localDate.getMinutes())}:${twoDigits(localDate.getSeconds())} `
    + `${localDate.getHours() >= 12 ? "PM" : "AM"}`;
  assert.equal(rows[0].children.map((cell) => textOf(cell).trim()).join(" | "),
    `${localTime} | Traffic volume spike | SUSPICIOUS | 20.00 / 100 | 441.22 bytes/s | 277.14 bytes/s | \u2014`);
  assert.equal(rows[1].children[1].textContent, "Traffic flood");
  assert.equal(rows[1].children[4].textContent, "4.80 packets/s");
  assert.equal(rows[1].children[5].textContent, "3.22 packets/s");
  context.renderLatestAlert([alerts[1]], {}, {});
  const recentAlert = textOf(elements.get("latest-security-alert"));
  assert.match(recentAlert, /441\.22 bytes\/s observed/);
  assert.match(recentAlert, /threshold 277\.14 bytes\/s/);

  const html = fs.readFileSync(path.join(__dirname, "..", "templates", "index.html"), "utf8");
  const css = fs.readFileSync(path.join(__dirname, "..", "static", "dashboard.css"), "utf8");
  assert.match(html, /<table class="security-alert-table"/);
  assert.match(html, /<th scope="col">Time<\/th>\s*<th scope="col">Detection Reason<\/th>\s*<th scope="col">Risk Level<\/th>\s*<th scope="col" class="numeric">Risk Score<\/th>\s*<th scope="col" class="numeric">Observed Value<\/th>\s*<th scope="col" class="numeric">Threshold<\/th>\s*<th scope="col">Status<\/th>/);
  assert.match(css, /\.security-alert-table-wrap\s*\{[^}]*overflow-x:\s*auto/);
  assert.match(css, /\.security-alert-table\s*\{[^}]*display:\s*table/);
  assert.match(css, /\.security-alert-table thead\s*\{[^}]*display:\s*table-header-group/);
  assert.match(css, /\.security-alert-table tbody\s*\{[^}]*display:\s*table-row-group/);
});

test("dashboard navigation, title, and security log description match the gateway brief", () => {
  const html = fs.readFileSync(path.join(__dirname, "..", "templates", "index.html"), "utf8");
  const css = fs.readFileSync(path.join(__dirname, "..", "static", "dashboard.css"), "utf8");
  assert.ok(html.includes("<title>IoT Network Security Gateway</title>"));
  assert.ok(html.includes("<h1>IoT Network Security Gateway</h1>"));
  assert.ok(html.includes("Real-Time Traffic Monitoring"));
  assert.doesNotMatch(`${html}\n${fs.readFileSync(path.join(__dirname, "..", "static", "dashboard.js"), "utf8")}`, /AI[- ]powered|machine[- ]learning/i);
  for (const section of ["security-overview", "network-traffic", "security-activity", "attack-statistics", "settings"]) {
    assert.ok(html.includes(`id="${section}"`));
    assert.ok(html.includes(`href="#${section}"`));
  }
  assert.ok(html.includes(
    "Configured detection rules flagged unusual network activity for review. These indicators are not, by themselves, confirmation of an attack.",
  ));
  for (const color of ["#071329", "#08172E", "#102344", "#132B4D", "#1E3A5F", "#38BDF8", "#55C9FF", "#F59E0B", "#22C55E", "#EF4444", "#F8FAFC", "#9BB4D2", "#7187A6"]) {
    assert.ok(css.toLowerCase().includes(color.toLowerCase()), `missing palette value ${color}`);
  }
});
