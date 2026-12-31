const POLL_INTERVAL_MS = 1000;
const SVG_NS = "http://www.w3.org/2000/svg";
const byId = (id) => document.getElementById(id);

function isActualIpAddress(value) {
  if (typeof value !== "string" || value.trim() !== value || !value) return false;
  const octets = value.split(".");
  if (octets.length === 4 && octets.every((part) => /^\d{1,3}$/.test(part))) {
    return octets.every((part) => Number(part) >= 0 && Number(part) <= 255);
  }
  if (!value.includes(":")) return false;
  try {
    return new URL(`http://[${value}]/`).hostname.length > 0;
  } catch {
    return false;
  }
}

function formatTime(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString();
}

function finiteScore(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100;
}

function setBadge(element, label, status) {
  element.textContent = label;
  element.className = `status-badge status-${status || "unknown"}`;
}

function measuredFlow(measurement) {
  return measurement?.status === "measured"
    && Number.isFinite(measurement.packets_per_second)
    && measurement.packets_per_second >= 0
    && Number.isFinite(measurement.bytes_per_second)
    && measurement.bytes_per_second >= 0;
}

function latestMeasuredWindow(monitoring) {
  if (measuredFlow(monitoring?.flow_traffic_measurement)) {
    return {
      measurement: monitoring.flow_traffic_measurement,
      window: monitoring.latest_window || null,
    };
  }
  const windows = Array.isArray(monitoring?.windows) ? monitoring.windows : [];
  for (let index = windows.length - 1; index >= 0; index -= 1) {
    if (measuredFlow(windows[index]?.flow_traffic_measurement)) {
      return { measurement: windows[index].flow_traffic_measurement, window: windows[index] };
    }
  }
  return null;
}

function displayStatus(status, labels = {}) {
  if (typeof status !== "string" || !status) return "Status pending";
  return labels[status] || status.replace(/_/g, " ");
}

function appendDefinition(container, label, value) {
  if (value === null || value === undefined || value === "") return;
  const item = document.createElement("div");
  const term = document.createElement("dt");
  const description = document.createElement("dd");
  term.textContent = label;
  description.textContent = String(value);
  item.append(term, description);
  container.append(item);
}

function renderOverview(data) {
  const monitoring = data.monitoring || {};
  const risk = monitoring.current_risk_assessment || null;
  const inventory = data.network_inventory || {};
  const count = Number.isInteger(inventory.device_count) && inventory.device_count >= 0
    ? inventory.device_count
    : null;
  const latestMeasurement = latestMeasuredWindow(monitoring);

  byId("summary-risk-score").textContent = finiteScore(risk?.overall_score)
    ? `${risk.overall_score.toFixed(2)} / 100`
    : "No score yet";
  const latestWindowId = monitoring.latest_window?.capture_id;
  const currentIsLatest = Boolean(risk && risk.capture_id === latestWindowId);
  byId("summary-risk-note").textContent = currentIsLatest
    ? "Latest complete monitoring window"
    : risk
      ? "Latest window incomplete; last valid score retained"
      : "Collecting a complete assessment";
  const riskLevels = new Set(["NORMAL", "LOW", "SUSPICIOUS", "HIGH_RISK"]);
  byId("summary-risk-level").textContent = riskLevels.has(risk?.risk_level)
    ? risk.risk_level.replace(/_/g, " ")
    : "Analysis in progress";
  byId("summary-risk-level").className = `metric-value status-${String(risk?.risk_level || "analysis").toLowerCase()}`;
  byId("summary-risk-status").textContent = currentIsLatest
    ? "Current-window assessment"
    : risk
      ? "Last valid current-window assessment"
      : "Assessment is being established";

  byId("summary-devices").textContent = count === null ? "Count pending" : count.toLocaleString();
  byId("devices-count").textContent = count === null
    ? "Count pending"
    : `${count} verified device${count === 1 ? "" : "s"}`;
  byId("devices-metric-note").textContent = count === 0
    ? "No verified identities observed yet"
    : "Verified identities observed on the configured capture adapter";
  byId("summary-packet-rate").textContent = latestMeasurement
    ? `${latestMeasurement.measurement.packets_per_second.toFixed(2)} pkt/s`
    : "Collecting sample";
  byId("summary-packet-rate-note").textContent = latestMeasurement
    ? "Actual packet rate · latest measured window"
    : "No complete flow measurement yet";
  byId("summary-data-rate").textContent = latestMeasurement
    ? `${(latestMeasurement.measurement.bytes_per_second / 1024).toFixed(2)} KB/s`
    : "Collecting sample";
  byId("summary-data-rate-note").textContent = latestMeasurement
    ? "Actual data rate · 1 KB = 1,024 bytes"
    : "No complete flow measurement yet";

  const monitor = monitoring.status || "not_started";
  const monitorLabels = {
    running: "Monitoring active",
    starting: "Monitoring starting",
    stopping: "Monitoring stopping",
    failed: "Monitoring needs attention",
    stopped: "Monitoring stopped",
    not_started: "Monitoring not started",
  };
  setBadge(byId("monitor-status"), monitorLabels[monitor] || monitor.replace(/_/g, " "), monitor);
  const gatewayStatus = data.gateway?.status || "unknown";
  setBadge(byId("gateway-status"), displayStatus(gatewayStatus, { online: "Gateway online", offline: "Gateway offline" }), gatewayStatus);
  byId("sidebar-system-state").textContent = gatewayStatus === "online"
    ? "System Online" : gatewayStatus === "offline" ? "System Offline" : "Connection checking";
  byId("sidebar-status-light").className = `status-light ${gatewayStatus === "online" ? "is-online" : "is-offline"}`;
  const hardwareStatus = data.esp32_2?.connection_status || "unknown";
  setBadge(byId("esp32-2-status"), `ESP32-2 ${displayStatus(hardwareStatus)}`, hardwareStatus);
  const serverTime = formatTime(data.gateway?.server_time);
  byId("server-time").textContent = serverTime ? `Backend time · ${serverTime}` : "Backend clock not reported";
  byId("footer-time").textContent = serverTime ? `Backend updated ${serverTime}` : "Live system status";
}

function renderDevices(inventory, monitoring, esp32) {
  const container = byId("network-device-list");
  container.replaceChildren();
  const devices = Array.isArray(inventory?.devices) ? inventory.devices : [];
  const events = Array.isArray(monitoring?.live_packet_events) ? monitoring.live_packet_events : [];
  if (devices.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No verified device identity observed in captured adapter traffic yet.";
    container.append(empty);
  } else {
    for (const device of devices) {
      const card = document.createElement("article");
      card.className = "device-card";
      const cardTop = document.createElement("div");
      cardTop.className = "device-card-top";
      const name = document.createElement("strong");
      name.textContent = device.name || device.device_id || "Verified device";
      const observed = document.createElement("span");
      observed.className = "status-badge status-available";
      observed.textContent = "Observed";
      cardTop.append(name, observed);
      card.append(cardTop);

      const addresses = [];
      for (const address of device.ip_addresses || []) {
        if (isActualIpAddress(address)) addresses.push(`IP ${address}`);
      }
      for (const address of device.mac_addresses || []) {
        if (typeof address === "string" && address) addresses.push(`MAC ${address}`);
      }
      if (addresses.length) {
        const details = document.createElement("p");
        details.textContent = addresses.join(" · ");
        card.append(details);
      }

      const macs = new Set((device.mac_addresses || [])
        .filter((value) => typeof value === "string")
        .map((value) => value.toLowerCase()));
      const attributed = events.filter((event) => macs.size > 0 && (
        macs.has(String(event.source_mac || "").toLowerCase())
        || macs.has(String(event.destination_mac || "").toLowerCase())
      ));
      const metrics = document.createElement("div");
      metrics.className = "device-metrics";
      if (macs.size > 0) {
        const packetMetric = document.createElement("span");
        packetMetric.textContent = `${attributed.length.toLocaleString()} packets in retained capture`;
        metrics.append(packetMetric);
        const byteMetric = document.createElement("span");
        const sizesComplete = attributed.every((event) => (
          Number.isInteger(event.packet_size) && event.packet_size >= 0
        ));
        if (sizesComplete) {
          const packetBytes = attributed.reduce((total, event) => total + event.packet_size, 0);
          byteMetric.textContent = `${packetBytes.toFixed(2)} captured bytes`;
        } else {
          byteMetric.textContent = "Captured byte sizes are incomplete";
        }
        metrics.append(byteMetric);
      } else {
        const attribution = document.createElement("span");
        attribution.textContent = "No verified MAC for traffic attribution";
        metrics.append(attribution);
      }
      card.append(metrics);
      container.append(card);
    }
  }

  const hardwareContainer = byId("hardware-device-activity");
  hardwareContainer.replaceChildren();
  const hardware = esp32 && typeof esp32 === "object" ? esp32 : null;
  const hardwareCard = document.createElement("article");
  hardwareCard.className = "hardware-card";
  const hardwareTop = document.createElement("div");
  hardwareTop.className = "device-card-top";
  const hardwareName = document.createElement("strong");
  hardwareName.textContent = hardware?.device || "ESP32-2 bridge";
  const hardwareBadge = document.createElement("span");
  const status = hardware?.connection_status || "unknown";
  hardwareBadge.className = `status-badge status-${status}`;
  hardwareBadge.textContent = displayStatus(status, {
    connected: "Connected",
    disconnected: "Disconnected",
    connecting: "Connecting",
  });
  hardwareTop.append(hardwareName, hardwareBadge);
  hardwareCard.append(hardwareTop);
  const hardwareDetail = document.createElement("p");
  hardwareDetail.textContent = hardware?.port
    ? `Bridge transport: ${hardware.port}`
    : status === "connected" ? "Bridge connection is active" : "Bridge transport has not been reported";
  hardwareCard.append(hardwareDetail);
  hardwareContainer.append(hardwareCard);
}

const DISPLAY_MISSING = "\u2014";

function alertMeasurementUnit(alert) {
  const detectionType = alert?.detection_type || alert?.rule_name;
  if (detectionType === "traffic_flood") return "packets/s";
  if (detectionType === "traffic_volume_spike") return "bytes/s";
  if (alert?.evidence?.metric === "packets_per_second") return "packets/s";
  if (alert?.evidence?.metric === "bytes_per_second") return "bytes/s";
  return "";
}

function formatAlertMeasurement(value, unit = "") {
  if (typeof value !== "number" || !Number.isFinite(value)) return DISPLAY_MISSING;
  return `${value.toFixed(2)}${unit ? ` ${unit}` : ""}`;
}

function renderLatestAlert(alerts, monitoring, inventory) {
  const container = byId("latest-security-alert");
  container.replaceChildren();
  const entries = Array.isArray(alerts) ? alerts : [];
  const risk = monitoring?.current_risk_assessment;
  const alert = entries[0];

  const card = document.createElement("article");
  card.className = "latest-alert-card";
  const top = document.createElement("div");
  top.className = "alert-topline";
  const title = document.createElement("h3");
  const severity = alert?.severity || risk?.risk_level;
  const severityName = typeof severity === "string" ? severity.replace(/_/g, " ") : null;
  const severityClass = typeof severity === "string" ? severity.toLowerCase() : "";
  const badge = document.createElement("span");
  badge.className = `status-badge status-${severityClass || "unknown"}`;

  if (alert) {
    title.textContent = alert.title || alert.detection_type || "Recorded security finding";
    badge.textContent = severityName || "Finding recorded";
    const details = [];
    const metric = alert.evidence?.metric;
    if (typeof metric === "string") {
      const unit = alertMeasurementUnit(alert);
      const measured = formatAlertMeasurement(alert.measured_value, unit);
      const value = measured !== DISPLAY_MISSING
        ? `${measured} observed` : "measured evidence recorded";
      const thresholdValue = formatAlertMeasurement(alert.threshold, unit);
      const threshold = thresholdValue !== DISPLAY_MISSING
        ? `; configured threshold ${thresholdValue}` : "";
      details.push(`${metric.replace(/_/g, " ")}: ${value}${threshold}.`);
    }
    if (alert.button === 1 || alert.button === 2) {
      details.push(`Associated with Button ${alert.button} traffic demonstration.`);
    }
    const reason = document.createElement("p");
    reason.className = "alert-reason";
    reason.textContent = details.length
      ? details.join(" ")
      : "Configured detection rules recorded unusual network activity for review.";
    card.append(top, reason);

    const source = isActualIpAddress(alert.source_ip) ? alert.source_ip : null;
    if (source) {
      const sourceLine = document.createElement("p");
      const matchingDevice = (inventory?.devices || []).find((device) => (
        (device.ip_addresses || []).includes(source)
      ));
      sourceLine.textContent = matchingDevice
        ? `Source ${matchingDevice.name || matchingDevice.device_id} · ${source}`
        : `Source IP ${source}`;
      card.append(sourceLine);
    }
    if (Number.isFinite(alert.measured_value)) {
      const rateLine = document.createElement("p");
      if (metric === "packets_per_second") {
        rateLine.textContent = `Packet rate: ${formatAlertMeasurement(alert.measured_value, "packets/s")}`;
      } else if (metric === "bytes_per_second") {
        rateLine.textContent = `Data rate: ${formatAlertMeasurement(alert.measured_value, "bytes/s")}`;
      }
      if (rateLine.textContent) card.append(rateLine);
    }
    const timestamp = formatTime(alert.timestamp);
    if (timestamp) {
      const metadata = document.createElement("p");
      metadata.className = "alert-meta";
      metadata.textContent = `Recorded ${timestamp}`;
      card.append(metadata);
    }
  } else {
    const signals = Array.isArray(risk?.signals) ? risk.signals : [];
    const completeNormal = risk?.assessment_status === "complete"
      && risk?.risk_level === "NORMAL" && signals.length === 0;
    if (signals.length > 0) {
      const confirmedSuspicious = risk?.assessment_status === "complete"
        && ["SUSPICIOUS", "HIGH_RISK"].includes(risk?.risk_level);
      card.className += confirmedSuspicious ? " is-suspicious" : " is-warning";
      title.textContent = "Current assessment flagged unusual activity";
      badge.textContent = severityName || (confirmedSuspicious ? "Suspicious" : "Review");
      const names = signals.flatMap((signal) => (
        Array.isArray(signal?.detection_names) ? signal.detection_names : [signal?.signal]
      )).filter((name) => typeof name === "string");
      const detail = document.createElement("p");
      detail.className = "alert-reason";
      detail.textContent = names.length
        ? `Current assessment signals: ${[...new Set(names)].join(", ")}.`
        : "The current assessment contains findings for review.";
      card.append(top, detail);
    } else if (completeNormal) {
      card.className += " is-normal";
      title.textContent = "No active threats";
      badge.textContent = "Normal";
      const detail = document.createElement("p");
      detail.className = "alert-reason";
      detail.textContent = "The latest complete assessment found no configured detection signals.";
      card.append(top, detail);
    } else {
      card.className += " is-warning";
      title.textContent = "Analysis in progress";
      badge.className = "status-badge status-analysis";
      badge.textContent = "Evidence pending";
      const detail = document.createElement("p");
      detail.className = "alert-reason";
      detail.textContent = "A complete monitoring assessment is needed before the gateway can report a normal state.";
      card.append(top, detail);
    }
  }
  top.append(title, badge);
  container.append(card);
}

function renderAttackStatistics(alerts, monitoring) {
  const container = byId("attack-statistics-content");
  container.replaceChildren();
  const entries = Array.isArray(alerts) ? alerts : null;
  if (entries === null) {
    const pending = document.createElement("p");
    pending.className = "empty-state";
    pending.textContent = "Recorded finding totals are being checked";
    container.append(pending);
    byId("attack-statistics-count").textContent = "Records pending";
    return;
  }
  byId("attack-statistics-count").textContent = `${entries.length.toLocaleString()} retained record${entries.length === 1 ? "" : "s"}`;
  if (entries.length === 0) {
    const risk = monitoring?.current_risk_assessment;
    const noConfirmedSignals = risk?.assessment_status === "complete"
      && risk?.risk_level === "NORMAL"
      && (!Array.isArray(risk.signals) || risk.signals.length === 0);
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = noConfirmedSignals
      ? "No threats detected"
      : "No findings recorded yet; current assessment is still in progress.";
    container.append(empty);
    return;
  }
  const counts = new Map();
  for (const alert of entries) {
    const type = typeof alert?.detection_type === "string"
      ? alert.detection_type.replace(/_/g, " ") : "Other recorded finding";
    counts.set(type, (counts.get(type) || 0) + 1);
  }
  for (const [type, count] of counts) {
    const stat = document.createElement("article");
    stat.className = "stat-card";
    const number = document.createElement("strong");
    number.textContent = count.toLocaleString();
    const label = document.createElement("span");
    label.textContent = `${type} · retained findings`;
    stat.append(number, label);
    container.append(stat);
  }
}

function renderDetectionSummary(monitoring) {
  const container = byId("detection-summary");
  container.replaceChildren();
  const capture = monitoring?.live_packet_capture_status || {};
  const rules = monitoring?.flow_traffic_rule_analysis
    || monitoring?.latest_window?.flow_traffic_rule_analysis || {};
  const components = [
    {
      name: "Scapy Packet Monitoring",
      status: capture.status,
      labels: { available: "Capture adapter active", starting: "Capture initializing", stopped: "Capture stopped", error: "Capture needs attention", unavailable: "Capture needs attention" },
      detail: capture.reason || "Live Scapy capture service",
    },
    {
      name: "Rule-Based Detection",
      status: rules.status,
      labels: { evaluated: "Latest window evaluated", unevaluated: "Valid evidence still needed" },
      detail: rules.status === "evaluated" ? "Configured traffic rules evaluated" : "Uses measured packet and byte rates",
    },
    {
      name: "Baseline Analysis",
      status: rules.baseline_status,
      labels: { available: "Baseline loaded", unavailable: "Baseline needs valid samples" },
      detail: rules.baseline_error || "Configured baseline supports traffic assessment",
    },
  ];
  for (const component of components) {
    const row = document.createElement("div");
    row.className = "component-row";
    const copy = document.createElement("div");
    const name = document.createElement("strong");
    name.textContent = component.name;
    const detail = document.createElement("small");
    detail.textContent = component.detail;
    copy.append(name, detail);
    const badge = document.createElement("span");
    badge.className = `status-badge status-${component.status || "unknown"}`;
    badge.textContent = displayStatus(component.status, component.labels);
    row.append(copy, badge);
    container.append(row);
  }
}

function renderSettings(data) {
  const container = byId("settings-summary");
  container.replaceChildren();
  const monitoring = data.monitoring || {};
  const esp32 = data.esp32_2 || {};
  const capture = monitoring.live_packet_capture_status || {};
  const latest = latestMeasuredWindow(monitoring);
  const interfaceName = capture.interface
    || latest?.measurement?.interface?.name
    || latest?.window?.flow_traffic_rule_analysis?.evidence_scope?.name;
  if (Number.isFinite(monitoring.window_seconds) && monitoring.window_seconds > 0) {
    appendDefinition(container, "Monitoring window", `${formatAlertMeasurement(monitoring.window_seconds)} seconds`);
  }
  if (typeof interfaceName === "string" && interfaceName) {
    appendDefinition(container, "Capture interface", interfaceName);
  }
  if (typeof data.network_inventory?.source === "string") {
    appendDefinition(container, "Device inventory source", data.network_inventory.source.replace(/_/g, " "));
  }
  if (typeof esp32.port === "string" && esp32.port) {
    appendDefinition(container, "ESP32-2 transport", esp32.port);
  }
  if (container.children.length === 0) {
    const pending = document.createElement("p");
    pending.className = "empty-state";
    pending.textContent = "Read-only runtime details will appear when reported by the backend.";
    container.append(pending);
  }
}

function renderSystemStatus(data) {
  const banner = byId("system-status");
  const title = byId("system-state-title");
  const detail = byId("system-state-detail");
  const monitoring = data.monitoring || {};
  const risk = monitoring.current_risk_assessment;
  const signals = Array.isArray(risk?.signals) ? risk.signals : [];
  const monitorState = monitoring.status || "unknown";
  let state = "warning";
  let label = "Analysis in progress";
  let explanation = "A complete monitoring window is needed to confirm the current network state.";
  if (monitorState === "stopped" || monitorState === "not_started") {
    state = "stopped";
    label = "Monitoring stopped";
    explanation = monitoring.reason || "Start the backend monitoring service to collect a new assessment.";
  } else if (monitorState === "failed") {
    state = "warning";
    label = "Monitoring needs attention";
    explanation = monitoring.reason || "The backend reports that monitoring needs attention.";
  } else if (risk?.assessment_status === "complete" && signals.length > 0) {
    state = "suspicious";
    label = "Suspicious traffic detected";
    explanation = "A complete assessment contains configured detection signals for review.";
  } else if (risk?.assessment_status === "complete" && risk?.risk_level === "NORMAL" && signals.length === 0) {
    state = "normal";
    label = "Normal monitoring";
    explanation = "The latest complete assessment reported no configured detection signals.";
  }
  banner.className = `system-banner state-${state}`;
  title.textContent = label;
  detail.textContent = explanation;
  const hardware = data.esp32_2?.connection_status || "unknown";
  byId("system-hardware-status").textContent = displayStatus(hardware, {
    connected: "Connected",
    disconnected: "Disconnected",
    connecting: "Connecting",
  });
}

function renderAlerts(alerts, monitoring) {
  const alertHost = byId("security-alerts");
  let container = alertHost;
  if (alertHost.tagName.toLowerCase() !== "tbody") {
    const wrapper = document.createElement("div");
    wrapper.className = "security-alert-table-wrap";
    const table = document.createElement("table");
    table.className = "security-alert-table";
    table.setAttribute("aria-label", "Security alert history");
    const head = document.createElement("thead");
    const headerRow = document.createElement("tr");
    for (const [label, numeric] of [
      ["Time", false], ["Detection Reason", false], ["Risk Level", false],
      ["Risk Score", true], ["Observed Value", true], ["Threshold", true], ["Status", false],
    ]) {
      const heading = document.createElement("th");
      heading.setAttribute("scope", "col");
      if (numeric) heading.className = "numeric";
      heading.textContent = label;
      headerRow.append(heading);
    }
    head.append(headerRow);
    container = document.createElement("tbody");
    container.setAttribute("aria-live", "polite");
    table.append(head, container);
    wrapper.append(table);
    alertHost.replaceChildren(wrapper);
  }
  const empty = byId("alerts-empty");
  container.replaceChildren();
  const entries = Array.isArray(alerts) ? alerts : [];
  byId("alerts-status").textContent = `${entries.length} retained alert${entries.length === 1 ? "" : "s"}`;
  empty.hidden = entries.length > 0;
  if (entries.length === 0) {
    const risk = monitoring?.current_risk_assessment;
    const noConfirmedSignals = risk?.assessment_status === "complete"
      && risk?.risk_level === "NORMAL"
      && (!Array.isArray(risk.signals) || risk.signals.length === 0);
    empty.textContent = noConfirmedSignals
      ? "No threats detected"
      : "No findings recorded yet; current assessment is still in progress.";
  }

  const formatAlertDateTime = (value) => {
    if (typeof value !== "string") return DISPLAY_MISSING;
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return DISPLAY_MISSING;
    const pad = (part) => String(part).padStart(2, "0");
    const hour = date.getHours() % 12 || 12;
    return `${pad(date.getDate())}/${pad(date.getMonth() + 1)}/${date.getFullYear()}, `
      + `${pad(hour)}:${pad(date.getMinutes())}:${pad(date.getSeconds())} `
      + `${date.getHours() >= 12 ? "PM" : "AM"}`;
  };
  const orderedEntries = entries.slice().sort((first, second) => {
    const firstTime = Date.parse(first?.timestamp);
    const secondTime = Date.parse(second?.timestamp);
    if (Number.isFinite(firstTime) && Number.isFinite(secondTime)) return secondTime - firstTime;
    if (Number.isFinite(secondTime)) return 1;
    if (Number.isFinite(firstTime)) return -1;
    return 0;
  });
  for (const alert of orderedEntries) {
    const row = document.createElement("tr");
    const detectionType = typeof alert?.detection_type === "string"
      ? alert.detection_type : "";
    const detectionReason = typeof alert?.title === "string" && alert.title.trim()
      ? alert.title
      : detectionType
        ? detectionType.split("_").map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(" ")
        : DISPLAY_MISSING;
    const severity = typeof alert?.severity === "string" && alert.severity
      ? alert.severity : DISPLAY_MISSING;
    const severityClass = severity === DISPLAY_MISSING ? "unknown"
      : severity.toLowerCase().replace(/[^a-z0-9_-]/g, "");
    const unit = alertMeasurementUnit(alert);
    const observedValue = formatAlertMeasurement(alert?.measured_value, unit);
    const threshold = formatAlertMeasurement(alert?.threshold, unit);
    const status = typeof alert?.status === "string" && alert.status ? alert.status : DISPLAY_MISSING;
    const statusClass = status === DISPLAY_MISSING ? "unknown"
      : status.toLowerCase().replace(/[^a-z0-9_-]/g, "");
    const cells = [
      { value: formatAlertDateTime(alert?.timestamp) },
      { value: detectionReason },
      { value: severity, badge: `status-${severityClass}` },
      { value: finiteScore(alert?.risk_score) ? `${alert.risk_score.toFixed(2)} / 100` : DISPLAY_MISSING, className: "numeric" },
      { value: observedValue, className: "numeric" },
      { value: threshold, className: "numeric" },
      { value: status, badge: `status-${statusClass}` },
    ];
    for (const cell of cells) {
      const tableCell = document.createElement("td");
      if (cell.className) tableCell.className = cell.className;
      if (cell.badge) {
        const badge = document.createElement("span");
        badge.className = `status-badge ${cell.badge}`;
        badge.textContent = cell.value;
        tableCell.append(badge);
      } else {
        tableCell.textContent = cell.value;
      }
      row.append(tableCell);
    }
    container.append(row);
  }
}

function renderTrafficDemo(demo) {
  const container = byId("traffic-demo-activity");
  container.replaceChildren();
  if (!demo || ![1, 2].includes(demo.button) || demo.status === "idle") {
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No traffic demonstrations recorded.";
    container.append(empty);
    return;
  }

  const card = document.createElement("article");
  card.className = "security-alert-card traffic-demo-card";
  const title = document.createElement("h3");
  title.textContent = demo.button === 1
    ? "Button 1 · UDP packet-rate flood demonstration"
    : "Button 2 · UDP traffic-volume demonstration";
  const details = document.createElement("p");
  const fields = [`Status ${String(demo.status || "unknown").replace(/_/g, " ")}`];
  if (Number.isInteger(demo.packets_sent)) fields.push(`${demo.packets_sent} packets sent`);
  if (demo.transmission_status) fields.push(`Transmission ${String(demo.transmission_status).replace(/_/g, " ")}`);
  const detectionStatus = demo.detection_status || "awaiting_monitoring";
  fields.push(`Detection ${String(detectionStatus).replace(/_/g, " ")}`);
  details.textContent = fields.join(" · ");
  card.append(title, details);

  const results = Array.isArray(demo.detection_results) ? demo.detection_results : [];
  for (const result of results) {
    const outcome = document.createElement("p");
    const rule = result.rule_name || "traffic rule";
    const status = result.status || "unevaluated";
    const unit = alertMeasurementUnit(result);
    const measuredValue = formatAlertMeasurement(result.measured_value, unit);
    const thresholdValue = formatAlertMeasurement(result.threshold, unit);
    const measured = measuredValue !== DISPLAY_MISSING ? `; measured ${measuredValue}` : "";
    const threshold = thresholdValue !== DISPLAY_MISSING ? `; threshold ${thresholdValue}` : "";
    outcome.textContent = `${rule}: ${status}${measured}${threshold}`;
    card.append(outcome);
  }
  if (demo.reason) {
    const reason = document.createElement("p");
    reason.textContent = `Result detail: ${demo.reason}`;
    card.append(reason);
  }
  container.append(card);
}

function createSvgNode(tag, attributes = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, String(value));
  if (text !== null) node.textContent = text;
  return node;
}

function niceAxisStep(maximum) {
  if (!Number.isFinite(maximum) || maximum <= 0) return 1;
  const raw = maximum / 4;
  const magnitude = 10 ** Math.floor(Math.log10(raw));
  const scaled = raw / magnitude;
  const factor = scaled <= 1 ? 1 : scaled <= 2 ? 2 : scaled <= 2.5 ? 2.5 : scaled <= 5 ? 5 : 10;
  return factor * magnitude;
}

function measuredLinePath(rows, key, xFor, yFor) {
  let path = "";
  let active = false;
  for (const row of rows) {
    const value = row[key];
    if (!Number.isFinite(value)) {
      active = false;
      continue;
    }
    const command = active ? "L" : "M";
    path += `${path ? " " : ""}${command} ${xFor(row)} ${yFor(value)}`;
    active = true;
  }
  return path;
}

function formatAxisValue(value, digits = 2) {
  return value.toLocaleString(undefined, {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}

function smoothLinePath(points) {
  if (!Array.isArray(points) || points.length === 0) return "";
  const commands = [];
  let segment = [];

  const appendSegment = () => {
    if (segment.length === 0) return;
    commands.push(`M ${segment[0].x} ${segment[0].y}`);
    if (segment.length === 1) return;

    const slopes = [];
    for (let index = 0; index < segment.length - 1; index += 1) {
      const dx = segment[index + 1].x - segment[index].x;
      slopes.push(dx > 0
        ? (segment[index + 1].y - segment[index].y) / dx
        : 0);
    }
    const tangents = Array(segment.length).fill(0);
    tangents[0] = slopes[0];
    tangents[tangents.length - 1] = slopes[slopes.length - 1];
    for (let index = 1; index < segment.length - 1; index += 1) {
      const previous = slopes[index - 1];
      const next = slopes[index];
      if (previous * next > 0) {
        tangents[index] = (2 * previous * next) / (previous + next);
      }
    }

    for (let index = 0; index < segment.length - 1; index += 1) {
      const start = segment[index];
      const end = segment[index + 1];
      const dx = end.x - start.x;
      const slope = slopes[index];
      let startTangent = tangents[index];
      let endTangent = tangents[index + 1];
      if (dx <= 0 || slope === 0) {
        startTangent = 0;
        endTangent = 0;
      } else {
        const alpha = startTangent / slope;
        const beta = endTangent / slope;
        const magnitude = alpha * alpha + beta * beta;
        if (magnitude > 9) {
          const scale = 3 / Math.sqrt(magnitude);
          startTangent = scale * alpha * slope;
          endTangent = scale * beta * slope;
        }
      }
      commands.push(
        `C ${start.x + dx / 3} ${start.y + startTangent * dx / 3} `
        + `${end.x - dx / 3} ${end.y - endTangent * dx / 3} `
        + `${end.x} ${end.y}`,
      );
    }
  };

  for (const point of points) {
    if (Number.isFinite(point?.x) && Number.isFinite(point?.y)) {
      segment.push(point);
    } else {
      appendSegment();
      segment = [];
    }
  }
  appendSegment();
  return commands.join(" ");
}

function renderTraffic(monitoring) {
  const svg = byId("traffic-chart");
  svg.replaceChildren();
  const capture = monitoring?.live_packet_capture_status || {};
  const captureStatus = capture.status || "unknown";
  setBadge(byId("traffic-capture-status"), displayStatus(captureStatus, {
    available: "Capture adapter active",
    starting: "Capture initializing",
    stopped: "Capture stopped",
    error: "Capture needs attention",
    unavailable: "Capture needs attention",
  }), captureStatus);
  const eventCount = monitoring?.live_packet_event_count;
  byId("traffic-event-count").textContent = Number.isInteger(eventCount) && eventCount >= 0
    ? eventCount.toLocaleString() : "Count pending";

  const windows = Array.isArray(monitoring?.windows) ? monitoring.windows : [];
  const sourceWindows = windows.length > 0
    ? windows
    : (monitoring?.latest_window ? [monitoring.latest_window] : []);
  const rows = sourceWindows.map((window) => {
    const timestamp = typeof window?.timestamp_utc === "string"
      ? Date.parse(window.timestamp_utc) : Number.NaN;
    const measurement = window?.flow_traffic_measurement;
    const valid = measuredFlow(measurement);
    return {
      timestamp,
      packets: valid ? measurement.packets_per_second : null,
      data: valid ? measurement.bytes_per_second / 1024 : null,
    };
  }).filter((row) => Number.isFinite(row.timestamp)).sort((a, b) => b.timestamp - a.timestamp);

  const latest = latestMeasuredWindow(monitoring);
  byId("traffic-rate").textContent = latest
    ? `${latest.measurement.packets_per_second.toFixed(2)} pkt/s · ${(latest.measurement.bytes_per_second / 1024).toFixed(2)} KB/s`
    : "Measurement pending";

  const width = 1000;
  const height = 360;
  const left = 66;
  const right = 70;
  const top = 22;
  const bottom = 58;
  const plotHeight = height - top - bottom;
  const plotWidth = width - left - right;
  const packetValues = rows.map((row) => row.packets).filter(Number.isFinite);
  const dataValues = rows.map((row) => row.data).filter(Number.isFinite);
  const packetStep = niceAxisStep(Math.max(0, ...packetValues));
  const dataStep = niceAxisStep(Math.max(0, ...dataValues));
  const packetMaximum = packetStep * 4;
  const dataMaximum = dataStep * 4;
  const measuredRows = rows.filter((row) => Number.isFinite(row.packets) && Number.isFinite(row.data));
  const firstTime = measuredRows.length ? measuredRows[0].timestamp : 0;
  const lastTime = measuredRows.length ? measuredRows[measuredRows.length - 1].timestamp : firstTime;
  const configuredWindowSeconds = Number(monitoring?.window_seconds);
  const observedStepMs = measuredRows.length > 1
    ? (firstTime - lastTime) / (measuredRows.length - 1) : 0;
  const windowStepMs = Number.isFinite(configuredWindowSeconds) && configuredWindowSeconds > 0
    ? configuredWindowSeconds * 1000 : observedStepMs;
  const timeWindowMs = windowStepMs * 63;
  const xFor = (row) => left + (timeWindowMs > 0
    ? Math.max(0, Math.min(1, (firstTime - row.timestamp) / timeWindowMs)) * plotWidth
    : 0);
  const packetY = (value) => height - bottom - (value / packetMaximum) * plotHeight;
  const dataY = (value) => height - bottom - (value / dataMaximum) * plotHeight;

  svg.append(
    createSvgNode("title", { id: "traffic-chart-title" }, "Measured network packet and data rates"),
    createSvgNode("desc", { id: "traffic-chart-desc" }, "Actual timestamped capture-window measurements. Packet rate and data rate use separate vertical scales."),
  );
  for (let tick = 0; tick <= 4; tick += 1) {
    const ratio = tick / 4;
    const y = height - bottom - ratio * plotHeight;
    svg.append(
      createSvgNode("line", { x1: left, y1: y, x2: width - right, y2: y, class: "chart-gridline" }),
      createSvgNode("text", {
        x: left - 9, y: y + 4, "text-anchor": "end", class: "chart-axis-text",
      }, packetValues.length ? formatAxisValue(tick * packetStep) : "—"),
      createSvgNode("text", {
        x: width - right + 9, y: y + 4, "text-anchor": "start", class: "chart-axis-text",
      }, dataValues.length ? formatAxisValue(tick * dataStep, 2) : "—"),
    );
  }
  svg.append(
    createSvgNode("line", { x1: left, y1: top, x2: left, y2: height - bottom, class: "chart-axis" }),
    createSvgNode("line", { x1: width - right, y1: top, x2: width - right, y2: height - bottom, class: "chart-axis" }),
    createSvgNode("line", { x1: left, y1: height - bottom, x2: width - right, y2: height - bottom, class: "chart-axis" }),
    createSvgNode("text", {
      x: 18, y: top + plotHeight / 2,
      transform: `rotate(-90 18 ${top + plotHeight / 2})`,
      "text-anchor": "middle", class: "chart-axis-title",
    }, "Packet Rate (pkt/s)"),
    createSvgNode("text", {
      x: width - 15, y: top + plotHeight / 2,
      transform: `rotate(90 ${width - 15} ${top + plotHeight / 2})`,
      "text-anchor": "middle", class: "chart-axis-title",
    }, "Data Rate (KB/s)"),
  );

  if (rows.length > 0) {
    const labelCount = Math.min(6, rows.length);
    const indexes = new Set(Array.from({ length: labelCount }, (_value, index) => (
      labelCount === 1 ? 0 : Math.round(index * (rows.length - 1) / (labelCount - 1))
    )));
    for (const index of indexes) {
      const row = rows[index];
      const timestampLabel = new Date(row.timestamp).toLocaleTimeString([], {
        hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
      });
      svg.append(createSvgNode("text", {
        x: xFor(row), y: height - bottom + 20,
        "text-anchor": index === 0 ? "start" : index === rows.length - 1 ? "end" : "middle",
        class: "chart-axis-text",
      }, timestampLabel));
    }
  }

  const series = [
    { key: "packets", y: packetY, lineClass: "chart-line packet-rate-line", pointClass: "chart-point packet-rate-point", label: "Packet rate" },
    { key: "data", y: dataY, lineClass: "chart-line data-rate-line", pointClass: "chart-point data-rate-point", label: "Data rate" },
  ];
  let hasMeasurements = false;
  for (const item of series) {
    const path = measuredLinePath(rows, item.key, xFor, item.y);
    if (path) {
      hasMeasurements = true;
      svg.append(createSvgNode("path", {
        d: path,
        class: item.lineClass,
        "aria-label": `${item.label} from actual measured windows`,
      }));
    }
    for (const row of rows) {
      if (!Number.isFinite(row[item.key])) continue;
      hasMeasurements = true;
      const unit = item.key === "packets" ? "packets/s" : "KB/s";
      const formattedValue = `${row[item.key].toFixed(2)} ${unit}`;
      const point = createSvgNode("circle", {
        cx: xFor(row), cy: item.y(row[item.key]), r: 3,
        class: item.pointClass,
        "aria-label": `${item.label}: ${formattedValue}`,
      });
      point.append(createSvgNode("title", {}, formattedValue));
      svg.append(point);
    }
  }
  if (!hasMeasurements) {
    svg.append(createSvgNode("text", {
      x: left + plotWidth / 2, y: top + plotHeight / 2,
      class: "chart-empty-state",
    }, "Monitoring network traffic"));
  }
  const measuredCount = rows.filter((row) => Number.isFinite(row.packets) && Number.isFinite(row.data)).length;
  byId("traffic-caption").textContent = measuredCount > 0
    ? `${measuredCount} timestamped measured window${measuredCount === 1 ? "" : "s"} shown. Only actual Scapy/Npcap measurements are plotted.`
    : "Monitoring network traffic. Completed measurements will appear here.";
}

function renderDashboard(data) {
  renderOverview(data);
  renderDevices(data.network_inventory, data.monitoring, data.esp32_2);
  renderLatestAlert(data.security_alerts, data.monitoring, data.network_inventory);
  renderAttackStatistics(data.security_alerts, data.monitoring);
  renderDetectionSummary(data.monitoring);
  renderSettings(data);
  renderSystemStatus(data);
  renderAlerts(data.security_alerts, data.monitoring);
  renderTrafficDemo(data.traffic_demo);
  renderTraffic(data.monitoring);
}

async function refreshDashboard() {
  try {
    const response = await fetch("/api/dashboard", { cache: "no-store" });
    if (!response.ok) throw new Error(`Dashboard API returned HTTP ${response.status}`);
    renderDashboard(await response.json());
  } catch (error) {
    setBadge(byId("gateway-status"), "Gateway offline", "offline");
    setBadge(byId("monitor-status"), "Status check failed", "failed");
    setBadge(byId("esp32-2-status"), "ESP32-2 status check failed", "unknown");
    byId("alerts-status").textContent = "Backend refresh failed; dashboard will retry.";
    byId("sidebar-system-state").textContent = "System Offline";
    byId("sidebar-status-light").className = "status-light is-offline";
    byId("system-state-title").textContent = "Gateway connection needs attention";
    byId("system-state-detail").textContent = "The dashboard could not refresh current backend state.";
    byId("system-hardware-status").textContent = "Connection check failed";
    byId("system-status").className = "system-banner state-warning";
  }
}

function initializeNavigation() {
  if (typeof document.querySelectorAll !== "function") return;
  const links = [...document.querySelectorAll(".nav-link")];
  for (const link of links) {
    link.addEventListener("click", () => {
      for (const item of links) {
        const current = item === link;
        item.className = current ? "nav-link is-current" : "nav-link";
        if (current) item.setAttribute("aria-current", "page");
        else item.removeAttribute("aria-current");
      }
    });
  }
}

initializeNavigation();
refreshDashboard();
window.setInterval(refreshDashboard, POLL_INTERVAL_MS);
