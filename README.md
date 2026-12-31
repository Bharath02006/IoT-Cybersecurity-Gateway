# IoT Cybersecurity Gateway

A Windows-hosted gateway prototype for observing an IoT Ethernet test network, identifying configured devices, and surfacing traffic patterns that may need investigation. The project combines ESP32 telemetry, Scapy/Npcap packet capture, baseline-derived traffic rules, heuristic indicators, and a live Flask dashboard.

> **Scope:** This project provides visibility and alerting for a controlled lab network. It does not automatically block traffic, quarantine devices, or confirm that an attack has occurred.

## Problem statement

Small IoT test networks often provide little visibility into device activity. This project brings together packet observations, adapter measurements, and ESP32 status telemetry so an operator can review traffic rates, device identity evidence, and possible anomalies from one local dashboard.

The findings are screening indicators. Unknown traffic is not automatically classified as malicious, and missing packet responses do not prove that a connection failed.

## Architecture and data flow

### System architecture diagram

![IoT Cybersecurity Gateway system architecture, with network monitoring and ESP32-2 hardware control shown as separate flows](docs/images/system-architecture.png)

The blue path represents captured Ethernet traffic on the configured adapter; the teal path is ESP32-1 application-level sample telemetry sent by HTTP. Purple paths show the separate ESP32-2 hardware-control channel over USB serial, with a dashed optional route through the existing serial-to-TCP bridge client.

1. **ESP32-1 telemetry:** The W5500 obtains an address using DHCP. The sketch sends a fixed JSON sample (`device`, `packet_size`, `port`, and `frequency`) to the gateway over HTTP every five seconds. These fields are application-level sample values; they are not measurements of captured Ethernet traffic.
2. **Traffic observation:** The gateway resolves and verifies the configured capture adapter, captures packets using Scapy/Npcap, and forms five-second observation windows. Windows interface counters are also read for adapter-level measurements.
3. **Analysis:** The gateway applies device identity and traffic policy checks, evaluates rate rules against a local Scapy baseline, and runs possible port-scan and repeated-connection-attempt detectors. Results and completeness diagnostics are retained in bounded in-memory histories.
4. **Dashboard:** The browser periodically requests `/api/dashboard` and displays the current status, measurements, device evidence, and findings.
5. **ESP32-2:** Button and heartbeat messages arrive as newline-delimited JSON over serial. A button event can request a bounded local traffic demonstration. The gateway can send indicator commands back over the same serial connection. A TCP bridge is available when ESP32-2 is attached to another computer.

The live dashboard path uses Scapy/Npcap. The repository also contains PktMon parsing and observation utilities; they are not a claim that the live dashboard is using PktMon for its continuous packet stream.

## Technologies

- Python and Flask for the gateway API and dashboard server
- Scapy and Npcap for packet capture on Windows
- Windows PowerShell/.NET network-interface counters
- Vanilla HTML, CSS, and JavaScript for the dashboard
- Arduino C++ for the ESP32 sketches
- Arduino Ethernet/SPI libraries for the ESP32-1 W5500 connection
- ArduinoJson for ESP32-2 serial messages
- pyserial and TCP sockets for ESP32-2 transport

`requirements.txt` also includes scikit-learn and joblib. A standalone `AnomalyDetector` wrapper exists in `gateway/detector.py`, but it is not connected to the live gateway detection path. The running dashboard's findings are based on rules and heuristics; no trained machine-learning model is used for live detection.

## Detection, risk indicators, and mitigation scope

### Implemented indicators

- **Traffic flood / volume spike:** Measured packet and byte rates are compared with thresholds derived from labeled quiet-traffic baseline windows. The baseline loader uses the 95th percentile multiplied by a margin (default 2.0) and requires at least 20 valid samples for the Scapy baseline. Incomplete or mismatched capture windows are not treated as normal measurements.
- **Possible port scan:** The detector flags more than 10 unique destination ports observed for a source/destination within a 60-second window. This is a possible scan indicator, not an attack determination.
- **Possible repeated TCP connection attempts:** More than 10 unanswered TCP opens in a 60-second window can be reported. Missing SYN-ACK evidence does not establish that a connection failed.
- **Traffic policy and identity:** Configured device identities are corroborated using IP/MAC observations. Traffic can be identified as expected, known background, unknown, or identity-unverified. Unknown traffic alone is not an attack classification.
- **Heuristic risk score:** Available signals are combined into a bounded project-defined score and a `NORMAL`, `LOW`, `SUSPICIOUS`, or `HIGH_RISK` label. The score is not a probability or a validated measure of detection accuracy.

### ESP32-2 response

The gateway can use ESP32-2's red, yellow, and green LEDs and active-low buzzer as local status indicators. The firmware accepts a narrowly defined `set_indicators` command and rejects unsupported commands; it does not operate a relay or implement network blocking.

The two physical buttons request **test traffic demonstrations**, not mitigation actions: one targets packet rate and the other traffic volume. The gateway bounds these demonstrations (at most 100 UDP packets, no more than 1,200 payload bytes per packet, and no more than 10 seconds) and only targets an ESP32-1 address recently confirmed from observed telemetry. A valid local baseline and an available, verified capture interface are also required.

## Hardware and connections

### ESP32-1 and W5500

The monitor sketch uses the ESP32 VSPI bus with these W5500 signal pins:

| Signal | ESP32 GPIO |
|---|---:|
| SCK | 18 |
| MISO | 19 |
| MOSI | 23 |
| Chip select (CS) | 5 |
| Reset | 22 |

The sketch requests DHCP and sends HTTP telemetry to the gateway on port `5000`. The repository does not include a complete wiring diagram or power-design specification; follow the ESP32 and W5500 board documentation for power, ground, and electrical requirements.

### ESP32-2 indicators and buttons

The mitigation sketch configures button inputs on GPIO 32 and 33 with `INPUT_PULLUP`, LEDs on GPIO 25, 26, and 27, and an active-low buzzer on GPIO 18. The firmware debounces buttons and limits its buzzer-on interval. The source does not specify a complete external wiring diagram, LED resistor values, or component part numbers.

ESP32-2 communicates at **115200 baud** using newline-delimited JSON. It can connect directly to the gateway host by USB serial, or use the optional serial-to-TCP bridge.

### Gateway host

The current capture and counter implementation targets Windows. The capture adapter's name, description, interface index, IPv4 address, and MAC address are supplied through environment variables; no particular host adapter is assumed. Scapy verifies the configured identity, and Npcap must be installed and able to access that adapter.

## Installation and execution

### Prerequisites

- Windows host with an Ethernet capture adapter available to Npcap
- Python 3 and the packages in `requirements.txt`
- Npcap installed for Scapy packet capture
- ESP32 Arduino toolchain and the libraries used by the sketches when building firmware
- Node.js only if running the dashboard JavaScript test

Install Python dependencies from PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Compile and upload the sketches from the corresponding firmware directories:

- `firmware/esp32_1_monitor/esp32_1_monitor.ino`
- `firmware/esp32_2_mitigation/esp32_2_mitigation.ino`

The `esp32_2_buzzer_gpio_test` sketch is a temporary buzzer-only test, not the normal ESP32-2 firmware.
Before uploading ESP32-1 firmware, configure its telemetry token as described below. An existing ESP32-1 build without that token will receive HTTP 401 responses until it is rebuilt and reflashed.

### Configure the gateway

The Python gateway reads these variables from its process environment at startup. The bundled IPv4 values (`192.0.2.10`, `192.0.2.1`, and `192.0.2.0/24`) are documentation-only TEST-NET examples, not LAN defaults. Set real network values before running the gateway. The ESP32 MAC fallback is retained; the gateway adapter MAC has no fallback and must be supplied. The capture adapter name, description, and interface index are also required.

| Variable | Purpose |
|---|---|
| `GATEWAY_ESP32_IP` | ESP32-1's initial IPv4 identity; defaults to a documentation example |
| `GATEWAY_LAPTOP_IP` | Gateway adapter's IPv4 address; defaults to a documentation example |
| `GATEWAY_ESP32_MAC` | ESP32-1/W5500 MAC identity; defaults to the retained firmware example |
| `GATEWAY_LAPTOP_MAC` | Required gateway adapter MAC identity |
| `GATEWAY_NETWORK_CIDR` | IPv4 subnet used to validate ESP32-1 observations; defaults to a documentation example |
| `GATEWAY_ADAPTER_NAME` | Required Windows capture adapter name |
| `GATEWAY_ADAPTER_DESCRIPTION` | Required Windows capture adapter description |
| `GATEWAY_ADAPTER_INDEX` | Required positive Windows interface index |
| `GATEWAY_AUTH_TOKEN` | Required operator/dashboard credential, at least 32 characters |
| `GATEWAY_ESP32_TOKEN` | Required ESP32-1 telemetry bearer token, at least 32 characters |
| `GATEWAY_BRIDGE_TOKEN` | Required optional TCP bridge credential, at least 32 characters |
| `GATEWAY_BIND_HOST` | Flask bind IPv4 address; defaults to `127.0.0.1` |
| `GATEWAY_BRIDGE_HOST` | TCP bridge bind IPv4 address; defaults to `127.0.0.1` |

IP values must be valid IPv4 addresses and belong to the configured CIDR. MAC values may use colon or hyphen separators. Discover your adapter and set its identity in PowerShell:

```powershell
Get-NetAdapter | Format-Table -AutoSize Name, InterfaceDescription, InterfaceIndex, MacAddress
$adapterName = Read-Host "Capture adapter name from the table"
$adapter = Get-NetAdapter -Name $adapterName
$address = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike "169.254.*" } |
    Select-Object -First 1
if (-not $address) { throw "No usable IPv4 address was found for this adapter." }
$env:GATEWAY_ADAPTER_NAME = $adapter.Name
$env:GATEWAY_ADAPTER_DESCRIPTION = $adapter.InterfaceDescription
$env:GATEWAY_ADAPTER_INDEX = [string]$adapter.InterfaceIndex
$env:GATEWAY_LAPTOP_MAC = $adapter.MacAddress
$env:GATEWAY_LAPTOP_IP = $address.IPAddress
$env:GATEWAY_NETWORK_CIDR = "$($address.IPAddress)/$($address.PrefixLength)"
$env:GATEWAY_ESP32_IP = Read-Host "ESP32-1 current IPv4 address"
```

If the ESP32 uses a non-default MAC, also set `GATEWAY_ESP32_MAC`. Confirm the selected IPv4 address and subnet match the lab network. A `.env` file is ignored by Git but is **not** loaded automatically.

Generate three independent credentials in PowerShell. Keep these environment variables in the same shell used to start the gateway:

```powershell
$env:GATEWAY_AUTH_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))")
$env:GATEWAY_ESP32_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))")
$env:GATEWAY_BRIDGE_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))")
$authBytes = [Text.Encoding]::ASCII.GetBytes("gateway:$env:GATEWAY_AUTH_TOKEN")
$AuthHeaders = @{ Authorization = "Basic $([Convert]::ToBase64String($authBytes))" }
```

The dashboard and operator routes use HTTP Basic authentication with username `gateway` and the `GATEWAY_AUTH_TOKEN` value as the password. Browsers prompt when opening the dashboard; same-origin dashboard API requests then use that browser credential. ESP32-1 uses a separate Bearer token. To make it available to the sketch without committing it, create the ignored local header:

```powershell
@"
#pragma once
#define GATEWAY_ESP32_TOKEN "$env:GATEWAY_ESP32_TOKEN"
"@ | Set-Content -Encoding ascii .\firmware\esp32_1_monitor\gateway_esp32_secrets.h
```

Rebuild and reflash ESP32-1 after creating this header. The sketch keeps the existing `/data` endpoint, telemetry JSON, five-second interval, W5500 behavior, and hardware pins. If no valid token is configured, telemetry is skipped and reported on the serial console. The header is excluded by `.gitignore`.

The optional TCP bridge uses mutual nonce-based HMAC-SHA256 authentication with `GATEWAY_BRIDGE_TOKEN`; the token itself is not sent during its handshake. Each TCP JSONL frame is then HMAC-protected with a direction-specific session key and monotonic sequence number, so unauthenticated, altered, or replayed frames are rejected. The bridge client must have the same token in its environment. ESP32-2 firmware and its USB serial JSONL protocol are unchanged.

The Flask dashboard and TCP bridge bind only to localhost by default. To explicitly allow other machines to connect, set `GATEWAY_BIND_HOST` and/or `GATEWAY_BRIDGE_HOST` to a specific IPv4 address or `0.0.0.0` before starting the gateway. Remote HTTP access sends Basic credentials and ESP32 telemetry uses bearer authentication over HTTP, which does not encrypt traffic. The bridge's mutual authentication and frame integrity do not encrypt its data stream. Use a trusted network or VPN; for remote web access, place the gateway behind TLS, and do not expose these ports directly to the public Internet.

Because ESP32-1 sends telemetry over Ethernet, set `GATEWAY_BIND_HOST` to the gateway's Ethernet IPv4 address (or deliberately to `0.0.0.0` with suitable firewall restrictions) when enabling that connection. The default `127.0.0.1` binding serves only clients on the gateway host.

For the ESP32-1 firmware, `GATEWAY_BACKEND_IP` and `GATEWAY_ESP32_MAC` are compile-time definitions. The sketch retains the current values as fallbacks; override them with compiler definitions or edit the corresponding `#ifndef` defaults when compiling for a different network/device.

### Start the gateway

```powershell
python -m gateway.receiver
```

This starts the Flask server on port `5000`, starts the ESP32-2 TCP bridge listener on port `5001`, and attempts to start Scapy capture and monitoring. Open `http://127.0.0.1:5000/` on the gateway host and authenticate as `gateway` with `GATEWAY_AUTH_TOKEN`. If the adapter cannot be verified or Npcap is unavailable, monitoring will report an error rather than silently treating the capture as healthy.

### Create a local Scapy baseline

The Scapy baseline contains adapter identity information and is excluded from Git. Without a valid local Scapy baseline, the application can start, but the Scapy rate rules and button-triggered demonstrations will not have usable thresholds.

With the gateway running, start collection from the gateway host (the endpoint is restricted to localhost):

```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:5000/api/baseline/scapy-flow/collect" `
  -Headers $AuthHeaders
```

Collection takes 100 seconds and requests twenty five-second samples. Check its status with:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/baseline/scapy-flow/status" `
  -Headers $AuthHeaders
```

The output is written to `data/baseline/local_adapter_scapy_flow_quiet.csv`, which is ignored by Git. The collector requires an available, verified capture interface and does not overwrite an existing baseline. The published baseline CSVs use synthetic adapter labels and identifiers; collect local quiet baselines for the actual adapter before relying on baseline-derived rate thresholds.

### Connect ESP32-2

For USB serial attached to the gateway host, the backend exposes an operator-requested connection endpoint. Example for `COM4`:

```powershell
$body = @{ port = "COM4" } | ConvertTo-Json
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:5000/api/esp32-2/connect" `
  -ContentType "application/json" `
  -Headers $AuthHeaders `
  -Body $body
```

For ESP32-2 attached to a separate computer, run the bridge client there (install `pyserial` on that computer):

```powershell
$GatewayHost = Read-Host "Gateway host name or IP"
$secureBridgeToken = Read-Host "Enter the gateway's GATEWAY_BRIDGE_TOKEN" -AsSecureString
$tokenPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureBridgeToken)
try {
    $env:GATEWAY_BRIDGE_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($tokenPointer)
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($tokenPointer)
    $secureBridgeToken.Dispose()
}
python tools\esp32_2_bridge_client.py --serial-port COM4 --host $GatewayHost
```

Enter the same token configured in the gateway process when prompted. This sets the environment variable only for the current PowerShell session and its child process. The bridge client reconnects to the gateway's TCP port `5001`; to allow a remote client, configure `GATEWAY_BRIDGE_HOST` on the gateway to its LAN address or `0.0.0.0`. Keep the connection on a trusted network or VPN.

## Dashboard

The dashboard is served at `/` and refreshes from `/api/dashboard`. It includes:

- Gateway, monitoring, packet-capture, and ESP32-2 connection status
- Verified device count and observed IP/MAC identity evidence
- Latest measured packet and data rates, plus a traffic-window graph
- Current heuristic risk label/score and the latest recorded finding
- Security-alert history and retained attack-statistic summaries
- Detection component status and read-only runtime settings
- ESP32-2 hardware activity and physical-button traffic demonstration results

Dashboard histories and packet events are bounded in-memory state; the project does not configure a persistent database.

## Dashboard Preview

![IoT Cybersecurity Gateway dashboard preview with synthetic sample data](docs/images/dashboard-demo.png)

This screenshot contains synthetic sample data for preview purposes only; it does not show live gateway telemetry.

## Project structure

```text
.
├── .gitignore
├── README.md
├── requirements.txt
├── data/
│   └── baseline/
│       ├── example_quiet_baseline.csv # synthetic example counter baseline
│       └── example_flow_baseline.csv  # synthetic example PktMon baseline
├── firmware/
│   ├── esp32_1_monitor/
│   │   └── esp32_1_monitor.ino
│   ├── esp32_2_mitigation/
│   │   └── esp32_2_mitigation.ino
│   └── esp32_2_buzzer_gpio_test/
│       └── esp32_2_buzzer_gpio_test.ino
├── gateway/
│   ├── connection_attempts.py
│   ├── detector.py
│   ├── device_inventory.py
│   ├── esp32_bridge.py
│   ├── features.py
│   ├── link_stats.py
│   ├── live_packet_capture.py
│   ├── network_config.py
│   ├── port_observe.py
│   ├── port_scan.py
│   ├── quiet_baseline.py
│   ├── receiver.py
│   ├── risk_assessment.py
│   ├── rules.py
│   ├── serial_manager.py
│   ├── traffic_policy.py
│   └── windows.py
├── static/
│   ├── dashboard.css
│   └── dashboard.js
├── templates/
│   └── index.html
├── tests/
│   ├── test_*.py
│   └── test_dashboard.js
└── tools/
    └── esp32_2_bridge_client.py
```

The ignored `local_adapter_*.csv` files are generated from the user's capture environment and may contain local network identifiers. Keep them untracked. The published counter and PktMon baseline CSVs are synthetic examples (including adapter label and component/edge IDs); they are not baselines for a user's actual interface. These are distinct from the Scapy baseline required by the live Scapy rate rules.

## Testing

Run the Python unit tests from the project root:

```powershell
$env:GATEWAY_LAPTOP_MAC = "02:00:00:00:00:01"
$env:GATEWAY_ADAPTER_NAME = "Test Ethernet Adapter"
$env:GATEWAY_ADAPTER_DESCRIPTION = "Synthetic Ethernet Adapter"
$env:GATEWAY_ADAPTER_INDEX = "42"
$env:GATEWAY_AUTH_TOKEN = "test-admin-token-for-local-tests-000000000000"
$env:GATEWAY_ESP32_TOKEN = "test-esp32-token-for-local-tests-000000000000"
$env:GATEWAY_BRIDGE_TOKEN = "test-bridge-token-for-local-tests-000000000000"
python -m unittest discover -s tests -p "test_*.py"
```

These are synthetic test values only. Use your actual adapter settings when running the gateway.

Run the dashboard JavaScript tests with Node.js:

```powershell
node tests\test_dashboard.js
```

The Python suite uses synthetic credentials and includes HTTP authorization, bridge mutual-authentication, frame-integrity/replay checks, and firmware-safety checks. Actual firmware compilation and hardware behavior still require the appropriate Arduino board packages, libraries, boards, and connected hardware.
