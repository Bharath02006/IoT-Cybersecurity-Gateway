#include <SPI.h>
#include <Ethernet.h>

#if __has_include("gateway_esp32_secrets.h")
#include "gateway_esp32_secrets.h"
#endif

// ESP32 VSPI wiring to the W5500.
const int W5500_SCK_PIN = 18;
const int W5500_MISO_PIN = 19;
const int W5500_MOSI_PIN = 23;
const int W5500_CS_PIN = 5;
const int W5500_RESET_PIN = 22;

const unsigned long DHCP_RETRY_INTERVAL_MS = 10000;
const unsigned long TELEMETRY_INTERVAL_MS = 5000;
const uint16_t BACKEND_PORT = 5000;
const unsigned long HTTP_TIMEOUT_MS = 3000;

// Override these build definitions to use different device and backend addresses.
#ifndef GATEWAY_ESP32_MAC
#define GATEWAY_ESP32_MAC {0x02, 0x45, 0x53, 0x50, 0x31, 0x01}
#endif
#ifndef GATEWAY_BACKEND_IP
#define GATEWAY_BACKEND_IP IPAddress(192, 0, 2, 1)
#endif
#ifndef GATEWAY_ESP32_TOKEN
#define GATEWAY_ESP32_TOKEN ""
#endif

byte macAddress[] = GATEWAY_ESP32_MAC;
const IPAddress backendIp = GATEWAY_BACKEND_IP;
const char telemetryToken[] = GATEWAY_ESP32_TOKEN;

// Keep the existing telemetry format unchanged.
const char TELEMETRY_JSON[] =
    "{\"device\":\"ESP32-1\",\"packet_size\":120,\"port\":80,\"frequency\":5}";

bool ethernetReady = false;
unsigned long lastDhcpAttempt = 0;
unsigned long lastTelemetryAttempt = 0;

void printHardwareStatus() {
  Serial.print("Ethernet hardware: ");
  switch (Ethernet.hardwareStatus()) {
    case EthernetW5500:
      Serial.println("W5500 detected");
      break;
    case EthernetW5200:
      Serial.println("W5200 detected (expected W5500)");
      break;
    case EthernetW5100:
      Serial.println("W5100 detected (expected W5500)");
      break;
    default:
      Serial.println("no supported Ethernet hardware detected");
      break;
  }
}

void printLinkStatus() {
  Serial.print("Ethernet link: ");
  switch (Ethernet.linkStatus()) {
    case LinkON:
      Serial.println("connected");
      break;
    case LinkOFF:
      Serial.println("disconnected");
      break;
    default:
      Serial.println("unknown");
      break;
  }
}

bool connectEthernet() {
  Serial.println("DHCP: requesting an address (timeout 60 s)...");

  // Library 2.0.2 defaults: 60000 ms total DHCP timeout, 4000 ms per response.
  const int dhcpResult = Ethernet.begin(macAddress);

  // BEGIN TEMPORARY W5500 SHAR READBACK DIAGNOSTIC
  if (Ethernet.hardwareStatus() == EthernetW5500) {
    byte actualMac[6];
    Ethernet.MACAddress(actualMac);

    Serial.print("W5500 SHAR readback: ");
    for (uint8_t i = 0; i < 6; ++i) {
      if (actualMac[i] < 0x10) {
        Serial.print('0');
      }
      Serial.print(actualMac[i], HEX);
      if (i < 5) {
        Serial.print(':');
      }
    }
    Serial.println();
  } else {
    Serial.println("W5500 SHAR readback: unavailable; W5500 not detected");
  }
  // END TEMPORARY W5500 SHAR READBACK DIAGNOSTIC

  // Ethernet.begin() returns 0 both for chip initialization failure and DHCP
  // failure, so report detected hardware and link state after it has run.
  printHardwareStatus();
  printLinkStatus();

  if (dhcpResult == 0) {
    ethernetReady = false;
    if (Ethernet.hardwareStatus() == EthernetNoHardware) {
      Serial.println("DHCP: not started because W5500 initialization/detection failed.");
    } else {
      Serial.println("DHCP: failed; no lease was obtained from the network.");
    }
    return false;
  }

  const IPAddress assignedIp = Ethernet.localIP();
  if (assignedIp == IPAddress(0, 0, 0, 0)) {
    ethernetReady = false;
    Serial.println("DHCP: library reported success but local IP is 0.0.0.0.");
    return false;
  }

  ethernetReady = true;
  Serial.print("DHCP: lease acquired, ESP32 IP ");
  Serial.println(assignedIp);
  return true;
}

bool postTelemetryOnce() {
  if (!ethernetReady) {
    Serial.println("HTTP: skipped; Ethernet has no DHCP lease.");
    return false;
  }
  if (sizeof(telemetryToken) <= 32) {
    Serial.println("HTTP: skipped; configure GATEWAY_ESP32_TOKEN in gateway_esp32_secrets.h.");
    return false;
  }

  EthernetClient client;
  client.setTimeout(HTTP_TIMEOUT_MS);

  Serial.print("HTTP: POST http://");
  Serial.print(backendIp);
  Serial.print(":");
  Serial.print(BACKEND_PORT);
  Serial.println("/data");

  if (!client.connect(backendIp, BACKEND_PORT)) {
    Serial.println("HTTP: TCP connection failed.");
    client.stop();
    return false;
  }

  client.print("POST /data HTTP/1.1\r\n");
  client.print("Host: ");
  client.print(backendIp);
  client.print(":");
  client.print(BACKEND_PORT);
  client.print("\r\n");
  client.print("Authorization: Bearer ");
  client.print(telemetryToken);
  client.print("\r\n");
  client.print("Content-Type: application/json\r\n");
  client.print("Content-Length: ");
  client.print(sizeof(TELEMETRY_JSON) - 1);
  client.print("\r\nConnection: close\r\n\r\n");
  client.print(TELEMETRY_JSON);

  const String statusLine = client.readStringUntil('\n');
  String trimmedStatus = statusLine;
  trimmedStatus.trim();
  if (trimmedStatus.length() == 0) {
    Serial.println("HTTP: request sent, but no response status line arrived.");
    client.stop();
    return false;
  }

  Serial.print("HTTP response: ");
  Serial.println(trimmedStatus);
  const bool succeeded = trimmedStatus.startsWith("HTTP/1.1 2") ||
                         trimmedStatus.startsWith("HTTP/1.0 2");
  Serial.println(succeeded ? "HTTP: telemetry accepted." :
                             "HTTP: server returned a non-success status.");
  client.stop();
  return succeeded;
}

void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println();
  Serial.println("ESP32-1 W5500 telemetry firmware starting");
  Serial.println("Build marker: ESP32_1_W5500_DHCP_HTTP_V2");

  // Keep CS inactive during reset and SPI startup.
  pinMode(W5500_CS_PIN, OUTPUT);
  digitalWrite(W5500_CS_PIN, HIGH);

  pinMode(W5500_RESET_PIN, OUTPUT);
  digitalWrite(W5500_RESET_PIN, LOW);
  delay(50);
  digitalWrite(W5500_RESET_PIN, HIGH);
  delay(200);

  SPI.begin(W5500_SCK_PIN, W5500_MISO_PIN, W5500_MOSI_PIN, W5500_CS_PIN);
  Ethernet.init(W5500_CS_PIN);
  Serial.println(Ethernet.hardwareStatus() == EthernetW5500 ? "W5500 OK" : "W5500 NOT DETECTED");
  Serial.println("SPI: pins configured; W5500 chip-select set to GPIO 5.");

  ethernetReady = connectEthernet();
  lastDhcpAttempt = millis();
  lastTelemetryAttempt = millis();
}

void loop() {
  const unsigned long now = millis();

  if (ethernetReady) {
    const int dhcpStatus = Ethernet.maintain();
    if (dhcpStatus == 1 || dhcpStatus == 3) {
      Serial.println("DHCP: lease maintenance failed; will request a new lease.");
      ethernetReady = false;
      lastDhcpAttempt = now - DHCP_RETRY_INTERVAL_MS;
    }
  }

  if (Ethernet.linkStatus() == LinkOFF && ethernetReady) {
    Serial.println("Ethernet link: lost; DHCP will be retried.");
    ethernetReady = false;
    lastDhcpAttempt = now - DHCP_RETRY_INTERVAL_MS;
  }

  if (!ethernetReady && now - lastDhcpAttempt >= DHCP_RETRY_INTERVAL_MS) {
    lastDhcpAttempt = now;
    ethernetReady = connectEthernet();
  }

  if (ethernetReady && now - lastTelemetryAttempt >= TELEMETRY_INTERVAL_MS) {
    lastTelemetryAttempt = now;
    postTelemetryOnce();
  }

  delay(10);
}
