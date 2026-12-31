#include <ETH.h>

#include <Arduino.h>
#include <ArduinoJson.h>
#include <string.h>

namespace {

constexpr uint8_t BUTTON_1_PIN = 32;
constexpr uint8_t BUTTON_2_PIN = 33;
constexpr uint8_t RED_LED_PIN = 25;
constexpr uint8_t YELLOW_LED_PIN = 26;
constexpr uint8_t GREEN_LED_PIN = 27;
constexpr uint8_t BUZZER_PIN = 18;

constexpr uint32_t DEBOUNCE_MS = 50;
constexpr uint32_t HEARTBEAT_INTERVAL_MS = 5000;
constexpr uint32_t BUZZER_MAX_ON_MS = 300;
constexpr size_t MAX_SERIAL_BYTES_PER_LOOP = 64;
constexpr size_t MAX_LINE_LENGTH = 512;
constexpr uint8_t LED_ON = HIGH;
constexpr uint8_t LED_OFF = LOW;

struct ButtonState {
  uint8_t pin;
  uint8_t number;
  bool lastRawState;
  bool stableState;
  uint32_t lastChangeAt;
};

ButtonState buttons[] = {
    {BUTTON_1_PIN, 1, HIGH, HIGH, 0},
    {BUTTON_2_PIN, 2, HIGH, HIGH, 0},
};

char inputLine[MAX_LINE_LENGTH + 1];
size_t inputLength = 0;
bool discardingOverlongLine = false;
uint32_t lastHeartbeatAt = 0;
uint32_t sequenceNumber = 0;
uint32_t buzzerTurnOffAt = 0;
bool buzzerActive = false;

void sendDeviceMessage(const char *type, int buttonNumber = 0) {
  StaticJsonDocument<160> message;
  message["v"] = 1;
  message["device"] = "ESP32-2";
  message["type"] = type;
  message["seq"] = ++sequenceNumber;
  if (buttonNumber != 0) {
    message["button"] = buttonNumber;
  }
  serializeJson(message, Serial);
  Serial.println();
}

void setIndicators(bool red, bool yellow, bool green, bool buzzer) {
  digitalWrite(RED_LED_PIN, red ? LED_ON : LED_OFF);
  digitalWrite(YELLOW_LED_PIN, yellow ? LED_ON : LED_OFF);
  digitalWrite(GREEN_LED_PIN, green ? LED_ON : LED_OFF);
  digitalWrite(BUZZER_PIN, buzzer ? LOW : HIGH);
  if (buzzer) {
    if (!buzzerActive) {
      buzzerTurnOffAt = millis() + BUZZER_MAX_ON_MS;
    }
    buzzerActive = true;
  } else {
    buzzerActive = false;
    buzzerTurnOffAt = 0;
  }
}

void enforceBuzzerTimeout(uint32_t now) {
  if (buzzerActive && static_cast<int32_t>(now - buzzerTurnOffAt) >= 0) {
    digitalWrite(BUZZER_PIN, HIGH);
    buzzerActive = false;
    buzzerTurnOffAt = 0;
  }
}

void sendCommandAck(
    const char *commandId,
    bool red,
    bool yellow,
    bool green,
    bool buzzer) {
  StaticJsonDocument<384> acknowledgment;
  acknowledgment["v"] = 1;
  acknowledgment["device"] = "ESP32-2";
  acknowledgment["type"] = "command_ack";
  acknowledgment["command_id"] = commandId;
  acknowledgment["status"] = "applied";
  acknowledgment["red"] = red;
  acknowledgment["yellow"] = yellow;
  acknowledgment["green"] = green;
  acknowledgment["buzzer"] = buzzer;
  serializeJson(acknowledgment, Serial);
  Serial.println();
}

bool validIndicatorCommand(JsonDocument &message) {
  if (!message["v"].is<int>() || message["v"].as<int>() != 1) {
    return false;
  }
  if (!message["device"].is<const char *>() ||
      strcmp(message["device"].as<const char *>(), "ESP32-2") != 0) {
    return false;
  }
  if (!message["type"].is<const char *>() ||
      strcmp(message["type"].as<const char *>(), "command") != 0) {
    return false;
  }
  if (!message["command"].is<const char *>() ||
      strcmp(message["command"].as<const char *>(), "set_indicators") != 0) {
    return false;
  }
  if (!message["id"].is<const char *>() ||
      strlen(message["id"].as<const char *>()) == 0 ||
      strlen(message["id"].as<const char *>()) > 64) {
    return false;
  }

  // Require exactly the supported fields; relay or unknown commands are rejected.
  return message.size() == 9 &&
         message["red"].is<bool>() &&
         message["yellow"].is<bool>() &&
         message["green"].is<bool>() &&
         message["buzzer"].is<bool>();
}

void processCommandLine(const char *line) {
  StaticJsonDocument<256> message;
  if (deserializeJson(message, line) || !validIndicatorCommand(message)) {
    return;
  }

  const bool red = message["red"].as<bool>();
  const bool yellow = message["yellow"].as<bool>();
  const bool green = message["green"].as<bool>();
  const bool buzzer = message["buzzer"].as<bool>();
  setIndicators(red, yellow, green, buzzer);
  sendCommandAck(message["id"].as<const char *>(), red, yellow, green, buzzer);
}

void readSerialCommands() {
  size_t bytesProcessed = 0;
  while (Serial.available() > 0 &&
         bytesProcessed < MAX_SERIAL_BYTES_PER_LOOP) {
    enforceBuzzerTimeout(millis());
    const char character = static_cast<char>(Serial.read());
    ++bytesProcessed;
    if (character == '\n') {
      if (!discardingOverlongLine) {
        inputLine[inputLength] = '\0';
        processCommandLine(inputLine);
      }
      inputLength = 0;
      discardingOverlongLine = false;
      enforceBuzzerTimeout(millis());
      continue;
    }

    if (discardingOverlongLine || character == '\r') {
      continue;
    }
    if (inputLength >= MAX_LINE_LENGTH) {
      inputLength = 0;
      discardingOverlongLine = true;
      continue;
    }
    inputLine[inputLength++] = character;
  }
  enforceBuzzerTimeout(millis());
}

void pollButton(ButtonState &button, uint32_t now) {
  const bool rawState = digitalRead(button.pin);
  if (rawState != button.lastRawState) {
    button.lastRawState = rawState;
    button.lastChangeAt = now;
  }

  if (rawState != button.stableState &&
      static_cast<uint32_t>(now - button.lastChangeAt) >= DEBOUNCE_MS) {
    button.stableState = rawState;
    if (button.stableState == LOW) {
      sendDeviceMessage("button_pressed", button.number);
    }
  }
}

}  // namespace

void setup() {
  // Drive the active-low buzzer OFF before configuring its output pin.
  digitalWrite(BUZZER_PIN, HIGH);
  pinMode(BUZZER_PIN, OUTPUT);

  digitalWrite(RED_LED_PIN, LED_OFF);
  digitalWrite(YELLOW_LED_PIN, LED_OFF);
  digitalWrite(GREEN_LED_PIN, LED_OFF);
  pinMode(RED_LED_PIN, OUTPUT);
  pinMode(YELLOW_LED_PIN, OUTPUT);
  pinMode(GREEN_LED_PIN, OUTPUT);

  pinMode(BUTTON_1_PIN, INPUT_PULLUP);
  pinMode(BUTTON_2_PIN, INPUT_PULLUP);
  const uint32_t now = millis();
  for (ButtonState &button : buttons) {
    button.lastRawState = digitalRead(button.pin);
    button.stableState = button.lastRawState;
    button.lastChangeAt = now;
  }

  Serial.begin(115200);
  sendDeviceMessage("hello");
  lastHeartbeatAt = millis();
}

void loop() {
  readSerialCommands();

  const uint32_t now = millis();
  enforceBuzzerTimeout(now);
  for (ButtonState &button : buttons) {
    pollButton(button, now);
  }
  if (static_cast<uint32_t>(now - lastHeartbeatAt) >= HEARTBEAT_INTERVAL_MS) {
    sendDeviceMessage("heartbeat");
    lastHeartbeatAt = now;
  }
}
