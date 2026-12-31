// TEMPORARY ESP32-2 buzzer-only GPIO test.
// Upload this sketch only for the simple active-low GPIO test.
// Restore normal operation by uploading:
// firmware/esp32_2_mitigation/esp32_2_mitigation.ino

#include <Arduino.h>

constexpr uint8_t BUZZER_PIN = 18;
constexpr uint32_t BUZZER_PHASE_MS = 1000;

void setup() {
  // Active-low buzzer: preset HIGH so it starts OFF.
  digitalWrite(BUZZER_PIN, HIGH);
  pinMode(BUZZER_PIN, OUTPUT);
}

void loop() {
  digitalWrite(BUZZER_PIN, LOW);
  delay(BUZZER_PHASE_MS);

  digitalWrite(BUZZER_PIN, HIGH);
  delay(BUZZER_PHASE_MS);
}
