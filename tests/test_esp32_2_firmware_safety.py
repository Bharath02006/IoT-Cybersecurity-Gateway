"""Source-level regression checks for ESP32-2 buzzer fail-safe behavior."""

from pathlib import Path
import re
import unittest


FIRMWARE = (
    Path(__file__).resolve().parents[1]
    / "firmware"
    / "esp32_2_mitigation"
    / "esp32_2_mitigation.ino"
)


class Esp32BuzzerFirmwareSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = FIRMWARE.read_text(encoding="utf-8")

    def test_timeout_is_checked_during_bounded_sustained_serial_input(self):
        self.assertRegex(self.source, r"BUZZER_MAX_ON_MS\s*=\s*300\s*;")
        self.assertRegex(self.source, r"MAX_SERIAL_BYTES_PER_LOOP\s*=\s*64\s*;")
        reader = self.source.split("void readSerialCommands() {", 1)[1].split(
            "void pollButton(", 1
        )[0]
        self.assertRegex(
            reader,
            r"while\s*\(Serial\.available\(\)\s*>\s*0\s*&&\s*"
            r"bytesProcessed\s*<\s*MAX_SERIAL_BYTES_PER_LOOP\)",
        )
        loop_body = re.search(r"void loop\(\)\s*\{(.*?)\n\}", self.source, re.S)
        self.assertIsNotNone(loop_body)
        self.assertIn("readSerialCommands();", loop_body.group(1))
        self.assertIn("enforceBuzzerTimeout(now);", loop_body.group(1))
        self.assertGreaterEqual(
            reader.count("enforceBuzzerTimeout(millis());"),
            2,
        )

    def test_gpio18_active_low_is_initialized_and_forced_high_on_timeout(self):
        self.assertRegex(self.source, r"BUZZER_PIN\s*=\s*18\s*;")
        self.assertIn("digitalWrite(BUZZER_PIN, buzzer ? LOW : HIGH);", self.source)
        setup = self.source.split("void setup() {", 1)[1].split("void loop()", 1)[0]
        self.assertLess(
            setup.index("digitalWrite(BUZZER_PIN, HIGH);"),
            setup.index("pinMode(BUZZER_PIN, OUTPUT);"),
        )
        timeout = self.source.split("void enforceBuzzerTimeout(", 1)[1].split(
            "void sendCommandAck(", 1
        )[0]
        self.assertIn("digitalWrite(BUZZER_PIN, HIGH);", timeout)


if __name__ == "__main__":
    unittest.main()
