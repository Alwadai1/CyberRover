/*
  CyberRover - ESP32 Wi-Fi Security Inspector
  Technical College, Dhahran Al-Janoub - STIEX 2026

  - Receives checkpoint events from the Arduino (Serial2 RX = GPIO16)
  - Scans Wi-Fi at each checkpoint
  - Compares with a learned baseline (whitelist): Trusted / Unknown / Rogue (evil twin)
  - Shows results on LCD 16x2 (I2C SDA 21, SCL 22)
  - Streams JSON lines over BLE (Nordic UART) to the web dashboard

  Learn the trusted networks: hold BOOT for 2 s, or send "LEARN" from the dashboard.
  Other commands: CLEAR, SCAN
*/
#include <WiFi.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Preferences.h>
#include <BLE.h>            // arduino-esp32 v4.x BLE API (BLEStream = Nordic UART)

#define LINK_RX 16
#define LINK_TX 17
#define BOOT_BTN 0
#define MAX_BASE 40

const char* CP_NAMES[] = {"Manual", "Entrance", "Lab", "Admin", "ServerRoom"};

LiquidCrystal_I2C* lcd;
Preferences prefs;
BLEStream bleStream;
String bleBuf;
String linkBuf;
String lcdL1 = "CyberRover", lcdL2 = "";
byte lcdAddr = 0x27;

String baseSsid[MAX_BASE];
String baseBssid[MAX_BASE];
uint8_t baseAuth[MAX_BASE];
int baseN = 0;

// ---------- helpers ----------
void lcdShow(const String& a, const String& b) {
  lcdL1 = a; lcdL2 = b;
  lcd->clear();
  lcd->setCursor(0, 0); lcd->print(a.substring(0, 16));
  lcd->setCursor(0, 1); lcd->print(b.substring(0, 16));
}

String esc(const String& s) {
  String o;
  for (unsigned int i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') { o += '\\'; o += c; }
    else if ((uint8_t)c >= 32) o += c;
  }
  return o;
}

void bleSend(const String& line) {
  Serial.println(line);
  if (!bleStream.isConnected()) return;
  String s = line + "\n";
  for (unsigned int i = 0; i < s.length(); i += 20) {
    String part = s.substring(i, i + 20);
    bleStream.write((const uint8_t*)part.c_str(), part.length());
    delay(10);
  }
}

// ---------- baseline (whitelist) ----------
void saveBase() {
  String blob;
  for (int i = 0; i < baseN; i++)
    blob += baseSsid[i] + "\t" + baseBssid[i] + "\t" + String(baseAuth[i]) + "\n";
  prefs.putString("base", blob);
}

void loadBase() {
  String blob = prefs.getString("base", "");
  baseN = 0;
  int start = 0;
  while (baseN < MAX_BASE) {
    int nl = blob.indexOf('\n', start);
    if (nl < 0) break;
    String row = blob.substring(start, nl);
    start = nl + 1;
    int t1 = row.indexOf('\t');
    int t2 = row.indexOf('\t', t1 + 1);
    if (t1 < 0 || t2 < 0) continue;
    baseSsid[baseN] = row.substring(0, t1);
    baseBssid[baseN] = row.substring(t1 + 1, t2);
    baseAuth[baseN] = row.substring(t2 + 1).toInt();
    baseN++;
  }
}

void learnBaseline() {
  lcdShow("Learning trusted", "Wi-Fi networks..");
  int n = WiFi.scanNetworks(false, true);
  baseN = 0;
  for (int i = 0; i < n && baseN < MAX_BASE; i++) {
    baseSsid[baseN] = WiFi.SSID(i);
    baseBssid[baseN] = WiFi.BSSIDstr(i);
    baseAuth[baseN] = (uint8_t)WiFi.encryptionType(i);
    baseN++;
  }
  WiFi.scanDelete();
  saveBase();
  bleSend("{\"t\":\"learn\",\"n\":" + String(baseN) + "}");
  lcdShow("Baseline saved", String(baseN) + " trusted APs");
}

// T = trusted, U = unknown, R = rogue (same name, other device / changed security)
char classify(const String& ssid, const String& bssid, uint8_t auth) {
  if (baseN == 0) return 'U';
  for (int i = 0; i < baseN; i++)
    if (baseBssid[i].equalsIgnoreCase(bssid)) return (baseAuth[i] == auth) ? 'T' : 'R';
  if (ssid.length() > 0)
    for (int i = 0; i < baseN; i++)
      if (baseSsid[i] == ssid) return 'R';
  return 'U';
}

// ---------- scan at a checkpoint ----------
void doScan(int cp) {
  String name = (cp >= 0 && cp <= 4) ? CP_NAMES[cp] : "CP";
  lcdShow("CP" + String(cp) + " " + name, "Scanning Wi-Fi..");
  bleSend("{\"t\":\"cp\",\"cp\":" + String(cp) + ",\"name\":\"" + name + "\"}");

  int n = WiFi.scanNetworks(false, true);
  if (n < 0) n = 0;
  int tr = 0, un = 0, ro = 0;
  String rogue = "";
  for (int i = 0; i < n; i++) {
    String ssid = WiFi.SSID(i);
    String bssid = WiFi.BSSIDstr(i);
    uint8_t auth = (uint8_t)WiFi.encryptionType(i);
    char st = classify(ssid, bssid, auth);
    if (st == 'T') tr++;
    else if (st == 'R') { ro++; if (rogue == "") rogue = ssid; }
    else un++;
    bleSend("{\"t\":\"net\",\"cp\":" + String(cp) + ",\"s\":\"" + esc(ssid) + "\",\"b\":\"" + bssid +
            "\",\"c\":" + String(WiFi.channel(i)) + ",\"r\":" + String(WiFi.RSSI(i)) +
            ",\"a\":" + String(auth) + ",\"st\":\"" + String(st) + "\"}");
  }
  WiFi.scanDelete();
  bleSend("{\"t\":\"sum\",\"cp\":" + String(cp) + ",\"n\":" + String(n) + ",\"tr\":" + String(tr) +
          ",\"un\":" + String(un) + ",\"ro\":" + String(ro) + "}");

  if (ro > 0) {
    for (int k = 0; k < 3; k++) {
      lcdShow("!! EVIL TWIN !!", rogue);
      lcd->noBacklight(); delay(200); lcd->backlight(); delay(300);
    }
    lcdShow("ALERT CP" + String(cp) + " R:" + String(ro), rogue);
  } else {
    lcdShow("CP" + String(cp) + " " + name + " OK", "N:" + String(n) + " T:" + String(tr) + " U:" + String(un));
  }
}

// ---------- messages ----------
void handleLink(String m) {
  m.trim();
  if (m.startsWith("CP:")) doScan(m.substring(3).toInt());
  else if (m == "OBS:1") { bleSend("{\"t\":\"obs\",\"v\":1}"); lcdShow("Obstacle ahead", "Robot waiting.."); }
  else if (m == "OBS:0") { bleSend("{\"t\":\"obs\",\"v\":0}"); }
  else if (m == "LOST")  { bleSend("{\"t\":\"lost\"}"); lcdShow("Line lost!", "Place on track"); }
  else if (m == "RUN")   { bleSend("{\"t\":\"run\"}"); lcdShow("Patrol started", "Baseline: " + String(baseN)); }
}

void handleCmd(String c) {
  if (c == "LEARN") learnBaseline();
  else if (c == "CLEAR") {
    baseN = 0; prefs.remove("base");
    bleSend("{\"t\":\"learn\",\"n\":0}");
    lcdShow("Baseline cleared", "");
  }
  else if (c == "SCAN") doScan(0);
}

// ---------- main ----------
void setup() {
  Serial.begin(115200);
  Serial2.begin(9600, SERIAL_8N1, LINK_RX, LINK_TX);
  pinMode(BOOT_BTN, INPUT_PULLUP);

  Wire.begin(21, 22);
  delay(300);
  for (byte a = 1; a < 127; a++) {
    Wire.beginTransmission(a);
    if (Wire.endTransmission() == 0) { lcdAddr = a; break; }
  }
  lcd = new LiquidCrystal_I2C(lcdAddr, 16, 2);
  lcd->init(); lcd->backlight();
  lcdShow("CyberRover", "Booting...");

  prefs.begin("cyberrover", false);
  loadBase();

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  bleStream.begin("CyberRover");
  delay(200);
  Wire.begin(21, 22);
  lcd->init(); lcd->backlight();

  lcdShow("CyberRover Ready", "Baseline: " + String(baseN));
}

void loop() {
  while (Serial2.available()) {
    char ch = Serial2.read();
    if (ch == '\n') { handleLink(linkBuf); linkBuf = ""; }
    else if (ch != '\r' && linkBuf.length() < 40) linkBuf += ch;
  }

  while (bleStream.available()) {
    char ch = bleStream.read();
    if (ch == '\n' || ch == '\r') {
      bleBuf.trim(); bleBuf.toUpperCase();
      if (bleBuf.length()) handleCmd(bleBuf);
      bleBuf = "";
    } else if (bleBuf.length() < 20) bleBuf += ch;
  }

  static unsigned long pressed = 0;
  if (digitalRead(BOOT_BTN) == LOW) {
    if (!pressed) pressed = millis();
    else if (millis() - pressed > 2000) {
      learnBaseline();
      pressed = 0;
      while (digitalRead(BOOT_BTN) == LOW) delay(10);
    }
  } else pressed = 0;

  static unsigned long hb = 0;
  if (millis() - hb > 5000) {
    hb = millis();
    lcd->init(); lcd->backlight();               // keep the LCD alive
    lcd->setCursor(0, 0); lcd->print(lcdL1.substring(0, 16));
    lcd->setCursor(0, 1); lcd->print(lcdL2.substring(0, 16));
    bleSend("{\"t\":\"hb\",\"base\":" + String(baseN) + ",\"up\":" + String(millis() / 1000) + "}");
  }
}
