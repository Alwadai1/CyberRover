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
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLE2902.h>

#define LINK_RX 16
#define LINK_TX 17
#define BOOT_BTN 0
#define MAX_BASE 40

const char* CP_NAMES[] = {"Manual", "Entrance", "Lab", "Admin", "ServerRoom"};

#define SVC_UUID "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
#define RX_UUID  "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
#define TX_UUID  "6e400003-b5a3-f393-e0a9-e50e24dcca9e"

LiquidCrystal_I2C* lcd;
Preferences prefs;
BLECharacteristic* txChar;
volatile bool bleConnected = false;
volatile bool cmdReady = false;
String bleCmd;
String linkBuf;

String baseSsid[MAX_BASE];
String baseBssid[MAX_BASE];
uint8_t baseAuth[MAX_BASE];
int baseN = 0;

// ---------- helpers ----------
void lcdShow(const String& a, const String& b) {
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
  if (!bleConnected) return;
  String s = line + "\n";
  for (unsigned int i = 0; i < s.length(); i += 20) {
    String part = s.substring(i, i + 20);
    txChar->setValue((uint8_t*)part.c_str(), part.length());
    txChar->notify();
    delay(10);
  }
}

// ---------- BLE ----------
class SrvCB : public BLEServerCallbacks {
  void onConnect(BLEServer* s) { bleConnected = true; }
  void onDisconnect(BLEServer* s) { bleConnected = false; BLEDevice::startAdvertising(); }
};

class RxCB : public BLECharacteristicCallbacks {
  void onWrite(BLECharacteristic* c) {
    bleCmd = String(c->getValue().c_str());
    bleCmd.trim(); bleCmd.toUpperCase();
    cmdReady = true;
  }
};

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
  byte addr = 0x27;
  for (byte a = 1; a < 127; a++) {
    Wire.beginTransmission(a);
    if (Wire.endTransmission() == 0) { addr = a; break; }
  }
  lcd = new LiquidCrystal_I2C(addr, 16, 2);
  lcd->init(); lcd->backlight();
  lcdShow("CyberRover", "Booting...");

  prefs.begin("cyberrover", false);
  loadBase();

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();

  BLEDevice::init("CyberRover");
  BLEServer* srv = BLEDevice::createServer();
  srv->setCallbacks(new SrvCB());
  BLEService* svc = srv->createService(SVC_UUID);
  txChar = svc->createCharacteristic(TX_UUID, BLECharacteristic::PROPERTY_NOTIFY);
  txChar->addDescriptor(new BLE2902());
  BLECharacteristic* rx = svc->createCharacteristic(RX_UUID,
      BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR);
  rx->setCallbacks(new RxCB());
  svc->start();
  BLEAdvertising* adv = BLEDevice::getAdvertising();
  adv->addServiceUUID(SVC_UUID);
  adv->setScanResponse(true);
  BLEDevice::startAdvertising();

  lcdShow("CyberRover Ready", "Baseline: " + String(baseN));
}

void loop() {
  while (Serial2.available()) {
    char ch = Serial2.read();
    if (ch == '\n') { handleLink(linkBuf); linkBuf = ""; }
    else if (ch != '\r' && linkBuf.length() < 40) linkBuf += ch;
  }

  if (cmdReady) { cmdReady = false; handleCmd(bleCmd); }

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
    bleSend("{\"t\":\"hb\",\"base\":" + String(baseN) + ",\"up\":" + String(millis() / 1000) + "}");
  }
}
