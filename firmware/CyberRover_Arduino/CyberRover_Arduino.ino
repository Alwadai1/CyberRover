/*
  CyberRover - Arduino UNO motion controller
  Technical College, Dhahran Al-Janoub - STIEX 2026

  - Follows a black line with 3 bottom sensors (D9 / D8 / D7, black = HIGH)
  - Stops at black cross-tape checkpoints and sends "CP:n" to the ESP32
  - Stops for obstacles (ultrasonic D12/D13 + front IR sensors A1/A2)
  - Link to ESP32: SoftwareSerial TX = D11 -> divider -> ESP32 GPIO16

  Shield labels: DIRA D2, PWMA D5, DIRB D4, PWMB D6
  If the robot turns AWAY from the line, swap S_LEFT and S_RIGHT.
  If one side drives backwards, change that side's *_FWD to LOW.
*/
#include <SoftwareSerial.h>
#include <Servo.h>

SoftwareSerial link(A3, 11);   // RX (unused), TX -> ESP32

// ---- motors ----
#define L_DIR 2
#define L_PWM 5
#define R_DIR 4
#define R_PWM 6
#define L_FWD HIGH
#define R_FWD HIGH

// ---- sensors ----
#define S_LEFT  9      // black = HIGH
#define S_MID   8
#define S_RIGHT 7
#define IR_L A1        // obstacle = LOW
#define IR_R A2
#define USE_IR_SIDES false   // front-corner IR sensors: off by default (walls of the model can trigger them)
#define TRIG 12
#define ECHO 13
#define SERVO_PIN 10

// ---- tuning ----
const int BASE = 120;          // straight speed (0-255)
const int TURN_FAST = 150;
const int TURN_SLOW = 70;      // inner wheel turns backwards at this speed
const int NUM_CP = 4;          // checkpoints on the track
const unsigned long SCAN_WAIT = 6000;   // ms stopped at each checkpoint
const int OBST_CM = 15;
const unsigned long LOST_MS = 1500;     // stop if the line is lost this long
#define MOTOR_TEST 0                    // 1 = run a motor direction test only

Servo head;
int cp = 0;
int lastTurn = 0;              // -1 left, 1 right
unsigned long cpCooldown = 0;
bool obstacle = false;
unsigned long lostSince = 0;
bool lostSent = false;

void motor(int l, int r) {     // -255 .. 255
  digitalWrite(L_DIR, l >= 0 ? L_FWD : !L_FWD);
  analogWrite(L_PWM, constrain(abs(l), 0, 255));
  digitalWrite(R_DIR, r >= 0 ? R_FWD : !R_FWD);
  analogWrite(R_PWM, constrain(abs(r), 0, 255));
}

void stopAll() { motor(0, 0); }

long distanceCm() {
  digitalWrite(TRIG, LOW);  delayMicroseconds(2);
  digitalWrite(TRIG, HIGH); delayMicroseconds(10);
  digitalWrite(TRIG, LOW);
  long d = pulseIn(ECHO, HIGH, 20000);
  return d == 0 ? 999 : d / 58;
}

bool blocked() {
  if (distanceCm() < OBST_CM) return true;
  if (USE_IR_SIDES && (digitalRead(IR_L) == LOW || digitalRead(IR_R) == LOW)) return true;
  return false;
}

// Servo "look around": centre -> left -> right -> centre (~2.4 s), then release
void lookAround() {
  head.attach(SERVO_PIN);
  head.write(90);  delay(400);
  head.write(150); delay(700);
  head.write(30);  delay(900);
  head.write(90);  delay(400);
  head.detach();
}

void checkpoint() {
  stopAll();
  cp = cp % NUM_CP + 1;
  link.print("CP:"); link.println(cp);
  Serial.print("Checkpoint "); Serial.println(cp);
  lookAround();                     // ESP32 scans Wi-Fi meanwhile
  delay(SCAN_WAIT - 2400);
  motor(BASE, BASE); delay(300);    // drive off the tape
  cpCooldown = millis() + 1500;
}

void setup() {
  Serial.begin(9600);
  link.begin(9600);
  pinMode(L_DIR, OUTPUT); pinMode(L_PWM, OUTPUT);
  pinMode(R_DIR, OUTPUT); pinMode(R_PWM, OUTPUT);
  pinMode(S_LEFT, INPUT); pinMode(S_MID, INPUT); pinMode(S_RIGHT, INPUT);
  pinMode(IR_L, INPUT); pinMode(IR_R, INPUT);
  pinMode(TRIG, OUTPUT); pinMode(ECHO, INPUT);
  stopAll();
  lookAround();                     // servo self-test at power-on, ends facing ahead
#if MOTOR_TEST
  // Expected: forward 1 s, spin LEFT 1 s, spin RIGHT 1 s, stop.
  // Wrong side backwards -> flip that *_FWD. Left/right swapped -> swap L_ and R_ pins.
  delay(2000);
  motor(BASE, BASE); delay(1000);
  motor(-BASE, BASE); delay(1000);
  motor(BASE, -BASE); delay(1000);
  stopAll();
  while (true) {}
#endif
  delay(3000);                      // time to place the robot on the line
  link.println("RUN");
}

void loop() {
  static unsigned long lastPing = 0;
  if (millis() - lastPing > 80) {
    lastPing = millis();
    bool b = blocked();
    if (b != obstacle) {
      obstacle = b;
      link.print("OBS:"); link.println(b ? 1 : 0);
    }
  }
  if (obstacle) { stopAll(); return; }

  int L = digitalRead(S_LEFT), M = digitalRead(S_MID), R = digitalRead(S_RIGHT);

  // checkpoint = cross tape under all three sensors
  if (L && M && R && millis() > cpCooldown) {
    delay(15);
    if (digitalRead(S_LEFT) && digitalRead(S_RIGHT)) { checkpoint(); return; }
  }

  if (L || M || R) { lostSince = 0; lostSent = false; }

  if (M && !L && !R)        { motor(BASE, BASE); lastTurn = 0; }
  else if (L && !R)         { motor(-TURN_SLOW, TURN_FAST); lastTurn = -1; }
  else if (R && !L)         { motor(TURN_FAST, -TURN_SLOW); lastTurn = 1; }
  else if (!L && !M && !R) {                 // line lost: keep turning the last way
    if (!lostSince) lostSince = millis();
    if (millis() - lostSince > LOST_MS) {    // give up safely instead of driving off the table
      stopAll();
      if (!lostSent) { link.println("LOST"); lostSent = true; }
      return;
    }
    if (lastTurn < 0)       motor(-TURN_SLOW, TURN_FAST);
    else if (lastTurn > 0)  motor(TURN_FAST, -TURN_SLOW);
    else                    motor(BASE, BASE);
  }
  else                      motor(BASE, BASE);   // crossing tape during cooldown
}
