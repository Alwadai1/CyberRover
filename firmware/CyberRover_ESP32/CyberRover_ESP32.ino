/*
  CyberRover - ESP32 Wi-Fi Security Inspector  (SOC edition)
  Technical College, Dhahran Al-Janoub

  - Creates its own Wi-Fi network "CyberRover-SOC" (password: rover2026)
  - Serves the live dashboard at http://192.168.4.1 (opens automatically on connect)
  - Receives checkpoint events from the Arduino (Serial2 RX = GPIO16)
  - Scans Wi-Fi at each checkpoint and compares with a learned baseline (whitelist):
    Trusted / Unknown / Rogue (evil twin)
  - Also streams the same data over Bluetooth (BLE) as a backup
  Learn the trusted networks: hold BOOT for 2 s, or press the button on the dashboard.
*/
#include <WiFi.h>
#include <WebServer.h>
#include <DNSServer.h>
#include <Preferences.h>
#include <BLE.h>

#define USE_LCD 0              // 1 = also show results on an I2C LCD (SDA 21, SCL 22)
#if USE_LCD
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
LiquidCrystal_I2C* lcd;
#endif

#define AP_SSID "CyberRover-SOC"
#define AP_PASS "rover2026"
#define LINK_RX 16
#define LINK_TX 17
#define BOOT_BTN 0
#define MAX_BASE 40
#define EV_N 150

const char* CP_NAMES[] = {"Manual", "Entrance", "Lab", "Admin", "ServerRoom"};

WebServer server(80);
DNSServer dns;
Preferences prefs;
BLEStream bleStream;
String bleBuf, linkBuf;

String baseSsid[MAX_BASE], baseBssid[MAX_BASE];
uint8_t baseAuth[MAX_BASE];
int baseN = 0;

String evBuf[EV_N];
uint32_t evSeq = 0;

const char DASHBOARD_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberRover · لوحة المتابعة المباشرة</title>
<meta name="theme-color" content="#0b1220">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="CyberRover">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style>
:root{--bg:#0b1220;--panel:#121b2e;--line:#22314f;--text:#e6edf7;--muted:#8fa0bd;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--acc:#38bdf8}
*{box-sizing:border-box}
body{margin:0;font-family:"Segoe UI",Tahoma,Arial,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:14px 20px;border-bottom:1px solid var(--line);background:#0d1628}
header h1{font-size:20px;margin:0;font-weight:600}
header .sub{color:var(--muted);font-size:13px}
.sp{flex:1}
button{font:inherit;border:1px solid var(--line);background:#16223b;color:var(--text);padding:8px 14px;border-radius:8px;cursor:pointer}
button:hover{border-color:var(--acc)}
button.primary{background:var(--acc);color:#04111d;border-color:var(--acc);font-weight:600}
button:disabled{opacity:.45;cursor:default}
.pill{padding:4px 10px;border-radius:999px;font-size:12px;border:1px solid var(--line);color:var(--muted)}
.pill.on{color:var(--ok);border-color:var(--ok)}
main{display:grid;grid-template-columns:1.2fr 1fr;gap:16px;padding:16px 20px;max-width:1300px;margin:auto}
@media(max-width:900px){main{grid-template-columns:1fr}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px}
.card h2{font-size:15px;margin:0 0 10px;color:var(--muted);font-weight:600}
#alert{display:none;grid-column:1/-1;background:#3b0d12;border:1px solid var(--bad);color:#fecaca;border-radius:12px;padding:14px 16px;font-size:17px;animation:blink 1s infinite}
@keyframes blink{50%{border-color:#7f1d1d}}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.stat{background:#0e172a;border:1px solid var(--line);border-radius:10px;padding:10px;text-align:center}
.stat b{display:block;font-size:26px}
.stat span{font-size:12px;color:var(--muted)}
svg text{font-family:inherit}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:right}
th{color:var(--muted);font-weight:500}
td.mono{font-family:Consolas,monospace;direction:ltr;text-align:left}
.st{padding:2px 8px;border-radius:6px;font-size:12px}
.T{background:#052e1a;color:#86efac}.U{background:#3a2a05;color:#fcd34d}.R{background:#450a0a;color:#fca5a5}
#log{height:220px;overflow:auto;font-size:13px;color:var(--muted);white-space:pre-wrap}
.cps{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:10px}
.cp{border:1px solid var(--line);border-radius:10px;padding:8px;font-size:12px;text-align:center;color:var(--muted)}
.cp.ok{border-color:var(--ok);color:var(--text)}.cp.bad{border-color:var(--bad);color:#fecaca}
main>*{min-width:0}
html,body{overflow-x:hidden}
@media(max-width:700px){
 header{padding:10px 12px;gap:8px} header h1{font-size:16px} header .sp{display:none}
 header button{flex:1 1 45%;padding:10px 8px;font-size:13px}
 main{padding:10px;gap:10px} .stats{grid-template-columns:repeat(2,1fr)} .stat b{font-size:22px}
 .cps{grid-template-columns:repeat(2,1fr)} #alert{font-size:15px}
 .tblwrap{overflow-x:auto} table{min-width:560px}
}
footer{color:var(--muted);font-size:12px;text-align:center;padding:10px 0 20px}
.note{font-size:12px;color:var(--muted);margin-top:8px}
</style>
</head>
<body>
<header>
  <div>
    <h1>CyberRover · المفتش الأمني للشبكات اللاسلكية</h1>
    <div class="sub">الكلية التقنية بظهران الجنوب · لوحة المتابعة المباشرة</div>
  </div>
  <div class="sp"></div>
  <span id="conn" class="pill">غير متصل</span>
  <button id="btnConnect" class="primary">اتصال بالروبوت (Bluetooth)</button>
  <button id="btnLearn" disabled>تعلّم الشبكات الموثوقة</button>
  <button id="btnScan" disabled>فحص يدوي</button>
  <button id="btnSave">حفظ التقرير (Excel)</button>
  <button id="btnDemo">وضع العرض التجريبي</button>
</header>

<main>
  <div id="alert"></div>

  <section class="card">
    <h2>خريطة المبنى ونقاط التفتيش</h2>
    <svg id="map" viewBox="0 0 660 900" width="100%" style="max-height:520px">
      <rect x="10" y="10" width="640" height="880" rx="8" fill="#0e172a" stroke="#22314f" stroke-width="4"/>
      <g fill="#16223b" stroke="#2c3d63" stroke-width="3">
        <rect x="40" y="40" width="580" height="118"/><rect x="214" y="246" width="128" height="330"/>
        <rect x="436" y="384" width="186" height="96"/><rect x="434" y="566" width="102" height="168"/>
        <rect x="214" y="604" width="178" height="130"/><rect x="40" y="250" width="86" height="190"/>
      </g>
      <g fill="#8fa0bd" font-size="20" text-anchor="middle">
        <text x="330" y="105">المختبر</text><text x="278" y="420">قاعة التدريب</text><text x="529" y="438" font-size="16">مكتب الأمن</text>
        <text x="485" y="655" font-size="17">الإدارة</text><text x="303" y="675" font-size="17">غرفة الخوادم</text><text x="83" y="350" font-size="15">الاستقبال</text>
      </g>
      <path d="M170 600 L170 255 Q170 200 225 200 L505 200 Q560 200 560 255 L560 285 Q560 340 505 340 L445 340 Q390 340 390 395 L390 465 Q390 520 445 520 L525 520 Q580 520 580 575 L580 725 Q580 780 525 780 L225 780 Q170 780 170 725 L170 600" fill="none" stroke="#e6edf7" stroke-width="14" stroke-linejoin="round" opacity=".85"/>
      <g id="cpMarks"></g>
      <circle id="robot" cx="170" cy="640" r="18" fill="#38bdf8" stroke="#04111d" stroke-width="4"/>
    </svg>
    <div class="cps" id="cpCards"></div>
  </section>

  <section class="card">
    <h2>ملخص آخر فحص</h2>
    <div class="stats">
      <div class="stat"><b id="sN">0</b><span>شبكات مكتشفة</span></div>
      <div class="stat"><b id="sT" style="color:var(--ok)">0</b><span>موثوقة</span></div>
      <div class="stat"><b id="sU" style="color:var(--warn)">0</b><span>غير معروفة</span></div>
      <div class="stat"><b id="sR" style="color:var(--bad)">0</b><span>مشبوهة</span></div>
    </div>
    <p class="note" id="baseInfo">القائمة البيضاء: —</p>
    <p class="note" id="robotState">حالة الروبوت: بانتظار الاتصال</p>
  </section>

  <section class="card" style="grid-column:1/-1">
    <h2 id="tblTitle">الشبكات في آخر نقطة تفتيش</h2>
    <div class="tblwrap"><table>
      <thead><tr><th>الحالة</th><th>اسم الشبكة (SSID)</th><th>العنوان (BSSID)</th><th>القناة</th><th>الإشارة</th><th>التشفير</th></tr></thead>
      <tbody id="nets"><tr><td colspan="6" style="color:var(--muted)">لا توجد بيانات بعد</td></tr></tbody>
    </table></div>
  </section>

  <section class="card" style="grid-column:1/-1">
    <h2>سجل الأحداث</h2>
    <div id="log"></div>
  </section>
</main>
<footer>Web Bluetooth يعمل في Chrome أو Edge على الحاسب وأندرويد · CyberRover © 2026</footer>

<script>
const SVC='6e400001-b5a3-f393-e0a9-e50e24dcca9e', RX='6e400002-b5a3-f393-e0a9-e50e24dcca9e', TX='6e400003-b5a3-f393-e0a9-e50e24dcca9e';
const CP=[{n:'يدوي',x:170,y:640,v:1},{n:'المدخل',x:170,y:490,v:1},{n:'المختبر',x:370,y:200,v:0},{n:'الإدارة',x:580,y:650,v:1},{n:'غرفة الخوادم',x:370,y:780,v:0}];
const AUTH=['مفتوحة','WEP','WPA','WPA2','WPA/WPA2','WPA2-Ent','WPA3','WPA2/WPA3','WAPI','OWE','WPA3-Ent'];
const ST={T:'موثوقة',U:'غير معروفة',R:'مشبوهة'};
let rxChar=null, buf='', curNets=[], demoTimer=null;
const WIFI = location.protocol==='http:' && !location.hostname.endsWith('github.io') && location.hostname!=='localhost';
let seq=0, wifiOk=false;
const history=[];
const $=id=>document.getElementById(id);

function log(m){const d=new Date().toLocaleTimeString('en-GB');$('log').textContent=`[${d}] ${m}\n`+$('log').textContent;}

function drawMap(){
  let g='', cards='';
  for(let i=1;i<=4;i++){const c=CP[i];
    g+=`<g>${c.v?`<rect x="${c.x-50}" y="${c.y-14}" width="100" height="28"`:`<rect x="${c.x-14}" y="${c.y-50}" width="28" height="100"`} fill="#e6edf7"/><circle id="dot${i}" cx="${c.x+(c.v?0:42)}" cy="${c.y+(c.v?44:0)}" r="18" fill="#22314f" stroke="#e6edf7" stroke-width="2"/><text x="${c.x+(c.v?0:42)}" y="${c.y+(c.v?51:7)}" text-anchor="middle" fill="#fff" font-size="20" font-weight="700">${i}</text></g>`;
    cards+=`<div class="cp" id="card${i}"><b>${i} · ${c.n}</b><div id="cardTxt${i}">لم يُفحص</div></div>`;}
  $('cpMarks').innerHTML=g; $('cpCards').innerHTML=cards;
}
drawMap();

function moveRobot(cp){const c=CP[cp]||CP[0];const r=$('robot');r.setAttribute('cx',c.x);r.setAttribute('cy',c.y);}

function showAlert(cp,ssid){
  $('alert').style.display='block';
  $('alert').innerHTML=`⚠️ تنبيه أمني: اكتُشفت نقطة وصول مزيفة (توأم شرير) باسم <b>${ssid||'(مخفية)'}</b> عند نقطة التفتيش ${cp} · ${(CP[cp]||CP[0]).n}`;
}

function render(){
  const rows=curNets.sort((a,b)=>({R:0,U:1,T:2}[a.st]-{R:0,U:1,T:2}[b.st])||b.r-a.r).map(n=>
    `<tr><td><span class="st ${n.st}">${ST[n.st]}</span></td><td>${n.s?escapeHtml(n.s):'<i style="color:#8fa0bd">(شبكة مخفية)</i>'}</td><td class="mono">${n.b}</td><td>${n.c}</td><td class="mono">${n.r} dBm</td><td>${AUTH[n.a]??n.a}</td></tr>`).join('');
  $('nets').innerHTML=rows||'<tr><td colspan="6">لا توجد شبكات</td></tr>';
}
function escapeHtml(s){return s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}

function handle(o){
  switch(o.t){
    case 'run': $('robotState').textContent='حالة الروبوت: بدأ الجولة'; log('بدأت الجولة'); break;
    case 'cp': curNets=[]; moveRobot(o.cp); $('tblTitle').textContent=`الشبكات عند نقطة التفتيش ${o.cp} · ${(CP[o.cp]||CP[0]).n}`;
      $('robotState').textContent=`حالة الروبوت: يفحص عند ${(CP[o.cp]||CP[0]).n}`; log(`وصل إلى نقطة التفتيش ${o.cp}`); break;
    case 'net': curNets.push(o); history.push({t:new Date(),cp:o.cp,name:(CP[o.cp]||CP[0]).n,s:o.s,b:o.b,c:o.c,r:o.r,a:AUTH[o.a]??o.a,st:ST[o.st]}); render(); if(o.st==='R') showAlert(o.cp,o.s); break;
    case 'sum': $('sN').textContent=o.n;$('sT').textContent=o.tr;$('sU').textContent=o.un;$('sR').textContent=o.ro;
      if(o.cp>=1&&o.cp<=4){const c=$('card'+o.cp);c.className='cp '+(o.ro?'bad':'ok');$('cardTxt'+o.cp).textContent=`${o.n} شبكات · ${o.ro} مشبوهة`;
        $('dot'+o.cp).setAttribute('fill',o.ro?'#ef4444':'#22c55e');}
      if(!o.ro) log(`نقطة ${o.cp}: ${o.n} شبكات، لا تهديد`); else log(`نقطة ${o.cp}: ${o.ro} شبكة مشبوهة!`);
      $('robotState').textContent='حالة الروبوت: يكمل الجولة'; break;
    case 'lost': $('robotState').textContent='حالة الروبوت: فقد الخط، متوقف'; log('الروبوت فقد الخط'); break;
    case 'obs': $('robotState').textContent=o.v?'حالة الروبوت: عائق أمامه، متوقف':'حالة الروبوت: الطريق خالٍ'; if(o.v) log('عائق أمام الروبوت'); break;
    case 'learn': $('baseInfo').textContent=`القائمة البيضاء: ${o.n} نقطة وصول موثوقة`; log(`حُفظت القائمة البيضاء (${o.n})`); break;
    case 'hb': $('baseInfo').textContent=`القائمة البيضاء: ${o.base} نقطة وصول موثوقة · مدة التشغيل ${o.up} ث`; break;
  }
}

function onData(e){
  buf+=new TextDecoder().decode(e.target.value);
  let i; while((i=buf.indexOf('\n'))>=0){const line=buf.slice(0,i).trim();buf=buf.slice(i+1);
    if(line) try{handle(JSON.parse(line));}catch(err){log('?? '+line);}}
}

async function connect(){
  if(!navigator.bluetooth){alert('المتصفح لا يدعم Web Bluetooth. استخدم Chrome أو Edge على الحاسب أو أندرويد.');return;}
  try{
    const dev=await navigator.bluetooth.requestDevice({filters:[{namePrefix:'CyberRover'}],optionalServices:[SVC]});
    dev.addEventListener('gattserverdisconnected',()=>{setConn(false);log('انقطع الاتصال');});
    const srv=await dev.gatt.connect(); const svc=await srv.getPrimaryService(SVC);
    const tx=await svc.getCharacteristic(TX); rxChar=await svc.getCharacteristic(RX);
    await tx.startNotifications(); tx.addEventListener('characteristicvaluechanged',onData);
    setConn(true); stopDemo(); log('تم الاتصال بـ '+dev.name);
  }catch(err){log('فشل الاتصال: '+err.message);}
}
function setConn(on){$('conn').textContent=on?(WIFI?'متصل عبر Wi-Fi':'متصل عبر Bluetooth'):'غير متصل';$('conn').className='pill'+(on?' on':'');$('btnLearn').disabled=!on;$('btnScan').disabled=!on;}
async function send(cmd){
  if(WIFI){ try{ await fetch('/api/cmd?c='+encodeURIComponent(cmd)); }catch(e){} }
  else if(rxChar) await rxChar.writeValue(new TextEncoder().encode(cmd+'\n'));
  log('أُرسل الأمر '+cmd);}
async function poll(){
  try{
    const r=await fetch('/api/events?since='+seq,{cache:'no-store'}); const j=await r.json();
    if(!wifiOk){wifiOk=true;setConn(true);stopDemo();log('تم الاتصال بالروبوت عبر شبكة CyberRover-SOC');}
    seq=j.seq; (j.lines||[]).forEach(o=>{try{handle(o);}catch(e){}});
  }catch(e){ if(wifiOk){wifiOk=false;setConn(false);log('انقطع الاتصال، جارٍ إعادة المحاولة...');} }
  setTimeout(poll,800);
}

$('btnConnect').onclick=connect;
if(WIFI){ $('btnConnect').style.display='none'; poll(); }
$('btnLearn').onclick=()=>{if(confirm('سيحفظ الروبوت كل الشبكات الحالية كشبكات موثوقة. متابعة؟'))send('LEARN');};
$('btnScan').onclick=()=>send('SCAN');
$('btnSave').onclick=()=>{
  if(!history.length){alert('لا توجد نتائج فحص بعد');return;}
  const head=['الوقت','نقطة التفتيش','الموقع','اسم الشبكة','BSSID','القناة','الإشارة dBm','التشفير','الحالة'];
  const q=v=>'"'+String(v??'').replace(/"/g,'""')+'"';
  const rows=history.map(h=>[h.t.toLocaleString('en-GB'),h.cp,h.name,h.s||'(مخفية)',h.b,h.c,h.r,h.a,h.st].map(q).join(','));
  const csv='\ufeff'+head.map(q).join(',')+'\n'+rows.join('\n');
  const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));
  const d=new Date(),pad=n=>String(n).padStart(2,'0');
  a.download=`CyberRover-report-${d.getFullYear()}${pad(d.getMonth()+1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}.csv`;
  document.body.appendChild(a);a.click();a.remove();log('حُفظ التقرير ('+history.length+' سجل)');
};
$('btnDemo').onclick=()=>demoTimer?stopDemo():startDemo();

// ---------- demo mode (recorded patrol) ----------
const DEMO_BASE=[{s:'TVTC-Staff',b:'B0:73:5D:C2:F5:12',c:6,a:3},{s:'TVTC-Guest',b:'B0:73:5D:C2:F5:16',c:6,a:3},{s:'Lab-AP',b:'CE:AC:F7:69:1B:F1',c:11,a:3},{s:'',b:'B0:73:5D:C2:E1:8A',c:13,a:3},{s:'DIRECT-3f-HP M130f',b:'B2:52:16:52:51:3F',c:6,a:3}];
function demoScript(){
  const S=[{t:'learn',n:5},{t:'run'}];
  const plan=[[1,[]],[2,[{s:'Printer-Setup',b:'DA:0F:99:86:F9:47',c:6,a:0,st:'U'}]],[3,[{s:'TVTC-Staff',b:'5A:11:22:33:44:55',c:6,a:0,st:'R'}]],[4,[]]];
  for(const [cp,extra] of plan){
    S.push({t:'cp',cp});
    const nets=DEMO_BASE.map(n=>({...n,r:-40-Math.floor(Math.random()*45),st:'T'})).concat(extra.map(n=>({...n,r:-38})));
    nets.forEach(n=>S.push({t:'net',cp,...n}));
    const tr=nets.filter(n=>n.st==='T').length,ro=nets.filter(n=>n.st==='R').length;
    S.push({t:'sum',cp,n:nets.length,tr,un:nets.length-tr-ro,ro});
  }
  return S;
}
function startDemo(){
  const S=demoScript(); let i=0; $('btnDemo').textContent='إيقاف العرض التجريبي'; log('بدأ وضع العرض التجريبي (بيانات مسجّلة)');
  demoTimer=setInterval(()=>{ if(i>=S.length){stopDemo();return;} const o=S[i++]; handle(o); },350);
}
function stopDemo(){ if(demoTimer){clearInterval(demoTimer);demoTimer=null;} $('btnDemo').textContent='وضع العرض التجريبي'; }
</script>
</body>
</html>
)rawliteral";

// ---------- output ----------
void lcdShow(const String& a, const String& b) {
#if USE_LCD
  lcd->clear();
  lcd->setCursor(0, 0); lcd->print(a.substring(0, 16));
  lcd->setCursor(0, 1); lcd->print(b.substring(0, 16));
#endif
  Serial.println("[" + a + "] " + b);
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

void emit(const String& line) {          // dashboard event -> Wi-Fi buffer + BLE + Serial
  Serial.println(line);
  evBuf[evSeq % EV_N] = line;
  evSeq++;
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
  emit("{\"t\":\"learn\",\"n\":" + String(baseN) + "}");
  lcdShow("Baseline saved", String(baseN) + " trusted APs");
}

char classify(const String& ssid, const String& bssid, uint8_t auth) {
  if (baseN == 0) return 'U';
  for (int i = 0; i < baseN; i++)
    if (baseBssid[i].equalsIgnoreCase(bssid)) return (baseAuth[i] == auth) ? 'T' : 'R';
  if (ssid.length() > 0)
    for (int i = 0; i < baseN; i++)
      if (baseSsid[i] == ssid) return 'R';
  return 'U';
}

void doScan(int cp) {
  String name = (cp >= 0 && cp <= 4) ? CP_NAMES[cp] : "CP";
  lcdShow("CP" + String(cp) + " " + name, "Scanning Wi-Fi..");
  emit("{\"t\":\"cp\",\"cp\":" + String(cp) + ",\"name\":\"" + name + "\"}");
  int n = WiFi.scanNetworks(false, true);
  if (n < 0) n = 0;
  int tr = 0, un = 0, ro = 0;
  String rogue = "";
  for (int i = 0; i < n; i++) {
    String ssid = WiFi.SSID(i);
    String bssid = WiFi.BSSIDstr(i);
    if (ssid == AP_SSID) continue;           // never report our own network
    uint8_t auth = (uint8_t)WiFi.encryptionType(i);
    char st = classify(ssid, bssid, auth);
    if (st == 'T') tr++;
    else if (st == 'R') { ro++; if (rogue == "") rogue = ssid; }
    else un++;
    emit("{\"t\":\"net\",\"cp\":" + String(cp) + ",\"s\":\"" + esc(ssid) + "\",\"b\":\"" + bssid +
         "\",\"c\":" + String(WiFi.channel(i)) + ",\"r\":" + String(WiFi.RSSI(i)) +
         ",\"a\":" + String(auth) + ",\"st\":\"" + String(st) + "\"}");
  }
  WiFi.scanDelete();
  emit("{\"t\":\"sum\",\"cp\":" + String(cp) + ",\"n\":" + String(tr + un + ro) + ",\"tr\":" + String(tr) +
       ",\"un\":" + String(un) + ",\"ro\":" + String(ro) + "}");
  if (ro > 0) lcdShow("!! EVIL TWIN !!", rogue);
  else lcdShow("CP" + String(cp) + " " + name + " OK", "T:" + String(tr) + " U:" + String(un));
}

// ---------- messages ----------
void handleLink(String m) {
  m.trim();
  if (m.startsWith("CP:")) doScan(m.substring(3).toInt());
  else if (m == "OBS:1") { emit("{\"t\":\"obs\",\"v\":1}"); lcdShow("Obstacle ahead", ""); }
  else if (m == "OBS:0") { emit("{\"t\":\"obs\",\"v\":0}"); }
  else if (m == "LOST")  { emit("{\"t\":\"lost\"}"); lcdShow("Line lost!", "Place on track"); }
  else if (m == "RUN")   { emit("{\"t\":\"run\"}"); lcdShow("Patrol started", ""); }
}

void handleCmd(String c) {
  c.trim(); c.toUpperCase();
  if (c == "LEARN") learnBaseline();
  else if (c == "CLEAR") { baseN = 0; prefs.remove("base"); emit("{\"t\":\"learn\",\"n\":0}"); }
  else if (c == "SCAN") doScan(0);
}

// ---------- web server ----------
void sendDashboard() {
  server.sendHeader("Cache-Control", "no-store");
  server.send_P(200, "text/html; charset=utf-8", DASHBOARD_HTML);
}

void apiEvents() {
  uint32_t since = server.hasArg("since") ? (uint32_t)server.arg("since").toInt() : 0;
  if (since > evSeq) since = 0;                       // robot restarted
  if (evSeq - since > EV_N) since = evSeq - EV_N;     // too old: send what we still have
  String out = "{\"seq\":" + String(evSeq) + ",\"lines\":[";
  for (uint32_t i = since; i < evSeq; i++) {
    if (i > since) out += ",";
    out += evBuf[i % EV_N];
  }
  out += "]}";
  server.sendHeader("Cache-Control", "no-store");
  server.send(200, "application/json", out);
}

void apiCmd() {
  String c = server.arg("c");
  server.send(200, "application/json", "{\"ok\":true}");
  handleCmd(c);
}

void setup() {
  Serial.begin(115200);
  Serial2.begin(9600, SERIAL_8N1, LINK_RX, LINK_TX);
  pinMode(BOOT_BTN, INPUT_PULLUP);
#if USE_LCD
  Wire.begin(21, 22);
  lcd = new LiquidCrystal_I2C(0x27, 16, 2);
  lcd->init(); lcd->backlight();
#endif
  prefs.begin("cyberrover", false);
  loadBase();

  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASS, 1);
  delay(200);
  dns.start(53, "*", WiFi.softAPIP());               // any address -> the dashboard

  server.on("/", sendDashboard);
  server.on("/api/events", apiEvents);
  server.on("/api/cmd", apiCmd);
  server.onNotFound(sendDashboard);                   // captive portal: open the dashboard
  server.begin();

  bleStream.begin("CyberRover");
  lcdShow("CyberRover SOC", WiFi.softAPIP().toString());
  emit("{\"t\":\"learn\",\"n\":" + String(baseN) + "}");
}

void loop() {
  dns.processNextRequest();
  server.handleClient();

  while (Serial2.available()) {
    char ch = Serial2.read();
    if (ch == '\n') { handleLink(linkBuf); linkBuf = ""; }
    else if (ch != '\r' && linkBuf.length() < 40) linkBuf += ch;
  }
  while (bleStream.available()) {
    char ch = bleStream.read();
    if (ch == '\n' || ch == '\r') { if (bleBuf.length()) handleCmd(bleBuf); bleBuf = ""; }
    else if (bleBuf.length() < 20) bleBuf += ch;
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
    emit("{\"t\":\"hb\",\"base\":" + String(baseN) + ",\"up\":" + String(millis() / 1000) + "}");
  }
}
