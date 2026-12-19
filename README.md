<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>@prompt_drop // OSINT</title>
<style>
  :root{--bg:#0c0c0c;--p:#151515;--b:#2a2a2a;--t:#e2e2e2;--d:#888;--ok:#4a4;--er:#c44;--ac:#2a5}
  *{box-sizing:border-box}
  body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--t);margin:0;padding:18px}
  h1{font-size:17px;margin:0 0 12px;color:#fff}
  textarea,input[type=text]{width:100%;background:var(--p);color:var(--t);border:1px solid var(--b);padding:10px;border-radius:4px;font-family:monospace;font-size:13px}
  textarea{height:80px;resize:vertical}
  .row{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
  button{background:var(--ac);color:#fff;border:0;padding:9px 18px;border-radius:4px;cursor:pointer;font-weight:600;font-size:13px}
  button:hover{background:#3b6}
  button.sec{background:#333}
  .card{background:var(--p);border:1px solid var(--b);border-radius:6px;padding:14px;margin-top:12px}
  .num{font-size:18px;font-weight:700;color:#fff;font-family:monospace}
  .meta{font-size:13px;color:var(--d);margin-top:4px}
  .links{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:8px;margin-top:12px}
  .links a{display:block;padding:10px 12px;background:#1e1e1e;border:1px solid var(--b);border-radius:4px;color:var(--t);text-decoration:none;font-size:13px}
  .links a:hover{background:#2a2a2a;border-color:var(--ac)}
  .links a b{display:block;font-size:11px;color:var(--d);font-weight:400;margin-top:2px}
  .pill{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;background:#2a4;color:#fff;margin-left:6px}
  .st{font-size:12px;color:var(--d);margin-top:6px}
  .sp{display:inline-block;width:12px;height:12px;border:2px solid var(--b);border-top-color:var(--ac);border-radius:50%;animation:s .6s linear infinite}
  @keyframes s{to{transform:rotate(360deg)}}
  .out{margin-top:16px}
  .err{color:var(--er)}
  .ok{color:var(--ok)}
  .vk{display:flex;gap:10px;align-items:center;margin-top:8px;padding:8px;background:#1e1e1e;border-radius:4px}
  .vk img{width:48px;height:48px;border-radius:50%;object-fit:cover}
  .vk a{color:#6af;text-decoration:none;font-size:13px}
  .breach{background:#1e1e1e;border:1px solid var(--b);border-radius:4px;padding:8px 10px;margin-top:6px;font-size:12px}
  .breach b{color:#fff}
  .breach .d{color:var(--d);font-size:11px}
  label{font-size:11px;color:var(--d);display:block;margin-bottom:4px}
</style>
</head>
<body>

<h1>@prompt_drop // OSINT</h1>

<label>VK access_token (для поиска по номеру, хранится локально)</label>
<input type="text" id="vkToken" placeholder="vk1.a...." oninput="localStorage.setItem('vk_token', this.value)">
<div class="st" id="vkStatus"></div>

<label style="margin-top:10px">Вход: email / @username / +375XXXXXXXXX</label>
<textarea id="input" placeholder="test@example.com&#10;durov&#10;+375291234567"></textarea>
<div class="row">
  <button onclick="runAll()">Пробить</button>
  <button class="sec" onclick="clearAll()">Очистить</button>
</div>
<div class="st" id="status">Готов.</div>
<div class="out" id="out"></div>

<script>
const BY_CODES={"29":"A1 / MTS","33":"MTS","25":"life:)","44":"A1"};
const PROXIES=[
  "https://api.allorigins.win/raw?url=",
  "https://corsproxy.io/?",
  "https://api.codetabs.com/v1/proxy?quest=",
  "https://thingproxy.freeboard.io/fetch/"
];
const esc=s=>String(s||"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const setStatus=m=>document.getElementById("status").innerHTML=m;

document.getElementById("vkToken").value = localStorage.getItem("vk_token") || "";
if(document.getElementById("vkToken").value) document.getElementById("vkStatus").textContent = "токен загружен";

function normalizeBY(raw){
  const d=raw.replace(/\D/g,"");
  let n=null;
  if(d.length===12&&d.startsWith("375"))n="+"+d;
  else if(d.length===9)n="+375"+d;
  else if(d.length===11&&d.startsWith("80"))n="+375"+d.slice(2);
  if(!n)return null;
  const code=n.slice(4,6);
  return {norm:n,code,operator:BY_CODES[code]||null,valid:!!BY_CODES[code]};
}

async function fetchProxy(url){
  let last=null;
  for(const p of PROXIES){
    try{
      const r=await fetch(p+encodeURIComponent(url),{signal:AbortSignal.timeout(15000)});
      console.log("[proxy]",p,r.status,url);
      if(r.ok)return await r.text();
      last="HTTP "+r.status+" ("+p+")";
    }catch(e){last=e.message+" ("+p+")";}
  }
  throw new Error("proxy fail: "+last);
}

// ---------- VK по номеру ----------
async function vkSearch(phone){
  const token=document.getElementById("vkToken").value.trim();
  if(!token)return {error:"нет VK токена"};
  const url="https://api.vk.com/method/users.search?access_token="+encodeURIComponent(token)+
    "&v=5.199&phone="+encodeURIComponent(phone)+
    "&fields=photo_200,screen_name,bdate,city,country,last_seen&count=5";
  try{
    const txt=await fetchProxy(url);
    const j=JSON.parse(txt);
    if(j.error)return {error:j.error.error_msg||"vk error"};
    return {items:j.response?.items||[]};
  }catch(e){
    return {error:e.message};
  }
}

// ---------- HIBP ----------
async function hibp(account){
  const url="https://haveibeenpwned.com/api/v3/breachedaccount/"+
    encodeURIComponent(account)+"?truncateResponse=false";
  try{
    const txt=await fetchProxy(url);
    const j=JSON.parse(txt);
    return {breaches:Array.isArray(j)?j:[]};
  }catch(e){
    if(String(e.message).includes("404"))return {breaches:[]};
    return {error:e.message};
  }
}

// ---------- TG ----------
function parseTG(html){
  const doc=new DOMParser().parseFromString(html,"text/html");
  const t=doc.querySelector(".tgme_page_title");
  const d=doc.querySelector(".tgme_page_description");
  const e=doc.querySelector(".tgme_page_extra");
  const ph=doc.querySelector(".tgme_page_photo_image");
  return {
    exists:!!(t||e),
    title:t?t.textContent.trim():"",
    desc:d?d.textContent.trim().slice(0,300):"",
    extra:e?e.textContent.trim():"",
    photo:ph?ph.getAttribute("src"):""
  };
}

function linksFor(n){
  const d=n.replace(/\D/g,"");
  const q=encodeURIComponent(n);
  return [
    ["Telegram","чат по номеру",`https://t.me/${n}`],
    ["WhatsApp","чат по номеру",`https://wa.me/${d}`],
    ["Viber","чат по номеру",`viber://chat?number=%2B${d}`],
    ["VK","поиск по контактам (приложение)",`https://vk.com/search?c%5Bphone%5D=${d}`],
    ["Одноклассники","поиск по контактам (приложение)",`https://ok.ru/search?st.query=${q}`],
    ["TikTok","синхронизация контактов (приложение)",`https://www.tiktok.com/search/user?q=${q}`],
    ["Getcontact","как записан у других (приложение)","https://getcontact.com/ru/"],
    ["NumBuster","теги из чужих контактов","https://numbuster.com/ru/"],
    ["CallApp","определитель номера","https://callapp.com/"],
    ["Truecaller","определитель номера","https://www.truecaller.com/"],
    ["LeakCheck","утечки (нужен ключ)","https://leakcheck.io/"],
    ["DeHashed","утечки (нужен ключ)","https://dehashed.com/"],
    ["IntelX","утечки и домены","https://intelx.io/"],
    ["Google","упоминания",`https://www.google.com/search?q=${q}`],
    ["Yandex","упоминания",`https://yandex.ru/search/?text=${q}`]
  ];
}

function renderNumber(res){
  const w=document.createElement("div");w.className="card";
  const ls=linksFor(res.norm);
  w.innerHTML=
    `<div class='num'>${esc(res.norm)}</div>`+
    `<div class='meta'>код: ${esc(res.code)} · оператор: ${esc(res.operator||"?")}`+
    ` <span class='pill'>${res.valid?"формат OK":"формат ?"}</span></div>`+
    `<div class='st'><span class='sp'></span> VK поиск...</div>`+
    `<div id='vk_${res.code}_${Date.now()}'></div>`+
    `<div class='links'>`+ls.map(l=>
      `<a href='${l[2]}' target='_blank' rel='noopener'>${esc(l[0])}<b>${esc(l[1])}</b></a>`
    ).join("")+`</div>`;
  document.getElementById("out").appendChild(w);

  // VK поиск
  vkSearch(res.norm).then(r=>{
    const box=w.querySelector("[id^=vk_]");
    if(!box)return;
    if(r.error){box.innerHTML=`<div class='meta err'>VK: ${esc(r.error)}</div>`;return;}
    if(!r.items.length){box.innerHTML=`<div class='meta'>VK: профилей не найдено</div>`;return;}
    box.innerHTML=r.items.map(u=>
      `<div class='vk'>`+
      (u.photo_200?`<img src='${u.photo_200}'>`:"")+
      `<div><a href='https://vk.com/${u.screen_name||("id"+u.id)}' target='_blank'>${esc(u.first_name)} ${esc(u.last_name)}</a>`+
      `<div class='meta'>${esc(u.city?.title||"")} ${esc(u.bdate||"")}</div></div></div>`
    ).join("");
  });
}

async function renderEmail(email){
  const w=document.createElement("div");w.className="card";
  w.innerHTML=`<div class='num'>${esc(email)}</div><div class='st'><span class='sp'></span> HIBP...</div>`;
  document.getElementById("out").appendChild(w);
  const r=await hibp(email);
  if(r.error){w.innerHTML=`<div class='num'>${esc(email)}</div><div class='meta err'>HIBP: ${esc(r.error)}</div>`;return;}
  if(!r.breaches.length){w.innerHTML=`<div class='num'>${esc(email)}</div><div class='meta ok'>HIBP: утечек не найдено</div>`;return;}
  let html=`<div class='num'>${esc(email)}</div><div class='meta'>HIBP: ${r.breaches.length} утечек</div>`;
  r.breaches.slice(0,10).forEach(b=>{
    html+=`<div class='breach'><b>${esc(b.Name)}</b> <span class='d'>${esc((b.BreachDate||"").slice(0,10))}</span><br><span class='d'>${esc((b.DataClasses||[]).join(", "))}</span></div>`;
  });
  w.innerHTML=html;
}

async function renderTG(username){
  const w=document.createElement("div");w.className="card";
  w.innerHTML=`<div class='st'><span class='sp'></span> ${esc(username)}</div>`;
  document.getElementById("out").appendChild(w);
  try{
    const html=await fetchProxy("https://t.me/"+encodeURIComponent(username));
    const p=parseTG(html);
    if(!p.exists){w.innerHTML=`<div class='num'>@${esc(username)}</div><div class='meta'>не найден</div>`;return;}
    w.innerHTML=
      `<div style='display:flex;gap:12px;align-items:center'>`+
      (p.photo?`<img src='${p.photo}' style='width:56px;height:56px;border-radius:50%;object-fit:cover'>`:"")+
      `<div><div class='num'>${esc(p.title||("@"+username))}</div>`+
      `<div class='meta'>@${esc(username)} · ${esc(p.extra)}</div></div></div>`+
      (p.desc?`<div class='meta' style='margin-top:8px'>${esc(p.desc)}</div>`:"");
  }catch(e){
    if(String(e.message).includes("404")){w.innerHTML=`<div class='num'>@${esc(username)}</div><div class='meta'>не найден</div>`;}
    else{w.innerHTML=`<div class='num'>@${esc(username)}</div><div class='meta err'>ошибка: ${esc(e.message)}</div>`;}
  }
}

async function runAll(){
  const lines=document.getElementById("input").value.split(/\n/).map(s=>s.trim()).filter(Boolean);
  if(!lines.length){setStatus("Пусто.");return;}
  document.getElementById("out").innerHTML="";
  setStatus("Обработка...");
  for(const line of lines){
    const by=normalizeBY(line);
    if(by&&by.norm){renderNumber(by);continue;}
    if(line.includes("@")&&line.includes(".")){await renderEmail(line);continue;}
    const u=line.replace(/^@/,"").replace(/^https?:\/\//,"").replace(/^t\.me\//,"").replace(/\/.*$/,"");
    if(u&&!/\s/.test(u))await renderTG(u);
  }
  setStatus("Готово.");
}

function clearAll(){
  document.getElementById("input").value="";
  document.getElementById("out").innerHTML="";
  setStatus("Очищено.");
}
</script>
</body>
</html>
