const $=i=>document.getElementById(i),te=new TextEncoder;
const cat=(...a)=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let p=0;for(const x of a){o.set(x,p);p+=x.length}return o};
const le=(v,n=4)=>{const o=new Uint8Array(n);for(let i=0;i<n;i++){o[i]=v%256;v=Math.floor(v/256)}return o};
const rd=(b,p,n=4)=>{let v=0;while(n--)v=v*256+b[p+n];return v};
const b64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const sha=async b=>new Uint8Array(await crypto.subtle.digest("SHA-256",b));
const CRC=Array.from({length:256},(_,n)=>{for(let k=0;k<8;k++)n=n&1?0xedb88320^(n>>>1):n>>>1;return n>>>0});
const crc=b=>{let c=-1;for(const x of b)c=CRC[(c^x)&255]^(c>>>8);return(~c)>>>0};
const MB=1048576,MAXIN=250*MB,QUOTA=1024*MB,MAXAPK=260*MB,mb=n=>n>=1024*MB?(n/(1024*MB)).toFixed(n%(1024*MB)?2:0)+" GB":(n/MB).toFixed(1)+" MB",hex=b=>[...b].map(x=>x.toString(16).padStart(2,"0")).join("");
const recSize=p=>["html","icon","gs","nicon","apk"].reduce((n,k)=>n+(p[k]?.size||0),0);
const tick=()=>new Promise(r=>{const c=new MessageChannel;c.port1.onmessage=()=>r();c.port2.postMessage(0)});
const crcA=async b=>{let c=-1;for(let i=0;i<b.length;){const e=Math.min(b.length,i+4194304);for(;i<e;i++)c=CRC[(c^b[i])&255]^(c>>>8);await tick()}return(~c)>>>0};
let building=false,t0=0,wl;

function unzip(b){
  let e=b.length-22;while(rd(b,e)!==0x06054b50)e--;
  let p=rd(b,e+16);const list=[];
  for(let i=0;i<rd(b,e+10,2);i++){
    const nl=rd(b,p+28,2),h=rd(b,p+42),start=h+30+rd(b,h+26,2)+rd(b,h+28,2),size=rd(b,p+20);
    list.push({name:new TextDecoder().decode(b.subarray(p+46,p+46+nl)),method:rd(b,p+10,2),crc:rd(b,p+16),size:rd(b,p+24),data:b.subarray(start,start+size)});
    p+=46+nl+rd(b,p+30,2)+rd(b,p+32,2);
  }
  return list;
}
async function inflate(f){return f.method?new Uint8Array(await new Response(new Blob([f.data]).stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer()):f.data}

// Ganti isi string pool pada AndroidManifest biner (UTF-16, tanpa style)
function patchAxml(x,map){
  const pool=8,size=rd(x,pool+4),n=rd(x,pool+8),base=pool+rd(x,pool+20),offs=[],parts=[];let at=0,hit=0;
  for(let i=0;i<n;i++){
    const p=base+rd(x,pool+28+4*i),len=rd(x,p,2);
    let s=String.fromCharCode(...Array.from({length:len},(_,k)=>rd(x,p+2+2*k,2)));
    if(Object.hasOwn(map,s)){s=map[s];hit++}
    else if(s.startsWith("com.htmlapp.template.")&&!/\.(MainActivity|App|PushService)$/.test(s))s=map["com.htmlapp.template"]+s.slice(20);
    const u=cat(le(s.length,2),...Array.from({length:s.length},(_,k)=>le(s.charCodeAt(k),2)),le(0,2));
    offs.push(le(at));parts.push(u);at+=u.length;
  }
  if(hit!==Object.keys(map).length)throw Error("Template tidak cocok");
  const pad=new Uint8Array((4-at%4)%4),start=28+4*n;
  const np=cat(le(0x001c0001),le(start+at+pad.length),le(n),le(0),le(0),le(start),le(0),...offs,...parts,pad);
  const rest=x.subarray(pool+size);
  return cat(x.subarray(0,4),le(8+np.length+rest.length),np,rest);
}

function zip(files){
  const local=[],cd=[];let off=0;
  for(const f of files){
    const name=te.encode(f.name),extra=new Uint8Array(f.method?0:(4-(off+30+name.length)%4)%4);
    const meta=cat(le(20,2),le(0x800,2),le(f.method,2),le(0,2),le(33,2),le(f.crc),le(f.data.length),le(f.size),le(name.length,2));
    const l=cat(le(0x04034b50),meta,le(extra.length,2),name,extra);
    cd.push(cat(le(0x02014b50),le(f.x?0x314:20,2),meta,new Uint8Array(8),le(f.x?0x81ED0000:0),le(off),name));
    local.push(l);off+=l.length+f.data.length;
  }
  const body=new Uint8Array(off);let q=0;
  files.forEach((f,i)=>{body.set(local[i],q);q+=local[i].length;body.set(f.data,q);q+=f.data.length});
  const dir=cat(...cd);
  return[body,dir,cat(le(0x06054b50),le(0),le(files.length,2),le(files.length,2),le(dir.length),le(body.length),le(0,2))];
}

const der=(tag,...c)=>{const b=cat(...c),n=b.length,l=n<128?[n]:n<256?[129,n]:[130,n>>8,n&255];return cat(Uint8Array.of(tag,...l),b)};
const ALG={name:"RSASSA-PKCS1-v1_5",modulusLength:2048,publicExponent:Uint8Array.of(1,0,1),hash:"SHA-256"};
const rsaSign=async(k,d)=>new Uint8Array(await crypto.subtle.sign(ALG.name,k,d));

async function getKey(){
  let s;try{s=localStorage.getItem("apkkey")}catch{}
  if(s||window.keyMem)return JSON.parse(s||window.keyMem);
  const k=await crypto.subtle.generateKey(ALG,true,["sign","verify"]);
  const pub=new Uint8Array(await crypto.subtle.exportKey("spki",k.publicKey));
  const alg=der(0x30,der(6,Uint8Array.of(42,134,72,134,247,13,1,1,11)),der(5));
  const cn=der(0x30,der(0x31,der(0x30,der(6,Uint8Array.of(85,4,3)),der(12,te.encode("HTML ke APK")))));
  const tbs=der(0x30,der(0xa0,der(2,Uint8Array.of(2))),der(2,Uint8Array.of(1)),alg,cn,der(0x30,der(23,te.encode("250101000000Z")),der(24,te.encode("20550101000000Z"))),cn,pub);
  const cert=der(0x30,tbs,alg,der(3,Uint8Array.of(0),await rsaSign(k.privateKey,tbs)));
  const o={jwk:await crypto.subtle.exportKey("jwk",k.privateKey),pub:Array.from(pub),cert:Array.from(cert)};
  saveKey(JSON.stringify(o));return o;
}
function saveKey(s){window.keyMem=s;try{localStorage.setItem("apkkey",s)}catch{}}

// APK Signature Scheme v2
async function sign([body,dir,end]){
  const o=await getKey(),key=await crypto.subtle.importKey("jwk",o.jwk,ALG,false,["sign"]),lp=(...a)=>{const b=cat(...a);return cat(le(b.length),b)};
  const dig=[];
  for(const s of[body,dir,end])for(let i=0;i<s.length;i+=1048576){const c=s.subarray(i,i+1048576);dig.push(await sha(cat(Uint8Array.of(0xa5),le(c.length),c)))}
  const top=await sha(cat(Uint8Array.of(0x5a),le(dig.length),...dig));
  const signed=cat(lp(lp(le(0x103),lp(top))),lp(lp(new Uint8Array(o.cert))),lp());
  const signer=cat(lp(signed),lp(lp(le(0x103),lp(await rsaSign(key,signed)))),lp(new Uint8Array(o.pub)));
  const val=lp(lp(signer)),pair=cat(le(val.length+4,8),le(0x7109871a),val),sz=le(pair.length+24,8);
  const block=cat(sz,pair,sz,te.encode("APK Sig Block 42"));
  const end2=end.slice();end2.set(le(body.length+block.length),16);
  return new Blob([body,block,dir,end2]);
}

// Hapus uses-permission yang tidak dipilih
function dropPerms(x,drop){
  const str=i=>{const p=8+rd(x,28)+rd(x,36+4*i);return String.fromCharCode(...Array.from({length:rd(x,p,2)},(_,k)=>rd(x,p+2+2*k,2)))};
  const keep=[];let p=8,skip=false;
  while(p<x.length){
    const t=rd(x,p,2),n=rd(x,p+4);let cut=false;
    if(t===0x102&&str(rd(x,p+20))==="uses-permission"&&drop.has(str(rd(x,p+44))))cut=skip=true;
    else if(t===0x103&&skip){cut=true;skip=false}
    if(!cut)keep.push(x.subarray(p,p+n));p+=n;
  }
  const body=cat(...keep);return cat(x.subarray(0,4),le(8+body.length),body);
}
let tplB64=typeof APK==="string"?APK:"";if(!tplB64)try{tplB64=localStorage.getItem("tpl6")||""}catch{}
const template=()=>(tplB64?unzip(b64(tplB64)).filter(f=>!f.name.startsWith("META-INF/")):[]);
const boxes=[...document.querySelectorAll("[data-p]")];
const OPTS=["spl","ptr","bye","shr","onl","htp","fs","bar","ori","bg"];
function support(){
  if($("os").value==="ios"){for(const c of [...boxes,$("approx"),$("ask"),...OPTS.map($)])c.disabled=false;return}
  const full=template().some(f=>f.name==="assets/ask.txt");
  for(const c of [...boxes,$("approx"),$("ask")])if(c.id!=="net")c.disabled=!full;
  $("old").textContent=full?"":"Template lama: hanya Internet. Build ulang dengan build.yml baru, lalu muat ZIP di bawah.";
  const cfgOk=template().some(f=>f.name==="assets/hka.cfg");
  for(const i of OPTS)$(i).disabled=!cfgOk;
  $("old2").textContent=cfgOk?"":"Template lama: opsi di bagian ini tidak aktif. Build ulang dengan build.yml baru, lalu muat ZIP di langkah 2.";
  const brwOk=template().some(f=>f.name==="assets/brw.txt");
  const izinOk=template().some(f=>f.name==="assets/izin.txt");
  for(const i of ["galeri","video","musik","simpan","ingat","awake","audio"])$(i).disabled=!izinOk;
  $("oldz").textContent=izinOk?"":"Izin tambahan aktif setelah template dibuat ulang dengan build.yml baru, lalu muat ZIP-nya di langkah 2.";
  $("old3").textContent=brwOk?"":"Template lama: pilihan browser tidak aktif. Build ulang dengan build.yml terbaru, lalu muat ZIP di langkah 2.";
  document.querySelectorAll(".brwb").forEach(b=>b.disabled=!brwOk);
  const lnkOk=template().some(f=>f.name==="assets/link.txt");$("lnk").disabled=!lnkOk;$("old4").textContent=lnkOk?"":"Template lama: opsi ini tidak aktif. Build ulang dengan build.yml terbaru, lalu muat ZIP di langkah 2.";
  const v2=template().some(f=>f.name==="assets/hka2.txt");for(const i of["dl","dld","dlgo","upi","icm","icc"])$(i).disabled=!v2;
  $("old5").textContent=v2?"":"Template lama: ikon adaptif, App Links, dan pasang update dalam app tidak aktif. Jalankan build.yml terbaru, lalu muat ZIP-nya di langkah 2.";
}
$("tpl").onchange=async()=>{
  try{
    let b=new Uint8Array(await $("tpl").files[0].arrayBuffer());
    const inner=unzip(b).find(f=>f.name.endsWith(".apk"));if(inner)b=await inflate(inner);
    if(!unzip(b).some(f=>f.name==="assets/ask.txt"))throw 0;
    let s="";for(const x of b)s+=String.fromCharCode(x);tplB64=btoa(s);
    try{localStorage.setItem("tpl6",tplB64)}catch{}
    support();
  }catch{$("old").textContent="File itu bukan template baru."}
};
const pages=[...document.querySelectorAll("section")],tabs=[...document.querySelectorAll("nav button")];let cur=0;
function show(i){
  cur=i;tabs[i].scrollIntoView({block:"nearest",inline:"nearest"});pages.forEach((s,k)=>s.hidden=k!==i);
  $("osbar").hidden=i===3;$("next").hidden=i>=2;
  tabs.forEach((t,k)=>k===i?t.setAttribute("aria-current","step"):t.removeAttribute("aria-current"));
  $("step").textContent="Langkah "+(i+1)+" dari 4";if(typeof keyUi==="function")keyUi();$("prev").disabled=!i;$("next").disabled=i===3;scrollTo(0,0);if(typeof stokUi==="function")stokUi();
}
tabs.forEach((t,k)=>t.onclick=()=>show(k));$("prev").onclick=()=>show(cur-1);$("next").onclick=()=>show(cur+1);
$("name").oninput=()=>$("title").textContent=$("name").value||"Mythos Project";
show(0);support();
const FIELDS=["name","pkg","sch","ver","code"],EXTRA=["dld","icm","icc","ori","bar","acm","acc","smi","upu","upl","fs","os","brw","brwc","lnk","xcss","xjs","surl","sport","spath","sws","stime","sjson","stech","sdb","stok","snm","sid","snode","simg","sram","sdisk","scpu"];
function setCode(f,code){
  if(!Number.isInteger(code)||code<1||code>2100000000)throw Error("Kode versi harus angka bulat mulai 1");
  const x=f.data.slice();
  const str=i=>{const p=8+rd(x,28)+rd(x,36+4*i);return String.fromCharCode(...Array.from({length:rd(x,p,2)},(_,k)=>rd(x,p+2+2*k,2)))};
  for(let p=8;p<x.length;p+=rd(x,p+4))if(rd(x,p,2)===0x102&&str(rd(x,p+20))==="manifest")
    for(let k=0,a=p+36;k<rd(x,p+28,2);k++,a+=20)if(str(rd(x,a+4))==="versionCode")x.set(le(code),a+16);
  f.data=x;f.crc=crc(x);
}
// Ubah atribut boolean pada AndroidManifest biner (atributnya harus sudah ada di template)
function setBool(f,el,attr,val,nm){
  const x=f.data.slice();let hit=false;
  const str=i=>{const p=8+rd(x,28)+rd(x,36+4*i);return String.fromCharCode(...Array.from({length:rd(x,p,2)},(_,k)=>rd(x,p+2+2*k,2)))};
  for(let p=8;p<x.length;p+=rd(x,p+4))if(rd(x,p,2)===0x102&&str(rd(x,p+20))===el){
    const at=[];for(let k=0,a=p+36;k<rd(x,p+28,2);k++,a+=20)at.push(a);
    // nm: hanya elemen yang android:name-nya berakhir .nm (activity-alias lebih dari satu)
    if(nm&&!at.some(a=>str(rd(x,a+4))==="name"&&str(rd(x,a+8)).endsWith("."+nm)))continue;
    for(const a of at)if(str(rd(x,a+4))===attr){x.set(le(val?4294967295:0),a+16);hit=true}
  }
  if(!hit)throw Error("Template tidak punya "+attr+" pada "+el+(nm?" "+nm:""));
  f.data=x;f.crc=crc(x);
}
// Isi otomatis: pulihkan proyek lama (kode versi naik) atau buat package baru
$("html").addEventListener("change",()=>{
  const file=$("html").files[0];if(!file)return;
  if(BUILT&&$("pkg").value.trim()){$("code").value=Math.max(Number($("code").value)||1,BCODE+1);$("name").oninput();return}
  let old;try{old=JSON.parse(localStorage.getItem("proj:"+file.name))}catch{}
  if(old){for(const i of FIELDS)$(i).value=old[i];$("code").value=Number(old.code)+1}
  else{
    const base=file.name.replace(/\.[^.]+$/,""),slug=base.toLowerCase().replace(/[^a-z0-9]/g,"").slice(0,20);
    $("name").value=base.slice(0,50);$("pkg").value="com.hka.a"+slug+Math.random().toString(36).slice(2,6);
    $("sch").value="hka"+slug;$("ver").value="1.0.0";$("code").value=1;
  }
  $("name").oninput();
});
const has=(m,t)=>{const u=String.fromCharCode(...[...t].flatMap(c=>[c.charCodeAt(0),0]));let b="";for(const x of m)b+=String.fromCharCode(x);return b.includes(u)};
function put0(files,name,d){files.push({name,method:0,data:d,size:d.length,crc:crc(d)})}
async function firebase(pkg){
  const file=$("gs").files[0];if(!file)throw Error("google-services.json belum dipilih (langkah 2)");
  let j;try{j=JSON.parse(await file.text())}catch{throw Error("google-services.json rusak")}
  if(j.private_key)throw Error("Itu kunci service account. Jangan masukkan ke app");
  const c=j.client?.find(c=>c.client_info?.android_client_info?.package_name===pkg);
  if(!c)throw Error("Package "+pkg+" tidak ada di google-services.json");
  return{appId:c.client_info.mobilesdk_app_id,apiKey:c.api_key[0].current_key,projectId:j.project_info.project_id,senderId:j.project_info.project_number};
}
// Android hanya memakai alpha ikon notifikasi: jadikan siluet putih
async function notifPng(file){
  const img=await createImageBitmap(file),c=document.createElement("canvas");c.width=c.height=96;
  const g=c.getContext("2d"),k=88/Math.max(img.width,img.height),w=img.width*k,h=img.height*k;
  g.drawImage(img,(96-w)/2,(96-h)/2,w,h);
  if(g.getImageData(0,0,1,1).data[3]===255)throw Error("Ikon notifikasi harus berlatar transparan");
  g.globalCompositeOperation="source-in";g.fillStyle="#fff";g.fillRect(0,0,96,96);
  return new Uint8Array(await(await new Promise(r=>c.toBlob(r,"image/png"))).arrayBuffer());
}
async function iconPng(file){
  const img=await createImageBitmap(file),c=document.createElement("canvas");c.width=c.height=192;
  const m=Math.min(img.width,img.height);
  const g=c.getContext("2d");g.beginPath();g.roundRect(0,0,192,192,Number($("shape").value));g.clip();g.drawImage(img,(img.width-m)/2,(img.height-m)/2,m,m,0,0,192,192);
  return new Uint8Array(await(await new Promise(r=>c.toBlob(r,"image/png"))).arrayBuffer());
}
const APKT="application/vnd.android.package-archive";
// Pasang update langsung lewat app (izin "Instal aplikasi tidak dikenal" diminta native). Tanpa jembatan HKA: unduh biasa.
function pasang(apk,el){
  let ok=false;
  try{ok=!!window.HKA.pasangUpdate(URL.createObjectURL(apk))}catch{}
  el.textContent=ok?"Menyiapkan pemasangan. Jika diminta, izinkan \"Instal aplikasi tidak dikenal\" untuk app ini, lalu tekan Pasang update lagi. Layar pasang tidak muncul? Pakai Unduh APK.":"Pasang langsung gagal. Pakai Unduh APK."
}
function offer(apk,file){
  const out=$("out");
  if(!window.HKA?.pasangUpdate){out.append(link(apk,file,"Unduh "+file,APKT));return}
  const d=btn("Unduh APK (sekali)",()=>{if(d.disabled)return;link(apk,file,"",APKT).click();d.disabled=true;d.textContent="APK sudah diunduh"});
  out.append(btn("Pasang update",()=>pasang(apk,$("st"))),d);
}
function link(bytes,name,text,type){
  const a=document.createElement("a");a.className="dl";a.download=name;a.textContent=text;
  a.href=URL.createObjectURL(new Blob([bytes],{type}));return a;
}
const step=(t,p)=>{$("st").textContent=t;const g=$("pg");g.hidden=false;if(p!=null)g.value=p};
async function lock(){try{wl=await navigator.wakeLock?.request("screen")}catch{}}
document.addEventListener("visibilitychange",()=>{if(building&&document.visibilityState==="visible")lock()});
addEventListener("beforeunload",e=>{if(building){e.preventDefault();e.returnValue=""}});
async function vet(file){
  if(!/\.(html?|zip)$/i.test(file.name))throw Error("tipe file harus .html, .htm, atau .zip");
  if(!file.size)throw Error("file kosong");
  if(file.size>MAXIN)throw Error("file "+mb(file.size)+" melebihi batas "+mb(MAXIN)+". Kompres gambar/video atau kecilkan isinya");
  const h=new Uint8Array(await file.slice(0,4096).arrayBuffer()),w=[];
  if(/\.zip$/i.test(file.name)){if(!(h[0]===0x50&&h[1]===0x4b&&h[2]===3&&h[3]===4))throw Error("bukan file ZIP yang valid")}
  else if(!((h[0]===255&&h[1]===254)||(h[0]===254&&h[1]===255))&&h.includes(0))throw Error("file HTML berisi data biner");
  try{const e=await navigator.storage?.estimate?.();if(e?.quota&&e.quota-e.usage<file.size*3)throw Error("penyimpanan browser sisa "+mb(e.quota-e.usage)+", butuh sekitar "+mb(file.size*3))}catch(x){if(/^penyimpanan browser/.test(x.message))throw x}
  if(file.size>20*MB){const dm=navigator.deviceMemory,n=file.size*5,t=file.size>200*MB?"BAHAYA: ":file.size>100*MB?"RISIKO TINGGI: ":"";w.push(t+"file "+mb(file.size)+", butuh RAM sekitar "+mb(n)+" saat build"+(file.size>100*MB?" (disarankan HP RAM 8 GB ke atas, penyimpanan kosong min "+mb(file.size*3)+")":"")+(dm&&dm*1024*.4<n?"; RAM terdeteksi "+dm+" GB, browser kemungkinan crash":"")+(file.size>100*MB?"; HTML tunggal sebesar ini sulit dibuka app, pakai ZIP dengan file terpisah":""))}
  return w;
}
function vetZip(items){
  if(items.length>5000)throw Error("ZIP berisi "+items.length+" file (maks 5000)");
  const seen=new Set;let tot=0;
  for(const f of items){
    const n=f.name;
    if(/(^|\/)\.\.(\/|$)/.test(n)||/^\//.test(n)||/^[a-z]:/i.test(n)||n.includes("\\")||n.includes("\0"))throw Error("nama file berbahaya di ZIP: "+n.slice(0,60));
    if(seen.has(n))throw Error("nama file ganda di ZIP: "+n.slice(0,60));seen.add(n);
    if(f.method&&f.method!==8)throw Error("kompresi ZIP tidak didukung: "+n.slice(0,60));
    if(f.size>MB&&f.data.length&&f.size/f.data.length>200)throw Error("rasio kompresi mencurigakan (zip bomb): "+n.slice(0,60));
    tot+=f.size;
  }
  if(tot>300*MB)throw Error("isi ZIP setelah diekstrak "+mb(tot)+", terlalu besar");
}
async function inflateCap(f,max){
  if(!f.method)return f.data;
  const r=new Blob([f.data]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader(),out=[];let n=0;
  for(;;){const{done,value}=await r.read();if(done)break;n+=value.length;if(n>max){await r.cancel();throw Error("isi ZIP melebihi batas saat diekstrak")}out.push(value)}
  return cat(...out);
}
async function readInto(file,on){
  const out=new Uint8Array(file.size),r=file.stream().getReader();let n=0;
  for(;;){const{done,value}=await r.read();if(done)break;if(n+value.length>out.length)throw Error("file berubah saat dibaca. Pilih ulang file");out.set(value,n);n+=value.length;on(n/out.length)}
  if(n!==out.length)throw Error("file berubah saat dibaca. Pilih ulang file");
  return out;
}
async function scan(b){
  const P=[["eval()",/\beval\s*\(/g],["new Function()",/new\s+Function\s*\(/g],["document.write()",/document\.write(?:ln)?\s*\(/g]],n={},hosts=new Set,td=new TextDecoder("latin1");let http=0;
  for(let i=0;i<b.length;i+=8*MB){
    const s=td.decode(b.subarray(i,i+8*MB));
    for(const[k,r]of P)n[k]=(n[k]||0)+(s.match(r)||[]).length;
    for(const m of s.matchAll(/<script\b[^>]*\bsrc=["']?(https?:)\/\/([^\/"'\s>]+)[^>]*>/gi))if(!/\bintegrity=/i.test(m[0])){hosts.add(m[2]);if(m[1]==="http:")http++}
    await tick();
  }
  const w=[];
  for(const k in n)if(n[k])w.push(k+" x"+n[k]);
  if(hosts.size)w.push("script luar tanpa SRI: "+[...hosts].slice(0,3).join(", ")+(hosts.size>3?" dkk":""));
  if(http)w.push("script lewat http:// polos x"+http);
  return w;
}
const WM='\n<div aria-hidden="true" style="position:fixed;left:max(8px,env(safe-area-inset-left));bottom:max(6px,env(safe-area-inset-bottom));max-width:calc(100vw - 16px);box-sizing:border-box;z-index:2147483647;pointer-events:none;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font:500 10px/1.2 sans-serif;letter-spacing:.3px;color:rgba(255,255,255,.4);text-shadow:0 0 2px rgba(0,0,0,.6)">&copy; HKA Production</div>';
const BR=[["com.android.chrome", "Chrome"], ["com.google.android.googlequicksearchbox", "Google"], ["org.mozilla.firefox", "Firefox"], ["com.microsoft.emmx", "Microsoft Edge"], ["com.sec.android.app.sbrowser", "Samsung Internet"], ["com.brave.browser", "Brave"], ["com.opera.browser", "Opera"], ["com.duckduckgo.mobile.android", "DuckDuckGo"], ["com.vivaldi.browser", "Vivaldi"], ["com.kiwibrowser.browser", "Kiwi"], ["com.ecosia.android", "Ecosia"], ["com.opera.gx", "Opera GX"], ["com.yandex.browser", "Yandex"], ["com.mi.globalbrowser", "Mi Browser"], ["com.huawei.browser", "Huawei Browser"], ["org.mozilla.focus", "Firefox Focus"], ["mark.via.gp", "Via"], ["com.cloudmosa.puffinFree", "Puffin"], ["com.aloha.browser", "Aloha"], ["com.mycompany.app.soulbrowser", "Soul"], ["net.quetta.browser", "Quetta"], ["com.transsion.phoenix", "Phoenix"], ["company.thebrowser.arc", "Arc Search"], ["org.cromite.cromite", "Cromite"], ["us.spotco.fennec_dos", "Mull"], ["org.mozilla.fennec_fdroid", "Fennec"], ["io.github.forkmaintainers.iceraven", "Iceraven"], ["org.torproject.torbrowser", "Tor"], ["ask", "Tanya tiap kali"], ["", "Bawaan sistem"]];
const picks=()=>$("brw").value.split(",").filter(x=>x&&x!=="ask");
function brw(){
  if($("brw").value==="ask")return"ask";
  const all=[...new Set([...picks(),...$("brwc").value.split(",").map(x=>x.trim()).filter(Boolean)])];
  for(const v of all)if(!/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(v))throw Error("package ID browser tidak valid: "+v);
  if(all.length>1&&!template().some(f=>f.name==="assets/multi.txt"))throw Error("Template lama hanya bisa 1 browser. Build ulang dengan build.yml baru");
  return all.join(",");
}
var DSK;
// Modul Desktop dimuat lazy (desktop.js, satu folder dengan builder.html)
function deskLoad(){return DSK||(DSK=new Promise((ok,no)=>{const s=document.createElement("script");s.src="desktop.js";s.onload=ok;s.onerror=()=>{DSK=null;no(Error("desktop.js tidak ditemukan. Taruh satu folder dengan builder.html."))};document.head.append(s)}))}
const deskRun=async()=>{try{await deskLoad();await hkaDesk.run()}catch(e){$("st").textContent="Desktop: "+e.message}};
let BUILT=false,BCODE=0;
function uiSync(){
  const o=$("os").value,p=$("brw").value;
  document.body.dataset.os=o;
  document.querySelectorAll(".osb").forEach(b=>b.setAttribute("aria-pressed",b.dataset.v===o));
  document.querySelectorAll(".brwb").forEach(b=>b.setAttribute("aria-pressed",p===b.dataset.p||!!b.dataset.p&&p.split(",").includes(b.dataset.p)));
  {const ps=picks();document.querySelectorAll(".brwb").forEach(b=>{const i=ps.indexOf(b.dataset.p);if(b.dataset.p&&i>=0)b.dataset.n=i+1;else delete b.dataset.n})}
  $("go").textContent=(BUILT?"Update ":"Buat ")+(o==="ios"?"IPA":o==="desktop"?"Desktop":"APK");
  if(o==="desktop")deskLoad().then(()=>hkaDesk.ui()).catch(e=>{$("st").textContent="Desktop: "+e.message});
}
function setOS(v){$("os").value=v;try{localStorage.setItem("hkaOS",v)}catch{}uiSync();support()}
$("osbar").replaceChildren(...[["android","Android"],["ios","iOS"],["desktop","Desktop"]].map(([v,t])=>{const b=btn(t,()=>setOS(v));b.className="osb";b.dataset.v=v;b.insertAdjacentHTML("afterbegin",ICON[v]);return b}));
$("brwgrid").replaceChildren(...BR.map(([p,t])=>{
  const b=btn(t,()=>{const set=new Set(picks());if(!p||p==="ask")$("brw").value=p;else{set.has(p)?set.delete(p):set.add(p);$("brw").value=[...set].join(",")}uiSync()});
  b.className="brwb";b.dataset.p=p;
  if(BI[p]){const im=new Image(26,26);im.alt="";im.src=BI[p];b.prepend(im)}
  return b}));
let iosB64=null;try{iosB64=localStorage.getItem("tplIOS")}catch{}
$("tplios").onchange=async()=>{
  try{
    let u=new Uint8Array(await $("tplios").files[0].arrayBuffer());
    const inner=unzip(u).find(f=>f.name.endsWith(".ipa"));if(inner)u=await inflate(inner);
    if(!unzip(u).some(f=>f.name==="Payload/App.app/App"))throw 0;
    let t="";for(const x of u)t+=String.fromCharCode(x);iosB64=btoa(t);
    try{localStorage.setItem("tplIOS",iosB64)}catch{}
    $("st").textContent="Template iOS tersimpan.";
  }catch{$("st").textContent="File itu bukan template iOS."}
};
const xml=v=>v===true?"<true/>":v===false?"<false/>":typeof v==="number"?"<integer>"+v+"</integer>":Array.isArray(v)?"<array>"+v.map(xml).join("")+"</array>":typeof v==="object"?"<dict>"+Object.entries(v).map(([k,x])=>"<key>"+k+"</key>"+xml(x)).join("")+"</dict>":"<string>"+String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;")+"</string>";
async function iosIcon(file,size){
  const img=await createImageBitmap(file),c=document.createElement("canvas");c.width=c.height=size;
  const m=Math.min(img.width,img.height),g=c.getContext("2d");g.fillStyle="#fff";g.fillRect(0,0,size,size);
  g.drawImage(img,(img.width-m)/2,(img.height-m)/2,m,m,0,0,size,size);
  return new Uint8Array(await(await new Promise(r=>c.toBlob(r,"image/png"))).arrayBuffer());
}
async function buildIOS(){
  $("go").disabled=true;building=true;$("out").textContent="";
  try{
    const b64t=(typeof IPA==="string"?IPA:null)||iosB64;
    if(!b64t)throw Error("Template iOS belum dimuat. Jalankan ios.yml sekali, lalu muat template-ios.ipa di atas");
    const bin=unzip(b64(b64t)).find(f=>f.name==="Payload/App.app/App");
    const name=$("name").value.trim(),pkg=$("pkg").value.trim().replace(/_/g,"-"),sch=$("sch").value.trim(),src=$("html").files[0],icon=$("icon").files[0],warns=await vet(src),root="Payload/App.app/";
    const ver=$("ver").value.trim()||"1.0.0",files=[{...bin,name:root+"App",x:1}];
    bl("I","app","OS=iOS nama="+name+" pkg="+pkg+" versi="+$("ver").value.trim()+" kode="+$("code").value);bl("I","app","tanda build "+hkaBuild().id+" (nama app di HP tetap asli, tanda hanya di nama file)");bl("I","app","fitur aktif: "+checks().filter(c=>c.checked).map(c=>c.id).join(", "));bl("I","app","fitur khusus Android (browser pilihan, tetap di latar, konfirmasi keluar) tidak dipakai di iOS");bl("I","html","sumber "+src.name+" "+mb(src.size));
    const add=(n,d)=>put0(files,root+n,d);
    step("Membaca file ("+mb(src.size)+")...",10);
    let page=await readInto(src,p=>step("Membaca file... "+Math.round(p*100)+"%",10+p*30));
    if(/\.zip$/i.test(src.name)){
      const items=unzip(page).filter(f=>!f.name.endsWith("/"));vetZip(items);logFiles(items);
      const idx=items.filter(f=>/(^|\/)index\.html?$/i.test(f.name)).sort((a,b)=>a.name.length-b.name.length)[0];
      if(!idx)throw Error("ZIP tidak berisi index.html");
      const dir=idx.name.slice(0,idx.name.lastIndexOf("/")+1);
      page=await inflateCap(idx,Math.min(idx.size,MAXIN));
      if(page.length!==idx.size)throw Error("ukuran index.html tidak cocok dengan header ZIP (ZIP dimanipulasi)");
      for(const f of items)if(f!==idx&&f.name.startsWith(dir))files.push({...f,name:root+"web/"+f.name.slice(dir.length)});
    }
    step("Memindai isi HTML...",45);warns.push(...await scan(page));htmlInfo(page);
    if($("wm").checked)page=cat(page,te.encode(WM));page=cat(page,te.encode(extra()));
    add("web/index.html",page);
    const c=i=>+$(i).checked,notif=+($("lokal").checked);
    add("hka.cfg",te.encode(JSON.stringify({splash:c("spl"),refresh:c("ptr"),online:c("onl"),share:c("shr"),cam:c("cam"),mic:c("mic"),loc:c("loc"),vib:c("vib"),ask:c("ask"),notif,awake:c("awake"),audio:c("audio"),full:Number($("fs").value),bar:barVal(),hka:hkaBuild().id,v:hkaBuild().v,n:hkaBuild().n})));
    const P="UIInterfaceOrientationPortrait",L=["UIInterfaceOrientationLandscapeLeft","UIInterfaceOrientationLandscapeRight"],o=$("ori").value;
    const plist={CFBundleExecutable:"App",CFBundleIdentifier:pkg,CFBundleName:name,CFBundleDisplayName:name,CFBundlePackageType:"APPL",CFBundleShortVersionString:ver,CFBundleVersion:String(Number($("code").value)||1),CFBundleSupportedPlatforms:["iPhoneOS"],MinimumOSVersion:"14.0",UIDeviceFamily:[1,2],UILaunchScreen:{},UIRequiresFullScreen:true,
      UISupportedInterfaceOrientations:o==="portrait"?[P]:o==="landscape"?L:[P,...L],
      UIViewControllerBasedStatusBarAppearance:true,
      NSCameraUsageDescription:"Dipakai untuk mengambil foto atau video",NSMicrophoneUsageDescription:"Dipakai untuk merekam suara",
      CFBundleURLTypes:[{CFBundleURLSchemes:[sch]}],HKABuild:hkaBuild().id};
    if($("audio").checked)plist.UIBackgroundModes=["audio"];
    if($("loc").checked)plist.NSLocationWhenInUseUsageDescription="Dipakai untuk membaca lokasi";
    if($("htp").checked)plist.NSAppTransportSecurity={NSAllowsArbitraryLoads:true};
    if($("shr").checked)plist.CFBundleDocumentTypes=[{CFBundleTypeName:"File",LSItemContentTypes:["public.data"],LSHandlerRank:"Alternate"}];
    if(icon){
      for(const [n,z] of [["Icon@2x.png",120],["Icon@3x.png",180],["Icon76@2x~ipad.png",152],["Icon83@2x~ipad.png",167],["splash@3x.png",288]])add(n,await iosIcon(icon,z));
      plist.CFBundleIcons={CFBundlePrimaryIcon:{CFBundleIconFiles:["Icon"]}};
      plist["CFBundleIcons~ipad"]={CFBundlePrimaryIcon:{CFBundleIconFiles:["Icon","Icon76","Icon83"]}};
    }
    add("Info.plist",te.encode('<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">'+xml(plist)+'</plist>'));
    step("Membungkus IPA...",80);
    const ipa=new Blob(zip(files),{type:"application/octet-stream"}),file=fname(".ipa");
    warns.forEach(w=>bl("W","warn",w));bl("OK","build","IPA "+file+" "+mb(ipa.size));$("out").append(btn("Lihat log build",()=>openLog(rowsFrom(BL),"Log build")));
    try{await saveProject()}catch(e){warns.push("proyek tidak tersimpan: "+e.message);bl("W","warn","proyek tidak tersimpan: "+e.message)}
    $("out").append(link(ipa,file,"Unduh "+file+" ("+mb(ipa.size)+")","application/octet-stream"));
    BUILT=true;BCODE=Number($("code").value)||BCODE;uiSync();
    $("st").textContent="Selesai. Pasang IPA dengan Sideloadly, AltStore, atau SideStore. Peringatan: dengan Apple ID gratis, app iOS kedaluwarsa 7 hari setelah dipasang (ditandatangani) dan maksimal 3 app aktif. Setelah itu app tidak bisa dibuka sampai dipasang ulang (refresh)."+(warns.length?" Peringatan: "+warns.join("; ")+".":"");
  }catch(err){bl("E","error",err.message);$("out").append(btn("Lihat log build",()=>openLog(rowsFrom(BL),"Log build gagal")));$("st").textContent="Gagal: "+(err.name==="RangeError"?"RAM HP tidak cukup untuk file sebesar ini.":err.message)}
  building=false;$("pg").hidden=true;$("go").disabled=false;
}
$("html").addEventListener("change",async()=>{
  const f=$("html").files[0];if(!f)return;
  try{const w=await vet(f);$("fsz").textContent=mb(f.size)+" OK"+(w.length?". Peringatan: "+w.join("; "):"")}
  catch(e){$("fsz").textContent="Ditolak: "+e.message;$("html").value="";$("st").textContent="File ditolak: "+e.message}
});
$("f").onsubmit=async e=>{
  e.preventDefault();if($("os").value==="desktop")return deskRun();HKAB=null;BL=[];liveReset();$("out").textContent="";await domOf($("icon").files[0]);
  const pkg=$("pkg").value.trim(),sch=$("sch").value.trim(),name=$("name").value.trim();
  if(!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pkg))return $("st").textContent="Package ID salah. Contoh: com.saya.catatan (huruf kecil, minimal dua bagian).";
  if(!/^[a-z][a-z0-9+.-]*$/.test(sch)||/^(https?|file|mailto|tel)$/.test(sch))return $("st").textContent="Skema salah. Pakai huruf kecil, contoh: catatanku.";
  if(!$("html").files[0])return $("st").textContent="File HTML belum dipilih (langkah 1).";
  if(!name)return $("st").textContent="Nama aplikasi masih kosong.";
  if($("os").value==="ios")return buildIOS();
  $("go").disabled=true;$("st").textContent="Sedang membuat APK...";building=true;t0=Date.now();lock();try{localStorage.setItem("hkaJob",JSON.stringify({n:name,at:t0}))}catch{}
  try{
    if(!window.crypto?.subtle)throw Error("Browser memblokir fitur tanda tangan. Buka file ini di Chrome versi baru");
    const files=template();
    if(!files.length)throw Error("Template tidak termuat. Taruh template-data.js satu folder dengan halaman ini, atau muat template-apk.zip di langkah 2");
    const put=async(n,d)=>Object.assign(files.find(f=>f.name===n),{method:0,data:d,size:d.length,crc:d.length>4194304?await crcA(d):crc(d)});
    const man=await inflate(files.find(f=>f.name==="AndroidManifest.xml"));
    const drop=new Set;
    if($("push").checked){
      if(!has(man,"com.htmlapp.template.App"))throw Error("Template belum mendukung push. Build ulang dengan build.yml baru");
      await put0(files,"assets/firebase.json",te.encode(JSON.stringify(await firebase(pkg))));
    }else if(!$("lokal").checked&&!$("bg").checked&&!$("ingat").checked)drop.add("android.permission.POST_NOTIFICATIONS");
    const notif=files.find(f=>f.name==="res/drawable/notif.png");
    if(!notif&&($("lokal").checked||$("nicon").files[0]))throw Error("Template belum mendukung notifikasi ini. Build ulang dengan build.yml baru");
    if($("nicon").files[0])await put("res/drawable/notif.png",await notifPng($("nicon").files[0]));
    for(const c of boxes)for(const p of c.dataset.p.split(" "))if(p&&(!c.checked||(p==="ACCESS_FINE_LOCATION"&&$("approx").checked)))drop.add("android.permission."+p);
    if(files.some(f=>f.name==="assets/ask.txt"))await put("assets/ask.txt",te.encode($("ask").checked?"1":"0"));
    const v2=files.some(f=>f.name==="assets/hka2.txt"),host=dlHost();
    if(host&&!v2)throw Error("Template lama belum mendukung App Links. Jalankan build.yml terbaru dan muat ZIP-nya di langkah 2");
    if(v2&&!$("upi").checked)drop.add("android.permission.REQUEST_INSTALL_PACKAGES");
    const pmap={"TemplateApp":name,"com.htmlapp.template":pkg,"htmlapp":sch,"1.0":$("ver").value.trim()||"1.0"};
    if(v2)pmap["hka.link.invalid"]=host||"hka.link.invalid";
    await put("AndroidManifest.xml",patchAxml(dropPerms(man,drop),pmap));
    setCode(files.find(f=>f.name==="AndroidManifest.xml"),Number($("code").value));
    if(files.some(f=>f.name==="assets/hka.cfg")){
      const m=files.find(f=>f.name==="AndroidManifest.xml");
      setBool(m,"activity-alias","enabled",$("shr").checked,"ShareAlias");
      if(v2)setBool(m,"activity-alias","enabled",!!host,"DeepAlias");
      setBool(m,"application","usesCleartextTraffic",$("htp").checked);
      if($("bg").checked)setBool(m,"service","enabled",true);
      await put("assets/hka.cfg",te.encode(JSON.stringify({splash:+$("spl").checked,refresh:+$("ptr").checked,exit:+$("bye").checked,online:+$("onl").checked,bg:+$("bg").checked,awake:+$("awake").checked,audio:+$("audio").checked,browser:brw(),link:+$("lnk").value,sel:(()=>{try{return featCfg().sel||[]}catch{return[]}})(),full:Number($("fs").value),orient:$("ori").value,bar:barVal(),hka:hkaBuild().id,v:hkaBuild().v,n:hkaBuild().n})));
      if(!template().some(f=>f.name==="assets/log.txt"))warns.push("template lama tanpa log, build ulang dengan build.yml terbaru");
    }
    try{localStorage.setItem("proj:"+src.name,JSON.stringify(Object.fromEntries(FIELDS.map(i=>[i,$(i).value]))))}catch{}
    const src=$("html").files[0];
    const warns=await vet(src);if(src.size>100*MB&&!confirm(warns.join("\n")+"\n\nLanjut build?"))throw Error("dibatalkan");bl("I","app","OS=Android nama="+$("name").value.trim()+" pkg="+$("pkg").value.trim()+" versi="+$("ver").value.trim()+" kode="+$("code").value);bl("I","app","tanda build "+hkaBuild().id+" (nama app di HP tetap asli, tanda hanya di nama file)");bl("I","app","fitur aktif: "+checks().filter(c=>c.checked).map(c=>c.id).join(", "));bl("I","template","Android template "+(template().length?"termuat":"TIDAK termuat"));bl("I","html","sumber "+src.name+" "+mb(src.size));
    step("Membaca file ("+mb(src.size)+")...",5);
    let page=await readInto(src,p=>step("Membaca file... "+Math.round(p*100)+"%",5+p*15));
    if(/\.zip$/i.test(src.name)){
      step("Memeriksa ZIP...",22);
      const items=unzip(page).filter(f=>!f.name.endsWith("/"));
      vetZip(items);logFiles(items);
      const idx=items.filter(f=>/(^|\/)index\.html?$/i.test(f.name)).sort((a,b)=>a.name.length-b.name.length)[0];
      if(!idx)throw Error("ZIP tidak berisi index.html");
      const root=idx.name.slice(0,idx.name.lastIndexOf("/")+1);
      page=await inflateCap(idx,Math.min(idx.size,MAXIN));if(page.length!==idx.size)throw Error("ukuran index.html tidak cocok dengan header ZIP (ZIP dimanipulasi)");
      for(const f of items)if(f!==idx&&f.name.startsWith(root)){
        const n="assets/"+f.name.slice(root.length);
        if(!["assets/index.html","assets/ask.txt","assets/hka.cfg","assets/hka.js"].includes(n))files.push({...f,name:n});
      }
    }
    step("Memindai isi HTML...",30);
    warns.push(...await scan(page));htmlInfo(page);
    const plen=page.length,h1=hex(await sha(page));
    if($("wm").checked)page=cat(page,te.encode(WM));page=cat(page,te.encode(extra()));
    step("Menghitung checksum...",45);
    await put("assets/index.html",page);
    if($("icon").files[0])await put("res/drawable/icon.png",await iconPng($("icon").files[0]));
    if($("icon").files[0]&&files.some(f=>f.name==="res/drawable/icon_fg.png")){
      const ai=await adaptive($("icon").files[0]);await put("res/drawable/icon_fg.png",ai.fg);
      const r2=files.find(f=>f.name==="resources.arsc"),d2=new Uint8Array(await inflate(r2));
      if(setColor(d2,[0xd9,0xc8,0xb7,0xff],ai.bg)){await put("resources.arsc",d2);bl("I","app","ikon adaptif: latar "+ai.bg)}
      else bl("W","warn","template belum mendukung warna latar ikon adaptif, build ulang dengan build.yml terbaru");
    }
    {const a=accent(),r=files.find(f=>f.name==="resources.arsc");
      if(r&&/^#[0-9a-f]{6}$/i.test(a)){
        const d=new Uint8Array(await inflate(r)),K=[0xc3,0xb2,0xa1,0xff];let at=-1,n=0;
        for(let i=0;i+3<d.length;i++)if(d[i]===K[0]&&d[i+1]===K[1]&&d[i+2]===K[2]&&d[i+3]===K[3]){at=i;n++}
        if(n===1){d.set([parseInt(a.slice(5,7),16),parseInt(a.slice(3,5),16),parseInt(a.slice(1,3),16)],at);await put("resources.arsc",d);bl("I","app","warna pegangan teks mengikuti aksen "+a)}
        else bl("W","warn","template belum mendukung warna pegangan teks, build ulang dengan build.yml terbaru")}}
    step("Menyusun dan menandatangani APK (bisa beberapa menit)...",60);
    const apk=await sign(zip(files)),file=fname(".apk");
    files.length=0;page=null;
    step("Verifikasi hash...",88);
    const ab=new Uint8Array(await apk.arrayBuffer()),ent=unzip(ab).find(f=>f.name==="assets/index.html");
    if(!ent||hex(await sha(ent.data.subarray(0,plen)))!==h1)throw Error("verifikasi hash gagal: index.html di APK beda dengan sumber. APK tidak dibagikan");
    const h2=hex(await sha(ab)),big=apk.size>MAXAPK,dl=()=>$("out").append(link(apk,file,"Unduh "+file,"application/vnd.android.package-archive"));
    if(big){
      $("st").textContent="DIBLOKIR: APK "+mb(apk.size)+" melebihi jatah per APK "+mb(MAXAPK)+". APK besar lebih berisiko gagal dipasang dan memenuhi penyimpanan HP.";
      $("out").append(btn("Paksa tetap unduh",()=>{if(confirm("APK "+mb(apk.size)+" melebihi jatah "+mb(MAXAPK)+". Risiko gagal pasang dan penyimpanan HP penuh. Tetap unduh?"))dl()}));
    }else{offer(apk,file);BUILT=true;BCODE=Number($("code").value)||BCODE;uiSync();$("st").textContent="Selesai, "+mb(apk.size)+" dalam "+Math.round((Date.now()-t0)/1000)+" dtk. SHA-256 APK: "+h2.slice(0,16)+"..."}
    if(warns.length)$("st").textContent+=" Peringatan: "+warns.join("; ")+".";
    try{if(!localStorage.getItem("hkaBak"))$("st").textContent+=" Kunci belum dicadangkan. Buka Langkah 4, lalu Ekspor."}catch{}
    warns.forEach(w=>bl("W","warn",w));bl("OK","build","APK "+file+" "+mb(apk.size)+" SHA-256 "+h2.slice(0,16));$("out").append(btn("Lihat log build",()=>openLog(rowsFrom(BL),"Log build")));
    try{const n=await saveProject(big?null:apk,big?null:h2);if(n)$("st").textContent+=" "+n}catch(e){$("st").textContent+=" Proyek tidak tersimpan: "+e.message}
  }catch(err){bl("E","error",err.message);$("out").append(btn("Lihat log build",()=>openLog(rowsFrom(BL),"Log build gagal")));$("st").textContent="Gagal: "+(err.name==="RangeError"?"RAM HP tidak cukup untuk file sebesar ini. Tutup app lain atau perkecil file.":err.message)}
  building=false;$("pg").hidden=true;try{wl?.release();localStorage.removeItem("hkaJob")}catch{}
  $("go").disabled=false;
};
$("bk").onclick=async()=>{try{const a=link(JSON.stringify({...await getKey(),dev}),"kunci-apk.json","","application/json");a.click()}catch(e){$("st").textContent="Gagal membuat cadangan: "+e.message}};
$("rs").onchange=async()=>{try{const s=await $("rs").files[0].text(),o=JSON.parse(s);if(!o.jwk||!o.pub||!o.cert)throw 0;saveKey(s);keyUi();if(/^[0-9a-f]{64}$/.test(o.dev||""))setDev(o.dev,"cadangan");$("st").textContent="Kunci dipulihkan."+(o.dev?" ID perangkat ikut dipulihkan.":"")}catch{$("st").textContent="File kunci tidak valid."}};

// Proyek disimpan di IndexedDB, hanya di browser HP ini
function db(mode,run){
  return new Promise((ok,no)=>{
    const o=indexedDB.open("hka",1);
    o.onupgradeneeded=()=>o.result.createObjectStore("p",{keyPath:"pkg"});
    o.onerror=()=>no(o.error);
    o.onsuccess=()=>{const t=o.result.transaction("p",mode),r=run(t.objectStore("p"));t.oncomplete=()=>{o.result.close();ok(r.result)};t.onabort=()=>no(t.error)};
  });
}
const checks=()=>[...boxes,$("upi"),$("dl"),$("accbar"),$("smn"),$("ofl"),$("qrs"),$("approx"),$("ask"),$("wm"),$("push"),$("lokal"),$("spl"),$("ptr"),$("bye"),$("shr"),$("onl"),$("htp"),$("bg")];
async function saveProject(apk,apkHash){
  const p=Object.fromEntries([...FIELDS,"shape",...EXTRA].map(i=>[i,$(i).value.trim()]));
  Object.assign(p,{html:$("html").files[0],icon:$("icon").files[0],gs:$("gs").files[0],nicon:$("nicon").files[0],on:checks().filter(c=>c.checked).map(c=>c.id),at:Date.now(),tag:hkaBuild().id,blog:BL});
  if(apk)Object.assign(p,{apk,apkHash});
  const used=(await db("readonly",t=>t.getAll())).filter(x=>x.pkg!==p.pkg).reduce((n,x)=>n+recSize(x),0);let note="";
  if(used+recSize(p)>QUOTA){
    delete p.apk;delete p.apkHash;note="APK hasil tidak disimpan (jatah penuh).";
    if(used+recSize(p)>QUOTA)throw Error("jatah "+mb(QUOTA)+" penuh (terpakai "+mb(used)+"). Hapus proyek lama di Langkah 4");
  }
  await db("readwrite",t=>t.put(p));await listProjects();return note;
}
function setFile(id,file){const d=new DataTransfer;if(file)d.items.add(file);$(id).files=d.files}
function openProject(p){
  for(const i of [...FIELDS,"shape"])$(i).value=p[i];
  for(const i of EXTRA)if(p[i])$(i).value=p[i];
  $("code").value=Number(p.code)+1;
  for(const c of checks())c.checked=p.on.includes(c.id);
  setFile("html",p.html);setFile("icon",p.icon);setFile("gs",p.gs);setFile("nicon",p.nicon);$("name").oninput();BUILT=true;BCODE=Number(p.code)||0;techUi();srvCfgUi();iconUi();uiSync();refresh();domOf($("icon").files[0]).then(accUi);accUi();
  $("out").textContent="";liveReset();$("st").textContent="Proyek dimuat. Tekan Update APK, atau ganti file di langkah 1.";show(0);
}
async function dlStored(p,inst){
  try{
    $("pst").textContent="Memverifikasi APK tersimpan...";
    if(hex(await sha(await p.apk.arrayBuffer()))!==p.apkHash)return $("pst").textContent="APK tersimpan rusak (hash beda). Hapus proyek lalu buat ulang.";
    if(inst&&window.HKA?.pasangUpdate)return pasang(p.apk,$("pst"));
    link(p.apk,(p.name.replace(/[^\w-]+/g,"_")||"app")+(p.tag?"_"+p.tag:"")+".apk","","application/vnd.android.package-archive").click();
    $("pst").textContent="Hash cocok. APK diunduh.";
  }catch(e){$("pst").textContent="Gagal: "+e.message}
}
function btn(text,run){const b=document.createElement("button");b.type="button";b.textContent=text;b.onclick=run;return b}
async function listProjects(){
  try{
    const all=(await db("readonly",t=>t.getAll())).sort((a,b)=>b.at-a.at);
    $("pst").textContent=all.length?all.length+" proyek tersimpan.":"Belum ada proyek. Proyek tersimpan setelah APK berhasil dibuat.";
    const u=all.reduce((n,p)=>n+recSize(p),0);$("use").textContent="Terpakai "+mb(u)+" dari "+mb(QUOTA);$("pgu").value=u/QUOTA*100;
    $("list").replaceChildren(...all.map(card));
  }catch{$("pst").textContent="Penyimpanan proyek diblokir browser ini."}
}
// Cadangan: semua proyek (beserta file) dan kunci tanda tangan dalam satu JSON
const FILES=["html","icon","gs","nicon"];
async function toB64(f){const b=new Uint8Array(await f.arrayBuffer());let s="";for(let i=0;i<b.length;i+=32768)s+=String.fromCharCode(...b.subarray(i,i+32768));return btoa(s)}
$("exp").onclick=async()=>{
  $("exp").disabled=true;$("pst").textContent="Menyiapkan cadangan...";
  try{
    const all=await db("readonly",t=>t.getAll()),projects=[],tot=all.reduce((n,p)=>n+recSize(p)-(p.apk?.size||0),0);
    if(tot>120*MB)throw Error("data "+mb(tot)+" terlalu besar untuk satu file cadangan (maks 120 MB). Pakai Unduh cadangan kunci atau hapus proyek lama");
    for(const p of all){const q={...p};delete q.apk;delete q.apkHash;for(const k of FILES)q[k]=p[k]?{n:p[k].name,t:p[k].type,d:await toB64(p[k])}:null;projects.push(q)}
    const json=JSON.stringify({app:"mythos-project",v:1,at:Date.now(),key:await getKey(),dev,projects});
    link(json,"cadangan-mythos-"+new Date().toISOString().slice(0,10)+".json","","application/json").click();
    try{localStorage.setItem("hkaBak",String(Date.now()))}catch{}
    $("pst").textContent="Cadangan diunduh: "+projects.length+" proyek dan kunci.";
  }catch(e){$("pst").textContent="Gagal ekspor: "+e.message}
  $("exp").disabled=false;
};
$("imp").onchange=async()=>{
  const file=$("imp").files[0];if(!file)return;
  try{
    if(file.size>180*MB)throw Error("file cadangan "+mb(file.size)+" terlalu besar (maks 180 MB)");
    let o;try{o=JSON.parse(await file.text())}catch{throw Error("file bukan JSON")}
    if(o.app!=="mythos-project"||!Array.isArray(o.projects))throw Error("bukan file cadangan Mythos");
    if(o.key&&!(o.key.jwk&&o.key.pub&&o.key.cert))throw Error("kunci di cadangan rusak");
    const list=o.projects.map(q=>{const p={...q};for(const k of FILES)p[k]=q[k]?new File([b64(q[k].d)],q[k].n,{type:q[k].t}):undefined;return p});
    if(list.some(p=>!p.pkg||!Array.isArray(p.on)))throw Error("data proyek di cadangan rusak");
    const have=new Set(await db("readonly",t=>t.getAllKeys())),over=list.filter(p=>have.has(p.pkg)).length;
    {const inc=new Set(list.map(p=>p.pkg)),used=(await db("readonly",t=>t.getAll())).filter(x=>!inc.has(x.pkg)).reduce((n,x)=>n+recSize(x),0),add=list.reduce((n,p)=>n+recSize(p),0);if(used+add>QUOTA)throw Error("jatah "+mb(QUOTA)+" terlampaui ("+mb(used+add)+"). Hapus proyek lama dulu")}
    if(!confirm("Impor "+list.length+" proyek"+(over?", "+over+" menimpa proyek dengan package sama":"")+"?"))return;
    if(list.length)await db("readwrite",t=>{let r;for(const p of list)r=t.put(p);return r});
    let msg=list.length+" proyek diimpor.",cur;
    if(o.key){
      try{cur=JSON.parse(localStorage.getItem("apkkey")||window.keyMem||"null")}catch{}
      if(!cur||cur.pub.join()===o.key.pub.join()){saveKey(JSON.stringify(o.key));msg+=" Kunci dipulihkan."}
      else if(confirm("Kunci di cadangan beda dengan kunci di browser ini. Ganti dengan kunci cadangan? APK baru akan ditandatangani kunci cadangan."))
        {saveKey(JSON.stringify(o.key));msg+=" Kunci diganti dengan kunci cadangan."}
      else msg+=" Kunci browser ini tidak diganti."
    }
    if(/^[0-9a-f]{64}$/.test(o.dev||"")&&o.dev!==dev&&confirm("ID perangkat di cadangan beda dengan ID sekarang. Pakai ID dari cadangan?")){setDev(o.dev,"cadangan");msg+=" ID perangkat dipulihkan."}
    await listProjects();$("pst").textContent=msg;
  }catch(e){$("pst").textContent="Gagal impor: "+e.message}
  $("imp").value="";
};
let dev;
const SRC={android:"Sumber: Android ID. Tetap sama walau app dihapus lalu dipasang lagi (selama kunci tanda tangan app sama).",kunci:"Sumber: kunci tanda tangan. Simpan cadangan kunci agar ID tetap sama.",cadangan:"Sumber: file cadangan.",lokal:"Sumber: tersimpan di browser/app ini. Simpan cadangan agar ID tetap sama.",acak:"Sumber: acak. Simpan cadangan agar ID tetap sama."};
function setDev(v,s){dev=v;try{localStorage.setItem("hkaDev",v)}catch{}$("dev").textContent=v;$("devn").textContent=SRC[s]}
(async()=>{
  let v;try{v=localStorage.getItem("hkaDev")}catch{}
  if(/^[0-9a-f]{64}$/.test(v||""))return setDev(v,"lokal");
  try{const a=window.HKA?.deviceId?.();if(/^[0-9a-f]{64}$/.test(a||""))return setDev(a,"android")}catch{}
  try{const k=await getKey();return setDev(hex(await sha(new Uint8Array(k.pub))),"kunci")}catch{}
  setDev(hex(crypto.getRandomValues(new Uint8Array(32))),"acak");
})();
$("clr").onclick=async()=>{
  if(!confirm("Hapus SEMUA proyek dan APK tersimpan di HP ini? Kunci tanda tangan dan ID perangkat tidak ikut terhapus. Penyimpanan jadi 0 MB. Ekspor cadangan dulu kalau masih perlu."))return;
  try{await db("readwrite",t=>t.clear());await listProjects();$("pst").textContent="Penyimpanan dikosongkan: 0 MB."}catch(e){$("pst").textContent="Gagal: "+e.message}
};
$("copy").onclick=async()=>{try{await navigator.clipboard.writeText(dev);$("pst").textContent="ID disalin."}catch{$("pst").textContent="Tidak bisa menyalin. Tekan lama ID untuk menyalin."}};
navigator.storage?.persist?.();
try{$("os").value=["ios","desktop"].includes(localStorage.getItem("hkaOS"))?localStorage.getItem("hkaOS"):"android"}catch{}
uiSync();support();
listProjects();
try{const j=JSON.parse(localStorage.getItem("hkaJob")||"null");if(j){$("st").textContent="Build "+j.n+" terputus (app ditutup atau RAM habis). Pilih file lagi lalu tekan Buat APK. Untuk build besar: aktifkan Tetap jalan di latar belakang dan jangan kunci layar.";localStorage.removeItem("hkaJob")}}catch{}
if(!window.isSecureContext){$("https").hidden=false;$("https").textContent="Halaman ini tidak dibuka lewat HTTPS. Browser memblokir pembuatan APK dan data terkirim tanpa enkripsi. Buka lewat alamat https://."}

function card(p){
  const li=document.createElement("li"),m=document.createElement("div"),n=document.createElement("strong"),k=document.createElement("small");
  let pic=document.createElement(p.icon?"img":"div");pic.className="pic";
  if(p.icon){pic.src=URL.createObjectURL(p.icon);pic.alt="Ikon "+p.name;pic.onload=()=>URL.revokeObjectURL(pic.src)}else pic.textContent=p.name.slice(0,2).toUpperCase();
  m.className="meta";n.textContent=p.name;k.textContent=p.pkg;m.append(n,k);
  for(const t of [p.os==="ios"?"iOS":"Android","v"+p.ver,mb(recSize(p))]){const c=document.createElement("span");c.textContent=t;m.append(c)}
  const d=document.createElement("small");d.textContent="Dibuat "+new Date(p.at).toLocaleDateString("id-ID");m.append(d);
  const menu=document.createElement("details"),sm=document.createElement("summary");menu.className="menu";sm.textContent="⋮";sm.setAttribute("aria-label","Menu "+p.name);
  const item=(t,i,f)=>{const b=btn(t,f);b.className="ic i-"+i;return b},put=async r=>{await db("readwrite",x=>x.put(r));listProjects()};
  menu.append(sm,item("Buka","code",()=>openProject(p)),...(p.apk&&window.HKA?.pasangUpdate?[item("Pasang APK","code",()=>dlStored(p,true))]:[]),...(p.apk?[item("Unduh APK","code",()=>dlStored(p))]:[]),...(p.blog?.length?[item("Log","code",()=>openLog(rowsFrom(p.blog),"Log "+p.name+(p.tag?" "+p.tag:"")))]:[]),
    item("Ganti nama","pen",()=>{const v=prompt("Nama baru",p.name)?.trim();if(v)put({...p,name:v.slice(0,50)})}),
    item("Duplikat","code",()=>{let id=p.pkg+".salinan"+Date.now()%100000;const r={...p,pkg:id,name:p.name+" salinan",at:Date.now()};delete r.apk;delete r.apkHash;put(r)}),
    item("Hapus","del_",async()=>{if(confirm("Hapus proyek "+p.name+"?")){await db("readwrite",x=>x.delete(p.pkg));listProjects()}}));
  li.append(pic,m,menu);return li;
}
const LOGJS="(function(){var H=window.HKA;if(!H)return;var L=function(l,s,m){try{H.log&&H.log(l,s,String(m).slice(0,1500))}catch(e){}};"
+"var q=function(u){try{var a=new URL(u,location.href);return a.origin+a.pathname}catch(e){return String(u).split('?')[0]}};"
+"var nat=false;try{nat=!!(H.konsol&&H.konsol())}catch(e){}"
+"if(!nat)['log','info','warn','error','debug'].forEach(function(k){var o=console[k];console[k]=function(){try{L(k==='error'?'E':k==='warn'?'W':'I','console',Array.prototype.map.call(arguments,function(a){try{return typeof a==='string'?a:JSON.stringify(a)}catch(e){return String(a)}}).join(' '))}catch(e){}return o.apply(console,arguments)}});"
+"if(!nat)addEventListener('error',function(e){var t=e.target;if(t&&t!==window){if(t.src||t.href)L('W','resource',(t.tagName||'')+' gagal '+q(t.src||t.href))}else L('E','error',e.message+' ('+String(e.filename||'').split('/').pop()+':'+e.lineno+')')},true);"
+"addEventListener('unhandledrejection',function(e){L('E','promise',e.reason&&e.reason.stack||e.reason)});"
+"addEventListener('online',function(){L('I','net','online')});addEventListener('offline',function(){L('W','net','offline')});"
+"var F=window.fetch;if(F)window.fetch=function(u,o){var t=Date.now(),m=(o&&o.method)||(u&&u.method)||'GET',a=q(u&&u.url||u);return F.apply(this,arguments).then(function(r){L(r.ok?'I':'W','server',m+' '+a+' -> '+r.status+' '+(Date.now()-t)+'ms');return r},function(e){L('E','server',m+' '+a+' gagal: '+e+' '+(Date.now()-t)+'ms');throw e})};"
+"var X=XMLHttpRequest.prototype,xo=X.open,xs=X.send;X.open=function(m,u){this._h=[m,q(u)];return xo.apply(this,arguments)};X.send=function(){var x=this,t=Date.now();x.addEventListener('loadend',function(){var h=x._h||['',''];L(x.status>=200&&x.status<400?'I':'W','server',h[0]+' '+h[1]+' -> '+x.status+' '+(Date.now()-t)+'ms')});return xs.apply(this,arguments)};"
+"L('I','page','muat '+q(location.href)+' build='+((window.HKA_BUILD||{}).id||''));})();";
// Tanda build HKA: selalu ada (watermark mati pun), format HKA1-versi-kode-ACAK8-CEK4. CEK = FNV-1a("pkg|ACAK|versi|kode") 16 bit atas, jadi bisa diperiksa dan dicari dengan regex HKA1-[\w.+]+-\d+-[A-Z2-7]{8}-[0-9a-f]{4}
let HKAB=null;
let BL=[];
const bl=(l,c,m)=>{const r={t:Date.now(),l,c,m:String(m).slice(0,1000)};BL.push(r);liveAdd(r)};
function liveAdd(r){const b=$("blive");b.querySelector(".lempty")?.remove();const d=document.createElement("div"),k=document.createElement("b"),t=document.createElement("span"),c=document.createElement("span"),m=document.createElement("span");d.className="ll L"+r.l;k.textContent=r.l;t.className="lt";t.textContent=new Date(r.t).toLocaleTimeString("id-ID");c.className="lc";c.textContent=r.c;m.className="lm";m.textContent=r.m;d.append(k,t,c,m);b.append(d);b.scrollTop=b.scrollHeight}
function liveReset(){const e=document.createElement("div");e.className="lempty";e.textContent="Belum ada log.";$("blive").replaceChildren(e)}
const fname=ext=>($("name").value.trim().replace(/[^\w-]+/g,"_")||"app")+"_"+hkaBuild().id+ext;
const rowsFrom=a=>(a||[]).map(r=>({ts:new Date(r.t).toLocaleTimeString("id-ID"),l:r.l,c:r.c,m:r.m}));
function htmlInfo(b){const t=new TextDecoder().decode(b.subarray(0,Math.min(b.length,2*MB))),n=re=>(t.match(re)||[]).length,h=new Set((t.match(/https?:\/\/[^\/"'\s)<>]+/gi)||[]).map(x=>x.replace(/^https?:\/\//i,"")));
  bl("I","html","index.html "+mb(b.length)+": script "+n(/<script/gi)+", css "+n(/<link[^>]+stylesheet/gi)+", gambar "+n(/<img/gi)+", iframe "+n(/<iframe/gi)+", fetch/XHR "+n(/fetch\(|XMLHttpRequest/g)+", host luar "+h.size+(h.size?" ("+[...h].slice(0,4).join(", ")+")":""))}
function logFiles(items){bl("I","file",items.length+" file, "+mb(items.reduce((n,f)=>n+f.size,0)));
  for(const f of items.filter(x=>/(^|\/)server\.js$/i.test(x.name)))bl("W","server",f.name+" ("+Math.ceil(f.size/1024)+" KB) ikut dibundel sebagai file. Node tidak jalan di dalam app, baru terpakai kalau HTML memuatnya lewat <script src>");
  for(const f of [...items].sort((a,b)=>b.size-a.size).slice(0,5))bl("I","file",f.name+" "+Math.ceil(f.size/1024)+" KB")}
const LV={rows:[]};
const rowsText=()=>LV.rows.map(r=>r.ts+" "+r.l+"/"+r.c+": "+r.m).join("\n");
function drawLog(){const f=$("lvf").value,box=$("lvbox"),cnt={E:0,W:0,I:0,OK:0};box.replaceChildren();
  for(const r of LV.rows){cnt[r.l]=(cnt[r.l]||0)+1;if(f&&r.l!==f)continue;
    const d=document.createElement("div"),b=document.createElement("b"),t=document.createElement("span"),c=document.createElement("span"),m=document.createElement("span");
    d.className="ll L"+r.l;b.textContent=r.l;t.className="lt";t.textContent=r.ts;c.className="lc";c.textContent=r.c;m.className="lm";m.textContent=r.m;d.append(b,t,c,m);box.append(d)}
  if(!box.children.length){const e=document.createElement("div");e.className="lempty";e.textContent=LV.rows.length?"Tidak ada baris untuk filter ini.":"Log kosong.";box.append(e)}
  $("lvn").textContent="Error "+cnt.E+", Warning "+cnt.W+", Info "+cnt.I+", OK "+cnt.OK+" (total "+LV.rows.length+")"}
function openLog(rows,title){LV.rows=rows;$("lvt").textContent=title;$("lvf").value="";drawLog();$("logdlg").showModal()}
function parseLog(t){const rows=[],re=/^(\d{4}-\d\d-\d\d[T ][\d:.]+Z?)\s+([EWI])\/(\S+?): (.*)$/;
  for(const x of t.split(/\r?\n/)){if(!x)continue;const m=re.exec(x);if(m)rows.push({ts:m[1].slice(5,23).replace("T"," "),l:m[2],c:m[3],m:m[4]});else if(rows.length)rows[rows.length-1].m+="\n"+x;else rows.push({ts:"",l:"I",c:"teks",m:x})}
  return rows}
$("lvf").onchange=drawLog;$("lvx").onclick=()=>$("logdlg").close();
$("lvcp").onclick=async()=>{try{await navigator.clipboard.writeText(rowsText());$("lvn").textContent="Log disalin."}catch{$("lvn").textContent="Browser menolak menyalin. Pakai Unduh."}};
$("lvdl").onclick=()=>link(new Blob([rowsText()],{type:"text/plain"}),"hka-log.txt","","text/plain").click();
$("lvim").onchange=async()=>{const f=$("lvim").files[0];if(!f)return;if(f.size>5*MB){$("lvn").textContent="Log terlalu besar (maks 5 MB).";return}
  LV.rows=parseLog(await f.text());$("lvt").textContent="Log dari app: "+f.name;$("lvf").value="";drawLog();$("lvim").value=""};
function hkaBuild(){
  if(HKAB)return HKAB;
  const v=($("ver").value.trim()||"1.0.0").replace(/[^\w.+]/g,""),c=Number($("code").value)||1,pkg=$("pkg").value.trim(),A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let n=0n,r="";for(const b of crypto.getRandomValues(new Uint8Array(5)))n=n<<8n|BigInt(b);
  for(let i=7;i>=0;i--)r+=A[Number(n>>BigInt(i*5)&31n)];
  let h=0x811c9dc5;for(const ch of pkg+"|"+r+"|"+v+"|"+c){h^=ch.charCodeAt(0);h=Math.imul(h,16777619)>>>0}
  return HKAB={id:"HKA1-"+v+"-"+c+"-"+r+"-"+(h>>>16).toString(16).padStart(4,"0"),v,c,n:$("name").value.trim()}
}
/* ===== Ikon adaptif, App Links, keystore sendiri ===== */
function iconUi(){$("icc").hidden=$("icm").value!=="custom"}
$("icm").onchange=iconUi;iconUi();
function edgeColor(img){
  const c=document.createElement("canvas");c.width=c.height=48;const g=c.getContext("2d",{willReadFrequently:true});g.drawImage(img,0,0,48,48);
  const d=g.getImageData(0,0,48,48).data;let r=0,gg=0,b=0,n=0;
  for(let i=0;i<48;i++)for(let j=0;j<48;j++){if(i>1&&i<46&&j>1&&j<46)continue;const k=(i*48+j)*4;if(d[k+3]<200)continue;r+=d[k];gg+=d[k+1];b+=d[k+2];n++}
  return n<20?"#ffffff":"#"+[r,gg,b].map(v=>Math.round(v/n).toString(16).padStart(2,"0")).join("");
}
// Satu gambar jadi lapisan depan 432 px (area aman 66%) dan warna latar
async function adaptive(file){
  const img=await createImageBitmap(file),c=document.createElement("canvas");c.width=c.height=432;
  const g=c.getContext("2d"),k=288/Math.max(img.width,img.height),w=img.width*k,h=img.height*k,m=$("icm").value;
  g.drawImage(img,(432-w)/2,(432-h)/2,w,h);
  return{fg:new Uint8Array(await(await new Promise(r=>c.toBlob(r,"image/png"))).arrayBuffer()),bg:m==="white"?"#ffffff":m==="custom"?$("icc").value:edgeColor(img)};
}
function setColor(d,mk,hexv){
  let at=-1,n=0;for(let i=0;i+3<d.length;i++)if(d[i]===mk[0]&&d[i+1]===mk[1]&&d[i+2]===mk[2]&&d[i+3]===mk[3]){at=i;n++}
  if(n!==1)return false;d.set([parseInt(hexv.slice(5,7),16),parseInt(hexv.slice(3,5),16),parseInt(hexv.slice(1,3),16)],at);return true;
}
function dlHost(){
  if(!$("dl").checked)return"";
  const h=$("dld").value.trim().toLowerCase().replace(/^https?:\/\//,"").replace(/[\/?#].*$/,"");
  if(!/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(h)||h==="hka.link.invalid")throw Error("Domain App Links salah. Contoh: contoh.com (tanpa https:// dan tanpa path)");
  return h;
}
async function fpOf(c){return hex(await sha(c)).toUpperCase().match(/../g).join(":")}
function derKids(b,p=0,end=b.length){
  const r=[];while(p<end){const t=b[p];let l=b[p+1],h=2;if(l&128){const n=l&127;l=0;for(let i=0;i<n;i++)l=l*256+b[p+2+i];h=2+n}r.push({t,s:p,b:p+h,e:p+h+l});p+=h+l}return r;
}
function certSpki(c){
  const top=derKids(c)[0],tbs=derKids(c,top.b,top.e)[0],k=derKids(c,tbs.b,tbs.e),s=k[k[0].t===0xa0?6:5];
  if(!s)throw Error("Sertifikat tidak terbaca");return c.subarray(s.s,s.e);
}
const pemBody=(t,l)=>{const m=String(t).match(new RegExp("-----BEGIN "+l+"-----([\\s\\S]*?)-----END "+l+"-----"));return m?b64(m[1].replace(/\s+/g,"")):null};
// Kunci RSA PEM (PKCS#8 atau PKCS#1) + sertifikat PEM jadi objek kunci builder. Tidak menyimpan apa pun.
async function ownKey(keyPem,certPem){
  let pk=pemBody(keyPem,"PRIVATE KEY");
  if(!pk){const r=pemBody(keyPem,"RSA PRIVATE KEY");if(r)pk=der(0x30,der(2,Uint8Array.of(0)),der(0x30,der(6,Uint8Array.of(42,134,72,134,247,13,1,1,1)),der(5)),der(4,r))}
  if(!pk)throw Error("Kunci privat harus PEM BEGIN PRIVATE KEY, tanpa sandi. Pakai perintah openssl di atas");
  const cert=pemBody(certPem,"CERTIFICATE");if(!cert)throw Error("Sertifikat harus PEM BEGIN CERTIFICATE");
  let key;try{key=await crypto.subtle.importKey("pkcs8",pk,ALG,true,["sign"])}catch{throw Error("Kunci privat bukan RSA atau tidak terbaca. Hanya RSA yang didukung")}
  const jwk=await crypto.subtle.exportKey("jwk",key);
  const pubKey=await crypto.subtle.importKey("jwk",{kty:jwk.kty,n:jwk.n,e:jwk.e,alg:"RS256",ext:true},ALG,true,["verify"]);
  const pub=new Uint8Array(await crypto.subtle.exportKey("spki",pubKey));
  if(hex(certSpki(cert))!==hex(pub))throw Error("Sertifikat tidak cocok dengan kunci privat");
  return{jwk,pub:Array.from(pub),cert:Array.from(cert)};
}
async function keyUi(){
  let s="";try{s=localStorage.getItem("apkkey")||window.keyMem||""}catch{s=window.keyMem||""}
  try{$("kfp").textContent=s?await fpOf(new Uint8Array(JSON.parse(s).cert)):"Belum ada kunci. Dibuat otomatis saat build pertama."}catch{$("kfp").textContent="Kunci tidak terbaca"}
}
$("kgo").onclick=async()=>{
  try{
    const fs=[...$("kown").files];if(!fs.length)throw Error("Pilih file kunci.pem dan sertifikat.pem");
    const tx=await Promise.all(fs.map(f=>f.text()));
    const o=await ownKey(tx.find(t=>/-----BEGIN (RSA )?PRIVATE KEY-----/.test(t))||"",tx.find(t=>/-----BEGIN CERTIFICATE-----/.test(t))||"");
    if(!confirm("Ganti kunci tanda tangan?\n\nApp yang sudah terpasang dengan kunci lama tidak bisa di-update dengan APK baru, harus dihapus dulu. Unduh cadangan kunci lama sebelum lanjut."))return;
    saveKey(JSON.stringify(o));await keyUi();$("kst").textContent="Kunci sendiri dipakai. Sidik jari: "+await fpOf(new Uint8Array(o.cert));
  }catch(e){$("kst").textContent="Gagal: "+e.message}
};
$("dlgo").onclick=async()=>{
  try{
    const h=dlHost(),o=await getKey(),pkg=$("pkg").value.trim();
    $("dlj").value=JSON.stringify([{relation:["delegate_permission/common.handle_all_urls"],target:{namespace:"android_app",package_name:pkg,sha256_cert_fingerprints:[await fpOf(new Uint8Array(o.cert))]}}],null,2);
    $("dlj").hidden=false;$("dlst").textContent="Simpan sebagai https://"+(h||"domain-kamu")+"/.well-known/assetlinks.json, tanpa redirect, Content-Type application/json. Ganti kunci tanda tangan berarti buat ulang file ini.";
  }catch(e){$("dlst").textContent="Gagal: "+e.message}
};

/* ===== Fitur tambahan (Android + iOS): dijalankan di dalam app ===== */
function HKA_FEAT(c){
  var d=document,w=window,H=w.HKA,F=w.fetch?w.fetch.bind(w):null;
  function el(t,css,txt){var e=d.createElement(t);if(css)e.style.cssText=css;if(txt!=null)e.textContent=txt;return e}
  function open(u){if(!/^(https?|mailto|tel):/i.test(u))return;try{if(H&&H.buka)H.buka(u);else w.open(u,"_blank")}catch(e){location.href=u}}
  function ink(h){var n=parseInt(h.slice(1),16);return ((n>>16)*299+(n>>8&255)*587+(n&255)*114)/1000>150?"#111":"#fff"}
  var acc=c.acc||"#3b5bdb",st=null,mt=null;
  function setAcc(h){
    acc=h;
    if(!st){st=el("style");(d.head||d.documentElement).appendChild(st)}
    st.textContent=":root{accent-color:"+h+"}::selection{background:"+h+"66}";
    if(!d.querySelector("meta[name=theme-color]")){if(!mt){mt=el("meta");mt.name="theme-color";(d.head||d.documentElement).appendChild(mt)}mt.content=h}
  }
  function toHex(col){
    try{var x=el("canvas").getContext("2d");x.fillStyle="#010203";x.fillStyle=col;x.fillRect(0,0,1,1);var p=x.getImageData(0,0,1,1).data;
      if(p[3]<200)return "";return "#"+[p[0],p[1],p[2]].map(function(v){return ("0"+v.toString(16)).slice(-2)}).join("")}catch(e){return ""}
  }
  function lively(h){var n=parseInt(h.slice(1),16),r=n>>16,g=n>>8&255,b=n&255,mx=Math.max(r,g,b),mn=Math.min(r,g,b);return mx>40&&(mx-mn)/mx>.25}
  function pageColor(){
    var m=d.querySelector("meta[name=theme-color]"),h;
    if(m&&(h=toHex(m.content))&&lively(h))return h;
    var cs=getComputedStyle(d.documentElement),vs=["--accent","--primary","--brand","--color-primary","--main","--theme","--aksen"];
    for(var i=0;i<vs.length;i++){var v=cs.getPropertyValue(vs[i]).trim();if(v&&(h=toHex(v))&&lively(h))return h}
    var bs=d.querySelectorAll("button,[role=button],a.btn,.btn,input[type=submit]");
    for(var j=0;j<bs.length&&j<12;j++){h=toHex(getComputedStyle(bs[j]).backgroundColor);if(h&&lively(h))return h}
    return "";
  }
  if(c.acc)setAcc(c.acc);
  if(c.accPage){
    var scan=function(){var h=pageColor();if(h&&h!==acc)setAcc(h)};
    if(d.readyState==="complete")setTimeout(scan,300);else w.addEventListener("load",function(){setTimeout(scan,300)});
    setTimeout(scan,2500);
  }
  if(c.sel&&c.sel.length&&!(w.HKA&&w.HKA.selNative&&w.HKA.selNative())){
    var bar=null,tm=0;
    var txt=function(){var s=w.getSelection&&w.getSelection();return s?String(s).trim():""};
    var hide=function(){if(bar){bar.remove();bar=null}};
    var run=function(a,s){
      if(a==="salin"){
        var fb=function(){var x=el("textarea","position:fixed;opacity:0");x.value=s;d.body.appendChild(x);x.select();try{d.execCommand("copy")}catch(e){}x.remove()};
        if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(s).catch(fb);else fb();
      }else if(a==="bagikan"){if(navigator.share)navigator.share({text:s}).catch(function(){})}
      else if(a==="cari"){open("https://www.google.com/search?q="+encodeURIComponent(s))}
      else if(a.slice(0,4)==="url:"){open(a.slice(4).replace("{teks}",encodeURIComponent(s)))}
      else{var n=a.replace(/^event:/,"");try{d.dispatchEvent(new CustomEvent("hka:teks",{detail:{aksi:n,teks:s}}))}catch(e){}if(typeof w.onHKATeks==="function")w.onHKATeks(n,s)}
    };
    var show=function(){
      var s=txt();if(!s)return hide();
      var r=w.getSelection().getRangeAt(0).getBoundingClientRect();
      hide();
      bar=el("div","position:fixed;z-index:2147483646;display:flex;gap:4px;padding:4px;border-radius:12px;background:"+acc+";box-shadow:0 2px 10px #0006;max-width:calc(100vw - 16px);flex-wrap:wrap");
      bar.setAttribute("role","toolbar");bar.setAttribute("aria-label","Aksi teks terpilih");
      c.sel.forEach(function(it){
        var b=el("button","min-height:44px;padding:0 12px;border:0;border-radius:8px;background:transparent;color:"+ink(acc)+";font:600 15px system-ui,sans-serif;cursor:pointer",it.l);
        b.type="button";b.addEventListener("pointerdown",function(e){e.preventDefault()});
        b.addEventListener("click",function(){var t=txt()||s;hide();run(it.a,t)});bar.appendChild(b);
      });
      d.body.appendChild(bar);
      var bw=bar.offsetWidth,bh=bar.offsetHeight,top=r.bottom+12;
      if(top+bh>w.innerHeight-8)top=Math.max(8,r.top-bh-12);
      bar.style.top=top+"px";bar.style.left=Math.max(8,Math.min(r.left,w.innerWidth-bw-8))+"px";
    };
    d.addEventListener("selectionchange",function(){clearTimeout(tm);tm=setTimeout(show,300)});
    d.addEventListener("scroll",hide,true);
  }
  if(c.ofl){
    var ob=el("div","position:fixed;left:0;right:0;top:env(safe-area-inset-top,0px);z-index:2147483645;padding:6px 12px;background:#444;color:#fff;font:600 13px system-ui,sans-serif;text-align:center","Offline. Memakai data tersimpan jika ada.");
    ob.setAttribute("role","status");
    var sync=function(){if(navigator.onLine)ob.remove();else if(!ob.parentNode&&d.body)d.body.appendChild(ob)};
    w.addEventListener("online",sync);w.addEventListener("offline",sync);sync();
    if(F&&w.caches&&w.Request){
      w.fetch=function(i,o){
        var q;try{q=new Request(i,o)}catch(e){return F(i,o)}
        if(q.method!=="GET"||!/^https?:/.test(q.url))return F(q);
        return F(q.clone()).then(function(r){
          if(r.ok){var cp=r.clone();caches.open("hka-v1").then(function(ch){return ch.put(q,cp)}).catch(function(){})}
          return r;
        },function(e){
          return caches.open("hka-v1").then(function(ch){return ch.match(q)}).then(function(m){if(m)return m;throw e});
        });
      };
    }
  }
  if(c.upd&&c.upd.url&&F){
    setTimeout(function(){
      var u=c.upd.url+(c.upd.url.indexOf("?")<0?"?":"&")+"t="+Date.now();
      F(u,{cache:"no-store"}).then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(j){
        var n=Number(j.code||j.versionCode);if(!(n>c.upd.c))return;
        try{if(localStorage.getItem("hkaUpdNo")===String(n))return}catch(e){}
        var link=String(j.url||c.upd.dl||"");
        var b=el("div","position:fixed;left:8px;right:8px;top:max(8px,env(safe-area-inset-top,0px));z-index:2147483647;display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:10px 12px;border-radius:12px;background:"+acc+";color:"+ink(acc)+";font:600 14px system-ui,sans-serif;box-shadow:0 2px 12px #0006");
        b.setAttribute("role","alert");
        var t=el("span","flex:1 1 12rem;overflow-wrap:anywhere","Update tersedia: v"+String(j.versi||j.version||n)+(j.catatan?". "+String(j.catatan).slice(0,140):""));
        var bt=function(x,f){var e=el("button","min-height:44px;padding:0 14px;border:0;border-radius:8px;background:#fff;color:#111;font:600 14px system-ui,sans-serif;cursor:pointer",x);e.type="button";e.onclick=f;return e};
        b.appendChild(t);
        if(/^https?:/i.test(link)){
          if(c.upd.inapp&&H&&H.pasangUpdate){
            var ub=bt("Unduh dan pasang",function(){
              ub.disabled=true;t.textContent="Mengunduh...";
              if(!H.pasangUpdate(link)){ub.disabled=false;t.textContent="Tidak bisa mengunduh dalam app, dibuka lewat browser.";open(link)}
            });
            w.addEventListener("appunduh",function(e){var x=e.detail||{};
              if(x.s==="unduh")t.textContent="Mengunduh... "+x.p+"%";
              else if(x.s==="siap")t.textContent="Unduhan selesai. Ikuti layar pemasangan.";
              else if(x.s==="gagal"){t.textContent="Gagal: "+x.pesan;ub.disabled=false}
            });
            b.appendChild(ub);
          }else b.appendChild(bt("Unduh",function(){open(link)}));
        }
        b.appendChild(bt("Nanti",function(){try{localStorage.setItem("hkaUpdNo",String(n))}catch(e){}b.remove()}));
        d.body.appendChild(b);
      }).catch(function(){});
    },3000);
  }
  if(c.qr){
    w.HKA_QR={scan:function(){return new Promise(function(res,rej){
      if(!w.BarcodeDetector)return rej(new Error("Pemindai QR belum didukung di perangkat ini"));
      if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)return rej(new Error("Kamera tidak tersedia. Aktifkan izin kamera."));
      var det=new BarcodeDetector({formats:["qr_code"]}),ov=el("div","position:fixed;inset:0;z-index:2147483647;background:#000"),
        v=el("video","width:100%;height:100%;object-fit:cover"),x=el("button","position:absolute;top:max(12px,env(safe-area-inset-top,0px));right:12px;min-height:44px;padding:0 16px;border:0;border-radius:8px;background:#fff;color:#111;font:600 16px system-ui,sans-serif","Tutup"),
        stream=null,iv=0,done=false;
      var end=function(f,val){if(done)return;done=true;clearInterval(iv);if(stream)stream.getTracks().forEach(function(t){t.stop()});ov.remove();f(val)};
      v.setAttribute("playsinline","");v.muted=true;x.type="button";x.onclick=function(){end(rej,new Error("Dibatalkan"))};
      ov.appendChild(v);ov.appendChild(x);d.body.appendChild(ov);
      navigator.mediaDevices.getUserMedia({video:{facingMode:"environment"}}).then(function(s){
        if(done){s.getTracks().forEach(function(t){t.stop()});return}
        stream=s;v.srcObject=s;return v.play();
      }).then(function(){
        iv=setInterval(function(){det.detect(v).then(function(r){if(r.length)end(res,r[0].rawValue)}).catch(function(){})},250);
      }).catch(function(e){end(rej,e)});
    })}};
  }
}

/* ===== Template, menu teks, warna aksen, cek update ===== */
const TPLS={
kosong:{n:"Kosong (mulai dari nol)",h:`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Aplikasiku</title>
<style>:root{color-scheme:light dark}body{margin:0;padding:max(1rem,env(safe-area-inset-top)) 1rem 1rem;font:16px/1.5 system-ui,sans-serif}button{min-height:48px;padding:0 1rem}</style></head>
<body><h1>Halo</h1><p>Ganti isi file ini dengan aplikasimu.</p><button type="button" id="b">Tes tombol</button><p id="o" role="status"></p>
<script>document.getElementById("b").onclick=()=>{document.getElementById("o").textContent="Tombol bekerja"}<\/script></body></html>`},
chatbot:{n:"Chatbot AI (dengan menu teks)",sel:"Tanya AI | event:tanya\nRingkas | event:ringkas\nTerjemahkan | event:terjemah\nSalin | salin",h:`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Chatbot</title>
<style>:root{color-scheme:light dark;--ln:#8886}*{box-sizing:border-box}html,body{height:100%;margin:0}body{display:flex;flex-direction:column;font:16px/1.5 system-ui,sans-serif;padding-top:env(safe-area-inset-top)}
#log{flex:1;overflow:auto;padding:1rem;display:flex;flex-direction:column;gap:.6rem}.m{max-width:85%;padding:.6rem .8rem;border:1px solid var(--ln);border-radius:14px;overflow-wrap:anywhere;white-space:pre-wrap}.saya{align-self:flex-end}
form{display:flex;gap:.5rem;padding:.6rem .6rem max(.6rem,env(safe-area-inset-bottom));border-top:1px solid var(--ln)}input{flex:1;min-height:48px;padding:0 .8rem;font:inherit;border:1px solid var(--ln);border-radius:12px;background:transparent;color:inherit}button{min-height:48px;padding:0 1.1rem;font:inherit;font-weight:600;border-radius:12px}.sr{position:absolute;left:-9999px}</style></head>
<body><main id="log" role="log" aria-live="polite"></main>
<form id="f"><label for="q" class="sr">Pesan</label><input id="q" autocomplete="off" placeholder="Tulis pesan"><button>Kirim</button></form>
<script>
const log=document.getElementById("log"),q=document.getElementById("q");
function add(w,t){const d=document.createElement("div");d.className="m "+w;d.textContent=t;log.append(d);log.scrollTop=log.scrollHeight;return d}
// GANTI fungsi ini dengan panggilan ke API chatbotmu.
async function jawab(t){return "Kamu menulis: "+t}
document.getElementById("f").onsubmit=async e=>{e.preventDefault();const t=q.value.trim();if(!t)return;q.value="";add("saya",t);const b=add("bot","...");b.textContent=await jawab(t).catch(x=>"Gagal: "+x.message)};
// Menu teks terpilih: aksi dari builder tiba di sini.
document.addEventListener("hka:teks",e=>{const p={tanya:"Jelaskan: ",ringkas:"Ringkas: ",terjemah:"Terjemahkan ke Inggris: "}[e.detail.aksi]||"";q.value=p+e.detail.teks;q.focus()});
add("bot","Halo. Pilih teks mana saja untuk melihat menu aksi.");
<\/script></body></html>`},
onboarding:{n:"Onboarding 3 layar",h:`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Selamat datang</title>
<style>:root{color-scheme:light dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;flex-direction:column;padding:max(1.5rem,env(safe-area-inset-top)) 1.5rem max(1.5rem,env(safe-area-inset-bottom));font:16px/1.5 system-ui,sans-serif}
main{flex:1;display:flex;flex-direction:column;justify-content:center}h1{font-size:1.8rem;margin:0 0 .6rem}.dots{display:flex;gap:.4rem;margin:1rem 0}.dots i{width:.6rem;height:.6rem;border-radius:50%;background:currentColor;opacity:.25}.dots i.on{opacity:1}
nav{display:flex;gap:.6rem}button{flex:1;min-height:48px;font:inherit;font-weight:600;border-radius:12px}</style></head>
<body><main><h1 id="t"></h1><p id="d"></p><div class="dots" id="dots" aria-hidden="true"><i></i><i></i><i></i></div></main>
<nav><button type="button" id="k">Kembali</button><button type="button" id="n">Lanjut</button></nav>
<script>
const S=[["Selamat datang","Ganti teks layar pertama ini."],["Fitur utama","Jelaskan satu manfaat yang paling penting."],["Siap dipakai","Tekan Mulai untuk masuk ke aplikasi."]];
let i=0;const $=x=>document.getElementById(x);
function r(){$("t").textContent=S[i][0];$("d").textContent=S[i][1];[...$("dots").children].forEach((e,j)=>e.className=j===i?"on":"");$("k").disabled=i===0;$("n").textContent=i===2?"Mulai":"Lanjut"}
$("k").onclick=()=>{i--;r()};$("n").onclick=()=>{if(i<2){i++;r()}else{try{localStorage.setItem("onb","1")}catch{}document.body.innerHTML="<main><h1>Layar utama</h1><p>Taruh aplikasimu di sini.</p></main>"}};
try{if(localStorage.getItem("onb")){$("n").click();$("n").click();$("n").click()}}catch{}
r();
<\/script></body></html>`},
offline:{n:"Halaman offline dan error",ofl:1,h:`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Status koneksi</title>
<style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;font:16px/1.5 system-ui,sans-serif;text-align:center}button{min-height:48px;padding:0 1.4rem;font:inherit;font-weight:600;border-radius:12px}</style></head>
<body><main><h1 id="h">Memeriksa koneksi</h1><p id="p"></p><button type="button" id="b">Coba lagi</button></main>
<script>
const $=x=>document.getElementById(x);
function r(){const on=navigator.onLine;$("h").textContent=on?"Tersambung":"Tidak ada koneksi";$("p").textContent=on?"Koneksi normal. Taruh aplikasimu di sini.":"Periksa Wi-Fi atau data seluler, lalu coba lagi."}
$("b").onclick=()=>location.reload();addEventListener("online",r);addEventListener("offline",r);
addEventListener("error",e=>{$("h").textContent="Terjadi kesalahan";$("p").textContent=String(e.message||"")});r();
<\/script></body></html>`},
qr:{n:"Pemindai QR",qr:1,cam:1,h:`<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Pemindai QR</title>
<style>:root{color-scheme:light dark}body{margin:0;padding:max(1rem,env(safe-area-inset-top)) 1rem;font:16px/1.5 system-ui,sans-serif}button{min-height:48px;padding:0 1.2rem;font:inherit;font-weight:600;border-radius:12px;margin:.3rem 0}#o{overflow-wrap:anywhere;padding:.7rem;border:1px solid #8886;border-radius:12px}</style></head>
<body><h1>Pemindai QR</h1><button type="button" id="s">Pindai QR</button><p id="o" role="status">Belum ada hasil.</p><button type="button" id="g" hidden>Buka link</button>
<script>
const $=x=>document.getElementById(x);let last="";
$("s").onclick=async()=>{try{last=await HKA_QR.scan();$("o").textContent=last;$("g").hidden=!/^https?:\\/\\//i.test(last)}catch(e){$("o").textContent="Gagal: "+e.message}};
$("g").onclick=()=>window.open(last);
<\/script></body></html>`}
};
function parseSel(t){
  const out=[];
  for(const ln of t.split("\n")){
    if(!ln.trim())continue;
    const i=ln.indexOf("|"),l=(i<0?ln:ln.slice(0,i)).trim().slice(0,24);let a=i<0?"":ln.slice(i+1).trim();
    if(!l)continue;
    if(!a)a=l.toLowerCase().normalize("NFD").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")||"aksi";
    if(/^(salin|bagikan|cari)$/.test(a)||/^url:https?:\/\/\S+$/i.test(a)||/^event:[\w-]{1,30}$/.test(a)){}
    else if(/^[\w-]{1,30}$/.test(a))a="event:"+a;
    else throw Error("Aksi menu teks tidak valid di baris \""+l+"\". Pakai salin, bagikan, cari, url:https://..., atau event:nama");
    out.push({l,a});
  }
  if(out.length>8)throw Error("Menu teks maksimal 8 item");
  return out;
}
async function domColor(f){
  const img=await createImageBitmap(f),c=document.createElement("canvas");c.width=c.height=32;
  const g=c.getContext("2d",{willReadFrequently:true});g.drawImage(img,0,0,32,32);
  const px=g.getImageData(0,0,32,32).data,bk={};let best=null,bs=0;
  for(let i=0;i<px.length;i+=4){
    if(px[i+3]<200)continue;
    const r=px[i],gg=px[i+1],b=px[i+2],mx=Math.max(r,gg,b),mn=Math.min(r,gg,b);
    if(mx>240&&mn>225||mx<25)continue;
    const k=(r>>5)+","+(gg>>5)+","+(b>>5),o=bk[k]||(bk[k]={n:0,r:0,g:0,b:0,s:0});
    o.n++;o.r+=r;o.g+=gg;o.b+=b;o.s+=(mx-mn)/mx;
  }
  for(const k in bk){const o=bk[k],sc=o.n*(.4+o.s/o.n);if(sc>bs){bs=sc;best=o}}
  if(!best)return null;
  const h=v=>Math.round(v/best.n).toString(16).padStart(2,"0");
  return "#"+h(best.r)+h(best.g)+h(best.b);
}
let DOM=null;
async function domOf(f){try{DOM=f?await domColor(f):null}catch{DOM=null}}
function accent(){const m=$("acm").value;return m==="custom"?$("acc").value:m==="auto"||m==="page"?(DOM||""):""}
const barVal=()=>($("accbar").checked&&accent())||$("bar").value;
function accUi(){
  const m=$("acm").value;$("acc").hidden=m!=="custom";
  $("accinfo").textContent=m==="auto"?(DOM?"Warna dominan ikon: "+DOM:"Pilih ikon dulu. Tanpa ikon, warna aksen tidak dipasang."):m==="page"?"Dibaca saat app jalan dari halaman HTML atau domain (theme-color, variabel --accent atau --primary, warna tombol)."+(DOM?" Cadangan: "+DOM+" dari ikon.":""):m==="custom"?"Warna: "+$("acc").value:"Warna aksen mati.";
}
function featCfg(){
  const c={},a=accent();if(a)c.acc=a;if($("acm").value==="page")c.accPage=1;
  if($("smn").checked){const it=parseSel($("smi").value);if(it.length)c.sel=it}
  const u=$("upu").value.trim();
  if(u){let x;try{x=new URL(u)}catch{throw Error("URL versi.json salah")}if(!/^https?:$/.test(x.protocol))throw Error("URL versi.json harus http atau https");c.upd={url:x.href,dl:$("upl").value.trim(),c:Number($("code").value)||1,inapp:$("upi").checked?1:0}}
  if($("ofl").checked)c.ofl=1;if($("qrs").checked)c.qr=1;
  return c;
}
function useHtml(code,tpl){
  if(!code.trim()){$("tst").textContent="Kode HTML masih kosong.";return}
  setFile("html",new File([code],"index.html",{type:"text/html"}));
  $("html").dispatchEvent(new Event("change",{bubbles:true}));
  if(tpl){
    if(tpl.sel){$("smn").checked=true;$("smi").value=tpl.sel}
    if(tpl.ofl)$("ofl").checked=true;
    if(tpl.qr)$("qrs").checked=true;
    if(tpl.cam&&$("cam"))$("cam").checked=true;
  }
  $("tst").textContent="index.html diisi"+(tpl?" dari template "+tpl.n:"")+", "+Math.ceil(code.length/1024)+" KB."+(tpl&&(tpl.sel||tpl.ofl||tpl.qr)?" Fitur tambahan yang cocok ikut dinyalakan.":"");
}
for(const k in TPLS)$("tpls").add(new Option(TPLS[k].n,k));
$("tplgo").onclick=()=>{const t=TPLS[$("tpls").value];if(!t){$("tst").textContent="Pilih template dulu.";return}useHtml(t.h,t)};
$("hkgo").onclick=()=>useHtml($("hkode").value,null);
const SMP={
  ai:["Chatbot AI",TPLS.chatbot.sel],
  um:["Umum","Salin | salin\nBagikan | bagikan\nCari di web | cari"],
  kamus:["Kamus dan belajar","Arti | url:https://www.google.com/search?q=arti+{teks}\nTerjemahkan | url:https://translate.google.com/?sl=auto&tl=id&text={teks}&op=translate\nSalin | salin\nCari di web | cari"],
  belanja:["Belanja","Cek harga | url:https://www.google.com/search?q=harga+{teks}\nSalin | salin\nBagikan | bagikan"],
  catatan:["Catatan","Simpan catatan | event:catat\nSalin | salin\nBagikan | bagikan"]
};
for(const k in SMP)$("smp").add(new Option(SMP[k][0],k));
function smCode(){
  let ev=[];try{ev=parseSel($("smi").value).filter(x=>x.a.startsWith("event:")).map(x=>x.a.slice(6))}catch{}
  $("smcode").value=ev.length?'document.addEventListener("hka:teks", (e) => {\n  const { aksi, teks } = e.detail;\n'+ev.map((n,i)=>"  "+(i?"else ":"")+'if (aksi === "'+n+'") {\n    // kode kamu, teks yang dipilih ada di variabel teks\n  }').join("\n")+"\n});":"Belum ada aksi event:nama di daftar. Tambahkan satu untuk melihat contoh kode.";
}
$("smgo").onclick=()=>{$("smi").value=SMP[$("smp").value][1];$("smn").checked=true;smCode()};
$("smadd").onclick=()=>{
  const l=$("smlb").value.trim().replace(/[|\n]/g," "),k=$("smak").value,v=$("smarg").value.trim().replace(/\s+/g,"");
  if(!l){$("smst").textContent="Isi nama tombol dulu.";return}
  let a=k;if(k==="url"){if(!/^https?:\/\//i.test(v)){$("smst").textContent="URL harus diawali http:// atau https://. Tulis {teks} di tempat teks pilihan.";return}a="url:"+v}
  else if(k==="event"){if(!/^[\w-]{1,30}$/.test(v)){$("smst").textContent="Nama event: huruf, angka, strip, maksimal 30.";return}a="event:"+v}
  $("smi").value=($("smi").value.trim()?$("smi").value.trim()+"\n":"")+l+" | "+a;$("smn").checked=true;$("smlb").value="";$("smarg").value="";
  $("smst").textContent="Ditambahkan. Total "+$("smi").value.trim().split("\n").length+" item.";smCode();
};
$("smak").onchange=()=>{const k=$("smak").value;$("smarg").hidden=!(k==="url"||k==="event");$("smarg").placeholder=k==="url"?"https://situs.com/?q={teks}":"nama-event"};
$("smi").addEventListener("input",smCode);
$("smcp").onclick=async()=>{try{await navigator.clipboard.writeText($("smcode").value);$("smst").textContent="Kode tersalin."}catch{$("smst").textContent="Salin manual dari kotak kode."}};
$("acm").addEventListener("change",accUi);$("acc").addEventListener("input",accUi);
$("icon").addEventListener("change",async()=>{await domOf($("icon").files[0]);accUi()});
$("upcopy").onclick=async()=>{
  const v=($("ver").value.trim()||"1.0.0").split("."),n=v.map(Number);if(n.every(Number.isFinite))n[n.length-1]++;
  const j=JSON.stringify({code:(Number($("code").value)||1)+1,versi:n.every(Number.isFinite)?n.join("."):v.join("."),url:"https://contoh.com/app.apk",catatan:"Perbaikan dan fitur baru"},null,2);
  $("upex").value=j;$("upex").hidden=false;
  try{await navigator.clipboard.writeText(j);$("upst").textContent="Contoh tersalin. Simpan sebagai versi.json di hosting."}catch{$("upst").textContent="Salin teks di bawah, simpan sebagai versi.json di hosting."}
};
accUi();smCode();

function extra(){
  const css=$("xcss").value+($("xsel").checked?"\n*{-webkit-user-select:none;user-select:none;-webkit-touch-callout:none}input,textarea{-webkit-user-select:text;user-select:text}":"");
  const srv=$("surl").value.trim(),port=$("sport").value.trim();let o="";
  if(css)o+="\n<style>"+css.replace(/<\/style/gi,"<\\/style")+"</style>";
  const hb=hkaBuild(),esc=t=>t.replace(/[<>&"']/g,ch=>"&#"+ch.charCodeAt(0)+";");
  o+="\n<!-- "+hb.id+" &copy; HKA Production -->\n<meta name=\"generator\" content=\"HKA Builder "+hb.id+"\">\n<div hidden data-hka=\""+hb.id+"\">&copy; HKA Production | "+esc(hb.n)+" | v"+hb.v+" | "+hb.id+"</div>";
  let js="window.HKA_BUILD="+JSON.stringify({id:hb.id,v:hb.v,c:hb.c,n:hb.n,by:"HKA Production"})+";";
  if(srv){let u;try{u=new URL(srv)}catch{throw Error("URL server salah. Contoh: https://contoh.com")}if(!/^https?:$/.test(u.protocol))throw Error("URL server harus http atau https");if(port)u.port=port;js+="window.APP_SERVER="+JSON.stringify(u.href.replace(/\/$/,""))+";";bl("I","server","server dipasang: "+u.href.replace(/\/$/,"")+(port?" port "+port:""))}
  if($("ssrv").checked){
    if(!srv)throw Error("Isi URL server dulu untuk menghubungkan server");
    const L=$("stech").value,t=$("stok").value.trim();
    if(!L)throw Error("Pilih bahasa pemrograman server");
    if(!/^[A-Za-z0-9_-]{8,64}$/.test(t))throw Error("Token server belum ada. Tekan Buat file server dulu");
    const su=new URL(srv);if(port)su.port=port;
    js+="("+SRVJS.toString()+")("+JSON.stringify({u:su.href.replace(/\/$/,""),t,l:L,b:$("sdb").value,to:+$("stime").value||25,g:1})+");";
    bl("I","server","klien server dan log disisipkan ("+L+", "+($("sdb").value||"tanpa db")+")");
  }
  if($("xawake").checked)js+="(function(){function w(){navigator.wakeLock&&navigator.wakeLock.request('screen').catch(function(){})}w();document.addEventListener('visibilitychange',w)})();";
  const cfg={path:$("spath").value.trim(),websocket:$("sws").value.trim(),timeout:+$("stime").value||undefined};
  if($("sjson").value.trim()){try{cfg.extra=JSON.parse($("sjson").value)}catch{throw Error("Konfigurasi tambahan bukan JSON yang valid")}}
  cfg.tech=$("stech").value||undefined;if($("sinc").checked){const f={nama:"snm",id:"sid",node:"snode",image:"simg",ram:"sram",disk:"sdisk",cpu:"scpu"},o={};for(const k in f){const v=$(f[k]).value.trim();if(v)o[k]=v}if(Object.keys(o).length)cfg.info=o}
  if(cfg.path||cfg.websocket||cfg.timeout||cfg.extra||cfg.tech||cfg.info)js+="window.APP_CONFIG="+JSON.stringify(cfg)+";";
  if($("xcss").value)bl("I","inject","CSS tambahan "+Math.ceil($("xcss").value.length/1024)+" KB");if($("xjs").value)bl("I","inject","JavaScript tambahan "+Math.ceil($("xjs").value.length/1024)+" KB (dijalankan di app)");
  if(cfg.path||cfg.websocket||cfg.timeout)bl("I","server","path="+(cfg.path||"-")+" ws="+(cfg.websocket||"-")+" timeout="+(cfg.timeout||"-"));
  const fc=featCfg();if(Object.keys(fc).length){js+="("+HKA_FEAT.toString()+")("+JSON.stringify(fc)+");";bl("I","fitur","aktif: "+Object.keys(fc).join(", "))}
  js+=LOGJS+$("xjs").value;
  if(js)o+="\n<script>"+js.replace(/<\/script/gi,"<\\/script")+"</scr"+"ipt>";
  return o;
}
const CODE=/(\.(html?|css|js|mjs|jsx|ts|tsx|json|env|txt|md|xml|yml|yaml|toml|ini|csv|svg|webmanifest|vue|php|py|sh|sql)|(^|\/)\.env[\w.]*)$/i,EMAX=2*MB;
async function entries(){
  const f=$("html").files[0];if(!f)return[];
  if(f.size>20*MB)throw Error("Proyek di atas 20 MB tidak bisa diedit di HP");
  const u=new Uint8Array(await f.arrayBuffer());
  if(/\.zip$/i.test(f.name)){const l=unzip(u).filter(x=>!x.name.endsWith("/"));vetZip(l);return l}
  return[{name:"index.html",method:0,data:u,size:u.length,crc:await crcA(u)}];
}
const entry=async(name,d)=>({name,method:0,data:d,size:d.length,crc:await crcA(d)});
const pack=l=>{setFile("html",new File(zip(l),"proyek.zip",{type:"application/zip"}));return refresh()};
let KEEP=null;
const mainOf=l=>l.map(x=>x.name).filter(n=>/(^|\/)index\.html?$/i.test(n)).sort((a,b)=>a.split("/").length-b.split("/").length||a.length-b.length)[0];
function drawFiles(l){const ul=$("flist");ul.replaceChildren();if(l.length<2)return;const mn=mainOf(l);for(const f of l){const li=document.createElement("li"),sp=document.createElement("span");sp.textContent=f.name+(f.name===mn?" (utama)":"")+" "+Math.ceil(f.size/1024)+" KB";li.append(sp);if(f.name!==mn){const b=btn("Hapus",()=>delFile(f.name));b.setAttribute("aria-label","Hapus file "+f.name);li.append(b)}ul.append(li)}}
async function delFile(n){try{const l=await entries();if(n===mainOf(l))throw Error("File utama tidak bisa dihapus");if(!confirm("Hapus "+n+" dari proyek?"))return;await pack(l.filter(x=>x.name!==n));$("est").textContent=n+" dihapus."}catch(e){$("est").textContent=e.message}}
async function refresh(){
  try{const all=await entries();KEEP=all;drawFiles(all);const l=all.filter(f=>CODE.test(f.name));$("efile").replaceChildren(...l.map(f=>new Option(f.name+(f.size>EMAX?" (terlalu besar)":""),f.name)));$("etext").value="";$("est").textContent=l.length?l.length+" file code.":"Belum ada file."}
  catch(e){KEEP=null;$("flist").replaceChildren();$("est").textContent=e.message}
}
async function onMain(){
  const f=$("html").files[0];
  if(f&&/\.html?$/i.test(f.name)&&KEEP&&KEEP.length>1){
    try{const mn=mainOf(KEEP);if(!mn)throw Error("index.html lama tidak ada");const e=await entry(mn,new Uint8Array(await f.arrayBuffer()));const l=KEEP.map(x=>x.name===mn?e:x);await pack(l);$("est").textContent=mn+" diganti, "+(l.length-1)+" file tambahan dipertahankan.";return}
    catch(err){$("est").textContent=err.message}
  }
  await refresh()
}
$("html").addEventListener("change",onMain);
$("eopen").onclick=async()=>{try{const f=(await entries()).find(x=>x.name===$("efile").value);if(!f)return;if(f.size>EMAX)throw Error("File terlalu besar untuk diedit (maks 2 MB). Pakai Tambah file ke proyek untuk file besar");$("etext").value=new TextDecoder().decode(await inflateCap(f,f.size));$("etext").dataset.f=f.name;$("est").textContent="Mengedit "+f.name}catch(e){$("est").textContent=e.message}};
$("esave").onclick=async()=>{try{const n=$("etext").dataset.f;if(!n||n!==$("efile").value)throw Error("Buka filenya dulu");const l=await entries(),i=l.findIndex(x=>x.name===n);l[i]=await entry(n,te.encode($("etext").value));await pack(l);$("est").textContent=n+" tersimpan."}catch(e){$("est").textContent=e.message}};
$("eadd").onchange=async()=>{try{
  const l=await entries();if(!l.length)throw Error("Pilih HTML atau ZIP utama dulu");
  const root=(l.find(x=>/(^|\/)index\.html?$/i.test(x.name))?.name||"").replace(/[^/]*$/,"");
  for(const f of $("eadd").files){if(!CODE.test(f.name))throw Error(f.name+" ditolak: bukan file code");if(f.size>5*MB)throw Error(f.name+" terlalu besar");
    if(/(^|\.)env(\.|$)/i.test(f.name)&&!confirm("Isi "+f.name+" bisa dibaca siapa pun yang punya file app. Jangan berisi kunci rahasia. Tetap tambahkan?"))continue;
    const n=root+f.name,i=l.findIndex(x=>x.name===n),e=await entry(n,new Uint8Array(await f.arrayBuffer()));i<0?l.push(e):l[i]=e}
  await pack(l)}catch(e){$("est").textContent=e.message}$("eadd").value=""};
let ipURL;
function preview(){const f=$("icon").files[0];URL.revokeObjectURL(ipURL);$("iprev").hidden=!f;if(f)$("iprev").src=ipURL=URL.createObjectURL(f)}
$("icon").addEventListener("change",preview);
const store=(k,v)=>{try{if(v===undefined)return localStorage.getItem(k);localStorage.setItem(k,v)}catch{}return null};
function theme(v){v?document.documentElement.dataset.theme=v:delete document.documentElement.dataset.theme}
$("theme").value=store("hkaTheme")||"";theme($("theme").value);$("theme").onchange=()=>{theme($("theme").value);store("hkaTheme",$("theme").value)};
$("setbox").ontoggle=()=>$("sid").textContent=$("dev").textContent;
let mine=[];try{mine=JSON.parse(store("hkaSrv")||"[]")}catch{}
function servers(){$("spre").replaceChildren(new Option("Pilih preset",""),new Option("Suga","https://suga.app"),new Option("Wispbyte","https://wispbyte.com"),new Option("Railway","https://railway.com"),new Option("Render","https://render.com"),new Option("Vercel","https://vercel.com"),new Option("Netlify","https://netlify.com"),new Option("Cloudflare","https://cloudflare.com"),new Option("Fly.io","https://fly.io"),new Option("Koyeb","https://koyeb.com"),new Option("Supabase (database)","https://supabase.com"),new Option("Firebase (database)","https://firebase.google.com"),new Option("Appwrite (backend)","https://appwrite.io"),new Option("PocketBase (backend)","https://pocketbase.io"),new Option("Hugging Face (AI)","https://huggingface.co"),new Option("OpenRouter (AI)","https://openrouter.ai"),...mine.map(x=>new Option(x,x)))}
servers();
const LGS=[["nodejs","Node.js"],["python","Python"],["bun","Bun"],["rust","Rust"],["lua","Lua"],["java","Java"],["csharp","C#"]],DBS=[["mongodb","MongoDB"],["mariadb","MariaDB"],["redis","Redis"],["postgresql","PostgreSQL"]],SRVF=["snm","sid","snode","simg","sram","sdisk","scpu","stok"];
const LG={nodejs:{n:"Node.js",f:"server.js",dep:"package.json",inst:"npm install",run:"node server.js"},bun:{n:"Bun",f:"server.js",dep:"package.json",inst:"bun install",run:"bun server.js"},python:{n:"Python",f:"server.py",dep:"requirements.txt",inst:"pip install -r requirements.txt",run:"python server.py"},rust:{n:"Rust"},lua:{n:"Lua"},java:{n:"Java"},csharp:{n:"C#"}};
const DBT={mongodb:{n:"MongoDB",env:"MONGO_URL",ex:"mongodb://user:pass@host:27017/nama",js:["mongodb","^6.10.0"],py:"pymongo"},mariadb:{n:"MariaDB",env:"MARIADB_URL",ex:"mysql://user:pass@host:3306/nama",js:["mysql2","^3.11.0"],py:"pymysql"},redis:{n:"Redis",env:"REDIS_URL",ex:"redis://:pass@host:6379",js:["redis","^4.7.0"],py:"redis"},postgresql:{n:"PostgreSQL",env:"DATABASE_URL",ex:"postgres://user:pass@host:5432/nama",js:["pg","^8.13.0"],py:"psycopg2-binary"}};
function techUi(){for(const[g,h]of[["stechg","stech"],["sdbg","sdb"]])for(const b of $(g).children)b.setAttribute("aria-checked",String(b.dataset.t===$(h).value))}
function srvSave(){try{localStorage.setItem("hka:srv",JSON.stringify(Object.fromEntries(["stech","sdb",...SRVF].map(i=>[i,$(i).value]))))}catch{}}
function srvCfgUi(){const g=LG[$("stech").value],x=DBT[$("sdb").value],o=[];
  if(!g&&!x){$("scfg").textContent="Pilih bahasa dan atau database untuk melihat konfigurasinya.";return}
  if(g){o.push("Bahasa: "+g.n);if(g.f){o.push("File: "+g.f+" dan "+g.dep,"Pasang: "+g.inst,"Jalankan: "+g.run)}else o.push("File server otomatis belum ada untuk "+g.n+". Server buatan sendiri tetap bisa dihubungkan kalau punya GET /health, POST /log, GET /logs")}
  if(x)o.push("Database: "+x.n,"Env: "+x.env+"="+x.ex);
  o.push("Env opsional: PORT atau SERVER_PORT, HKA_TOKEN");$("scfg").textContent=o.join("\n")}
function grp(el,list,hid){for(const[k,n]of list){const b=document.createElement("button");b.type="button";b.className="tgb";b.dataset.t=k;b.setAttribute("role","radio");b.innerHTML='<img alt="" width="32" height="32"><span></span>';b.firstChild.src=TI[k];b.lastChild.textContent=n;b.onclick=()=>{$(hid).value=$(hid).value===k?"":k;techUi();srvSave();srvCfgUi()};$(el).append(b)}}
grp("stechg",LGS,"stech");grp("sdbg",DBS,"sdb");
try{const s=JSON.parse(localStorage.getItem("hka:srv"));if(s)for(const i of["stech","sdb",...SRVF])if(s[i])$(i).value=s[i]}catch{}
techUi();srvCfgUi();for(const i of SRVF)$(i).addEventListener("input",srvSave);
function stokUi(){const v=$("stok").value,sh=$("seye").getAttribute("aria-pressed")==="true";$("stok").hidden=!sh;$("stokm").hidden=sh;$("stokm").textContent=v?(v.length>8?v.slice(0,4)+"*".repeat(Math.min(v.length-7,24))+v.slice(-3):"*".repeat(v.length)):"belum ada";$("seye").setAttribute("aria-label",sh?"Sembunyikan token":"Lihat token")}
$("seye").onclick=()=>{$("seye").setAttribute("aria-pressed",String($("seye").getAttribute("aria-pressed")!=="true"));stokUi()};
$("stok").addEventListener("input",stokUi);
$("scopy").onclick=async()=>{const v=$("stok").value;if(!v){$("sgst").textContent="Belum ada token. Tekan Buat file server atau Reset token HKA.";return}try{await navigator.clipboard.writeText(v);$("sgst").textContent="Token disalin."}catch{$("stok").hidden=false;$("stok").select();$("sgst").textContent="Salin manual: token sudah dipilih."}};
$("srst").onclick=()=>{if(!confirm("Reset token HKA?\n\nToken lama dihapus dan dibuat yang baru.\n\nRisiko:\n- App yang sudah dibuild dengan token lama tidak bisa kirim log dan simpan data ke server (token salah) sampai kamu build ulang dan pasang update.\n- Env HKA_TOKEN di server harus diganti ke token baru lalu redeploy, kalau tidak app baru juga ditolak.\n- Data pengguna di database tidak hilang (terikat ID perangkat, bukan token).\n\nLanjut reset?"))return;$("stok").value=[...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,"0")).join("");srvSave();stokUi();$("sgst").textContent="Token baru dibuat. Salin ke HKA_TOKEN di server, redeploy, lalu build ulang app."};
stokUi();
function srvFiles(){
  const L=$("stech").value,D=$("sdb").value,g=LG[L],x=DBT[D];
  if(!g)throw Error("Pilih bahasa pemrograman dulu");
  if(!g.f)throw Error("File server otomatis belum ada untuk "+g.n+". Pakai Node.js, Bun, atau Python, atau buat server sendiri dengan GET /health, POST /log, GET /logs");
  let t=$("stok").value.trim();if(!t){t=[...crypto.getRandomValues(new Uint8Array(16))].map(b=>b.toString(16).padStart(2,"0")).join("");$("stok").value=t;srvSave();stokUi()}
  if(!/^[A-Za-z0-9_-]{8,64}$/.test(t))throw Error("Token 8 sampai 64 karakter: huruf, angka, _ atau -");
  const py=g.f==="server.py",src=SRVT[py?"py":"js"].replace(/__LANG__/g,L).replace(/__DB__/g,D||"none").replace(/__TOKEN__/g,t).replace(/__ENV__/g,x?x.env:"tanpa database");
  const dep=py?(x?x.py:"# tanpa dependensi")+"\n":JSON.stringify({name:"hka-server",version:"1.0.0",private:true,main:"server.js",scripts:{start:L==="bun"?"bun server.js":"node server.js"},dependencies:x?{[x.js[0]]:x.js[1]}:{}},null,2)+"\n";
  return[[g.f,src],[g.dep,dep],[".env.example",(x?x.env+"="+x.ex+"\n":"")+"PORT=3000\n"]];
}
$("sgen").onclick=()=>{try{const files=[];for(const[n,c]of srvFiles())put0(files,n,te.encode(c));const f=new File(zip(files),"server-"+$("stech").value+".zip",{type:"application/zip"}),a=document.createElement("a");a.href=URL.createObjectURL(f);a.download=f.name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000);$("sgst").textContent=f.name+" diunduh. Pasang isinya di server hosting, isi env database, jalankan, lalu build ulang app dengan kotak Hubungkan dicentang."}catch(e){$("sgst").textContent=e.message}};
const SRVJS=function(C){
  var w=window,d=document,S=w.HKA_SERVER={ready:false,match:false,info:null,error:"",url:C.u},H={"X-HKA-Token":C.t},banner=null,uiOn=false;
  function dom(f){d.readyState==="loading"?d.addEventListener("DOMContentLoaded",f):f()}
  function req(p,o,ms){var ac=new AbortController(),id=setTimeout(function(){ac.abort()},ms);o=o||{};o.signal=ac.signal;return w.fetch(C.u+p,o).then(function(r){clearTimeout(id);return r.json().then(function(j){if(!r.ok)throw new Error(j&&j.error||"HTTP "+r.status);return j})},function(e){clearTimeout(id);throw e})}
  function say(t){if(!t){if(banner){banner.remove();banner=null}return}dom(function(){if(!banner){banner=d.createElement("div");banner.setAttribute("role","status");banner.style.cssText="position:fixed;left:50%;transform:translateX(-50%);top:calc(6px + env(safe-area-inset-top,0px));max-width:calc(100vw - 16px);box-sizing:border-box;z-index:2147483645;padding:3px 10px;border-radius:12px;background:rgba(0,0,0,.25);color:rgba(255,255,255,.75);text-shadow:0 0 2px rgba(0,0,0,.8);opacity:.7;font:500 11px/1.3 system-ui,sans-serif;text-align:center;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;pointer-events:none";d.body.appendChild(banner)}banner.textContent="HKA | "+t})}
  function wait(ms){return new Promise(function(r){setTimeout(r,ms)})}
  function fire(){try{d.dispatchEvent(new CustomEvent("hka:server",{detail:S}))}catch(e){}}
  S.api=function(p,o){return req(p,o,(C.to||25)*1000)};
  S.log=function(lv,msg){if(!S.match)return Promise.resolve();return req("/log",{method:"POST",headers:{"Content-Type":"application/json","X-HKA-Token":C.t},body:JSON.stringify({lv:lv,msg:String(msg).slice(0,500)})},10000).catch(function(){})};
  S.logs=function(src,since){return req("/logs?src="+encodeURIComponent(src||"")+(since?"&since="+since:""),{headers:H},15000)};
  S.dev=function(){var k="hka:dev",v="";try{v=w.localStorage.getItem(k)||"";if(!/^[0-9a-f]{32}$/.test(v)){v=Array.prototype.map.call(w.crypto.getRandomValues(new Uint8Array(16)),function(b){return("0"+b.toString(16)).slice(-2)}).join("");w.localStorage.setItem(k,v)}}catch(e){}return v};
  S.load=function(){return req("/api/data",{headers:{"X-HKA-Token":C.t,"X-Device-Id":S.dev()}},15000)};
  S.save=function(x){return req("/api/data",{method:"PUT",headers:{"Content-Type":"application/json","X-HKA-Token":C.t,"X-Device-Id":S.dev()},body:JSON.stringify(x)},15000)};
  S.connect=function(){
    var n=0,max=4;
    function once(){n++;return req("/health",{},(C.to||25)*1000).then(function(j){
      S.info=j;S.ready=true;S.match=(!C.l||j.lang===C.l)&&(!C.b||j.db===C.b);
      S.error=S.match?"":"Server beda: "+j.lang+" / "+j.db+", app mengharapkan "+(C.l||"-")+" / "+(C.b||"-");
      say(S.match?"":S.error);if(!S.match)setTimeout(function(){say("")},6000);
      fire();if(S.match)ui();return j;
    },function(e){
      if(n>=max){S.error="Server tidak merespons";say(S.error+". Coba lagi nanti.");setTimeout(function(){say("")},6000);fire();throw e}
      say("Server sedang merespon");return wait(2000*n).then(once);
    })}
    return once();
  };
  w.addEventListener("error",function(e){S.log("E",(e.message||"error")+(e.filename?" @"+String(e.filename).split("/").pop()+":"+e.lineno:""))});
  w.addEventListener("unhandledrejection",function(e){S.log("E","promise: "+(e.reason&&e.reason.message||e.reason))});
  function ui(){
    if(!C.g||uiOn)return;uiOn=true;
    dom(function(){
      var tabs=[["server","Server hosting"],["db","Database"],["app","App"]],cur="server",tm=0,btns=[],last=null;
      var b=d.createElement("button");b.type="button";b.textContent="Log";b.setAttribute("aria-label","Buka log server, database, dan app");b.style.cssText="position:fixed;right:12px;bottom:calc(12px + env(safe-area-inset-bottom,0px));z-index:2147483644;min-width:48px;min-height:48px;border:0;border-radius:24px;background:#222;color:#fff;font:700 14px system-ui,sans-serif;opacity:.85";
      var o=d.createElement("div");o.setAttribute("role","dialog");o.setAttribute("aria-modal","true");o.setAttribute("aria-label","Log");o.hidden=true;o.style.cssText="position:fixed;inset:0;z-index:2147483646;flex-direction:column;background:#111;color:#eee;font:14px system-ui,sans-serif;padding:env(safe-area-inset-top,0px) 0 env(safe-area-inset-bottom,0px)";
      var bar=d.createElement("div");bar.style.cssText="display:flex;gap:6px;padding:8px;flex-wrap:wrap";
      var pre=d.createElement("pre");pre.tabIndex=0;pre.style.cssText="flex:1;margin:0;padding:8px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 monospace";
      function mk(t,fn){var x=d.createElement("button");x.type="button";x.textContent=t;x.style.cssText="min-height:44px;padding:0 12px;border:2px solid #888;border-radius:10px;background:transparent;color:#eee;font:600 14px system-ui,sans-serif";x.onclick=fn;bar.appendChild(x);return x}
      function fmt(a){return a&&a.length?a.map(function(x){return new Date(x.t).toLocaleTimeString()+" "+x.lv+" "+x.msg}).join("\n"):"(kosong)"}
      function load(){
        var c=cur,nat="";
        if(c==="app"){try{if(w.HKA&&w.HKA.logBaca)nat=String(w.HKA.logBaca())}catch(e){}}
        S.logs(c).then(function(j){if(c!==cur)return;pre.textContent=fmt(j[c])+(nat?"\n\n--- log app di HP ---\n"+nat.slice(-4000):"")},function(e){if(c===cur)pre.textContent="Gagal memuat: "+e.message});
      }
      tabs.forEach(function(t,i){btns.push(mk(t[1],function(){cur=t[0];sync();load()}))});
      function sync(){btns.forEach(function(x,i){var on=tabs[i][0]===cur;x.setAttribute("aria-pressed",on);x.style.borderColor=on?"#fff":"#888"})}
      mk("Muat ulang",load);
      var close=mk("Tutup",function(){o.hidden=true;o.style.display="";clearInterval(tm);d.removeEventListener("keydown",esc);if(last)last.focus()});
      function esc(e){if(e.key==="Escape")close.click()}
      o.append(bar,pre);b.onclick=function(){last=b;o.hidden=false;o.style.display="flex";sync();pre.textContent="Memuat...";load();clearInterval(tm);tm=setInterval(load,5000);d.addEventListener("keydown",esc);close.focus()};
      S.openLog=function(){b.click()};
      d.body.append(b,o);
    });
  }
  dom(function(){S.connect().catch(function(){})});
};
$("spre").onchange=()=>{const v=$("spre").value;if(mine.includes(v))$("surl").value=v;else if(v){$("slink").href=v;$("slink").textContent="Buka "+v.slice(8)+" untuk ambil alamat server";$("slink").hidden=false}};
$("ssave").onclick=()=>{const v=$("surl").value.trim();if(/^https?:\/\/\S+$/.test(v)&&!mine.includes(v)){mine.push(v);store("hkaSrv",JSON.stringify(mine));servers()}};
const openOld=openProject;openProject=p=>{for(const i of ["xcss","xjs","surl","sport","spath","sws","stime","sjson"])$(i).value="";openOld(p);preview();refresh();state()};
$("audio").addEventListener("change",()=>{if($("audio").checked)$("bg").checked=true});
show(cur);
function state(){
  const has=!!$("html").files.length;$("xhtml").hidden=!has;$("xicon").hidden=!$("icon").files.length;
  document.querySelectorAll(".osb").forEach(b=>{b.disabled=has&&b.dataset.v!==$("os").value;b.title=b.disabled?"Tekan Proyek baru untuk ganti platform":""});
}
for(const [x,i] of [["xhtml","html"],["xicon","icon"]])$(x).onclick=()=>{$(i).value="";$(i).dispatchEvent(new Event("change"));if(i==="html")$("fsz").textContent="Maks 250 MB."};
for(const i of ["html","icon"])$(i).addEventListener("change",()=>setTimeout(state));
for(const [f,t] of [["fcss","xcss"],["fjs","xjs"]])$(f).onchange=async()=>{const x=$(f).files[0];if(x&&x.size<=5*MB){$(t).value+=($(t).value?"\n":"")+await x.text();$("st").textContent=x.name+" ditambahkan ("+Math.ceil(x.size/1024)+" KB) dan ikut masuk app."}else if(x)alert("File terlalu besar (maks 5 MB)");$(f).value=""};
$("baru").onclick=()=>{if(confirm("Mulai proyek baru? Isian yang belum dibuat akan hilang. Proyek tersimpan tetap ada."))location.reload()};
state();
