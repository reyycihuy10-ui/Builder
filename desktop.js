"use strict";
// Desktop builder. Dimuat lazy oleh builder.js (global: crc, unzip, inflate, zip). Build jalan di GitHub Actions, bukan di server sendiri.
(()=>{
const $=i=>document.getElementById(i),te=new TextEncoder,td=new TextDecoder,J=JSON.stringify,sleep=ms=>new Promise(r=>setTimeout(r,ms));
const MAXF=8000,MAXB=3e8,MAXZ=6e7,SKIP=/(^|\/)(node_modules|\.git|\.next|\.nuxt|\.svelte-kit|\.DS_Store)(\/|$)/;
let PRJ=null,busy=false;
const E=(name,data)=>({name,data,method:0,crc:crc(data),size:data.length});

// ---------- Importer universal: ZIP / folder / HTML, ekstraksi aman ----------
const clean=n=>{n=n.replace(/\\/g,"/").replace(/^(\.\/)+/,"");if(!n||/^\/|^[A-Za-z]:|\0|(^|\/)\.\.(\/|$)/.test(n))throw Error("Jalur tidak aman di project: "+n.slice(0,60));return n};
function norm(list){
  const m=new Map();let tot=0;
  for(const e of list){
    const n=clean(e.name);if(n.endsWith("/")||SKIP.test(n))continue;
    if(e.method!==0&&e.method!==8)throw Error("Kompresi ZIP tidak didukung: "+n);
    tot+=e.size;if(tot>MAXB||m.size>=MAXF)throw Error("Project terlalu besar (maks "+MAXF+" file, "+MAXB/1e6+" MB)");
    m.set(n,{...e,name:n});
  }
  if(!m.size)throw Error("Project kosong");
  const k=[...m.keys()],r=k[0].split("/")[0];
  if(k.every(x=>x.startsWith(r+"/")))for(const x of k){const e=m.get(x),y=x.slice(r.length+1);m.delete(x);m.set(y,{...e,name:y})}
  return[...m.values()];
}
// Adapter per framework: [id, label, dependency pemicu, validasi opsional(teks config) -> pesan error]
const ADP=[
 ["next","Next.js",["next"],c=>/output\s*:\s*['"]export['"]/.test(c)?"":"Next.js harus static export (output:'export' di next.config). Tanpa itu butuh server dan tidak bisa jadi app desktop."],
 ["nuxt","Nuxt",["nuxt"]],["astro","Astro",["astro"]],["angular","Angular",["@angular/core"]],
 ["svelte","Svelte",["svelte"]],["vue","Vue",["vue"]],["react","React",["react"]],
 ["vite","Vite",["vite"]],["webpack","Webpack",["webpack"]],
 ["node","Node.js server",["express","fastify","koa","@nestjs/core"],()=>"Project server Node.js tidak bisa jadi app desktop statis. Pisahkan frontend-nya dulu."]
];
async function detect(files){
  const by=n=>files.find(f=>f.name===n),txt=async f=>f?td.decode(f.method?await inflate(f):f.data):"";
  const pj=by("package.json");let fw=[],build=null,err="";
  if(pj){
    let p;try{p=JSON.parse(await txt(pj))}catch{throw Error("package.json tidak valid")}
    const d={...p.dependencies,...p.devDependencies};
    for(const[,label,deps,chk]of ADP)if(deps.some(x=>d[x])){
      fw.push(label);
      if(chk){const cf=files.find(f=>/^next\.config\.(js|mjs|cjs|ts)$/.test(f.name)),m=chk(cf?await txt(cf):"");if(m)err=err||m}
    }
    if(!fw.length)fw=["Node/npm"];
    if(!p.scripts||!p.scripts.build)err=err||"package.json tidak punya script build.";
    else build=fw.includes("Nuxt")?"npx nuxi generate":"npm run build";
  }else{
    if(!by("index.html"))throw Error("Tidak ada index.html atau package.json. JSX, TSX, Vue, dan Svelte butuh package.json supaya bisa dibuild.");
    fw=["HTML/CSS/JS"];
  }
  return{files,fw,build,err};
}
const fromZip=async f=>norm(unzip(new Uint8Array(await f.arrayBuffer())));
const fromDir=async fl=>norm(await Promise.all([...fl].map(async f=>E(f.webkitRelativePath||f.name,new Uint8Array(await f.arrayBuffer())))));
const fromHtml=async f=>[E("index.html",new Uint8Array(await f.arrayBuffer()))];

// ---------- Konfigurasi ----------
const semver=v=>{const p=String(v||"1.0.0").split(".").concat("0","0").slice(0,3);if(!p.every(x=>/^\d+$/.test(x)))throw Error("Versi harus angka, contoh 1.0.0");return p.join(".")};
function cfg(){
  const n=x=>{const v=$(x).value.trim();return v===""?null:+v},c=x=>$(x).checked,name=$("name").value.trim();
  return{name,slug:name.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")||"app",id:$("pkg").value.trim(),ver:semver($("ver").value),
    rt:$("d_rt").value,os:["win","mac","lin"].filter(k=>c("d_"+k)),debug:$("d_mode").value==="debug",
    w:n("d_w")||1100,h:n("d_h")||720,minw:n("d_mw")||320,minh:n("d_mh")||240,x:n("d_x"),y:n("d_y"),
    resizable:c("d_resz"),maximized:c("d_max"),minimized:c("d_min"),fullscreen:c("d_full"),frameless:c("d_frame")||c("d_tb"),
    titlebar:c("d_tb"),compact:c("d_cmp"),ontop:c("d_top"),msi:c("d_msi"),splash:!!$("d_spl").files[0]};
}
async function png(file,name,sz=1024){
  const cv=document.createElement("canvas");cv.width=cv.height=sz;const g=cv.getContext("2d");
  if(file)g.drawImage(await createImageBitmap(file),0,0,sz,sz);
  else{const gr=g.createLinearGradient(0,0,sz,sz);gr.addColorStop(0,"#60a5fa");gr.addColorStop(1,"#2563eb");g.fillStyle=gr;g.fillRect(0,0,sz,sz);
    g.fillStyle="#fff";g.font="700 "+sz*.5+"px system-ui,sans-serif";g.textAlign="center";g.textBaseline="middle";g.fillText((name[0]||"A").toUpperCase(),sz/2,sz*.53)}
  return new Uint8Array(await(await new Promise(r=>cv.toBlob(r,"image/png"))).arrayBuffer());
}

// ---------- Generator per runtime ----------
const ELMAIN=`const {app,BrowserWindow,ipcMain}=require('electron'),path=require('path'),C=require('./hka.json');
const H=C.compact?24:32;
const CSS='#hka-tb{position:fixed;top:0;left:0;right:0;height:'+H+'px;display:flex;align-items:center;justify-content:space-between;padding-left:10px;background:rgba(15,42,85,.92);color:#fff;font:12px system-ui;-webkit-app-region:drag;z-index:2147483647;user-select:none}#hka-tb div{display:flex;-webkit-app-region:no-drag}#hka-tb button{all:unset;width:40px;text-align:center;cursor:pointer;line-height:'+H+'px}#hka-tb button:hover{background:rgba(255,255,255,.18)}#hka-tb .x:hover{background:#e11}html{padding-top:'+H+'px!important}';
const JS="(()=>{if(document.getElementById('hka-tb'))return;const b=document.createElement('div');b.id='hka-tb';b.innerHTML='<span></span><div><button data-a=min>&#8211;</button><button data-a=max>&#9633;</button><button data-a=close class=x>&#10005;</button></div>';b.firstChild.textContent=document.title;document.documentElement.appendChild(b);b.onclick=e=>{const a=e.target.dataset.a;a&&hkaWin[a]()}})()";
ipcMain.on('hka',(e,a)=>{const w=BrowserWindow.fromWebContents(e.sender);if(!w)return;if(a==='min')w.minimize();else if(a==='max')w.isMaximized()?w.unmaximize():w.maximize();else if(a==='close')w.close()});
function make(){
  const sp=C.splash?new BrowserWindow({width:420,height:300,frame:false,resizable:false,alwaysOnTop:true}):null;
  if(sp)sp.loadFile('splash.html');
  const o={width:C.w,height:C.h,minWidth:C.minw,minHeight:C.minh,resizable:C.resizable,frame:!C.frameless,alwaysOnTop:C.ontop,fullscreen:C.fullscreen,autoHideMenuBar:C.compact,title:C.name,show:false,webPreferences:{preload:path.join(__dirname,'preload.js'),contextIsolation:true}};
  if(C.x!=null&&C.y!=null){o.x=C.x;o.y=C.y}
  const w=new BrowserWindow(o);
  if(C.maximized)w.maximize();
  w.webContents.on('before-input-event',(e,i)=>{if(i.type==='keyDown'&&i.key==='F11'){w.setFullScreen(!w.isFullScreen());e.preventDefault()}});
  if(C.titlebar)w.webContents.on('did-finish-load',()=>{w.webContents.insertCSS(CSS);w.webContents.executeJavaScript(JS)});
  if(C.debug)w.webContents.openDevTools({mode:'detach'});
  w.once('ready-to-show',()=>setTimeout(()=>{if(sp)sp.close();w.show();if(C.minimized)w.minimize()},sp?1200:0));
  w.loadFile('web/index.html');
}
app.whenReady().then(make);
app.on('window-all-closed',()=>app.quit());
`;
const ELFORGE=`const fs=require('fs'),P=process.platform,C=require('./hka.json');
const base=P==='win32'?'build/icons/win/icon':P==='darwin'?'build/icons/mac/icon':'';
const ic=base&&['.ico','.icns'].some(x=>fs.existsSync(base+x))?{icon:base}:{};
const mk=[];
if(P==='win32'){mk.push({name:'@electron-forge/maker-squirrel',config:{name:C.slug}});if(C.msi)mk.push({name:'@electron-forge/maker-wix',config:{name:C.name,manufacturer:'HKA Builder'}})}
if(P==='darwin')mk.push({name:'@electron-forge/maker-dmg',config:{}},{name:'@electron-forge/maker-zip'});
if(P==='linux')mk.push({name:'@electron-forge/maker-deb',config:{}},{name:'@reforged/maker-appimage',config:{}});
module.exports={packagerConfig:{name:C.name,appBundleId:C.id,asar:true,...ic},makers:mk};
`;
const pj=o=>J(o,null,2);
const nn=o=>Object.fromEntries(Object.entries(o).filter(([,v])=>v!=null));
function gen(c,icon,splash){
  const F=new Map(),T=(p,s)=>F.set(p,typeof s==="string"?te.encode(s):s),hk=c;
  F.set("icon.png",icon);
  T("hka.json",J(hk));
  if(c.rt==="electron"){
    T("package.json",pj({name:c.slug,productName:c.name,version:c.ver,description:c.name,main:"main.js",author:"HKA Builder",license:"MIT",
      devDependencies:{electron:"^33.0.0","@electron-forge/cli":"^7.5.0","@electron-forge/maker-squirrel":"^7.5.0","@electron-forge/maker-wix":"^7.5.0","@electron-forge/maker-dmg":"^7.5.0","@electron-forge/maker-zip":"^7.5.0","@electron-forge/maker-deb":"^7.5.0","@reforged/maker-appimage":"^4.0.0"}}));
    T("main.js",ELMAIN);T("forge.config.js",ELFORGE);
    T("preload.js","const{contextBridge,ipcRenderer}=require('electron');contextBridge.exposeInMainWorld('hkaWin',{min:()=>ipcRenderer.send('hka','min'),max:()=>ipcRenderer.send('hka','max'),close:()=>ipcRenderer.send('hka','close')});\n");
    if(splash){F.set("splash.png",splash);T("splash.html",'<!doctype html><body style="margin:0;display:grid;place-items:center;height:100vh;background:#eff6ff"><img src="splash.png" style="max-width:100%;max-height:100%">')}
  }else if(c.rt==="tauri"){
    T("package.json",pj({name:c.slug,private:true,version:c.ver,devDependencies:{"@tauri-apps/cli":"^2"}}));
    T("src-tauri/Cargo.toml",'[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[build-dependencies]\ntauri-build = { version = "2", features = [] }\n\n[dependencies]\ntauri = { version = "2", features = [] }\n');
    T("src-tauri/build.rs","fn main() {\n    tauri_build::build()\n}\n");
    T("src-tauri/src/main.rs",'#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]\nfn main() {\n    tauri::Builder::default().run(tauri::generate_context!()).expect("error while running tauri application");\n}\n');
    const win=nn({title:c.name,width:c.w,height:c.h,minWidth:c.minw,minHeight:c.minh,resizable:c.resizable,fullscreen:c.fullscreen,maximized:c.maximized,decorations:!c.frameless,alwaysOnTop:c.ontop,center:c.x==null||c.y==null?true:undefined,x:c.x==null||c.y==null?undefined:c.x,y:c.x==null||c.y==null?undefined:c.y});
    T("src-tauri/tauri.conf.json",pj({$schema:"https://schema.tauri.app/config/2",productName:c.name,version:c.ver,identifier:c.id,build:{frontendDist:"../web"},app:{windows:[win],security:{csp:null}},bundle:{active:true,targets:"all",icon:["icons/32x32.png","icons/128x128.png","icons/128x128@2x.png","icons/icon.icns","icons/icon.ico"]}}));
  }else if(c.rt==="neutralino"){
    T("neutralino.config.json",pj({applicationId:c.id,version:c.ver,defaultMode:"window",port:0,documentRoot:"/resources/",url:"/",enableServer:true,enableNativeAPI:true,
      modes:{window:nn({title:c.name,width:c.w,height:c.h,minWidth:c.minw,minHeight:c.minh,resizable:c.resizable,fullScreen:c.fullscreen,maximize:c.maximized,alwaysOnTop:c.ontop,borderless:c.frameless,hidden:false,x:c.x,y:c.y,icon:"/resources/icon.png",enableInspector:c.debug,exitProcessOnClose:true})},
      cli:{binaryName:c.slug,resourcesPath:"/resources/",extensionsPath:"/extensions/",clientLibrary:"/resources/js/neutralino.js"}}));
  }else{
    T("package.json",pj({name:c.slug,private:true,devDependencies:{"nw-builder":"^4.0.0"}}));
    T("nwapp/package.json",pj({name:c.slug,version:c.ver,main:"web/index.html",window:nn({title:c.name,width:c.w,height:c.h,min_width:c.minw,min_height:c.minh,resizable:c.resizable,frame:!c.frameless,fullscreen:c.fullscreen,always_on_top:c.ontop,position:c.x==null||c.y==null?"center":undefined,x:c.x==null||c.y==null?undefined:c.x,y:c.x==null||c.y==null?undefined:c.y,show:true})}));
  }
  return F;
}
const MAT={win:{os:"windows-latest",p:"win",b:"nsis,msi"},mac:{os:"macos-latest",p:"osx",b:"app,dmg"},lin:{os:"ubuntu-latest",p:"linux",b:"appimage,deb,rpm"}};
function workflow(c,prj){
  const mat=(c.rt==="neutralino"?["lin"]:c.os).map(k=>({...MAT[k],b:k==="win"&&!c.msi?"nsis":MAT[k].b}));
  const build=prj.build?`          if [ -f package-lock.json ]; then npm ci; else npm install; fi
          ${prj.build}
          found=
          for d in dist build out .output/public public dist/*/browser; do
            if [ -f "$d/index.html" ]; then cp -r "$d/." ../web/; found=1; break; fi
          done
          test -n "$found" || { echo "Hasil build (index.html) tidak ditemukan di dist, build, atau out"; exit 1; }`:"          cp -r ./. ../web/";
  const RT={
   electron:{s:`      - run: npm install
      - run: npx -y electron-icon-builder --input=icon.png --output=build
        continue-on-error: true
      - run: npx electron-forge make`,g:"out/make/**"},
   tauri:{s:`      - uses: dtolnay/rust-toolchain@stable
      - if: matrix.p == 'linux'
        run: sudo apt-get update && sudo apt-get install -y libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf libgtk-3-dev rpm
      - run: npm install
      - run: npx tauri icon icon.png
      - run: npx tauri build --bundles \${{ matrix.b }}${c.debug?" --debug":""}`,g:"src-tauri/target/**/bundle/**"},
   neutralino:{s:`      - shell: bash
        run: |
          mkdir -p resources && cp -r web/. resources/ && cp icon.png resources/icon.png
          npx -y @neutralinojs/neu@latest update
          npx -y @neutralinojs/neu@latest build --release`,g:"dist/**"},
   nwjs:{s:`      - run: npm install
      - shell: bash
        run: mkdir -p nwapp && cp -r web nwapp/web
      - run: npx nwbuild --mode=build --glob=false --srcDir=nwapp --outDir=dist --platform=\${{ matrix.p }} --arch=x64 --version=latest`,g:"dist/**"}
  }[c.rt];
  return `name: HKA Desktop
on: workflow_dispatch
jobs:
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Siapkan web
        shell: bash
        run: |
          set -e
          mkdir -p app web
          unzip -q src.zip -d app
          cd app
${build}
          cd ..
          test -f web/index.html || { echo "web/index.html tidak ada"; exit 1; }
      - uses: actions/upload-artifact@v4
        with:
          name: web
          path: web
  pack:
    needs: web
    strategy:
      fail-fast: false
      matrix:
        include: ${J(mat)}
    runs-on: \${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with:
          name: web
          path: web
      - uses: actions/setup-node@v4
        with:
          node-version: 20
${RT.s}
      - uses: actions/upload-artifact@v4
        with:
          name: desktop-\${{ matrix.p }}-${c.rt}
          path: ${RT.g}
          if-no-files-found: error
`;
}

// ---------- Klien GitHub (token milik pengguna, tidak disimpan di mana pun) ----------
const API="https://api.github.com";
const hdr=T=>({Accept:"application/vnd.github+json",Authorization:"Bearer "+T,"X-GitHub-Api-Version":"2022-11-28"});
async function gh(p,T,o={}){
  const r=await fetch(API+p,{...o,headers:{...hdr(T),...o.headers}});
  if(!r.ok){let m="";try{m=(await r.json()).message}catch{}throw Error("GitHub "+r.status+(m?": "+m:""))}
  r._j=r.status===204?null:await r.json();return r;
}
const b64=u=>{let s="";for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(s)};
async function push(T,c,files,pub,P){
  const u=await gh("/user",T),sc=u.headers.get("x-oauth-scopes");
  if(sc!==null&&!/\bworkflow\b/.test(sc))throw Error("Token butuh scope repo dan workflow.");
  const me=u._j.login,rn="hka-"+c.slug+"-desktop";let R=me+"/"+rn;
  P("Menyiapkan repo "+R+(pub?" (publik)":" (privat)")+"...");
  let repo;
  try{repo=(await gh("/user/repos",T,{method:"POST",body:J({name:rn,private:!pub,auto_init:true,description:"Dibuat oleh HKA Builder"})}))._j}
  catch(e){if(!/422/.test(e.message))throw e;repo=(await gh("/repos/"+R,T))._j}
  const br=repo.default_branch||"main";
  P("Mengunggah "+files.size+" file...");
  const tree=[];
  for(const[path,data]of files){const b=await gh("/repos/"+R+"/git/blobs",T,{method:"POST",body:J({content:b64(data),encoding:"base64"})});tree.push({path,mode:"100644",type:"blob",sha:b._j.sha})}
  const base=(await gh("/repos/"+R+"/git/ref/heads/"+br,T))._j.object.sha;
  const t=(await gh("/repos/"+R+"/git/trees",T,{method:"POST",body:J({tree})}))._j.sha;
  const cm=(await gh("/repos/"+R+"/git/commits",T,{method:"POST",body:J({message:"HKA Builder "+new Date().toISOString(),tree:t,parents:[base]})}))._j.sha;
  await gh("/repos/"+R+"/git/refs/heads/"+br,T,{method:"PATCH",body:J({sha:cm,force:true})});
  P("Memulai build di GitHub Actions...");
  for(let i=0;;i++){try{await gh("/repos/"+R+"/actions/workflows/desktop.yml/dispatches",T,{method:"POST",body:J({ref:br})});break}catch(e){if(i>=8)throw e;await sleep(3000)}}
  return{R,sha:cm};
}
async function watch(T,R,sha,draw){
  let run=null;
  for(let i=0;i<900;i++){
    const rs=(await gh("/repos/"+R+"/actions/runs?head_sha="+sha+"&per_page=5",T))._j.workflow_runs;
    run=rs&&rs[0];
    if(run){
      const jobs=(await gh("/repos/"+R+"/actions/runs/"+run.id+"/jobs?per_page=30",T))._j.jobs;
      draw(run,jobs);
      if(run.status==="completed"){const arts=run.conclusion==="success"?(await gh("/repos/"+R+"/actions/runs/"+run.id+"/artifacts",T))._j.artifacts:[];return{run,jobs,arts}}
    }
    await sleep(6000);
  }
  throw Error("Build lebih dari 90 menit, dihentikan menunggu. Cek di GitHub.");
}

// ---------- UI (putih-biru glass) ----------
const CSS=`#dsk{--b:#2563eb;--t:#0b2447;position:relative;margin:1rem 0;padding:1rem;border-radius:20px;color:var(--t);border:1px solid rgba(96,165,250,.4);
 background:radial-gradient(rgba(37,99,235,.13) 1px,transparent 1.5px) 0 0/16px 16px,linear-gradient(135deg,rgba(255,255,255,.92),rgba(219,234,254,.9) 55%,rgba(239,246,255,.92));
 backdrop-filter:blur(14px);box-shadow:0 10px 34px rgba(37,99,235,.18),0 0 0 4px rgba(96,165,250,.08)}
#dsk h3,#dsk h4{margin:.2rem 0 .5rem;color:var(--t)}#dsk label,#dsk small,#dsk p{color:var(--t)}#dsk small{opacity:.75}
#dsk .g{display:grid;grid-template-columns:repeat(auto-fit,minmax(8.5rem,1fr));gap:.6rem}
#dsk input:not([type=checkbox]),#dsk select{width:100%;box-sizing:border-box;padding:.55rem .7rem;border-radius:12px;border:1px solid rgba(37,99,235,.3);background:rgba(255,255,255,.85);color:var(--t);font:inherit;transition:box-shadow .2s,border-color .2s}
#dsk input:focus,#dsk select:focus{outline:0;border-color:var(--b);box-shadow:0 0 0 4px rgba(59,130,246,.25)}
#dsk .c{display:flex;align-items:center;gap:.5rem;margin:.2rem 0;font-weight:500}#dsk .c input{accent-color:var(--b);width:1.1rem;height:1.1rem}
#dsk button{padding:.65rem 1rem;border-radius:12px;border:1px solid rgba(37,99,235,.35);background:rgba(255,255,255,.8);color:var(--t);font:600 .95rem system-ui;cursor:pointer;transition:transform .15s,box-shadow .2s,background .2s}
#dsk button:hover{transform:translateY(-1px);box-shadow:0 6px 16px rgba(37,99,235,.22)}#dsk button:active{transform:scale(.97)}
#dsk .go{background:linear-gradient(135deg,#60a5fa,#2563eb);color:#fff;border:0;box-shadow:0 6px 22px rgba(37,99,235,.4)}
#dsk .info{margin:.6rem 0;padding:.6rem .8rem;border-radius:12px;background:rgba(255,255,255,.7);border:1px solid rgba(96,165,250,.35)}#dsk .info.bad{border-color:#e11d48;background:rgba(255,228,230,.8)}
#dsk ul{list-style:none;margin:.5rem 0;padding:0;display:grid;gap:.4rem}#dsk li{padding:.5rem .7rem;border-radius:12px;background:rgba(255,255,255,.75);border-left:4px solid #94a3b8}
#dsk li[data-s=run]{border-color:var(--b);animation:dp 1.4s ease-in-out infinite}#dsk li[data-s=ok]{border-color:#16a34a}#dsk li[data-s=fail]{border-color:#e11d48}
#dsk a{color:var(--b);font-weight:600}@keyframes dp{50%{box-shadow:0 0 14px rgba(59,130,246,.45)}}
@media(prefers-reduced-motion:reduce){#dsk *{animation:none!important;transition:none!important}}`;
const ck=(i,t,on)=>`<label class="c"><input type="checkbox" id="${i}"${on?" checked":""}>${t}</label>`;
const nf=(i,t,v)=>`<div><label for="${i}">${t}</label><input id="${i}" type="number" min="0" inputmode="numeric"${v?` value="${v}"`:""}></div>`;
const PANEL=`<h3>Desktop</h3><p><small>Build gratis di GitHub Actions (Windows, macOS, Linux). Kode project berjalan di server GitHub, bukan di sini.</small></p>
<h4>1. Project</h4><div class="g"><div><label for="d_zip">ZIP project</label><input id="d_zip" type="file" accept=".zip"></div><div><label for="d_dir">Folder project</label><input id="d_dir" type="file" webkitdirectory multiple></div></div>
<small>Atau pakai file HTML/ZIP di langkah 1. Terdeteksi otomatis: HTML, React, Vue, Svelte, Angular, Next.js (export), Nuxt, Astro, Vite, Webpack.</small><div id="d_info" class="info" role="status">Belum ada project.</div>
<h4>2. Mesin dan target</h4><div class="g"><div><label for="d_rt">Mesin</label><select id="d_rt"><optgroup label="Utama"><option value="electron">Electron (luas, besar)</option><option value="tauri">Tauri (ringan, Rust)</option></optgroup><optgroup label="Alternatif"><option value="neutralino">Neutralinojs</option><option value="nwjs">NW.js</option></optgroup></select></div><div><label for="d_mode">Mode</label><select id="d_mode"><option value="production">Production</option><option value="debug">Debug</option></select></div></div>
<div>${ck("d_win","Windows (.exe, .msi)",1)}${ck("d_mac","macOS (.app, .dmg)",1)}${ck("d_lin","Linux (.AppImage, .deb)",1)}${ck("d_msi","Buat juga .msi (Windows)",1)}</div><small id="d_rtn"></small>
<h4>3. Jendela</h4><div class="g">${nf("d_w","Lebar",1100)}${nf("d_h","Tinggi",720)}${nf("d_mw","Lebar min",320)}${nf("d_mh","Tinggi min",240)}${nf("d_x","Posisi X (kosong = tengah)")}${nf("d_y","Posisi Y")}</div>
<div class="g"><div>${ck("d_resz","Bisa diubah ukuran",1)}${ck("d_max","Mulai maksimal")}${ck("d_min","Mulai diminimalkan")}${ck("d_full","Mulai layar penuh (F11 untuk ganti)")}</div><div>${ck("d_frame","Tanpa bingkai (frameless)")}${ck("d_tb","Title bar kustom")}${ck("d_cmp","Mode ringkas")}${ck("d_top","Selalu di atas")}</div></div>
<div><label for="d_spl">Splash screen (opsional, PNG)</label><input id="d_spl" type="file" accept="image/png,image/jpeg"></div>
<h4>4. Build di GitHub</h4><p><small>Butuh token GitHub (scope repo + workflow). <a href="https://github.com/settings/tokens/new?scopes=repo,workflow&description=HKA%20Builder" target="_blank" rel="noopener noreferrer">Buat token</a>. Token hanya dipakai di browser ini dan tidak disimpan.</small></p>
<div><label for="d_tok">Token GitHub</label><input id="d_tok" type="password" autocomplete="off"></div>${ck("d_pub","Repo publik (menit build gratis tanpa batas; kode terlihat publik)")}
<p><button type="button" class="go" id="d_go">Buat Desktop</button></p><ul id="d_jobs" aria-live="polite"></ul><div id="d_res"></div>`;
const NOTE={electron:"Ikon via electron-icon-builder. Title bar kustom, splash, dan F11 hanya di Electron.",tauri:"Rust dipasang otomatis di cloud. Title bar kustom, splash, F11, mulai-minimal belum didukung (frameless saja).",neutralino:"Satu job Linux menghasilkan semua OS (zip, bukan installer). Fitur jendela terbatas.",nwjs:"Hasil berupa folder/zip, bukan installer. Fitur jendela terbatas; mulai-maksimal dan F11 belum didukung."};
const info=(t,bad)=>{const e=$("d_info");e.textContent=t;e.className="info"+(bad?" bad":"")};
async function load(fn){
  try{info("Membaca project...");PRJ=await detect(await fn());
    info("Terdeteksi: "+PRJ.fw.join(" + ")+" | "+PRJ.files.length+" file | "+(PRJ.build?"build: "+PRJ.build:"tanpa build")+(PRJ.err?"\nTIDAK KOMPATIBEL: "+PRJ.err:""),!!PRJ.err)}
  catch(e){PRJ=null;info(e.message,1)}
}
function ui(){
  if($("dsk"))return;
  const st=document.createElement("style");st.textContent=CSS;document.head.append(st);
  const d=document.createElement("div");d.id="dsk";d.innerHTML=PANEL;
  document.querySelectorAll("main section")[2].querySelector("h2").after(d);
  $("d_zip").onchange=e=>e.target.files[0]&&load(()=>fromZip(e.target.files[0]));
  $("d_dir").onchange=e=>e.target.files.length&&load(()=>fromDir(e.target.files));
  $("d_rt").onchange=()=>{$("d_rtn").textContent=NOTE[$("d_rt").value]};$("d_rt").onchange();
  $("d_go").onclick=run;
}
const ST={queued:"antre",in_progress:"berjalan",completed:"selesai",waiting:"menunggu",pending:"menunggu"};
function draw(run,jobs){
  const ul=$("d_jobs");ul.replaceChildren(...jobs.map(j=>{
    const li=document.createElement("li"),s=j.status==="completed"?(j.conclusion==="success"?"ok":"fail"):j.status==="in_progress"?"run":"wait";li.dataset.s=s;
    const cur=(j.steps||[]).find(x=>x.status==="in_progress"),done=(j.steps||[]).filter(x=>x.status==="completed").length;
    li.textContent=j.name+": "+(j.status==="completed"?(j.conclusion==="success"?"berhasil":"GAGAL ("+j.conclusion+")"):(ST[j.status]||j.status)+(cur?" | "+cur.name:"")+(j.steps&&j.steps.length?" ("+done+"/"+j.steps.length+")":""));return li}));
}
async function run(){
  if(busy)return;const st=$("st"),res=$("d_res");res.textContent="";$("d_jobs").textContent="";
  try{
    if(!PRJ){const f=$("html").files[0];if(!f)throw Error("Pilih project: ZIP, folder, atau file HTML.");await load(()=>/\.zip$/i.test(f.name)?fromZip(f):fromHtml(f))}
    if(!PRJ)throw Error("Project belum valid.");if(PRJ.err)throw Error(PRJ.err);
    const c=cfg();
    if(!c.name)throw Error("Nama aplikasi masih kosong.");
    if(!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(c.id))throw Error("Package ID salah. Contoh: com.saya.catatan");
    if(!c.os.length)throw Error("Pilih minimal satu OS.");
    const T=$("d_tok").value.trim();if(!T)throw Error("Token GitHub belum diisi.");
    busy=true;$("d_go").disabled=true;
    const P=t=>{st.textContent=t;info(t)},src=new Blob(zip(PRJ.files));
    if(src.size>MAXZ)throw Error("ZIP sumber lebih dari "+MAXZ/1e6+" MB.");
    P("Menyusun project...");
    const F=gen(c,await png($("icon").files[0],c.name),c.splash&&c.rt==="electron"?await png($("d_spl").files[0],c.name,512):null);
    F.set("src.zip",new Uint8Array(await src.arrayBuffer()));F.set(".github/workflows/desktop.yml",te.encode(workflow(c,PRJ)));
    const{R,sha}=await push(T,c,F,$("d_pub").checked,P);
    P("Build berjalan. Boleh tutup layar, tapi jangan tutup tab ini.");
    const r=await watch(T,R,sha,draw);draw(r.run,r.jobs);
    const ok=r.run.conclusion==="success"&&r.arts.length>0;
    if(ok){st.textContent="Build BERHASIL. "+r.arts.length+" hasil siap diunduh.";info(st.textContent);
      res.append(...r.arts.map(a=>{const e=document.createElement("a");e.href="https://github.com/"+R+"/actions/runs/"+r.run.id+"/artifacts/"+a.id;e.target="_blank";e.rel="noopener noreferrer";e.textContent="Unduh "+a.name+" ("+Math.round(a.size_in_bytes/1048576*10)/10+" MB)";const p=document.createElement("p");p.append(e);return p}));
      const n=document.createElement("small");n.textContent="Unduh butuh login GitHub di browser yang sama. File berupa ZIP berisi installer.";res.append(n)}
    else{const bad=r.jobs.filter(j=>j.conclusion==="failure").map(j=>j.name+" > "+((j.steps||[]).find(s=>s.conclusion==="failure")||{}).name);
      st.textContent="Build GAGAL ("+r.run.conclusion+")"+(bad.length?": "+bad.join("; "):r.run.conclusion==="success"?": tidak ada file hasil":"")+".";info(st.textContent,1);
      const a=document.createElement("a");a.href=r.run.html_url;a.target="_blank";a.rel="noopener noreferrer";a.textContent="Buka log lengkap di GitHub";res.append(a)}
  }catch(e){st.textContent="Desktop gagal: "+e.message;info(e.message,1)}
  busy=false;if($("d_go"))$("d_go").disabled=false;
}
window.hkaDesk={ui,run,_t:{norm,detect,gen,workflow,clean,cfg}};
})();
