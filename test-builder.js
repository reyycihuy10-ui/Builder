(()=>{
const g=i=>document.getElementById(i),q=s=>document.querySelector(s),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const P=document.createElement("div");P.id="tpanel";P.setAttribute("role","dialog");P.setAttribute("aria-label","Tes builder");
P.style.cssText="position:fixed;inset:0;z-index:99999;overflow:auto;padding:1rem;background:var(--bg,#fff);color:var(--fg,#111);font:16px/1.5 system-ui,sans-serif";
P.innerHTML='<h1 style="font-size:1.3rem;margin:.2rem 0">Tes Builder</h1><p>Berjalan di halaman ini (tanpa iframe, jalan juga dari file://). Buka builder dalam keadaan baru. Tes membuat satu proyek "tes-otomatis" di Langkah 4, hapus sendiri setelahnya. Muat ulang halaman setelah selesai.</p><button type="button" id="trun" style="min-height:48px;padding:.5rem 1rem">Jalankan tes</button> <button type="button" id="tclose" style="min-height:48px;padding:.5rem 1rem">Tutup dan muat ulang</button><p id="tsum" role="status" style="font-weight:700">Belum dijalankan.</p><ul id="tres" aria-label="Hasil tes" style="padding:0;list-style:none;font:600 14px/1.6 monospace"></ul>';
document.body.append(P);
const res=P.querySelector("#tres"),sum=P.querySelector("#tsum");let pass=0,fail=0;
const add=(c,n,x)=>{c?pass++:fail++;const l=document.createElement("li");l.style.cssText="overflow-wrap:anywhere;color:"+(c?"var(--lo,#0a6b2d)":"var(--le,#a4161a)");l.textContent=(c?"OK    ":"GAGAL ")+n+(x?" | "+x:"");res.append(l)};
async function until(f,ms){const t=Date.now();while(Date.now()-t<ms){try{if(f())return true}catch{}await sleep(100)}return false}
function setFiles(sel,files){const el=q(sel),dt=new DataTransfer();for(const [n,c,t] of files)dt.items.add(new File([c],n,{type:t||"text/plain"}));el.files=dt.files;el.dispatchEvent(new Event("change",{bubbles:true}))}
P.querySelector("#tclose").onclick=()=>{location.hash="";location.reload()};
P.querySelector("#trun").onclick=async function(){
  res.replaceChildren();pass=fail=0;this.disabled=true;sum.textContent="Berjalan...";
  const oc=window.confirm,errs=[],onE=e=>errs.push(e.message);window.addEventListener("error",onE);window.confirm=()=>true;
  try{
    const nm=[...document.querySelectorAll(".brwb")].map(x=>x.textContent.trim());
    add(nm[0]==="Chrome","Chrome paling awal",nm.slice(0,5).join(", "));
    add(nm.at(-1)==="Bawaan sistem","Bawaan sistem paling akhir",nm.slice(-3).join(", "));
    for(const p of ["org.mozilla.firefox","com.android.chrome","com.brave.browser"])q('.brwb[data-p="'+p+'"]').click();
    add(g("brw").value==="org.mozilla.firefox,com.android.chrome,com.brave.browser","urutan klik jadi urutan config",g("brw").value);
    add(q('.brwb[data-p="org.mozilla.firefox"]').dataset.n==="1"&&q('.brwb[data-p="com.brave.browser"]').dataset.n==="3","angka prioritas tampil");
    q('.brwb[data-p="org.mozilla.firefox"]').click();
    add(!q('.brwb[data-p="org.mozilla.firefox"]').dataset.n&&q('.brwb[data-p="com.android.chrome"]').dataset.n==="1","angka bergeser saat batal pilih");
    q('.brwb[data-p="com.android.chrome"]').click();q('.brwb[data-p="com.brave.browser"]').click();
    const a=await (async()=>{const i=new Image();i.src=BI["com.ecosia.android"];await i.decode();const c=document.createElement("canvas");c.width=i.width;c.height=i.height;const x=c.getContext("2d");x.drawImage(i,0,0);return [x.getImageData(0,0,1,1).data[3],x.getImageData(i.width>>1,i.height>>1,1,1).data[3]]})();
    add(a[0]===0&&a[1]===255,"ikon Ecosia: pojok transparan, tengah solid",a.join("/"));
    add(typeof APK==="string"&&APK.length>1e6,"template-apk-data.js termuat");
    add(g("go").textContent.trim()==="Buat APK","tombol awal: Buat APK");
    g("name").value="tes-otomatis";g("name").dispatchEvent(new Event("input"));
    setFiles("#html",[["t1.html","<!doctype html><title>t</title><h1>satu</h1>","text/html"]]);await sleep(300);
    g("go").click();
    const done=await until(()=>/^(Selesai|Gagal|DIBLOKIR)/.test(g("st").textContent),180000);
    add(done&&/^Selesai/.test(g("st").textContent),"build selesai",g("st").textContent.slice(0,70));
    add(g("go").textContent.trim()==="Update APK","tombol berubah: Update APK");
    const rows=document.querySelectorAll("#blive .ll").length;
    add(rows>0&&!q("#blive .lempty"),"log realtime di langkah 3 terisi",rows+" baris");
    add(document.querySelectorAll("#out a").length===1,"link unduh APK muncul");
    q("details:has(#eadd)").open=true;
    setFiles("#eadd",[["a.css","body{color:red}"],["s.js","console.log(1)"]]);
    const li=()=>[...document.querySelectorAll("#flist li")];
    await until(()=>li().length===3,3000);
    add(li().length===3,"daftar file: 3 item",li().map(x=>x.firstChild.textContent).join(" ; "));
    add(!li().find(x=>/index\.html/.test(x.textContent)).querySelector("button"),"file utama tanpa tombol Hapus");
    add(li().filter(x=>x.querySelector("button")).length===2,"file tambahan punya tombol Hapus");
    setFiles("#html",[["baru.html","<!doctype html><title>t</title><h1>dua</h1>","text/html"]]);await sleep(600);
    const h=await (async()=>{const l=await entries(),e=l.find(x=>x.name==="index.html");return new TextDecoder().decode(await inflateCap(e,e.size))})();
    add(li().length===3&&h.includes("dua"),"ganti HTML utama: terupdate, file tambahan tetap");
    li().find(x=>/a\.css/.test(x.textContent)).querySelector("button").click();await until(()=>li().length===2,3000);
    add(li().length===2&&!li().some(x=>/a\.css/.test(x.textContent)),"hapus a.css");
    li().find(x=>/s\.js/.test(x.textContent)).querySelector("button").click();await until(()=>li().length===0,3000);
    add(li().length===0,"sisa file utama: daftar disembunyikan");
    // fitur tambahan
    document.querySelectorAll("details").forEach(x=>x.open=true);
    add(g("tpls").options.length===6,"template tersedia (5)",g("tpls").options.length-1+" template");
    g("tpls").value="chatbot";g("tplgo").click();await sleep(300);
    add(q("#html").files[0]?.name==="index.html"&&g("smn").checked&&g("smi").value.split("\n").length===4,"template Chatbot: HTML terisi, menu teks menyala");
    g("hkode").value="<!doctype html><h1>kode saya</h1>";g("hkgo").click();await sleep(200);
    add((await q("#html").files[0].text()).includes("kode saya"),"tulis kode HTML langsung");
    const secs=[...document.querySelectorAll("section")];
    add(secs[0].contains(g("tplbox"))&&secs[1].contains(g("ftbox")),"lokasi: template di langkah 1, fitur tambahan di langkah 2");
    add(g("smp").options.length===5,"template bar aksi tersedia (5)");
    g("smi").value="";g("smlb").value="Tanya AI";g("smak").value="event";g("smarg").value="tanya";g("smadd").click();
    g("smlb").value="Arti";g("smak").value="url";g("smarg").value="https://kamus.test/?q={teks}";g("smadd").click();
    g("smlb").value="Salin";g("smak").value="salin";g("smadd").click();
    add(g("smi").value==="Tanya AI | event:tanya\nArti | url:https://kamus.test/?q={teks}\nSalin | salin","editor bar aksi: tambah 3 tombol",g("smst").textContent);
    add(g("smcode").value.includes('aksi === "tanya"'),"kode HTML penerima aksi dibuat");
    g("smlb").value="Bad";g("smak").value="url";g("smarg").value="javascript:alert(1)";g("smadd").click();
    add(/diawali http/.test(g("smst").textContent)&&!g("smi").value.includes("Bad"),"URL non-http ditolak");
    let pe="";try{parseSel("A|rm -rf")}catch(e){pe=e.message}
    add(/tidak valid/.test(pe)&&parseSel("Tanya|event:tanya\nSalin|salin").length===2,"menu teks: aksi dicek");
    g("acm").value="custom";g("acc").value="#d41f28";g("smn").checked=true;g("ofl").checked=true;g("qrs").checked=true;g("upu").value="https://contoh.com/versi.json";
    const fc=featCfg();
    add(fc.acc==="#d41f28"&&fc.sel&&fc.ofl&&fc.qr&&fc.upd&&fc.upd.url.startsWith("https://"),"konfigurasi fitur terbentuk",Object.keys(fc).join(","));
    const inj=extra();
    add(inj.includes("hka:teks")&&inj.includes("HKA_QR")&&inj.includes("hka-v1"),"script fitur disisipkan ke halaman app");
    g("acm").value="auto";g("ofl").checked=false;g("qrs").checked=false;g("upu").value="";
    add(document.querySelectorAll("#stechg .tgb").length===7&&document.querySelectorAll("#sdbg .tgb").length===4,"bahasa (7) dan database (4) tersedia");
    q("#stechg [data-t=nodejs]").click();q("#sdbg [data-t=mongodb]").click();
    const sf=srvFiles();
    add(sf[0][0]==="server.js"&&sf[0][1].includes("mongodb")&&sf[1][1].includes('"mongodb"')&&sf[2][1].includes("MONGO_URL"),"file server sesuai bahasa dan database");
    g("ssrv").checked=true;g("surl").value="https://contoh.com";
    add(extra().includes("HKA_SERVER")&&extra().includes(g("stok").value),"klien server dan log disisipkan");
    g("ssrv").checked=false;g("surl").value="";q("#stechg [data-t=nodejs]").click();q("#sdbg [data-t=mongodb]").click();
    // fitur Android: keystore sendiri, ikon adaptif, App Links, update dalam app
    {
      const v2=template().some(f=>f.name==="assets/hka2.txt");
      add(g("dl").disabled===!v2&&g("upi").disabled===!v2&&g("icm").disabled===!v2&&(v2||g("old5").textContent!==""),v2?"template baru: fitur Android baru aktif":"template lama: fitur baru nonaktif dengan pesan");
      const k=await getKey(),pem=(l,b)=>"-----BEGIN "+l+"-----\n"+btoa(String.fromCharCode(...b))+"\n-----END "+l+"-----";
      const pk=new Uint8Array(await crypto.subtle.exportKey("pkcs8",await crypto.subtle.importKey("jwk",k.jwk,ALG,true,["sign"])));
      const o=await ownKey(pem("PRIVATE KEY",pk),pem("CERTIFICATE",new Uint8Array(k.cert)));
      add(hex(new Uint8Array(o.pub))===hex(new Uint8Array(k.pub))&&o.cert.length===k.cert.length,"keystore sendiri: PEM dan sertifikat terbaca");
      const gk=await crypto.subtle.generateKey(ALG,true,["sign","verify"]),bad=new Uint8Array(await crypto.subtle.exportKey("pkcs8",gk.privateKey));
      let ke="";try{await ownKey(pem("PRIVATE KEY",bad),pem("CERTIFICATE",new Uint8Array(k.cert)))}catch(e){ke=e.message}
      add(/tidak cocok/.test(ke),"keystore sendiri: kunci dan sertifikat beda ditolak",ke);
      await keyUi();add(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(g("kfp").textContent),"sidik jari SHA-256 sertifikat tampil");
      const cv=document.createElement("canvas");cv.width=cv.height=100;const cx=cv.getContext("2d");cx.fillStyle="#336699";cx.fillRect(0,0,100,100);cx.fillStyle="#fff";cx.fillRect(40,40,20,20);
      const png=new File([await new Promise(r=>cv.toBlob(r,"image/png"))],"i.png",{type:"image/png"});
      g("icm").value="auto";const ad=await adaptive(png);
      const im=await createImageBitmap(new Blob([ad.fg])),c2=document.createElement("canvas");c2.width=c2.height=432;const x2=c2.getContext("2d");x2.drawImage(im,0,0);
      add(im.width===432&&x2.getImageData(2,2,1,1).data[3]===0&&x2.getImageData(216,216,1,1).data[3]===255,"ikon adaptif: 432 px, tepi transparan, tengah solid");
      add(ad.bg==="#336699","ikon adaptif: latar otomatis dari warna tepi",ad.bg);
      g("icm").value="white";add((await adaptive(png)).bg==="#ffffff","ikon adaptif: latar putih");
      g("icm").value="custom";g("icc").value="#102030";add((await adaptive(png)).bg==="#102030","ikon adaptif: latar pilihan sendiri");g("icm").value="auto";
      const ar=new Uint8Array([1,0xd9,0xc8,0xb7,0xff,2]);
      add(setColor(ar,[0xd9,0xc8,0xb7,0xff],"#112233")&&ar[1]===0x33&&ar[2]===0x22&&ar[3]===0x11&&!setColor(new Uint8Array(8),[0xd9,0xc8,0xb7,0xff],"#112233"),"warna latar ikon: tulis ke resources.arsc, tolak jika penanda hilang");
      const mf=template().find(f=>f.name==="AndroidManifest.xml"),mc={data:await inflate(mf),crc:0};
      let sbOk=false,sbBad="";try{setBool(mc,"activity-alias","enabled",true,"ShareAlias");sbOk=true}catch{}
      try{setBool(mc,"activity-alias","enabled",true,"AliasTidakAda")}catch(e){sbBad=e.message}
      add(sbOk&&/AliasTidakAda/.test(sbBad),"setBool: activity-alias dipilih menurut nama");
      g("dl").checked=true;g("dld").value="https://Contoh.com/halaman?x=1";add(dlHost()==="contoh.com","App Links: domain dirapikan");
      g("dld").value="bukan domain";let de="";try{dlHost()}catch(e){de=e.message}add(/Domain App Links salah/.test(de),"App Links: domain salah ditolak");
      g("dld").value="contoh.com";g("dlgo").disabled=false;g("dlgo").click();await until(()=>!g("dlj").hidden,5000);
      let aj=[];try{aj=JSON.parse(g("dlj").value)}catch{}
      add(aj[0]?.target?.package_name===g("pkg").value.trim()&&/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(aj[0]?.target?.sha256_cert_fingerprints?.[0]||""),"assetlinks.json: package dan sidik jari");
      g("dl").checked=false;g("dld").value="";g("dlj").hidden=true;
      g("upu").value="https://contoh.com/versi.json";g("upi").checked=true;
      add(featCfg().upd.inapp===1,"update dalam app: masuk konfigurasi");
      // banner: tombol Unduh dan pasang memanggil HKA.pasangUpdate dan menampilkan progres
      const oF=window.fetch,oH=window.HKA;let called="";
      window.HKA={pasangUpdate:u=>{called=u;return true},buka(){}};
      window.fetch=()=>Promise.resolve(new Response(JSON.stringify({code:99,versi:"9.9",url:"https://contoh.com/app.apk"})));
      try{localStorage.removeItem("hkaUpdNo")}catch{}
      HKA_FEAT({upd:{url:"https://contoh.com/versi.json",c:1,inapp:1}});
      const bn=await until(()=>[...document.querySelectorAll("[role=alert] button")].some(b=>/Unduh dan pasang/.test(b.textContent)),6000);
      const bb=[...document.querySelectorAll("[role=alert] button")].find(b=>/Unduh dan pasang/.test(b.textContent));
      if(bb)bb.click();
      window.dispatchEvent(new CustomEvent("appunduh",{detail:{s:"unduh",p:40,pesan:""}}));
      const bt=bb?.parentNode?.querySelector("span")?.textContent||"";
      window.dispatchEvent(new CustomEvent("appunduh",{detail:{s:"gagal",p:0,pesan:"package APK beda"}}));
      const bt2=bb?.parentNode?.querySelector("span")?.textContent||"";
      add(bn&&called==="https://contoh.com/app.apk"&&/40%/.test(bt)&&/package APK beda/.test(bt2)&&!bb.disabled,"banner update: unduh dan pasang, progres, pesan gagal",called+" | "+bt+" | "+bt2);
      bb?.parentNode?.remove();window.fetch=oF;if(oH)window.HKA=oH;else delete window.HKA;
      g("upi").checked=false;g("upu").value="";
    }
    add(errs.length===0,"tanpa error JS",errs.join("; "));
  }catch(e){add(false,"tes berhenti",e.message)}
  window.confirm=oc;window.removeEventListener("error",onE);
  sum.textContent=fail?"Ada "+fail+" yang gagal dari "+(pass+fail)+".":"Semua "+pass+" tes lolos.";this.disabled=false;
};
})();
