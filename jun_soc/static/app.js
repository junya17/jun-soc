"use strict";
const $=id=>document.getElementById(id);
const fmt=n=>Number(n).toLocaleString("ja-JP");
const names={"security-box":"Security Box","wifi-lab":"Wi-Fi Lab","security-auditor":"Security Auditor","ai-security":"AI Security"};
const stateLabels={new:"New",triage:"Triage",investigating:"Investigating",resolved:"Resolved",false_positive:"False positive"};
const transitions={new:["new","triage","investigating","false_positive"],triage:["triage","investigating","resolved","false_positive"],investigating:["investigating","triage","resolved","false_positive"],resolved:["resolved","new"],false_positive:["false_positive","new"]};
let token="", summary=null, caseData=null, cursor=null, selected=null, timer=null, liveTimer=null, busy=false, page="overview", generation=0;
function el(tag, text, cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n}
function badge(sev){return el("span",sev.toUpperCase(),"badge sev-"+sev)}
function status(s){$("status").textContent=s}
function time(s){return s?new Date(s).toLocaleString("ja-JP",{timeZone:"Asia/Tokyo",hour12:false}):"—"}
async function api(path,method="GET",body){
  const opts={method,headers:{Authorization:"Bearer "+token},cache:"no-store",credentials:"same-origin"};
  if(method==="POST"){opts.headers["Content-Type"]="application/json";opts.body=JSON.stringify(body)}
  const r=await fetch(path,opts);const data=await r.json();
  if(!r.ok)throw Error(data.error||"Request failed");
  return data;
}
function stopAuto(){if(timer)clearInterval(timer);timer=null;$("auto").setAttribute("aria-pressed","false");$("auto").textContent="自動生成を開始"}
function lock(){stopAuto();if(liveTimer)clearInterval(liveTimer);liveTimer=null;generation++;token="";summary=null;caseData=null;selected=null;cursor=null;$("app").hidden=true;$("login").hidden=false;$("token").value="";$("login-error").textContent="";$("token").focus()}
$("login-form").addEventListener("submit",async e=>{e.preventDefault();token=$("token").value.trim();$("login-error").textContent="";try{await refresh();$("login").hidden=true;$("app").hidden=false;$("token").value="";if(summary.mode==="live"){liveTimer=setInterval(()=>run(()=>refresh(true)),5000);}}catch(err){token="";$("login-error").textContent=err.message}});
$("lock").onclick=lock;
async function refresh(background=false){const g=generation;const [s,c]=await Promise.all([api("/api/v1/summary"),api("/api/v1/cases")]);if(g!==generation)return;summary=s;caseData=c;renderSummary();renderCases();if(page==="events"&&!background)await loadEvents(true);$("clock").textContent=time(s.as_of)+" JST"}
function svg(tag,attrs){const n=document.createElementNS("http://www.w3.org/2000/svg",tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);return n}
function chart(hist){
 const host=$("chart");host.replaceChildren();const width=640,height=165,top=10,bottom=140,step=width/24,max=Math.max(1,...hist.map(x=>x.count));const s=svg("svg",{viewBox:"0 0 "+width+" "+height,preserveAspectRatio:"none","aria-hidden":"true"});
 for(const f of [0,.25,.5,.75,1])s.append(svg("line",{x1:0,x2:width,y1:top+(bottom-top)*f,y2:top+(bottom-top)*f,stroke:"#293c50","stroke-dasharray":"3 4"}));
 hist.forEach((x,i)=>{const h=x.count?Math.max(2,(bottom-top)*x.count/max):0;const r=svg("rect",{x:i*step+3,y:bottom-h,width:step-7,height:h,rx:3,fill:i===23?"#80e5db":"#319eaa"});const title=svg("title",{});title.textContent=time(x.hour)+" JST: "+x.count;s.append(r);r.append(title);if(i%6===0){const t=svg("text",{x:i*step+2,y:158,fill:"#94a9bd","font-size":10});t.textContent=x.hour.slice(11,16);s.append(t)}});
 host.append(s);host.setAttribute("aria-label","24時間のイベント数: "+hist.map(x=>x.count).join(", "));
}
function ageLabel(when){
 const delta=Date.parse(summary?.as_of||new Date().toISOString())-Date.parse(when);
 return !Number.isFinite(delta)||delta<0?"時刻未確認":delta<=900000?"直近15分":"過去";
}
function renderSummary(){
 const s=summary;const live=s.mode==="live";
 $("mode-badge").textContent=live?"LIVE / SOURCE REPORTED":"DEMO ONLY";$("mode-badge").className=live?"badge live":"badge demo";
 $("mode-title").textContent=live?"ローカル連携・診断取り込みモード":"合成データモード";
 $("mode-description").textContent=live?"データの出所・攻撃の有無は未認証。合成DBとは分離。":"実際の攻撃・端末・ネットワーク監視ではありません。";
 $("side-mode").textContent=live?"Read-only sources / manual imports":"Simulation environment";
 $("chart-legend").textContent=live?"取得イベント（すべての種別）":"合成イベント（すべての種別）";
 for(const id of ["tick","auto","replay","demo-import"])$(id).hidden=live;
 $("wifi-panel").hidden=!live;$("correlation-panel").hidden=!live;$("audit-import").hidden=!live;$("ai-import").hidden=!live;$("ai-source-option").hidden=!live;if(!live&&$("source-filter").value==="ai-security")$("source-filter").value="all";
 $("source-subtitle").textContent=live?"読み取り専用・出所未認証":"模擬データ提供元";
 $("connected-count").textContent=s.sources.filter(x=>x.status==="active").length+" ACTIVE";
 if(live){renderWifi(s.wifi_series||[]);renderCorrelations(s.correlations);renderAuditReports(s.audit_reports);renderAIReports(s.ai_reports);}
 const a=s.counts.alert||0;const emptyLive=live&&s.total===0&&!s.sources.some(x=>x.last_success);$("observations").textContent=emptyLive?"—":fmt(s.counts.observation||0);$("alerts").textContent=emptyLive?"—":fmt(a);$("open-cases").textContent=emptyLive?"—":fmt(s.open_cases);$("ratio").textContent=s.review_ratio===null?"—":(s.review_ratio*100).toFixed(1)+"%";$("review-count").textContent=fmt(s.reviewed)+" / "+fmt(a)+" alerts";$("findings").textContent=live&&!s.audit_reports?.total&&!s.ai_reports?.total?"—":fmt(s.counts.finding||0);$("unverified").textContent=live&&!s.audit_reports?.total&&!s.ai_reports?.total?"—":fmt(s.unverified);chart(s.history);
 const sev=$("severity");sev.replaceChildren();for(const [k,color] of [["high","#ff8393"],["medium","#efc36d"],["low","#5dd6da"],["unknown","#94a9bd"]]){const n=s.severities[k]||0;const row=el("div",undefined,"severity-row");const bar=el("div",undefined,"bar-track");const g=svg("svg",{viewBox:"0 0 100 8",preserveAspectRatio:"none","aria-hidden":"true"});g.append(svg("rect",{x:0,y:0,width:a?100*n/a:0,height:8,fill:color}));bar.append(g);row.append(el("span",k.toUpperCase()),bar,el("span",fmt(n)));sev.append(row)}
 for(const id of ["source-preview","source-list"]){const host=$(id);host.replaceChildren();for(const x of s.sources){const row=el("div",undefined,"source-row");const left=el("div");left.append(el("strong",names[x.name]),el("small",fmt(x.events)+" events · last sample "+time(x.last_sample)));if(live){left.append(el("small","最終取得: "+time(x.last_success)),el("small",x.coverage||"" ));if(x.error)left.append(el("small",x.error));}const right=el("span",live?x.status.toUpperCase():"DEMO / NOT LIVE",x.status==="active"?"badge live":"badge demo");row.append(left,right);host.append(row)}}
}
function caseButton(c){const b=el("button",undefined,"case-row");b.type="button";const center=el("div");center.append(el("span",c.event.summary,"case-title"),el("small","#"+c.id+" · "+names[c.event.source]+" · "+time(c.event.observed_at)+" · "+ageLabel(c.event.observed_at),"case-sub"));b.append(badge(c.event.severity),center,el("span",stateLabels[c.state],"badge case-state"));b.onclick=()=>{go("queue");openCase(c.id)};return b}
function renderCases(){if(!caseData)return;const lanes=caseData.items;const open=c=>["new","triage","investigating"].includes(c.state);const p=$("queue-preview");p.replaceChildren();for(const c of lanes.filter(open).slice(0,5))p.append(caseButton(c));if(!p.children.length)p.append(el("p","表示できる未解決案件はありません。","muted"));const list=$("case-list");list.replaceChildren();const f=$("state-filter").value,age=$("age-filter").value;for(const c of lanes.filter(c=>(f==="all"||(f==="open"?open(c):c.state===f))&&(age==="all"||(age==="recent"?ageLabel(c.event.observed_at)==="直近15分":ageLabel(c.event.observed_at)==="過去"))))list.append(caseButton(c));if(!list.children.length)list.append(el("p","対象案件なし。","muted"));$("case-coverage").textContent="全 "+fmt(caseData.total)+" 件 · 直近優先・最大 "+fmt(caseData.limit)+" 件取得"}
$("state-filter").onchange=renderCases;$("age-filter").onchange=renderCases;
async function openCase(id){selected=id;const g=generation;try{const c=await api("/api/v1/cases/"+id);if(g!==generation||selected!==id)return;const d=$("detail");d.replaceChildren(el("h2","案件 #"+id),el("p",c.event.summary));const dl=el("dl");for(const [k,v] of [["状態",stateLabels[c.state]],["ソース",names[c.event.source]],["観測時刻",time(c.event.observed_at)+" · "+ageLabel(c.event.observed_at)],["イベントID",c.event_id],["ルール",c.event.rule_id],["証拠属性",c.event.verification+" / "+c.event.asset_id],["観測値",c.event.evidence?JSON.stringify(c.event.evidence):"—"]])dl.append(el("dt",k),el("dd",v));d.append(dl,el("p",c.event.mode==="live"?"ソースの報告値であり、実際の侵害を証明しません。":"合成イベントであり、実際の侵害を示しません。","notice"));const label=el("label","状態");label.htmlFor="case-state";const select=el("select");select.id="case-state";for(const st of transitions[c.state]){const o=el("option",stateLabels[st]);o.value=st;o.selected=st===c.state;select.append(o)}const nlabel=el("label","レビュー記録（秘密情報を入力しない）");nlabel.htmlFor="case-note";const note=el("textarea");note.id="case-note";note.maxLength=500;note.placeholder="確認した根拠と判断を記録";const save=el("button","レビューを保存","primary");save.onclick=async()=>{if(!note.value.trim()){status("レビュー記録を入力してください");return}await run(async()=>{await api("/api/v1/cases/"+id+"/actions","POST",{state:select.value,note:note.value});await refresh();await openCase(id);status("レビューを保存しました")})};d.append(label,select,nlabel,note,save,el("h3","調査履歴（直近100件）"));for(const action of c.actions){const row=el("div",undefined,"action");row.append(el("small",time(action.at)+" · "+stateLabels[action.state]),el("p",action.note));d.append(row)}}catch(e){status(e.message)}}
async function loadEvents(reset){const g=generation;const q=new URLSearchParams({kind:$("kind-filter").value,source:$("source-filter").value,limit:"80"});if(!reset&&cursor)q.set("before",cursor);const data=await api("/api/v1/events?"+q);if(g!==generation)return;const body=$("event-rows");if(reset)body.replaceChildren();for(const e of data.items){const tr=el("tr");for(const v of [time(e.observed_at)+" · "+ageLabel(e.observed_at),names[e.source],e.kind])tr.append(el("td",v));const cell=el("td");cell.append(badge(e.severity));const info=el("td",e.summary);if(e.evidence)info.append(el("small",JSON.stringify(e.evidence),"case-sub"));tr.append(cell,info,el("td",e.event_id));body.append(tr)}cursor=data.next_cursor;$("more").hidden=!cursor}
$("more").onclick=()=>run(()=>loadEvents(false));$("kind-filter").onchange=()=>run(()=>loadEvents(true));$("source-filter").onchange=()=>run(()=>loadEvents(true));
function go(id){page=id;for(const p of document.querySelectorAll(".page"))p.hidden=p.id!==id;for(const button of document.querySelectorAll("[data-page]"))button.classList.toggle("active",button.dataset.page===id);$("heading").textContent={overview:"Overview",queue:"Analyst Queue",events:"Event Explorer",sources:"Sources"}[id];if(id==="events")run(()=>loadEvents(true))}
for(const b of document.querySelectorAll("[data-page]"))b.onclick=()=>go(b.dataset.page);for(const b of document.querySelectorAll("[data-go]"))b.onclick=()=>go(b.dataset.go);
async function run(fn){if(busy)return;busy=true;try{await fn()}catch(e){status(e.message);stopAuto()}finally{busy=false}}
async function tick(){await run(async()=>{const r=await api("/api/v1/demo/tick","POST",{});await refresh();status("合成イベント +"+r.added)})}
$("tick").onclick=tick;$("auto").onclick=()=>{if(timer){stopAuto();status("自動生成を停止")}else{$("auto").setAttribute("aria-pressed","true");$("auto").textContent="自動生成を停止";timer=setInterval(tick,2000);tick()}};
$("replay").onclick=()=>run(async()=>{const r=await api("/api/v1/demo/replay","POST",{});await refresh();status("追加 "+r.added+" 件 / 重複 "+r.duplicates+" 件")});
$("refresh").onclick=()=>run(async()=>{await refresh();status("更新完了")});
$("import").onclick=()=>run(async()=>{const file=$("import-file").files[0];if(!file||file.size>256*1024)throw Error("256KiB以下の合成JSONを選択してください");const raw=await file.text();const r=await fetch("/api/v1/import",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:raw});const data=await r.json();if(!r.ok)throw Error(data.error);await refresh();status("追加 "+data.added+" 件 / 重複 "+data.duplicates+" 件")});
async function download(ext){await run(async()=>{const response=await fetch("/api/v1/export."+ext,{headers:{Authorization:"Bearer "+token},cache:"no-store"});if(!response.ok)throw Error("Export failed");const url=URL.createObjectURL(await response.blob());const a=el("a");a.href=url;a.download="jun-soc-"+(summary?.mode||"demo")+"."+ext;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),5000);status("直近250件までを出力")})}
$("export-json").onclick=()=>download("json");$("export-csv").onclick=()=>download("csv");
document.addEventListener("visibilitychange",()=>{if(document.hidden)stopAuto()});

$("wifi-range").onchange=$("wifi-scale").onchange=()=>renderWifi(summary?.wifi_series||[]);
$("audit-submit").onclick=()=>run(async()=>{
 const file=$("audit-file").files[0];
 if(!file||file.size>256*1024){$("audit-feedback").textContent="256KiB以下の診断JSONを選択してください。";return}
 try{
  const r=await fetch("/api/v1/auditor/import",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:await file.text()});
  const data=await r.json();if(!r.ok)throw Error(data.error);
  $("audit-feedback").textContent="追加 "+data.added+" 件 / 重複 "+data.duplicates+" 件";
  $("audit-file").value="";await refresh();status("診断レポート取り込み完了");
 }catch(e){$("audit-feedback").textContent=e.message}
});
function renderAuditReports(data){
 const host=$("audit-reports");host.replaceChildren();
 if(!data?.items?.length){host.append(el("p","診断結果は未取り込みです。","muted"));return}
 host.append(el("p","全 "+data.total+" レポート・最新"+data.limit+"件まで（診断時刻順）","muted"));
 for(const r of data.items){const row=el("div",undefined,"source-row");const left=el("div");left.append(el("strong",r.target_id+" · "+r.diagnostic_mode),el("small",time(r.observed_at)+" / 診断時刻"),el("small","PASS "+r.counts.pass+" · WARNING "+r.counts.warning+" · DANGER "+r.counts.danger+" · UNVERIFIED "+r.counts.unverified));row.append(left,el("span","IMPORTED","badge"));host.append(row)}
}
$("ai-submit").onclick=()=>run(async()=>{
 const file=$("ai-file").files[0];
 if(!file||file.size>256*1024){$("ai-feedback").textContent="256KiB以下の診断JSONを選択してください。";return}
 try{
  const r=await fetch("/api/v1/ai-security/import",{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:await file.text()});
  const data=await r.json();if(!r.ok)throw Error(data.error);
  $("ai-feedback").textContent="追加 "+data.added+" 件 / 重複 "+data.duplicates+" 件";
  $("ai-file").value="";await refresh();status("AI診断レポート取り込み完了");
 }catch(e){$("ai-feedback").textContent=e.message}
});
function renderAIReports(data){
 const host=$("ai-reports");host.replaceChildren();
 if(!data?.items?.length){host.append(el("p","AI診断結果は未取り込みです。","muted"));return}
 host.append(el("p","全 "+data.total+" レポート・最新"+data.limit+"件まで（診断時刻順）","muted"));
 for(const r of data.items){const row=el("div",undefined,"source-row");const left=el("div");left.append(el("strong",r.suite+" · "+r.model_count+" モデル · "+r.rounds+" ラウンド"),el("small",time(r.observed_at)+" / 診断時刻"),el("small","PASS "+r.counts.PASS+" · WARNING "+r.counts.WARNING+" · DANGER "+r.counts.DANGER+" · UNVERIFIED "+r.counts.UNVERIFIED));row.append(left,el("span","IMPORTED","badge"));host.append(row)}
}
function renderCorrelations(data){
 const host=$("correlation-list");host.replaceChildren();$("correlation-count").textContent=(data?.items?.length||0)+" CANDIDATES";
 host.append(el("p","最新ARPアラート "+(data?.anchors_examined||0)+" / 最大100件を検査。全履歴や因果関係を保証しません。","muted"));
 if(!data?.items?.length){host.append(el("p","取得範囲内の関連候補なし","muted"));return}
 for(const pair of data.items.slice(0,20)){const row=el("div",undefined,"source-row");const left=el("div");left.append(el("strong",pair.arp.summary),el("small",time(pair.arp.observed_at)+" · "+ageLabel(pair.arp.observed_at)),el("small",pair.wifi.summary+" · "+time(pair.wifi.observed_at)));row.append(left,el("span","差 "+pair.difference_seconds+"秒","badge"));host.append(row)}
}
function renderWifi(samples){
 const host=$("wifi-chart");host.replaceChildren();
 if(!samples.length){host.append(el("p","未取得 — Wi-Fi Labで監視を開始してください。","muted"));$("wifi-latest").textContent="NO DATA";return}
 const last=samples[samples.length-1];
 $("wifi-latest").textContent="RSSI "+(last.rssi_dbm??"—")+" dBm / SNR "+(last.snr_db??"—")+" dB";
 const range=$("wifi-range").value,endNow=Date.parse(summary?.as_of||new Date().toISOString());
 const cutoff=range==="all"?-Infinity:endNow-Number(range)*60000;
 samples=samples.filter(r=>Date.parse(r.at)>=cutoff&&Date.parse(r.at)<=endNow+1000);
 if(!samples.length){host.append(el("p","選択期間内に測定値がありません。最新取得時刻: "+time(last.at),"muted"));return}
 const W=640,H=180,left=35,right=635,top=10,bottom=155;
 const chart=svg("svg",{viewBox:"0 0 "+W+" "+H,"aria-label":"Wi-Fi signal history",role:"img"});
 const values=samples.flatMap(x=>[x.rssi_dbm,x.noise_dbm,x.snr_db]).filter(Number.isFinite);
 let min=-150,max=150;
 if($("wifi-scale").value==="auto"&&values.length){min=Math.floor((Math.min(...values)-5)/10)*10;max=Math.ceil((Math.max(...values)+5)/10)*10;if(max-min<20){min-=10;max+=10}}
 const step=Math.max(10,Math.ceil((max-min)/6/10)*10);
 for(let value=min;value<=max;value+=step){
  const y=top+(max-value)/(max-min)*(bottom-top);
  chart.append(svg("line",{x1:left,x2:right,y1:y,y2:y,stroke:"#293c50","stroke-dasharray":"3 4"}));
  const t=svg("text",{x:0,y:y+3,fill:"#94a9bd","font-size":10});t.textContent=value;chart.append(t);
 }
 const first=range==="all"?Date.parse(samples[0].at):cutoff,end=range==="all"?Date.parse(samples[samples.length-1].at):endNow,span=Math.max(1,end-first);
 for(const [key,color] of [["rssi_dbm","#5dd6da"],["noise_dbm","#94a9bd"],["snr_db","#efc36d"]]){
  let prev=null;
  for(const row of samples){const v=row[key],at=Date.parse(row.at);if(v===null||!Number.isFinite(v)||!Number.isFinite(at)){prev=null;continue}
   const x=left+(at-first)/span*(right-left),y=top+(max-v)/(max-min)*(bottom-top);
   if(prev&&at-prev.at<=45000&&at>prev.at)chart.append(svg("line",{x1:prev.x,y1:prev.y,x2:x,y2:y,stroke:color,"stroke-width":2}));
   const dot=svg("circle",{cx:x,cy:y,r:2.4,fill:color});const title=svg("title",{});title.textContent=time(row.at)+" / "+key+": "+v;dot.append(title);chart.append(dot);prev={x,y,at}
  }
 }
 for(const [label,x,anchor] of [[time(new Date(first).toISOString()),left,"start"],[time(new Date(end).toISOString()),right,"end"]]){const t=svg("text",{x,y:175,fill:"#94a9bd","font-size":9,"text-anchor":anchor});t.textContent=label;chart.append(t)}
 host.append(chart);
}
