#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""CTF 控制台扩展：对话 / 题目与附件 / 黑板（前端 CSS+JS，注入 webui 的 PAGE）。

单独成文件是为了不把 webui.py 的 HTML 字符串撑成一坨：
webui 只需 PAGE.replace("__CTFUI__", ctf_ui.BLOCK)。
"""

CSS = r"""
<style>
/* 对话 */
.chatwrap{display:grid;grid-template-columns:260px minmax(0,1fr);gap:16px;height:calc(100vh - 258px)}
.clist{overflow:auto;padding:8px;display:grid;gap:3px;align-content:start}
.cgrp{font-size:10.5px;letter-spacing:.8px;color:var(--t3);padding:8px 6px 4px;border-top:1px solid var(--bd);margin-top:6px}
.citem.ro{opacity:.85}
.citem{padding:9px 11px;border-radius:8px;cursor:pointer;border:1px solid transparent;position:relative}
.citem:hover{background:var(--fill1)}
.citem.on{background:var(--accent-soft);border-color:transparent}
.cdel{position:absolute;right:7px;top:8px;width:16px;height:16px;line-height:14px;text-align:center;
  border-radius:5px;font-size:12px;font-weight:600;color:#FFB7B1;background:rgba(255,123,114,.10);
  border:1px solid rgba(255,123,114,.26);opacity:0;transition:opacity .16s ease;cursor:pointer;z-index:2}
.citem:hover .cdel{opacity:1}
.cdel:hover{background:rgba(255,123,114,.26);border-color:rgba(255,123,114,.5);color:#FFE1DD}
.citem .ct{max-width:calc(100% - 24px)}
.citem .cs{max-width:calc(100% - 24px)}
.ct{font-size:13px;font-weight:500;color:var(--t0);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.citem.on .ct{color:var(--accent);font-weight:600}
.cs{margin-top:2px;font-size:11px;color:var(--t3)}
.chatmain{display:flex;flex-direction:column;min-height:0;overflow:hidden}
.msgs{flex:1;overflow:auto;padding:18px 20px;display:flex;flex-direction:column;gap:14px;min-height:200px}
.bub{max-width:76%;padding:10px 13px;border-radius:12px;font-size:13px;line-height:1.75;white-space:pre-wrap;word-break:break-word}
.bub.me{align-self:flex-end;background:var(--accent);color:#fff;border-bottom-right-radius:6px}
.bub.ai{align-self:flex-start;background:var(--bg2);border:1px solid var(--bd);border-bottom-left-radius:6px}
.bub .who{margin-bottom:5px;font-size:11px;color:var(--t3)}
.bub.me .who{color:#ffffffb3}
.composer{border-top:1px solid var(--bd);padding:14px 16px;display:grid;gap:9px;background:var(--bg1)}
.composer textarea{width:100%;min-height:66px;resize:vertical}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:6px;height:24px;padding:0 9px;border-radius:999px;background:var(--fill1);font-size:11.5px;color:var(--t1)}
/* 题目与附件 */
.attwrap{display:grid;grid-template-columns:340px minmax(0,1fr);gap:16px;align-items:start}
.attlist{overflow:auto;max-height:calc(100vh - 330px);padding:6px;display:grid;gap:2px;align-content:start}
.attrow{display:flex;gap:8px;align-items:center;padding:8px 10px;border-radius:8px;cursor:pointer;font-size:12.5px}
.attrow:hover{background:var(--fill1)}
.attrow.on{background:var(--accent-soft)}
.attrow.on .t{color:var(--accent);font-weight:600}
.drop{border:1.5px dashed var(--bd);border-radius:10px;padding:20px;text-align:center;font-size:12.5px;color:var(--t2);cursor:pointer;background:var(--bg2)}
.drop.hot{border-color:var(--accent);background:var(--accent-soft);color:var(--accent)}
.flagbox{display:grid;gap:10px;max-width:780px}
.flagline{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.flagline input{flex:1;min-width:240px;font-family:var(--mono);font-size:12.5px}
/* 黑板 */
.bbcols{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;align-items:start}
.bbitem{padding:10px 0;border-bottom:1px dashed var(--bd);font-size:12.5px;line-height:1.65}
.bbitem:last-child{border-bottom:0}
.bbitem .k{font-weight:600;color:var(--t0)}
.bbitem .m{margin-top:3px;font-size:11px;color:var(--t3)}
.pillbar{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.mini{font-family:inherit}

/* ===== refine：对话/题目/黑板 ===== */
.cs{font-size:11.5px;color:var(--t2);margin-top:3px;letter-spacing:.1px}
.citem{padding:10px 11px}
.citem.on{box-shadow:inset 2px 0 0 var(--accent)}
.msgs{padding:20px;gap:12px}
.bub{font-size:13px;line-height:1.78;padding:11px 14px}
.bub .who{font-size:11px;color:var(--t2)}
.composer{padding:14px 16px 16px}
.composer textarea{font-size:13px;min-height:68px;padding:10px 12px}
.composer .note{font-size:11.5px}
.attrow{padding:9px 10px;font-size:12.8px}
.attrow .t{font-size:12.8px}
.drop{padding:22px;font-size:12.8px}
.bbitem{font-size:12.8px;padding:11px 0}
.bbitem .m{font-size:11px}
.flagline input{font-size:12.5px}
.hintbox{border:1px solid var(--border);border-radius:8px;padding:11px 13px;background:var(--bg2);display:grid;gap:7px}
.hinttxt{font-size:12.5px;line-height:1.7;color:var(--t1);white-space:normal;word-break:break-word}
.hinturl{font-size:11.5px;color:var(--t2)}
/* ===== lg-skin v2 ===== */
input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=file]):not([type=submit]):not([type=button]),
select,textarea{
  background:rgba(255,255,255,.07) !important;
  border:1px solid rgba(255,255,255,.13) !important;
  border-radius:12px !important;
  color:var(--t0) !important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.14)
}
input::placeholder,textarea::placeholder{color:rgba(238,240,248,.36) !important}
input:focus,select:focus,textarea:focus{
  border-color:rgba(150,136,255,.6) !important;
  box-shadow:0 0 0 3px rgba(124,107,255,.22),inset 0 1px 0 rgba(255,255,255,.16) !important;
  outline:0
}
select option{background:#12141d;color:#EEF0F8}

/* 表格：去浅底、hover 只提亮一点 */
td,tr{background-color:transparent}
tbody tr:hover td{background:rgba(255,255,255,.045)}
th{background:rgba(10,11,18,.5) !important}

/* 内层小面板：统一玻璃分隔，避免糊在一起 */
.pstat,.pitem,.drop2,.excard,.fstage,.sitem,.kb,.ktask,.fnode,.pipeflow span,.role,.act,.bub,.dcard{
  border-color:rgba(255,255,255,.09) !important;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.14)
}
.pipeflow span{background:rgba(255,255,255,.06) !important}
.drop2{background:rgba(255,255,255,.03) !important}

/* 卡片棱线再加强半档，拉开与背景的层次 */
.card,.stat{
  box-shadow:
    inset 0 1px 0 rgba(255,255,255,.62),
    inset 1px 0 0 rgba(255,255,255,.22),
    inset 0 -1px 0 rgba(0,0,0,.42),
    inset -1px 0 0 rgba(0,0,0,.26),
    0 0 0 1px rgba(255,255,255,.08),
    0 30px 70px -32px rgba(124,107,255,.46),
    0 4px 16px rgba(0,0,0,.3) !important
}

/* 状态标签：暗底 + 亮字，保证对比度 */
.st,.tag{box-shadow:inset 0 0 0 1px rgba(255,255,255,.10)}
.st.done{background:rgba(75,216,164,.16) !important;color:#8FF0C8 !important}
.st.failed{background:rgba(255,123,114,.18) !important;color:#FFB7B1 !important}
.st.running{background:rgba(124,107,255,.24) !important;color:#DCD5FF !important}
.st.timeout{background:rgba(242,180,87,.18) !important;color:#FFD9A3 !important}
.st.skipped,.st.dry{background:rgba(255,255,255,.08) !important;color:var(--t2) !important}
/* ===== lg-skin v3 ===== */
@media (max-width: 960px){
  .app{flex-direction:column}
  .sider{
    width:auto; flex:0 0 auto; flex-direction:row; align-items:center;
    padding:8px 12px; gap:10px; overflow:visible; border-right:0;
    background:linear-gradient(180deg, rgba(255,255,255,.1), rgba(255,255,255,.04));
    box-shadow:inset 0 -1px 0 rgba(255,255,255,.08),0 10px 30px -22px rgba(0,0,0,.9)
  }
  .brand{padding:4px 2px; gap:8px}
  .brand .logo{width:26px;height:26px;flex:0 0 26px}
  .brand .name{font-size:13.5px}
  .brand .sub{display:none}
  .nav{display:flex;flex-direction:row;gap:4px;overflow-x:auto;padding:0;min-height:0;flex:1;
    scrollbar-width:none}
  .nav::-webkit-scrollbar{display:none}
  .nav .grp{display:none}
  .nav a{height:32px;margin:0;padding:0 10px;white-space:nowrap;font-size:12.5px}
  .nav a.on{box-shadow:inset 0 -2px 0 var(--accent),inset 0 1px 0 rgba(255,255,255,.2)}
  .sider .foot{display:none}

  .header{height:auto;min-height:54px;flex:0 0 auto;padding:8px 14px;flex-wrap:wrap;gap:6px}
  .header h1{font-size:13px}
  .header .crumb{max-width:100%;font-size:11px}
  .header .pill{height:26px;font-size:11.5px}

  .content{padding:14px 14px 28px}
  .stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
  .stat{padding:12px 14px}
  .stat .v{font-size:24px}
  .card{border-radius:18px}
  .card .hd{padding:14px 14px 0}
  .card .bd{padding:12px 14px 16px}
  .grid2,.roles,.agrid,.exgrid,.lanes,.qwrap,.flow,.fgrid,.grid3{
    grid-template-columns:minmax(0,1fr) !important
  }
  .content table{display:block;overflow-x:auto;-webkit-overflow-scrolling:touch}
  .content table td,.content table th{padding:9px 10px}
  th{position:static}
  .kv{grid-template-columns:minmax(0,1fr) auto}
}
@media (max-width: 520px){
  .stats{grid-template-columns:minmax(0,1fr)}
  .header .pill:nth-of-type(n+3){display:none}
}
.mini.del{color:#FFB7B1;background:rgba(255,123,114,.14);border-color:rgba(255,123,114,.28);margin-left:auto}
.mini.del:hover{background:rgba(255,123,114,.24);color:#FFD7D3}

/* ===== lg-skin v4：全局暗色液态玻璃；保留原有布局与信息结构 ===== */
html[data-theme="dark"] body{
  background:
    radial-gradient(900px 520px at 8% -8%,rgba(99,82,190,.22),transparent 62%),
    radial-gradient(760px 520px at 96% 12%,rgba(45,104,164,.16),transparent 58%),
    linear-gradient(145deg,#0b0e17 0%,#111725 52%,#0b111c 100%);
}
html[data-theme="dark"] .sider{
  background:rgba(13,17,28,.72) !important;
  border-right:1px solid rgba(255,255,255,.10) !important;
  backdrop-filter:blur(24px) saturate(145%);
  -webkit-backdrop-filter:blur(24px) saturate(145%);
}
html[data-theme="dark"] .header{
  background:rgba(17,22,35,.66) !important;
  border-bottom:1px solid rgba(255,255,255,.09) !important;
  backdrop-filter:blur(22px) saturate(140%);
  -webkit-backdrop-filter:blur(22px) saturate(140%);
}
html[data-theme="dark"] .card,
html[data-theme="dark"] .stat,
html[data-theme="dark"] .role,
html[data-theme="dark"] .act,
html[data-theme="dark"] .pitem,
html[data-theme="dark"] .pstat,
html[data-theme="dark"] .pipebox,
html[data-theme="dark"] .fstage,
html[data-theme="dark"] .kb,
html[data-theme="dark"] .ssbox{
  background:linear-gradient(145deg,rgba(35,42,62,.72),rgba(18,24,38,.76)) !important;
  border:1px solid rgba(210,220,255,.13) !important;
  backdrop-filter:blur(18px) saturate(135%);
  -webkit-backdrop-filter:blur(18px) saturate(135%);
}
html[data-theme="dark"] .card .hd,
html[data-theme="dark"] .card .bd{
  background:transparent;
}
html[data-theme="dark"] .nav a{
  border:1px solid transparent;
  transition:background .18s ease,border-color .18s ease,transform .18s ease;
}
html[data-theme="dark"] .nav a:hover{
  background:rgba(255,255,255,.065) !important;
  border-color:rgba(255,255,255,.08);
}
html[data-theme="dark"] .nav a.on{
  background:linear-gradient(100deg,rgba(124,107,255,.25),rgba(91,142,255,.10)) !important;
  border-color:rgba(154,143,255,.25);
  box-shadow:inset 2px 0 0 #9b8cff,0 0 22px -12px rgba(139,121,255,.8);
}
html[data-theme="dark"] .stat .ico,
html[data-theme="dark"] .role .av{
  background:rgba(124,107,255,.18) !important;
  border:1px solid rgba(167,153,255,.18);
  color:#c8bdff;
}
html[data-theme="dark"] button{
  background:rgba(255,255,255,.055);
  border-color:rgba(255,255,255,.13);
  border-radius:10px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.09);
}
html[data-theme="dark"] button.primary{
  background:linear-gradient(115deg,#7567e8,#4f83d9);
  border-color:rgba(184,174,255,.42);
  box-shadow:0 8px 24px -14px rgba(124,107,255,.9),inset 0 1px 0 rgba(255,255,255,.25);
}
html[data-theme="dark"] .swarm-msg{
  padding:12px 14px;margin:0 0 10px;border-radius:12px;
  border:1px solid rgba(255,255,255,.09);
  background:rgba(255,255,255,.035);
}
html[data-theme="dark"] .swarm-msghead{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
html[data-theme="dark"] .swarm-msgbody{
  margin:8px 0;white-space:pre-wrap;overflow-wrap:anywhere;
  color:var(--t1);font-size:12.5px;line-height:1.7;
}
@media(prefers-reduced-motion:reduce){
  html[data-theme="dark"] *,html[data-theme="dark"] *::before,html[data-theme="dark"] *::after{
    animation-duration:.01ms !important;transition-duration:.01ms !important;
  }
}

</style>
"""

JS = r"""
<script>
/* ================= CTF 控制台扩展（对话 / 题目附件 / 黑板） ================= */
const CTFNAV=[
 ["chat","对话","M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"],
 ["attach","题目","M21.4 11.6 12 21l-1.4 1.4a2 2 0 0 1-2.8 0l-9-9a2 2 0 0 1 0-2.8l9-9a2 2 0 0 1 2.8 0l8.6 8.6a2 2 0 0 1 0 2.8M16 8 8 16"],
 ["bb","黑板","M4 3h16v13H4zM8 21h8M12 16v5"]];
NAV.splice(1,0,...CTFNAV);

let CTF=null,CTFLOADING=false,CTFSEL=null,CHATSEL=null,CHATFILES=[],CTFFILTER='all',CTFQ='',CTFCAT='',CDETAIL=null;

let CTFEV='';
function ctfLoad(force){
  if(CTFLOADING)return;
  if(CTF&&!force)return;
  CTFLOADING=true;
  const q=CTFEV?('?ev='+encodeURIComponent(CTFEV)):'';
  jget('/api/ctf/state'+q).then(d=>{
    CTF=d;CTFLOADING=false;
    if(!CHATSEL&&(d.chats||[]).length)CHATSEL=d.chats[0].session;
    if(!(d.challenges||[]).some(c=>c.rel===CTFSEL))CTFSEL=((d.challenges||[])[0]||{}).rel||'';
    route();
  }).catch(e=>{CTFLOADING=false;toast('读取现场失败：'+e,1)});
}
function evSwitch(v){ CTFEV=v; CTFSEL=''; CDETAIL=null; ctfLoad(true) }
function needCtf(){ if(!CTF){ ctfLoad(); return false } return true }
function ctfBody(inner){ return '<div class="card" data-ph="1"><div class="bd"><span class="note">正在读取现场…</span></div></div>' }
function fmtSize(n){ if(!n)return '0 B'; const u=['B','KB','MB','GB']; let i=0,v=n; while(v>=1024&&i<3){v/=1024;i++} return (i?v.toFixed(1):v)+' '+u[i] }
function badge(txt,tone){ return '<span class="st '+(tone||'')+'">'+esc(txt)+'</span>' }

/* ---------------- 对话 ---------------- */

const PST={running:['运行中','running'],flag:['本地候选','done'],submitted:['人工标记已提交','done'],
                 failed:['失败','failed'],queued:['等待调度',''],timeout:['超时','timeout']};
function agentLabel(s){
  const names={'ctf-commander':'总指挥','ctf-web':'Web 专家','ctf-crypto':'密码学专家','ctf-misc':'综合题专家','ctf-reverse':'逆向分析专家','ctf-pwn':'二进制利用专家','recon':'侦察员','solver':'解题员','verifier':'验证员','rescue':'救援员'};
  return names[String(s||'').toLowerCase()]||s||'智能体';
}
function isPipeSess(s){ return String(s||'').indexOf('ses_pipe')===0 }
function psessHtml(){
  const ps=(CTF.psessions||CTF.sessions||[]);
  if(!ps.length) return '';
  return '<div class="cgrp">流水线会话 · 点开可继续对话</div>'+ps.map(s=>{
    const st=PST[s.status]||['历史',''];
    return '<div class="citem '+(s.session===CHATSEL?'on':'')+'" onclick="chatPick(\''+esc(s.session)+'\')" title="'+esc(s.session)+'">'+
      '<b class="cdel" title="删除这条会话（Shift+点击 = 彻底删除）" onclick="event.stopPropagation();sessDel(\''+esc(s.session)+'\',event)">×</b>'+
      '<div class="ct">'+esc(s.name||s.title||s.session)+
        ' <span class="st '+st[1]+'" style="height:18px;font-size:10.5px;padding:0 6px">'+st[0]+'</span></div>'+
      '<div class="cs">'+esc(agentLabel(s.agent))+' · '+esc(String(s.session).slice(-8))+
        (s.title?' · '+esc(String(s.title).slice(0,16)):'')+'</div></div>';
  }).join('');
}
async function sessDel(sid, ev){
  sid = sid || CHATSEL;
  if(!sid){ toast('先选一条会话',1); return }
  const purge = !!(ev && ev.shiftKey);
  const t = '删除会话 ' + String(sid).slice(-8) + ' ？\n\n' +
    (purge ? '【彻底删除】opencode 里的会话与全部消息直接抹掉，不留档，不可找回。'
           : '默认先把会话与消息导出到 _trash/sessions/ 再删，存档可找回。\n（按住 Shift 点「确定」= 彻底删除，不留档）');
  if(!confirm(t)) return;
  const r = await jpost('/api/ctf/sess_del',{session:sid,purge:purge});
  if(!r.ok){ toast(r.msg||'删除失败',1); return }
  if(CHATSEL===sid) CHATSEL='';
  if(CTF){ CTF.psessions=(CTF.psessions||[]).filter(x=>x.session!==sid);
           CTF.chats=(CTF.chats||[]).filter(x=>x.session!==sid); }
  if(!CHATSEL){
    const nx=(CTF&&(CTF.psessions||[]).concat(CTF.chats||[]))||[];
    CHATSEL=nx.length?nx[0].session:'';
  }
  route(); toast(r.msg||'已删除');
}
async function psessRefresh(){
  const box=document.getElementById('plist'); if(!box) return;
  try{
    const d=await jget('/api/ctf/psess');
    if(d&&d.items){ CTF.psessions=d.items; box.innerHTML=psessHtml(); }
  }catch(e){}
}

let psessTickStart=false;
function psessTick(){
  if(psessTickStart) return; psessTickStart=true;
  setInterval(function(){
    if(typeof CTPAGE==='undefined' || CTPAGE!=='chat') return;
    psessRefresh();
    if(typeof CHATSEL!=='undefined' && isPipeSess(CHATSEL)) chatPaint();
  }, 4000);
}
function viewChat(){
  if(!needCtf())return ctfBody();
  setTimeout(psessTick,0);
  const cs=CTF.chats||[], cur=cs.find(c=>c.session===CHATSEL)||{};
  return '<div class="chatwrap">'+
   '<div class="card"><div class="hd"><h2>会话</h2><span class="spacer"></span><button class="mini" onclick="chatNew()">新建</button></div>'+
    '<div class="clist"><div id="plist">'+psessHtml()+'</div>'+(cs.length?cs.map(c=>'<div class="citem '+(c.session===CHATSEL?'on':'')+'" onclick="chatPick(\''+c.session+'\')">'+
      '<b class="cdel" title="删除这条会话（Shift+点击 = 彻底删除）" onclick="event.stopPropagation();sessDel(\''+esc(c.session)+'\',event)">×</b>'+
      '<div class="ct">'+esc(c.title)+'</div><div class="cs">'+esc(agentLabel(c.agent))+' · '+c.n+' 条 · '+esc((c.updated||"").slice(5,16))+'</div></div>').join(''):
      '<div class="note" style="padding:10px">还没有会话，点「新建」。</div>')+'</div></div>'+
   '<div class="card chatmain"><div class="hd"><h2>'+esc(cur.title||'对话')+'</h2><span class="spacer"></span>'+
     '<span class="note mono" style="font-size:11.5px">'+esc(CHATSEL||'')+'</span>'+
     (CHATSEL?'<button class="mini del" style="margin-left:10px" title="删除当前会话（Shift+点击 = 彻底删除）" onclick="sessDel(CHATSEL,event)">删除会话</button>':'')+'</div>'+
    '<div class="msgs" id="msgs"></div>'+
    '<div class="composer"><div class="chips" id="chips"></div>'+
      '<textarea id="cin" placeholder="问点什么…例如：先看 files/ 里的东西，给我三条思路，别动手。"></textarea>'+
      '<div class="row"><select id="cagent">'+[['ctf-commander','总指挥'],['ctf-web','Web 专家'],['ctf-crypto','密码学专家'],['ctf-misc','综合题专家'],['ctf-reverse','逆向分析专家'],['ctf-pwn','二进制利用专家']].map(([a,n])=>'<option value="'+a+'">'+n+'</option>').join('')+'</select>'+
      '<button onclick="document.getElementById(\'cf\').click()">加附件</button>'+
      '<input type="file" id="cf" multiple style="display:none" onchange="chatFiles(this)">'+
      '<span class="spacer"></span><span class="note" id="chatstate"></span>'+
      '<button class="primary" onclick="chatSend()">发送</button>'+
      '<button class="danger" onclick="stopJob()" '+(running?'':'disabled')+'>停止</button></div></div></div></div>';
}
async function chatPaint(){
  const box=document.getElementById('msgs'); if(!box)return;
  if(!CHATSEL){box.innerHTML='<span class="note">先新建一个会话。</span>';return}
  if(isPipeSess(CHATSEL)){
    let t=null; try{ t=await jget('/api/ctf/session?session='+encodeURIComponent(CHATSEL)) }catch(e){}
    if(!t||!t.items||!t.items.length){ box.innerHTML='<span class="note">这条流水线会话还没有可读消息。</span>'; return }
    const m=t.meta||{};
    box.innerHTML='<div class="smeta">'+esc(m.title||'')+' · <span class="mono">'+esc(m.model_name||'')+
        '</span> · '+esc(agentLabel(m.agent))+' · '+t.items.length+' 条</div>'+
      t.items.map(x=>{
        const me=x.role==='user';
        const tools=(x.tools||[]).map(k=>'<div class="stool"><span class="stb">'+esc(k.name)+'</span>'+esc(String(k.arg||'').slice(0,400))+'</div>').join('');
        return '<div class="bub '+(me?'me':'ai')+'"><div class="who">'+(me?'我':agentLabel(m.agent))+'</div>'+
               esc(x.text||'')+tools+'</div>';
      }).join('');
    box.scrollTop=box.scrollHeight;
    return;
  }
  let d={messages:[]}; try{ d=await jget('/api/ctf/chat?session='+encodeURIComponent(CHATSEL)) }catch(e){}
  const ms=d.messages||[];
  box.innerHTML=ms.length?ms.map(m=>{
    const me=m.role==='user'; let fs=[]; try{fs=JSON.parse(m.files||'[]')}catch(e){}
    return '<div class="bub '+(me?'me':'ai')+'"><div class="who">'+(me?'我':'智能体')+' · '+esc((m.created||'').slice(5,16))+'</div>'+esc(m.text||'')+
      (fs.length?'<div class="chips" style="margin-top:8px">'+fs.map(f=>'<span class="chip">'+esc(f.split('/').pop())+'</span>').join('')+'</div>':'')+'</div>';
  }).join(''):'<span class="note">还没有消息。</span>';
  box.scrollTop=box.scrollHeight;
  renderChips();
}
function renderChips(){
  const c=document.getElementById('chips'); if(!c)return;
  c.innerHTML=CHATFILES.map((f,i)=>'<span class="chip">'+esc(f.split('/').pop())+' <b style="cursor:pointer" onclick="rmFile('+i+')">×</b></span>').join('');
}
function rmFile(i){ CHATFILES.splice(i,1); renderChips() }
function chatPick(s){ CHATSEL=s; route() }
async function chatNew(){
  const r=await jpost('/api/ctf/chat_new',{agent:'ctf-commander',title:''});
  if(!r.ok){toast(r.msg,1);return}
  CHATSEL=r.session; CTF=null; ctfLoad(); setTimeout(()=>route(),700);
}
async function chatFiles(input){
  const fs=[...input.files]; if(!fs.length)return;
  const rel=CTFSEL||((CTF.challenges||[])[0]||{}).rel;
  if(!rel){toast('先在「题目」里选一道题，附件挂到题目下',1);return}
  for(const f of fs){
    const fd=new FormData(); fd.append('rel',rel); fd.append('file',f);
    const r=await fetch('/api/ctf/upload',{method:'POST',body:fd}).then(x=>x.json()).catch(e=>({ok:false,msg:String(e)}));
    if(r.ok){ (r.saved||[]).forEach(s=>CHATFILES.push(s.path)); toast('已挂上 '+f.name) } else toast(r.msg||'上传失败',1);
  }
  input.value=''; renderChips();
}
async function chatSend(){
  if(!CHATSEL){toast('先新建会话',1);return}
  const t=document.getElementById('cin').value.trim();
  if(!t&&!CHATFILES.length){toast('内容为空',1);return}
  const r=await jpost('/api/ctf/ask',{session:CHATSEL,text:t,files:CHATFILES,
    agent:document.getElementById('cagent').value,model:CTF.model});
  if(!r.ok){toast(r.msg,1);return}
  document.getElementById('cin').value=''; CHATFILES=[];
  await chatPaint();
  chatPoll();
}
async function chatPoll(){
  const box=document.getElementById('msgs'); if(!box)return;
  const live=document.createElement('div'); live.className='bub ai';
  live.innerHTML='<div class="who">agent · 生成中</div><span id="livetext" class="mono" style="font-size:12px"></span>';
  box.appendChild(live); box.scrollTop=box.scrollHeight;
  let since=0,n=0;
  while(n++<1200){
    await new Promise(r=>setTimeout(r,700));
    let o; try{o=await jget('/api/output?since='+since)}catch(e){break}
    since=o.next||since;
    const keep=(o.lines||[]).filter(l=>l&&!/^>|^——/.test(l));
    const t=document.getElementById('livetext');
    if(t&&keep.length){ t.textContent=(t.textContent?t.textContent+'\n':'')+keep.join('\n'); box.scrollTop=box.scrollHeight }
    if(!o.running)break;
  }
  await chatPaint();
  CTF=null; ctfLoad();
}

/* ---------------- 题目与附件 ---------------- */
function ctfSearch(v){
  CTFQ=v;
  if(v && CTF && CTF.event!=='*'){
    const hit=(CTF.challenges||[]).some(c=>((c.seq||'')+' '+(c.slug||'')+' '+(c.title||'')).toLowerCase().indexOf(v.toLowerCase())>=0);
    if(!hit){ evSwitch('*'); return; }
  }
  route();
}
function chalHint(rel){
  const h=prompt('补一条提示（留空只改目标地址）：','');
  if(h===null) return;
  const u=prompt('目标地址（WEB 题填 http://…；没有就留空）：','');
  jpost('/api/pipe/hint',{name:rel.split('/').pop(), hint:h||'', url:(u||'').trim()}).then(d=>{
    if(d&&d.ok){ toast('已写入题目说明文件，下一轮会带上'); chalReload(rel); }
    else toast((d&&d.msg)||'写入失败');
  }).catch(e=>toast('写入失败：'+e));
}
function viewAttach(){
  if(!needCtf())return ctfBody();
  const chs=CTF.challenges||[];
  const sol=chs.filter(c=>c.flag).length;
  const cats=['ALL'].concat(Array.from(new Set(chs.map(c=>(c.category||'').toUpperCase()).filter(Boolean))));
  const list=chs.filter(c=>CTFFILTER==='all'?true:CTFFILTER==='open'?!c.flag:!!c.flag)
    .filter(c=>!CTFCAT||CTFCAT==='ALL'||(c.category||'').toUpperCase()===CTFCAT)
    .filter(c=>!CTFQ||(c.seq+c.slug+c.title).toLowerCase().includes(CTFQ.toLowerCase()));
  return '<div class="attwrap">'+
   '<div class="card"><div class="hd"><h2>题目</h2><span class="spacer"></span><span class="note">'+sol+' / '+chs.length+' 有 flag</span></div>'+
    '<div class="bd" style="padding-bottom:0">'+
     '<select onchange="evSwitch(this.value)" style="width:100%;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg2);color:var(--t0);font-size:12.5px">'+
      ('<option value="*"'+(CTF.event==='*'?' selected':'')+'>全部题库（跨题库搜索）</option>')+
      ((CTF.events||[]).map(e=>'<option value="'+esc(e.key)+'"'+(e.key===CTF.event?' selected':'')+'>'+esc(e.name)+'（'+e.n+' 题）</option>').join(''))+
     '</select></div>'+
    '<div class="bd" style="display:grid;gap:10px">'+
     '<input id="q" placeholder="搜题号 / 标题 / 附件名（搜不到会切到全部题库）" value="'+esc(CTFQ)+'" oninput="ctfSearch(this.value)" '+
       'style="padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg2);color:var(--t0);font-size:12.5px">'+
     '<div class="pillbar">'+[['all','全部'],['open','未解'],['done','已解']].map(([k,v])=>
       '<span class="mini '+(CTFFILTER===k?'on':'')+'" onclick="CTFFILTER=\''+k+'\';route()">'+v+'</span>').join('')+
       '<span class="spacer"></span><span class="note mono" style="font-size:11px">'+esc((CTF.event||''))+'</span></div>'+
     '<div class="pillbar">'+cats.map(k=>
       '<span class="mini '+(((CTFCAT||'ALL')===k)?'on':'')+'" onclick="CTFCAT=\''+k+'\';route()">'+esc(k==='ALL'?'全部领域':k)+'</span>').join('')+'</div>'+
    '</div><div class="attlist">'+list.map(c=>
      '<div class="attrow '+(c.rel===CTFSEL?'on':'')+'" onclick="chalPick(\''+encodeURIComponent(c.rel)+'\')">'+
      '<span class="mono" style="color:var(--t3);width:34px">'+esc(c.seq)+'</span>'+
      '<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(c.title)+'</span>'+
      (c.flag?'<span class="st ok">已发现答案</span>':'')+
      '<span class="note" style="font-size:11px">'+esc(c.category||'')+'</span></div>').join('')+
    '</div></div>'+
   '<div id="cdetail"><div class="card"><div class="bd"><span class="note">选一道题。</span></div></div></div></div>';
}
function chalPick(relEnc){ CTFSEL=decodeURIComponent(relEnc); route(); }
function chalReload(rel){
  if(!rel){ const z0=document.getElementById('cdetail'); if(z0) z0.innerHTML='<div class="card"><div class="bd"><span class="note">选一道题。</span></div></div>'; return }
  const box=document.querySelector('.content'); const py=box?box.scrollTop:0;
  jget('/api/ctf/chal?rel='+encodeURIComponent(rel)).then(d=>{
    CDETAIL=d;
    const el=document.getElementById('cdetail'); if(!el)return;
    el.innerHTML=chalHtml(d);
    // 内容高度在替换瞬间变短会把页面滚动夹小，这里还原
    if(box&&py){ box.scrollTop=py; requestAnimationFrame(function(){ if(box) box.scrollTop=py; }); }
  }).catch(e=>toast('读题目失败：'+e,1));
}
function keepInner(sel, render){
  const el=document.querySelector(sel); const y=el?el.scrollTop:0;
  render();
  const el2=document.querySelector(sel);
  if(el2&&y){ el2.scrollTop=y; requestAnimationFrame(function(){ if(el2) el2.scrollTop=y; }); }
}
function chalHtml(d){
  if(!d||!d.ok)return '<div class="card"><div class="bd"><span class="note">'+esc((d&&d.msg)||'读取失败')+'</span></div></div>';
  const rel=d.rel, t=d.task||{};
  const files=d.files||[];
  return '<div class="card"><div class="hd"><h2>'+esc(d.seq)+' · '+esc(t.title||d.slug)+'</h2><span class="spacer"></span>'+
     badge(t.category||'—')+' '+badge((t.score?t.score+' 分':'—'))+' '+badge(t.type||'static')+
     '<button class="mini del" title="把这道题的目录移进 _trash，并清掉队列/flag/黑板记录" '+
       'onclick="chalDel(\''+encodeURIComponent(rel)+'\')">删除本题</button></div>'+
   '<div class="bd" style="display:grid;gap:16px">'+
    (d.origin?'<div class="porigin">原始附件 <b class="mono">'+esc(d.origin)+'</b> → 题名 <b>'+esc(d.slug)+'</b>（flag 记在本题下）</div>':'')+
    '<div class="hintbox">'+
      '<div class="row"><b style="font-size:12.5px">提示</b><span class="spacer"></span>'+
        '<button class="mini" onclick="chalHint(\''+encodeURIComponent(rel)+'\')">补提示 / 目标地址</button></div>'+
      (d.hint?'<div class="hinttxt">'+esc(d.hint).replace(/\n/g,'<br>')+'</div>':'<div class="note">还没有提示。有线索就点右边写一句，下一轮 提示词会优先参考这条线索。</div>')+
      (d.url?'<div class="hinturl">目标地址 <a class="mono" href="'+esc(d.url)+'" target="_blank">'+esc(d.url)+'</a></div>':'')+
    '</div>'+
    '<div class="row"><span class="note mono" style="font-size:11.5px">'+esc(rel)+'</span><span class="spacer"></span>'+
      (d.writeup_head?'<button class="mini" onclick="openPath(\''+encodeURIComponent(rel+'/writeup.md')+'\')">查看解题报告</button>':'')+'</div>'+
    '<div class="tablewrap"><table><thead><tr><th>附件</th><th>大小</th><th>来源</th><th>文件校验值（SHA256）</th><th>操作</th></tr></thead><tbody>'+
     (files.length?files.map(f=>'<tr><td class="mono ellip" title="'+esc(f.name)+'">'+esc(f.name)+'</td>'+
      '<td class="num mono">'+fmtSize(f.size)+'</td><td class="note">'+esc(f.origin)+'</td>'+
      '<td class="mono" style="font-size:11px" title="'+esc(f.sha||'')+'">'+esc((f.sha||'').slice(0,16))+(f.sha?'…':'')+'</td>'+
      '<td><span class="mini" onclick="chatAttach(\''+encodeURIComponent(f.path)+'\')">送进对话</span> '+
      '<span class="mini" onclick="dlPath(\''+encodeURIComponent(f.path)+'\')">下载</span></td></tr>').join(''):
      '<tr><td colspan="5" class="note">还没有附件，往下拖文件上传。</td></tr>')+
    '</tbody></table></div>'+
    '<div class="drop" id="drop" onclick="document.getElementById(\'up\').click()" '+
      'ondragover="event.preventDefault();this.classList.add(\'hot\')" '+
      'ondragleave="this.classList.remove(\'hot\')" '+
      'ondrop="dropFiles(event)">把题目附件拖到这里，或点击选择（存到 files/_upload/）</div>'+
    '<input type="file" id="up" multiple style="display:none" onchange="upFiles(this,\''+encodeURIComponent(rel)+'\')">'+
    '<div class="card" style="box-shadow:none;background:var(--bg2)"><div class="hd"><h2>flag</h2><span class="spacer"></span>'+
      (d.flag?badge('已登记 · '+(({pending:'待验证',verified:'已验证',submitted:'已提交',rejected:'已驳回',found:'已发现'})[(d.flag_rec&&d.flag_rec.status)||'found']||'状态未知'),'ok'):badge('未登记',''))+'</div>'+
      '<div class="bd flagbox"><div class="flagline">'+
       '<input id="fv" value="'+esc(d.flag||'')+'" placeholder="flag{...} 或 bugku{...}" onfocus="this.select()" spellcheck="false">'+
       '<select id="fst">'+[['pending','待验证'],['verified','已验证'],['submitted','已提交'],['rejected','驳回']]
         .map(([k,v])=>'<option value="'+k+'" '+((d.flag_rec&&d.flag_rec.status===k)?'selected':'')+'>'+v+'</option>').join('')+'</select>'+
       '<button class="primary" onclick="flagSave(\''+encodeURIComponent(rel)+'\')">登记并写 flag.txt</button>'+
       '<button onclick="cp((document.getElementById(\'fv\')||{}).value)">复制</button></div>'+
       '<div class="note">登记会写 <span class="mono">challenges/…/flag.txt</span>；状态选「已验证 / 已提交」时同步进黑板 <span class="mono">solved</span>，agent 侧立刻可见。</div>'+
      '</div></div>'+
    (d["题目"]?'<details><summary class="note" style="cursor:pointer">题目原文</summary><pre class="term" style="height:auto;max-height:260px;margin-top:10px">'+esc(d["题目"])+'</pre></details>':'')+
   '</div></div>';
}
async function upFiles(input,relEnc){
  const rel=decodeURIComponent(relEnc);
  const fs=[...input.files]; if(!fs.length)return;
  for(const f of fs){
    const fd=new FormData(); fd.append('rel',rel); fd.append('file',f);
    const r=await fetch('/api/ctf/upload',{method:'POST',body:fd}).then(x=>x.json()).catch(e=>({ok:false,msg:String(e)}));
    toast(r.ok?('已上传 '+f.name):(r.msg||'上传失败'),r.ok?0:1);
  }
  input.value=''; chalReload(rel);
}
async function dropFiles(ev){
  ev.preventDefault(); document.getElementById('drop').classList.remove('hot');
  const rel=CTFSEL;
  const fs=[...ev.dataTransfer.files]; if(!fs.length)return;
  for(const f of fs){
    const fd=new FormData(); fd.append('rel',rel); fd.append('file',f);
    const r=await fetch('/api/ctf/upload',{method:'POST',body:fd}).then(x=>x.json()).catch(e=>({ok:false,msg:String(e)}));
    toast(r.ok?('已上传 '+f.name):(r.msg||'上传失败'),r.ok?0:1);
  }
  chalReload(rel);
}
function chatAttach(enc){ CHATFILES.push(decodeURIComponent(enc)); toast('已放进对话待发送'); location.hash='#/chat' }
function dlPath(enc){ location.href='/api/ctf/file?raw=1&path='+enc }
function openPath(enc){ window.open('/api/ctf/file?path='+enc,'_blank') }
async function chalDel(relEnc){
  const rel=decodeURIComponent(relEnc);
  const nm=(CTFSEL||rel).split('/').pop();
  if(!confirm('删除题目「'+nm+'」？\n\n目录会移到 _trash/（可找回），同时清掉它的队列、flag 登记和黑板记录。'+
              '\n\n按住 Shift 点确定 = 彻底删除，不进回收站。')) return;
  const purge=!!(window.event&&window.event.shiftKey);
  const r=await jpost('/api/ctf/chal_del',{rel:rel,purge:purge});
  toast(r.msg,r.ok?0:1);
  if(r.ok){ CTFSEL=''; CTF=null; ctfLoad(true); }
}

async function flagSave(relEnc){
  const rel=decodeURIComponent(relEnc);
  const v=(document.getElementById('fv').value||'').trim();
  const st=document.getElementById('fst').value;
  const r=await jpost('/api/ctf/flag',{rel:rel,flag:v,status:st,worker:'web',source:'console'});
  toast(r.msg,r.ok?0:1);
  if(r.ok){ CTF=null; ctfLoad(); setTimeout(()=>chalReload(rel),900) }
}

/* ---------------- 黑板 ---------------- */
function viewBB(){
  if(!needCtf())return ctfBody();
  setTimeout(bbLoad,0);
  return '<div class="card"><div class="hd"><h2>共享黑板</h2><span class="spacer"></span>'+
      '<span class="note mono" style="font-size:11px">'+esc(CTF.bbpath||'')+'</span>'+
      '<button class="mini" onclick="ctfReload()">刷新</button></div>'+
    '<div class="bd"><div class="note">三张表就是 agent 的共用记忆：<b>事实记录</b>：跨题共享信息、<b>尝试记录</b>：已尝试的解题路线、<b>已解决记录</b>：已验证答案。写进去的立刻被 <span class="mono">tools/blackboard.py</span> 读到。</div>'+
    '<div class="row" style="margin-top:12px;flex-wrap:wrap">'+
      '<select id="bkind"><option value="fact">事实记录</option><option value="attempt">尝试记录</option><option value="solved">已解决记录</option></select>'+
      '<input id="b1" placeholder="topic / rel / rel" style="min-width:210px;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg2);color:var(--t0);font-size:12.5px">'+
      '<input id="b2" placeholder="内容（事实 / 假设 / flag）" style="flex:1;min-width:260px;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg2);color:var(--t0);font-size:12.5px">'+
      '<input id="b3" placeholder="结果或来源（可选）" style="min-width:180px;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg2);color:var(--t0);font-size:12.5px">'+
      '<button class="primary" onclick="bbAdd()">写入</button></div>'+
    '</div></div><div id="bbbody" style="margin-top:16px"><div class="card"><div class="bd"><span class="note">读取中…</span></div></div></div>';
}
async function bbLoad(){
  const el=document.getElementById('bbbody'); if(!el)return;
  let d; try{ d=await jget('/api/ctf/bb') }catch(e){ el.innerHTML='<div class="card"><div class="bd"><span class="note">读黑板失败：'+esc(e)+'</span></div></div>'; return }
  const col=(title,rows,render,hint)=>'<div class="card"><div class="hd"><h2>'+title+'</h2><span class="spacer"></span><span class="note">'+rows.length+' 条</span></div>'+
    '<div class="bd" style="max-height:calc(100vh - 420px);overflow:auto">'+(rows.length?rows.map(render).join(''):'<div class="note" style="line-height:1.7"><b>暂无记录</b> · '+(hint||'这一列还空着')+'</div>')+'</div></div>';
  el.innerHTML='<div class="bbcols">'+
    col('跨题事实',d.facts||[],r=>'<div class="bbitem"><div class="k">'+esc(r.topic)+'</div><div>'+esc(r.fact)+'</div><div class="m">'+esc(r.source||'')+' · '+esc(r.created)+'</div></div>','<b>跨题事实</b>：环境结论、编码约定、账号口令这类「对后面所有题都有用」的信息。智能体通过 <span class="mono">blackboard.py add-fact</span> 写入，这里就能看到；你写进这里，下一轮派单的智能体也会读取。')+
    col('解题尝试',d.attempts||[],r=>'<div class="bbitem"><div class="k">'+esc((r.rel||'').split('/').pop())+' · '+esc(r.worker||'')+'</div><div>'+esc(r.hypothesis)+'</div><div class="m">'+esc(r.result||'')+' · '+esc(r.created)+'</div></div>','<b>试过什么</b>：每条记「题目 / 谁 / 假设 / 结果」。作用是防止下一路 agent 重复同一条死路；派单前会把这些记录自动加入提示词。')+
    col('已解决题目',d.solved||[],r=>'<div class="bbitem"><div class="k">'+esc((r.rel||'').split('/').pop())+'</div><div class="mono" style="font-size:12px">'+esc(r.flag)+'</div><div class="m">'+esc(r.worker||'')+' · '+esc(r.created)+'</div></div>','<b>已解与 flag</b>：登记为「已验证 / 已提交」的题目会显示在这一列，同时写进题目的 <span class="mono">flag.txt</span>。派单时主控靠这张表跳过已解、只派未解。')+
    '</div>';
}
async function bbAdd(){
  const kind=document.getElementById('bkind').value;
  const a=(document.getElementById('b1').value||'').trim();
  const b=(document.getElementById('b2').value||'').trim();
  const c=(document.getElementById('b3').value||'').trim();
  const body={kind:kind};
  if(kind==='fact'){ body.topic=a; body.fact=b; body.source=c||'web' }
  if(kind==='attempt'){ body.rel=a; body.hypothesis=b; body.result=c; body.worker='web' }
  if(kind==='solved'){ body.rel=a; body.flag=b; body.worker='web' }
  const r=await jpost('/api/ctf/bb',body);
  toast(r.msg,r.ok?0:1);
  if(r.ok){ document.getElementById('b1').value=''; document.getElementById('b2').value=''; document.getElementById('b3').value=''; bbLoad() }
}

/* ---------------- 路由接线 ---------------- */
Object.assign(ROUTES,{chat:["对话","/chat",viewChat],attach:["题目","/attach",viewAttach],bb:["黑板","/bb",viewBB]});
const _ctfRoute=route;
route=function(){
  _ctfRoute.apply(null,arguments);
  const h=(location.hash||'').replace(/^#\//,'').split('?')[0]||'dashboard';
  if(h==='chat'){ chatPaint() }
  if(h==='attach'){ chalReload(CTFSEL) }
};
renderNav();
if(!CTF) ctfLoad();
</script>
"""


CSS += r"""
.swarm-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}
.swarm-stat{border:1px solid var(--bd);border-radius:12px;padding:14px;background:var(--bg1)}
.swarm-stat .n{font:650 24px var(--mono);margin-top:6px;color:var(--t0)}
.swarm-columns{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(320px,.85fr);gap:14px;align-items:start}
.swarm-table{width:100%;border-collapse:collapse;font-size:12px}
.swarm-table th,.swarm-table td{padding:9px 8px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}
.swarm-table th{color:var(--t2);font-weight:600}
.swarm-msg{padding:10px 0;border-bottom:1px solid var(--bd);font-size:12px;line-height:1.65}
.swarm-msg:last-child{border-bottom:0}
.swarm-msg .meta{font-size:10.5px;color:var(--t3);margin-bottom:4px}
.swarm-empty{padding:24px 8px;text-align:center;color:var(--t3);font-size:12px}
.swarm-filter{min-width:240px;max-width:420px}
@media(max-width:900px){.swarm-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.swarm-columns{grid-template-columns:1fr}}
"""
JS += r"""
function viewSwarm(){
  return '<div class="card"><div class="hd"><div><h2>蜂群指挥中心</h2><div class="note">任务调度 · 智能体协作 · 独立验证 · 失败复盘</div></div><span class="spacer"></span><input id="swarmRel" class="swarm-filter" placeholder="输入题目路径筛选（可留空）"><button class="primary mini" onclick="swarmLoad()">刷新数据</button></div><div class="bd"><div class="note">只读监控面板：不会启动扫描、运行智能体或提交 Flag。队列数据来自本机蜂群数据库。</div></div></div><div id="swarmBody" style="margin-top:14px"><div class="card"><div class="swarm-empty">正在读取蜂群运行状态…</div></div></div>';
}
async function swarmLoad(){
  const el=document.getElementById('swarmBody'); if(!el)return;
  const relv=(document.getElementById('swarmRel')?.value||'').trim();
  let d;
  try{d=await jget('/api/swarm/state'+(relv?'?rel='+encodeURIComponent(relv):''));}
  catch(e){el.innerHTML='<div class="card"><div class="bd">读取数据失败：'+esc(e)+'</div></div>';return;}
  const counts=d.counts||{};
  const stat=(k,label)=>'<div class="swarm-stat"><div class="note">'+label+'</div><div class="n">'+Number(counts[k]||0)+'</div></div>';
  const statusNames={queued:'排队中',running:'运行中',done:'已完成',dead:'失败终止',unknown:'未知状态'};
  const roleNames={recon:'侦察员',solver:'解题员',verifier:'验证员',rescue:'救援员',commander:'总指挥','ctf-commander':'总指挥','ctf-web':'Web 专家','ctf-crypto':'密码学专家','ctf-misc':'综合题专家','ctf-reverse':'逆向分析专家','ctf-pwn':'二进制利用专家'};
  const kindNames={recon:'侦察线索',handoff:'任务交接',solver:'解题结果',verification:'验证结果',rescue:'救援记录',note:'协作备注'};
  const status=s=>'<span class="st '+esc(s||'')+'" title="内部状态：'+esc(s||'unknown')+'">'+esc(statusNames[s]||s||'未知状态')+'</span>';
  const role=s=>roleNames[String(s||'').toLowerCase()]||s||'未知角色';
  const kind=s=>kindNames[String(s||'').toLowerCase()]||s||'协作消息';
  const tasks=d.tasks||[], msgs=d.messages||[];
  const taskRows=tasks.length?tasks.map(t=>'<tr><td class="mono" title="'+esc(t.task_id)+'">'+esc(t.task_id)+'</td><td>'+esc(t.scope)+'</td><td>'+status(t.status)+'</td><td class="mono">'+esc(t.attempts)+' / '+esc(t.max_attempts)+'</td><td title="'+esc(t.owner||'')+'">'+esc(t.owner||'—')+'</td><td>'+esc(t.last_error||'—')+'</td></tr>').join(''):'<tr><td colspan="6"><div class="swarm-empty">当前没有持久化任务。启动蜂群调度器，并投递授权范围内的题目后，任务会显示在这里。</div></td></tr>';
  const messageRows=msgs.length?msgs.map(m=>'<div class="swarm-msg"><div class="meta">消息 #'+esc(m.id)+' · 题目：'+esc(m.rel)+' · '+esc(kind(m.kind))+' · '+esc(role(m.sender))+' → '+esc(role(m.recipient))+' · '+esc(new Date(Number(m.created)*1000).toLocaleString('zh-CN',{hour12:false}))+'</div><div>'+esc(m.body)+'</div></div>').join(''):'<div class="swarm-empty">暂时没有智能体协作消息。</div>';
  const err=d.db_error?'<div class="note" style="color:var(--danger)">数据库读取提示：'+esc(d.db_error)+'</div>':'';
  el.innerHTML='<div class="swarm-grid">'+stat('queued','等待调度')+stat('running','正在执行')+stat('done','已完成')+stat('dead','失败终止')+'</div>'+
    '<div class="swarm-columns"><div class="card"><div class="hd"><h2>任务队列</h2><span class="spacer"></span><span class="note">共 '+tasks.length+' 条</span></div><div class="bd" style="overflow:auto"><table class="swarm-table"><thead><tr><th>任务编号</th><th>题目范围</th><th>当前状态</th><th>已尝试 / 上限</th><th>执行进程</th><th>最近错误</th></tr></thead><tbody>'+taskRows+'</tbody></table>'+err+'</div></div>'+
    '<div class="card"><div class="hd"><h2>智能体协作记录</h2><span class="spacer"></span><span class="note">最近 '+msgs.length+' 条</span></div><div class="bd" style="max-height:650px;overflow:auto">'+messageRows+'</div></div></div>'+
    '<div class="note" style="margin-top:10px">数据库位置：'+esc(d.db_path||'未定位')+' · '+(d.db_exists?'连接正常':'尚未生成')+' · 累计协作消息 '+Number(d.message_count||0)+'</div>';
}
Object.assign(ROUTES,{swarm:["蜂群指挥中心","/swarm",viewSwarm]});
let _swarmTimer=null;
const _swarmRoute=route;
route=function(){
  _swarmRoute.apply(null,arguments);
  const h=(location.hash||'').replace(/^#\\//,'').split('?')[0]||'dashboard';
  if(_swarmTimer){clearInterval(_swarmTimer);_swarmTimer=null;}
  if(h==='swarm'){
    swarmLoad();
    _swarmTimer=setInterval(swarmLoad,5000);
  }
};

"""

BLOCK = CSS + JS