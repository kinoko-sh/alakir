const $=id=>document.getElementById(id);
const shapes={
  grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  repeat:'M20 9a8 8 0 1 0 0 6 M20 4v5h-5 M12 7v5l3 2',
  code:'M7 6l-6 6 6 6m10-12 6 6-6 6M14 4l-4 16',
  box:'M12 2l9 5v10l-9 5-9-5V7z M3 7l9 5 9-5M12 12v10',
  db:'M3 6a9 4 0 1 1 18 0 9 4 0 1 1-18 0v12a9 4 0 0 0 18 0V6M3 12a9 4 0 0 0 18 0',
  stream:'M2 7q4-4 10 0t10 0M2 12q4-4 10 0t10 0M2 17q4-4 10 0t10 0',
  key:'M13 13a6 6 0 1 0-2-2L2 20v2h5v-3h3z M17 7h.1',
  list:'M4 5h2M4 12h2M4 19h2M10 5h10M10 12h10M10 19h10',
  bolt:'M14 2 4 14h7l-1 8 10-13h-7z',
  clock:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M12 6v6l4 2',
  layers:'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  meter:'M3 18a10 10 0 1 1 18 0zM12 14l5-6M6 12h1m5-5v1',
  nodes:'M9 2h6v5H9zM2 17h6v5H2zM16 17h6v5h-6zM12 7v5M5 17v-5h14v5',
  cloud:'M6 19a5 5 0 0 1-1-10 7 7 0 0 1 14 2 4 4 0 0 1-1 8z',
  disk:'M3 14l3-10h12l3 10v6H3zM3 14h18M16 17h2',
  shield:'M12 2l8 3v7q0 6-8 10-8-4-8-10V5zM8 12l3 3 5-6',
  arrows:'M2 8h19l-4-4M22 16H3l4 4',
  globe:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20',
  chip:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
  search:'M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0M15 15l6 6',
  help:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M9 9a3 3 0 1 1 4 3q-1 0-1 2M12 17h.1',
  focus:'M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M8 12a4 4 0 1 0 8 0 4 4 0 1 0-8 0',
  book:'M12 6Q8 3 2 4v15q6-1 10 2 4-3 10-2V4q-6-1-10 2v15',
  fit:'M3 9V3h6m6 0h6v6m0 6v6h-6m-6 0H3v-6',close:'M5 5l14 14M5 19 19 5'
};
const icon=(name,size=17)=>'<svg aria-hidden="true" width="'+size+'" height="'+size+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+shapes[name]+'"/></svg>';
document.querySelectorAll('i[data-icon]').forEach(i=>i.innerHTML=icon(i.dataset.icon));
const escapeText=s=>s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
const evidence={
 dur:{type:'TLC',id:'OS-DUR-001',node:'wal',title:'When is WAL reclamation safe?',
  steps:['Start with two committed WAL segments on at least two of three disks. Raft commitment is assumed.','Upload saves bytes in CAS. Publish makes their digest discoverable after a restart.','Reclaim through index i only when every segment through i has a readable reference. Publishing 2 before 1 leaves a gap.'],
  limit:'This finite model covers two segments with immutable keys and complete visibility. It leaves out elections, repairs, replay and same-key conflicts.',
  files:['Durability.qnt','Durability.cfg','UploadOnly.cfg','Durability','UploadOnly']},
 ipc:{type:'Verus',id:'OS-IPC-001',node:'ipc',title:'Can the two block badges collide?',
  steps:['The supervisor derives both sender capabilities from a receive-capable source. The proof passes an arbitrary original badge.','The production helper returns the requested badge when it fits. The two declared values are 1 and 2.','Verus checks that both grants succeed, their bits do not overlap, and the maximum stays below the reserved marker.'],
  limit:'This checks Rust selection logic and constants. It assumes the supervisor supplies those inputs. Installation, delivery and driver policy are outside this proof.',
  files:['block_endpoint.rs','endpoint.rs','badges.rs','Verus']},
 lean:{type:'Lean',id:'Exploratory model',node:'ipc',title:'Can a derived badge enter the reserved range?',
  steps:['Creation starts at badge zero. A receive-capable grant checks the requested badge. A send-only grant preserves the old one.','The single-step lemma requires a safe source. Induction supplies that hypothesis at every step in a finite derivation.','The theorem only bounds the resulting badge. A send-only grant can ignore an out-of-range request.'],
  limit:'This is a proof about an abstract Lean model using natural numbers. Correspondence with the kernel has not been proved.',
  files:['Endpoint.lean','Lean']}
};
const all=Object.entries(nodes).map(([id,[name,col,row,deps,group,art,...pairs]])=>({
 id,name,col,row,deps:deps?deps.split(' '):[],group,art,pairs,checked:pairs.map(p=>p[2]).filter(Boolean)
}));
const byId=Object.fromEntries(all.map(n=>[n.id,n]));
for(const n of all)n.users=all.filter(x=>x.deps.includes(n.id)).map(x=>x.id);
const pill=k=>'<span class="pill '+(k||'')+'"><em class="dot '+(k||'')+'"></em>'+(k?evidence[k].type:'Open')+'</span>';
const btn=(id,label)=>'<button class="chip" data-node="'+id+'">'+(label||byId[id].name)+'</button>';
const chips=ids=>'<div class="chips">'+ids.map(id=>btn(id)).join('')+'</div>';
let current=byId.wal, mode='graph', focused=false;
const canvas=$('canvas'),world=$('world'),panel=$('panel'),dialog=$('dialog');
function contract(){
 const n=current;
 panel.innerHTML='<div class="top"><div class="label">'+icon(n.art,19)+n.group+'</div><span class="eyebrow">'+n.pairs.length+' pair'+(n.pairs.length>1?'s':'')+'</span></div><h2>'+n.name+'</h2>'+
 '<p class="sub">'+({wal:'Write-ahead log · local persistence and archival',rsm:'Replicated state machine',ipc:'Inter-process communication',cas:'Content-addressed storage',do:'Per-key durable state'}[n.id]||'Proposed component contract')+'</p>'+
 (n.id==='wal'?'<div class="crumb">Durability &nbsp;›&nbsp; Single disk loss &nbsp;›&nbsp; Reclamation</div>':'')+
 '<section><h3>Assumptions & guarantees</h3><div class="sub hint">A = what we need &nbsp;·&nbsp; G = what follows</div>'+
 n.pairs.map(([a,g,k],i)=>({k,html:'<div class="card '+(k?'checked':'')+'"><div class="top"><span class="eyebrow">'+(k?evidence[k].id:'Pair 0'+(i+1))+'</span>'+pill(k)+'</div><div class="line"><b>A'+(i+1)+'</b><span>'+a+'</span></div><div class="line g"><b>G'+(i+1)+'</b><span>'+g+'</span></div>'+
 (k?'<button class="cta" data-proof="'+k+'">'+icon('book')+(k==='dur'?'Explore model & trace':'Read proof & explanation')+'</button>':'')+'</div>'})).sort((a,b)=>Number(!!b.k)-Number(!!a.k)).map(x=>x.html).join('')+'</section>'+
 '<section><h3>Connections</h3>'+(n.deps.length?'<div class="hint">Depends on</div>'+chips(n.deps):'')+(n.users.length?'<div class="hint">Used by</div>'+chips(n.users):'')+'</section>';
 panel.scrollTop=0;
}
function show(title,body){
 $('content').innerHTML='<div class="top">'+title+'<button class="close" aria-label="Close" id="close">'+icon('close',20)+'</button></div>'+body;
 $('close').onclick=()=>dialog.close();if(!dialog.open)dialog.showModal();dialog.scrollTop=0;
}
function trace(){
 const states=sources.UploadOnly.split(/^State /m).slice(1);
 let i=0;
 function step(){
  const state=states[i];
  const field=name=>state.split(name+' = ')[1].split('\n')[0];
  const index=Number(states.at(-1).match(/dropCopy\("[ABC]",\s*(\d+),/)[1]);
  const copies=field('copies').match(/\{[^}]*\}/g)[index-1];
  $('trace').innerHTML='<div class="top"><strong>Counterexample · '+(i+1)+' / '+states.length+'</strong><div><button id="prev" aria-label="Previous state" '+(!i?'disabled':'')+'>←</button> <button id="next" aria-label="Next state" '+(i===states.length-1?'disabled':'')+'>→</button></div></div>'+
  '<b>'+escapeText(state.split('<')[1].split('>')[0].split(' line')[0])+'</b>'+
  '<div class="disks">'+['A','B','C'].map(d=>'<span>'+d+' · '+(copies.includes(d)?'copy':field('lost').includes(d)?'lost':'empty')+'</span>').join('')+'</div>'+
  'Segment '+index+' · Objects '+escapeText(field('objects'))+' · Checkpoints '+escapeText(field('checkpoints'))+(i===states.length-1?'<p>The object survived. No disk has its digest, and publication never happened.</p>':'');
  $('prev').onclick=()=>{i--;step()};$('next').onclick=()=>{i++;step()};
 }
 step();
}
function proof(k){
 const e=evidence[k];
 show('<div class="label">'+pill(k)+e.id+'</div>','<h2>'+e.title+'</h2><ol>'+e.steps.map(s=>'<li>'+s+'</li>').join('')+'</ol>'+
 (k==='dur'?'<div class="trace" id="trace"></div>':'')+
 '<h3>Where the check stops</h3><p>'+e.limit+'</p><h3>Source & recorded output</h3>'+
 e.files.map((file,i)=>'<details '+(!i?'open':'')+'><summary><code>'+file+(file.includes('.')?'':' · output')+'</code></summary><pre tabindex="0">'+escapeText(sources[file]).split('\n').map(l=>/^\s*(\/\/|\\\*|--)/.test(l)?'<span>'+l+'</span>':l).join('\n')+'</pre></details>').join(''));
 if(k==='dur')trace();
}
const w=196,h=46,dx=238,dy=84;
let scale=1,tx=0,ty=0,W,H,drag=null;
function transform(){
 world.style.transform='translate('+tx+'px,'+ty+'px) scale('+scale+')';
 $('scale').textContent=Math.round(scale*100)+'%';
}
function fit(){
 if(canvas.classList.contains('compact'))return;
 scale=Math.min(1.35,(canvas.clientWidth-18)/W,(canvas.clientHeight-12)/H);
 if(canvas.clientWidth<600) scale=Math.max(.74,scale);
 tx=(canvas.clientWidth-W*scale)/2;ty=(canvas.clientHeight-H*scale)/2;transform();
}
function zoom(f){
 const old=scale;scale=Math.min(2.6,Math.max(.32,scale*f));
 tx+=(canvas.clientWidth/2-tx)*(1-scale/old);
 ty+=(canvas.clientHeight/2-ty)*(1-scale/old);transform();
}
function path(a,b){
 const x=a.x,y=a.y,X=b.x,Y=b.y;
 if(y===Y){
  const sign=Math.sign(X-x);
  return 'M'+(x+sign*w/2)+' '+y+'H'+(X-sign*(w/2+2));
 }
 const reverse=y<Y;
 const start=y+(reverse?h/2:-h/2),end=Y+(reverse?-h/2-2:h/2+2);
 if(reverse&&Y-y<=dy+1)return 'M'+x+' '+start+'C'+x+' '+(start+25)+' '+X+' '+(end-25)+' '+X+' '+end;
 if(Math.abs(y-Y)<=dy+1) return 'M'+x+' '+start+'C'+x+' '+(start-25)+' '+X+' '+(end+25)+' '+X+' '+end;
 const lane=x+(X>x||x===X&&x<dx?dx/2:-dx/2);
 return 'M'+x+' '+start+'V'+(y-dy/2)+'H'+lane+'V'+(Y+dy/2)+'H'+X+'V'+end;
}
function graph(){
 const n=current, points={}, neighbors=[...n.users,...n.deps];
 const compact=focused&&canvas.clientWidth<600;
 canvas.classList.toggle('compact',compact);
 if(compact){
   const lane=(name,ids)=>ids.length?'<div class="eyebrow">'+name+'</div>'+chips(ids):'';
   world.style.transform='none';
   world.innerHTML=lane('Used by ↑',n.users)+'<div class="pin">'+icon(n.art)+' '+n.name+'</div>'+lane('↑ Depends on',n.deps);
   canvas.scrollTop=0;return;
 }
 if(focused){
  const sets=[n.users,[n.id],n.deps].filter(s=>s.length);
  const cols=Math.max(...sets.map(s=>s.length));
  W=cols*dx;H=sets.length*dy;
  sets.forEach((s,r)=>s.forEach((id,c)=>points[id]={x:W/2+(c-(s.length-1)/2)*dx,y:dy*(r+.5)}));
 }else{
  W=4*dx;H=8*dy+h+22;
  all.forEach(o=>points[o.id]={x:dx*(o.col+.5),y:dy*o.row+h/2+11});
 }
 const edges=[];
 for(const node of all){
  if(!points[node.id])continue;
  for(const dep of node.deps){
   if(!points[dep])continue;
   const hit=n.id===node.id||n.id===dep;
   if(focused&&!hit)continue;
   edges.push({hit,line:path(points[dep],points[node.id])});
  }
 }
 const colors=['#bec6d8','#6855dc'];
 world.innerHTML='<svg id="edges" width="'+W+'" height="'+H+'" aria-hidden="true"><defs>'+colors.map((c,i)=>'<marker id="a'+i+'" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0L7 3.5 0 7Z" fill="'+c+'"/></marker>').join('')+'</defs>'+
 edges.sort((a,b)=>a.hit-b.hit).map(e=>'<path d="'+e.line+'" stroke="'+colors[+e.hit]+'" fill="none" stroke-width="'+(e.hit?2.5:1.55)+'" stroke-linejoin="round" marker-end="url(#a'+(+e.hit)+')"/>').join('')+'</svg>'+
 Object.entries(points).map(([id,{x,y}])=>{
  const t=byId[id];
  return '<button class="node '+(id===n.id?'active':neighbors.includes(id)?'near':'')+'" data-node="'+id+'" aria-pressed="'+(id===n.id)+'" style="left:'+(x-w/2)+'px;top:'+(y-h/2)+'px;width:'+w+'px;height:'+h+'px">'+icon(t.art,19)+t.name+(t.checked.length?t.checked:['']).map(k=>'<em class="dot '+k+'"></em>').join('')+'</button>';
 }).join('');
}
const row=(node,sub,main,k,openProof=false)=>'<button class="row '+(current.id===node?'selected':'')+'" '+(openProof?'data-proof="'+k+'"':'data-node="'+node+'"')+'><span><small>'+sub+'</small>'+main+'</span>'+pill(k)+'</button>';
function list(){
 const groups={
 'Durability':['wal','raft','rsm','cas','object','cache','blk','logs','neon','kafka'],
 'Isolation & authority':['ipc','topology','kernel','hardware','supervisor','tls','workers'],
 'Progress & resource bounds':['budget','clock','leases','net','wasm'],
 'Execution & external effects':['effects','do','durable','apps']};
 $('listing').innerHTML=mode==='proofs'?'<h2>Evidence</h2><p class="sub">A result applies only to its stated claim.</p><details open><summary>Recorded checks</summary>'+
 Object.entries(evidence).map(([k,e])=>row(e.node,e.id+' · '+byId[e.node].name,e.title,k,true)).join('')+'</details>':
 '<h2>Claim tree</h2><p class="sub">Choose a guarantee to see the assumptions it depends on.</p>'+
 Object.entries(groups).map(([g,ids])=>'<details '+(ids.includes(current.id)?'open':'')+'><summary>'+g+'</summary>'+
 ids.map(id=>byId[id].pairs.map(([,goal,k],i)=>row(id,byId[id].name+' · G'+(i+1),goal,k).replace('data-node','data-pair="'+i+'" data-node')).join('')).join('')+'</details>').join('');
}
function render(reset=true){
 for(const id of ['graph','tree','proofs'])$(id).setAttribute('aria-pressed',mode===id);
 $('focus').setAttribute('aria-pressed',focused);
 $('focus').hidden=mode!=='graph';
 canvas.hidden=mode!=='graph';$('listing').hidden=mode==='graph';
 document.querySelector('footer').hidden=mode!=='graph';
 if(mode==='graph'){graph();if(reset)fit()}else{list();$('listing').scrollTop=0}
 contract();
}
function select(id,pair){
 const same=id===current.id;
 current=byId[id];if(!same)history.pushState(null,'','#'+id);
 if(mode==='tree'&&pair!==undefined){
  contract();
  document.querySelectorAll('#listing .row').forEach(el=>el.classList.toggle('selected',el.dataset.node===id&&el.dataset.pair===pair));
  const card=[...panel.querySelectorAll('.card')].find(el=>el.querySelector('b').textContent==='A'+(+pair+1));
  if(card){card.style.borderColor='#7865e2';panel.scrollTop=card.offsetTop-panel.offsetTop-130;}
 }else{
  const reset=focused||mode!=='graph'||!same&&innerWidth<600;mode='graph';render(reset);
 }
 if(matchMedia('(max-width:820px)').matches)panel.scrollIntoView({block:'start'});
}
document.addEventListener('click',e=>{
 const b=e.target.closest('button');
 if(!b)return;
 if(b.dataset.node){dialog.close();select(b.dataset.node,b.dataset.pair)}
 if(b.dataset.proof){
  const k=b.dataset.proof;
  if(current.id!==evidence[k].node)select(evidence[k].node);
  proof(k);
 }
});
for(const id of ['graph','tree','proofs'])$(id).onclick=()=>{mode=id;render()};
$('focus').onclick=()=>{focused=!focused;render()};
$('plus').onclick=()=>zoom(1.18);$('minus').onclick=()=>zoom(1/1.18);
$('fit').onclick=$('scale').onclick=fit;
canvas.onpointerdown=e=>{
 if(e.target.closest('button')||canvas.classList.contains('compact'))return;
 canvas.setPointerCapture(e.pointerId);drag=[e.clientX-tx,e.clientY-ty];canvas.classList.add('drag');
};
canvas.onpointermove=e=>{if(drag){tx=e.clientX-drag[0];ty=e.clientY-drag[1];transform()}};
canvas.onlostpointercapture=()=>{drag=null;canvas.classList.remove('drag')};
canvas.onfocusin=e=>{
 if(!e.target.matches('.node:focus-visible'))return;
 const r=e.target.getBoundingClientRect(),c=canvas.getBoundingClientRect();
 if(r.left<c.left||r.right>c.right||r.top<c.top||r.bottom>c.bottom){
 tx+=c.left+c.width/2-r.left-r.width/2;ty+=c.top+c.height/2-r.top-r.height/2;transform()}
};
$('guide').onclick=()=>show('<span class="label">Reading the map</span>',
 '<h2>Start with one guarantee</h2><p>Choose a component. Arrows run from a provider to its consumer. Purple links mark direct dependencies and users. Focus hides everything else.</p><p>Each A is an assumption. Its matching G is the guarantee we want under that assumption. The graph describes the design. Most contracts are still open.</p><h3>What has been checked?</h3><p>Open means no formal evidence is attached here. A colored dot means at least one check exists for the component.</p><p>'+pill('dur')+' Finite state exploration of a Quint model compiled to TLA+.</p><p>'+pill('ipc')+' A proof over Rust source and its inputs.</p><p>'+pill('lean')+' A theorem about an abstract model.</p><p>None of these results verifies a whole service. Use Claims to follow a goal and Evidence to read the recorded checks. Source and output are embedded snapshots.</p>');
$('search').onclick=()=>{
 show('<span class="label">Find components & contracts</span>','<input id="query" aria-label="Search" placeholder="Try WAL, fencing, OS-IPC-001…" autocomplete="off"><div id="results"></div>');
 const q=$('query');q.focus();
 q.oninput=()=>{
  const text=q.value.toLowerCase().trim();
  const rank=n=>n.name.toLowerCase()===text||n.id===text?0:n.name.toLowerCase().includes(text)?1:2;
  const matches=all.filter(n=>[n.name,n.group,n.id,...n.pairs.flat(),...n.checked.map(k=>evidence[k].id)].join(' ').toLowerCase().includes(text)).sort((a,b)=>rank(a)-rank(b));
  $('results').innerHTML=matches.map(n=>row(n.id,n.group,n.name,n.checked[0])).join('')||'<p>No matching component.</p>';
 };
 q.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('results').querySelector('button')?.click()}};q.oninput();
};
document.addEventListener('keydown',e=>{if(e.key==='/'&&!dialog.open){e.preventDefault();$('search').click()}});
dialog.onclick=e=>{if(e.target===dialog)dialog.close()};
function openLocation(){
 const hash=location.hash.slice(1);
 const key=Object.keys(evidence).find(k=>evidence[k].id===hash);
 dialog.close();
 current=key?byId[evidence[key].node]:Object.hasOwn(byId,hash)?byId[hash]:byId.wal;
 mode='graph';
 render();
 if(key)proof(key);
}
window.onpopstate=openLocation;
window.onresize=()=>{if(mode==='graph'){graph();fit()}};
if(innerWidth<600)focused=true;
openLocation();
