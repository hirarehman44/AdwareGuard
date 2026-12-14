const svg=document.getElementById('radar'),NS='http://www.w3.org/2000/svg',cx=300,cy=190,info=document.getElementById('nodeinfo');
const col=n=>n.status=='suspicious'?'#ff5d73':n.status.startsWith('known')?'#f5b942':n.tp?'#8b5cf6':'#22d3ee';
function el(t,a,p=svg){const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);p.appendChild(e);return e}
function h(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
// Detail panel is built with textContent only (domains, URLs and notes come from scanned pages and are untrusted).
function show(n){info.replaceChildren();info.classList.remove('mut');
 info.append(h('b',n.domain),h('span',' · '+n.status,'mut'));
 info.append(h('p',`${n.browser_requests} browser request(s) · ${n.html_references} HTML reference(s) · types: ${n.types.join(', ')||'none'}${n.blocked?' · '+n.blocked+' blocked':''}`));
 const f=h('p');f.append(h('b','Related findings: '));f.append(document.createTextNode(n.related_findings.length?n.related_findings.map(x=>`${x.title} (${x.severity})`).join('; '):'none recorded'));info.append(f);
 const r=h('p');r.append(h('b','Reputation: '));r.append(document.createTextNode(n.reputation.length?n.reputation.map(x=>`${x.source}: ${x.status}`).join('; '):n.reputation_note));info.append(r);
 if(n.requests.length){const t=h('table'),hd=h('tr');['Origin','Type','Status','URL'].forEach(x=>hd.append(h('th',x)));t.append(hd);
  n.requests.slice(0,6).forEach(q=>{const tr=h('tr');[q.origin=='browser'?'browser':'HTML (not fetched)',q.type,(q.status||'-')+(q.blocked?' blocked':''),q.url.slice(0,70)].forEach(x=>tr.append(h('td',x)));t.append(tr)});info.append(t)}
 if(n.events.length){const e=h('p');e.append(h('b','Scan events: '));e.append(document.createTextNode(n.events.map(x=>x.label).join('; ')));info.append(e)}}
const others=NODES.filter(n=>n.tp);let sel=null;
others.forEach((n,i)=>{const a=2*Math.PI*i/Math.max(others.length,1),r=120+(i%2)*50;n.x=cx+r*Math.cos(a);n.y=cy+r*.8*Math.sin(a);
 el('line',{x1:cx,y1:cy,x2:n.x,y2:n.y,stroke:col(n),'stroke-opacity':.5});});
others.forEach(n=>{const c=el('circle',{cx:n.x,cy:n.y,r:6+Math.min(n.n,8),fill:col(n),'fill-opacity':.8,tabindex:0,role:'button','aria-label':n.domain+' '+n.status});el('text',{x:n.x+10,y:n.y+3}).textContent=n.domain.slice(0,26);
 const pick=()=>{if(sel)sel.classList.remove('sel');sel=c;c.classList.add('sel');show(n)};c.onclick=pick;c.onkeydown=e=>{if(e.key=='Enter'||e.key==' ')pick()}});
let host='';try{host=new URL(SITE).hostname}catch(e){}
el('circle',{cx,cy,r:22,fill:'#22d3ee'});el('text',{x:cx-Math.min(60,host.length*3),y:cy+38}).textContent=host.slice(0,30)||'Scanned site';
if(!others.length)el('text',{x:cx-130,y:cy+70}).textContent='No third-party domains were observed for this scan.';
