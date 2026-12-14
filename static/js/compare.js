const $=id=>document.getElementById(id);
$('cgo').onclick=async()=>{$('cerr').textContent='';$('cmsg').textContent='';
 const r=await fetch('/api/compare',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url_a:$('ua').value,url_b:$('ub').value})});const d=await r.json();
 if(!r.ok){$('cerr').textContent=d.error;return}
 $('cgo').disabled=true;$('cmsg').textContent='Scanning both websites (about 10-30 s)...';
 const t=setInterval(async()=>{const [a,b]=await Promise.all([d.a,d.b].map(i=>fetch(`/api/scan/${i}/status`).then(x=>x.json())));
  $('cmsg').textContent=`Site A: ${a.done?a.status:a.msg||'running'} · Site B: ${b.done?b.status:b.msg||'running'}`;
  if(a.done&&b.done){clearInterval(t);location=`/compare/${d.a}/${d.b}`}},900)};
