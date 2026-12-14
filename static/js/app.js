const $=id=>document.getElementById(id);let sid=null,timer=null;
$('go').onclick=async()=>{$('err').textContent='';document.querySelectorAll('.stages li').forEach(l=>l.className='');
 const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:$('u').value})});const d=await r.json();
 if(!r.ok){$('err').textContent=d.error;return}sid=d.id;$('stop').hidden=false;$('go').disabled=true;timer=setInterval(poll,700)};
$('stop').onclick=()=>fetch(`/api/scan/${sid}/cancel`,{method:'POST'});
async function poll(){const d=await (await fetch(`/api/scan/${sid}/status`)).json();$('msg').textContent=d.msg;
 document.querySelectorAll('.stages li').forEach((l,i)=>l.className=i<d.stage?'ok':i==d.stage&&!d.done?'run':'');
 if(d.done){clearInterval(timer);$('go').disabled=false;$('stop').hidden=true;
  if(d.status=='Completed')location='/scan/'+sid;else $('msg').textContent='Scan '+d.status.toLowerCase()+'. Check scan history for details.'}}
