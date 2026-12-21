(function(){
  var form=document.getElementById('scanForm'),input=document.getElementById('urlInput'),err=document.getElementById('formErr'),btn=document.getElementById('scanBtn');
  var card=document.getElementById('progressCard'),formCard=document.getElementById('formCard'),stepsEl=document.getElementById('steps'),bar=document.getElementById('bar');
  var pct=document.getElementById('pct'),phase=document.getElementById('phase'),runErr=document.getElementById('runErr'),target=document.getElementById('scanTarget');
  var timer=null,icons={done:'✓',warn:'!',skipped:'–',running:'',pending:''};
  function show(el,t){el.textContent=t;el.classList.remove('hidden')}
  function render(st){
    bar.style.width=st.progress+'%';pct.textContent=st.progress+'%';
    stepsEl.textContent='';
    st.steps.forEach(function(s){var li=document.createElement('li');li.className=s.state;var d=document.createElement('span');d.className='st';d.textContent=icons[s.state]||'';
      var l=document.createElement('span');l.textContent=s.label;li.appendChild(d);li.appendChild(l);stepsEl.appendChild(li);if(s.state==='running')phase.textContent=s.label+'…'});
  }
  function poll(id){
    function tick(){fetch('/api/scan/'+encodeURIComponent(id)+'/status',{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(st){
      if(st.error&&st.state!=='failed'){show(runErr,st.error);return}
      render(st);
      if(st.state==='completed'){phase.textContent='Scan complete';setTimeout(function(){location.href='/scan/'+encodeURIComponent(id)},350);return}
      if(st.state==='failed'){show(runErr,st.error||'Scan failed.');btn&&(btn.disabled=false);formCard.style.display='';return}
      timer=setTimeout(tick,500)}).catch(function(){timer=setTimeout(tick,1500)})}
    tick();
  }
  function start(url){
    err.classList.add('hidden');runErr.classList.add('hidden');btn.disabled=true;
    pgFetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:url})}).then(function(r){return r.json().then(function(j){return[r.ok,j]})}).then(function(x){
      if(!x[0]){show(err,x[1].error||'Request failed.');btn.disabled=false;return}
      formCard.style.display='none';card.classList.remove('hidden');target.textContent=url;poll(x[1].scan_id);
    }).catch(function(){show(err,'Network error - could not reach the PhishGuard server.');btn.disabled=false});
  }
  form.addEventListener('submit',function(e){e.preventDefault();var v=input.value.trim();if(!v){show(err,'Please enter a URL to scan.');return}start(v)});
  var resume=card.dataset.resume;
  if(resume){formCard.style.display='none';card.classList.remove('hidden');target.textContent=resume;poll(resume)}
  else if(card.dataset.autostart&&input.value.trim()){start(input.value.trim())}
})();
