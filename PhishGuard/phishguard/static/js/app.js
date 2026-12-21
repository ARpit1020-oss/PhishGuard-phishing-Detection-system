(function(){
  var csrf=(document.querySelector('meta[name=csrf-token]')||{}).content||'';
  window.pgFetch=function(url,opts){opts=opts||{};opts.headers=Object.assign({'X-CSRF-Token':csrf},opts.headers||{});opts.credentials='same-origin';return fetch(url,opts)};
  var sb=document.getElementById('sidebar'),mb=document.getElementById('menuBtn');
  if(mb)mb.addEventListener('click',function(e){e.stopPropagation();sb.classList.toggle('open')});
  document.addEventListener('click',function(e){if(sb&&sb.classList.contains('open')&&!sb.contains(e.target))sb.classList.remove('open')});
  document.querySelectorAll('.tab').forEach(function(t){t.addEventListener('click',function(){
    document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('on')});document.querySelectorAll('.pane').forEach(function(x){x.classList.remove('on')});
    t.classList.add('on');document.getElementById(t.dataset.pane).classList.add('on')})});
  var dlg=document.getElementById('confirmDlg'),pending=null;
  document.querySelectorAll('[data-delete]').forEach(function(b){b.addEventListener('click',function(){
    pending=b;document.getElementById('dlgText').textContent='Delete the scan record for "'+(b.dataset.domain||b.dataset.delete)+'" and its PDF report? This cannot be undone.';
    if(dlg.showModal)dlg.showModal();else if(confirm('Delete this scan?'))doDelete()})});
  function doDelete(){
    var id=pending.dataset.delete,after=pending.dataset.after;
    pgFetch('/api/scan/'+encodeURIComponent(id),{method:'DELETE'}).then(function(r){return r.json().then(function(j){return[r.ok,j]})}).then(function(x){
      if(!x[0]){alert(x[1].error||'Delete failed');return}
      if(after){location.href=after;return}
      var row=document.getElementById('row-'+id);if(row)row.remove();
    }).catch(function(){alert('Delete failed - network error')});
  }
  var ok=document.getElementById('dlgOk'),cancel=document.getElementById('dlgCancel');
  if(ok)ok.addEventListener('click',function(){dlg.close();doDelete()});
  if(cancel)cancel.addEventListener('click',function(){dlg.close()});
})();
