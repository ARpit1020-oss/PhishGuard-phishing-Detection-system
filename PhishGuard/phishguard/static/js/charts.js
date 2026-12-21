(function(){
  var NS='http://www.w3.org/2000/svg';
  function el(n,a,p){var e=document.createElementNS(NS,n);for(var k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e}
  function gauge(host){
    var v=+host.dataset.gauge,c=host.dataset.color,svg=el('svg',{viewBox:'0 0 150 150','aria-label':'Risk score '+v+' of 100'},host),r=62,cx=75,cy=75,C=2*Math.PI*r;
    el('circle',{cx:cx,cy:cy,r:r,fill:'none',stroke:'rgba(148,163,184,.18)','stroke-width':12},svg);
    var arc=el('circle',{cx:cx,cy:cy,r:r,fill:'none',stroke:c,'stroke-width':12,'stroke-linecap':'round','stroke-dasharray':C,'stroke-dashoffset':C,transform:'rotate(-90 75 75)',style:'transition:stroke-dashoffset 1.1s ease;filter:drop-shadow(0 0 6px '+c+')'},svg);
    var t=el('text',{x:cx,y:cy+6,'text-anchor':'middle','font-size':'34','font-weight':'800',fill:'#e6edf8'},svg);t.textContent=v;
    var s=el('text',{x:cx,y:cy+26,'text-anchor':'middle','font-size':'10',fill:'#8da2c4','letter-spacing':'1.5'},svg);s.textContent='RISK / 100';
    requestAnimationFrame(function(){requestAnimationFrame(function(){arc.setAttribute('stroke-dashoffset',C*(1-v/100))})});
  }
  document.querySelectorAll('[data-gauge]').forEach(gauge);
  var raw=document.getElementById('chartData');if(!raw)return;var S=JSON.parse(raw.textContent);
  // donut
  var dn=document.getElementById('donut');
  if(dn){var data=[['safe','#22c55e'],['danger','#ef4444'],['suspicious','#f59e0b'],['unknown','#64748b']],tot=S.total;
    var svg=el('svg',{viewBox:'0 0 220 200','aria-label':'Verdict distribution'},dn),r=70,C=2*Math.PI*r,off=0;
    el('circle',{cx:110,cy:100,r:r,fill:'none',stroke:'rgba(148,163,184,.14)','stroke-width':26},svg);
    if(tot>0)data.forEach(function(d){var len=S[d[0]]/tot*C;if(len<=0)return;
      el('circle',{cx:110,cy:100,r:r,fill:'none',stroke:d[1],'stroke-width':26,'stroke-dasharray':len+' '+(C-len),'stroke-dashoffset':-off,transform:'rotate(-90 110 100)'},svg);off+=len});
    var a=el('text',{x:110,y:104,'text-anchor':'middle','font-size':'30','font-weight':'800',fill:'#e6edf8'},svg);a.textContent=tot;
    var b=el('text',{x:110,y:124,'text-anchor':'middle','font-size':'10',fill:'#8da2c4','letter-spacing':'1.5'},svg);b.textContent='SCANS';}
  // stacked daily bars
  var bh=document.getElementById('bars');
  if(bh){var days=S.daily,W=640,H=230,pl=30,pb=28,pt=10,cw=(W-pl)/days.length,max=1;
    days.forEach(function(d){max=Math.max(max,d.safe+d.suspicious+d.danger+d.unknown)});max=Math.max(max,4);
    var sv=el('svg',{viewBox:'0 0 '+W+' '+H,'aria-label':'Scans per day'},bh);
    for(var g=0;g<=4;g++){var y=pt+(H-pb-pt)*(1-g/4);el('line',{x1:pl,x2:W,y1:y,y2:y,stroke:'rgba(96,140,220,.12)'},sv);var gl=el('text',{x:pl-6,y:y+4,'text-anchor':'end','font-size':'10',fill:'#8da2c4'},sv);gl.textContent=Math.round(max*g/4)}
    days.forEach(function(d,i){var x=pl+i*cw+cw*0.18,w=cw*0.64,yb=H-pb,order=[['safe','#22c55e'],['unknown','#64748b'],['suspicious','#f59e0b'],['danger','#ef4444']];
      order.forEach(function(o){var h=d[o[0]]/max*(H-pb-pt);if(h>0){yb-=h;el('rect',{x:x,y:yb,width:w,height:h,rx:3,fill:o[1]},sv)}});
      if(i%2===0||days.length<8){var l=el('text',{x:x+w/2,y:H-10,'text-anchor':'middle','font-size':'10',fill:'#8da2c4'},sv);l.textContent=d.date.slice(5)}});}
})();
