const dashboardFilters={days:30,project:""};
const dashboardCount=new Intl.NumberFormat("fr-FR");
const dashboardDayFormat=new Intl.DateTimeFormat("sv-SE",{timeZone:"Africa/Tunis",year:"numeric",month:"2-digit",day:"2-digit"});
const dashboardDateFormat=new Intl.DateTimeFormat("fr-FR",{timeZone:"UTC",day:"numeric",month:"short"});
const dashboardToday=()=>Date.parse(dashboardDayFormat.format(new Date())+"T00:00:00Z");
const dashboardDay=value=>Date.parse(dashboardDayFormat.format(new Date(value))+"T00:00:00Z");
const dashboardDayMs=86400000;

function dash(){
 return `<div class="dashboard">
  <section class="card dashboard-controls">
   <div class="dashboard-filters">
    <label>Période<select id="dashboard-period" onchange="updateDashboard()">
     ${[[14,"14 jours"],[30,"30 jours"],[90,"90 jours"],[0,"Tout l’historique"]].map(([days,label])=>`<option value="${days}" ${dashboardFilters.days===days?"selected":""}>${label}</option>`).join("")}
    </select></label>
    <label>Projet<select id="dashboard-project" onchange="updateDashboard()"><option value="">Tous les projets</option>
     ${opts(PROJ,dashboardFilters.project)}</select></label>
   </div>
   ${canExportClaims()?`<form class="dashboard-export" aria-label="Extraction par projet" onsubmit="event.preventDefault();exportClaimsPdf(null,this.elements.project.value)">
    <label>Extraction par projet<select name="project" required><option value="">Sélectionner un projet</option>${opts(PROJ)}</select></label>
    <button class="p icon-button-label" type="submit">${loginIcon("download")} Exporter en PDF</button>
   </form>`:""}
  </section>
  <div id="dashboard-content">${dashboardContent()}</div>
 </div>`;
}

function updateDashboard(project){
 const select=$("#dashboard-project");
 if(project!==undefined)select.value=project;
 dashboardFilters.project=select.value;
 dashboardFilters.days=Number($("#dashboard-period").value);
 $("#dashboard-content").innerHTML=dashboardContent();
}

function dashboardData(claims,occurrences,{project,days},today){
 const projectClaims=project?claims.filter(claim=>claim.projet===project):claims;
 const dated=projectClaims.map(claim=>({claim,day:dashboardDay(claim.date_emission)}));
 const start=days?today-(days-1)*dashboardDayMs:dated.reduce((first,row)=>Math.min(first,row.day),today);
 const selected=dated.filter(row=>row.day>=start&&row.day<=today);
 const rows=selected.map(row=>row.claim);
 const status=new Map([["Nouvelle",0],["Prise en charge",0],["En attente de validation",0],["Clôturée",0],[nonconformingClosureLabel,0]]);
 const defects=new Map(),projects=new Map(),claimIds=new Map();
 for(const claim of rows){
  const label=claimStatusLabel(claim);
  status.set(label,(status.get(label)??0)+1);
  const defect=claim.code_defaut||claim.categorie;
  const current=defects.get(defect);
  if(current)current.total++;
  else defects.set(defect,{label:defectDisplay(claim),total:1});
  claimIds.set(String(claim.id),claim.projet);
  projects.set(claim.projet,projects.get(claim.projet)??0);
 }
 for(const occurrence of occurrences){
  const projectName=claimIds.get(String(occurrence.rid));
  if(projectName!==undefined)projects.set(projectName,projects.get(projectName)+Number(occurrence.q));
 }
 const duration=Math.round((today-start)/dashboardDayMs)+1;
 const interval=Math.max(1,Math.ceil(duration/14));
 const bins=Array.from({length:Math.ceil(duration/interval)},(_,i)=>({day:start+i*interval*dashboardDayMs,total:0}));
 for(const row of selected)bins[Math.floor((row.day-start)/dashboardDayMs/interval)].total++;
 return {
  rows,status,bins,interval,
  defects:[...defects.values()].sort((a,b)=>b.total-a.total||a.label.localeCompare(b.label,"fr")),
  projects:[...projects.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0],"fr"))
 };
}

function dashboardContent(){
 const {rows,status,bins,interval,defects,projects}=dashboardData(S.recs,S.occ,dashboardFilters,dashboardToday());
 const total=rows.length,closed=status.get("Clôturée")+status.get(nonconformingClosureLabel),percentage=total?Math.round(100*closed/total):0;
 const critical=rows.filter(claim=>claim.criticite==="critique").length;
 const metrics=[
  ["list","Réclamations",dashboardCount.format(total),""],
  ["clock","Dossiers ouverts",dashboardCount.format(total-closed),""],
  ["check","Taux de résolution",`${percentage} %`,`${dashboardCount.format(closed)} clôturée${closed===1?"":"s"}`],
  ["warning","Réclamations critiques",dashboardCount.format(critical),""]
 ];
 const latest=[...rows].sort((a,b)=>Date.parse(b.date_emission)-Date.parse(a.date_emission)||b.id-a.id).slice(0,5);
 return `<div class="g dashboard-metrics">${metrics.map(([icon,label,value,note])=>`<div class="card dashboard-metric" data-metric="${icon}">
  <span class="dashboard-metric-icon">${loginIcon(icon)}</span><div><div class="mu">${label}</div><div class="k">${value}</div>
  ${note?`<small>${note}</small>`:""}</div>
 </div>`).join("")}</div>
 <div class="dashboard-chart-grid dashboard-overview">
  <section class="card dashboard-chart-card">${sectionTitle("chart","Évolution des réclamations")}
   ${total?dashboardTrend(bins,interval):emptyState("chart","Aucune réclamation sur cette période.")}
  </section>
  <section class="card dashboard-chart-card">${sectionTitle("shield","Répartition par statut")}
   ${total?dashboardStatusChart(status,total):emptyState("shield","Aucun dossier à répartir.")}
  </section>
 </div>
 <div class="dashboard-chart-grid dashboard-breakdown">
  <section class="card dashboard-chart-card">${sectionTitle("chart","Pareto des défauts")}
   ${defects.length?dashboardPareto(defects,total):emptyState("chart","Aucun défaut sur cette période.")}
  </section>
  <section class="card dashboard-chart-card">${sectionTitle("box","Pièces non conformes par projet")}
   ${projects.length?dashboardProjects(projects):emptyState("box","Aucun relevé sur cette période.")}
  </section>
 </div>
 <section class="card dashboard-recent">${sectionTitle("clock","Réclamations récentes")}
  ${latest.length?`<ul>${latest.map(claim=>`<li><button type="button" onclick="tab='list';openClaim('${claim.id}')">
    <strong>${ref(claim)}</strong><span class="dashboard-recent-defect">${esc(defectDisplay(claim))}<small>${esc(claim.projet)} · ${fmt(claim.date_emission)}</small></span>
    ${statusBadge(claimStatusLabel(claim))}<span class="dashboard-recent-arrow" aria-hidden="true">${loginIcon("arrow")}</span>
   </button></li>`).join("")}</ul>`:emptyState("list","Aucun dossier sur cette période.")}
 </section>`;
}

function dashboardTrend(bins,interval){
 const W=620,left=45,right=594,top=20,base=168;
 const max=Math.max(1,...bins.map(bin=>bin.total));
 const step=Math.max(1,Math.ceil(max/4));
 const limit=step*Math.ceil(max/step);
 const x=i=>bins.length===1?(left+right)/2:left+i*(right-left)/(bins.length-1);
 const y=n=>base-(base-top)*n/limit;
 const grid=Array.from({length:limit/step+1},(_,i)=>`<line x1="${left}" y1="${y(i*step)}" x2="${right}" y2="${y(i*step)}"/><text x="${left-9}" y="${y(i*step)+4}" text-anchor="end">${dashboardCount.format(i*step)}</text>`).join("");
 const points=bins.map((bin,i)=>`${x(i)},${y(bin.total)}`).join(" ");
 const labels=bins.map((bin,i)=>i===0||i===bins.length-1||i%Math.ceil(bins.length/5)===0?`<text x="${x(i)}" y="193" text-anchor="middle">${dashboardDateFormat.format(bin.day)}</text>`:"").join("");
 return `<p class="dashboard-chart-caption">Réclamations émises par ${interval===1?"jour":`tranche de ${interval} jours`}</p>
 <div class="dashboard-chart-scroll"><svg viewBox="0 0 ${W} 204" role="group" aria-label="Évolution des réclamations émises">
  <defs><linearGradient id="dashboard-trend-fill" x2="0" y2="1"><stop stop-color="#369778" stop-opacity=".32"/><stop offset="1" stop-color="#369778" stop-opacity=".025"/></linearGradient></defs>
  <g class="dashboard-svg-grid">${grid}${labels}</g>
  <polygon points="${x(0)},${base} ${points} ${x(bins.length-1)},${base}" fill="url(#dashboard-trend-fill)"/>
  <polyline points="${points}" class="dashboard-trend-line"/>
  ${bins.map((bin,i)=>`<circle class="dashboard-trend-point" cx="${x(i)}" cy="${y(bin.total)}" r="${bin.total?5:3}" tabindex="0" aria-label="${dashboardDateFormat.format(bin.day)} : ${bin.total}"><title>${dashboardDateFormat.format(bin.day)} · ${bin.total} réclamation${bin.total===1?"":"s"}</title></circle>`).join("")}
 </svg></div>`;
}

function dashboardStatusChart(status,total){
 const colors=["#55718c","#c78629","#8669aa","#1b7b59","#a1262e"];
 let offset=0;
 const values=[...status].map(([label,count],i)=>{
  const end=offset+count/total*100;
  const segment=`${colors[i]} ${offset}% ${end}%`;
  offset=end;
  return {label,count,color:colors[i],segment};
 });
 return `<div class="dashboard-status">
  <div class="dashboard-donut" style="--status-segments:${values.filter(value=>value.count).map(value=>value.segment).join(",")}" aria-hidden="true">
   <span><strong>${dashboardCount.format(total)}</strong> dossiers</span>
  </div>
  <ul>${values.map(({label,count,color})=>`<li><i style="--status-color:${color}" aria-hidden="true"></i><span>${esc(label)}</span><strong>${dashboardCount.format(count)}</strong></li>`).join("")}</ul>
 </div>`;
}

function dashboardPareto(defects,total){
 const shown=defects.length>6?[...defects.slice(0,5),{label:"Autres défauts",total:defects.slice(5).reduce((sum,row)=>sum+row.total,0)}]:defects;
 const left=41,right=461,top=18,base=126,slot=(right-left)/shown.length;
 const maximum=Math.max(...shown.map(row=>row.total));
 let sum=0;
 const points=shown.map((row,i)=>{
  sum+=row.total;
  return {...row,x:left+slot*(i+.5),y:base-(base-top)*row.total/maximum,cumulative:Math.round(100*sum/total)};
 });
 const cumulativeY=point=>base-(base-top)*point.cumulative/100;
 return `<p class="dashboard-chart-caption"><i class="dashboard-key-bar"></i>Réclamations <i class="dashboard-key-line"></i>Cumul</p>
 <div class="dashboard-chart-scroll dashboard-pareto-chart"><svg viewBox="0 0 500 152" role="group" aria-label="Pareto des défauts et part cumulée">
  <g class="dashboard-svg-grid"><line x1="${left}" x2="${right}" y1="${base}" y2="${base}"/><line x1="${left}" x2="${right}" y1="${top}" y2="${top}"/>
  <text x="${left-8}" y="${top+4}" text-anchor="end">${maximum}</text><text x="${right+6}" y="${top+4}">100 %</text></g>
  ${points.map((point,i)=>`<rect class="dashboard-pareto-bar" x="${point.x-Math.min(21,slot/3)}" y="${point.y}" width="${Math.min(42,slot*2/3)}" height="${base-point.y}" rx="4"><title>${esc(point.label)} · ${point.total}</title></rect>
   <text class="dashboard-pareto-index" x="${point.x}" y="144" text-anchor="middle">${i+1}</text>`).join("")}
  <polyline points="${points.map(point=>`${point.x},${cumulativeY(point)}`).join(" ")}" class="dashboard-pareto-line"/>
  ${points.map(point=>`<circle class="dashboard-pareto-point" cx="${point.x}" cy="${cumulativeY(point)}" r="4"><title>${point.cumulative} % cumulés</title></circle>`).join("")}
 </svg></div>
 <ol class="dashboard-pareto-legend">${points.map(point=>`<li><span>${esc(point.label)}</span><strong>${point.total} · ${point.cumulative} %</strong></li>`).join("")}</ol>`;
}

function dashboardProjects(projects){
 const max=Math.max(1,...projects.map(([,total])=>total));
 return `<p class="dashboard-chart-caption">Somme des quantités relevées sur les dossiers de la sélection</p>
 <ul class="dashboard-project-bars">${projects.map(([project,total])=>`<li>
  <button type="button" ${PROJ.includes(project)?"":"disabled"} data-project="${esc(project)}" onclick="updateDashboard(this.dataset.project)" aria-label="Filtrer sur le projet ${esc(project)}">
   <span>${esc(project)}</span><strong>${dashboardCount.format(total)}</strong>
   <span class="dashboard-project-track" aria-hidden="true"><i style="width:${100*total/max}%"></i></span>
  </button>
 </li>`).join("")}</ul>`;
}
