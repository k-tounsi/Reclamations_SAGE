function activityView(){
 return `<section class="card activity-panel">
  <form class="toolbar" id="activity-form" onsubmit="event.preventDefault();loadActivity(this)">
   <label>Du<input name="from" type="datetime-local"></label>
   <label>Au<input name="to" type="datetime-local"></label>
   <label>Nom ou matricule<input name="actor" type="search" maxlength="100"></label>
   <label>Type d’opération<select name="type"><option value="">Toutes les opérations</option></select></label>
   <button type="submit" class="p">Filtrer</button>
  </form>
  <p id="activity-status" class="mu" role="status"></p>
  <div class="sc table-frame"><table class="mobile-records" role="table">
   <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Date et heure</th><th role="columnheader" scope="col">Auteur</th><th role="columnheader" scope="col">Matricule</th><th role="columnheader" scope="col">Adresse IP</th><th role="columnheader" scope="col">Opération</th><th role="columnheader" scope="col">Référence / cible</th><th role="columnheader" scope="col">Détails</th></tr></thead>
   <tbody id="activity-rows" role="rowgroup"></tbody>
  </table></div>
  <p><button type="button" id="activity-more" hidden onclick="loadActivity($('#activity-form'),true)">Afficher plus</button></p>
 </section>`;
}

async function loadActivity(form,append=false){
 const more=$("#activity-more"),status=$("#activity-status"),body=$("#activity-rows");
 const ticket=String(Number(form.dataset.request||0)+1);
 form.dataset.request=ticket;
 const query=new URLSearchParams(append?form.dataset.query:"");
 if(append){
  if(!more.dataset.next)return;
  query.set("before",more.dataset.next);
 }else{
  for(const [key,value] of new FormData(form)){
   if(value)query.set(key,key==="from"||key==="to"?iso(value):value.trim());
  }
  form.dataset.query=query.toString();
  body.replaceChildren();
  more.hidden=true;
  delete more.dataset.next;
 }
 more.disabled=true;
 status.textContent="Chargement du journal…";
 try{
  const {entries,types,next}=await api(`/api/activity?${query}`);
  if(!form.isConnected||form.dataset.request!==ticket)return;
  const typeSelect=form.elements.type;
  if(typeSelect.options.length===1){
   for(const [type,label] of Object.entries(types))typeSelect.add(new Option(label,type));
  }
  const markup=entries.map(entry=>{
   const target=[entry.claim_id?ref({id:entry.claim_id}):"",entry.subject].filter(Boolean).join(" · ");
   const details=Object.entries(entry.details).map(([key,value])=>`<span>${esc(key)} <strong>${esc(key==="Relevé"?fmt(value):value)}</strong></span>`).join("");
   const date=new Intl.DateTimeFormat("fr-FR",{dateStyle:"short",timeStyle:"medium"}).format(new Date(entry.occurred_at));
   return `<tr role="row"><td role="cell" data-label="Date et heure" class="activity-date">${esc(date)}</td><td role="cell" data-label="Auteur">${esc(entry.actor_name)}</td><td role="cell" data-label="Matricule">${esc(entry.actor_matricule)}</td><td role="cell" data-label="Adresse IP">${esc(entry.actor_ip??"—")}</td><td role="cell" data-label="Opération">${esc(types[entry.event_type]??entry.event_type)}</td><td role="cell" data-label="Référence / cible">${esc(target||"—")}</td><td role="cell" data-label="Détails" class="activity-details">${details||"—"}</td></tr>`;
  }).join("");
  body.insertAdjacentHTML("beforeend",markup);
  status.textContent=body.rows.length?`${body.rows.length} opération${body.rows.length===1?"":"s"} affichée${body.rows.length===1?"":"s"}`:"Aucune opération pour ces filtres.";
  more.hidden=!next;
  more.dataset.next=next??"";
 }catch(error){
  if(form.isConnected&&form.dataset.request===ticket){
   status.textContent=error.message;
   failure(error);
  }
 }finally{if(form.dataset.request===ticket)more.disabled=false}
}
