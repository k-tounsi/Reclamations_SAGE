let catalogEditor=null;

function defectsView(){
 return `<div id="defect-catalog" aria-live="polite"></div>`;
}

async function loadDefects(){
 try{
  const catalog=await api("/api/defects");
  if(tab!=="defects"||!isAdmin())return;
  S.defectCatalog=catalog;
  drawDefects();
 }catch(error){failure(error)}
}

function drawDefects(){
 const panel=$("#defect-catalog");
 if(!panel)return;
 const d=catalogEditor;
 const editing=Boolean(d?.code);
 const rows=S.defectCatalog.defects;
 panel.innerHTML=`
 <div class="card"><header class="section-heading">
  ${sectionTitle("warning","Défauts disponibles")}
  <button class="p" type="button" onclick="editCatalogDefect()">Ajouter un défaut</button>
 </header>
 ${d?`<form class="g" id="defect-editor" onsubmit="saveCatalogDefect(event)">
  <label>Code<input name="code" value="${esc(d.code||"")}" maxlength="20" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]{0,19}" required ${editing?"readonly":""}></label>
  <label>Famille<select name="group" required><option value="">Sélectionner une famille</option>${opts(["Matière","Coupe"],d.group)}</select></label>
  <label>Libellé<input name="label" value="${esc(d.label||"")}" maxlength="200" required></label>
  <label>Réaction<input name="reaction" value="${esc(d.reaction||"")}" maxlength="500"></label>
  <div class="claim-photo-controls"><button class="p" type="submit">Enregistrer</button>
  <button type="button" onclick="catalogEditor=null;drawDefects()">Annuler</button></div>
 </form>`:""}
 <div class="sc table-frame"><table><thead><tr><th>Code</th><th>Famille</th><th>Libellé</th><th>Réaction</th><th>Actions</th></tr></thead>
 <tbody>${rows.map(row=>`<tr><td>${esc(row.code)}</td><td>${esc(row.group)}</td><td>${esc(row.label)}</td><td>${esc(row.reaction)}</td>
 <td><div class="claim-photo-controls"><button type="button" data-code="${esc(row.code)}" onclick="editCatalogDefect(this.dataset.code)">Modifier</button>
 <button type="button" data-code="${esc(row.code)}" onclick="deleteCatalogDefect(this)">Supprimer</button></div></td></tr>`).join("")||
 '<tr><td colspan="5">Aucun défaut disponible.</td></tr>'}</tbody></table></div></div>`;
}

function editCatalogDefect(code){
 catalogEditor=code?defectByCode(code):{};
 drawDefects();
 $("#defect-editor")?.elements[code?"group":"code"].focus();
}

async function saveCatalogDefect(event){
 event.preventDefault();
 const {submitter:button,currentTarget:form}=event;
 if(button.disabled)return;
 const code=catalogEditor.code;
 const data=Object.fromEntries(new FormData(form));
 if(!code){
  data.code=data.code.trim().toUpperCase();
  if(defectByCode(data.code))return notice("Ce code de défaut est déjà utilisé.",true);
 }
 button.disabled=true;
 try{
  await api(code?`/api/defects/${encodeURIComponent(code)}`:"/api/defects",{
   method:code?"PATCH":"POST",body:JSON.stringify(data)
  });
  catalogEditor=null;
  await loadDefects();
  notice(code?"Défaut modifié.":"Défaut ajouté.");
 }catch(error){failure(error)}finally{button.disabled=false}
}

async function deleteCatalogDefect(button){
 const code=button.dataset.code;
 button.disabled=true;
 try{
  if(!await confirmAction(`Supprimer le défaut ${code} du catalogue ?`,"Supprimer"))return;
  await api(`/api/defects/${encodeURIComponent(code)}`,{method:"DELETE"});
  if(catalogEditor?.code===code)catalogEditor=null;
  await loadDefects();
  notice("Défaut supprimé du catalogue.");
 }catch(error){failure(error)}finally{button.disabled=false}
}
