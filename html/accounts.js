const loginLocks=new Map();
let loginLockTimer;
function updateLoginLock(){
 clearTimeout(loginLockTimer);
 const field=$("#mat"), button=$("#login-button");
 if(!field||!button||button.dataset.pending)return;
 const key=field.value.trim().toUpperCase();
 const seconds=Math.ceil(((loginLocks.get(key)||0)-Date.now())/1000);
 const counter=seconds>0?`${Math.floor(seconds/60)} min ${String(seconds%60).padStart(2,"0")} s`:"";
 button.disabled=Boolean(counter);
 button.querySelector("span").textContent=counter?`Réessayer dans ${counter}`:"Se connecter";
 if(counter)loginLockTimer=setTimeout(updateLoginLock,1000);
 else loginLocks.delete(key);
}
function renderPasswordChange(){
 renderLogin();
 const panel=$(".login-panel");
 panel.querySelectorAll(":scope > :not(svg)").forEach(element=>element.remove());
 panel.insertAdjacentHTML("beforeend",`<div class="login-heading"><span>${loginIcon("lock")}</span>
 <div><h2 id="login-title">Changez votre mot de passe</h2><p>Choisissez un nouveau mot de passe. L’indicateur estime sa robustesse.</p></div></div>
 ${passwordChangeForm(true)}`);
 bindPasswordStrength();
 $("#current-password").focus();
}
function accountSettingsView(){
 return `<section class="card account-settings"><h2>Changer le mot de passe</h2><p class="mu">Matricule <strong>${esc(me.m)}</strong></p>${passwordChangeForm(false)}</section>`;
}
function passwordChangeForm(provisional){
 return `<form class="password-change-form" onsubmit="changePassword(event)">
 <label for="current-password">${provisional?"Mot de passe provisoire":"Mot de passe actuel"}</label>${passwordField("current-password","currentPassword","current-password")}
 <label for="new-password">Nouveau mot de passe</label>${passwordField("new-password","password","new-password",{describedBy:"password-strength-label"})}
 <div id="password-strength" class="password-strength" hidden>
 <div class="password-strength-heading"><span>Robustesse estimée</span><strong id="password-strength-label" role="status"></strong></div>
 <div class="password-strength-meter" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span></div>
 </div>
 <label for="confirm-password">Confirmer le nouveau mot de passe</label>${passwordField("confirm-password","confirmation","new-password")}
 <button class="p password-submit">Enregistrer le mot de passe</button>
 ${provisional?`<button class="login-link icon-button-label" type="button" onclick="out()">${loginIcon("exit")} Déconnexion</button>`:""}
 </form>`;
}
function bindPasswordStrength(){
 $("#new-password").addEventListener("input",updatePasswordStrength);
 loadPasswordStrength();
}
function loadPasswordStrength(){
 if(typeof window.zxcvbn==="function"||$("#password-strength-script"))return;
 const script=document.createElement("script");
 script.id="password-strength-script";
 script.src="/api/assets/zxcvbn.js";
 script.addEventListener("load",updatePasswordStrength);
 script.addEventListener("error",()=>{
  script.remove();
  updatePasswordStrength();
 });
 document.head.append(script);
}
function updatePasswordStrength(){
 const field=$("#new-password");
 if(!field)return;
 const indicator=$("#password-strength"), label=$("#password-strength-label");
 indicator.hidden=!field.value;
 if(indicator.hidden){
  delete indicator.dataset.level;
  label.textContent="";
  return;
 }
 if(typeof window.zxcvbn!=="function"){
  delete indicator.dataset.level;
  label.textContent=$("#password-strength-script")?"Estimation en cours…":"Estimation indisponible";
  return;
 }
 const {score}=window.zxcvbn(field.value.slice(0,72),[me.m,me.n]);
 const levels=["Très faible","Faible","Moyenne","Forte","Très forte"];
 indicator.dataset.level=String(score+1);
 label.textContent=levels[score];
}
async function changePassword(event){
 event.preventDefault();
 const form=event.currentTarget, button=form.querySelector(".p");
 if(button.disabled)return;
 const {currentPassword,password,confirmation}=Object.fromEntries(new FormData(form));
 if(password!==confirmation)return notice("Les nouveaux mots de passe doivent être identiques.",true);
 button.disabled=true;
 try{
  const initial=me.mustChangePassword;
  const result=await api("/api/password",{method:"POST",body:JSON.stringify({currentPassword,password})});
  me=result.user;
  if(initial){
   tab=homeTab(me);clearClaims();
   if(canViewClaims()){
    try{await refresh()}catch(error){render();failure(error);return}
   }
  }
  render();
  notice("Mot de passe enregistré.");
 }catch(error){failure(error)}finally{button.disabled=false}
}
const qualityRoles=["qualite_couture","qualite_coupe"];
function roleOptions(roles,selected){
 return roles.map(role=>`<option value="${role}" ${role===selected?"selected":""}>${accountRoles[role]}</option>`).join("");
}
function accountsView(){
 const isSuperAdmin=me.r==="super_admin";
 const roles=[...qualityRoles,"administrateur",...(isSuperAdmin?["super_admin"]:[])];
 return `<div class="account-metrics">
 ${[["total","Total des comptes","users"],["active","Comptes actifs","check"],["inactive","Comptes inactifs","clock"],["departments","Départements","building"]].map(([key,label,icon])=>`<div class="card account-metric" data-metric="${key}"><span class="account-metric-icon">${loginIcon(icon)}</span><div><span>${label}</span><strong id="account-metric-${key}">—</strong></div></div>`).join("")}
 </div><dialog id="account-create-dialog" class="account-card account-create-card" aria-labelledby="account-create-title" oncancel="if(this.querySelector('form').dataset.submitting)event.preventDefault()" onclose="resetAccountCreation(this)">
 <h2 id="account-create-title" class="account-card-title">${loginIcon("userPlus")}Créer un compte</h2>
 <div class="account-card-body">
 <form onsubmit="createAccount(event)">
 <div class="rh-lookup">
 <label for="account-matricule">Matricule</label>
 <div class="rh-lookup-controls"><input id="account-matricule" name="matricule" required autofocus maxlength="40" autocomplete="off" oninput="accountMatriculeChanged(this.form)">
 <button type="button" onclick="findRhEmployee(this)">Rechercher dans Sage RH</button></div>
 <p class="rh-lookup-status" data-rh-status role="status"></p>
 </div>
 <div class="account-fields account-profile-fields">
 <label>Nom complet<input name="nom_complet" readonly></label>
 <label>Département<input name="departement" readonly></label>
 <label>Poste occupé<input name="poste" readonly></label>
 <label>Courriel<input name="email" type="email" readonly placeholder="Non renseigné dans Sage RH"></label>
 </div>
 <div class="account-fields account-role-fields">
 <label>Rôle<select name="role" onchange="updateCreationPassword(this.form)">${roleOptions(roles,"qualite_couture")}</select></label>
 <div><label for="account-temp-password">Mot de passe provisoire</label>${passwordField("account-temp-password","temporaryPassword","new-password",{placeholder:"Matricule par défaut",required:false})}</div>
 </div>
 <p class="mu">Si le mot de passe provisoire est vide, le matricule sera utilisé. L’indicateur de robustesse reste informatif.</p>
 <p class="account-create-error" data-create-error role="alert" hidden></p>
 <div class="account-create-actions">
 <button type="button" data-create-cancel onclick="this.closest('dialog').close()">Annuler</button>
 <button class="p" type="submit" disabled>${loginIcon("userPlus")} Créer le compte</button>
 </div>
 </form></div></dialog>
 <dialog id="account-edit-dialog" class="account-card account-create-card" aria-labelledby="account-edit-title" oncancel="if(this.querySelector('form').dataset.submitting)event.preventDefault()" onclose="resetAccountEdit(this)">
 <h2 id="account-edit-title" class="account-card-title">${loginIcon("user")}Modifier un compte</h2>
 <div class="account-card-body"><form onsubmit="saveEditedAccount(event)">
 <div class="rh-lookup"><label for="edit-account-matricule">Matricule</label><div class="rh-lookup-controls"><input id="edit-account-matricule" name="matricule" readonly><button type="button" onclick="findRhEmployee(this)">Rechercher dans Sage RH</button></div><p class="rh-lookup-status" data-rh-status role="status"></p></div>
 <div class="account-fields account-profile-fields"><label>Nom complet<input name="nom_complet" maxlength="150" required></label><label>Département<input name="departement" maxlength="150"></label><label>Poste occupé<input name="poste" maxlength="150"></label><label>Courriel<input name="email" type="email" maxlength="254" placeholder="Non renseigné"></label></div>
 <input type="hidden" name="role"><input type="hidden" name="temporaryPassword">
 <p class="account-create-error" data-edit-error role="alert" hidden></p><div class="account-create-actions"><button type="button" onclick="this.closest('dialog').close()">Annuler</button><button class="p" type="submit">Enregistrer les modifications</button></div>
 </form></div></dialog>
 <section class="card account-card account-list-card">
 <div class="account-card-title account-list-heading">
 <h2>${loginIcon("users")}Comptes existants</h2>
 <div class="account-list-tools"><span id="account-count" role="status">Chargement…</span>
 <button type="button" aria-haspopup="dialog" aria-controls="account-create-dialog" onclick="this.focus();$('#account-create-dialog').showModal()">${loginIcon("userPlus")} Créer un compte</button></div>
 </div>
 <div class="account-card-body">
 <div class="account-fields account-filters">
 <label>Rechercher un employé<input id="account-search" type="search" placeholder="Matricule, nom ou poste" oninput="filterAccounts()"></label>
 <label>Département<select id="account-department" onchange="filterAccounts()"><option value="">Tous les départements</option></select></label>
 <label>Statut<select id="account-status" onchange="filterAccounts()"><option value="">Tous les statuts</option><option value="true">Actifs</option><option value="false">Désactivés</option></select></label>
 <label class="account-role-filter">Rôle<select id="account-role" onchange="filterAccounts()"><option value="">Tous les rôles</option>${roleOptions([...qualityRoles,"administrateur","super_admin"],"")}</select></label>
 </div>
 <div id="account-results" class="sc account-results"></div>
 <div class="account-list-footer"><label>Lignes par page<select id="account-page-size" onchange="filterAccounts()"><option value="all">Toutes</option><option>10</option><option>25</option><option>40</option></select></label>
 <div id="account-pagination" class="account-actions"></div></div>
 </div></section>`;
}
async function loadAccounts(){
 try{
  const data=await api("/api/users");
  if(tab!=="users"||!isAdmin())return;
  accounts=data.users;
  const departments=[...new Set(accounts.map(user=>user.departement).filter(Boolean))].sort((a,b)=>a.localeCompare(b,"fr"));
  const options=departments.map(name=>`<option value="${esc(name)}">${esc(name)}</option>`).join("");
  const filter=$("#account-department"), selected=filter.value;
  filter.innerHTML='<option value="">Tous les départements</option>'+options;
  filter.value=departments.includes(selected)?selected:"";
  showAccounts();
 }catch(error){
  if($("#account-count"))$("#account-count").textContent="Impossible de charger les comptes.";
  failure(error);
 }
}
function filterAccounts(){accountPage=0;showAccounts()}
function showAccounts(offset=0){
 const term=accountSearchText($("#account-search").value.trim());
 const department=$("#account-department").value, status=$("#account-status").value;
 const role=$("#account-role").value;
 const matches=accounts.filter(user=>(!department||user.departement===department)&&
  (!status||String(user.active)===status)&&(!role||user.role===role)&&
  [user.matricule,user.nom_complet,user.departement,user.poste].some(value=>accountSearchText(value).includes(term)));
 const active=accounts.filter(user=>user.active).length;
 $("#account-metric-total").textContent=accounts.length;
 $("#account-metric-active").textContent=active;
 $("#account-metric-inactive").textContent=accounts.length-active;
 $("#account-metric-departments").textContent=new Set(accounts.map(user=>user.departement).filter(Boolean)).size;
 const pageSize=Number($("#account-page-size").value)||Math.max(1,matches.length);
 const last=Math.max(0,Math.ceil(matches.length/pageSize)-1);
 accountPage=Math.max(0,Math.min(last,accountPage+offset));
 $("#account-count").textContent=`${matches.length} compte${matches.length===1?"":"s"}`;
 $("#account-results").innerHTML=matches.length?`<table class="mobile-records" role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Matricule</th><th role="columnheader" scope="col">Nom</th><th role="columnheader" scope="col">Département</th><th role="columnheader" scope="col">Poste</th><th role="columnheader" scope="col">Rôle</th><th role="columnheader" scope="col">Statut</th><th role="columnheader" scope="col">Actions</th></tr></thead>
 <tbody role="rowgroup">${matches.slice(accountPage*pageSize,(accountPage+1)*pageSize).map(accountRow).join("")}</tbody></table>`:'<p class="account-empty">Aucun compte ne correspond aux filtres.</p>';
 $("#account-pagination").innerHTML=last?`<button onclick="showAccounts(-1)" ${accountPage===0?"disabled":""}>Précédent</button>
 <span>Page ${accountPage+1} sur ${last+1}</span><button onclick="showAccounts(1)" ${accountPage===last?"disabled":""}>Suivant</button>`:"";
}
function accountSearchText(value){return value.normalize("NFD").replace(/[\u0300-\u036f]/g,"").toLocaleLowerCase("fr")}
function accountRow(user){
 const isSuperAdmin=me.r==="super_admin";
 const editableRole=isAdmin()&&(qualityRoles.includes(user.role)||["emetteur","manager"].includes(user.role)||(isSuperAdmin&&user.role==="administrateur"));
 const editableRoles=[...qualityRoles,...(isSuperAdmin?["administrateur"]:[])];
 const id=esc(user.id);
 const canToggle=me.r==="super_admin"&&user.role!=="super_admin";
 const canEditProfile=isAdmin()&&(isSuperAdmin||user.role!=="super_admin");
 return `<tr role="row"><td role="cell" data-label="Matricule"><strong>${esc(user.matricule)}</strong></td><td role="cell" data-label="Nom">${esc(user.nom_complet)}</td><td role="cell" data-label="Département">${esc(user.departement||"—")}</td><td role="cell" data-label="Poste">${esc(user.poste||"—")}</td>
 <td role="cell" data-label="Rôle">${editableRole?`<select aria-label="Rôle de ${esc(user.nom_complet)}" onchange="updateAccount(this,'${id}','role',this.value)">${!editableRoles.includes(user.role)?`<option selected disabled>${accountRoles[user.role]} (ancien rôle)</option>`:""}${roleOptions(editableRoles,user.role)}</select>`:accountRoles[user.role]}</td>
 <td role="cell" data-label="Statut"><span class="account-status ${user.active?"active":"inactive"}">${user.active?"Actif":"Désactivé"}</span></td>
 <td role="cell" data-label="Actions"><div class="account-actions account-row-actions">${canEditProfile?`<button title="Modifier les informations" aria-label="Modifier les informations de ${esc(user.nom_complet)}" onclick="editAccountProfile('${id}')">${loginIcon("edit")}</button>`:""}${canToggle?`<button title="${user.active?"Désactiver":"Activer"}" aria-label="${user.active?"Désactiver":"Activer"} le compte de ${esc(user.nom_complet)}" onclick="updateAccount(this,'${id}','status',${!user.active})">${loginIcon("power")}</button><button title="Réinitialiser le mot de passe" aria-label="Réinitialiser le mot de passe de ${esc(user.nom_complet)}" onclick="resetAccountPassword(this,'${id}')">${loginIcon("key")}</button>`:""}${!canEditProfile&&!canToggle?"—":""}</div></td></tr>`;
}
const rhFields=["nom_complet","departement","poste","email"];
function updateCreationPassword(form){
 const password=form.elements.temporaryPassword;
 const needsCustom=form.elements.role.value==="administrateur";
 const matricule=form.elements.matricule.value.trim().toUpperCase();
 password.required=false;
 password.placeholder=needsCustom?"Mot de passe provisoire":"Matricule par défaut";
}
function accountMatriculeChanged(form){
 if(form.elements.role.value!=="administrateur")form.elements.temporaryPassword.value=form.elements.matricule.value.trim().toUpperCase();
 clearRhLookup(form);
}
function clearRhLookup(form){
 if(form.dataset.rhMatricule){
  rhFields.forEach(name=>form.elements[name].value="");
  delete form.dataset.rhMatricule;
 }
 const status=form.querySelector("[data-rh-status]");
 status.textContent="";
 delete status.dataset.state;
 form.querySelector('button[type="submit"]').disabled=true;
}
async function findRhEmployee(button){
 const form=button.form, field=form.elements.matricule;
 const matricule=field.value.trim().toUpperCase();
 const status=form.querySelector("[data-rh-status]");
 if(!/^[A-Z0-9_-]{1,40}$/.test(matricule)){
  status.dataset.state="error";
  status.textContent="Saisissez un matricule valide.";
  field.focus();
  return;
 }
 if(!form.elements.temporaryPassword.value&&form.elements.role.value!=="administrateur")form.elements.temporaryPassword.value=matricule;
 clearRhLookup(form);
 button.disabled=true;
 status.textContent="Recherche dans Sage RH…";
 try{
  const {employee}=await api(`/api/users/rh/${encodeURIComponent(matricule)}`);
  if(field.value.trim().toUpperCase()!==matricule)return;
  rhFields.forEach(name=>form.elements[name].value=employee[name]);
  form.dataset.rhMatricule=matricule;
  form.querySelector('button[type="submit"]').disabled=false;
  status.dataset.state="success";
  status.textContent="Employé trouvé dans Sage RH.";
 }catch(error){
  if(field.value.trim().toUpperCase()===matricule){
   status.dataset.state="error";
   status.textContent=error.message;
  }
 }finally{button.disabled=false}
}
function resetAccountCreation(dialog){
 const form=dialog.querySelector("form"), error=form.querySelector("[data-create-error]");
 clearRhLookup(form);
 form.reset();
 updateCreationPassword(form);
 error.hidden=true;
 error.textContent="";
 const password=form.elements.temporaryPassword;
 if(password.type==="text")togglePassword(form.querySelector(".login-password button"));
}
async function createAccount(event){
 event.preventDefault();
 const form=event.currentTarget, button=form.querySelector('button[type="submit"]');
 if(form.dataset.submitting||form.dataset.rhMatricule!==form.elements.matricule.value.trim().toUpperCase())return;
 const cancel=form.querySelector("[data-create-cancel]"), error=form.querySelector("[data-create-error]");
 form.dataset.submitting="true";
 button.disabled=cancel.disabled=true;
 error.hidden=true;
 try{
  await api("/api/users",{method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(form)))});
  form.closest("dialog").close();
  if(tab==="users")await loadAccounts();
  notice("Compte créé.");
 }catch(failure){
  error.hidden=false;
  error.textContent=failure.message||"Impossible de créer le compte.";
 }finally{
  delete form.dataset.submitting;
  cancel.disabled=false;
  button.disabled=!form.dataset.rhMatricule;
 }
}
async function updateAccount(control,id,field,value){
 control.disabled=true;
 try{
  const body=field==="role"?{role:value}:{active:value};
  const result=await api(`/api/users/${id}/${field}`,{method:"PATCH",body:JSON.stringify(body)});
  accounts=accounts.map(user=>user.id===id?result.user:user);
  notice(field==="role"?"Rôle enregistré.":value?"Compte activé.":"Compte désactivé.");
 }catch(error){failure(error)}finally{
  if(tab==="users")showAccounts();
 }
}

async function editAccountProfile(id){
 const user=accounts.find(account=>String(account.id)===String(id));
 if(!user)return;
 const dialog=$("#account-edit-dialog"),form=dialog.querySelector("form");
 form.elements.matricule.value=user.matricule;
 form.elements.nom_complet.value=user.nom_complet;
 form.elements.departement.value=user.departement||"";
 form.elements.poste.value=user.poste||"";
 form.elements.email.value=user.email||"";
 form.elements.role.value=user.role;
 form.dataset.userId=String(user.id);
 form.dataset.rhMatricule=user.matricule.trim().toUpperCase();
 form.querySelector('button[type="submit"]').disabled=false;
 dialog.showModal();
}
function resetAccountEdit(dialog){
 const form=dialog.querySelector("form");
 delete form.dataset.userId;
 clearRhLookup(form);
 form.reset();
 form.querySelector("[data-edit-error]").hidden=true;
}
async function saveEditedAccount(event){
 event.preventDefault();
 const form=event.currentTarget,id=form.dataset.userId;
 if(!id||form.dataset.submitting||form.dataset.rhMatricule!==form.elements.matricule.value.trim().toUpperCase())return;
 const button=form.querySelector('button[type="submit"]'),error=form.querySelector("[data-edit-error]");
 button.disabled=true;form.dataset.submitting="true";error.hidden=true;
 try{
  const updated=await api(`/api/users/${id}/profile`,{method:"PATCH",body:JSON.stringify({
   nom_complet:form.elements.nom_complet.value.trim(),departement:form.elements.departement.value.trim(),
   poste:form.elements.poste.value.trim(),email:form.elements.email.value.trim()||null
  })});
  accounts=accounts.map(account=>String(account.id)===String(id)?updated.user:account);
  dialog.close();
  showAccounts();
  notice("Informations du compte enregistrées.");
 }catch(failure){error.textContent=failure.message||"Impossible de modifier le compte.";error.hidden=false}
 finally{delete form.dataset.submitting;button.disabled=false}
}

async function resetAccountPassword(button,id){
 const user=accounts.find(account=>account.id===id);
 if(!user)return;
 const choice=await Swal.fire({
  titleText:`Réinitialiser le mot de passe de ${user.nom_complet} ?`,
  input:"text",inputLabel:"Mot de passe provisoire",inputValue:user.matricule,
  showCancelButton:true,confirmButtonText:"Réinitialiser",cancelButtonText:"Annuler"
 });
 if(!choice.isConfirmed)return;
 button.disabled=true;
 try{
  const {temporaryPassword}=await api(`/api/users/${id}/reset-password`,{method:"POST",body:JSON.stringify({temporaryPassword:choice.value})});
  const field=document.createElement("input");
  field.className="swal2-input";
  field.readOnly=true;
  field.setAttribute("aria-label","Mot de passe provisoire");
  field.value=temporaryPassword;
  await Swal.fire({titleText:"Mot de passe provisoire",html:field,footer:"Transmettez-le à l’employé. Il devra le changer à sa prochaine connexion.",
   confirmButtonText:"Fermer",didOpen:()=>field.select()});
 }catch(error){failure(error)}finally{button.disabled=false}
}
