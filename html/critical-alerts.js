let notificationPending=false;
const mayReceiveNotifications=()=>Boolean(me&&!me.mustChangePassword&&["administrateur","coupe","couture","emetteur","manager"].includes(me.r));

function playCriticalAlert(){
 const context=actionStatusAudio;
 if(!context||context.state!=="running")return false;
 const volume=context.createGain();
 volume.connect(context.destination);
 const start=context.currentTime;
 for(const [index,frequency] of [880,660,880].entries()){
  const pulse=start+index*.24;
  const tone=context.createOscillator();
  tone.type="triangle";
  tone.frequency.value=frequency;
  tone.connect(volume);
  volume.gain.setValueAtTime(0,pulse);
  volume.gain.linearRampToValueAtTime(.20,pulse+.025);
  volume.gain.exponentialRampToValueAtTime(.001,pulse+.18);
  tone.start(pulse);
  tone.stop(pulse+.19);
  tone.addEventListener("ended",()=>{
   tone.disconnect();
   if(index===2)volume.disconnect();
  },{once:true});
 }
 return true;
}

function describeCriticalAlert(alert){
 const date=alert.local_day.split("-").reverse().join("/");
 return {
  title:"Récidive critique",icon:"error",claimId:alert.claim_id,kind:"critical",
  message:`${alert.occurrence_count} réclamations identiques le ${date} pour ${alert.projet} · ${defectDisplay(alert)}. Les dossiers ouverts sont classés Critique.`,
  ackUrl:`/api/critical-claim-alerts/${alert.id}/ack`
 };
}
function describeClaimNotification(task){
 const reference=ref({id:task.claim_id});
 if(task.kind==="occurrence_added"){
  const {addedCount,source,quantity,becameCritical,critical}=task.details??{};
  const reading=Number.isInteger(addedCount)&&Number.isInteger(quantity)&&source?`${reference} · Nouveau relevé n° ${addedCount} · ${source} · ${quantity} pièce${quantity===1?"":"s"} non conforme${quantity===1?"":"s"}.`:`Un nouveau relevé a été ajouté à ${reference}.`;
  const reason=becameCritical?" Le seuil de 3 nouveaux relevés est atteint. La criticité passe à Critique."
   :critical?" La réclamation est déjà classée Critique.":"";
  return {title:becameCritical?"Réclamation devenue critique":critical?"Nouveau relevé sur un dossier critique":"Nouveau relevé",
   message:reading+reason,icon:critical?"error":"info",claimId:task.claim_id,kind:task.kind,
   ackUrl:`/api/claim-notifications/${task.id}/ack`};
 }
 const messages={
  review_requested:["Traitement à évaluer",`Les actions de ${reference} sont prêtes. Jugez leur efficacité dans le dossier.`,"info"],
  action_rejected:["Action à reprendre",`L’émetteur a jugé non efficace l’action « ${task.action_description} » de ${reference}. Elle est de nouveau en cours.`,"warning"],
  claim_assigned:["Nouvelle réclamation affectée",`La réclamation ${reference} vous a été affectée.`,"info"],
  claim_closed:["Réclamation clôturée",`L’émetteur a validé toutes les actions de ${reference}.`,"success"]
 };
 const [title,message,icon]=Object.hasOwn(messages,task.kind)?messages[task.kind]:["Notification",`Une mise à jour concerne ${reference}.`,"info"];
 return {title,message,icon,claimId:task.claim_id,kind:task.kind,ackUrl:`/api/claim-notifications/${task.id}/ack`};
}
function setNotificationBadge(count){
 const badge=$("#notifications-unread"),bell=$("#notifications-bell");
 if(!badge||!bell)return;
 badge.hidden=count===0;
 badge.textContent=count>99?"99+":String(count);
 bell.setAttribute("aria-label",count?`Notifications · ${count} non lues`:"Notifications");
}
async function readNotifications(){
 const userId=me.id;
 const [critical,workflow]=await Promise.all([
  me.r==="administrateur"?api("/api/critical-claim-alerts/next"):Promise.resolve({alerts:[],unread:0}),
  api("/api/claim-notifications/next")
 ]);
 if(!mayReceiveNotifications()||me.id!==userId)return [];
 const alerts=Array.isArray(critical.alerts)?critical.alerts:critical.alert?[critical.alert]:[];
 const tasks=Array.isArray(workflow.notifications)?workflow.notifications:workflow.notification?[workflow.notification]:[];
 setNotificationBadge((critical.unread??alerts.length)+(workflow.unread??tasks.length));
 return [...alerts.map(describeCriticalAlert),...tasks.map(describeClaimNotification)];
}
const opensNotificationClaim=item=>["review_requested","action_rejected","claim_assigned","occurrence_added"].includes(item.kind);
const acknowledgeNotification=item=>api(item.ackUrl,{method:"POST"});
function soundNotification(){try{playCriticalAlert()}catch{}}

async function acknowledgeAndPrepare(item){
 if(opensNotificationClaim(item)){
  await refresh();
  if(!S.recs.some(claim=>String(claim.id)===String(item.claimId)))throw new Error("Cette réclamation n’est plus accessible.");
 }
 await acknowledgeNotification(item);
}
function openNotificationClaim(item){
 tab="list";
 openClaim(item.claimId);
}
async function showAutomaticNotification(item){
 if(item.kind==="claim_closed"){
  await Swal.fire({
   toast:true,position:"top-end",icon:item.icon,titleText:item.title,text:item.message,showConfirmButton:false,
   timer:6500,timerProgressBar:true,
   didOpen:()=>{
    if(document.visibilityState!=="visible")return;
    soundNotification();
    void acknowledgeNotification(item).catch(()=>{});
   }
  });
  return;
 }
 const result=await Swal.fire({
  icon:item.icon,titleText:item.title,text:item.message,
  confirmButtonText:opensNotificationClaim(item)?"Ouvrir la réclamation":"Prendre connaissance",
  confirmButtonColor:item.kind==="critical"?"#aa343b":"#11714e",
  allowOutsideClick:false,allowEscapeKey:false,showLoaderOnConfirm:true,didOpen:soundNotification,
  preConfirm:async()=>{
   try{await acknowledgeAndPrepare(item);return true}
   catch(error){Swal.showValidationMessage(error.message);return false}
  }
 });
 if(!result.isConfirmed)return;
 if(opensNotificationClaim(item)){openNotificationClaim(item);return}
 await refresh();
 const badge=$("#claim-detail-criticality");
 const opened=S.recs.find(claim=>String(claim.id)===String(sel));
 if(badge&&opened)badge.innerHTML=criticalityBadge(opened.criticite);
 else if(tab==="dash"||tab==="list")render();
}

let inboxOpen=false;
async function openNotificationInbox(){
 if(!mayReceiveNotifications()||inboxOpen)return;
 inboxOpen=true;
 let openAfterClose=null;
 try{
  const items=await readNotifications();
  const list=document.createElement("ul");
  list.className="notification-inbox";
  for(const item of items){
   const row=document.createElement("li");
   const heading=document.createElement("strong");
   const description=document.createElement("p");
   heading.textContent=item.title;
   description.textContent=item.message;
   row.append(heading,description);
   if(item.kind!=="claim_closed"){
    const button=document.createElement("button");
    button.type="button";
    button.textContent=opensNotificationClaim(item)?"Ouvrir la réclamation":"Prendre connaissance";
    button.onclick=async()=>{
     button.disabled=true;
     try{
      await acknowledgeAndPrepare(item);
      if(!row.isConnected)return;
      if(opensNotificationClaim(item)){
       openAfterClose=item;
       Swal.close();
      }else{
       row.remove();
       if(!list.children.length)list.textContent="Aucune notification non lue.";
       await readNotifications();
      }
     }catch(error){Swal.showValidationMessage(error.message);button.disabled=false}
    };
    row.append(button);
   }
   list.append(row);
  }
  if(!items.length)list.textContent="Aucune notification non lue.";
  await Swal.fire({
   titleText:"Notifications non lues",html:list,showConfirmButton:false,showCloseButton:true,
   didOpen:()=>{
    const informational=items.filter(item=>item.kind==="claim_closed");
    if(informational.length&&document.visibilityState==="visible"){
     void Promise.allSettled(informational.map(acknowledgeNotification)).then(readNotifications).catch(()=>{});
    }
   }
  });
  if(openAfterClose)openNotificationClaim(openAfterClose);
 }catch(error){failure(error)}finally{inboxOpen=false}
}

async function checkClaimNotifications(){
 if(!mayReceiveNotifications()||notificationPending||inboxOpen)return;
 notificationPending=true;
 try{
  const items=await readNotifications();
  if(!items.length||inboxOpen||Swal.isVisible()||document.visibilityState!=="visible")return;
  await showAutomaticNotification(items[0]);
  if(mayReceiveNotifications())await readNotifications();
 }catch{}finally{notificationPending=false}
}

for(const event of ["pointerdown","keydown"]){
 document.addEventListener(event,()=>{
  if(actionStatusAudio?.state!=="running")void prepareActionStatusSound();
 },{passive:true});
}
document.addEventListener("visibilitychange",()=>{if(document.visibilityState==="visible")void checkClaimNotifications()});
setInterval(checkClaimNotifications,5000);
