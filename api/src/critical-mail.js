const fs = require("node:fs");
const path = require("node:path");
const nodemailer = require("nodemailer");
const puppeteer = require("puppeteer-core");

const RECIPIENTS = [
  "k.tounsi@sagetunisia.com", "y.khaloui@sagetunisia.com", "s.nasraoui@sagetunisia.com",
  "a.maaroufi@sagetunisia.com", "a.meddeb@sagetunisia.com", "w.selmi@sageautomotivetunisia.com"
];
const GREEN = "#075b43";
const LOGO = path.join(__dirname, "..", "assets", "sage-logo.png");

function escapeHtml(value) {
  return String(value ?? "—").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
}

function formatDate(value) {
  return new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "medium", timeStyle: "short", timeZone: "Africa/Tunis"
  }).format(new Date(value));
}

function exportPdfDossier(claim, occurrences, actions, photos) {
  const status = claim.treatment_submitted_at ? "En attente de validation"
    : claim.statut === "Prise en charge" && claim.assignee_name ? `Prise en charge par ${claim.assignee_name}` : claim.statut;
  const ref = `REC-${String(claim.id).padStart(4, "0")}`;
  const displayDefect = `${claim.code_defaut ? `${claim.code_defaut} — ` : ""}${claim.categorie}`;
  const total = occurrences.reduce((sum, row) => sum + Number(row.quantite), 0);
  const facts = [
    ["Projet", claim.projet], ["Statut", status], ["Criticité", "Critique"],
    ["Émise le", formatDate(claim.date_emission)], ["Coiffe", claim.type_coiffe], ["Version", claim.version],
    ["Ligne", claim.ligne], ["Équipe", claim.equipe],
    ["Émetteur", `${claim.emitter_name} (${claim.emitter_matricule})`],
    ["Heure de détection", claim.heure_detection], ["Famille du défaut", claim.type_defaut],
    ["Défaut", displayDefect], ["Quantité initiale", claim.quantite_initiale],
    ["Total des pièces non conformes", total],
    ["Occurrence", `N° ${claim.occurrence_number ?? 1} sur ${claim.occurrence_total ?? 1}`]
  ];
  const table = (columns, rows) => !rows.length ? "<p>—</p>" :
    `<table><thead><tr>${columns.map((column) => `<th scope="col">${escapeHtml(column)}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((cell) => `<td>${escapeHtml(cell)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  const photosHtml = photos.length ? `<section class="pdf-claim-photos"><h2>Photos du défaut · ${ref}</h2><div class="pdf-photo-grid">${photos.map((photo, index) => {
    const uri = `data:${photo.mime_type};base64,${Buffer.from(photo.content).toString("base64")}`;
    const marks = (Array.isArray(photo.annotations_json) ? photo.annotations_json : []).map((mark, markIndex) =>
      `<span class="mk" style="left:${Number(mark[0])}%;top:${Number(mark[1])}%">${markIndex + 1}</span>`).join("");
    return `<figure><div class="ph"><img class="pdf-claim-photo" src="${uri}" alt="Photo ${index + 1} du défaut">${marks}</div><figcaption>Photo ${index + 1}</figcaption></figure>`;
  }).join("")}</div></section>` : "";
  return `<table class="pdf-page-layout" role="presentation"><thead><tr><td></td></tr></thead><tfoot><tr><td></td></tr></tfoot><tbody><tr><td>
   <header><img src="file://${LOGO}" alt="SAGE"><div><h1>Réclamation ${ref}</h1><p>${escapeHtml(formatDate(new Date()))}</p></div></header>
   <dl class="pdf-claim-facts">${facts.map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}</dl>
   ${claim.commentaires ? `<h2>Commentaires</h2><p>${escapeHtml(claim.commentaires)}</p>` : ""}${photosHtml}
   <h2>Relevés d’occurrence</h2>${table(["Date", "Source", "Quantité"], occurrences.map((row) => [formatDate(row.date_heure), row.source, row.quantite]))}
   <h2>Actions de traitement</h2>${table(["Type", "Description", "Pilote", "Mise en place", "Statut"], actions.map((row) => [row.type_action, row.description, row.responsable, formatDate(row.date_mise_en_place), row.statut]))}
  </td></tr></tbody></table>`;
}

async function pdfBuffer(claim, occurrences, actions, photos) {
  const css = fs.readFileSync(path.join(__dirname, "..", "assets", "quality.css"), "utf8");
  const logo = `data:image/png;base64,${fs.readFileSync(LOGO).toString("base64")}`;
  const dossier = exportPdfDossier(claim, occurrences, actions, photos).replace(`file://${LOGO}`, logo);
  const html = `<!doctype html><html lang="fr"><head><meta charset="utf-8"><style>${css}</style></head><body class="printing-claims"><div id="app"></div><section id="claims-pdf">${dossier}</section></body></html>`;
  const browser = await puppeteer.launch({
    executablePath: process.env.CHROMIUM_PATH || "/usr/bin/chromium",
    headless: true, args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]
  });
  try {
    const page = await browser.newPage();
    await page.emulateMediaType("print");
    await page.setContent(html, { waitUntil: "networkidle0", timeout: 30000 });
    await page.evaluate(() => document.fonts.ready);
    return await page.pdf({ format: "A4", printBackground: true, preferCSSPageSize: true, displayHeaderFooter: false });
  } finally {
    await browser.close();
  }
}

async function sendCriticalClaimEmail(pool, claimId, { update = false, occurrenceId = null, inReplyTo = null } = {}) {
  if (process.env.MAIL_NOTIFICATIONS_ENABLED !== "true") throw new Error("Notifications SMTP désactivées.");
  const { SMTP_HOST: host, SMTP_PORT: port, SMTP_USER: user, SMTP_PASSWORD: password } = process.env;
  if (!host || !port || !user || !password) throw new Error("Configuration SMTP incomplète.");
  const { rows: [claim] } = await pool.query(
    `SELECT r.*, emitter.nom_complet AS emitter_name, emitter.matricule AS emitter_matricule,
       assignee.nom_complet AS assignee_name,
       (SELECT COUNT(*)::int FROM reclamations x WHERE x.id<=r.id
        AND (x.projet,x.type_coiffe,x.version,x.ligne,x.equipe,x.code_defaut)=
            (r.projet,r.type_coiffe,r.version,r.ligne,r.equipe,r.code_defaut)) AS occurrence_number,
       (SELECT COUNT(*)::int FROM reclamations x
        WHERE (x.projet,x.type_coiffe,x.version,x.ligne,x.equipe,x.code_defaut)=
              (r.projet,r.type_coiffe,r.version,r.ligne,r.equipe,r.code_defaut)) AS occurrence_total
     FROM reclamations r JOIN users_roles emitter ON emitter.id=r.created_by
     LEFT JOIN users_roles assignee ON assignee.id=r.pris_en_charge_par WHERE r.id=$1`, [claimId]
  );
  if (!claim) throw new Error(`Réclamation ${claimId} introuvable pour l’alerte mail.`);
  const [occurrencesResult, actionsResult, photosResult] = await Promise.all([
    pool.query("SELECT id,date_heure,source,quantite FROM occurrences_log WHERE reclamation_id=$1 ORDER BY date_heure,id", [claimId]),
    pool.query("SELECT type_action,description,responsable,date_mise_en_place,statut FROM actions_capa WHERE reclamation_id=$1 ORDER BY date_mise_en_place,id", [claimId]),
    pool.query("SELECT mime_type,content,annotations_json FROM reclamation_photos WHERE reclamation_id=$1 ORDER BY position", [claimId])
  ]);
  const occurrences = occurrencesResult.rows, actions = actionsResult.rows, photos = photosResult.rows;
  const newOccurrence = update ? occurrences.find(item => String(item.id) === String(occurrenceId)) : null;
  if (update && !newOccurrence) throw new Error(`Relevé ${occurrenceId} introuvable pour la mise à jour critique.`);
  const pdf = await pdfBuffer(claim, occurrences, actions, photos);
  const reference = `REC-${String(claim.id).padStart(4, "0")}`;
  const defect = `${claim.code_defaut || ""} — ${claim.categorie}`;
  const testMode = process.env.MAIL_TEST_MODE !== "false";
  const transporter = nodemailer.createTransport({
    host, port: Number(port), secure: Number(port) === 465,
    auth: { user, pass: password },
    connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 20000
  });
  const row = (label, value) => `<tr><td style="padding:9px 12px;color:#60746b;border-bottom:1px solid #e4eee8">${escapeHtml(label)}</td><td style="padding:9px 12px;color:#183a2e;font-weight:600;border-bottom:1px solid #e4eee8">${escapeHtml(value)}</td></tr>`;
  const total = occurrences.reduce((sum, item) => sum + Number(item.quantite), 0);
  const occurrenceText = newOccurrence
    ? `Nouveau relevé : ${newOccurrence.source}, ${formatDate(newOccurrence.date_heure)}, quantité ${newOccurrence.quantite}. ` : "";
  const updateNotice = update && newOccurrence
    ? `<div style="margin:0 0 18px;padding:14px 16px;border-left:4px solid ${GREEN};background:#eff7f2"><strong>Mise à jour · nouveau relevé</strong><br>${escapeHtml(newOccurrence.source)} · ${escapeHtml(formatDate(newOccurrence.date_heure))} · Quantité : ${escapeHtml(newOccurrence.quantite)}</div>` : "";
  const sent = await transporter.sendMail({
    from: { name: "SAGE · Alerte Qualité", address: user }, to: RECIPIENTS,
    subject: `${testMode ? "[TEST] " : ""}⚠️ Criticité critique · ${reference} · ${claim.projet}`,
    ...(inReplyTo ? { inReplyTo, references: inReplyTo } : {}),
    text: `${testMode ? "[TEST] COURRIEL DE TEST\n\n" : ""}${update ? `Mise à jour de la réclamation critique ${reference}. ` : `La réclamation ${reference} est en criticité critique. `}${occurrenceText}Projet: ${claim.projet}. Défaut: ${defect}. Émetteur: ${claim.emitter_name} (${claim.emitter_matricule}). Le PDF complet et actualisé est joint.`,
    html: `<div style="margin:0;background:#f2f6f3;padding:28px 12px;font-family:Arial,Helvetica,sans-serif;color:#183a2e"><div style="max-width:680px;margin:auto;background:#fff;border:1px solid #dce8e1;border-radius:16px;overflow:hidden">${testMode?'<div style="background:#fff2cc;color:#755500;padding:10px 20px;text-align:center;font-size:12px;font-weight:700;letter-spacing:1px">TEST · COURRIEL DE TEST</div>':""}<div style="background:${GREEN};padding:24px 30px;color:#fff"><div style="font-size:12px;letter-spacing:1.3px;opacity:.85">SAGE TUNISIA · QUALITÉ</div><h1 style="font-size:23px;margin:12px 0 4px">${update ? "Mise à jour de l’alerte critique" : "Alerte de criticité"}</h1><div style="font-size:15px">Réclamation ${escapeHtml(reference)} · ${escapeHtml(claim.projet)}</div></div><div style="padding:25px 30px"><div style="display:inline-block;padding:7px 12px;border-radius:999px;background:#fde9e9;color:#a1262e;font-weight:700">CRITIQUE</div><p style="font-size:15px;line-height:1.55">${update ? "Un nouveau relevé a été ajouté à cette réclamation en criticité critique. Le dossier complet actualisé est joint." : "Une réclamation qualité est en criticité critique. Le dossier complet et son export PDF sont joints à ce message."}</p>${updateNotice}<table role="presentation" style="width:100%;border-collapse:collapse;margin-top:18px">${row("Référence", reference)}${row("Projet", claim.projet)}${row("Statut", claim.statut)}${row("Criticité", "Critique")}${row("Défaut", defect)}${row("Coiffe / version", `${claim.type_coiffe} · ${claim.version}`)}${row("Ligne / équipe", `${claim.ligne} · ${claim.equipe}`)}${row("Émetteur", `${claim.emitter_name} (${claim.emitter_matricule})`)}${row("Émise le", formatDate(claim.date_emission))}${row("Quantité initiale / total", `${claim.quantite_initiale} / ${total}`)}</table><p style="margin:22px 0 0;color:#52675e">Consultez le PDF joint pour les relevés, les actions, les commentaires et les photos du dossier.</p></div><div style="background:#f7faf8;border-top:1px solid #e2ece6;padding:18px 30px;text-align:center"><img src="cid:sage-logo" alt="SAGE" style="width:115px;height:auto;display:block;margin:0 auto 8px"><div style="font-size:11px;color:#71837a">Message automatique · Système de gestion des réclamations qualité</div></div></div></div>`,
    attachments: [
      { filename: `${reference}-reclamation-critique.pdf`, content: pdf, contentType: "application/pdf" },
      { filename: "sage-logo.png", path: LOGO, cid: "sage-logo" }
    ]
  });
  return sent.messageId;
}

module.exports = { sendCriticalClaimEmail };
