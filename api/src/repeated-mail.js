const fs = require("node:fs");
const path = require("node:path");
const nodemailer = require("nodemailer");

const RECIPIENT = "a.meddeb@sagetunisia.com";
const LOGO = path.join(__dirname, "..", "assets", "sage-logo.png");
const escapeHtml = value => String(value ?? "—").replace(/[&<>"']/g, char => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
})[char]);
const reference = id => `REC-${String(id).padStart(4, "0")}`;
const formatDate = value => new Intl.DateTimeFormat("fr-FR", {
  dateStyle: "medium", timeStyle: "short", timeZone: "Africa/Tunis"
}).format(new Date(value));

async function sendRepeatedClaimEmail(pool, claimId) {
  const { SMTP_HOST: host, SMTP_PORT: port, SMTP_USER: user, SMTP_PASSWORD: password } = process.env;
  if (!host || !port || !user || !password) throw new Error("Configuration SMTP incomplète.");
  const { rows: [claim] } = await pool.query(
    "SELECT projet,code_defaut,categorie FROM reclamations WHERE id=$1", [claimId]
  );
  if (!claim) throw new Error(`Réclamation ${claimId} introuvable.`);
  const { rows } = await pool.query(`SELECT r.id,r.date_emission,r.quantite_initiale,
      u.nom_complet AS emitter_name FROM reclamations r
      JOIN users_roles u ON u.id=r.created_by
      WHERE r.projet=$1 AND r.code_defaut=$2 AND r.id<=$3 ORDER BY r.id`,
    [claim.projet, claim.code_defaut, claimId]);
  const testMode = process.env.MAIL_TEST_MODE !== "false";
  const list = rows.map((row, index) => `<tr><td style="padding:10px;border-bottom:1px solid #e4eee8">${index + 1}</td><td style="padding:10px;border-bottom:1px solid #e4eee8">${escapeHtml(reference(row.id))}</td><td style="padding:10px;border-bottom:1px solid #e4eee8">${escapeHtml(formatDate(row.date_emission))}</td><td style="padding:10px;border-bottom:1px solid #e4eee8">${escapeHtml(row.emitter_name)}</td><td style="padding:10px;border-bottom:1px solid #e4eee8">${escapeHtml(row.quantite_initiale)}</td></tr>`).join("");
  const transporter = nodemailer.createTransport({
    host, port: Number(port), secure: Number(port) === 465,
    auth: { user, pass: password },
    connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 20000
  });
  const sent = await transporter.sendMail({
    from: { name: "SAGE · Alerte Qualité", address: user }, to: RECIPIENT,
    subject: `${testMode ? "[TEST] " : ""}⚠️ Répétition de défaut · ${claim.projet} · ${claim.code_defaut} · 5 réclamations`,
    text: `${testMode ? "[TEST] COURRIEL DE TEST\n\n" : ""}Le défaut ${claim.code_defaut} (${claim.categorie}) a été déclaré 5 fois sur le projet ${claim.projet}. Réclamations : ${rows.map(row => reference(row.id)).join(", ")}.`,
    html: `<div style="margin:0;background:#f2f6f3;padding:28px 12px;font-family:Arial,Helvetica,sans-serif;color:#183a2e"><div style="max-width:680px;margin:auto;background:#fff;border:1px solid #dce8e1;border-radius:16px;overflow:hidden">${testMode ? '<div style="background:#fff2cc;color:#755500;padding:10px 20px;text-align:center">TEST · COURRIEL DE TEST</div>' : ""}<div style="background:#075b43;padding:24px 30px;color:#fff"><div style="font-size:12px;letter-spacing:1.3px">SAGE TUNISIA · QUALITÉ</div><h1 style="font-size:23px;margin:12px 0 4px">Alerte de répétition</h1><div>${escapeHtml(claim.projet)} · ${escapeHtml(claim.code_defaut)}</div></div><div style="padding:25px 30px"><div style="display:inline-block;padding:7px 12px;border-radius:99px;background:#fde9e9;color:#a1262e;font-weight:700">5 RÉCLAMATIONS</div><p style="line-height:1.55">Le même code défaut a été déclaré cinq fois sur ce projet. Vérifiez les réclamations ci-dessous pour rechercher la cause de cette répétition.</p><p><strong>Défaut :</strong> ${escapeHtml(claim.code_defaut)} — ${escapeHtml(claim.categorie)}</p><table style="width:100%;border-collapse:collapse;text-align:left"><thead><tr style="background:#eff7f2"><th>Rang</th><th>Référence</th><th>Date</th><th>Émetteur</th><th>Qté</th></tr></thead><tbody>${list}</tbody></table></div><div style="background:#f7faf8;border-top:1px solid #e2ece6;padding:18px 30px;text-align:center"><img src="cid:sage-logo" alt="SAGE" style="width:115px;height:auto;display:block;margin:0 auto 8px"><div style="font-size:11px;color:#71837a">Message automatique · Système de gestion des réclamations qualité</div></div></div></div>`,
    attachments: [{ filename: "sage-logo.png", content: fs.readFileSync(LOGO), cid: "sage-logo" }]
  });
  return sent.messageId;
}

module.exports = { sendRepeatedClaimEmail };
