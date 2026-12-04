const PROJECTS = ["P6 Forvia", "CR3 AR Adient", "Panda", "J4U", "SK316 / SK336"];
const COVERS = ["Assise Avant", "Dossier Arrière", "Appui-tête", "Bourrelet latéral"];
const VERSIONS = ["Cuir Noir", "Tissu Sport", "Alcantara Gris", "TEP Standard"];
const LINES = ["Ligne 1", "Ligne 2", "Ligne 3", "Ligne 4"];
const TEAMS = ["Équipe A", "Équipe B", "Équipe C"];
const DEFECT_TYPES = ["Aspect", "Dimensionnel", "Assemblage", "Matière"];
const CATEGORIES = [
  "Dimension hors standard",
  "Décalage Cran",
  "Décalage Dril",
  "Absence Dril",
  "Dril Mal coupé",
  "Coupe irrégulière",
  "Recouvrement",
  "Défaut fournisseur",
  "Fente NOK",
  "Autres"
];
const SOURCES = ["Couture", "Contrôle Coupe", "Autocontrôle Coupe"];
const ACTION_TYPES = ["Sécurisation", "Palliative", "Corrective"];
const ACTION_STATUSES = ["Planifiée", "En cours", "Implémentée"];

function isChoice(value, choices) {
  return typeof value === "string" && choices.includes(value);
}

function isText(value, maxLength) {
  return typeof value === "string" && value.trim().length > 0 && value.length <= maxLength;
}

function validateClaim(body) {
  return Boolean(
    body &&
      isChoice(body.projet, PROJECTS) &&
      isChoice(body.type_coiffe, COVERS) &&
      isChoice(body.version, VERSIONS) &&
      isChoice(body.ligne, LINES) &&
      isChoice(body.equipe, TEAMS) &&
      isText(body.detecte_par, 200) &&
      typeof body.heure_detection === "string" &&
      /^([01]\d|2[0-3]):[0-5]\d$/.test(body.heure_detection) &&
      isChoice(body.type_defaut, DEFECT_TYPES) &&
      isChoice(body.categorie, CATEGORIES) &&
      Number.isSafeInteger(body.quantite_initiale) &&
      body.quantite_initiale > 0 &&
      body.quantite_initiale <= 2_147_483_647 &&
      (body.photo_url == null ||
        (typeof body.photo_url === "string" &&
          /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+=*$/.test(body.photo_url) &&
          body.photo_url.length <= 1_500_000)) &&
      (body.annotations_json == null ||
        (Array.isArray(body.annotations_json) &&
          body.annotations_json.length <= 50 &&
          body.annotations_json.every(
            (mark) =>
              Array.isArray(mark) &&
              mark.length === 2 &&
              mark.every((coordinate) => Number.isFinite(coordinate) && coordinate >= 0 && coordinate <= 100)
          ))) &&
      (body.commentaires == null || (typeof body.commentaires === "string" && body.commentaires.length <= 5000))
  );
}

function parseDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d{1,3})?)?(?:Z|[+-]\d\d:\d\d)$/.test(value)) {
    return null;
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

module.exports = {
  ACTION_STATUSES,
  ACTION_TYPES,
  SOURCES,
  isChoice,
  isText,
  parseDate,
  validateClaim
};
