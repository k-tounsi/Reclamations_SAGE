const PROJECTS = ["P6 Forvia", "CR3 AR Adient", "Panda", "J4U", "SK316 / SK336"];
const COVERS = ["Assise Avant", "Dossier Arrière", "Appui-tête", "Bourrelet latéral"];
const VERSIONS = ["Cuir Noir", "Tissu Sport", "Alcantara Gris", "TEP Standard"];
const LINES = ["SA/FSB/DAV", "CA/FSC/CAV", "SP/RSB/DAR", "CP/RSC/CAR"];
const TEAMS = ["Équipe A", "Équipe B", "Équipe C"];
const { defects } = require("./cutting-defects.json");
const defectsByCode = new Map(defects.map((defect) => [defect.code, defect]));
const SOURCES = ["Couture", "Contrôle Coupe", "Autocontrôle Coupe"];
const ACTION_TYPES = ["Sécurisation", "Palliative", "Corrective"];
const ACTION_STATUSES = ["Planifiée", "En cours", "Implémentée"];

function isChoice(value, choices) {
  return typeof value === "string" && choices.includes(value);
}

function isText(value, maxLength) {
  return typeof value === "string" && value.trim().length > 0 && value.length <= maxLength;
}

function findDefect(code) {
  return defectsByCode.get(code);
}

const MAX_CLAIM_PHOTOS = 3;

function validPhoto(photo) {
  return Boolean(photo &&
    (photo.photo_url == null || (typeof photo.photo_url === "string" &&
      photo.photo_url.length <= 1_500_000 &&
      /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(photo.photo_url) &&
      photo.photo_url.split(",")[1].length % 4 === 0)) &&
    (photo.annotations_json == null || (Array.isArray(photo.annotations_json) &&
      photo.annotations_json.length <= 50 && photo.annotations_json.every(mark =>
        Array.isArray(mark) && mark.length === 2 &&
        mark.every(coordinate => Number.isFinite(coordinate) && coordinate >= 0 && coordinate <= 100)))));
}

function validatePhotos(photos) {
  return Array.isArray(photos) && photos.length <= MAX_CLAIM_PHOTOS &&
    photos.every(photo => photo?.photo_url && validPhoto(photo));
}

const CRITICALITY_LEVELS = ["faible", "normale", "critique"];
const isDefectCode = code => typeof code === "string" && /^[A-Z0-9][A-Z0-9_-]{0,19}$/.test(code);

function validateClaimContext(body) {
  return Boolean(
    body &&
      isChoice(body.projet, PROJECTS) &&
      isChoice(body.type_coiffe, COVERS) &&
      isChoice(body.version, VERSIONS) &&
      isChoice(body.ligne, LINES) &&
      isChoice(body.equipe, TEAMS)
  );
}

function validateClaim(body, hasDefect = findDefect) {
  return Boolean(
    validateClaimContext(body) &&
      typeof body.heure_detection === "string" &&
      /^([01]\d|2[0-3]):[0-5]\d$/.test(body.heure_detection) &&
      Boolean(hasDefect(body.code_defaut)) &&
      (body.criticite === undefined || isChoice(body.criticite, CRITICALITY_LEVELS)) &&
      Number.isSafeInteger(body.quantite_initiale) &&
      body.quantite_initiale >= 5 &&
      body.quantite_initiale <= 2_147_483_647 &&
      validPhoto({ photo_url: body.photo_url, annotations_json: body.annotations_json }) &&
      (body.photos == null || (body.photo_url == null && validatePhotos(body.photos))) &&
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
  validateClaimContext,
  isDefectCode,
  MAX_CLAIM_PHOTOS,
  validatePhotos,
  ACTION_STATUSES,
  ACTION_TYPES,
  SOURCES,
  findDefect,
  isChoice,
  isText,
  parseDate,
  validateClaim
};
