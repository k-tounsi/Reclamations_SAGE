const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { parseDate, validateClaim } = require("../src/validation");

const validClaim = {
  projet: "P6",
  version: "Cuir Noir",
  ligne: "SA/FSB/DAV",
  equipe: "Équipe A",
  heure_detection: "10:30",
  code_defaut: "DC1",
  quantite_initiale: 5,
  photo_url: null,
  annotations_json: [[25, 50]],
  commentaires: ""
};

test("accepts a complete claim and its bounded annotation", () => {
  assert.equal(validateClaim(validClaim), true);
});

test("accepts only the four production codes for new claims", () => {
  for (const ligne of ["SA/FSB/DAV", "CA/FSC/CAV", "SP/RSB/DAR", "CP/RSC/CAR"]) assert.equal(validateClaim({ ...validClaim, ligne }), true);
  for (const ligne of ["Ligne 1", "Assise Avant", "Dossier Arrière", "Appui-tête", "Bourrelet latéral"]) {
    assert.equal(validateClaim({ ...validClaim, ligne }), false);
  }
});

test("rejects unknown defect codes, invalid quantities and out-of-image annotations", () => {
  assert.equal(validateClaim({ ...validClaim, code_defaut: "DC99" }), false);
  assert.equal(validateClaim({ ...validClaim, code_defaut: undefined, categorie: "Défaut Dimension" }), false);
  assert.equal(validateClaim({ ...validClaim, quantite_initiale: 0 }), false);
  assert.equal(validateClaim({ ...validClaim, quantite_initiale: 1 }), true);
  assert.equal(validateClaim({ ...validClaim, annotations_json: [[101, 50]] }), false);
});

test("accepts timezone-qualified ISO dates and rejects ambiguous local dates", () => {
  assert.ok(parseDate("2026-11-13T10:30:00+01:00") instanceof Date);
  assert.equal(parseDate("2026-11-13T10:30"), null);
});

test("login page links to a guide that is packaged with the static app", () => {
  const htmlDirectory = path.resolve(__dirname, "../../html");
  const html = fs.readFileSync(path.join(htmlDirectory, "index.html"), "utf8");
  const link = html.match(/<a class="guide-download" href="([^"]+)" download>/);
  assert.ok(link, "login page should expose a download link");
  assert.equal(fs.existsSync(path.join(htmlDirectory, path.basename(link[1]))), true);
  assert.match(html, /<img class="sage-logo" src="\/sage-logo\.png" alt="SAGE Automotive Interiors">/);
  assert.equal(fs.existsSync(path.join(htmlDirectory, "sage-logo.png")), true);
});
