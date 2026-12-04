const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { parseDate, validateClaim } = require("../src/validation");

const validClaim = {
  projet: "P6 Forvia",
  type_coiffe: "Assise Avant",
  version: "Cuir Noir",
  ligne: "Ligne 1",
  equipe: "Équipe A",
  detecte_par: "Agent qualité M123",
  heure_detection: "10:30",
  type_defaut: "Dimensionnel",
  categorie: "Dimension hors standard",
  quantite_initiale: 2,
  photo_url: null,
  annotations_json: [[25, 50]],
  commentaires: ""
};

test("accepts a complete claim and its bounded annotation", () => {
  assert.equal(validateClaim(validClaim), true);
});

test("rejects unknown categories, invalid quantities and out-of-image annotations", () => {
  assert.equal(validateClaim({ ...validClaim, categorie: "Autre valeur" }), false);
  assert.equal(validateClaim({ ...validClaim, quantite_initiale: 0 }), false);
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
