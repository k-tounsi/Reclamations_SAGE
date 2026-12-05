const test = require("node:test");
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const { createServer } = require("node:http");
const { app, initialize, pool } = require("../src/server");

let server;
let baseUrl;
let rhServer;
let rhLogins = 0;
let rhTokenExpired = false;

async function login(matricule, password) {
  const response = await fetch(`${baseUrl}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ matricule, password })
  });
  return {
    response,
    cookie: response.headers.get("set-cookie")?.split(";")[0]
  };
}

async function request(path, { cookie, method = "GET", body } = {}) {
  const headers = {};
  if (cookie) headers.Cookie = cookie;
  if (body) headers["Content-Type"] = "application/json";
  return fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined
  });
}

test.before(async () => {
  rhServer = createServer(async (request, response) => {
    const url = new URL(request.url, "http://localhost");
    response.setHeader("Content-Type", "application/json");
    if (request.method === "POST" && url.pathname === "/api/v1/auth/login") {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks).toString());
      if (body.matricule !== "RH-FIXTURE" || body.password !== "RhFixturePassword") {
        response.writeHead(401).end("{}");
        return;
      }
      rhLogins++;
      rhTokenExpired = false;
      response.end(JSON.stringify({ accessToken: "fixture-" + rhLogins }));
      return;
    }
    if (request.method === "GET" && url.pathname === "/api/v1/employees/pagination") {
      if (rhTokenExpired || request.headers.authorization !== "Bearer fixture-" + rhLogins) {
        response.writeHead(401).end("{}");
        return;
      }
      const employee = { matricule: "E-TEST-01", fullName: "Compte test RH",
        department: { name: "Qualité" }, jobTitle: { title: "Contrôleur" } };
      const search = url.searchParams.get("search");
      const content = [search === "E-TEST-02" ?
        { ...employee, matricule: "E-TEST-02", hasLeftCompany: true } : employee];
      response.end(JSON.stringify({ content, last: true }));
      return;
    }
    response.writeHead(404).end("{}");
  });
  await new Promise((resolve) => rhServer.listen(0, "127.0.0.1", resolve));
  process.env.RH_API_BASE_URL = "http://127.0.0.1:" + rhServer.address().port + "/api/v1";
  process.env.RH_SERVICE_MATRICULE = "RH-FIXTURE";
  process.env.RH_SERVICE_PASSWORD = "RhFixturePassword";
  await initialize();
  for (const [matricule, role, password] of [
    ["M001", "manager", process.env.INITIAL_MANAGER_PASSWORD],
    ["QC001", "qualite_couture", process.env.INITIAL_COUTURE_PASSWORD],
    ["QC002", "qualite_couture", process.env.INITIAL_COUTURE_PASSWORD],
    ["QP001", "qualite_coupe", process.env.INITIAL_COUPE_PASSWORD],
    ["AD001", "administrateur", "AdminFixturePassword"]
  ]) {
    await pool.query(
      "INSERT INTO users_roles (matricule, nom_complet, role, password_hash) VALUES ($1, $1, $2, $3) ON CONFLICT DO NOTHING",
      [matricule, role, await bcrypt.hash(password, 10)]
    );
  }
  server = await new Promise((resolve) => {
    const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  if (rhServer) await new Promise((resolve) => rhServer.close(resolve));
  await pool.end();
});

test("health, authentication, role boundaries and complaint lifecycle work", async () => {
  const health = await request("/healthz");
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { status: "ok" });

  const anonymousState = await request("/api/state");
  assert.equal(anonymousState.status, 401);

  const wrongPassword = await login("M001", "incorrect-password");
  assert.equal(wrongPassword.response.status, 401);
  const unknownUser = await login("M999", "incorrect-password");
  assert.equal(unknownUser.response.status, 401);

  const coutureLogin = await login("QC001", process.env.INITIAL_COUTURE_PASSWORD);
  assert.equal(coutureLogin.response.status, 200);
  assert.equal((await coutureLogin.response.json()).user.r, "couture");

  const managerLogin = await login("M001", process.env.INITIAL_MANAGER_PASSWORD);
  const managerState = await request("/api/state", { cookie: managerLogin.cookie });
  assert.equal(managerState.status, 200);
  assert.deepEqual((await managerState.json()).recs, []);
  const managerCreate = await request("/api/reclamations", {
    cookie: managerLogin.cookie,
    method: "POST",
    body: {}
  });
  assert.equal(managerCreate.status, 403);

  const claimBody = {
      projet: "P6 Forvia",
      type_coiffe: "Assise Avant",
      version: "Cuir Noir",
      ligne: "SA/FSB/DAV",
      equipe: "Équipe A",
      detecte_par: "Nom falsifié",
      heure_detection: "10:30",
      code_defaut: "DC1",
      type_defaut: "Valeur ignorée",
      categorie: "Valeur ignorée",
      quantite_initiale: 2,
      annotations_json: [],
      commentaires: ""
  };
  const firstPhoto = { photo_url: "data:image/png;base64,AQID", annotations_json: [[20, 42]] };
  const secondPhoto = { photo_url: "data:image/jpeg;base64,BAUG" };
  const overflow = await request("/api/reclamations", {
    cookie: coutureLogin.cookie, method: "POST", body: { ...claimBody, photos: Array(4).fill(firstPhoto) }
  });
  assert.equal(overflow.status, 400);
  const claimResponse = await request("/api/reclamations", {
    cookie: coutureLogin.cookie, method: "POST", body: { ...claimBody, photos: [firstPhoto, secondPhoto] }
  });
  assert.equal(claimResponse.status, 201);
  const { id: claimId } = await claimResponse.json();
  const stateAfterCreation = await request("/api/state", { cookie: coutureLogin.cookie }).then(response => response.json());
  assert.equal(stateAfterCreation.defectCatalog.defects.length, 19);
  const savedDefect = stateAfterCreation.recs.find(claim => claim.id === claimId);
  assert.equal(savedDefect.code_defaut, "DC1");
  assert.equal(savedDefect.ligne, "SA/FSB/DAV");
  assert.equal(savedDefect.detecte_par, "QC001 (QC001)");
  assert.equal(savedDefect.heure_detection, "10:30");
  assert.equal(savedDefect.photos.length, 2);
  assert.deepEqual(savedDefect.photos[0].annotations_json, firstPhoto.annotations_json);
  const secondImage = await request(savedDefect.photos[1].photo_url, { cookie: coutureLogin.cookie });
  assert.equal(secondImage.headers.get("content-type"), "image/jpeg");
  assert.deepEqual(Buffer.from(await secondImage.arrayBuffer()), Buffer.from([4, 5, 6]));
  assert.equal((await request(savedDefect.photos[1].photo_url)).status, 401);

  await pool.query("UPDATE reclamations SET ligne = 'Ligne 1' WHERE id = $1", [claimId]);
  await initialize();
  const { rows: [migratedClaim] } = await pool.query("SELECT ligne FROM reclamations WHERE id = $1", [claimId]);
  assert.equal(migratedClaim.ligne, "SA/FSB/DAV");
  assert.equal(savedDefect.type_defaut, "Coupe");
  assert.equal(savedDefect.categorie, "Défaut Dimension");

  const coupeLogin = await login("QP001", process.env.INITIAL_COUPE_PASSWORD);
  assert.equal(coupeLogin.response.status, 200);
  const unauthorizedSource = await request(`/api/reclamations/${claimId}/occurrences`, {
    cookie: coupeLogin.cookie,
    method: "POST",
    body: { source: "Couture", quantite: 1, date_heure: new Date().toISOString() }
  });
  assert.equal(unauthorizedSource.status, 403);

  const otherCouture = await login("QC002", process.env.INITIAL_COUTURE_PASSWORD);
  const otherResponse = await request("/api/reclamations", { cookie: otherCouture.cookie, method: "POST", body: claimBody });
  assert.equal(otherResponse.status, 201);
  const { id: otherId } = await otherResponse.json();
  await pool.query("UPDATE reclamations SET photo_url = $2, annotations_json = $3 WHERE id = $1",
    [otherId, firstPhoto.photo_url, JSON.stringify(firstPhoto.annotations_json)]);
  await initialize();
  const migratedImage = await request(`/api/reclamations/${otherId}/photo`, { cookie: otherCouture.cookie });
  assert.deepEqual(Buffer.from(await migratedImage.arrayBuffer()), Buffer.from([1, 2, 3]));
  assert.equal((await request(savedDefect.photos[1].photo_url, { cookie: otherCouture.cookie })).status, 404);
  assert.equal((await request(`/api/reclamations/${claimId}/photos`, {
    cookie: otherCouture.cookie, method: "POST", body: { photos: [firstPhoto] }
  })).status, 404);
  const addPhotos = photos => request(`/api/reclamations/${claimId}/photos`, {
    cookie: coutureLogin.cookie, method: "POST", body: { photos }
  });
  const simultaneous = await Promise.all([addPhotos([secondPhoto]), addPhotos([secondPhoto])]);
  assert.deepEqual(simultaneous.map(result => result.status).sort(), [204, 400]);
  const afterUpload = await request("/api/state", { cookie: coutureLogin.cookie }).then(response => response.json());
  assert.equal(afterUpload.recs.find(claim => claim.id === claimId).photos.length, 3);
  const view = async cookie => request("/api/state", { cookie }).then(response => response.json());
  const coutureState = await view(coutureLogin.cookie);
  assert.deepEqual(coutureState.recs.map(row => row.id), [claimId]);
  assert.deepEqual(coutureState.occ.map(row => row.rid), [claimId]);
  assert.deepEqual((await view(otherCouture.cookie)).recs.map(row => row.id), [otherId]);
  assert.equal((await request(`/api/reclamations/${otherId}/occurrences`, {
    method: "POST", cookie: coutureLogin.cookie,
    body: { source: "Couture", quantite: 0, date_heure: new Date().toISOString() }
  })).status, 404);

  const admin = await login("AD001", "AdminFixturePassword");
  assert.equal(admin.response.status, 200);
  assert.deepEqual((await view(admin.cookie)).recs.map(row => row.id), [claimId, otherId]);
  assert.deepEqual((await view(coupeLogin.cookie)).recs.map(row => row.id), [claimId, otherId]);
  const take = await request(`/api/reclamations/${claimId}/accept`, {
    cookie: admin.cookie,
    method: "POST"
  });
  assert.equal(take.status, 204);
  assert.deepEqual((await view(coupeLogin.cookie)).recs.map(row => row.id), [claimId, otherId]);
  const { users } = await request("/api/users", { cookie: admin.cookie }).then(response => response.json());
  const coupeUser = users.find(user => user.matricule === "QP001");
  const coutureUser = users.find(user => user.matricule === "QC002");
  const assign = (cookie, assigneeId, id = otherId) => request(`/api/reclamations/${id}/accept`, {
    cookie, method: "POST", body: { assigneeId }
  });
  assert.equal((await assign(coupeLogin.cookie, coupeUser.id)).status, 403);
  assert.equal((await assign(admin.cookie, coutureUser.id)).status, 400);
  await pool.query("UPDATE users_roles SET active = FALSE WHERE id = $1", [coupeUser.id]);
  try {
    assert.equal((await assign(admin.cookie, coupeUser.id)).status, 400);
  } finally {
    await pool.query("UPDATE users_roles SET active = TRUE WHERE id = $1", [coupeUser.id]);
  }
  assert.equal((await assign(admin.cookie, coupeUser.id, claimId)).status, 409);
  assert.equal((await assign(admin.cookie, coupeUser.id)).status, 204);
  assert.equal((await view(coupeLogin.cookie)).recs.find(row => row.id === otherId).assignee_name, "QP001");
  assert.equal((await view(coupeLogin.cookie)).recs.find(row => row.id === otherId).assigned, true);
  assert.equal((await request(`/api/reclamations/${claimId}/occurrences`, {
    method: "POST", cookie: admin.cookie,
    body: { source: "Contrôle Coupe", quantite: 0, date_heure: new Date().toISOString() }
  })).status, 201);

  const pilotList = await request("/api/action-pilots", { cookie: admin.cookie }).then(result => result.json());
  assert.deepEqual(pilotList.pilots.map(pilot => pilot.matricule).sort(), ["AD001", "QP001"]);
  assert.equal((await request("/api/action-pilots", { cookie: coutureLogin.cookie })).status, 403);
  const adminPilot = pilotList.pilots.find(pilot => pilot.matricule === "AD001");
  const coupePilots = await request("/api/action-pilots", { cookie: coupeLogin.cookie }).then(result => result.json());
  assert.deepEqual(coupePilots.pilots.map(pilot => pilot.matricule).sort(), ["AD001", "QP001"]);
  const addCorrective = piloteId => request(`/api/reclamations/${claimId}/actions`, {
    cookie: admin.cookie, method: "POST", body: {
      type: "Corrective", description: "Autre action corrective", piloteId,
      date_mise_en_place: new Date(Date.now() - 60_000).toISOString()
    }
  });
  assert.equal((await addCorrective(coutureUser.id)).status, 400);
  await pool.query("UPDATE users_roles SET active = FALSE WHERE id = $1", [coupeUser.id]);
  try {
    const inactive = await request("/api/action-pilots", { cookie: admin.cookie }).then(result => result.json());
    assert.deepEqual(inactive.pilots.map(pilot => pilot.matricule), ["AD001"]);
    assert.equal((await addCorrective(coupeUser.id)).status, 400);
  } finally {
    await pool.query("UPDATE users_roles SET active = TRUE WHERE id = $1", [coupeUser.id]);
  }
  const temporaryAction = {
    type: "Palliative", description: "Action à corriger", piloteId: coupeUser.id,
    date_mise_en_place: new Date(Date.now() - 60_000).toISOString()
  };
  const makeTemporary = (claim, cookie, values = temporaryAction) => request(`/api/reclamations/${claim}/actions`, {
    cookie, method: "POST", body: values
  });
  const temp = await makeTemporary(otherId, coupeLogin.cookie, { ...temporaryAction, piloteId: adminPilot.id });
  assert.equal(temp.status, 201);
  const { id: tempId } = await temp.json();
  const tempUrl = `/api/actions/${tempId}`;
  assert.equal((await view(coupeLogin.cookie)).act.find(action => action.id === tempId).pilot_id, adminPilot.id);
  assert.equal((await request(tempUrl, { cookie: coutureLogin.cookie, method: "DELETE" })).status, 403);
  assert.equal((await request(tempUrl, {
    cookie: coupeLogin.cookie, method: "PATCH", body: { ...temporaryAction, description: "Saisie corrigée" }
  })).status, 204);
  assert.equal((await request(tempUrl, {
    cookie: admin.cookie, method: "PATCH", body: { ...temporaryAction, description: "Validée par admin" }
  })).status, 204);
  assert.equal((await view(admin.cookie)).act.find(a => a.id === tempId).desc, "Validée par admin");
  assert.equal((await request(tempUrl, { cookie: coupeLogin.cookie, method: "DELETE" })).status, 204);
  const adminTemp = await makeTemporary(otherId, admin.cookie);
  assert.equal(adminTemp.status, 201);
  const adminTempUrl = `/api/actions/${(await adminTemp.json()).id}`;
  assert.equal((await request(adminTempUrl, { cookie: coupeLogin.cookie, method: "PATCH", body: temporaryAction })).status, 204);
  assert.equal((await request(adminTempUrl, { cookie: coupeLogin.cookie, method: "DELETE" })).status, 204);


  const actionIds = {};
  for (const type of ["Sécurisation", "Palliative", "Corrective"]) {
    const response = await request(`/api/reclamations/${claimId}/actions`, {
      cookie: admin.cookie,
      method: "POST",
      body: {
        type,
        description: `Action ${type}`,
        piloteId: adminPilot.id,
        date_mise_en_place: new Date(Date.now() - 60_000).toISOString()
      }
    });
    assert.equal(response.status, 201);
    actionIds[type] = (await response.json()).id;
  }

  const duplicate = await addCorrective(coupeUser.id);
  assert.equal(duplicate.status, 201);
  const { id: duplicateId } = await duplicate.json();
  const planned = (await view(admin.cookie)).act.find(action => action.id === duplicateId);
  assert.equal(planned.type, "Corrective");
  assert.equal(planned.resp, "QP001 (QP001)");

  const coupePatch = await request(`/api/actions/${actionIds.Sécurisation}/status`, { method: "PATCH", cookie: coupeLogin.cookie, body: { statut: "En cours" } });
  assert.equal(coupePatch.status, 404);
  assert.deepEqual((await view(otherCouture.cookie)).act, []);
  const jumpAhead = await request(`/api/actions/${actionIds["Sécurisation"]}/status`, {
    cookie: admin.cookie,
    method: "PATCH",
    body: { statut: "Implémentée" }
  });
  assert.equal(jumpAhead.status, 409);

  assert.equal((await makeTemporary(claimId, coupeLogin.cookie)).status, 404);
  const assignedUrl = `/api/actions/${duplicateId}`;
  assert.equal((await request(assignedUrl, { cookie: coupeLogin.cookie, method: "PATCH", body: temporaryAction })).status, 404);
  assert.equal((await request(assignedUrl, { cookie: coupeLogin.cookie, method: "DELETE" })).status, 404);
  for (const statut of ["En cours", "Implémentée"]) {
    assert.equal((await request(assignedUrl + "/status", {
      cookie: coupeLogin.cookie, method: "PATCH", body: { statut }
    })).status, 200);
  }
  assert.equal((await request(assignedUrl, {
    cookie: admin.cookie, method: "PATCH", body: { ...temporaryAction, type: "Corrective" }
  })).status, 204);
  const revised = (await view(coupeLogin.cookie)).act.find(action => action.id === duplicateId);
  assert.equal(revised.statut, "Planifiée");
  assert.equal(revised.pilot_id, coupeUser.id);
  for (const id of [...Object.values(actionIds), duplicateId]) {
    for (const statut of ["En cours", "Implémentée"]) {
      const response = await request(`/api/actions/${id}/status`, {
        cookie: admin.cookie,
        method: "PATCH",
        body: { statut }
      });
      assert.equal(response.status, 200);
    }
  }

  const coutureAudit = await request(`/api/actions/${actionIds.Corrective}/audit`, { method: "PUT", cookie: otherCouture.cookie, body: { conf: "Conforme", obs: "" } });
  assert.equal(coutureAudit.status, 404);
  assert.equal((await request(`/api/actions/${actionIds.Corrective}/audit`, { method: "PUT", cookie: coutureLogin.cookie, body: { conf: "Conforme", obs: "Audit en cours" } })).status, 204);
  assert.equal((await view(coutureLogin.cookie)).aud.length, 1);
  assert.deepEqual((await view(otherCouture.cookie)).aud, []);
  const positiveOccurrence = await request(`/api/reclamations/${claimId}/occurrences`, {
    cookie: coutureLogin.cookie,
    method: "POST",
    body: { source: "Couture", quantite: 1, date_heure: new Date().toISOString() }
  });
  assert.equal(positiveOccurrence.status, 201);

  assert.equal((await request(`/api/actions/${actionIds.Corrective}/evaluate`, {
    method: "POST", cookie: otherCouture.cookie
  })).status, 404);
  const ineffectiveEvaluation = await request(`/api/actions/${actionIds.Corrective}/evaluate`, {
    cookie: coutureLogin.cookie,
    method: "POST"
  });
  assert.equal(ineffectiveEvaluation.status, 409);

  const zeroOccurrence = await request(`/api/reclamations/${claimId}/occurrences`, {
    cookie: coutureLogin.cookie,
    method: "POST",
    body: { source: "Couture", quantite: 0, date_heure: new Date().toISOString() }
  });
  assert.equal(zeroOccurrence.status, 201);

  const evaluate = await request(`/api/actions/${actionIds.Corrective}/evaluate`, {
    cookie: coutureLogin.cookie,
    method: "POST"
  });
  assert.equal(evaluate.status, 204);
  assert.equal((await view(admin.cookie)).recs.find(claim => claim.id === claimId).statut, "Prise en charge");
  const secondEvaluation = await request(`/api/actions/${duplicateId}/evaluate`, {
    method: "POST", cookie: coutureLogin.cookie
  });
  assert.equal(secondEvaluation.status, 204);

  const finalState = await view(admin.cookie);
  assert.equal(finalState.recs.find((claim) => claim.id == claimId).statut, "Clôturée");
  assert.equal(finalState.act.find((action) => action.id == actionIds.Corrective).efficace, true);
  assert.equal((await request(assignedUrl, { cookie: admin.cookie, method: "DELETE" })).status, 409);
});

test("account bootstrap, manual creation, lockout and password reset", async () => {
  const root = await login("5235", "5235");
  assert.equal(root.response.status, 200);
  assert.equal((await root.response.json()).user.mustChangePassword, true);
  assert.equal((await request("/api/users", { cookie: root.cookie })).status, 403);
  const rootPassword = "NewRootPasswordForTest-5235";
  const rootChange = await request("/api/password", {
    method: "POST", cookie: root.cookie, body: { currentPassword: "5235", password: rootPassword }
  });
  assert.equal(rootChange.status, 200);
  assert.equal((await rootChange.json()).user.mustChangePassword, false);
  const rootRenewedCookie = rootChange.headers.get("set-cookie").split(";")[0];
  assert.equal((await request("/api/state", { cookie: rootRenewedCookie })).status, 403);
  assert.equal((await request("/api/users", { cookie: rootRenewedCookie })).status, 200);
  assert.equal((await request("/api/session", { cookie: root.cookie })).status, 401);
  await initialize();
  assert.equal((await login("5235", "5235")).response.status, 401);
  const admin = await login("5235", rootPassword);
  assert.equal(admin.response.status, 200);
  const cookie = admin.cookie;
  const profile = await request("/api/users/rh/E-TEST-01", { cookie });
  assert.equal(profile.status, 200);
  assert.deepEqual((await profile.json()).employee, { matricule: "E-TEST-01", nom_complet: "Compte test RH", departement: "Qualité", poste: "Contrôleur" });
  assert.equal(rhLogins, 1);
  assert.equal((await request("/api/users", {
    method: "POST", cookie, body: { matricule: "E-TEST-02" }
  })).status, 409);
  assert.equal((await request("/api/users", {
    method: "POST", cookie, body: { matricule: "E-TEST" }
  })).status, 404);
  rhTokenExpired = true;
  const employee = { matricule: "E-TEST-01", nom_complet: "Nom envoyé par le formulaire" };
  const operator = await login("AD001", "AdminFixturePassword");
  const catalogueDefect = { code: "TEST-Q", group: "Famille test", label: "Défaut test", reaction: "Isoler" };
  const emitter = await login("QC001", process.env.INITIAL_COUTURE_PASSWORD);
  const createDefect = roleCookie => request("/api/defects", { method: "POST", cookie: roleCookie, body: catalogueDefect });
  assert.equal((await createDefect(emitter.cookie)).status, 403);
  assert.equal((await createDefect(operator.cookie)).status, 201);
  assert.equal((await createDefect(cookie)).status, 409);
  const claimInput = {
    projet: "P6 Forvia", type_coiffe: "Assise Avant", version: "Cuir Noir",
    ligne: "SA/FSB/DAV", equipe: "Équipe A", heure_detection: "10:30",
    code_defaut: catalogueDefect.code, quantite_initiale: 1, criticite: "critique"
  };
  const emit = body => request("/api/reclamations", { method: "POST", cookie: emitter.cookie, body });
  assert.equal((await emit({ ...claimInput, criticite: "inconnue" })).status, 400);
  const newClaim = await emit(claimInput);
  assert.equal(newClaim.status, 201);
  const { id: newClaimId } = await newClaim.json();
  const defectPath = "/api/defects/" + catalogueDefect.code;
  assert.equal((await request(defectPath, {
    method: "PATCH", cookie, body: { ...catalogueDefect, label: "Défaut modifié" }
  })).status, 204);
  const catalog = await request("/api/defects", { cookie: emitter.cookie }).then(result => result.json());
  assert.equal(catalog.defects.find(defect => defect.code === catalogueDefect.code).label, "Défaut modifié");
  assert.equal((await request(defectPath, { method: "DELETE", cookie: operator.cookie })).status, 204);
  await initialize();
  assert.equal((await emit(claimInput)).status, 400);
  const history = await request("/api/state", { cookie: emitter.cookie }).then(result => result.json());
  const historicalClaim = history.recs.find(row => row.id === newClaimId);
  assert.equal(historicalClaim.criticite, "critique");
  assert.equal(historicalClaim.categorie, "Défaut test");
  assert.equal(historicalClaim.defect_reaction, "Isoler");
  assert.equal(history.defectCatalog.defects.some(defect => defect.code === catalogueDefect.code), false);
  assert.equal((await request("/api/users", { method: "POST", cookie: operator.cookie, body: { ...employee, role: "administrateur" } })).status, 403);
  assert.equal((await request("/api/users", { method: "POST", cookie, body: { ...employee, role: "emetteur" } })).status, 403);
  const created = await request("/api/users", { method: "POST", cookie: operator.cookie, body: employee });
  assert.equal(created.status, 201);
  const { user } = await created.json();
  assert.equal(user.role, "qualite_couture");
  assert.equal((await request(`/api/users/${user.id}/role`, { method: "PATCH", cookie: operator.cookie, body: { role: "qualite_coupe" } })).status, 403);
  assert.equal((await request(`/api/users/${user.id}/status`, { method: "PATCH", cookie: operator.cookie, body: { active: false } })).status, 403);
  assert.equal((await request(`/api/users/${user.id}/reset-password`, { method: "POST", cookie: operator.cookie })).status, 403);
  assert.equal(user.nom_complet, "Compte test RH");
  assert.equal(user.departement, "Qualité");
  assert.equal(rhLogins, 2);
  assert.equal((await request("/api/users", {
    method: "POST", cookie, body: { ...employee, matricule: " e-test-01 " }
  })).status, 409);

  for (let attempt = 1; attempt <= 5; attempt++) {
    const failed = await login(employee.matricule, "incorrect-password");
    assert.equal(failed.response.status, attempt === 5 ? 429 : 401);
  }
  const locked = await login(employee.matricule, employee.matricule);
  assert.equal(locked.response.status, 429);
  assert.ok(Number(locked.response.headers.get("retry-after")) > 890);
  await pool.query("UPDATE login_attempts SET locked_until = NOW() - INTERVAL '1 second' WHERE matricule = $1", [employee.matricule]);

  const provisional = await login(employee.matricule, employee.matricule);
  assert.equal(provisional.response.status, 200);
  assert.equal((await provisional.response.json()).user.mustChangePassword, true);
  assert.equal((await request("/api/state", { cookie: provisional.cookie })).status, 403);
  assert.equal((await request("/api/password", {
    method: "POST", cookie: provisional.cookie, body: { currentPassword: employee.matricule, password: "Abc123!" }
  })).status, 400);
  const password = "Ax!7pQ2s";
  const firstChange = await request("/api/password", {
    method: "POST", cookie: provisional.cookie, body: { currentPassword: employee.matricule, password }
  });
  assert.equal(firstChange.status, 200);
  assert.equal((await firstChange.json()).user.mustChangePassword, false);
  const firstCookie = firstChange.headers.get("set-cookie").split(";")[0];
  assert.notEqual(firstCookie, provisional.cookie);
  assert.equal((await request("/api/session", { cookie: provisional.cookie })).status, 401);
  assert.equal((await request("/api/state", { cookie: firstCookie })).status, 200);
  assert.equal((await request("/api/users", { cookie: firstCookie })).status, 403);

  const updatedPassword = "AfterFirstLogin-8!";
  const secondChange = await request("/api/password", {
    method: "POST", cookie: firstCookie, body: { currentPassword: password, password: updatedPassword }
  });
  assert.equal(secondChange.status, 200);
  const employeeCookie = secondChange.headers.get("set-cookie").split(";")[0];
  assert.notEqual(employeeCookie, firstCookie);
  assert.equal((await request("/api/session", { cookie: firstCookie })).status, 401);
  assert.equal((await request("/api/session", { cookie: employeeCookie })).status, 200);

  const resetPath = `/api/users/${user.id}/reset-password`;
  const defaultReset = await request(resetPath, { method: "POST", cookie });
  assert.equal(defaultReset.status, 200);
  assert.equal((await defaultReset.json()).temporaryPassword, employee.matricule);
  const reset = await request(resetPath, {
    method: "POST", cookie, body: { temporaryPassword: "Provisional-Custom-8!" }
  });
  assert.equal(reset.status, 200);
  const { temporaryPassword } = await reset.json();
  assert.equal(temporaryPassword, "Provisional-Custom-8!");
  assert.equal((await request("/api/session", { cookie: employeeCookie })).status, 401);
  assert.equal((await login(employee.matricule, updatedPassword)).response.status, 401);
  const afterReset = await login(employee.matricule, temporaryPassword);
  assert.equal(afterReset.response.status, 200);
  assert.equal((await afterReset.response.json()).user.mustChangePassword, true);

  assert.equal((await request(`/api/users/${user.id}/status`, { method: "PATCH", cookie, body: { active: false } })).status, 200);
  assert.equal((await request("/api/session", { cookie: afterReset.cookie })).status, 401);
  const disabled = await login(employee.matricule, temporaryPassword);
  assert.equal(disabled.response.status, 403);
  assert.equal((await disabled.response.json()).code, "ACCOUNT_DISABLED");
  assert.equal(disabled.cookie, undefined);
  assert.equal((await login(employee.matricule, "incorrect-password")).response.status, 401);
  assert.equal((await request(`/api/users/${user.id}/status`, { method: "PATCH", cookie, body: { active: true } })).status, 200);
  assert.equal((await login(employee.matricule, temporaryPassword)).response.status, 200);
});
