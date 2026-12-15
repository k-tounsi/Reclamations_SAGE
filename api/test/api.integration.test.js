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
      if (["E-ADMIN-01", "E-ADMIN-02"].includes(search)) content.push({ ...employee, matricule: search });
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

  const versionAdmin = await login("AD001", "AdminFixturePassword");
  const addVersion = (cookie, project, name) =>
    request("/api/versions", { method: "POST", cookie, body: { project, name } });
  assert.equal((await addVersion(coutureLogin.cookie, "P6", "Cuir Noir")).status, 403);
  assert.equal((await addVersion(versionAdmin.cookie, "P6 Forvia", "Cuir Noir")).status, 400);
  assert.equal((await addVersion(versionAdmin.cookie, "P6", " Cuir Noir ")).status, 201);
  assert.equal((await addVersion(versionAdmin.cookie, "P6", "cuir noir")).status, 409);
  assert.equal((await addVersion(versionAdmin.cookie, "P6", "Tissu Sport")).status, 201);
  assert.equal((await addVersion(versionAdmin.cookie, "Panda", "Cuir Noir")).status, 201);
  assert.equal((await request("/api/versions", { cookie: managerLogin.cookie })).status, 403);
  const versions = await request("/api/versions", { cookie: coutureLogin.cookie });
  assert.equal(versions.status, 200);
  assert.deepEqual((await versions.json()).filter(version => version.project === "Panda").map(({ project, name }) => ({ project, name })),
    [{ project: "Panda", name: "Cuir Noir" }]);

  const claimBody = {
      projet: "P6",
      version: "Cuir Noir",
      ligne: "SA/FSB/DAV",
      equipe: "Équipe A",
      detecte_par: "Nom falsifié",
      heure_detection: "10:30",
      code_defaut: "DC1",
      type_defaut: "Valeur ignorée",
      categorie: "Valeur ignorée",
      quantite_initiale: 5,
      annotations_json: [],
      commentaires: ""
  };
  const unrelatedVersion = await request("/api/reclamations", {
    cookie: coutureLogin.cookie, method: "POST",
    body: { ...claimBody, projet: "Panda", version: "Tissu Sport" }
  });
  assert.equal(unrelatedVersion.status, 400);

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
  assert.equal(savedDefect.type_coiffe, "");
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
  const adminNewClaims = await request("/api/claim-notifications/next", { cookie: admin.cookie }).then(response => response.json());
  assert.deepEqual(adminNewClaims.notifications.filter(item => item.kind === "new_claim").map(item => item.claim_id), [claimId, otherId]);
  const coupeNewClaims = await request("/api/claim-notifications/next", { cookie: coupeLogin.cookie }).then(response => response.json());
  assert.ok(!coupeNewClaims.notifications.some(item => item.kind === "new_claim"));
  assert.deepEqual((await view(coupeLogin.cookie)).recs.map(row => row.id), [claimId, otherId]);
  const take = await request(`/api/reclamations/${claimId}/accept`, {
    cookie: admin.cookie,
    method: "POST"
  });
  assert.equal(take.status, 204);
  const afterTakeNotices = await request("/api/claim-notifications/next", { cookie: admin.cookie }).then(response => response.json());
  assert.ok(afterTakeNotices.notifications.some(item => item.kind === "new_claim" && item.claim_id === claimId));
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
  const nextAssignment = () => request("/api/claim-notifications/next", { cookie: coupeLogin.cookie })
    .then(response => response.json());
  const assignment = (await nextAssignment()).notification;
  assert.equal(assignment.kind, "claim_assigned");
  assert.equal(assignment.claim_id, otherId);
  const firstReceipt = (await view(coupeLogin.cookie)).recs.find(row => row.id === otherId).received_at;
  assert.ok(Number.isFinite(Date.parse(firstReceipt)));
  const adminId = users.find(user => user.matricule === "AD001").id;
  const reassign = (id, assigneeId, previousAssigneeId) => request(`/api/reclamations/${id}/accept`, {
    method: "POST", cookie: admin.cookie, body: { assigneeId, previousAssigneeId }
  });
  assert.equal((await reassign(otherId, adminId, coupeUser.id)).status, 204);
  assert.equal((await nextAssignment()).notification, null);
  assert.equal((await reassign(otherId, coupeUser.id, coupeUser.id)).status, 409);
  assert.equal((await reassign(otherId, coupeUser.id, adminId)).status, 204);
  const reassigned = await nextAssignment();
  assert.equal(reassigned.unread, 1);
  assert.equal(reassigned.notification.kind, "claim_assigned");
  assert.notEqual(reassigned.notification.id, assignment.id);
  const currentReceipt = (await view(coupeLogin.cookie)).recs.find(row => row.id === otherId).received_at;
  assert.ok(Date.parse(currentReceipt) >= Date.parse(firstReceipt));
  assert.equal((await request(`/api/claim-notifications/${reassigned.notification.id}/ack`, {
    method: "POST", cookie: coupeLogin.cookie
  })).status, 204);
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

  const submit = (cookie = admin.cookie) => request(`/api/reclamations/${claimId}/submit-treatment`, { method: "POST", cookie });
  assert.equal((await submit()).status, 409);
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
    assert.equal((await request(assignedUrl, { cookie: admin.cookie, method: "PATCH", body: temporaryAction })).status, 409);
    assert.equal((await request(assignedUrl, { cookie: admin.cookie, method: "DELETE" })).status, 409);
  }
  for (const id of Object.values(actionIds)) {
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
  const evaluateAction = (id, effective, cookie = coutureLogin.cookie) =>
    request(`/api/actions/${id}/evaluate`, { method: "POST", cookie, body: { effective } });
  const nextNotice = async cookie => (await request("/api/claim-notifications/next", { cookie }).then(result => result.json())).notification;
  const ack = (notice, cookie) => request(`/api/claim-notifications/${notice.id}/ack`, { method: "POST", cookie });
  assert.equal((await evaluateAction(actionIds.Corrective, true)).status, 409);
  assert.equal((await submit(coupeLogin.cookie)).status, 403);
  assert.equal((await submit()).status, 204);
  assert.equal((await submit()).status, 409);
  const firstNotice = await nextNotice(coutureLogin.cookie);
  assert.equal(firstNotice.kind, "review_requested");
  assert.equal(firstNotice.claim_id, claimId);
  const inbox = await request("/api/claim-notifications/next", { cookie: coutureLogin.cookie }).then(result => result.json());
  assert.equal(inbox.unread, 1);
  assert.deepEqual(inbox.notifications.map(item => item.id), [firstNotice.id]);
  assert.equal((await nextNotice(otherCouture.cookie)), null);
  assert.equal((await ack(firstNotice, otherCouture.cookie)).status, 204);
  assert.equal((await nextNotice(coutureLogin.cookie)).id, firstNotice.id);
  assert.equal((await ack(firstNotice, coutureLogin.cookie)).status, 204);
  assert.equal(await nextNotice(coutureLogin.cookie), null);
  assert.equal((await evaluateAction(actionIds.Corrective, true, otherCouture.cookie)).status, 404);
  assert.equal((await evaluateAction(actionIds.Sécurisation, true)).status, 204);
  assert.equal((await evaluateAction(duplicateId, false)).status, 204);
  const reopened = await view(admin.cookie);
  assert.equal(reopened.recs.find(claim => claim.id === claimId).treatment_submitted_at, null);
  assert.equal(reopened.act.find(action => action.id === duplicateId).statut, "En cours");
  assert.equal(reopened.act.find(action => action.id === actionIds.Sécurisation).efficace, true);
  const readingNotice = await nextNotice(admin.cookie);
  assert.equal(readingNotice.kind, "occurrence_added");
  assert.equal(readingNotice.details.addedCount, 1);
  assert.equal(readingNotice.details.becameCritical, false);
  assert.equal((await ack(readingNotice, admin.cookie)).status, 204);
  const rejected = await nextNotice(admin.cookie);
  assert.equal(rejected.kind, "action_rejected");
  assert.equal((await ack(rejected, admin.cookie)).status, 204);
  assert.equal((await submit()).status, 409);
  assert.equal((await request(assignedUrl + "/status", {
    cookie: coupeLogin.cookie, method: "PATCH", body: { statut: "Implémentée" }
  })).status, 200);
  assert.equal((await submit()).status, 204);
  assert.equal((await nextNotice(coutureLogin.cookie)).kind, "review_requested");
  assert.equal((await evaluateAction(actionIds.Sécurisation, true)).status, 409);
  for (const id of [actionIds.Palliative, actionIds.Corrective, duplicateId]) {
    assert.equal((await evaluateAction(id, true)).status, 204);
  }
  assert.equal((await nextNotice(admin.cookie)).kind, "claim_closed");

  const finalState = await view(admin.cookie);
  assert.equal(finalState.recs.find((claim) => claim.id == claimId).statut, "Clôturée");
  assert.equal((await reassign(claimId, coupeUser.id, adminId)).status, 409);
  assert.equal((await request(`/api/reclamations/${claimId}/photos`, {
    method: "POST", cookie: coutureLogin.cookie, body: { photos: [firstPhoto] }
  })).status, 409);
  assert.equal((await request(`/api/actions/${actionIds.Corrective}/audit`, {
    method: "PUT", cookie: coutureLogin.cookie, body: { conf: "NOK", obs: "Modification interdite" }
  })).status, 409);
  assert.equal((await view(coutureLogin.cookie)).aud.find(audit => audit.aid === actionIds.Corrective).conf, "Conforme");
  assert.equal((await request(`/api/reclamations/${claimId}/occurrences`, {
    method: "POST", cookie: admin.cookie, body: { source: "Contrôle Coupe", quantite: 1, date_heure: new Date().toISOString() }
  })).status, 409);
  assert.equal(finalState.act.find((action) => action.id == actionIds.Corrective).efficace, true);
  assert.equal((await request(assignedUrl, { cookie: admin.cookie, method: "DELETE" })).status, 409);
  assert.equal((await request("/api/activity", { cookie: coupeLogin.cookie })).status, 403);
  assert.equal((await request("/api/activity", { cookie: coutureLogin.cookie })).status, 403);
  assert.equal((await request("/api/activity?from=invalide", { cookie: admin.cookie })).status, 400);
  const coupeExport = body => request("/api/activity/pdf-export", { cookie: coupeLogin.cookie, method: "POST", body });
  assert.equal((await coupeExport({ claimId: otherId })).status, 204);
  assert.equal((await coupeExport({ claimId })).status, 404);
  assert.equal((await coupeExport({ project: claimBody.projet })).status, 403);
  assert.equal((await coupeExport({})).status, 403);
  const ownedClaim = (await view(coupeLogin.cookie)).recs.find(row => row.id === otherId);
  assert.equal(ownedClaim.emitter_name, "QC002");
  assert.equal(ownedClaim.emitter_matricule, "QC002");
  assert.equal((await request("/api/activity/pdf-export", {
    cookie: admin.cookie, method: "POST", body: { claimId }
  })).status, 204);
  await pool.query(
    "INSERT INTO activity_log (actor_name, actor_matricule, event_type) VALUES ('Historique technique', 'LEGACY', 'session.login')"
  );
  const journal = await request("/api/activity", { cookie: admin.cookie }).then(result => result.json());
  assert.ok(!journal.entries.some(entry => entry.event_type === "session.login"));
  assert.equal(Object.hasOwn(journal.types, "session.login"), false);
  assert.equal((await request("/api/activity?type=session.login", { cookie: admin.cookie })).status, 400);
  assert.equal(Object.hasOwn(journal.types, "export.pdf"), false);
  assert.ok(!journal.entries.some(entry => entry.event_type === "export.pdf"));
  assert.equal((await request("/api/activity?type=export.pdf", { cookie: admin.cookie })).status, 400);
  const creation = journal.entries.find(entry => entry.event_type === "claim.create" && entry.claim_id === claimId);
  assert.equal(creation.actor_matricule, "QC001");
  assert.equal(creation.actor_name, "QC001");
  for (const event of ["claim.occurrence", "action.create", "action.edit", "action.delete", "action.status", "audit.update", "claim.close"]) {
    assert.ok(journal.entries.some(entry => entry.event_type === event), event);
  }
  assert.ok(!journal.entries.some(entry => entry.subject === duplicateId && ["action.edit", "action.delete"].includes(entry.event_type)));
  const filtered = await request("/api/activity?actor=QP001&type=action.status", { cookie: admin.cookie }).then(result => result.json());
  assert.equal(filtered.entries.length, 3);
  assert.ok(filtered.entries.every(entry => entry.actor_matricule === "QP001" && entry.event_type === "action.status"));
  const context = Object.fromEntries(["projet","version","ligne","equipe","code_defaut"].map(key => [key, claimBody[key]]));
  const occurrencePath = "/api/reclamations/occurrence-count?" + new URLSearchParams(context);
  const previewCount = async () => (await request(occurrencePath, { cookie: coutureLogin.cookie }).then(result => result.json())).count;
  assert.equal(await previewCount(), 2);
  const firstState = await view(coutureLogin.cookie);
  const firstMatch = firstState.recs.find(row => row.id === claimId);
  const firstReadings = firstState.occ.filter(row => row.rid === claimId);
  const secondMatch = (await view(otherCouture.cookie)).recs.find(row => row.id === otherId);
  assert.equal(firstMatch.occurrence_total, firstReadings.length);
  assert.deepEqual(firstReadings.map(row => row.number).sort((a, b) => a - b),
    firstReadings.map((_, index) => index + 1));
  assert.equal(secondMatch.occurrence_total, 1);
  for (const difference of [
    { projet: "Panda" }, { version: "Tissu Sport" },
    { ligne: "CA/FSC/CAV" }, { equipe: "Équipe B" }, { code_defaut: "DM1" }
  ]) {
    const variant = await request("/api/reclamations", {
      cookie: coutureLogin.cookie, method: "POST", body: { ...claimBody, ...difference }
    });
    assert.equal(variant.status, 201);
  }
  assert.equal(await previewCount(), 2);
  const repeatedClaim = { ...claimBody, projet: "Panda", equipe: "Équipe B", criticite: "faible" };
  async function createRepeat() {
    const response = await request("/api/reclamations", { cookie: coutureLogin.cookie, method: "POST", body: repeatedClaim });
    assert.equal(response.status, 201);
    return (await response.json()).id;
  }
  const previousDay = await createRepeat();
  await pool.query(`UPDATE reclamations SET date_emission =
    ((date_emission AT TIME ZONE 'Africa/Tunis')::date::timestamp AT TIME ZONE 'Africa/Tunis') - INTERVAL '1 second'
    WHERE id = $1`, [previousDay]);
  const first = await createRepeat();
  await pool.query("UPDATE reclamations SET statut = 'Clôturée' WHERE id = $1", [first]);
  const second = await createRepeat();
  const third = await createRepeat();
  const nextAlert = async () => (await request("/api/critical-claim-alerts/next", { cookie: admin.cookie }).then(result => result.json())).alert;
  assert.equal(await nextAlert(), null);
  const [fourth, fifth] = await Promise.all([createRepeat(), createRepeat()]);
  const scoped = (await view(admin.cookie)).recs;
  assert.equal(scoped.find(claim => claim.id === first).criticite, "faible");
  for (const id of [second, third, fourth, fifth]) {
    assert.equal(scoped.find(claim => claim.id === id).criticite, "critique");
  }
  assert.equal(scoped.find(claim => claim.id === previousDay).criticite, "faible");
  assert.equal((await request("/api/critical-claim-alerts/next", { cookie: coutureLogin.cookie })).status, 403);
  const alert = await nextAlert();
  assert.equal(alert.occurrence_count, 5);
  const criticalInbox = await request("/api/critical-claim-alerts/next", { cookie: admin.cookie }).then(result => result.json());
  assert.equal(criticalInbox.unread, 1);
  assert.deepEqual(criticalInbox.alerts.map(item => item.id), [alert.id]);
  assert.ok([fourth, fifth].includes(alert.claim_id));
  assert.equal((await nextAlert()).id, alert.id);
  assert.equal((await request("/api/critical-claim-alerts/" + alert.id + "/ack", { cookie: admin.cookie, method: "POST" })).status, 204);
  await createRepeat();
  assert.equal(await nextAlert(), null);

  await pool.query("UPDATE users_roles SET role = 'emetteur' WHERE id = $1", [coutureUser.id]);
  try {
    const reportOccurrence = (id, source = "Couture") => request(`/api/reclamations/${id}/occurrences`, {
      cookie: otherCouture.cookie, method: "POST", body: { source, quantite: 3, date_heure: new Date().toISOString() }
    });
    assert.equal((await reportOccurrence(otherId)).status, 201);
    assert.notEqual((await view(admin.cookie)).recs.find(row => row.id === otherId).criticite, "critique");
    const additions = await Promise.all([reportOccurrence(otherId), reportOccurrence(otherId)]);
    assert.deepEqual(additions.map(item => item.status), [201, 201]);
    assert.equal((await view(admin.cookie)).recs.find(row => row.id === otherId).criticite, "critique");
    assert.equal((await reportOccurrence(otherId)).status, 201);
    for (const recipient of [admin.cookie, coupeLogin.cookie]) {
      const inbox = await request("/api/claim-notifications/next", { cookie: recipient }).then(response => response.json());
      const receipts = inbox.notifications.filter(entry => entry.kind === "occurrence_added" && entry.claim_id === otherId);
      assert.deepEqual(receipts.map(entry => entry.details.addedCount), [1, 2, 3, 4]);
      assert.deepEqual(receipts.map(entry => entry.details.critical), [false, true, true, true]);
      assert.deepEqual(receipts.map(entry => entry.details.becameCritical), [false, true, false, false]);
    }
    const firstOnAlreadyCritical = await request(`/api/reclamations/${second}/occurrences`, {
      cookie: coutureLogin.cookie, method: "POST", body: { source: "Couture", quantite: 1, date_heure: new Date().toISOString() }
    });
    assert.equal(firstOnAlreadyCritical.status, 201);
    const adminInbox = await request("/api/claim-notifications/next", { cookie: admin.cookie }).then(response => response.json());
    const criticalReading = adminInbox.notifications.find(entry => entry.kind === "occurrence_added" && entry.claim_id === second);
    assert.deepEqual([criticalReading.details.addedCount, criticalReading.details.critical, criticalReading.details.becameCritical], [1, true, false]);
    assert.equal((await reportOccurrence(claimId)).status, 404);
    assert.equal((await reportOccurrence(otherId, "Contrôle Coupe")).status, 403);
  } finally {
    await pool.query("UPDATE users_roles SET role = 'qualite_couture' WHERE id = $1", [coutureUser.id]);
  }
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
  assert.equal((await request("/api/activity", { cookie: rootRenewedCookie })).status, 200);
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
  const catalogueDefect = { code: "TEST-Q", group: "Matière", label: "Défaut test", reaction: "Isoler" };
  const emitter = await login("QC001", process.env.INITIAL_COUTURE_PASSWORD);
  const createDefect = roleCookie => request("/api/defects", { method: "POST", cookie: roleCookie, body: catalogueDefect });
  assert.equal((await createDefect(emitter.cookie)).status, 403);
  assert.equal((await createDefect(operator.cookie)).status, 201);
  assert.equal((await createDefect(cookie)).status, 409);
  assert.equal((await request("/api/defects", {
    method: "POST", cookie, body: { ...catalogueDefect, code: " test-q ", group: "Coupe" }
  })).status, 409);
  assert.equal((await request("/api/defects", {
    method: "POST", cookie, body: { ...catalogueDefect, code: "TEST-INVALID", group: "Autre" }
  })).status, 400);
  assert.equal((await request("/api/versions", {
    method: "POST", cookie, body: { project: "P6", name: "Version super admin" }
  })).status, 201);
  await pool.query(
    "INSERT INTO project_versions (project, name) VALUES ('P6', 'Cuir Noir') ON CONFLICT DO NOTHING"
  );
  const claimInput = {
    projet: "P6", version: "Cuir Noir",
    ligne: "SA/FSB/DAV", equipe: "Équipe A", heure_detection: "10:30",
    code_defaut: catalogueDefect.code, quantite_initiale: 5, criticite: "critique"
  };
  const emit = body => request("/api/reclamations", { method: "POST", cookie: emitter.cookie, body });
  assert.equal((await emit({ ...claimInput, criticite: "inconnue" })).status, 400);
  const newClaim = await emit(claimInput);
  assert.equal(newClaim.status, 201);
  const { id: newClaimId } = await newClaim.json();
  const defectPath = "/api/defects/" + catalogueDefect.code;
  assert.equal((await request(defectPath, {
    method: "PATCH", cookie, body: { ...catalogueDefect, group: "Coupe", label: "Défaut modifié" }
  })).status, 204);
  const catalog = await request("/api/defects", { cookie: emitter.cookie }).then(result => result.json());
  assert.equal(catalog.defects.find(defect => defect.code === catalogueDefect.code).label, "Défaut modifié");
  assert.equal(catalog.defects.find(defect => defect.code === catalogueDefect.code).group, "Coupe");
  assert.equal((await request(defectPath, { method: "DELETE", cookie: operator.cookie })).status, 204);
  assert.equal((await createDefect(cookie)).status, 409);
  await initialize();
  assert.equal((await emit(claimInput)).status, 400);
  const history = await request("/api/state", { cookie: emitter.cookie }).then(result => result.json());
  const historicalClaim = history.recs.find(row => row.id === newClaimId);
  assert.equal(historicalClaim.criticite, "critique");
  assert.equal(historicalClaim.categorie, "Défaut test");
  assert.equal(historicalClaim.defect_reaction, "Isoler");
  assert.equal(history.defectCatalog.defects.some(defect => defect.code === catalogueDefect.code), false);
  assert.equal((await request("/api/users", { method: "POST", cookie: operator.cookie, body: { ...employee, role: "administrateur" } })).status, 400);
  assert.equal((await request("/api/users", { method: "POST", cookie, body: { ...employee, role: "emetteur" } })).status, 403);
  const created = await request("/api/users", { method: "POST", cookie: operator.cookie, body: employee });
  assert.equal(created.status, 201);
  const { user } = await created.json();
  assert.equal(user.role, "qualite_couture");
  assert.equal((await request(`/api/users/${user.id}/role`, { method: "PATCH", cookie: operator.cookie, body: { role: "qualite_coupe" } })).status, 200);
  assert.equal((await request(`/api/users/${user.id}/status`, { method: "PATCH", cookie: operator.cookie, body: { active: false } })).status, 403);
  assert.equal((await request(`/api/users/${user.id}/reset-password`, { method: "POST", cookie: operator.cookie })).status, 403);
  assert.equal(user.nom_complet, "Compte test RH");
  assert.equal(user.departement, "Qualité");
  assert.equal(rhLogins, 2);
  for (const [actorCookie, matricule] of [[operator.cookie, "E-ADMIN-01"], [cookie, "E-ADMIN-02"]]) {
    assert.equal((await request("/api/users/rh/" + matricule, { cookie: actorCookie })).status, 200);
    const createdAdmin = await request("/api/users", {
      method: "POST", cookie: actorCookie,
      body: { matricule, role: "administrateur", temporaryPassword: "TemporaryAdminPass123" }
    });
    assert.equal(createdAdmin.status, 201);
    assert.equal((await createdAdmin.json()).user.role, "administrateur");
  }
  assert.equal((await request("/api/users", {
    method: "POST", cookie: operator.cookie, body: { ...employee, role: "super_admin" }
  })).status, 403);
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
    method: "POST", cookie: provisional.cookie, body: { currentPassword: employee.matricule, password: "" }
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
  const excluded = await pool.query(
    "SELECT event_type FROM activity_log WHERE actor_matricule <> 'LEGACY' AND split_part(event_type, '.', 1) IN ('session','user','defect')"
  );
  assert.deepEqual(excluded.rows, []);
});

test("only administrators can close new and assigned claims for a nonconforming defect", async () => {
  const emitter = await login("QC001", process.env.INITIAL_COUTURE_PASSWORD);
  const pilot = await login("QP001", process.env.INITIAL_COUPE_PASSWORD);
  const admin = await login("AD001", "AdminFixturePassword");
  for (const status of ["Nouvelle", "Prise en charge"]) {
    const { rows: [{ id }] } = await pool.query(
      `INSERT INTO reclamations (projet, type_coiffe, version, ligne, equipe, detecte_par, heure_detection,
          type_defaut, categorie, quantite_initiale, statut, created_by, pris_en_charge_par, treatment_submitted_at)
       SELECT 'P6', 'SA/FSB/DAV', 'Test', 'SA/FSB/DAV', 'Équipe A', emitter.nom_complet, '10:30',
          'Coupe', 'Test', 1, $1, emitter.id, CASE WHEN $1 = 'Prise en charge' THEN pilot.id END,
          CASE WHEN $1 = 'Prise en charge' THEN NOW() END
       FROM users_roles emitter CROSS JOIN users_roles pilot
       WHERE emitter.matricule = 'QC001' AND pilot.matricule = 'QP001'
       RETURNING id`, [status]
    );
    await pool.query(
      `INSERT INTO claim_notifications (recipient_id, claim_id, kind)
       SELECT created_by, id, 'review_requested' FROM reclamations WHERE id = $1`, [id]
    );
    if (status === "Nouvelle") {
      const { rows: [{ recipient_id: assigneeId }] } = await pool.query(
        `INSERT INTO claim_assignment_offers (claim_id, assigned_by, recipient_id, status, rejection_reason)
         SELECT $1, admin.id, pilot.id, 'rejected', 'Trop de charge de travail'
         FROM users_roles admin CROSS JOIN users_roles pilot
         WHERE admin.matricule = 'AD001' AND pilot.matricule = 'QP001'
         RETURNING recipient_id`, [id]
      );
      const claimState = async () => {
        const state = await (await request("/api/state", { cookie: admin.cookie })).json();
        return state.recs.find(claim => claim.id === id);
      };
      assert.equal((await claimState()).assignment_rejection_reason, "Trop de charge de travail");
      const reassignment = await request(`/api/reclamations/${id}/accept`, {
        cookie: admin.cookie, method: "POST", body: { assigneeId }
      });
      assert.equal(reassignment.status, 204);
      const pending = await claimState();
      assert.equal(pending.pending_assignee_id, assigneeId);
      assert.equal(pending.assignment_rejection_reason, null);
    }
    const close = cookie => request(`/api/reclamations/${id}/close-nonconforming-defect`, { cookie, method: "POST" });
    assert.equal((await close(pilot.cookie)).status, 403);
    assert.equal((await close(emitter.cookie)).status, 403);
    const attempts = await Promise.all([close(admin.cookie), close(admin.cookie)]);
    assert.deepEqual(attempts.map(response => response.status).sort(), [204, 409]);

    const state = await (await request("/api/state", { cookie: emitter.cookie })).json();
    const claim = state.recs.find(claim => claim.id === id);
    assert.equal(claim.statut, "Clôturée");
    assert.equal(claim.assigned, status === "Prise en charge");
    assert.equal(claim.pending_assignee_id, null);
    assert.equal(claim.closure_reason, "nonconforming_defect");
    assert.equal(claim.treatment_submitted_at, null);
    const notices = await (await request("/api/claim-notifications/next", { cookie: emitter.cookie })).json();
    assert.deepEqual(notices.notifications.filter(notice => notice.claim_id === id).map(notice => notice.kind),
      ["claim_closed_nonconforming_defect"]);
  }
});
