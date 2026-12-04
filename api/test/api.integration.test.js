const test = require("node:test");
const assert = require("node:assert/strict");
const { app, initialize, pool } = require("../src/server");

let server;
let baseUrl;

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
  await initialize();
  server = await new Promise((resolve) => {
    const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  if (server) await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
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
  const managerCreate = await request("/api/reclamations", {
    cookie: managerLogin.cookie,
    method: "POST",
    body: {}
  });
  assert.equal(managerCreate.status, 403);

  const claimResponse = await request("/api/reclamations", {
    cookie: coutureLogin.cookie,
    method: "POST",
    body: {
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
      annotations_json: [],
      commentaires: ""
    }
  });
  assert.equal(claimResponse.status, 201);
  const { id: claimId } = await claimResponse.json();

  const coupeLogin = await login("QP001", process.env.INITIAL_COUPE_PASSWORD);
  assert.equal(coupeLogin.response.status, 200);
  const unauthorizedSource = await request(`/api/reclamations/${claimId}/occurrences`, {
    cookie: coupeLogin.cookie,
    method: "POST",
    body: { source: "Couture", quantite: 1, date_heure: new Date().toISOString() }
  });
  assert.equal(unauthorizedSource.status, 403);

  const take = await request(`/api/reclamations/${claimId}/accept`, {
    cookie: coupeLogin.cookie,
    method: "POST"
  });
  assert.equal(take.status, 204);

  const actionIds = {};
  for (const type of ["Sécurisation", "Palliative", "Corrective"]) {
    const response = await request(`/api/reclamations/${claimId}/actions`, {
      cookie: coupeLogin.cookie,
      method: "POST",
      body: {
        type,
        description: `Action ${type}`,
        responsable: "Pilote qualité",
        date_mise_en_place: new Date(Date.now() - 60_000).toISOString()
      }
    });
    assert.equal(response.status, 201);
    actionIds[type] = (await response.json()).id;
  }

  const jumpAhead = await request(`/api/actions/${actionIds["Sécurisation"]}/status`, {
    cookie: coupeLogin.cookie,
    method: "PATCH",
    body: { statut: "Implémentée" }
  });
  assert.equal(jumpAhead.status, 409);

  for (const id of Object.values(actionIds)) {
    for (const statut of ["En cours", "Implémentée"]) {
      const response = await request(`/api/actions/${id}/status`, {
        cookie: coupeLogin.cookie,
        method: "PATCH",
        body: { statut }
      });
      assert.equal(response.status, 200);
    }
  }

  const positiveOccurrence = await request(`/api/reclamations/${claimId}/occurrences`, {
    cookie: coutureLogin.cookie,
    method: "POST",
    body: { source: "Couture", quantite: 1, date_heure: new Date().toISOString() }
  });
  assert.equal(positiveOccurrence.status, 201);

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

  const finalState = await request("/api/state", { cookie: managerLogin.cookie }).then((response) => response.json());
  assert.equal(finalState.recs.find((claim) => claim.id == claimId).statut, "Clôturée");
  assert.equal(finalState.act.find((action) => action.id == actionIds.Corrective).efficace, true);
});
