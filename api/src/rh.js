const { isText } = require("./validation");

const MAX_PAGES = 20;

let sessionToken;
let loginInProgress;
let retryLoginAfter = 0;

class RhLookupError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function fetchRh(url, options) {
  try {
    return await fetch(url, { ...options, redirect: "error" });
  } catch {
    throw new RhLookupError(502, "Sage RH est temporairement indisponible.");
  }
}

async function login(baseUrl, matricule, password) {
  const response = await fetchRh(baseUrl + "/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ matricule, password }),
    signal: AbortSignal.timeout(5000)
  });
  if ([400, 401, 403, 429].includes(response.status)) {
    throw new RhLookupError(503, "Sage RH refuse la connexion du compte technique.");
  }
  const result = response.ok ? await response.json().catch(() => null) : null;
  if (typeof result?.accessToken !== "string" || !result.accessToken) {
    throw new RhLookupError(502, "Sage RH n’a pas fourni de jeton d’accès.");
  }
  sessionToken = result.accessToken;
  return sessionToken;
}

async function getToken(credentials, rejectedToken) {
  if (sessionToken && sessionToken !== rejectedToken) return sessionToken;
  if (sessionToken === rejectedToken) sessionToken = undefined;
  if (Date.now() < retryLoginAfter) {
    throw new RhLookupError(503, "La connexion à Sage RH est momentanément indisponible. Réessayez dans quelques instants.");
  }
  if (!loginInProgress) {
    loginInProgress = login(...credentials)
      .catch((error) => {
        retryLoginAfter = Date.now() + 30_000;
        throw error;
      })
      .finally(() => { loginInProgress = undefined; });
  }
  return loginInProgress;
}

async function lookupEmployee(matricule) {
  const { RH_API_BASE_URL, RH_SERVICE_MATRICULE, RH_SERVICE_PASSWORD } = process.env;
  if (!RH_API_BASE_URL || !RH_SERVICE_MATRICULE || !RH_SERVICE_PASSWORD) {
    throw new RhLookupError(503, "Le compte technique Sage RH doit être configuré avant de pouvoir créer des comptes.");
  }

  const baseUrl = RH_API_BASE_URL.replace(/\/+$/, "");
  const credentials = [baseUrl, RH_SERVICE_MATRICULE, RH_SERVICE_PASSWORD];
  const url = new URL(baseUrl + "/employees/pagination");
  let token = await getToken(credentials);
  let retried = false;
  url.searchParams.set("search", matricule);
  url.searchParams.set("leftCompanyFilter", "ALL");
  url.searchParams.set("size", "50");
  const signal = AbortSignal.timeout(6000);

  for (let page = 0; page < MAX_PAGES; page++) {
    url.searchParams.set("page", String(page));
    const request = () => fetchRh(url, {
      headers: { Authorization: "Bearer " + token, Accept: "application/json" },
      signal
    });
    let response = await request();
    if (!retried && [401, 403].includes(response.status)) {
      retried = true;
      token = await getToken(credentials, token);
      response = await request();
    }
    if ([401, 403].includes(response.status)) {
      if (sessionToken === token) {
        sessionToken = undefined;
        retryLoginAfter = Date.now() + 30_000;
      }
      throw new RhLookupError(503, "Le compte technique Sage RH n’est pas autorisé à consulter les employés.");
    }
    if (!response.ok) throw new RhLookupError(502, "Sage RH est temporairement indisponible.");
    const payload = await response.json().catch(() => null);

    if (!Array.isArray(payload?.content) || typeof payload.last !== "boolean") {
      throw new RhLookupError(502, "Sage RH a renvoyé une réponse inattendue.");
    }

    const employee = payload.content.find((item) => typeof item?.matricule === "string" && item.matricule.trim().toUpperCase() === matricule);
    if (employee) {
      if (employee.hasLeftCompany === true) {
        throw new RhLookupError(409, "Cet employé a quitté l’entreprise selon Sage RH.");
      }
      const profile = {
        matricule,
        nom_complet: employee.fullName || "",
        departement: employee.department?.name || "",
        poste: employee.jobTitle?.title || "",
        email: [employee.email, employee.emailAddress, employee.mail]
          .find((value) => typeof value === "string" && value.trim())?.trim() || null
      };
      if (![profile.nom_complet, profile.departement, profile.poste].every((value) => isText(value, 150))) {
        throw new RhLookupError(422, "La fiche Sage RH doit contenir un nom, un département et un poste valides.");
      }
      if (profile.email && (profile.email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(profile.email))) {
        profile.email = null;
      }
      return profile;
    }
    if (payload.last) throw new RhLookupError(404, "Aucun employé trouvé avec ce matricule dans Sage RH.");
  }

  throw new RhLookupError(502, "La recherche Sage RH a renvoyé trop de résultats pour vérifier ce matricule.");
}

module.exports = { lookupEmployee };
