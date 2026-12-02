import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto"
import { readFileSync } from "node:fs"
import { createServer } from "node:http"

const port = Number(process.env.PORT ?? 3001)
const apiBaseUrl = new URL(
  process.env.DOLIBARR_API_URL ?? "http://web/api/index.php"
)
const authUrl =
  process.env.DOLIBARR_AUTH_URL ??
  "http://web/custom/dolibarr_app/auth.php"
const allowedOrigins = new Set(
  (process.env.DOLIBARR_APP_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean)
)
const internalSecret = readFileSync(
  process.env.INTERNAL_SECRET_FILE ??
    "/run/dolibarr_app_secret/internal-secret",
  "utf8"
).trim()
if (internalSecret.length < 32) {
  throw new Error("The internal Dolibarr application secret is missing or invalid.")
}

const sessionCookie = "dolibarr_app_session"
const sessionLifetime = 8 * 60 * 60 * 1000
const sessionSecret = createHmac("sha256", internalSecret)
  .update("dolibarr-app-session")
  .digest("hex")
const sessions = new Map()
const cleanupTimer = setInterval(() => {
  const now = Date.now()
  for (const [sessionId, userSession] of sessions) {
    if (userSession.expiresAt <= now) sessions.delete(sessionId)
  }
}, 5 * 60 * 1000)
cleanupTimer.unref()

function sendJson(response, status, payload, headers = {}) {
  response.writeHead(status, {
    "Cache-Control": "no-store",
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    ...headers,
  })
  response.end(JSON.stringify(payload))
}

function getRequestOrigin(request) {
  const forwardedProtocol = request.headers["x-forwarded-proto"]
  const protocol =
    (typeof forwardedProtocol === "string" &&
      forwardedProtocol.split(",")[0].trim()) ||
    (request.socket.encrypted ? "https" : "http")
  return `${protocol}://${request.headers.host ?? "localhost"}`
}

function isAllowedOrigin(request, origin) {
  if (allowedOrigins.has(origin)) return true
  try {
    return new URL(origin).origin === getRequestOrigin(request)
  } catch {
    return false
  }
}

function getSessionId(request) {
  const cookieHeader = request.headers.cookie
  if (typeof cookieHeader !== "string") return null
  const cookie = cookieHeader
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${sessionCookie}=`))
  const sessionId = cookie?.slice(sessionCookie.length + 1)
  return sessionId && /^[A-Za-z0-9_-]+$/.test(sessionId) ? sessionId : null
}

function getSession(request) {
  const sessionId = getSessionId(request)
  if (!sessionId) return null
  const userSession = sessions.get(sessionId)
  if (!userSession) return null
  if (userSession.expiresAt <= Date.now()) {
    sessions.delete(sessionId)
    return null
  }
  return { id: sessionId, ...userSession }
}

function isValidCsrfToken(expected, actual) {
  if (typeof expected !== "string" || typeof actual !== "string") return false
  const expectedBuffer = Buffer.from(expected)
  const actualBuffer = Buffer.from(actual)
  return (
    expectedBuffer.length === actualBuffer.length &&
    timingSafeEqual(expectedBuffer, actualBuffer)
  )
}

async function readJsonBody(request, limit = 1024 * 1024) {
  const chunks = []
  let length = 0
  for await (const chunk of request) {
    length += chunk.length
    if (length > limit) {
      const error = new Error("Request body exceeds the allowed size.")
      error.status = 413
      throw error
    }
    chunks.push(chunk)
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"))
  } catch {
    const error = new Error("Invalid JSON request body.")
    error.status = 400
    throw error
  }
}

function getDolibarrApiUrl(path) {
  if (
    !path.startsWith("/") ||
    path.startsWith("//") ||
    /[\\\u0000-\u001f]/.test(path)
  ) {
    return null
  }

  const pathOnly = path.split("?", 1)[0]
  if (/%2e/i.test(pathOnly) || /(^|\/)\.{1,2}(\/|$)/.test(pathOnly)) {
    return null
  }

  const parsedPath = new URL(path, "http://dolibarr.internal")
  const allowedPath =
    /^\/(?:users(?:\/groups)?|products|warehouses|stock|stockmovements|inventory|inventories)(?:\/[A-Za-z0-9._~-]+)*$/
  if (
    parsedPath.origin !== "http://dolibarr.internal" ||
    !allowedPath.test(parsedPath.pathname)
  ) {
    return null
  }

  const target = new URL(apiBaseUrl)
  target.pathname = `${target.pathname.replace(/\/$/, "")}${parsedPath.pathname}`
  target.search = parsedPath.search
  return target
}

function getSecureCookieAttribute(request) {
  return getRequestOrigin(request).startsWith("https://") ? "; Secure" : ""
}

async function handleRequest(request, response) {
  const requestUrl = new URL(
    request.url ?? "/",
    `http://${request.headers.host ?? "localhost"}`
  )
  if (requestUrl.pathname !== "/app-api") {
    sendJson(response, 404, { message: "Route backend inconnue." })
    return
  }

  const origin = request.headers.origin
  if (
    (request.method !== "GET" && request.method !== "HEAD") ||
    origin !== undefined
  ) {
    if (typeof origin !== "string" || !isAllowedOrigin(request, origin)) {
      sendJson(response, 403, { message: "Origine de requête non autorisée." })
      return
    }
  }

  const actions = requestUrl.searchParams.getAll("action")
  const action = actions.length === 1 ? actions[0] : null

  if (action === "login" && request.method === "POST") {
    const body = await readJsonBody(request)
    const { login, password } = body ?? {}
    if (
      typeof login !== "string" ||
      typeof password !== "string" ||
      !login.trim() ||
      !password ||
      login.length > 255 ||
      password.length > 4096
    ) {
      sendJson(response, 400, { message: "Identifiant ou mot de passe invalide." })
      return
    }

    let authResponse
    try {
      authResponse = await fetch(authUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Dolibarr-App-Secret": internalSecret,
        },
        body: JSON.stringify({ login: login.trim(), password }),
        signal: AbortSignal.timeout(15000),
      })
    } catch {
      sendJson(response, 502, {
        message: "Le serveur Dolibarr est momentanément inaccessible.",
      })
      return
    }

    let account
    try {
      account = await authResponse.json()
    } catch {
      sendJson(response, 502, {
        message: "Réponse invalide du serveur d’authentification Dolibarr.",
      })
      return
    }
    if (
      !authResponse.ok ||
      typeof account !== "object" ||
      account === null ||
      Array.isArray(account)
    ) {
      const message =
        typeof account?.message === "string"
          ? account.message
          : "Échec de l’authentification Dolibarr."
      sendJson(
        response,
        authResponse.ok ? 502 : authResponse.status,
        { message }
      )
      return
    }
    if (
      typeof account.login !== "string" ||
      typeof account.apiKey !== "string" ||
      !account.apiKey
    ) {
      sendJson(response, 502, {
        message: "Réponse invalide du serveur d’authentification Dolibarr.",
      })
      return
    }

    const previousSessionId = getSessionId(request)
    if (previousSessionId) sessions.delete(previousSessionId)
    const sessionId = randomBytes(32).toString("base64url")
    const csrfToken = randomUUID()
    sessions.set(sessionId, {
      login: account.login,
      apiKey: account.apiKey,
      csrfToken,
      expiresAt: Date.now() + sessionLifetime,
    })
    const secure = getSecureCookieAttribute(request)
    sendJson(
      response,
      200,
      { login: account.login, csrfToken },
      {
        "Set-Cookie": `${sessionCookie}=${sessionId}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800${secure}`,
      }
    )
    return
  }

  if (action === "session" && request.method === "GET") {
    const userSession = getSession(request)
    if (!userSession) {
      sendJson(response, 401, { message: "Session Dolibarr absente ou expirée." })
      return
    }
    sendJson(response, 200, {
      login: userSession.login,
      csrfToken: userSession.csrfToken,
    })
    return
  }

  if (action === "logout" && request.method === "POST") {
    const userSession = getSession(request)
    if (
      !userSession ||
      !isValidCsrfToken(
        userSession.csrfToken,
        request.headers["x-csrf-token"]
      )
    ) {
      sendJson(response, 403, { message: "Jeton de sécurité invalide." })
      return
    }
    sessions.delete(userSession.id)
    sendJson(
      response,
      200,
      { success: true },
      {
        "Set-Cookie": `${sessionCookie}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${getSecureCookieAttribute(request)}`,
      }
    )
    return
  }

  if (action !== "api") {
    sendJson(response, 404, { message: "Action backend inconnue." })
    return
  }
  if (!["GET", "POST", "PUT", "DELETE"].includes(request.method)) {
    sendJson(response, 405, { message: "Méthode HTTP non autorisée." })
    return
  }

  const userSession = getSession(request)
  if (!userSession) {
    sendJson(response, 401, { message: "Session Dolibarr absente ou expirée." })
    return
  }
  if (
    request.method !== "GET" &&
    !isValidCsrfToken(
      userSession.csrfToken,
      request.headers["x-csrf-token"]
    )
  ) {
    sendJson(response, 403, { message: "Jeton de sécurité invalide." })
    return
  }

  const paths = requestUrl.searchParams.getAll("path")
  if (paths.length !== 1) {
    sendJson(response, 400, { message: "Chemin API invalide." })
    return
  }
  const target = getDolibarrApiUrl(paths[0])
  if (!target) {
    sendJson(response, 400, { message: "Chemin API non autorisé." })
    return
  }

  const headers = {
    Accept: request.headers.accept ?? "application/json",
    DOLAPIKEY: userSession.apiKey,
  }
  const options = {
    method: request.method,
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(30000),
  }
  if (["POST", "PUT"].includes(request.method)) {
    const body = await readJsonBody(request)
    headers["Content-Type"] = "application/json"
    options.body = JSON.stringify(body)
  }

  let apiResponse
  try {
    apiResponse = await fetch(target, options)
  } catch {
    sendJson(response, 502, { message: "Impossible de joindre l’API Dolibarr." })
    return
  }

  response.writeHead(apiResponse.status, {
    "Cache-Control": "no-store",
    "Content-Type":
      apiResponse.headers.get("content-type") ?? "application/json",
    "X-Content-Type-Options": "nosniff",
  })
  response.end(Buffer.from(await apiResponse.arrayBuffer()))
}

const server = createServer((request, response) => {
  handleRequest(request, response).catch((error) => {
    const status = Number.isInteger(error.status) ? error.status : 500
    sendJson(
      response,
      status,
      {
        message:
          status === 413
            ? "La requête dépasse la taille maximale autorisée."
            : status === 400
              ? "Corps de requête JSON invalide."
              : "Une erreur interne est survenue.",
      }
    )
  })
})

server.listen(port, "0.0.0.0", () => {
  console.log(`Dolibarr application backend listening on port ${port}.`)
})
