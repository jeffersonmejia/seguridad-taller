import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";

const app = express();
app.use(express.json());
app.use(express.static(path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../frontend")));

const PORT = Number(process.env.PORT ?? 3000);
const RP_NAME = process.env.RP_NAME ?? "Taller WebAuthn";
const RP_ID = process.env.RP_ID ?? "localhost";
const ORIGIN = process.env.ORIGIN ?? `http://localhost:${PORT}`;

const users = new Map();
const challenges = new Map();
const sessions = new Map();
const reauthChallenges = new Map();

const sessionUser = req => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  const username = sessions.get(token);
  return username ? { token, username, user: users.get(username) } : null;
};

app.post("/register/options", async (req, res) => {
  const username = String(req.body.username ?? "")
    .trim()
    .toLowerCase();
  if (!username) return res.status(400).json({ error: "Falta username" });

  let user = users.get(username);
  if (!user) {
    user = { id: crypto.randomUUID(), username, credentials: [] };
    users.set(username, user);
  }

  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: new TextEncoder().encode(user.id),
    userName: username,
    excludeCredentials: user.credentials.map(({ id, transports }) => ({ id, transports })),
    authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
  });
  challenges.set(`register:${username}`, options.challenge);
  res.json(options);
});

app.post("/register/verify", async (req, res) => {
  const username = String(req.body.username ?? "")
    .trim()
    .toLowerCase();
  const user = users.get(username);
  const expectedChallenge = challenges.get(`register:${username}`);
  if (!user || !expectedChallenge) return res.status(400).json({ error: "Registro no iniciado" });

  try {
    const result = await verifyRegistrationResponse({
      response: req.body.credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
    });
    if (!result.verified || !result.registrationInfo) {
      return res.status(400).json({ verified: false });
    }
    const { credential } = result.registrationInfo;
    user.credentials.push({
      id: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
      transports: req.body.credential.response?.transports ?? [],
    });
    challenges.delete(`register:${username}`);
    res.json({ verified: true });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post("/login/options", async (req, res) => {
  const username = String(req.body.username ?? "")
    .trim()
    .toLowerCase();
  const user = users.get(username);
  if (!user?.credentials.length) return res.status(404).json({ error: "Usuario sin credenciales" });

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: user.credentials.map(({ id, transports }) => ({ id, transports })),
    userVerification: "required",
  });
  challenges.set(`login:${username}`, options.challenge);
  res.json(options);
});

app.post("/login/verify", async (req, res) => {
  const username = String(req.body.username ?? "")
    .trim()
    .toLowerCase();
  const user = users.get(username);
  const expectedChallenge = challenges.get(`login:${username}`);
  if (!user || !expectedChallenge)
    return res.status(400).json({ error: "Inicio de sesión no iniciado" });

  try {
    const credential = user.credentials.find(({ id }) => id === req.body.credential.id);
    if (!credential) return res.status(400).json({ error: "Credencial desconocida" });
    const result = await verifyAuthenticationResponse({
      response: req.body.credential,
      expectedChallenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential,
    });
    if (!result.verified) return res.status(401).json({ verified: false });

    credential.counter = result.authenticationInfo.newCounter;
    challenges.delete(`login:${username}`);
    const token = crypto.randomUUID();
    sessions.set(token, username);
    res.json({ verified: true, token });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post("/credentials/revoke/options", async (req, res) => {
  const session = sessionUser(req);
  if (!session?.user?.credentials.length) return res.status(401).json({ error: "Inicia sesión con una credencial registrada" });
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: session.user.credentials.map(({ id, transports }) => ({ id, transports })),
    userVerification: "required",
  });
  reauthChallenges.set(session.token, { challenge: options.challenge, username: session.username });
  res.json(options);
});

app.post("/credentials/revoke/verify", async (req, res) => {
  const session = sessionUser(req);
  const pending = session && reauthChallenges.get(session.token);
  if (!session || !pending || pending.username !== session.username) {
    return res.status(401).json({ error: "Solicita una reautenticación antes de revocar" });
  }
  const credential = session.user.credentials.find(({ id }) => id === req.body.credential?.id);
  if (!credential) return res.status(400).json({ error: "Credencial desconocida" });
  try {
    const result = await verifyAuthenticationResponse({
      response: req.body.credential,
      expectedChallenge: pending.challenge,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential,
    });
    reauthChallenges.delete(session.token);
    if (!result.verified) return res.status(401).json({ error: "La reautenticación FIDO2 no fue válida" });
    session.user.credentials = session.user.credentials.filter(({ id }) => id !== credential.id);
    // Revocar la credencial también cierra las sesiones activas de esa cuenta.
    for (const [token, username] of sessions) if (username === session.username) sessions.delete(token);
    res.json({ verified: true, revoked: true });
  } catch (error) {
    reauthChallenges.delete(session.token);
    res.status(400).json({ error: error.message });
  }
});

app.get("/api/sensitive", (req, res) => {
  const { username } = sessionUser(req) ?? {};
  if (!username) return res.status(401).json({ error: "Autenticación requerida" });
  if (req.get("x-device-status") !== "trusted") {
    return res.status(403).json({ error: "Dispositivo no confiable" });
  }
  if (req.ip === "203.0.113.10") return res.status(403).json({ error: "IP bloqueada" });
  res.json({ message: "Acceso concedido", username, checkedAt: new Date().toISOString() });
});
// Iniciar el servidor
app.listen(PORT, () => console.log(`Backend disponible en ${ORIGIN}`));
