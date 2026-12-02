import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';

const app = express();
app.use(express.json());
app.use(express.static(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../frontend')));

const PORT = Number(process.env.PORT ?? 3000);
const RP_NAME = process.env.RP_NAME ?? 'Taller WebAuthn';
const RP_ID = process.env.RP_ID ?? 'localhost';
const ORIGIN = process.env.ORIGIN ?? `http://localhost:${PORT}`;
const BLOCKED_IP = process.env.BLOCKED_IP ?? '203.0.113.10';
const ACCESS_END_HOUR = Number(process.env.ACCESS_END_HOUR ?? 23);
const accessClock = new Intl.DateTimeFormat('es-EC', {
  timeZone: 'America/Guayaquil',
  hour: '2-digit',
  hourCycle: 'h23',
});

const users = new Map();
const challenges = new Map();
const sessions = new Map();
const reauthChallenges = new Map();
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const sessionUser = req => {
  const token = req.get('authorization')?.match(/^Bearer\s+(\S+)$/i)?.[1];
  const username = sessions.get(token);
  return username ? { token, username, user: users.get(username) } : null;
};

app.post('/register/options', async (req, res) => {
  const username = String(req.body.username ?? '').trim().toLowerCase();
  if (!username) return res.status(400).json({ error: 'Falta username' });

  let user = users.get(username);
  if (user?.credentials.length) {
    return res.status(409).json({ error: 'Este usuario ya tiene una credencial registrada' });
  }
  if (!user) {
    user = { id: crypto.randomUUID(), username, credentials: [] };
    users.set(username, user);
  }

  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: new TextEncoder().encode(user.id),
    userName: username,
    attestationType: 'none',
    excludeCredentials: user.credentials.map(({ id, transports }) => ({ id, transports })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  challenges.set(`register:${username}`, { value: options.challenge, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  res.json(options);
});

app.post('/register/verify', async (req, res) => {
  const username = String(req.body.username ?? '').trim().toLowerCase();
  const user = users.get(username);
  const key = `register:${username}`;
  const challenge = challenges.get(key);
  challenges.delete(key);
  if (user?.credentials.length) {
    return res.status(409).json({ error: 'Este usuario ya tiene una credencial registrada' });
  }
  if (!user || !challenge || Date.now() >= challenge.expiresAt) {
    return res.status(400).json({ error: 'Registro no iniciado o desafío vencido' });
  }

  try {
    const result = await verifyRegistrationResponse({
      response: req.body.credential,
      expectedChallenge: challenge.value,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,
    });
    if (!result.verified || !result.registrationInfo) return res.status(400).json({ verified: false });

    const { credential } = result.registrationInfo;
    if (user.credentials.some(({ id }) => id === credential.id)) {
      return res.status(409).json({ error: 'Esta credencial ya fue registrada' });
    }
    user.credentials.push({
      id: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
      transports: req.body.credential.response?.transports ?? [],
    });
    res.json({ verified: true, message: 'Dispositivo registrado correctamente' });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/login/options', async (req, res) => {
  const username = String(req.body.username ?? '').trim().toLowerCase();
  const user = users.get(username);
  if (!user?.credentials.length) return res.status(404).json({ error: 'Usuario sin credenciales' });

  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: user.credentials.map(({ id, transports }) => ({ id, transports })),
    userVerification: 'required',
  });
  challenges.set(`login:${username}`, { value: options.challenge, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  res.json(options);
});

app.post('/login/verify', async (req, res) => {
  const username = String(req.body.username ?? '').trim().toLowerCase();
  const user = users.get(username);
  const key = `login:${username}`;
  const challenge = challenges.get(key);
  challenges.delete(key);
  if (!user || !challenge || Date.now() >= challenge.expiresAt) {
    return res.status(400).json({ error: 'Desafío inexistente o vencido. Inicia sesión de nuevo.' });
  }

  try {
    const credential = user.credentials.find(({ id }) => id === req.body.credential?.id);
    if (!credential) return res.status(400).json({ error: 'Credencial desconocida' });
    const result = await verifyAuthenticationResponse({
      response: req.body.credential,
      expectedChallenge: challenge.value,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential,
      requireUserVerification: true,
    });
    if (!result.verified) return res.status(401).json({ verified: false });

    credential.counter = result.authenticationInfo.newCounter;
    const token = crypto.randomUUID();
    sessions.set(token, username);
    res.json({ verified: true, token });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.post('/credentials/revoke/options', async (req, res) => {
  const session = sessionUser(req);
  if (!session?.user?.credentials.length) return res.status(401).json({ error: 'Inicia sesión con una credencial registrada' });
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: session.user.credentials.map(({ id, transports }) => ({ id, transports })),
    userVerification: 'required',
  });
  reauthChallenges.set(session.token, {
    value: options.challenge,
    username: session.username,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });
  res.json(options);
});

app.post('/credentials/revoke/verify', async (req, res) => {
  const session = sessionUser(req);
  const key = session?.token;
  const pending = key && reauthChallenges.get(key);
  if (!session || !pending || pending.username !== session.username || Date.now() >= pending.expiresAt) {
    if (key) reauthChallenges.delete(key);
    return res.status(401).json({ error: 'Solicita una reautenticación válida antes de revocar' });
  }
  reauthChallenges.delete(key);
  const credential = session.user.credentials.find(({ id }) => id === req.body.credential?.id);
  if (!credential) return res.status(400).json({ error: 'Credencial desconocida' });
  try {
    const result = await verifyAuthenticationResponse({
      response: req.body.credential,
      expectedChallenge: pending.value,
      expectedOrigin: ORIGIN,
      expectedRPID: RP_ID,
      credential,
      requireUserVerification: true,
    });
    if (!result.verified) return res.status(401).json({ error: 'La reautenticación FIDO2 no fue válida' });
    credential.counter = result.authenticationInfo.newCounter;
    session.user.credentials = session.user.credentials.filter(({ id }) => id !== credential.id);
    for (const [token, username] of sessions) {
      if (username === session.username) {
        sessions.delete(token);
        reauthChallenges.delete(token);
      }
    }
    res.json({ verified: true, revoked: true });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  const session = sessionUser(req);
  if (!session) return res.status(401).json({ error: 'Autenticación requerida' });

  const ip = req.ip.replace(/^::ffff:/, '');
  const now = new Date();
  const hour = Number(accessClock.format(now));
  const revokeSession = error => {
    sessions.delete(session.token);
    reauthChallenges.delete(session.token);
    return res.status(403).json({ error: `${error}. Debes autenticarte nuevamente mediante FIDO2.` });
  };
  if (ip === BLOCKED_IP) return revokeSession('IP bloqueada');
  if (hour < 6 || hour >= ACCESS_END_HOUR) {
    return revokeSession('Acceso fuera del horario permitido');
  }
  if (req.get('x-device-status') !== 'trusted') {
    return revokeSession('Dispositivo no confiable');
  }

  res.locals.access = { username: session.username, ip, checkedAt: now.toISOString() };
  next();
});

app.get('/api/sensitive', (req, res) => {
  res.json({ message: 'Acceso concedido', ...res.locals.access });
});

app.listen(PORT, () => console.log(`Backend disponible en ${ORIGIN}`));
