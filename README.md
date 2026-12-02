# Taller de acceso WebAuthn

## Requisitos

- Node.js 20 o posterior
- npm

## Instalación reproducible

Desde la carpeta del proyecto, instala las versiones exactas registradas en `package-lock.json`:

```sh
npm ci
npm start
```

El servidor queda disponible en `http://localhost:3000`. Para probar WebAuthn en otro entorno, configura `PORT`, `RP_ID` y `ORIGIN` según el dominio y origen usados.

## Revocación FIDO2

Después de iniciar sesión, el botón **Revocar dispositivo** pide reautenticación mediante el autenticador FIDO2/WebAuthn antes de revocar la credencial usada. Al completarla, se cierran las sesiones activas de esa cuenta. Los datos de usuarios y credenciales de este taller viven en memoria y se pierden al reiniciar el servidor.
