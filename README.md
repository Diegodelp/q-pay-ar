# Q-Pay AR · Quantum Fortress

[![CI](https://github.com/Diegodelp/q-pay-ar/actions/workflows/ci.yml/badge.svg)](https://github.com/Diegodelp/q-pay-ar/actions/workflows/ci.yml)

**Una bóveda personal de Bitcoin pensada para un mundo con computadoras cuánticas, sin soft fork y sin tocar el consenso.**

> ⚠️ **DEMO — NO USAR CON FONDOS REALES.**
> La cadena, el pool privado, Lightning, USDC y los saldos son **simulados**. El código no fue auditado.
> El script de la bóveda sí se validó contra Bitcoin Core 29.0 en regtest (17/17 casos), pero eso no lo vuelve apto para custodiar dinero.

---

## Índice

1. [El problema](#el-problema)
2. [La idea](#la-idea)
3. [Qué incluye](#qué-incluye)
4. [Probarla en 2 minutos](#probarla-en-2-minutos)
5. [Cómo está armada](#cómo-está-armada)
6. [Verificar que todo es lo que dice](#verificar-que-todo-es-lo-que-dice)
7. [Apps de Windows y Android](#apps-de-windows-y-android)
8. [Publicar tu Guardián gratis (Cloudflare Tunnel)](#publicar-tu-guardián-gratis-cloudflare-tunnel)
9. [Límites honestos](#límites-honestos)
10. [Estructura del código](#estructura-del-código)
11. [Contribuir y reportar fallas](#contribuir-y-reportar-fallas)
12. [Donaciones](#donaciones)

---

## El problema

Una computadora cuántica suficientemente grande corriendo el algoritmo de Shor obtiene la **llave privada** a partir de la **llave pública** en secp256k1 (la curva de Bitcoin). Hoy:

- Las direcciones Taproot (`bc1p…`) muestran la llave pública **siempre**.
- Cualquier dirección reutilizada muestra la llave pública desde el primer gasto.
- Toda transacción muestra sus llaves públicas **mientras espera en el mempool**.

Cambiar Bitcoin para usar firmas post-cuánticas requiere un soft fork que todavía no existe. Este proyecto explora **qué se puede hacer hoy, con Script estándar, para custodia personal**.

## La idea

> **Shor rompe llaves, no hashes.**

Cada UTXO de la bóveda exige, además de las firmas, **dos preimágenes SHA-256 que nunca estuvieron en la cadena**:

```
OP_IF
    OP_SHA256 <H_guardián> OP_EQUALVERIFY          # rama normal
OP_ELSE
    <26280> OP_CHECKSEQUENCEVERIFY OP_DROP         # rescate (~6 meses)
OP_ENDIF
OP_SHA256 <H_usuario> OP_EQUALVERIFY               # siempre
<N> <pk1> … <pkN> <N> OP_CHECKMULTISIG             # N = 5, 10 o 20 llaves del usuario
```

- **`s_usuario`** se deriva de tu semilla y nunca sale de tu dispositivo.
- **`s_guardián`** lo tiene un servidor (el Guardián) que solo lo libera si la transacción cumple tus reglas.
- Si el Guardián desaparece, a los ~6 meses podés rescatar solo con tu semilla.

Un atacante que obtiene **todas** tus llaves privadas con Shor igual no puede gastar: le faltan dos secretos que solo existen como hashes.

El diseño completo, con cada decisión y cada límite, está en **[QPAY_QUANTUM_FORTRESS.md](QPAY_QUANTUM_FORTRESS.md)**.

## Qué incluye

| Pieza | Qué hace | Detalle |
|---|---|---|
| **Bóveda P2WSH** | Doble candado hash + N-de-N + rescate CSV | Secciones 2–4 |
| **Envío privado** | La transacción va cifrada con ML-KEM-768 a un pool que la mina sin pasar por el mempool público | Sección 4 |
| **Modos de seguridad** | Normal / Alerta / Crisis, cambiados con firmas ML-DSA-65 | Sección 5 |
| **Sismógrafo** | Canarios en llaves de distinto tamaño que avisan cuándo la cuántica empieza a romper llaves reales, y reaccionan solos | Sección 10 |
| **Guardián cifrado** | Sus secretos se guardan con AES-256-GCM y clave maestra externa | Sección 8 |
| **Endurecimiento web** | CSP estricta, SRI, build reproducible, bloqueo automático | Sección 11 |
| **Canal post-cuántico** | App ↔ Guardián autenticado con ML-KEM fijada: no depende de TLS | Sección 12 |
| **Apps de Windows y Android** | Código empaquetado, sandbox, sin capturas de pantalla | Sección 13 |
| **Releases firmados con SLH-DSA** | Firma basada solo en hashes (FIPS 205) | Sección 13 |

Criptografía: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (ML-KEM-768, ML-DSA-65, SLH-DSA), [`@scure/btc-signer`](https://github.com/paulmillr/scure-btc-signer) y [`@noble/hashes`](https://github.com/paulmillr/noble-hashes).

## Probarla en 2 minutos

Requiere **Node.js 22 o superior**.

```bash
git clone https://github.com/Diegodelp/q-pay-ar.git
cd q-pay-ar
npm install
cp .env.example .env
npm run dev
```

Abrí **http://127.0.0.1:3000**, creá una cuenta y vas a tener saldo simulado para probar.

Recorrido sugerido:

1. **Resumen**: el saldo repartido en UTXOs blindados, el modo de seguridad y el kit de rescate.
2. **Enviar y QR**: hacé un pago. El Guardián verifica la transacción antes de liberar su secreto.
3. **Bóveda y rescate**: cada UTXO, sus direcciones y la rama de rescate CSV.
4. **Sismógrafo**: simulá que un canario se rompe y mirá cómo sube el nivel y la app reacciona.
5. **Inspector PQ**: lo que ve el servidor (solo direcciones) frente a lo que queda en tu dispositivo.
6. **Modo Crisis**: cambialo desde Resumen y probá que los pagos se bloquean.

Para probar el rescate CSV sin esperar 6 meses, poné `SIM_SECONDS_PER_BLOCK=0.0002` en `.env` y reiniciá.

## Cómo está armada

```
┌──────────────────────────── tu dispositivo ─────────────────────────────┐
│  App (web / Windows / Android)                                          │
│  • semilla cifrada, llaves, s_usuario                                   │
│  • arma y firma la transacción                                          │
└────────────────────────────────┬────────────────────────────────────────┘
                                 │ canal qpay-pqc-v1 (ML-KEM-768 + AES-GCM)
┌────────────────────────────────▼────────────────────────────────────────┐
│  Guardián (Node + SQLite)                                               │
│  • verifica la tx contra tus reglas y el modo de seguridad              │
│  • libera s_guardián solo si todo cuadra                                │
│  • sismógrafo: vigila canarios, aplica políticas firmadas               │
│  • pool privado (simulado): mina sin mempool público                    │
└─────────────────────────────────────────────────────────────────────────┘
```

El servidor **nunca** recibe tus llaves públicas, tus scripts ni `H_usuario` mientras los UTXOs están sin gastar. Hay un test que busca esos bytes en la base de datos.

## Verificar que todo es lo que dice

```bash
npm run lint    # tipos (TypeScript)
npm test        # 40 tests (≈60 s)
npm run build   # build reproducible: imprime un hash que tiene que dar igual en cualquier máquina
```

El build es reproducible entre sistemas: Windows y Linux dan el mismo hash para el mismo commit. Cada corrida del [CI](https://github.com/Diegodelp/q-pay-ar/actions/workflows/ci.yml) publica su build (artefacto `build-linux`) y lo imprime en el log, para que puedas compararlo con el tuyo.

| Suite | Qué prueba |
|---|---|
| `pqVault.test.ts` | Script, derivación, firmas y el verificador completo de transacciones |
| `server.test.ts` | API completa: registro, pagos, Guardián, modos, anti-consolidación, encabezados de seguridad, que el servidor no guarde datos sensibles |
| `seismograph.test.ts` | Canarios, niveles, políticas firmadas, barrido presignado |
| `guardianAtRest.test.ts` | Cifrado en reposo, migración, clave incorrecta, filas copiadas entre cuentas |
| `pqChannel.test.ts` | Canal post-cuántico: impostor, respuesta alterada, degradación, replay, reconexión |

Los tests de integración levantan el servidor en una carpeta temporal y nunca tocan `./data`.

**Contra Bitcoin Core real (regtest).** Con `bitcoind -regtest` corriendo:

```bash
npx tsx scripts/regtest.mts <rpcPort> <usuario> <contraseña>
```

Arma bóvedas de 5, 10 y 20 llaves, las fondea y gasta por las dos ramas, y prueba el límite exacto del CSV. Resultado esperado: 17/17 (sección 9 del diseño).

**Un deploy web.** Compara lo que sirve un servidor contra tu propio build:

```bash
npm ci && npm run build
npx tsx scripts/verify-deploy.mts https://el-dominio
```

## Apps de Windows y Android

En la web, el servidor entrega el código cada vez: si lo comprometen, puede cambiarlo. Las apps llevan el código adentro y solo hablan con el Guardián por el canal post-cuántico.

**No hay binarios precompilados en los releases**, a propósito: cada app lleva **fijada la llave del Guardián con el que va a hablar**. Una app compilada para mi Guardián no sirve para el tuyo, y eso es justamente lo que la protege. Cada uno compila la suya en unos minutos.

### 1. Identidad de tu Guardián (una vez)

```bash
npx tsx scripts/pq-identity.mts <carpeta-segura-fuera-del-repo>
```

- La llave **secreta** va al servidor como `SERVER_PQ_KEM_SECRET_B64`.
- La **pública** va a un archivo `.env.app` en la raíz del proyecto, junto con la URL:

```
VITE_QPAY_API_BASE=https://tu-guardian.ejemplo
VITE_QPAY_SERVER_KEM_PUBKEY=<la llave pública que imprimió el script>
```

### 2. Windows

```bash
npm run desktop:dist          # → release/Q-Pay AR <versión>.exe (portable)
```

Como el `.exe` no tiene firma de código de Windows (se paga), SmartScreen avisa "editor desconocido". Verificá con la firma SLH-DSA (abajo) y elegí *Más información → Ejecutar de todos modos*.

### 3. Android

Necesitás **JDK 21** y el **Android SDK** (con `ANDROID_HOME` apuntando a él).

```bash
npm run android:init          # la primera vez: genera android/ y lo endurece
npm run android:sync          # después de cada cambio
cd android && gradlew assembleDebug
# → android/app/build/outputs/apk/debug/app-debug.apk
```

Para un APK de release, firmalo con tu keystore (`gradlew assembleRelease`). Para instalarlo hay que permitir "instalar apps desconocidas".

### 4. Firmar tus releases con SLH-DSA

```bash
npx tsx scripts/release.mts keygen <carpeta-segura>       # una vez; deja release-signing.pub en el repo
npx tsx scripts/release.mts sign <carpeta-segura>/release-signing.secret "release/Q-Pay AR 0.1.0.exe"
```

Quien descarga:

```bash
npx tsx scripts/release.mts verify release-manifest.json
```

### Verificar los releases de este repo

Los archivos de cada release se publican junto a `release-manifest.json` y `release-manifest.json.sig`, firmados con la llave de [`release-signing.pub`](release-signing.pub):

```
Algoritmo: SLH-DSA-SHA2-192s (FIPS 205)
Huella:    c7a7-a160-3f99-b6da-4955
```

Compará esa huella por un segundo medio (no solo leyéndola acá) antes de confiar en una firma.

## Publicar tu Guardián gratis (Cloudflare Tunnel)

Para mostrar la demo a otros sin pagar hosting: el Guardián corre en tu PC y Cloudflare le da una URL `https://` pública.

**1. Instalá `cloudflared`** (gratis, no hace falta cuenta para un túnel rápido):

```powershell
winget install --id Cloudflare.cloudflared
```

**2. Levantá el Guardián en tu PC** (en otra terminal):

```bash
npm run build
NODE_ENV=production \
SESSION_SECRET=<valor largo y aleatorio> \
GUARDIAN_MASTER_KEY=<64 caracteres hex> \
SERVER_PQ_KEM_SECRET_B64=<tu llave secreta ML-KEM> \
npm start
```

**3. Abrí el túnel:**

```bash
cloudflared tunnel --url http://127.0.0.1:3000
```

Te imprime algo como `https://palabras-al-azar.trycloudflare.com`. Esa es la URL pública.

**4. (Opcional) Compilá las apps** con esa URL en `VITE_QPAY_API_BASE`. Ojo: los túneles rápidos cambian de URL cada vez que los reiniciás. Para una URL fija necesitás un dominio propio en Cloudflare (el túnel sigue siendo gratis, el dominio no).

**¿Y Cloudflare puede ver los datos?** Cloudflare termina el TLS, así que en la web sí podría. En las apps no: todo viaja dentro del canal ML-KEM y Cloudflare solo ve bytes cifrados. Tampoco puede hacerse pasar por tu Guardián, porque no tiene su llave. Es exactamente el escenario para el que existe el canal (sección 12).

**Mientras la demo está pública:**
- Funciona solo con la PC prendida.
- Todo es simulado: nadie puede perder plata, pero tampoco hay garantías.
- Si dejás de usarla, cerrá el túnel (`Ctrl+C`).

## Límites honestos

Esto es lo que **no** resuelve (el detalle está en las secciones 4, 7, 8, 11 y 13 del diseño):

- **La ventana de gasto.** Al gastar, la transacción revela todo. El pool privado acorta la exposición, pero si el pool es malicioso, o hay un reorg, el atacante gana la carrera.
- **El Guardián descifra para operar.** Quien controle el proceso en ejecución tiene `s_guardián`. Lo correcto en producción es un HSM.
- **Primera instalación.** Hay que verificar la huella de las llaves por un canal confiable.
- **Sistema comprometido.** Si la PC o el teléfono están comprometidos a nivel de sistema operativo, ninguna app protege la semilla.
- **Lightning, USDC y swaps** usan curvas elípticas: no son post-cuánticos (y en la demo están simulados).
- **Sin auditoría externa.**

## Estructura del código

| Archivo | Qué hace |
|---|---|
| `src/lib/pqVault.ts` | Script de la bóveda, derivación, armado y firma, verificador completo de transacciones (compartido navegador/servidor) |
| `src/lib/vaultClient.ts` | Flujo del cliente: registrar direcciones, pagar con el Guardián, rescate CSV, kit de recuperación, sismógrafo |
| `src/lib/pqCrypto.ts` | ML-KEM-768, ML-DSA-65, cifrado de la semilla, acciones firmadas con nonce |
| `src/lib/pqChannel.ts` · `server/pqChannel.ts` | Canal post-cuántico app ↔ Guardián |
| `src/lib/api.ts` | Cliente HTTP: usa el canal cuando la app tiene llave fijada |
| `src/components/` | Pantallas de la app (React) |
| `server.ts` | API, Guardián y pool privado simulado |
| `server/db.ts` | Esquema SQLite, cadena simulada, cifrado en reposo |
| `server/seismograph.ts` | Canarios, niveles y respuesta automática |
| `desktop/main.cjs` | App de Windows (Electron endurecido) |
| `capacitor.config.json` · `scripts/harden-android.mts` | App de Android y su endurecimiento |
| `scripts/regtest.mts` | Validación contra Bitcoin Core |
| `scripts/integrity.mts` · `scripts/verify-deploy.mts` | SRI, manifiesto de hashes y verificación de deploys |
| `scripts/pq-identity.mts` | Genera la identidad ML-KEM del Guardián |
| `scripts/build-app.mts` | Build de las apps con la llave del Guardián fijada |
| `scripts/release.mts` | Firma y verificación de releases con SLH-DSA |
| `tests/` | Tests unitarios y de integración |

## Contribuir y reportar fallas

Este proyecto **busca crítica**: si encontrás una forma de robar fondos de la bóveda, de saltear al Guardián o de engañar al canal, eso es lo más valioso que podés aportar.

- Fallas de seguridad: ver [SECURITY.md](SECURITY.md).
- Ideas y discusión: abrí un *issue*.

## Donaciones

Si este proyecto te sirvió o te interesa que siga, podés apoyarlo:

| Red | Dirección |
|---|---|
| **Bitcoin** (SegWit, `bc1q…`) | `bc1qjhxm034wejyjuw0yp3svm3tdqjmx3h58pklt2c` |
| **BNB Smart Chain** (BEP-20: BNB, USDT, USDC…) | `0xbc74ee2e7db77e737efc60ea4547dd10f7ad60b2` |

Antes de enviar, compará la dirección con la de la página del repositorio en GitHub y no solo con una copia de este archivo. Mandá BEP-20 **solo por la red BSC**: si elegís otra red, los fondos se pierden.

## Licencia

[MIT](LICENSE). Sin garantías de ningún tipo: es una demo.
