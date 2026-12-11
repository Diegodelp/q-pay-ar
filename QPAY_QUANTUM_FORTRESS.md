# Q-Pay AR · Quantum Fortress v3

**Premisa:** ya existe una computadora cuántica capaz de correr Shor contra secp256k1. Bitcoin no cambió su consenso. ¿Cómo se guarda BTC personal para que no se pueda robar?

**Alcance:** solo custodia personal. Sin soft fork, sin covenants y sin federación. Todo lo que se describe acá es Script válido hoy (P2WSH, `OP_SHA256`, `OP_CHECKSEQUENCEVERIFY`, `OP_CHECKMULTISIG`).

> Estado: demo. La cadena, el pool privado, Lightning y USDC son simulados. El script se validó contra **Bitcoin Core 29.0 en regtest**: 17/17 casos, incluidas transacciones minadas por las dos ramas (ver sección 9).

---

## 1. La idea en una línea

Shor rompe llaves, no hashes. Si cada UTXO exige, además de las firmas, **dos preimágenes SHA-256 que nunca estuvieron on-chain**, un atacante que obtiene todas las llaves privadas igual no puede gastar.

## 2. El script

```
OP_IF
    OP_SHA256 <H_guardián> OP_EQUALVERIFY          # rama normal
OP_ELSE
    <26280> OP_CHECKSEQUENCEVERIFY OP_DROP         # rama de rescate (~6 meses)
OP_ENDIF
OP_SHA256 <H_usuario> OP_EQUALVERIFY               # siempre
<N> <pk1> … <pkN> <N> OP_CHECKMULTISIG             # N = 5, 10 o 20, todas del usuario
```

| Secreto | Dónde vive | Cómo se obtiene |
|---|---|---|
| `s_usuario` | Solo en el navegador | `sha256("qpay/hashlock/v1" ‖ priv(m/9000'/1'/slot'))` |
| `s_guardián` | Solo en el Guardián | `HMAC-SHA256(seedGuardián, "qpay/guardian/v1/{cuenta}/{slot}")` |
| Llaves | Solo en el navegador | `m/9000'/0'/slot'/k'` (todo hardened) |

**Testigos:**
- Rama normal: `[vacío, firmas…, s_usuario, s_guardián, 0x01, script]`.
- Rescate: `[vacío, firmas…, s_usuario, vacío, script]`. Usa tx versión 2 y `nSequence = 26280`.

### Qué ve el servidor

El servidor ve solo **direcciones** y su propio `H_guardián`. Nunca recibe llaves públicas, scripts ni `H_usuario` de UTXOs sin gastar; hay un test que busca esos bytes en la base y en el WAL. Por eso un servidor comprometido no puede adelantar el trabajo de Shor sobre UTXOs en reposo.

## 3. Por qué resiste a un atacante cuántico

| Escenario | Resultado |
|---|---|
| UTXO en reposo | Solo se ve `SHA256(script)`. No hay llave pública que atacar. |
| Atacante con todas las llaves privadas (Shor) | Igual le faltan `s_usuario` y `s_guardián` (o esperar 6 meses + `s_usuario`). |
| Servidor/Guardián comprometido | Tiene `s_guardián`, pero no las llaves ni `s_usuario`. |
| Semilla robada (sin cuántica) | Puede firmar y conoce `s_usuario`, pero sin el Guardián tiene que esperar el CSV. Ese plazo es la ventana para reaccionar. |
| Guardián desaparece | Rescate por la rama CSV solo con la semilla y el kit de recuperación. |

**Antes de que se rompa:** la protección no depende de que el usuario note el ataque a tiempo. Los fondos están blindados en reposo desde el primer depósito.

## 4. La ventana de gasto (el límite honesto)

Al gastar, la transacción revela **todo**: llaves, `s_usuario` y `s_guardián`. Desde ese momento hasta que entra en un bloque, quien vea la transacción podría:

1. Romper las llaves con Shor.
2. Rearmar una transacción a su favor con los secretos ya revelados.
3. Hacer RBF.

No hay forma de evitarlo sin cambiar el consenso. Lo que hace la v3:

- **Nunca al mempool público.** El envío va cifrado con ML-KEM-768 directo a un pool que lo valida por su cuenta y lo mina. Mientras tanto, nadie fuera del pool ve la transacción.
- **N llaves.** El atacante tiene que romper N llaves (5, 10 o 20) dentro de la ventana, no una.
- **Sin reutilizar direcciones.** Cada pago recibe una dirección reservada nueva. Los UTXOs que comparten dirección se gastan juntos, porque gastar uno revela el script del otro.
- **Anti-consolidación.** El servidor rechaza juntar varias direcciones si una sola alcanza para el pago.

Lo que **no** cubre:

- **Confianza en el pool.** Si el pool es malicioso o lo comprometen, puede robar en tránsito.
- **Reorgs.** Un bloque que se revierte devuelve la transacción, con los secretos ya públicos, a la carrera.
- **Destinos externos.** Si pagás a una dirección vulnerable, el receptor queda expuesto.

## 5. Modos de seguridad (los aplica el Guardián)

| Modo | Efecto |
|---|---|
| Normal | Pagos a terceros permitidos. |
| Alerta | Solo movimientos hacia la propia bóveda. |
| Crisis | UTXOs ocultos congelados: el Guardián no libera su secreto. Solo se pueden barrer UTXOs expuestos (Taproot o reutilizados) hacia la bóveda. |

Cambiar de modo exige una firma ML-DSA-65 con nonce de un solo uso.

## 6. Autorización y cuentas

- **Semilla y llaves PQ:** cifradas en el navegador con PBKDF2 (600 000 iteraciones) y AES-256-GCM.
- **Login en tres pasos:**
  1. **Desafío.** Devuelve salt e iteraciones. Para un alias inexistente devuelve un salt falso, así no revela si existe.
  2. **Desbloqueo.** El servidor entrega el blob cifrado solo si `sha256(authKey)` coincide. Bloquea tras 5 fallos en 15 minutos.
  3. **Login.** Firma ML-DSA-65 del nonce.
- **Acciones firmadas:** toda acción sensible lleva firma ML-DSA-65 sobre `{acción, alias, nonce, ts, campos}`. El nonce se guarda para impedir el replay, `ts` tiene que estar dentro de ±5 minutos y los campos quedan ligados (monto, destinatario, txid, modo).
- **Gasto:** el navegador arma y firma la transacción y manda firmas y `s_usuario` encapsulados con ML-KEM al Guardián. El Guardián:
  1. Parsea la transacción real y resuelve las entradas por outpoint.
  2. Exige que los fees y montos salgan de la transacción, no de lo que declara el cliente.
  3. Aplica las políticas.
  4. Verifica todo (scripts, hashlocks, firmas).
  5. Recién entonces agrega `s_guardián`.

  El commit es atómico: un UPDATE condicionado al estado sin gastar, así que de un doble gasto concurrente pasa solo uno.

## 7. Cosas que **no** son postcuánticas en esta demo

- **Lightning:** usa llaves secp256k1 que la contraparte conoce. En la app es un saldo simulado.
- **USDC:** depende de la cadena que lo emita (ECDSA). Simulado.
- **Submarine Swap:** simulado.
- **Taproot (`bc1p…`):** la llave está a la vista en reposo. La app lo marca y ofrece barrerlo.

## 8. Limitaciones de la demo

- **Secretos del Guardián en la base, pero cifrados.** La semilla y la llave ML-KEM del Guardián, y las llaves de las cuentas del sistema, se guardan en la base SQLite cifradas con AES-256-GCM.
  - La clave maestra (`GUARDIAN_MASTER_KEY`) viene por variable de entorno y es obligatoria en producción.
  - Cada valor queda ligado a su cuenta y su campo, así que una fila copiada a otra cuenta no descifra.
  - Si se arranca con otra clave, el servidor se niega a iniciar.
  - Una copia robada de la base, o un backup, no alcanza para obtener `s_guardián`.
  - **No** protege contra quien controle el proceso en ejecución: el Guardián tiene que descifrar para operar. En producción el paso siguiente es un HSM o un servicio aparte que solo exponga "verificar y liberar `s_guardián`".
- La cadena es un reloj: `altura = tiempo / SIM_SECONDS_PER_BLOCK`. No hay reorgs simulados.
- El pool privado es el mismo proceso que el servidor.

## 9. Validación en Bitcoin Core (regtest)

`scripts/regtest.mts` arma transacciones reales y compara el veredicto de `bitcoind` (`testmempoolaccept`, luego `sendrawtransaction` + minado) con el del verificador propio. Resultado con Bitcoin Core 29.0 (zip oficial, SHA-256 verificado): **17/17 casos OK**, y en todos los rechazos los dos verificadores coinciden.

| Caso | Bitcoin Core | Verificador propio |
|---|---|---|
| Rama Guardián, 5 / 10 / 20 llaves | Aceptada y minada (vsize 253 / 386 / 652) | Mismo vsize exacto |
| Secreto del Guardián falso | `OP_EQUALVERIFY` falla (consenso) | Rechaza |
| Selector `OP_IF` no mínimo (`0x02`) | Rechazo por política MINIMALIF | Rechaza |
| Barrido Taproot + bóveda en una tx | Aceptada y minada | Acepta |
| Rescate CSV recién confirmado | `non-BIP68-final` | Rechaza |
| Rescate a 1 bloque del plazo (26 279) | `non-BIP68-final` | Rechaza |
| Rescate al cumplir 26 280 bloques | Aceptado y minado | Acepta |

Las tres variantes son estándar para la política de Core: script de 251, 421 y 763 bytes (límite 3600) y 25 elementos de testigo como máximo (límite 100). El estimador de fee de la app sobreestima unos 15 vB porque asume salidas P2WSH; es conservador.

Para repetirlo, con `bitcoind -regtest -rpcuser=… -rpcpassword=… -rpcport=18555 -txindex=1 -fallbackfee=0.0002` corriendo:

```bash
npx tsx scripts/regtest.mts 18555 <usuario> <contraseña>
```

Tarda unos minutos, porque mina unos 26 mil bloques para probar el rescate.

## 10. Sismógrafo (fase 2)

La bóveda protege en reposo; el sismógrafo sirve para **saber cuándo** cambiar de postura y reaccionar sin estar mirando. Se implementa con canarios on-chain y una respuesta firmada de antemano, sin cambiar el consenso.

### Escalera global de canarios

Son UTXOs Taproot cuya llave privada está, a propósito, en el rango `[1, 2^k)`. Hay peldaños de k = 136, 152, 168, 184, 200 y 256 bits. La llave pública queda a la vista (es Taproot), y nadie conserva la privada: se genera y se descarta.

| Peldaño | Costo clásico (canguro de Pollard) | Nivel si se mueve |
|---|---|---|
| 136 y 152 bits | 2^68 y 2^76 | 1 · Temblor: un actor clásico enorme podría lograrlo |
| 168 y 184 bits | 2^84 y 2^92 | 2 · Sismo: fuera del alcance clásico práctico |
| 200 y 256 bits | 2^100 o más | 3 · Terremoto |

**Por qué funciona como alerta temprana:** la variante de Shor para logaritmos discretos cortos (Ekerå–Håstad) necesita menos qubits cuanto menor es k. Con una máquina en crecimiento, un peldaño de 168 bits debería caer antes que una llave completa de 256 bits. Si se mueve un peldaño que clásicamente es inalcanzable, hay evidencia directa de capacidad cuántica, antes de que estén en riesgo llaves normales.

### Canario personal

Es un UTXO cebo en una dirección Taproot derivada de la semilla del usuario, en la rama separada `m/86'/0'/1'/0/i`, que nunca se usa para pagos. Si se mueve sin la firma del usuario, se filtró la semilla o rompieron la llave. En los dos casos la cuenta pasa a nivel 3. Para re-armarlo se usa un índice nuevo, nunca uno ya usado.

### Respuesta automática

- **Política firmada:** el usuario firma con ML-DSA-65 una política de la forma "desde el nivel X, pasar a modo Y".
  - El Guardián la aplica sola cuando el nivel la alcanza, y también en el acto si se firma con la alarma ya activa.
  - **Solo endurece el modo, nunca lo relaja.** Volver a Normal exige una firma nueva.
- **Barrido presignado:** el usuario firma ahora una transacción que barre sus UTXOs **expuestos** hacia una dirección nueva de su bóveda, con un fee 3 veces el normal.
  - El Guardián la verifica (solo entradas expuestas y solo salidas propias) y la guarda.
  - La emite por el pool privado únicamente si la política se activa.
  - Si alguna entrada ya se gastó, el barrido queda vencido y no se emite.
  - Los UTXOs ocultos no se barren: en reposo ya están a salvo, y el modo Crisis los congela.

### Límites honestos

- **Un atacante sofisticado puede ignorar los canarios.** El sismógrafo detecta al atacante oportunista o codicioso, o al que prueba su máquina con objetivos fáciles. No garantiza detectar a uno sigiloso.
- **Se puede atribuir mal un disparo.** Un peldaño bajo puede caer por cómputo clásico. Por eso los peldaños de menos de 160 bits solo dan nivel 1.
- **La escalera cuesta plata real.** En producción cada peldaño es un UTXO financiado; el monto tiene que ser lo bastante atractivo para que valga robarlo.
- **Señales naturales:** en producción también conviene vigilar las monedas P2PK de la era Satoshi. Tienen la llave pública expuesta desde 2009, así que cualquier movimiento sería una señal fuerte.
- **En la demo** los canarios son simulados y el disparo se provoca a mano. Cualquier usuario puede disparar o re-armar un peldaño global, porque es un entorno compartido de prueba. En producción el monitor observaría las direcciones con un nodo propio.
- **El canario personal no evita el robo de la semilla, solo lo hace visible.** Si salta, hay que mover los fondos con el Guardián a una bóveda con semilla nueva antes de que venza el CSV de los UTXOs viejos.

## 11. El navegador (donde vive la semilla)

La semilla se descifra en el navegador y el servidor entrega el JavaScript que la maneja. Un servidor comprometido, un XSS o una extensión maliciosa pueden robarla, y nada de eso tiene que ver con lo cuántico. La defensa va por capas.

### Capa 1: implementada

| Medida | Contra qué protege |
|---|---|
| CSP estricta en producción: `default-src 'none'`, `script-src 'self'` sin inline ni `eval`, `connect-src 'self'` y `frame-ancestors 'none'` | XSS inyectado, scripts de terceros, exfiltración a otros dominios, clickjacking |
| Cero recursos de terceros: las fuentes se sirven desde la propia app (antes venían de Google Fonts) | Proveedor externo comprometido; fuga de IP y referrer |
| `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, COOP/CORP, `Permissions-Policy`, HSTS detrás de HTTPS y `no-store` en la API | Ataques de tipo MIME, fugas por referrer, ventanas que se espían entre sí, caché de respuestas sensibles |
| Bloqueo automático: 10 minutos sin actividad o 5 minutos con la pestaña oculta | Menos tiempo con la semilla descifrada en memoria |
| SRI en `index.html` y `dist/integrity.json` con un hash global de build reproducible | Assets alterados en una CDN o caché intermedia |
| `scripts/verify-deploy.mts`: compara lo que sirve un deploy contra **tu** build local, incluidos los encabezados | Que el servidor sirva código distinto al publicado |

**Lo que la capa 1 no resuelve:** si el servidor que entrega la página está comprometido, puede servir otro `index.html` sin CSP. La CSP y el SRI los pone el mismo servidor. `verify-deploy` lo detecta si alguien lo corre, pero no lo impide. Una extensión del navegador con permisos amplios también queda fuera de alcance.

### Capa 2: el arreglo de fondo (no implementado)

Separar la semilla de la página que entrega el servidor:

- **Firmador aparte.** Es un archivo HTML estático, versionado, que se abre localmente y se verifica por hash una sola vez. Es el único lugar donde se descifra la semilla. La app web pasa a ser de solo lectura: arma la transacción sin firmar, el firmador la muestra decodificada (montos, destinos y fee leídos de la transacción real) y devuelve firmas, `s_usuario` y el sobre para el Guardián. El canal puede ser QR, copiar y pegar, o `postMessage` entre orígenes distintos.
- **Firmador por hardware.** Lo mismo en un dispositivo dedicado. Hoy ningún hardware wallet comercial firma esta plantilla con candados hash, así que requeriría firmware o una app propia. El dispositivo calcularía `s_usuario` internamente.
- **App de escritorio o móvil** con el código empaquetado y firmado, en lugar de un sitio web. Así el servidor no puede cambiar el código en cada visita. **Implementada: ver secciones 12 y 13.**

## 12. Canal postcuántico app ↔ Guardián (`qpay-pqc-v1`)

En la era postcuántica **TLS deja de autenticar**: los certificados son RSA/ECDSA y un atacante con Shor puede fabricar uno válido para el dominio del Guardián. Con eso podría hacerse pasar por el servidor: ver direcciones, saldos y movimientos, mentir sobre el estado de la bóveda o el nivel del sismógrafo, o servir una "política" falsa. Por eso la app no confía en TLS para saber con quién habla.

**Cómo funciona** (parecido a KEMTLS, sin firmas):

1. El servidor tiene una identidad ML-KEM-768 fija. Su llave pública queda **fijada dentro de la app** al compilarla.
2. La app encapsula contra esa llave (`ctS`) y manda además una llave ML-KEM **efímera** propia y un nonce.
3. El servidor desencapsula `ctS`, encapsula contra la efímera (`ctC`) y devuelve una confirmación `HMAC(kConfirm, transcript)`. Solo quien tiene la llave secreta del servidor puede calcularla: si falla, la app corta ("posible suplantación").
4. Llaves de sesión: `HKDF-SHA256(ssS ‖ ssC, salt = SHA-256(transcript))`, una por dirección. La llave efímera da **secreto hacia adelante**: robar después la llave del servidor no descifra sesiones grabadas.
5. Cada pedido y respuesta va en AES-256-GCM con AAD `qpay-pqc-v1|dirección|canal|secuencia`. Las secuencias repetidas se rechazan (ventana de 256).

El servidor desarma el pedido sellado y lo atiende como uno normal, así que todas las rutas funcionan igual. Con `PQ_CHANNEL_REQUIRED=1` la API rechaza (426) todo lo que no venga por el canal.

| Ataque | Resultado |
|---|---|
| Certificado TLS falsificado / proxy de inspección | Ve bytes cifrados con ML-KEM; no puede responder: la confirmación falla |
| Servidor impostor con otra llave | La app lo rechaza en el apretón de manos (test) |
| Respuesta alterada en tránsito | Falla el GCM: "Respuesta alterada" (test) |
| Respuesta sin sellar (degradación) | Rechazada: "Respuesta no autenticada" (test) |
| Pedido repetido | 400 "repetida" (test) |
| Grabar hoy, descifrar mañana | Las llaves de sesión salen de ML-KEM, no de (EC)DH |

**Límites:** la llave del servidor no rota sola (rotarla obliga a publicar apps nuevas). El canal autentica al **servidor**; al usuario lo siguen autenticando su token y las acciones firmadas con ML-DSA. La web sigue funcionando sin canal mientras `PQ_CHANNEL_REQUIRED` esté apagado; en la web la llave fijada viene del mismo servidor que entrega el código, así que ahí no agrega nada contra un servidor comprometido.

## 13. Apps de Windows y Android, y releases firmados

El código de la app viaja dentro del instalador. El servidor ya no puede cambiarlo en cada visita: solo habla por el canal de la sección 12, y solo con las rutas `/api/pq/*`.

### Windows (Electron)

| Medida | Para qué |
|---|---|
| Protocolo propio `app://qpay` que sirve solo los archivos empaquetados | Nada de `file://` ni de código remoto |
| `contextIsolation`, `sandbox`, sin Node en la ventana | Un XSS no llega al sistema |
| CSP propia: `connect-src` solo al origen del Guardián | La página no puede exfiltrar a otro lado |
| Filtro de red: solo `app://` y `<Guardián>/api/pq/*` | Ni siquiera la API sin canal sale de la app (verificado) |
| Sin navegación, ventanas nuevas, webviews ni permisos | Phishing dentro de la app |
| `setContentProtection`: la ventana sale en negro en capturas y grabaciones | Malware que saca pantallazos de la semilla o el QR |
| Fuses: sin `RunAsNode`, sin `NODE_OPTIONS`, sin `--inspect`, integridad del asar, solo carga desde el asar | El `.exe` no se puede usar como Node genérico ni para inyectar código; si se altera un byte del paquete, no arranca (verificado) |
| Sin DevTools ni menú en el empaquetado | — |
| Sin auto-actualización por red | Las actualizaciones se verifican a mano con la firma SLH-DSA |

### Android (Capacitor)

| Medida | Para qué |
|---|---|
| `network_security_config`: sin HTTP en claro, solo CA del sistema | Un certificado instalado por el usuario o un MDM no puede interceptar |
| `allowBackup=false` y reglas de extracción vacías | La semilla cifrada no termina en un backup en la nube ni en otro equipo |
| `FLAG_SECURE` | Sin capturas, grabaciones ni miniatura en "recientes" |
| Depuración del WebView apagada, sin contenido mixto, plugins HTTP/cookies nativos apagados | Todo pasa por el `fetch` del WebView, sujeto a la CSP |
| CSP dentro del HTML (en Android no hay encabezados), recursos sin `data:` | Igual que en escritorio |

### Releases firmados con SLH-DSA

La firma de código de Windows (Authenticode) y la de los APK son RSA/ECDSA: con Shor se puede derivar la llave de un certificado público y firmar una "actualización" que el sistema aceptaría. Por eso cada release lleva además `release-manifest.json` (SHA-256 de cada archivo) firmado con **SLH-DSA-SHA2-192s** (FIPS 205), que solo depende de funciones hash.

```bash
npx tsx scripts/release.mts keygen <carpeta-segura>              # una vez; deja release-signing.pub en el repo
npx tsx scripts/release.mts sign <llave.secret> release/*.exe app-release.apk
npx tsx scripts/release.mts verify release/release-manifest.json # quien descarga, antes de instalar
```

Verificado: un byte agregado al `.exe` da "DISTINTO"; tocar el manifiesto da "FIRMA INVÁLIDA".

**Límites:** la primera instalación hay que verificarla por un canal confiable (comparar la huella de `release-signing.pub` y de la llave del servidor por un segundo medio). Windows y Android siguen confiando en su firma clásica para instalar; la firma SLH-DSA protege solo si alguien la verifica. Si la PC o el teléfono están comprometidos a nivel de sistema, ninguna app los salva: para eso está el firmador por hardware (sección 11, capa 2).

