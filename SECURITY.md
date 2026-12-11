# Seguridad

Q-Pay AR es una **demo**: no custodia fondos reales y no fue auditada. Aun así, las fallas de diseño son justamente lo que este proyecto quiere encontrar.

## Qué nos interesa

- Gastar un UTXO de la bóveda sin `s_usuario`, sin `s_guardián` o antes de que venza el CSV.
- Que el Guardián libere su secreto para una transacción que viola las reglas (destino, monto, modo de seguridad, anti-consolidación).
- Que el servidor pueda deducir llaves públicas, scripts o `H_usuario` de UTXOs sin gastar.
- Suplantar al Guardián, alterar o repetir mensajes del canal `qpay-pqc-v1`.
- Forjar una política del sismógrafo o un cambio de modo sin la firma ML-DSA del usuario.
- Saltear la CSP, el aislamiento de Electron o el endurecimiento de Android.
- Engañar a `scripts/release.mts verify`.

## Cómo reportar

Usá **Security → Report a vulnerability** en la pestaña del repositorio en GitHub (reporte privado). Si no está disponible, abrí un *issue* sin detalles explotables y pedí un canal privado.

Incluí, si podés, un test que reproduzca el problema (`tests/` tiene ejemplos de todo el flujo).

## Llaves del proyecto

| Uso | Algoritmo | Huella |
|---|---|---|
| Firma de releases (`release-signing.pub`) | SLH-DSA-SHA2-192s | `c7a7-a160-3f99-b6da-4955` |

Verificá la huella por un segundo medio antes de confiar en una firma.
