# AEGIS 1.1.0: informe final (hardening, fiabilidad y producto)

Fecha: 2026-12-05. Rama: `hardening/1.1.0` en `github.com/luisfarfan/aegis`. Base:
`f0060d5`, la entrega 1.0.0.

Cada cifra de este informe sale de una ejecución real, y su evidencia está en el repositorio
(`docs/evidence/1.1.0/`) o en los artefactos de CI. Todo se hizo con datos sintéticos.

No se tocó producción, REIN ni PROXIMA. No se crearon recursos de pago ni se pidieron
credenciales. No se publicaron releases y no se modificaron las protecciones de `main`.

**Este informe no es una auditoría profesional externa.**

## 1. Estado inicial

AEGIS 1.0.0 (`f0060d5`) era un gestor de secretos local-first pensado para agentes: CLI,
servidor MCP, gateway de credenciales y Studio. Estaba certificado en un laboratorio sintético:

- 109 tests en macOS;
- el flujo E2E de 20 pasos;
- 624 canarios, ninguno encontrado;
- 4,49 M ejecuciones de fuzzing.

Una revisión externa de ese commit, más el primer CI real del repositorio, señalaron problemas
de cuatro tipos:

- **Rotación de claves:** no sobrevivía a una interrupción.
- **Aislamiento:** el backend keychain se presentaba como aislamiento de agentes, y no lo es.
- **Autorización:** los agentes ejecutaban lo que dijera un `aegis.yaml` editable, y un scope
  restringido se ampliaba cuando faltaba un atributo.
- **Backups:** la identidad de recuperación no servía para restaurar, y una restauración
  reactivaba sesiones ya revocadas.

Además, el CI de 1.0 nunca se había ejecutado: no existía repositorio remoto.

La fase A reprodujo cada hallazgo contra el HEAD de entonces antes de corregir nada. Las
reproducciones están en:

- `docs/evidence/1.1.0/repro-rotation-f0060d5.txt`;
- `docs/evidence/1.1.0/repro-backup.txt`.

## 2. Hallazgos confirmados

El registro completo está en
[`docs/audit/1.1.0-findings.md`](audit/1.1.0-findings.md).

- **Revisión externa y CI:** 35 hallazgos confirmados. 33 están corregidos y 2 son parciales,
  con el límite declarado (B6 y I5). Uno se descartó (M4).
- **Revisión adversarial independiente (fase D):** 24 defectos más. 23 están corregidos y uno
  es parcial (C7). Además encontró una carencia funcional (P1), ya completada.
- **Certificación de REIN:** un defecto, corregido.

| Área | Hallazgos | Los más graves |
|---|---|---|
| Rotación | R1–R4 | una rotación interrumpida dejaba los valores ilegibles; las identidades retiradas se escribían en claro aunque el backend fuera keychain |
| Backup | B1–B6 | los destinatarios adicionales no podían restaurar; restaurar reactivaba sesiones revocadas; restaurar escribía directamente en el destino |
| Autorización | A1–A5 | un atributo ausente ampliaba el scope; `aegis run` de un agente obedecía a un `aegis.yaml` editable; un servicio de desarrollo podía usar una credencial de producción |
| Aislamiento | I1–I5 | keychain presentado como aislamiento; la CLI no ofrecía ningún modo de usuario separado |
| Gateway | G1–G16 | una aprobación cubría todo el servicio y no caducaba; reflejos de la credencial en `Basic` base64, en escapes JSON y en respuestas comprimidas pasaban al agente |
| MCP | M1–M11 | un `aegis.yaml` enlazado por symlink permitía leer la identidad del vault (alta); el guard de salida no examinaba líneas de más de 4096 caracteres (alta); oráculos de existencia fuera del scope |
| Auditoría | V2 | escritores concurrentes bifurcaban la cadena de hashes |
| Backup / vault | V3–V5 | un backup forjado podía plantar triggers SQLite que deshacían revocaciones |
| CLI | C1–C9 | un agente podía registrar un proveedor que cosechaba variables del humano |
| Contrato REIN | sin ID | una sesión con scope de proyecto no podía pedir acceso a un servicio (`9ad5161`) |

## 3. Hallazgos descartados y justificación

- **M4, sustituir el servidor MCP propio por el SDK oficial `rmcp`.** Se descartó: `rmcp` ya
  soporta 2026-07-28, pero el servidor propio es pequeño y está auditado. Además, su guard de
  salida y su filtrado por objeto dependen de él. Ver `docs/mcp.md`.
- **Vectores probados y descartados por los revisores, con evidencia en sus informes:**
  - literales IP engañosos (`127.1`, decimal, octal, hex, `::ffff:127.0.0.1`);
  - superficie de peticiones del gateway: redirecciones, inyección de cabeceras y host,
    traversal, texto de error de reqwest, límites de tramas, comprobación del UID del peer y
    timing del token;
  - degradación a `aegis-backup/1`;
  - traversal y symlinks en archivos de backup;
  - órdenes de crash durante la rotación;
  - modos de archivo con `umask 000`;
  - secretos en SQLite;
  - anidamiento JSON-RPC, lotes y versiones desconocidas;
  - autoaprobación vía MCP;
  - herencia de descriptores en `aegis run`;
  - inyección en GitHub Actions.
- **Una sospecha sobre los slots retirados del backend keychain** no pudo reproducirse. El
  backend keychain no tiene tests automáticos (§14).
- **Tres fallos del fuzzing nuevo eran del arnés, no de AEGIS.** Los tres están documentados en
  `docs/evidence/1.1.0/fuzz-redact-forms.txt`:
  - Un escape `\u0000` serializado, seguido de "000&", forma el secreto de prueba como texto,
    pero ninguna cadena decodificada lo contiene.
  - Una cadena de escapes construida a propósito (`\\u0004…`) entrega 7 de 8 bytes. Esto es el
    caso de un upstream que colabora con el agente, y ningún depurador puede cubrirlo. Quedó
    registrado como riesgo residual (THREAT_MODEL T25).
  - En el CI, la entrada "put>, expected a ma" coincidía con el texto correcto de la salida
    ("<input>, expected a map"), sin eco real. La comprobación exige ahora la salida exacta,
    que es más estricta. La entrada queda en `fuzz/regressions/` y el CI la reproduce antes
    de cada sesión de fuzzing.

## 4. Correcciones implementadas

| Commit | Corrección |
|---|---|
| `8254259` | Un secreto solapado con el marcador de redacción ya no sobrevive. Lo encontró el fuzzing del CI |
| `f5eb23a` | La CLI sale en silencio si se cierra su stdout (`aegis … \| head`) |
| `3e7396b` | CI: actions fijadas por SHA, gitleaks sobre todo el historial con binario verificado, build nativo de Studio |
| `7ae2b55` | Rotación transaccional y reanudable, con slots de identidad en el backend configurado; el gateway sigue la rotación (ADR 0011) |
| `734923b` | `aegis-backup/2`: recuperación con identidades independientes, verificación por entrada, restauración en staging, y la restauración no devuelve permisos (ADR 0013) |
| `77f5ac7` | Los perfiles de ejecución aprobados por un humano son la única autoridad de un agente para `aegis run`, y el scope nunca se amplía (ADR 0012) |
| `1ae031a` | Modo de usuario separado con un plano de agentes en el socket; keychain ya no se presenta como aislamiento (ADR 0014) |
| `726f21a` | Aprobaciones por operación con TTL, ligadas al manifiesto del servicio; orden seguro; depuración de reflejos; filtrado MCP por objeto (ADR 0015) |
| `08346db` | Los hallazgos de la revisión adversarial (M5–M11, G9–G16, V2–V5, C5–C9) y los enlaces de proveedores con leases de OpenBao (ADR 0016) |
| `87376f7`, `2561da2`, `73d6bb7`, `c8f765e`, `57fcaf2` | Studio: una capa `admin` compartida con la CLI, un único comando IPC tipado y los flujos operativos (ADR 0017) |
| `8d11a56` | Operaciones de proveedor sin la feature `remote` (build de fuzz y `--no-default-features`) |
| `3375699` | Transferencia cifrada y firmada entre los dispositivos de un desarrollador (ADR 0018) |
| `9ad5161` | Una sesión con scope de proyecto ya puede pedir acceso a un servicio. Lo encontró la certificación REIN |
| `bd19d6f` | El gateway reutiliza conexiones al registro. Sin esto, 1.1 tenía la mitad del throughput de 1.0 |

## 5. Pruebas de regresión

- **Rust, macOS: 191 tests, 0 fallos** (core 115, CLI 19, gateway 36, MCP 21). Cada hallazgo
  corregido tiene su test, nombrado en el registro. Varios fallaban sobre 1.0 o al revertir la
  corrección, por ejemplo:
  - `running_gateway_follows_a_key_rotation`;
  - `a_missing_attribute_never_widens_a_restricted_scope`;
  - `shared_references_do_not_reveal_out_of_scope_projects`;
  - `fragmented_and_encoded_reflections_are_scrubbed`.
- **Rust, Linux:** la misma suite en CI (`ubuntu-24.04`, feature `aws`).
- **Studio:** 1 test de IPC en Rust, que rechaza comandos desconocidos y campos extra; 20 tests
  Playwright; una certificación nativa con WebDriver en Linux.
- **E2E de 20 pasos:** `E2E PASSED`.
- **Barrido de canarios:** 624 canarios, ninguno encontrado.
- **Laboratorios de certificación:**

| Laboratorio | Resultado |
|---|---|
| aislamiento real en Linux | 23/23 |
| proveedores contra equivalentes locales | 44/44 |
| dispositivos | 34/34 |
| contrato REIN | 35/35 |
| clientes MCP reales | 13/13 |

## 6. Evidencias de aislamiento real

- **Linux, con usuarios reales:** `lab/isolation/run.sh` (job de CI `isolation`, evidencia
  `docs/evidence/1.1.0/isolation-linux.txt`) crea en un contenedor un custodio, un agente y un
  intruso. Resultado: 23/23.
  - El agente recibe `EACCES` al intentar leer la identidad, el vault y el registro.
  - El agente usa MCP, servicios y perfiles aprobados solo a través del socket.
  - El intruso recibe `forbidden_peer`.
  - Una sesión revocada se rechaza.
  - Ningún canario aparece en lo que ve el agente.
- **Política `require_isolation: true`:** rechaza toda petición de un agente del mismo usuario
  (tests `require_isolation_refuses_every_same_user_request` y
  `connect_mode_forwards_tools_and_require_isolation_stops_local_mode`).
- **macOS:** el script `lab/isolation/setup-macos.sh` existe, pero no se ejecutó, porque crea
  un usuario del sistema y requiere administrador. Queda **pendiente externo**.
- **Modo mismo-usuario:** se documenta como lo que es, sin aislamiento. Un agente con shell
  que corre como el usuario puede leer lo mismo que el usuario.

## 7. Evidencias de recuperación ante fallos

- **Rotación:** `key_rotation_survives_a_real_crash_at_every_stage` mata el proceso con
  SIGKILL en cada etapa. En todos los casos, `aegis key rotate` termina la rotación al
  relanzarse y todos los valores siguen legibles
  (`docs/evidence/1.1.0/rotation-crash-after-fix.txt`). El gateway en ejecución sigue la
  rotación sin reiniciar.
- **Restauración:**
  - una restauración interrumpida deja el destino intacto
    (`interrupted_restore_leaves_the_target_untouched`);
  - un archivo hostil se rechaza sin escribir nada: traversal, rutas absolutas, symlinks,
    duplicados, entradas manipuladas, ausentes o truncadas;
  - una identidad de recuperación independiente restaura todo;
  - restaurar revoca sesiones, aprobaciones, perfiles y dispositivos.
- **Backup:** se rechaza durante una rotación sin terminar.
- **Leases de OpenBao:** se revocan al salir y con SIGTERM. Tras un SIGKILL quedan listados
  como pendientes y `providers leases --revoke` los retira.
- **Auditoría:** con 16 clientes concurrentes, la cadena de 1.0 deja de verificar y la de 1.1
  verifica.

## 8. Auditoría de seguridad

- **Revisión externa del commit `f0060d5`:** cada hallazgo se reprodujo antes de corregirlo.
- **Revisión adversarial (fase D):** cuatro agentes revisores, separados del implementador,
  cubrieron vault/backup, gateway/aislamiento, MCP/autorización y CLI/cadena de suministro.
  - Recibieron el código y las garantías declaradas, no las conclusiones del implementador.
  - Cada hallazgo se reprodujo con un test desechable antes de corregirlo.
  - **Encontraron 24 defectos**: 23 corregidos y 1 parcial (C7, los marcadores de agente
    siguen siendo solo un obstáculo). Tres son de severidad alta:
    - lectura de la identidad vía symlink (M5);
    - el guard de salida no examinaba payloads largos (M11);
    - un `Basic` base64 reflejado no se depuraba (G9).
- **Análisis estático y de suministro, limpios:**
  - `cargo deny`: advisories, bans, licencias y fuentes;
  - `npm audit`;
  - gitleaks sobre todo el historial.

  gitleaks tiene un único hallazgo aceptado, fijado por huella exacta.

**Esto no es una auditoría profesional.** Los revisores son agentes de IA independientes del
implementador, pero no del proyecto, y es probable que compartan puntos ciegos.

## 9. Resultados de CI

El workflow ejecuta estos jobs en cada push de la rama:

- `rust` en `ubuntu-24.04` (feature `aws`) y en `macos-15`, con fmt, clippy y los tests;
- `isolation`;
- `providers`;
- `supply-chain`;
- `studio` (macOS);
- `studio (linux, UI flows + native WebDriver)`;
- `fuzz-smoke` (6 objetivos × 60 s).

Fallos reales que el CI encontró durante el ciclo, todos corregidos sin desactivar ninguna
comprobación:

- solapamiento con el marcador de redacción (fuzz);
- pánico con la tubería rota (e2e en Linux);
- gitleaks escaneaba un rango parcial;
- build sin la feature `remote`;
- un fixture que gitleaks marcó;
- campos extra aceptados en variantes IPC sin argumentos (WebDriver nativo);
- formato.

**Ejecución final:** [run 47596861151](https://github.com/luisfarfan/aegis/actions/runs/47596861151)
sobre `d7c7cd3`, con **8/8 jobs en verde**:

- `rust` en Linux, con los laboratorios de dispositivos (34/34) y REIN (35/35);
- `rust` en macOS;
- `isolation` (23/23);
- `providers` (44/44);
- `supply-chain`;
- `studio` (macOS);
- `studio (linux)`: e2e de 20 pasos, 20 Playwright y WebDriver nativo;
- `fuzz-smoke`: 6.363.529 ejecuciones y la entrada de regresión reproducida.

## 10. Resultados de pruebas adversariales

| Superficie | Prueba | Resultado |
|---|---|---|
| Gateway | reflejos crudos, base64 en 3 alineaciones, `Basic`, percent, hex, escapes JSON, entidades HTML, gzip, `Range` | depurados o respuesta retenida (`g9_…`, `g10_…`, `g11_…`) |
| Gateway | SSRF: IPs especiales, IPv6 embebidas, rebinding, redirecciones | bloqueado |
| Gateway | sesión revocada, aprobación caducada o política endurecida durante la llamada | la respuesta se descarta (`g13_…`) |
| MCP | symlink a la identidad; oráculos de existencia; búsqueda por prefijo de nombres ocultos | cerrado (M5–M9) |
| Autorización | agente que se crea una sesión, aprueba sus solicitudes o edita el manifiesto tras la aprobación | rechazado |
| Backup | archivo forjado con triggers SQLite plantados | triggers eliminados; las sesiones siguen revocadas (V3) |
| Dispositivos | suplantación (id de otro dispositivo, firma propia), paquete para otro destinatario, reproducción, manipulación, remitente desconocido | rechazado sin escribir nada |
| REIN | un agente que intenta producción, crearse sesiones o aprobar | rechazado (35/35) |
| Fuzzing | `redact_forms`: invariante del gateway sobre 8 codificaciones, `scrub_json`, `parse_error` | 618.961 + 412.342 ejecuciones locales y 60 s por push en CI; 0 fallos de AEGIS |

## 11. Evidencia visual de Studio

- **Playwright:** 26 capturas del laboratorio de datos ficticios, con los 19 flujos
  operativos y el onboarding. Se guardan como artefactos de CI y en `lab/out/` (ignorado por
  git), porque muestran rutas locales de la máquina.
- **App nativa en Linux (Tauri + WebKitWebDriver + xvfb):**
  - capturas de las 12 rutas a través de la IPC real (artefacto `studio-evidence` del job
    `studio (linux, …)`);
  - una selección sin datos personales en `docs/evidence/1.1.0/studio/`; sus rutas son las del
    runner de CI.
- Studio nunca muestra valores. Los tests comprueban la ausencia de canarios en el texto y el
  DOM de cada vista.

## 12. Benchmarks antes y después

Mismas condiciones: misma máquina, el mismo día y el mismo laboratorio (1.000 servicios,
32.603 ocurrencias). Fuente: [`docs/benchmarks.md`](benchmarks.md).

| Métrica | 1.0.0 | 1.1.0 |
|---|---:|---:|
| Búsqueda (mediana) | 6,7 ms | 7,0 ms |
| Memoria de la CLI | 7,9 MiB | 8,2 MiB |
| Escaneo incremental sin cambios | 343 ms | 336 ms |
| Overhead del gateway por llamada | 1,36 ms | 1,15 ms |
| Gateway con 16 clientes | 1.019 llamadas/s, p95 19 ms | 4.078 llamadas/s, p95 5,1 ms |
| Memoria del gateway | 26,0 MiB | 24,2 MiB |
| Cadena de auditoría tras concurrencia | **rota** | válida |
| Auditoría por evento | 392 B (≈37 MiB por 100k eventos) | 392 B |
| Studio: proceso principal | 109,5 MiB | 111,0 MiB |
| Studio: principal + WebKit | — | 189,9 MiB |
| Studio: arranque hasta el proceso WebKit | — | 247 ms |
| Studio: bundle | 7,51 MiB | 11,46 MiB (enlaza el core completo para operar sin la CLI) |

El primer benchmark de 1.1 mostró una regresión: la mitad del throughput de 1.0. Se diagnosticó
y se corrigió: abrir el registro cuesta 0,6 ms y una llamada lo abría tres veces. No se
cachea nada por encima de SQLite.

## 13. Integraciones realmente certificadas

| Integración | Certificada contra | Real |
|---|---|---|
| Claude Code 2.1.337 (MCP) | el cliente real, en un home sintético | **sí** |
| Codex 0.172.0 (MCP) | el cliente real, en un home sintético | **sí** |
| SOPS + age | binarios reales fijados por SHA-256 | **sí** (es una herramienta local) |
| OpenBao KV v2 y leases dinámicos | servidor dev de OpenBao 2.7.3 + PostgreSQL 17 | pendiente externo |
| AWS SSM / Secrets Manager | moto 5.1.18 | pendiente externo |
| GitHub Actions, Cloudflare | mocks; sus secretos son de solo escritura | pendiente externo |
| REIN | orquestador sintético, 3 worktrees concurrentes | pendiente externo (REIN no se modificó) |
| PROXIMA | guía de adopción (§16) | pendiente externo (PROXIMA no se modificó) |
| Mac ↔ Lenovo | tres vaults locales independientes | pendiente con dos máquinas físicas |
| Gemini CLI, Cursor | solo tests de protocolo (no instalados) | pendiente externo |

## 14. Limitaciones y riesgos residuales

1. **No hay auditoría profesional externa.** AEGIS **no es apto para custodiar secretos
   críticos de producción** hasta que exista una.
2. **Modo mismo-usuario.**
   - No aísla: los marcadores de agente son un obstáculo, no una frontera.
   - Studio no puede impedir que un agente del mismo usuario maneje su interfaz gráfica.
   - Para agentes con acceso a algo importante, usa el modo de usuario separado con
     `require_isolation: true`.
3. **El modo de usuario separado en macOS** no está ejecutado.
4. **El backend keychain** no tiene tests automáticos.
5. **La depuración de respuestas cubre reflejos accidentales.** Un upstream malicioso que
   colabora con el agente siempre puede entregar la clave (T25).
6. **Los backups no están firmados** (age solo cifra).
7. **Dispositivos.**
   - Retirar un dispositivo no le hace olvidar lo que ya recibió: hay que rotar upstream.
   - Un home restaurado conserva la identidad de dispositivo con la que se hizo el backup.
   - Tras rotar la clave del vault, el destinatario de la tarjeta cambia y hay que volver a
     intercambiar las tarjetas.
8. **Leases de OpenBao:** tras un SIGKILL quedan pendientes hasta que se revocan o caduca su
   TTL.
9. **SOPS:** solo claves de primer nivel.
10. **El `hello` del plano de agentes** devuelve la ruta del home del custodio, para el
    diagnóstico del lado del agente.
11. **El puente de desarrollo de Studio** no reproduce las comprobaciones exclusivas de la
    IPC. Esas las certifica el WebDriver nativo.
12. **El escaneo incremental** reconstruye el grafo y el índice completos (unos 0,35 s).
13. **Studio no está firmado ni notarizado.** No se probó en Windows.

## 15. Commits y rama final

- **Rama:** `hardening/1.1.0`, publicada en `origin`. Al cierre de este informe no se había
  hecho merge, ni release, ni tag. *Actualización del 2026-12-07:* la rama está integrada en
  `main` y la versión se publica con el tag `v1.1.0` (`.github/workflows/release.yml`).
- **Volumen:** 31 commits atómicos sobre `f0060d5` hasta `d7c7cd3` (172 archivos, +18.195 / −1.581), más el commit de este
  informe.
- **Historial completo:** `git log --oneline f0060d5..hardening/1.1.0`.
- **Protección de rama:** las recomendaciones están en
  [`docs/repository-protection.md`](repository-protection.md). No se aplicaron, porque la
  misión no autorizaba cambiar la configuración administrativa.
- **CI final:** run 47596861151 sobre `d7c7cd3`, con 8/8 jobs en verde (sección 9). El commit de este informe solo cambia documentación.

## 16. Guía de adopción segura en PROXIMA

AEGIS se integra en PROXIMA por contrato, sin cambiar PROXIMA durante esta entrega. Orden
recomendado, de menor a mayor riesgo:

1. **Instalar en la Mac M5 en modo de usuario separado.** Usa
   `lab/isolation/setup-macos.sh`: léelo en modo plan y aplícalo como administrador. Pon
   `require_isolation: true` en la política. Comprueba la instalación con
   `aegis doctor --connect`.
2. **Hacer el inventario.** `aegis roots add` sobre los repositorios de PROXIMA y
   `aegis scan`. Solo se indexan metadatos y huellas: nada se mueve.
3. **Importar a mano, por secreto, y solo de desarrollo.** No hay migración automática. Para
   cada secreto:
   1. haz `aegis import dotenv … --dry-run`;
   2. revisa el resultado;
   3. importa con `--yes`.

   El archivo original no se modifica. Producción queda fuera hasta que exista una auditoría
   profesional.
4. **Escribir la política de agentes.**
   - Preautoriza las lecturas de metadatos y las operaciones de solo lectura de servicios
     concretos (`service_operations: [list_*, get_*]`).
   - Pon `require_approval: true` en todo lo que escriba o gaste.
   - Deniega producción a los agentes de forma explícita.
5. **Llamar a las APIs de modelos a través del gateway** (`aegis service apply`), en lugar de
   repartir claves en archivos `.env`.
6. **Integrar REIN siguiendo [`docs/rein-contract.md`](rein-contract.md).**
   - Crea una sesión por ejecución, con TTL no mayor que el timeout.
   - Revoca la sesión al terminar.
   - Guarda la auditoría por sesión.
   - El orquestador nunca aprueba.
7. **Lenovo.** Haz `aegis device` con concesiones de referencias de desarrollo concretas,
   nunca `*`. Revisa `device list` y revoca lo que no se use.
8. **Backups.**
   - Crea una identidad de recuperación en una máquina offline.
   - Haz `aegis backup --recipient` periódicos y `aegis backup --verify`.
   - Ensaya una restauración en un directorio vacío.
9. **Rotar upstream** cualquier credencial que haya estado en un `.env` en claro, en un
   dispositivo retirado o expuesta a un agente del mismo usuario.

## 17. Estado de preparación de AEGIS 1.1.0

**Listo para la revisión de la rama y para un uso piloto con secretos de desarrollo**, en modo
de usuario separado, en las máquinas del propio desarrollador. Se cumplen todos los criterios
de la Definition of Done que dependen del repositorio (ver `docs/certification.md`):

- los P0 están corregidos con tests;
- la rotación sobrevive a fallos;
- el aislamiento real está probado en Linux;
- la autorización es por referencia y por operación;
- la restauración es segura;
- MCP filtra por objeto;
- hay pruebas adversariales;
- Studio funciona como app nativa con sus flujos certificados;
- hay transferencia entre dispositivos, un contrato REIN reproducible, clientes MCP reales
  verificados y ninguna regresión de rendimiento.

**No está listo para custodiar secretos críticos de producción.** Para eso faltan:

- una auditoría profesional independiente;
- ejecutar el modo de usuario separado en macOS;
- certificar contra los proveedores reales, y contra REIN y PROXIMA reales, cuando se
  autoricen.

Estos pendientes son externos: no se pueden cerrar desde el repositorio sin autorización
adicional.
