# AEGIS 1.0.0: informe final de entrega

> Informe histórico de la versión 1.0.0. El estado actual está en [INFORME-1.1.0.md](INFORME-1.1.0.md).

Fecha: 2026-12-05. Las cifras de este informe salen de ejecuciones reales. Sus archivos de
evidencia están en `docs/evidence/` y se pueden reproducir con los comandos de
[certification.md](certification.md). **Este informe no es una auditoría independiente.**

## 1. Resumen ejecutivo

AEGIS es un gestor de secretos y configuración local-first, pensado para agentes, con licencia
Apache 2.0. Funciona de extremo a extremo con una CLI (`aegis`), un servidor MCP por STDIO, un
gateway que hace las llamadas a las APIs con la credencial del usuario (sin entregársela al
agente) y AEGIS Studio, una app de escritorio hecha con Tauri. Qué hace:

- encuentra secretos y configuración en tus repositorios y worktrees, y los indexa sin guardar
  sus valores;
- cifra los valores con age (ML-KEM-768 + X25519);
- resuelve referencias `aegis://` declaradas en `aegis.yaml`;
- aplica una política con denegación por defecto;
- deja que un agente use un servicio a través del gateway sin recibir nunca la credencial;
- registra todo en una auditoría encadenada por hash.

Todo esto se verificó con datos sintéticos:

- 109 tests en macOS y 104 en Linux aarch64;
- 10 tests de interfaz de Studio;
- el flujo E2E completo de 20 pasos;
- 624 canarios buscados en todos los artefactos, sin ninguna aparición;
- fuzzing con 4,49 M ejecuciones y 0 fallos;
- auditoría de dependencias y búsqueda de secretos en el repositorio, ambas limpias.

**Estado:** apto para uso de desarrollo y para evaluación. **No** está listo para proteger
secretos críticos de producción hasta que haya una auditoría externa y se resuelvan las
limitaciones de la §12.

## 2. Arquitectura definitiva

Es un monolito modular en Rust 2024 (ADR 0001) dividido en cuatro crates más Studio:

| Componente | Función |
|---|---|
| `aegis-core` | Discovery (13 tipos de archivo, worktrees, symlinks seguros). Registry en SQLite con FTS5 (solo metadatos y fingerprints HMAC). Vault age. Resolver de `aegis.yaml` y grafo de dependencias. Motor de políticas. Sesiones. Runtime injector (`run`, sin shell). Proveedores. Auditoría encadenada. Backup y restore. Redacción. |
| `aegis-gateway` | Broker por socket Unix 0600 con comprobación del UID del par. Arma la petición desde el manifiesto del servicio. Bloquea SSRF y rebinding, no sigue redirecciones, deja pasar solo ciertas cabeceras y borra la credencial de la respuesta (en crudo, base64, url-encoded o hex). Limita la tasa de peticiones y la concurrencia. |
| `aegis-mcp` | Servidor MCP por STDIO escrito a mano (ADR 0004), versión 2026-07-28 y handshake legado. 9 herramientas, ninguna devuelve valores: `secrets_search`, `secrets_describe`, `secrets_dependencies`, `secrets_validate_env`, `secrets_request_access`, `secrets_access_status`, `services_list`, `services_describe`, `services_invoke`. **No hay `get_secret` ni ejecución arbitraria.** |
| `aegis-cli` | `init`, `roots`, `scan`, `search`, `projects`, `describe`, `graph`, `findings`, `secret`, `import`, `bind`, `validate`, `example`, `run`, `providers`, `key`, `backup`, `restore`, `session`, `access`, `policy`, `service`, `gateway`, `mcp`, `audit`, `completions` |
| `studio/` | Tauri 2.13 con React. 9 vistas: Overview, Search, Projects, Secret Explorer, Graph, Providers, Agent Sessions, Audit y Settings. Nunca muestra valores. |

Los diagramas y el detalle están en [ARCHITECTURE.md](../ARCHITECTURE.md). Las amenazas
T1–T38 y los supuestos A1–A4 están en [THREAT_MODEL.md](../THREAT_MODEL.md).

## 3. Funcionalidades implementadas

**Inventario**

- Discovery incremental y búsqueda FTS.
- Procedencia de cada secreto: ubicaciones, grupos de valor y proveedores.
- Grafo de impacto y detección de colisiones y conflictos.
- Hallazgos (findings).

**Vault**

- Importación cifrada que nunca borra el original.
- Versiones, metadatos y namespaces.

**Configuración**

- Resolver de `aegis.yaml` con imports, alias y entornos.
- Detecta ciclos y referencias rotas. Nunca usa el valor de otro entorno como respaldo.
- Genera `.env.example`.

**Runtime**

- `aegis run` inyecta los valores en el proceso hijo sin pasar por un shell y rechaza entornos
  de agente.
- `--dry-run` muestra qué se inyectaría.

**Proveedores**

- vault, dotenv y SOPS (solo metadatos).
- AWS SSM y Secrets Manager con el SDK oficial.
- GitHub Actions y Cloudflare Workers (write-only en origen).
- OpenBao KV v2.
- La matriz de capacidades de cada uno se consulta con `providers caps`.

**Acceso de agentes**

- Política versionada con hash anclado y suite de tests (`policy test`).
- Sesiones con alcance, TTL y revocación.
- Solicitudes de acceso con aprobación humana.
- Servicios declarativos y gateway.

**Operación**

- Backup cifrado y restore en una instalación limpia.
- Exportación de la identidad protegida con passphrase.
- `audit verify`.
- `doctor` informa del nivel de aislamiento.
- Completions para shells.

## 4. Decisiones técnicas relevantes (ADR 0001–0010)

1. Monolito modular en Rust.
2. Biblioteca `age` en lugar del binario `sops`.
3. SQLite para metadatos y grafo.
4. MCP escrito a mano.
5. Gateway como broker en socket Unix.
6. Identidad: archivo 0600 o Keychain.
7. Modelo de política con denegación por defecto y operaciones sensibles que siempre exigen
   un allow explícito.
8. Studio con Tauri y React.
9. Parser YAML `serde_norway`.
10. Cadena de suministro (cargo-deny, gitleaks, fuzz) y MSRV 1.94. Subir el MSRV fue
    necesario para salir de versiones vulnerables del SDK de AWS.

Los documentos completos están en `docs/adr/`.

## 5. Estructura del repositorio

```
crates/{aegis-core,aegis-gateway,aegis-mcp,aegis-cli}   18.031 líneas Rust
studio/ (src React + src-tauri)                         frontend ≈1.060 líneas
lab/      laboratorio sintético, mocks loopback, e2e.sh, bench.py, agente MCP de prueba
fuzz/     5 objetivos cargo-fuzz
schemas/  JSON Schema de manifiesto, política y servicio
examples/ aegis.yaml, política con tests, servicios, proveedores, configuración de clientes MCP
docs/     specs, guías, ADR, certificación, benchmarks, evidence/
scripts/  package.sh, build-linux.sh, third_party.py, gen_cli_docs.py
.github/workflows/ci.yml
```

El repositorio tiene 196 archivos versionados.

## 6. Resultados reales de pruebas

| Prueba | Resultado |
|---|---|
| `cargo test --workspace --features aegis-cli/aws` (macOS, re-ejecutado al cierre) | **109 ok, 0 fallos**: core 61, hardening 4, examples 5, CLI 13, gateway 14, MCP 12 |
| Linux aarch64 (Docker `rust:1.94-bookworm`) | **104 ok, 0 fallos**, antes de que existieran los 5 tests de examples (`evidence/linux-tests-2026-12-05.txt`) |
| Playwright (Studio) | **10/10**, con comprobación de canarios en el DOM de cada vista |
| `lab/e2e.sh` | **E2E PASSED (20 steps)** (`evidence/e2e/`) |
| Barrido de canarios | **624 canarios, 0 apariciones** en registry, vault, audit, transcripción MCP, log del gateway, backup y exportación de identidad |
| proptest | los parsers de dotenv y del manifiesto no entran en pánico |
| fmt y clippy `-D warnings` | limpios |

## 7. Resultados de auditoría de seguridad

| Comprobación | Resultado |
|---|---|
| `cargo deny check` (workspace y crate de Studio) | advisories, bans, licenses y sources: ok. Se ignoran 5 avisos que solo dicen "sin mantenimiento", cada uno con su motivo (ADR 0010). |
| `npm audit` | 0 vulnerabilidades |
| `gitleaks git` y `gitleaks dir` | sin fugas. El allowlist cubre solo canarios y fixtures sintéticos. |
| Fuzzing | 5 objetivos × 120 s: 4,49 M ejecuciones, 0 fallos. El objetivo `redact` comprueba que no sobrevive ningún secreto en crudo. |
| Revisión del modelo de amenazas | Cada amenaza T1–T38 tiene su test asociado. Se corrigieron afirmaciones que no se sostenían (ver §12). |

Durante el hardening se corrigieron estos problemas:

- 7 vulnerabilidades heredadas del conector AWS. Se resolvieron con `default-features = false`
  y el nuevo MSRV.
- quick-xml y time en Studio.
- `mcp --token-file` ahora rechaza archivos legibles por el grupo o por otros usuarios. Tiene
  un test.

## 8. Benchmarks

Datos: `evidence/bench-2026-12-05.json`. El laboratorio tenía 1.000 servicios, 6.298 archivos y
4.057 dotenv.

| Operación | Resultado |
|---|---|
| Arranque de la CLI | ≈6 ms |
| Scan inicial | 1.139 ms |
| Scan incremental | 0,37–0,39 s |
| `search` | ≈6,4 ms |
| `validate` | 9 ms |
| MCP search, en sesión persistente | 6,3 ms |
| Llamada por el gateway | 2,04 ms, de los cuales 1,5 ms son overhead frente a una llamada directa |
| Bundle de Studio | 7,51 MiB |
| RSS de Studio | 109,5 MiB, medido sobre el build anterior con Tauri 2.11 |

## 9. Evidencia visual

`lab/e2e.sh` generó 13 capturas de Studio, una por vista y estado, incluida la revocación de
una sesión. Están en `lab/out/evidence/screenshots/`. **No se versionaron** porque muestran
rutas locales con el nombre de usuario. Se regeneran ejecutando `lab/e2e.sh`. La evidencia
textual (un archivo por paso, la transcripción MCP en JSONL y el log del gateway) sí está en
`docs/evidence/e2e/`, con las rutas saneadas.

## 10. Artefactos generados

Están en `dist/` (ignorado por git) y se pueden verificar con `shasum -a 256 -c SHA256SUMS`:

```
218eae46ab7937f70a08ab74de3cd48ec900ebbf75e39bad13b3bf39d57b6983  aegis-1.0.0-aarch64-apple-darwin.tar.gz
d6f1045ea4cfd217cc65910107bccd92ef001f22b37cf334ce3af07051441a42  aegis-1.0.0-aarch64-unknown-linux-gnu.tar.gz
574adf91c29d54440abe25c7bde263c84d24ab450f1b6088a7f927b2475c2923  AEGIS-Studio-1.0.0-aarch64-apple-darwin.app.zip
```

Además se generaron:

- completions para bash, zsh y fish;
- `THIRD_PARTY_NOTICES.md`, con 698 crates y 142 paquetes npm;
- `docs/cli-reference.md`, generada desde el binario.

## 11. Commits locales

Todo está en la rama `main`, solo en local. No se hizo ningún push ni se publicó nada.

```
2c4ccc3 docs,release: full documentation, schemas, examples, CI, benchmarks, packaging, certification evidence
53f5dc3 chore(security): cargo-deny, gitleaks config, fuzz targets, MSRV 1.94; fix advisories
7f1f2d6 feat(studio): Tauri 2 desktop shell, refined views, Playwright UI tests; discovery hardening tests
3d7c0af feat(lab,studio): synthetic certification lab, loopback mocks, MCP test agent, 20-step e2e; Studio frontend scaffold
f39024d feat(cli): full aegis CLI (...) with integration tests
a689921 feat(mcp): stdio MCP server (2026-07-28 stateless + legacy handshake), 9 metadata/brokered tools, output guard, audit
8bf67df feat(gateway): unix-socket credential broker with SSRF guard, allowlists, scrubbing, rate limits; core ops and backup
b426ae0 feat(core): resolver, policy, sessions, audit chain, runtime injector, services, provider adapters
dbda24c chore: workspace, threat model, ADRs, core registry/discovery/vault foundations
```

## 12. Limitaciones y riesgos residuales

1. **No hubo auditoría independiente.** Las mismas personas escribieron el código y los tests,
   así que es probable que compartan puntos ciegos.
2. **Aislamiento del mismo usuario.** Con el backend de archivo, cualquier proceso que corra
   como tu usuario puede leer la identidad. Las protecciones frente a agentes solo son
   obstáculos. El modo de gateway con un usuario separado existe en la biblioteca, pero la CLI
   v1 no lo expone.
3. Los tests automáticos no ejercitan el backend de **Keychain**.
4. Los **proveedores cloud** solo se probaron contra mocks en loopback. No hay escrituras,
   rotaciones ni borrados remotos. Las credenciales dinámicas de OpenBao solo existen a nivel
   de biblioteca.
5. **SOPS:** solo se leen metadatos, no valores.
6. Las **configuraciones para clientes MCP** (Claude Code, Codex) no se probaron contra esos
   clientes reales.
7. **Studio:** los tests usan el puente de desarrollo, no la IPC de Tauri. No se midió el
   tiempo hasta el primer pintado. La app no está firmada ni notarizada.
8. **Plataformas:** solo macOS arm64 y Linux aarch64. No se probaron x86_64, Windows ni Linux
   Secret Service.
9. El **CI** está escrito, pero nunca se ejecutó porque no hay repositorio remoto.
10. **Higiene de memoria:** es de mejor esfuerzo (`zeroize` y `RLIMIT_CORE=0`).
11. El scan incremental **reconstruye completos el grafo y el índice FTS**.
12. `keys/scan.key` está guardado sin cifrar (T38).
13. **Nombre:** `aegis`, `aegis-cli` y `aegis-core` ya están ocupados en crates.io, y `aegis`
    también en npm. `aegis-secrets` está libre. La URL del repositorio es un marcador de
    posición (ver `docs/naming.md`).

## 13. Instrucciones de instalación

```bash
# Desde el tarball (macOS arm64 o Linux aarch64)
shasum -a 256 -c SHA256SUMS
tar xzf aegis-1.0.0-<target>.tar.gz && install -m 0755 aegis ~/.local/bin/
# Desde el código fuente (Rust ≥ 1.94)
cargo install --path crates/aegis-cli --features aws
aegis init && aegis doctor
```

Studio: descomprime el `.app.zip`. La app no está firmada, así que macOS pedirá aprobación la
primera vez. La guía completa está en [install.md](install.md).

## 14. Estado de preparación para release

| Criterio | Estado |
|---|---|
| Funcional de extremo a extremo con evidencia | ✅ |
| Tests, lint, auditoría de dependencias y búsqueda de secretos | ✅ en local |
| Documentación, esquemas y ejemplos | ✅ |
| Binarios con checksums | ✅ arm64; ❌ firma y notarización |
| CI ejecutado | ❌ |
| Auditoría externa | ❌ |
| Nombre y registro de paquetes resueltos | ❌ |
| Publicación (repositorio, release, paquetes) | ❌ no se hizo; requiere tu autorización |

**Veredicto:** release candidate para uso de desarrollo. No apto para secretos críticos de
producción.

## 15. Guía de adopción posterior en proyectos reales

Se recomienda adoptarlo por fases, de forma controlada y reversible:

1. **Solo lectura.** `aegis init`, `roots add <repo>`, `scan`, `findings` y `graph`. El
   registry solo guarda metadatos. Revisa `aegis doctor` y elige el backend de Keychain.
2. **Un proyecto piloto, en desarrollo.**
   - Importa con `aegis import dotenv`. Los archivos originales no se tocan.
   - Declara `aegis.yaml`, ejecuta `validate` y usa `aegis run -- <cmd>`.
   - Mantén el `.env` original como respaldo hasta que estés seguro.
3. **Agentes.**
   - Aplica una política basada en `examples/policy.yaml` y pásala por su suite con
     `policy test`.
   - Declara servicios con operaciones mínimas, credenciales de solo lectura en el proveedor y
     `require_approval` para las escrituras.
   - Sesiones cortas.
   - Configura el cliente MCP con `--token-file` en modo 0600.
4. **Proveedores remotos.** Usa una IAM o un token de solo lectura (`providers check`, luego
   `sync`). Solo se leen metadatos.
5. **Operación.**
   - `backup` periódico y una prueba de `restore` en otra instalación de AEGIS.
   - `audit verify` en tu rutina.
   - Guarda la identidad de recuperación fuera del equipo.
6. **Antes de usarlo en producción:**
   - auditoría externa;
   - ejecutar el CI;
   - firmar los binarios;
   - modo de usuario separado o Keychain;
   - no marcar servicios `sensitivity: high` mientras el aislamiento sea `none`.

La guía detallada está en [agent-integration.md](agent-integration.md),
[migration-dotenv.md](migration-dotenv.md) y [rein-contract.md](rein-contract.md). REIN no se
modificó.
