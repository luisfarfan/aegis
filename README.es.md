<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo/aegis-horizontal-dark.svg">
  <img src="brand/logo/aegis-horizontal.svg" alt="AEGIS" height="72">
</picture>
</h1>

### Tus agentes de IA usan tus APIs. Nunca ven tus claves.

**Un gestor de secretos y configuración local-first, pensado para la era de los agentes de código.**

[![CI](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml)
![Versión](https://img.shields.io/badge/versi%C3%B3n-1.1.0-2b6cb0)
![Licencia](https://img.shields.io/badge/licencia-Apache--2.0-green)
![Rust](https://img.shields.io/badge/rust-%E2%89%A51.94-orange)
![Plataformas](https://img.shields.io/badge/plataformas-macOS%20%7C%20Linux-lightgrey)
![MCP](https://img.shields.io/badge/MCP-2026--07--28-8a2be2)

[🇬🇧 English](README.md) · 🇪🇸 Español

<img src="docs/evidence/2.2.0/studio-native/liquid-glass-light-overview.png" alt="Vista general de AEGIS Studio" width="820">

</div>

---

## 🤔 El problema

Tus archivos `.env` están repartidos por decenas de repos y worktrees, y la misma clave de
Stripe vive con tres nombres distintos. Ahora, además, un agente de código con shell trabaja en
esas carpetas: basta un `cat .env` para que tu clave de producción acabe en una conversación.

La mayoría de los gestores de secretos suponen dos cosas: que ya sabes dónde están tus secretos
y que solo los usan personas. **AEGIS no supone ninguna de las dos.**

## ✨ Qué hace AEGIS

| | |
|---|---|
| 🔍 **Descubrir** | Recorre las carpetas que autorices y construye un inventario de **nombres, ubicaciones y relaciones**: proyectos, worktrees de git, `.env`, compose, workflows de CI, Terraform, CDK, Wrangler y configuraciones MCP. Nunca indexa valores. |
| 🧠 **Entender** | ¿Quién usa `STRIPE_SECRET_KEY`? ¿Qué proyectos copian el mismo valor con otro nombre? ¿Qué referencias no apuntan a nada? La búsqueda y el grafo de dependencias responden en milisegundos. |
| 🔐 **Proteger** | Importa los valores a un vault local cifrado con [age](https://age-encryption.org), en modo híbrido post-cuántico. Tus archivos originales no se tocan. |
| 🧩 **Configurar** | Cada proyecto declara lo que necesita en `aegis.yaml`, con referencias `aegis://`. Nunca se cae de desarrollo a producción en silencio. |
| ▶️ **Ejecutar** | `aegis run -- npm start` inyecta exactamente las variables correctas en un proceso, sin shell y sin filtrar el entorno del padre. |
| 🤖 **Intermediar** | Los agentes llaman a las APIs por **MCP**. El gateway de AEGIS añade la credencial, bloquea SSRF y borra cualquier eco de la clave. **El agente nunca la recibe.** |
| ⚖️ **Gobernar** | Política de denegación por defecto, sesiones cortas y revocables, aprobación humana por operación y una auditoría encadenada por hash. |
| 💻 **Studio** | Una app de escritorio nativa en Rust (GPUI + PRISM, sin WebView) para hacer todo esto de forma visual. Los valores quedan sellados; solo los muestras tú, 30 s. |

## 🔄 Cómo funciona

```text
        👤 tú                                      🤖 agente de IA (Claude Code, Codex, …)
          │                                              │  MCP
   CLI aegis / AEGIS Studio                         aegis mcp   ← solo metadatos, sin get_secret
          │                                              │  services_invoke
 ┌────────┴─────────────────┐                 ┌──────────┴───────────┐
 │ 🗂️  registro (SQLite)     │◄── política ──►│ 🚪 gateway de aegis   │──► 🌐 API externa
 │ nombres · grafo · audit. │    sesiones     │ añade la credencial  │   (la clave se añade
 └────────┬─────────────────┘                 └──────────────────────┘    aquí y se borra al volver)
          │
  🔒 vault/ (valores cifrados con age; identidad en el Keychain o en un archivo 0600)
```

## 🚀 Empieza en 5 minutos

### 1. Instala e inicializa

```bash
brew install luisfarfan/tools/aegis        # macOS; otras formas: docs/install.md
brew install --cask luisfarfan/tools/aegis-studio   # app de escritorio (opcional)
aegis init                                 # crea la identidad de tu vault
aegis roots add ~/code                     # autoriza una carpeta ($HOME y / se rechazan)
aegis scan                                 # encuentra todo; los valores nunca se indexan
```

Mantente al día con `aegis self check` (¿hay una versión nueva?), `brew upgrade luisfarfan/tools/aegis`
o `aegis self update` (instalaciones standalone, verificadas, con `aegis self rollback`) y
`aegis doctor` (versiones de la CLI, el servicio gateway, el helper de presencia y Studio).
Estos comandos nunca tocan el vault; desinstalar lo conserva ([install.md](docs/install.md)).

### 2. Explora lo que tienes

```bash
aegis status                               # proyectos, variables y credenciales encontradas
aegis search stripe                        # búsqueda de texto completo en todo
aegis describe STRIPE_SECRET_KEY           # dónde se define, quién la usa y sus copias
aegis security                             # fugas, duplicados, conflictos y referencias rotas
```

### 3. Saca un proyecto de los `.env` en texto plano

```bash
aegis import dotenv apps/api/.env --namespace payments --env development --dry-run   # primero, una vista previa
aegis import dotenv apps/api/.env --namespace payments --env development --yes       # el archivo no se modifica
aegis bind STRIPE_SECRET_KEY aegis://payments/development/stripe-secret-key
aegis secret share payments --with <proyecto>   # solo si el proyecto no se llama `payments`
aegis validate                             # ¿se resuelven todas las referencias?
aegis run -- npm run dev                   # 🎉 tu app recibe su configuración y no queda nada en claro en disco
```

### 4. Deja que un agente de IA use tus APIs con seguridad

```bash
aegis policy apply examples/policy.yaml                # qué pueden hacer los agentes
aegis service apply examples/services/openai.yaml      # una API que el agente puede llamar
aegis secret put aegis://shared/any/openai/api-key     # pega la clave cuando la pida (no se muestra)
aegis gateway serve &                                  # el intermediario de credenciales
umask 077; mkdir -p ~/.config/aegis
aegis session create --agent claude-code --ttl 2h --env development > ~/.config/aegis/claude-code.token
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token   # el agente ve servicios, nunca claves
```

Si el agente necesita algo que la política reserva para revisión, lo pide. Tú apruebas **una
sola operación, por tiempo limitado**:

```bash
aegis access list
aegis access approve req_123 --ttl 15m
```

## 🤖 Qué puede (y qué no puede) hacer un agente

| ✅ Puede | ❌ No puede |
|---|---|
| Buscar nombres, referencias y proyectos | Leer el valor de un secreto: esa herramienta no existe |
| Comprobar que la configuración de su proyecto está completa | Ejecutar comandos arbitrarios con secretos |
| Llamar a las operaciones de API declaradas, a través del gateway | Ver la credencial, ni siquiera si la API la devuelve en la respuesta |
| Ejecutar comandos **aprobados por una persona** (p. ej. `npm test`) | Crearse su propia sesión ni aprobar sus propias solicitudes |
| Pedir acceso a una persona | Llegar a producción, salvo que la política lo permita |

Cada llamada queda en la auditoría, asociada a su sesión. El listado de herramientas y la
búsqueda se verificaron con los clientes reales **Claude Code** y **Codex**.

## 🧰 Funcionalidades de un vistazo

- 🔎 **13 tipos de archivo descubiertos**: dotenv, `aegis.yaml`, compose, Dockerfile,
  configuraciones MCP, Terraform, CDK, workflows de CI, Wrangler, SOPS, código fuente y más.
- 🔌 **Proveedores**: dotenv, SOPS, AWS SSM y Secrets Manager, GitHub Actions, Cloudflare
  Workers y OpenBao (KV y leases dinámicos). Cada uno declara con honestidad lo que puede hacer.
- 🧱 **Aislamiento por usuario separado**: los agentes corren como otro usuario del sistema y solo
  llegan a AEGIS por un socket. Es el kernel el que los mantiene lejos del vault.
- 🔁 **Rotación de claves resistente a caídas**: sobrevive a que la maten en cualquier paso.
- 💾 **Backups cifrados**, con claves de recuperación independientes. Restaurar nunca devuelve
  permisos antiguos.
- 📱 **Transferencia entre dispositivos**: mueve los secretos de desarrollo que elijas entre tus
  portátiles, en paquetes cifrados y firmados. Nada se sincroniza solo.
- 🧭 **Contrato para orquestadores**: un flujo estable para herramientas que ejecutan agentes en
  worktrees ([contrato REIN](docs/rein-contract.md)).
- 🧾 **`--json` en todos los comandos**, códigos de salida tipados y autocompletado de shell.

## 🖥️ AEGIS Studio

<table>
<tr>
<td><img src="docs/evidence/2.2.0/studio-native/liquid-glass-light-secrets.png" alt="Secretos"></td>
<td><img src="docs/evidence/2.2.0/studio-native/liquid-glass-dark-graph.png" alt="Grafo de dependencias"></td>
</tr>
<tr>
<td align="center">🔑 Los secretos quedan sellados</td>
<td align="center">🕸️ Grafo de dependencias</td>
</tr>
<tr>
<td><img src="docs/evidence/2.2.0/studio-native/liquid-glass-dark-agents.png" alt="Solicitudes de agentes"></td>
<td><img src="docs/evidence/2.2.0/studio-native/material-light-overview.png" alt="Vista general (Material Expressive)"></td>
</tr>
<tr>
<td align="center">🤖 Aprueba las solicitudes de los agentes operación por operación</td>
<td align="center">🎨 Cuatro lenguajes visuales, claro y oscuro</td>
</tr>
</table>

```bash
scripts/package-studio.sh    # compila studio/target/bundle/AEGIS Studio.app
```

## ⚡ Rendimiento

Medido en un laboratorio sintético de 1.000 servicios y 32.603 variables indexadas:

| | |
|---|---:|
| 🔎 Búsqueda | **~7 ms** |
| 🔄 Re-escaneo incremental | **~0,35 s** |
| 🚪 Coste añadido del gateway por llamada | **~1,2 ms** |
| 🏎️ Gateway con 16 agentes concurrentes | **más de 4.000 llamadas/s** |
| 🪶 Memoria de la CLI | **~8 MiB** |

Los detalles están en [benchmarks](docs/benchmarks.md).

## ⚠️ Estado, con honestidad

La **v1.1.0** se endureció tras una revisión independiente hecha por agentes de IA y está
certificada en un laboratorio sintético. Su CI cubre Linux, macOS, aislamiento real entre usuarios
del sistema, proveedores, Studio y fuzzing.

> **No ha pasado una auditoría de seguridad profesional externa.** Todavía no uses AEGIS como única
> protección de secretos críticos de producción. En el modo por defecto, con el mismo usuario, un
> agente con shell puede leer todo lo que tu usuario puede leer. Para un aislamiento real, usa el
> [modo de usuario separado](docs/isolation.md). Lee el [modelo de amenazas](THREAT_MODEL.md).

## 📚 Documentación

La documentación técnica está en inglés. El informe de la versión está en español.

| | |
|---|---|
| 🏁 Primeros pasos | [Instalación](docs/install.md) · [Referencia de la CLI](docs/cli-reference.md) · [Migrar desde dotenv](docs/migration-dotenv.md) |
| 🤖 Agentes | [Integración de agentes](docs/agent-integration.md) · [Servidor MCP](docs/mcp.md) · [Aislamiento](docs/isolation.md) · [Contrato REIN](docs/rein-contract.md) |
| 📐 Especificaciones | [aegis.yaml](docs/manifest-spec.md) · [Política](docs/policy-spec.md) · [Servicios](docs/service-spec.md) · [Proveedores](docs/adapters.md) · [Esquemas JSON](schemas/) |
| 🛟 Operación | [Backup y recuperación](docs/backup-recovery.md) · [Dispositivos](docs/devices.md) |
| 🏛️ Diseño | [Arquitectura](ARCHITECTURE.md) · [Modelo de amenazas](THREAT_MODEL.md) · [ADRs](docs/adr/) · [Política de seguridad](SECURITY.md) |
| ✅ Calidad | [Certificación](docs/certification.md) · [Hallazgos 1.1.0](docs/audit/1.1.0-findings.md) · [Benchmarks](docs/benchmarks.md) · 📝 [Informe 1.1.0](docs/INFORME-1.1.0.md) |

## 🛠️ Compilar desde el código

Necesitas Rust ≥ 1.94 (Studio fija su propio toolchain en `studio/rust-toolchain.toml`).

```bash
cargo build --release -p aegis-cli --features aws      # → target/release/aegis
cargo test --workspace --features aegis-cli/aws        # la batería de tests
lab/e2e.sh                                              # la certificación de extremo a extremo, en 20 pasos
```

## 📄 Licencia

Apache-2.0. Consulta [LICENSE](LICENSE) y los [avisos de terceros](THIRD_PARTY_NOTICES.md).

<div align="center">

**AEGIS: deja que los agentes hagan el trabajo, sin entregarles las llaves.**

</div>
