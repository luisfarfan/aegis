<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo/aegis-horizontal-dark.svg">
  <img src="brand/logo/aegis-horizontal.svg" alt="AEGIS" height="76">
</picture>
</h1>

### Da acceso a tus agentes. No tus secretos.

Un gestor local de secretos y configuración para quienes trabajan con agentes de código.<br>
Los agentes llaman a tus API a través de AEGIS. La clave se queda en AEGIS.

[![Versión](https://img.shields.io/github/v/release/luisfarfan/aegis?label=versi%C3%B3n&color=A9733A)](https://github.com/luisfarfan/aegis/releases/latest)
[![CI](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml)
[![Licencia](https://img.shields.io/github/license/luisfarfan/aegis?label=licencia&color=A9733A)](LICENSE)
![Plataformas](https://img.shields.io/badge/plataformas-macOS%20%7C%20Linux-A9733A)

[**Instalación**](#instalación) · [**Primeros pasos**](#primeros-pasos) · [**Cómo funciona**](#cómo-usa-un-agente-una-clave-que-nunca-recibe) · [**Seguridad**](#estado-de-seguridad) · [**Documentación**](#documentación) · [**Versiones**](https://github.com/luisfarfan/aegis/releases)

[English](README.md) · Español

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/overview-dark.webp">
  <img src="docs/assets/readme/overview-light.webp" alt="AEGIS Studio, vista general: proyectos, variables y hallazgos de un laboratorio sintético" width="100%">
</picture>

<sub>AEGIS Studio. Todas las capturas muestran un laboratorio sintético; en ninguna aparece un secreto real.</sub>

</div>

## Por qué ya no basta con un vault

Un gestor de secretos clásico guarda un valor hasta que alguien lo pide, y entonces lo entrega. Eso funcionaba cuando
quien lo pedía eras tú. Un agente de código tiene una shell, trabaja en la carpeta donde vive tu `.env` y deja en una
conversación lo que lee. Cuando ya tiene la clave, el vault no puede hacer nada más.

Y hay un problema anterior: tus secretos todavía no están en el vault. Están repartidos por decenas de repositorios y
worktrees, y la misma clave tiene tres nombres.

AEGIS empieza por ahí. Encuentra lo que ya tienes y después deja que los agentes **usen** una credencial sin
**recibirla**.

## Qué hace

| | |
| --- | --- |
| **Encuentra lo que tienes** | Recorre las carpetas que autorizas: `.env`, Compose, workflows de CI, Terraform, CDK, Wrangler, configuraciones MCP y más. Indexa nombres, lugares y relaciones, nunca valores. |
| **Muestra lo que está mal** | El mismo valor con varios nombres, un nombre con valores en conflicto, referencias que no llevan a nada, credenciales en claro. |
| **Guarda los valores cifrados** | Un vault local cifrado con [age](https://age-encryption.org), híbrido poscuántico por defecto. Al importar, tus archivos originales no se tocan. |
| **Declara la configuración** | Cada proyecto enumera lo que necesita en `aegis.yaml`. Si falta un valor de desarrollo, nunca se usa el de producción en silencio. |
| **Inyecta, y nada más** | `aegis run -- npm start` da a un proceso exactamente sus variables, sin shell y sin todo tu entorno. |
| **Llama a las API por el agente** | Por MCP, el agente nombra un servicio y una operación. AEGIS aplica la política, añade la clave, llama a la API y limpia la respuesta. |
| **Te deja al mando** | Todo denegado por defecto, sesiones cortas que puedes revocar, aprobación de una operación cada vez y una auditoría encadenada por hash. |

## Cómo usa un agente una clave que nunca recibe

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/gateway-es-dark.svg">
  <img src="docs/assets/readme/gateway-es-light.svg" alt="El agente habla MCP con aegis mcp, que no tiene ninguna herramienta para leer secretos. El gateway de AEGIS comprueba la sesión, la política y la aprobación, añade la credencial del vault, llama al host fijo de la API, limpia la respuesta y registra la llamada" width="100%">
</picture>

| Un agente puede | Un agente no puede, con las herramientas MCP |
| --- | --- |
| Buscar nombres, referencias y proyectos | Leer un valor: esa herramienta no existe |
| Comprobar que la configuración de su proyecto está completa | Ver una clave que la API devuelva por accidente: se borran las codificaciones conocidas |
| Llamar a las operaciones que declaraste | Elegir la URL: cada servicio tiene un host fijo |
| Ejecutar un comando que aprobó una persona, como `npm test` | Abrir su propia sesión o aprobar su propia solicitud |
| Pedir acceso a una persona | Llegar a producción, salvo que tu política lo permita |

En el modo de mismo usuario, un agente con shell puede saltarse la comprobación de la CLI de que quien pide es una persona. Y una
API que transforme la clave antes de devolverla puede burlar el borrado. El [modelo de amenazas](THREAT_MODEL.md) trata ambos casos.

## AEGIS Studio

El mismo motor en una app de escritorio nativa: Rust, GPUI y [PRISM UI](https://github.com/luisfarfan/prism-ui), sin
WebView. Los valores quedan sellados hasta que pides ver uno.

<table>
<tr>
<td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/secrets-dark.webp"><img src="docs/assets/readme/secrets-light.webp" alt="Secretos: referencias, su entorno y su origen, con los valores sellados"></picture><br><sub><b>Secretos.</b> Referencias y dónde se guardan, con los valores sellados.</sub></td>
<td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/graph-dark.webp"><img src="docs/assets/readme/graph-light.webp" alt="Grafo de dependencias: proyectos y los nombres de variables que comparten"></picture><br><sub><b>Dependencias.</b> Cómo se conectan los proyectos y los nombres de variables.</sub></td>
</tr>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/agents-dark.webp"><img src="docs/assets/readme/agents-light.webp" alt="Agentes: sesiones y solicitudes pendientes de aprobación"></picture><br><sub><b>Agentes.</b> Sesiones, y solicitudes que te esperan.</sub></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/policy-dark.webp"><img src="docs/assets/readme/policy-light.webp" alt="Política: qué puede hacer cada agente"></picture><br><sub><b>Permisos.</b> Qué pueden hacer los agentes, y dónde.</sub></td>
</tr>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/audit-dark.webp"><img src="docs/assets/readme/audit-light.webp" alt="Auditoría: 60 eventos con quién, acción, objetivo y resultado, y la cadena de hashes verificada"></picture><br><sub><b>Auditoría.</b> Quién hizo qué, en una cadena de hashes verificada.</sub></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/preferences-dark.webp"><img src="docs/assets/readme/preferences-light.webp" alt="Preferencias: apariencia y comportamiento de Studio"></picture><br><sub><b>Configuración.</b> Cuatro lenguajes visuales, en claro u oscuro.</sub></td>
</tr>
</table>

## Instalación

```bash
# macOS, Apple silicon
brew install luisfarfan/tools/aegis
brew install --cask luisfarfan/tools/aegis-studio   # la app de escritorio, opcional
```

En Linux (x86_64 o arm64, glibc 2.36 o posterior), descarga el archivo de la
[última versión](https://github.com/luisfarfan/aegis/releases/latest). [docs/install.md](docs/install.md) explica cómo
verificar su checksum y la atestación de su compilación. `aegis self check` te avisa cuando hay una versión nueva.
Desinstalar conserva tu vault.

## Primeros pasos

**Mira lo que tienes.** Los valores nunca se indexan.

```bash
aegis init                        # tu vault y su identidad
aegis roots add ~/code            # autoriza una carpeta ($HOME y / se rechazan)
aegis scan
aegis status
aegis describe STRIPE_SECRET_KEY  # dónde se define, quién la usa, sus copias
aegis security                    # fugas, duplicados, conflictos, referencias rotas
```

**Saca un proyecto de los `.env` en claro.** Desde la carpeta del proyecto:

```bash
aegis import dotenv .env --namespace payments --env development --dry-run   # vista previa
aegis import dotenv .env --namespace payments --env development --yes       # .env queda como estaba
aegis bind STRIPE_SECRET_KEY aegis://payments/development/stripe-secret-key
aegis validate                    # ¿se resuelven todas las referencias?
aegis run -- npm run dev
```

Si el proyecto no se llama `payments`, comparte antes el espacio de nombres con él:
`aegis secret share payments --with <proyecto>`.

**Deja que los agentes trabajen en tus proyectos.** Una vez para todos; después un agente corre cualquier comando
con los valores de desarrollo, en cualquier worktree:

```bash
aegis client add claude-code          # o codex: una vez por máquina
aegis owner setup ~/code --dry-run    # el plan, por nombre
aegis owner setup ~/code              # los aegis.yaml, los valores de tus .env locales y el acceso
```

Los agentes ya pueden usar `aegis run -- npm test`. Deja fuera los proyectos cuyo `.env` tenga credenciales de
producción con `--skip <proyecto>`. Para uno solo: `aegis project init`, `aegis owner fill`, `aegis owner allow`.

**Deja que un agente use una API sin la clave.** Los [ejemplos](examples) traen la política y el servicio:

```bash
aegis policy apply examples/policy.yaml
aegis service apply examples/services/openai.yaml
aegis secret put aegis://shared/any/openai/api-key    # pega la clave cuando la pida
aegis gateway serve &

umask 077; mkdir -p ~/.config/aegis
aegis session create --agent claude-code --ttl 2h --env development > ~/.config/aegis/claude-code.token
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token
```

Cuando la política pide una persona, el agente espera. Apruebas una operación por tiempo limitado, aquí o en Studio:

```bash
aegis access list
aegis access approve req_123 --ttl 15m
```

## Proveedores y aislamiento

AEGIS trabaja con dotenv, SOPS, AWS SSM y Secrets Manager, GitHub Actions, Cloudflare Workers y OpenBao. No todos
pueden hacerlo todo (GitHub, por ejemplo, nunca devuelve un secreto), así que cada uno tiene su
[matriz de capacidades](docs/adapters.md). Los proveedores remotos se probaron con simulaciones o equivalentes locales, no con
cuentas reales, y AEGIS no escribe secretos en ellos.

Hasta qué punto un agente queda lejos del vault depende del modo:

| Modo | Qué se cumple | Qué no |
| --- | --- | --- |
| **Mismo usuario** (por defecto) | Los agentes no obtienen valores a través de AEGIS, y cada llamada se gobierna y se registra | Un agente con shell puede leer lo mismo que tu usuario, incluidos los archivos del vault |
| **[Usuario separado](docs/isolation.md)** | El agente corre como otro usuario del sistema, y el kernel lo mantiene lejos del vault | Root, y los límites del [modelo de amenazas](THREAT_MODEL.md). Certificado en Linux (23 de 23 comprobaciones); macOS está pendiente |

## Rendimiento

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/performance-es-dark.svg">
  <img src="docs/assets/readme/performance-es-light.svg" alt="Rendimiento del gateway, 1.0.0 y 1.1.0: 540 y 691 llamadas por segundo con 1 cliente, 1150 y 2014 con 4, 1019 y 4078 con 16. Mediana de los comandos en 1.1.0: version 5,3 ms, search 7,0, describe 7,9, validate 9,3, status 26,6" width="100%">
</picture>

Medido en la **versión 1.1.0**, la última con benchmarks publicados de la CLI y el gateway; la 2.3.0 no se ha vuelto a
medir. En el mismo laboratorio, un escaneo incremental tarda 336 ms y el gateway añade 1,15 ms a cada llamada.
[Método y datos](docs/benchmarks.md).

Studio se midió en la 2.2.0, cuando pasó a ser nativo: 96,6 MiB de memoria frente a los 190,5 MiB de la versión Tauri que
reemplazó, con un binario el doble de grande. [Evidencia](docs/evidence/2.2.0).

## Estado de seguridad

> **AEGIS no ha tenido ninguna auditoría externa profesional.** Hasta que la tenga, no lo uses como única protección de
> secretos críticos de producción.

- El [informe de certificación](docs/certification.md) completo cubre la **1.1.0**: 191 tests, aislamiento por usuario
  separado en Linux, proveedores contra equivalentes locales, fuzzing y revisiones de agentes de IA independientes de
  quien lo implementó.
- El laboratorio de extremo a extremo planta secretos canario y luego los busca en el registro, los logs, las
  conversaciones, los backups y la evidencia. En la **2.3.0** [plantó 626 y no encontró ninguno](docs/evidence/2.3.0/canary-sweep.txt). Un laboratorio
  demuestra que no están las fugas que busca, no que no exista ninguna.
- Lee el [modelo de amenazas](THREAT_MODEL.md) antes de confiarle algo importante. Comunica una vulnerabilidad según
  [SECURITY.md](SECURITY.md).

## Documentación

La documentación técnica está en inglés.

| | |
| --- | --- |
| **Empezar** | [Instalación](docs/install.md) · [Referencia de la CLI](docs/cli-reference.md) · [Migrar desde dotenv](docs/migration-dotenv.md) |
| **Agentes** | [Integración de agentes](docs/agent-integration.md) · [Servidor MCP](docs/mcp.md) · [Aislamiento](docs/isolation.md) · [Contrato para orquestadores](docs/rein-contract.md) |
| **Especificaciones** | [aegis.yaml](docs/manifest-spec.md) · [Política](docs/policy-spec.md) · [Servicios](docs/service-spec.md) · [Proveedores](docs/adapters.md) · [JSON Schemas](schemas) |
| **Operar** | [Backup y recuperación](docs/backup-recovery.md) · [Dispositivos](docs/devices.md) |
| **Diseño** | [Arquitectura](ARCHITECTURE.md) · [Modelo de amenazas](THREAT_MODEL.md) · [Decisiones](docs/adr) · [Cambios](CHANGELOG.md) · [Informe 1.1.0, en español](docs/INFORME-1.1.0.md) |

## Contribuir

Rust 1.94 o posterior; Studio fija su propio toolchain. Empieza por [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
cargo build --release -p aegis-cli --features aws   # target/release/aegis
cargo test --workspace --features aegis-cli/aws
lab/e2e.sh                                           # el laboratorio de extremo a extremo, con secretos sintéticos
```

## Proyectos relacionados

[PRISM UI](https://github.com/luisfarfan/prism-ui) dibuja AEGIS Studio. [FORJEN](https://github.com/luisfarfan/forjen)
sujeta a un estándar el código que escriben personas y agentes. [MOTIVE](https://github.com/luisfarfan/motive) es un
estudio de producción nativo para macOS. Cada uno funciona por su cuenta.

## Licencia

[Apache-2.0](LICENSE), con [avisos de terceros](THIRD_PARTY_NOTICES.md).
