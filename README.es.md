# tautwire

[![CI](https://github.com/Swxblet/tautwire/actions/workflows/ci.yml/badge.svg)](https://github.com/Swxblet/tautwire/actions/workflows/ci.yml)

Valida de forma cruzada configuraciones de BIND9, Nginx, Docker Compose
y `.env`, simula cambios con seguridad y los aplica de forma atómica.
Un binario, tres interfaces sobre el mismo motor: CLI, TUI y MCP.

## El problema que resuelve

Estos cuatro dominios fallan **juntos**, normalmente en producción:

| Código | Significado |
|---|---|
| `PARSE-001` | Un parser reporta un error de sintaxis |
| `CFG-001` | Un `include` / `file` de zona / `env_file` apunta fuera de `--root` o a un fichero inexistente (ciclos de inclusión incluidos) |
| `DNS-001` | Un `server_name` de nginx sin registro A/AAAA/CNAME coincidente — incluida la clásica trampa del punto final omitido, donde BIND9 concatena el `$ORIGIN` |
| `NET-001` | `proxy_pass` hacia un `upstream` inexistente, un puerto sin listener o un servicio Docker sin puerto publicado |
| `NET-002` | Puerto de Compose publicado en todas las interfaces (exentos los 80/443 del reverse proxy) |
| `TLS-001` | Certificado o clave TLS referenciados pero ausentes bajo `--root` |
| `ENV-001` | `${VAR}` referenciada sin definición ni default (`:?` escala a error) |

`tautwire` lee el árbol completo, enlaza cada pieza, reporta con spans
exactos de byte y canaliza los cambios por un pipeline de planes:
proponer (simulación en memoria con diff y diagnósticos antes/después) →
aplicar (backup + escritura atómica + verificación externa + rollback
automático) → revertir (restauración byte a byte).

## Compilación

```console
$ cargo build --release          # Rust 1.101 en desarrollo (edition 2024)
```

Verificadores externos opcionales (se usan si están presentes; si no,
se saltan limpiamente): `nginx`, `named-checkzone`, `named-checkconf`,
`docker compose` (o `podman compose`).

## Quickstart

```console
$ tautwire check --root fixtures/lab-broken
checked 6 files: 4 errors, 2 warnings
[ENV-001] Warning: service `backend` references variable `DB_PASS`, ...
   17 │       - DB_PASS=${DB_PASS}
    Help: define `DB_PASS` in the project .env ...
...
$ echo $?
1
```

Cada defecto sembrado está anotado en los propios ficheros del fixture.
El espejo corregido `fixtures/lab-clean` reporta cero hallazgos.

El ciclo completo de cambios, sin tocar el árbol hasta que tú digas:

```console
$ tautwire --root mi-lab --state-dir ~/.local/state/tautwire plan image-tag \
      --service backend --tag 0.9.0
$ tautwire --root mi-lab --state-dir ~/.local/state/tautwire plan list
$ tautwire --root mi-lab --state-dir ~/.local/state/tautwire apply plan-...   # pregunta y/N, o --yes
$ tautwire --root mi-lab --state-dir ~/.local/state/tautwire rollback plan-...
```

Salidas para CI: `--format json` (resumen + diagnósticos completos) y
`--format sarif` (SARIF 2.1.0). Exportación de topología:
`tautwire graph --emit text|json|dot`.

Interactivo: `tautwire tui` — cuatro vistas navegables por teclado
(topología con panel de conexiones, diagnósticos filtrables con fragmentos
numerados, formularios de creación de planes, cola de planes con diffs
coloreados y modales y/N para aplicar).

## Arquitectura

```text
crates/core   motor puro: IR tipado con spans exactos de byte, adaptadores
              de parseo aislados (nginx-lint-parser, hornet-bind9,
              serde-saphyr, .env manual), grafo de topología, reglas
              cruzadas, parches quirúrgicos por rango de bytes,
              simulación de planes en memoria. Sin E/S, sin unwrap/expect.
crates/ops    la única capa autorizada a tocar disco y lanzar procesos:
              loader con contención, almacén de planes, escrituras
              atómicas, backups con rollback automático, verificadores
              sobre staging.
crates/app    el binario único `tautwire`: CLI con clap (ariadne / JSON /
              SARIF), TUI con ratatui, servidor MCP JSON-RPC 2.0 por stdio.
```

Toda la prosa humana se centraliza por locale (`--lang en|es`,
autodetectado por `LC_ALL`/`LANG`); códigos, identificadores y contratos
permanecen en inglés.

## Modelo de seguridad

| Subcomando | Lee `--root` | Escribe bajo `--root` | Escribe `state_dir` |
|---|---|---|---|
| `check`, `graph` | sí | nunca | no |
| `plan *` | sí | nunca | `pending_plans/` |
| `apply` | sí | **sí** — verificación optimista SHA-256, backup, escritura atómica, verificación post-escritura, rollback automático | `applied_plans/` |
| `rollback` | sí | sí — restauración byte a byte desde el backup intacto | lee |
| `tui` | sí | solo mediante los modales de confirmación de `apply`/`rollback` | sí |
| `mcp` | sí | **nunca** — ninguna tool puede escribir bajo `--root` | solo `propose_changes` |

Garantías adicionales: `ChangeOp` es un enum cerrado y validado
estrictamente (saltos de línea, `;`, `{}`, traversal de rutas, tags Docker
inválidos, TTL fuera de rango y URLs malformadas se rechazan antes de
tocar nada); las escrituras atómicas van temporal → `sync_all()` →
`rename()`; los backups siempre viven fuera de `/etc`; todo subproceso se
lanza con `Command::new(bin).args([...])` — sin shells en ninguna parte;
códigos de salida `0` limpio, `1` errores/plan bloqueado, `2` operativo.

## Configuración MCP

```json
{
  "mcpServers": {
    "tautwire": {
      "command": "/usr/local/bin/tautwire",
      "args": ["mcp", "--root", "/etc"],
      "env": { "XDG_STATE_HOME": "/home/tu-usuario/.local/state" }
    }
  }
}
```

Superficie de herramientas (cerrada por diseño): `inspect_topology`,
`get_diagnostics`, `list_services`, `read_config_summary`,
`list_pending_plans`, `show_plan` y `propose_changes` — que valida,
simula, guarda el plan en `pending_plans/` y devuelve `plan_id`,
`status`, `diff` y diagnósticos antes/después. No existe ninguna tool
`apply`, `rollback`, `write_file` ni `exec`.

## Limitaciones conocidas (v0.1.0)

- Dominios gestionados: BIND9, Nginx, Docker Compose y `.env`; sin
  gestión de paquetes nativa (los tags de imagen son el canal de
  versiones).
- `nginx -t` sobre staging resuelve los `include` absolutos contra el
  sistema de ficheros real, así que la verificación en staging cubre la
  sintaxis del fichero principal.
- La forma de mapa en `environment` de Compose degrada a spans de bloque;
  el camino estricto de bytes exactos cubre solo la forma de lista.
- Se ignora la sintaxis larga de puertos de Compose
  (`published:`/`target:`).
- Los formularios de la TUI cubren `image-tag`, `dns-record` y
  `proxy-route`.
- Apply/rollback suceden solo por CLI/TUI, nunca por MCP.
- Las herramientas externas ausentes producen verificaciones `Skipped`
  limpias.

Licencia: MIT OR Apache-2.0.
