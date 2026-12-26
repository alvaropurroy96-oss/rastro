# Rastro

Analizador local de registros de autenticación escrito en Rust. La versión **0.2.0** detecta fallos de contraseña de OpenSSH por IPv4 y muestra una sugerencia de bloqueo para Linux. El análisis se realiza en el equipo, sin enviar registros a servicios externos.

**Toda respuesta es una simulación.** Rastro no ejecuta comandos ni modifica el cortafuegos. No necesita privilegios de administrador.

## Probarlo

Con Rust estable y Cargo instalados, ejecuta desde la raíz del proyecto:

```sh
cargo run --locked -- --file examples/auth.txt
```

El ejemplo usa direcciones reservadas para documentación. Genera una alerta por cinco fallos desde `192.0.2.17`. Escribe `s` o `S` para simular la acción. Pulsar Intro, cerrar la entrada o escribir cualquier otra respuesta la omite.

Para analizar un archivo propio y cambiar el umbral solo durante esa ejecución:

```sh
cargo run --locked -- --file /ruta/al/auth.log --umbral 8
```

| Opción | Función |
| --- | --- |
| `-f, --file` | Ruta obligatoria al registro de texto UTF-8. |
| `-r, --rules` | Archivo de configuración. Por defecto busca `rules.toml` en el directorio de trabajo. |
| `-u, --umbral` | Entero positivo que sustituye el umbral de cada regla activa. |

## Crear una regla

Copia [rules.toml](rules.toml) a otro archivo, añade o modifica bloques `[[rules]]` y pasa su ruta con `--rules`. Cada bloque requiere los siguientes campos.

| Campo | Valor |
| --- | --- |
| `id` | Identificador único con letras ASCII, números, guiones o guiones bajos. |
| `name` | Título de la alerta. |
| `enabled` | `true` para activar la regla o `false` para omitirla. |
| `severity` | `low`, `medium`, `high` o `critical`. |
| `pattern` | Expresión regular de Rust con un grupo `(?P<ip>...)` que capture la IPv4 completa. Usa comillas simples de TOML para conservar las barras invertidas. |
| `threshold` | Número mínimo de coincidencias por IPv4, mayor que cero. |
| `action` | Solo se admite `block_ip`. La sugerencia se construye en Rust a partir de la dirección validada. |

El programa valida todas las reglas antes de analizar el registro. Si la configuración es inválida o no hay reglas activas, termina con un error. Los campos desconocidos se rechazan.

## Alcance de la versión

- Lee línea a línea y cuenta como máximo una coincidencia por regla y línea. Los contadores de cada regla son independientes.
- Suma los eventos del archivo completo, sin ventanas temporales. Al final muestra una alerta por cada combinación de regla e IP que alcance el umbral, en orden de configuración y de dirección IPv4.
- Ignora direcciones inválidas e IPv6. La sugerencia de `iptables` se muestra como texto incluso en Windows. Revisa el origen antes de considerar cualquier bloqueo.
- No guarda un historial de alertas. Mantén los registros reales en una ubicación privada, fuera de carpetas sincronizadas. Git ignora `LOGS/` y los archivos `*.log`.

## Desarrollo

La CLI y la configuración están en `cli.rs` y `config.rs`. El módulo `parser.rs` compila los patrones y extrae direcciones, `engine.rs` mantiene los contadores, `alert.rs` presenta los resultados y `response.rs` gestiona la confirmación.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Las pruebas usan datos ficticios. No incluyas registros reales en incidencias, capturas o contribuciones.
