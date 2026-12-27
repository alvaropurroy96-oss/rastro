# Rastro

Analizador local de registros de autenticación escrito en Rust. La versión **0.4.0** detecta ráfagas de fallos SSH por IPv4, actividad privilegiada de `sudo` por usuario y equipo, y cambios en `sudoers` a partir de eventos de archivos. El análisis se realiza en el equipo, sin enviar registros a servicios externos.

**Toda respuesta es una simulación.** Rastro no ejecuta comandos ni modifica el cortafuegos. No necesita privilegios de administrador.

## Probarlo

Con Rust estable y Cargo instalados, ejecuta desde la raíz del proyecto:

```sh
cargo run --locked -- --file examples/auth.txt
```

El ejemplo usa direcciones reservadas para documentación. Genera una alerta por cinco fallos desde `192.0.2.17` en 55 segundos. Escribe `s` o `S` para simular la acción. Pulsar Intro, cerrar la entrada o escribir cualquier otra respuesta la omite.

Para analizar un archivo propio y cambiar el umbral solo durante esa ejecución:

```sh
cargo run --locked -- --file /ruta/al/auth.log --umbral 8
```

| Opción | Función |
| --- | --- |
| `-f, --file` | Ruta obligatoria al registro de texto UTF-8. |
| `-r, --rules` | Archivo de configuración. Por defecto busca `rules.toml` en el directorio de trabajo. |
| `-u, --umbral` | Entero positivo que sustituye el umbral de cada regla activa. |

## Actividad de sudo

Para probar las detecciones con eventos ficticios de dos equipos:

```sh
cargo run --locked -- --file examples/sudo.txt
```

El ejemplo genera cinco alertas y un aviso informativo. La apertura de sesión se muestra sin pedir confirmación. En las alertas de sudo, Rastro propone revisar el diario del equipo afectado o comprobar la sintaxis de la política. Nunca usa los argumentos del comando registrado para construir una acción.

| Regla | Qué observa | Nivel |
| --- | --- | --- |
| `sudo_auth_failures` | Tres fallos de PAM del mismo usuario y equipo en menos de 60 segundos | Alto |
| `sudo_password_summary` | Un mensaje de sudo que resume al menos tres contraseñas incorrectas | Alto |
| `sudo_denied` | Usuario fuera de la política, equipo no autorizado o comando denegado | Alto |
| `sudo_root_session` | Apertura de sesión como root, agrupada por equipo | Informativo |
| `sudo_sensitive_command` | Autorización como root de un ejecutable seleccionado, por ejemplo `passwd`, `usermod` o `bash` | Medio |
| `sudoers_edit` | Indicio de edición mediante `visudo` o un editor reconocido sobre la política | Alto |
| `sudoers_change` | Evento de escritura, creación, movimiento o borrado en la política | Crítico |

Los registros de PAM y los resúmenes de sudo son señales independientes. Si el sistema emite ambos, pueden aparecer dos alertas por la misma secuencia. Cada resumen cuenta como una línea, sin añadir intentos al contador de PAM. La opción `--umbral` sustituye el umbral de **todas** las reglas activas, incluidas las que normalmente avisan con un solo evento.

Las reglas incluidas reconocen mensajes en inglés con fecha, equipo y etiqueta de proceso, por ejemplo `Mar  6 06:30:00 lab-a sudo[101]: ...`. La autorización de un comando no demuestra que terminara correctamente. Una sesión de root puede formar parte de la administración habitual.

### Cambios en sudoers

El uso de un editor solo indica una posible edición. La regla crítica necesita registros de [inotifywait](https://man7.org/linux/man-pages/man1/inotifywait.1.html) con la etiqueta syslog `inotifywait`. Reconoce los eventos `MODIFY`, `CREATE`, `DELETE`, `MOVED_FROM` y `MOVED_TO` sobre `/etc/sudoers` o archivos de nombre simple en `/etc/sudoers.d/`. Ejemplo de entrada:

```text
Mar  6 06:32:40 lab-b inotifywait[104]: /etc/ MOVED_TO sudoers
```

Rastro analiza los registros que recibe. No instala un monitor ni verifica el contenido del archivo. Si solo dispones de `auth.log`, es posible que esos eventos no estén presentes.

## Ventanas móviles

La regla SSH de [rules.toml](rules.toml) usa estos valores:

```toml
threshold = 5
window_seconds = 60
```

Cada fallo abre una comprobación para su regla e IP. Se descartan los intentos que tengan **60 segundos o más** de antigüedad y se cuenta el nuevo. La ventana se desplaza con los eventos, aunque cambie el minuto del reloj. Al final se muestra una sola alerta por regla e IP con el máximo de intentos simultáneos en la ventana.

| Tiempo entre el primer y el quinto fallo de una IP | Resultado con la regla predeterminada |
| --- | --- |
| 59 segundos | Alerta |
| 60 segundos exactos | El primer fallo ya ha caducado |
| 70 segundos | Sin alerta si solo hubo esos cinco intentos |

Prueba el último caso con `cargo run --locked -- --file tests/spread.txt`. Cambia `window_seconds` a `90` en una copia del TOML y pásala con `--rules` para que esos mismos cinco fallos disparen la alerta. `--umbral` cambia solo el número de intentos.

### Fechas de los registros

Las reglas temporales leen la fecha al principio de la línea. Usa un formato por archivo:

- **Syslog** con el mes en inglés, por ejemplo `Mar  6 06:31:33`. Como no incluye año ni zona horaria, Rastro interpreta el paso de diciembre a enero como un cambio de año y cuenta el 29 de febrero si lo observa entre los eventos coincidentes.
- **RFC 3339** con zona horaria, por ejemplo `2026-03-06T06:31:33.250+01:00`. Rastro compara los instantes en UTC y conserva las fracciones de segundo.

Ordena los eventos cronológicamente. Si las fechas retroceden para una misma regla y grupo o se mezclan ambos formatos, el análisis se detiene e indica la línea. Las coincidencias sin fecha válida se omiten solo para las reglas temporales. Rastro avisa por la salida de error y evita mostrar `[OK]` en ese caso.

## Crear una regla

Copia [rules.toml](rules.toml) a otro archivo, añade o modifica bloques `[[rules]]` y pasa su ruta con `--rules`. Cada bloque admite los siguientes campos. Todos son obligatorios salvo `window_seconds`, `source` y `group_by`. Las reglas de la v0.3.0 conservan los valores predeterminados.

| Campo | Valor |
| --- | --- |
| `id` | Identificador único con letras ASCII, números, guiones o guiones bajos. |
| `name` | Título de la alerta. |
| `enabled` | `true` para activar la regla o `false` para omitirla. |
| `severity` | `info`, `low`, `medium`, `high` o `critical`. El nivel `info` requiere `report`. |
| `source` | `line` usa la línea completa por defecto. `sudo` y `inotifywait` comprueban la cabecera y aplican el patrón al mensaje. `sudo` admite también `sudoedit`. |
| `group_by` | `ip` por defecto, `user` o `host`. En las fuentes con cabecera, cada usuario se cuenta por separado en cada equipo. |
| `pattern` | Expresión regular de Rust con captura `(?P<ip>...)`, `(?P<user>...)` o `(?P<host>...)` según la agrupación. Las fuentes con cabecera extraen el equipo automáticamente. Usa comillas simples para conservar las barras invertidas. |
| `threshold` | Número mínimo de coincidencias por grupo, mayor que cero. |
| `window_seconds` | Duración en segundos enteros positivos. Omite este campo para contar todo el archivo como en la v0.2.0, incluso sin fechas. |
| `action` | `report` solo informa. `block_ip` requiere una IPv4. `review_sudo` sugiere `sudo journalctl --no-pager -t sudo -t sudoedit` y `check_sudoers` sugiere `sudo visudo -c`. |

El programa valida todas las reglas antes de analizar el registro. Si la configuración es inválida o no hay reglas activas, termina con un error. Los campos desconocidos se rechazan.

## Alcance de la versión

- Lee línea a línea y cuenta como máximo una coincidencia por regla y línea. Los contadores de cada regla son independientes.
- Presenta las alertas en orden de configuración y de grupo. Las reglas temporales y acumulativas pueden coexistir.
- Ignora direcciones inválidas e IPv6. La sugerencia de `iptables` se muestra como texto incluso en Windows. Revisa el origen antes de considerar cualquier bloqueo.
- No guarda un historial de alertas. Mantén los registros reales en una ubicación privada, fuera de carpetas sincronizadas. Git ignora `LOGS/` y los archivos `*.log`.

## Desarrollo

La CLI y la configuración están en `cli.rs` y `config.rs`. El módulo `parser.rs` compila los patrones y extrae direcciones, usuarios y equipos, `timestamp.rs` interpreta las fechas, `engine.rs` mantiene los contadores y las ventanas, `alert.rs` presenta los resultados y `response.rs` gestiona la confirmación.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Las pruebas usan datos ficticios. No incluyas registros reales en incidencias, capturas o contribuciones.
