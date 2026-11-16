# UtilSec Sentinel 🛡️

**UtilSec Sentinel** es un monitor de seguridad y cortafuegos en tiempo real con interfaz de terminal interactiva (**TUI**) diseñado para analizar registros de servidores web (Apache / Nginx / PHP-FPM FastCGI), identificar atacantes y bloquear automáticamente sus direcciones IP.

**Desarrollado por [Sientia Open Source Labs](https://github.com/pbenav)**

> **¿Te gusta este proyecto?** Apoya el desarrollo de software libre y de código abierto:
> - **[Patreon](https://www.patreon.com/cw/sientia)** — Suscripción mensual
> - **[Buy Me a Coffee](https://buymeacoffee.com/sientia)** — Donación única

---

## Licencia

Este proyecto se distribuye bajo la licencia **GNU Affero General Public License v3.0 (AGPL-3.0)**.
Puedes modificarlo, distribuirlo y usarlo en redes, siempre que cualquier trabajo derivado también se distribuya bajo la misma licencia y se ponga el código fuente a disposición.

Consulta [LICENSE](LICENSE) para más detalles.

---

## Características Principales

- **Interfaz TUI Interactiva y Moderna**:
  - Panel dividido con tabla interactiva de atacantes bloqueados y transmisión en vivo (*stream*) de peticiones maliciosas.
  - Navegación fluida con flechas (`↑` / `↓`), tarjetas de métricas en tiempo real y atajos de teclado de acción directa.
- **Análisis en Tiempo Real de Alto Rendimiento**:
  - Seguimiento ultrarrápido tipo `tail -f` con latencia de detección inferior a 5 milisegundos.
  - Tolerancia a archivos masivos (probado con éxito sobre registros de más de 2,79 GB y 10,4 millones de líneas).
  - Tolerancia a cargas útiles (*payloads*) binarias, caracteres nulos y rotaciones automáticas de registros (`logrotate`).
  - Soporta simultáneamente registros de acceso combinado HTTP y registros de error FastCGI / Apache (`Primary script unknown`).
- **Detección Inteligente en 3 Capas**:
  1. **Reglas del Usuario**: Cadenas personalizables (ej. `/admin.php`, `/phpmyadmin`, `/wp-login.php`, `/xmlrpc.php`) editables desde `config.json` o sobre la marcha desde la TUI (`[A]` para añadir, `[D]` para eliminar).
  2. **Firmas Heurísticas / IA de Bloqueo Inmediato (1 solo intento)**:
     - Fugas de credenciales: `/.env*`, `/.aws/credentials`, `/rclone.conf`, `/.vscode/sftp.json`, `wp-config.php`, `id_rsa`.
     - Fugas de repositorios: `/.git/`, `/.gitignore`, `/.DS_Store`.
     - Escáneres de WebShells PHP: `hellopress`, `wp_filemanager.php`, `this_is_a_new_hello_world.php`, `alfa.php`, `cxs.php`, `wso.php`, etc.
     - Salto de directorio (*Directory Traversal*): `../`, `..%2f`, `@fs/..`.
     - Vulnerabilidades (*exploits*) de entornos y paneles: `actuator/env`, `telescope/requests`, `debug/default/view`, `/@vite/env`, `pom.properties`, `v2/_catalog`, etc.
  3. **Control de Ráfagas (Limitación de tasa de 404s)**:
     - Bloquea atacantes que generen ráfagas de errores 404 (ej. más de 5 en 60 segundos), incluso si buscan rutas no catalogadas.
- **Bloqueo por Subred /24 (Máscara de 24 bits)**:
  - Al detectar un ataque, **bloquea la subred `/24` completa** del atacante (256 direcciones IP simultáneas) para frustrar ataques rotativos o proxies distribuidos dentro del mismo rango.
- **Gestión Avanzada de Cortafuegos**:
  - Compatible con `iptables`, `ufw`, `nftables` (en `nft`, la tabla y los conjuntos se crean automáticamente en `inet utilsec`).
  - Modo **Simulación / Dry-Run** activo por defecto para pruebas seguras sin necesidad de privilegios de superusuario (*root*).
  - Generación automática de scripts de auditoría: `banned_ips.sh` y `unban_ips.sh`.
  - Temporizador de desbloqueo automático (TTL) en segundo plano (por defecto 3600 segundos).
  - Lista blanca (*whitelist*) para IPs locales (`127.0.0.1`, RFC 1918) y rangos de red seguros (protegidas ante bloqueos de subred).
- **Persistencia de Estado**:
  - **Persistencia de Bans**: Los bloqueos se restauran automáticamente al reiniciar el proceso. Si existen reglas en `iptables`/`ufw`/`nft` que no estaban en memoria, se recuperan conservando su tiempo original de expiración (TTL). Los bans expirados se marcan como `EXPIRED`, se eliminan de la memoria **y se retira su regla del cortafuegos**; si la regla coincide con la lista blanca se elimina y se marca como `WHITELISTED`.
  - **Persistencia de Configuración de Registros de Log**: Las rutas de archivos de log configuradas se guardan en SQLite y se cargan automáticamente al iniciar (a menos que se especifique con el parámetro `--log`).
- **Persistencia en base de datos SQLite** (`sentinel_history.db`).
- **Panel de Estadísticas y Geolocalización**:
  - Pantalla dedicada accesible con `[E]` que muestra: tasa de ataque (%), distribución por categoría, top 10 IPs atacantes, top 10 reglas más activas, evolución horaria y geolocalización por país (vía API RIPE NCC).
  - Las estadísticas se actualizan en segundo plano sin bloquear la interfaz.
  - Cierre con `[ESC]`, actualización manual con `[E]`.

---

## Requisitos

- Linux
- Python 3.10+ (utiliza la librería nativa `curses`; el motor de detección, la persistencia y el cortafuegos no necesitan ninguna dependencia externa vía pip).

### Dependencia opcional: GeoIP

La detección de país del atacante (columna `[XX]` del *Live Attack Stream*, panel de baneados y pantalla de estadísticas) usa la base MaxMind `data/GeoLite2-Country.mmdb` con el módulo `maxminddb`:
```bash
pip install -r requirements.txt
```
Sin esa librería (o sin la base de datos) UtilSec arranca igual: solo muestra `??` como país y deja GeoIP desactivado.

---

## Modo de Uso

### 1. Iniciar en modo Interactivo (TUI)
Para iniciar la interfaz interactiva con el archivo de registros por defecto:
```bash
./sentinel.py
```

Para especificar una ruta de registro diferente:
```bash
./sentinel.py --log /var/log/nginx/access.log
```

Para procesar las últimas 1000 líneas existentes antes de quedarse monitorizando en vivo:
```bash
./sentinel.py --replay 1000
```

Para ejecutar en modo **Cortafuegos Real** (aplica las reglas reales con `iptables`/`ufw`/`nft`):
```bash
sudo ./sentinel.py --live
```

### 2. Modo Sin Interfaz / Demonio (Headless)
Ideal para ejecutar en servidores en segundo plano o como servicio `systemd`:
```bash
./sentinel.py --headless
```

### 3. Blindaje Web con ModSecurity (Recomendado)
UtilSec incluye un script automatizado para instalar, configurar y activar ModSecurity junto a OWASP CRS y reglas de intercepción en Fase 1 (cortando en microsegundos escaneos a `.env`, `.git`, `.aws`, `.docker`, etc. con `403 Forbidden` antes de tocar los workers de Apache):
```bash
sudo ./scripts/setup_modsecurity.sh
```

### 4. Informe HTML de seguridad
Genera un `report.html` con los totales de ataques y baneos, top de países, IPs, reglas y categorías de los últimos 7 días, leyendo directamente `sentinel_history.db`:
```bash
python3 tools/reporter.py
```

---

## Controles en la Interfaz TUI

| Tecla | Acción |
|---|---|
| `[Tab]` / `[S]` | **Alternar foco** entre el panel de Bloqueados y el Live Stream (en vista dividida) |
| `[V]` | **Alternar vista**: Dividida (*split*), Solo Bloqueados o Solo Live Stream a pantalla completa |
| `↑` / `↓` | Navegar la tabla de bloqueados o desplazarse línea a línea en el Live Stream según el foco |
| `[AvPág]` / `[RePág]` | **Scroll en Live Stream**: Desplazarse por el historial de ataques (hacia más antiguos / recientes) |
| `[Inicio]` (`Home`) | **Saltar al inicio**: Ver los ataques más antiguos retenidos en memoria |
| `[Fin]` (`End`) | **Volver al directo**: Regresar instantáneamente al flujo en vivo (*Live*) |
| `[0-9]` / `[` / `]` | **Cambiar de pantalla**: Alternar entre vista Global y los logs individuales |
| `[U]` | **Desbloquear** inmediatamente la subred/IP seleccionada |
| `[B]` | **Bloquear** manualmente cualquier IP o subred (ej. `1.2.3.4` o `1.2.3.0/24`) |
| `[A]` | **Añadir nueva regla/cadena de ataque** en caliente y guardarla en `config.json` |
| `[D]` | **Eliminar regla/cadena de ataque** definida por el usuario |
| `[E]` | **Estadísticas**: panel dedicado con tasa de ataque, categorías, top IPs, geolocalización por país y evolución horaria |
| `[M]` | **Cambiar modo** entre Simulación (Dry-Run) y Cortafuegos Real (Live) |
| `[P]` | **Pausar / Reanudar** el flujo de eventos en pantalla |
| `[C]` | **Limpiar** registros expirados de la vista |
| `[Q]` | **Salir** de la aplicación de forma segura |

---

## Configuración (`config.json`)

El archivo `config.json` permite personalizar todos los parámetros. La plantilla completa (con todas las reglas heurísticas por defecto) está en [`config.json.example`](config.json.example):

```json
{
  "log_file": "logs",
  "log_files": [
    { "name": "Access Global", "path": "/var/log/apache2/access.log" }
  ],
  "firewall_backend": "auto",
  "dry_run": true,
  "default_ban_duration": 3600,
  "threshold_404": 2,
  "threshold_403": 1,
  "window_seconds": 60,
  "ban_subnet": true,
  "subnet_cidr_ipv4": 24,
  "subnet_cidr_ipv6": 64,
  "whitelist": [
    "127.0.0.1",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16"
  ],
  "user_patterns": [
    "/admin.php",
    "/phpmyadmin",
    "/pma",
    "/wp-login.php",
    "/xmlrpc.php"
  ]
}
```

| Parámetro | Descripción |
|---|---|
| `log_files` | Lista de registros a monitorizar (`name=path`). Tiene prioridad sobre `log_file`. |
| `log_file` | Registro único de reserva cuando `log_files` está vacío. |
| `dry_run` | `true` = simulación (sin tocar el cortafuegos), `false` = cortafuegos real. |
| `firewall_backend` | `auto`, `iptables`, `ufw` o `nft`. |
| `default_ban_duration` | Duración del ban en segundos (`0` = permanente). |
| `ban_subnet` / `subnet_cidr_ipv4` / `subnet_cidr_ipv6` | Bloqueo por subred (`/24` por defecto en IPv4, `/64` en IPv6). |
| `threshold_404` / `threshold_403` / `window_seconds` | Ventana deslizante de control de tasa. |
| `probe_ban_threshold` / `probe_ban_window` | Ban para **sondas lentas**: número de eventos `probe` (403/404 por debajo del umbral anterior) que caben en la ventana. Por defecto `100` en `86400` s (24 h); `0` lo desactiva. |
| `whitelist` | IPs y rangos que **nunca** se bloquean (se separan automáticamente de cualquier subred banneada). |
| `ignored_paths` | Lista de prefijos o rutas URL legítimas exentas de rate-limiting (404/403) y de re-baneos por actividad (ej. Nextcloud, WebDAV, previews). |
| `user_patterns` / `heuristic_rules` | Firmas de ataque capa 1 y capa 2. |

> **Nota sobre las estadísticas**: los eventos `probe` (403/404 que no alcanzan el umbral de la ventana deslizante) se persisten para forense pero **no se banean ni cuentan como ataques**: el panel los muestra aparte como "Sondeos". "Peticiones analizadas", "Tasa de ataque" y "Errores 404/403" son de la sesión en curso; ataques, sondeos, IPs únicas y top IPs son del histórico completo de `sentinel_history.db`.

---

## Ejecutar Pruebas Automatizadas

Con `unittest` (sin dependencias externas):
```bash
python3 -m unittest discover -s tests
```

Con `pytest`:
```bash
python3 -m pytest
```

Los tests cubren el motor de detección, la persistencia, la validación de configuración, el análisis de estadísticas, el escaneo/sincronización del cortafuegos (`tests/test_firewall_scan.py`) y el dibujado de la TUI en terminales pequeños (`tests/test_tui_layout.py`).

Las pruebas escriben los scripts de auditoría en un directorio temporal (`UTILSEC_AUDIT_DIR`), por lo que no ensucian el árbol de trabajo.

---

## Instalación como módulo (opcional)

El proyecto incluye un [`pyproject.toml`](pyproject.toml); solo es necesario si quieres el ejecutable `utilsec-sentinel` en el `PATH`:
```bash
pip install .
utilsec-sentinel
```
Uso directo desde el repositorio (recomendado):
```bash
python3 sentinel.py
```
