# Seguridad de acceso por Solutiontech

Plugin de seguridad ligero para WordPress desarrollado por **solutiontechcl**.

Sitio web: https://solutiontech.cl/

## Versión 3.2.0

- **Suite de Blindaje Avanzado Anti-Intrusión y Anti-Sabotaje (`includes/class-hardening-shield.php`) + Nueva pestaña «Blindaje Avanzado»:**
  - **Escudos `.htaccess` Pre-PHP en 1 clic y Endurecimiento de Permisos Críticos:** despliegue y retiro no destructivo (con marcadores propios) de reglas `.htaccess` en `/wp-content/upgrade/` (`Require all denied`, mitigación Pre-PHP de `CVE-2026-119977` antes de que PHP arranque) y `/wp-content/uploads/` (bloqueo de ejecución `.php`/`.phtml`/`.phar`/CGI manteniendo medios funcionando), endurecimiento de permisos en 1 clic (`wp-config.php` `0440`, `.htaccess` `0444`) y reglas listas para copiar en **Nginx** y **Cloudflare WAF**.
  - **Baneo instantáneo al 1er intento en rutas trampa y Anti-Spam de alertas WAF:** banea en el primer intento cualquier IP que sondee `/wp-content/upgrade/`, `setup-config.php`, `.env` o PHP stream wrappers, e incorpora una ventana global de enfriamiento configurable (`0 / 15 / 60 / 360 / 1440` min, por defecto `60` min) con contador acumulado de ataques agrupados para evitar que oleadas de bots saturen el correo (las alertas críticas de malware, FIM, MU-Plugins y Ghost Admin se envían siempre al instante).
  - **Cortafuegos de Subidas en Tiempo Real (`wp_handle_upload_prefilter`):** bloquea antes de entrar en `/uploads/` extensiones ejecutables, dobles extensiones (`foto.php.jpg`), código `<?php`/`<?=` oculto dentro de imágenes/PDFs/archivos de texto y SVGs con `<script>` o manejadores de eventos XSS.
  - **Candado Temporal de Escritura, Lista Blanca HMAC de Plugins y Bloqueo OS (`chmod 0555`):** bloquea por defecto la instalación, actualización y edición de plugins/temas con desbloqueo temporal por contraseña de `15`, `30` o `60` minutos; incorpora un **Candado Criptográfico HMAC-SHA256 de Plugins** que impide cargar o auto-activar plugins no autorizados (incluso temprano en el MU-Bridge), captura un **Backtrace Forense** con el archivo y línea exactos del script dropper culpable en `pre_update_option_active_plugins`, puede **aislar en Cuarentena y eliminar automáticamente** carpetas intrusas soltadas fuera de WordPress (ej. `uid:48` / SFTP), y ofrece bloqueo de solo-lectura a nivel OS (`chmod 0555`) en `/wp-content/plugins/` y `/wp-content/mu-plugins/` sincronizado con la ventana temporal.
  - **Cazador de Droppers y Archivos PHP Extra en el Núcleo:** nuevas firmas en el Escáner Malware para localizar scripts que escriben en `/wp-content/plugins/`, manipulan `active_plugins` o generan plugins falsos dinámicamente, además de detección de archivos `.php` desconocidos en `wp-includes/`, `wp-admin/` y raíz dentro de **Integridad del Núcleo**.
  - **Propietario Protegido (Owner Lock) y PIN Anti-Sabotaje:** impide que cualquier otro usuario (incluso otra cuenta administradora comprometida) edite, degrade o elimine a los propietarios protegidos; añade un PIN Anti-Sabotaje con hash criptográfico que protege a Solutiontech contra desactivación en `plugins.php` y bloquea la desactivación de escudos críticos hasta introducir el PIN (con vía de emergencia `SOLUTIONTECH_ACCESS_RECOVERY`).
  - **Auditor y Limpiador de Tareas WP-Cron:** analiza `_get_cron_array()` para detectar tareas maliciosas, ofuscadas, callbacks cargados desde `/uploads/`, `/tmp/`, `/mu-plugins/` o `eval()`, intervalos cortos (`< 5 min`) y tareas huérfanas con eliminación en 1 clic.
  - **Firewall y Monitor HTTP Saliente (`pre_http_request`):** registra las últimas 50 conexiones salientes y permite bloquear descargas hacia direcciones IP directas (C2/droppers) y dominios bloqueados, manteniendo siempre permitidos WordPress.org, CVE/HIBP/Turnstile/reCAPTCHA y dominios autorizados.
  - **Salud del Sitio, Cumplimiento, Informes Ejecutivos y WP-CLI:** nueva prueba `solutiontech_server_shields` en Site Health, auditoría `.htaccess` y WP-Cron integrada en Informes Ejecutivos (esquema JSON `3.2.0`) y nuevo subcomando `wp solutiontech shields [--deploy-upgrade] [--deploy-uploads] [--cron-audit]`.

## Versión 3.1.0

- **Analizador Profundo de Scripts y Código Malicioso (`includes/class-malware-scanner.php`):** nueva pestaña dedicada **Escáner Malware** con motor estático de 28 firmas calibradas (webshells PHP, droppers `str_rot13`/Base64 en `mu-plugins`, backdoors de creación u ocultamiento de administradores, dobles extensiones, skimmers Magecart JS, reglas maliciosas en `.htaccess`) + análisis heurístico por **entropía de Shannon** + auditoría de inyecciones en `wp_options` y `wp_posts`. Incluye modos Rápido y Profundo (+ plugins y temas), número exacto de línea, filtro interactivo por severidad, visor de código de solo lectura, cuarentena en 1 clic e ignorado por hash SHA-256.
- **Centinela HMAC-SHA256 de `/wp-content/mu-plugins/`:** inventario completo de todos los plugins Must-Use instalados con lista blanca sellada criptográficamente, verificación de integridad del propio `solutiontech-waf-bridge.php`, banners de alerta inmediatos en el escritorio de WordPress ante cualquier archivo nuevo o alterado, autorización/sellado en 1 clic y cuarentena automática opcional para amenazas críticas.
- **Blindaje contra las últimas vulnerabilidades de finales de 2026:**
  - **WordPress Core `CVE-2026-119977` (CISA KEV — Upgrade-Window RCE):** bloqueo activo en Micro-WAF y MU-Bridge de `/wp-content/upgrade/`, `setup-config.php`, `install.php`, `/uploads/*.php`, `.env`/`.git`/`wp-config.bak`/`debug.log`, detección local sin conexión para WordPress `< 7.1.4` y auditoría de archivos PHP residuales en `/wp-content/upgrade/`.
  - **Escudo de PHP Stream Wrappers (`CVE-2026-87902` / LFI-to-RCE):** bloqueo de `php://filter`, `php://input`, `phar://`, `expect://`, `zip://` y `data://text` en Micro-WAF y MU-Bridge.
  - **Boletín Crítico PHP del 17 de diciembre de 2026 (`8.2.37+`, `8.3.38+`, `8.4.29+`, `8.5.14+`, `8.6.1+`):** detección en vivo de `CVE-2026-151113` (mod_php chunked multipart UAF), `CVE-2026-128988`, `CVE-2026-151070`, `CVE-2026-150691` (OPcache JIT) y `CVE-2026-150630`, aviso de fin de soporte PHP 8.2 EOL, bloqueo WAF de `multipart/form-data` en modo `chunked` y cobertura de inyección de objetos PHP para usuarios sin privilegios (`CVE-2026-109555`).
- **Informes Ejecutivos, Site Health y WP-CLI:** integración completa de Malware y MU-Plugins en Informes Ejecutivos (HTML/PDF y JSON v3.1.0), nueva prueba en Salud del Sitio y subcomandos WP-CLI `wp solutiontech scan-malware [--scope=quick|deep]`, `wp solutiontech audit-mu [--seal]` y `wp solutiontech clean-upgrade [--purge-orphans]`.
- **Resolución automática del error «La carpeta de destino ya existe» (`folder_exists`) y Limpiador de Carpetas Residuales:** limpia automáticamente carpetas residuales, incompletas o inactivas antes de instalar plugins/temas desde el repositorio oficial de WordPress.org (protegiendo siempre plugins/temas activos y respetando la pantalla nativa de reemplazo al subir ZIPs válidos), más una herramienta visual en **Herramientas** para detectar y eliminar en 1 clic carpetas huérfanas y restos temporales en `/wp-content/upgrade/`.
- **Inventario Forense de Plugins Instalados (quién los instaló + eliminación segura):** tabla filtrable en **Herramientas** (y vía `wp solutiontech plugins`) que enlista todos los plugins instalados, registra qué usuario los instaló o activó, desde qué IP y por qué método (Repositorio WP.org, Subida ZIP, WP-CLI o detectados en disco/SFTP), muestra alertas CVE, permite inspeccionar el código, desactivarlos y eliminarlos en 1 clic con `delete_plugins()` (protegiendo siempre el propio plugin de seguridad).

## Versión 3.0.8

- **Compatibilidad de subida de imágenes en Gutenberg y REST API (`Parámetro(s) no válido(s): url`):** limpieza automática de artefactos de reescritura de servidores Apache/Nginx heredados (`?url=wp-json/...` inyectados por reglas `RewriteRule ^(.*)$ index.php?url=$1`) antes de la validación de esquema de `WP_REST_Server` en WordPress 7.1+, permitiendo subir imágenes en `/wp-json/wp/v2/media` sin afectar parámetros `url` legítimos con esquema (`https://...`) como oEmbed o importación externa.
- **Optimización para subidas AJAX/Medios y PHP 7.4+:** omisión de comprobaciones redundantes de `dbDelta()` y cron durante peticiones `DOING_AJAX` / `async-upload.php`, y extensión de la exención del Micro-WAF a roles personalizados autenticados con capacidad `upload_files`.

## Versión 3.0.7

- **Corrección crítica para visitantes sin sesión (recursión infinita):** eliminada la llamada a `wp_get_current_user()` dentro de `filter_app_passwords_global()` (`wp_is_application_passwords_available`), que provocaba recursión infinita con `determine_current_user` → `wp_validate_application_password()` y caía la web para cualquier usuario no logueado. Las reglas por usuario (`admins_only`) siguen activas en `filter_app_passwords_user()`.
- **Corrección crítica de "El plugin no tiene una cabecera válida." al subir/reemplazar ZIP:** se evitó la cadena literal `Plugin Name:` dentro del heredoc de `includes/class-mu-bridge.php` para que `Plugin_Upgrader::plugin_info()` resuelva siempre el archivo principal `solutiontech-seguridad-de-acceso/solutiontech-seguridad-de-acceso.php` (el archivo generado en `mu-plugins` conserva intacta su cabecera).
- **Exclusión de la bóveda de cuarentena en el escáner de `uploads`:** `scan_uploads_for_php_files()` ignora `uploads/solutiontech-quarantine/` para no marcar como alerta su propio `index.php`.
- **Cero advertencias PHP y WP-CLI:** alineadas las claves `referrer` (404 SQL), `blocked_uri`/`document_uri` (CSP), `$stats['waf_total']`, variables globales `$user_login`/`$error` en `serve_login()`, y subcomandos WP-CLI con guion (`scan-cve`, `scan-fim`, `panic-logout`, `resync-sentinel`).

## Versión 3.0.6

- Estabilidad para visitantes no autenticados (frontend): evitada la ejecución de `dbDelta()` / carga de `wp-admin/includes/upgrade.php` durante peticiones públicas frontend en `Storage::maybe_install_and_migrate()` (migrando en `admin_init`/cron/CLI), ajustada la detección `ORIG_PATH_INFO`/`PATH_INFO` en `inspect_waf_rules()` para impedir bloqueos 403 falsos en servidores Apache/FastCGI/cPanel sobre usuarios sin sesión, corregida expresión regular de backslash en LFI y protegida la llamada `wp_get_current_user()` en `filter_app_passwords_global()`.

## Versión 3.0.5

- Traducción completa de `readme.txt` al inglés estándar exigido por WordPress.org Plugin Check (`readme_short_description_non_official_language` y `readme_description_non_official_language`) logrando **0 errores y 0 advertencias**.
- Limpieza proactiva de caché de cabeceras de plugins (`wp_clean_plugins_cache( true )`) al completar actualizaciones en `upgrader_process_complete`.

## Versión 3.0.4

- Ajuste final de compatibilidad con WordPress Plugin Check (PCP) en `includes/class-fim.php`.

## Versión 3.0.3

Cumplimiento completo con WordPress Plugin Check (PCP):
- Añadidos todos los comentarios `translators:`, `wp_unslash()` en cabeceras HTTP, cargador local `assets/turnstile.js` en WooCommerce, identificadores SQL `%i` nativos de WordPress 6.2+ y bóveda de cuarentena segura dentro de `uploads/solutiontech-quarantine/`.

## Versión 3.0.2

Corrección crítica en actualización automática y migración SQL:
- Eliminada recursión infinita en `Solutiontech_Seguridad_Acceso_Storage::install_tables()` cuando el sitio contaba con registros previos en `wp_options` al actualizar desde `2.9.0`.

## Versión 3.0.1

Hotfix crítico de estabilidad tras v3.0.0:
- Corrección de cierre de etiqueta PHP en `render_user_totp_settings` que provocaba error crítico (`Call to undefined method enforce_geoip_rules`) al actualizar.
- Corrección de llamadas `$this->client_ip()` en Turnstile / Firewall REST API y claves de la vista de Cumplimiento OWASP.

## Versión 3.0.0

Arquitectura de próxima generación y reportería ejecutiva avanzada:
- **Almacenamiento SQL Dedicado (`wp_st_audit_logs` y `wp_st_404_logs`)**: Migración automática desde `wp_options` a tablas SQL indexadas de alto rendimiento.
- **Escudo Pre-WordPress (`solutiontech-waf-bridge.php`)**: MU-Plugin opcional en 1 clic que frena SQLi, PHP2Shell, phpAfterShell y escáneres antes de cargar plugins/temas.
- **Monitor de Integridad FIM SHA-256 y Bóveda de Cuarentena**: Auditoría criptográfica diaria de archivos críticos y plugins/temas con visor de solo lectura y aislamiento/restauración en `wp-content/solutiontech-quarantine/`.
- **Passkeys WebAuthn FIDO2 + WooCommerce Frontend**: Inicio de sesión sin contraseñas en PHP puro (CBOR/COSE ES256/RS256) y soporte nativo de 2FA/Turnstile/Passkeys en formularios de WooCommerce.
- **Content-Security-Policy (CSP), Firewall REST API y Application Passwords**: Constructor visual CSP con recolector de violaciones, rate-limit y whitelist de namespaces REST.
- **Auditoría OWASP Top 10 / ISO 27001 y WP-CLI (`wp solutiontech`)**: Diagnóstico de postura del servidor, gestión de administradores inactivos y automatización CLI.
- **Informes Ejecutivos Interactivos y Funcionales**: Selector de período (`24h`/`7d`/`30d`/`90d`), gráficos SVG diarios y comparativa de tendencia, logotipo personalizado, tabla filtrable, exportación JSON y HTML/PDF imprimible.

## Versión 2.9.0

Parche crítico de seguridad PHP (boletín del 19 de noviembre de 2026) con protección activa en el Micro-WAF y detección en tiempo real en el Escáner CVE:
- **Escudo Activo phpAfterShell y PHP-FPM (`CVE-2026-126714`, `CVE-2026-115560`, `CVE-2026-129289`, `CVE-2026-129538`)**: Bloqueo en tiempo real en el Micro-WAF de abuso de `PHP_SESSION_UPLOAD_PROGRESS`, inyección de objetos PHP en cargas `multipart/form-data`, cookies de sesión y peticiones públicas no autenticadas, cabeceras de contrabando HTTP (*Request Smuggling*) y recorridos maliciosos en `PATH_INFO`.
- **Endurecimiento Interno de `php://input` (`CVE-2026-129289`)**: Lectura íntegra del flujo `php://input` en el analizador JSON del WAF para impedir bytes residuales en conexiones FastCGI persistentes (`fastcgi_keep_conn` / `enablereuse`).
- **Escáner CVE PHP Actualizado**: Auditoría en vivo frente a las versiones parcheadas oficiales (**PHP 8.2.36+, 8.3.37+, 8.4.28+, 8.5.13+ y 8.6.0+**), incluyendo los fallos Use-After-Free específicos de PHP 8.5 (`CVE-2026-129182` y `CVE-2026-129474`).
- **Diagnóstico y Salud del Sitio Mejorados**: Inspección en vivo de `session.save_handler`, `zend.exception_ignore_args` y `cgi.fix_pathinfo` con comandos de mitigación inmediata para `php.ini`, Nginx FastCGI y Apache.

## Versión 2.2.0

Informes ejecutivos de seguridad corporativos para clientes, motor de reglas WAF personalizadas (Custom Firewall Rules) y visualización geográfica de procedencia de amenazas en tiempo real:
- **Generador de Informes Ejecutivos para Clientes (PDF / HTML)**: Generación instantánea de reportes ejecutivos listos para imprimir (`window.print()`) o descargar como HTML autónomo, con índice de seguridad (Score), resumen de mitigación por vector de ataque, estado de salud del CMS/plugins, top de procedencia geográfica y recomendaciones técnicas personalizadas con el nombre de tu agencia o empresa.
- **Motor de Reglas WAF Personalizadas (Custom Firewall Rules)**: Creación de reglas a medida desde el panel de administración sobre URI, Query String, User-Agent o contenido POST con operadores contiene, igual, comienza con y expresiones regulares seguras (anti-ReDoS), con opciones de bloqueo inmediato (HTTP 403) o modo monitor/registro forense.
- **Procedencia Geográfica de Amenazas en Tiempo Real**: Visualización gráfica y agregación de los países de origen de los ataques neutralizados por el Firewall y las defensas perimetrales, con banderas Unicode, conteo exacto de incidentes y porcentajes relativos en el Centro de Inteligencia de Amenazas.
- **Enriquecimiento Forense de Auditoría**: Registro automático del código de país ISO en cada evento de auditoría para trazabilidad geográfica avanzada.

## Versión 2.1.0

Defensa activa y endurecimiento de autenticación: validación de contraseñas filtradas en brechas públicas mediante el modelo privado k-Anonymity (HaveIBeenPwned API), bloqueo instantáneo de IPs atacantes en el primer intento con nombres de usuario prohibidos de diccionario, y Botón de Pánico / Kill-Switch global para revocación masiva de sesiones en emergencias de seguridad.

El plugin no modifica archivos del núcleo ni `.htaccess`. La red de agencia y telemetría son 100% opt-in (desactivadas por defecto).

## Novedades 2.1.0

- **Protección contra Contraseñas Filtradas (HaveIBeenPwned k-Anonymity API)**: Inspección en tiempo real de contraseñas de usuarios contra bases de datos públicas de brechas de seguridad. Implementa el modelo matemático k-Anonymity estricto: solo los primeros 5 caracteres del hash SHA-1 viajan a la API con encabezado `Add-Padding`, garantizando que la contraseña en texto plano y el hash completo jamás salgan de tu servidor.
- **Bloqueo Instantáneo por Nombres de Usuario Prohibidos**: Neutralización inmediata de bots y atacantes en el 1er intento cuando intentan autenticarse con nombres genéricos de diccionario (`admin`, `administrator`, `root`, `test`, `guest`, `user`, etc.), bloqueando la IP sin conceder margen de reintentos ni fuerza bruta.
- **Botón de Pánico / Global Session Kill-Switch**: Panel de emergencia en la sección de Dispositivos y Sesiones que permite revocar de inmediato todos los tokens de sesión activos de WordPress en todo el sitio con un solo clic, permitiendo mantener la sesión del administrador actual o invalidar absolutamente todas las sesiones.

## Versión 2.0.0

Auditoría integral de ciberseguridad, blindaje defensivo de arquitectura, mitigación SSRF en webhooks corporativos, rate-limiting estricto por IP en endpoints REST de la Red de Amenazas, Micro-WAF con inspección profunda de cuerpos JSON y decodificación multinivel, y purga total en desinstalación.

El plugin no modifica archivos del núcleo ni `.htaccess`. La red de agencia y telemetría son 100% opt-in (desactivadas por defecto).

## Novedades 2.0.0

- **Blindaje contra SSRF en Webhooks**: Despacho de notificaciones mediante transporte nativo protegido `wp_safe_remote_post()`, bloqueando peticiones maliciosas dirigidas a subredes privadas o servicios cloud.
- **Control de Tasa (Rate-Limiting) en Endpoints REST**: Suspensión temporal automática (HTTP 429) por 15 minutos ante más de 10 intentos fallidos de API Key en los endpoints de inteligencia de amenazas.
- **Micro-WAF para Cargas JSON**: Inspección de cuerpos `application/json` en `php://input` para proteger APIs REST y llamadas asíncronas contra inyecciones SQL, XSS y LFI/RCE sin capturar contraseñas.
- **Resistencia a Evasión por Doble Codificación**: Decodificación profunda multinivel (Multi-Pass URL Decoding) en el WAF para frustrar técnicas de evasión de rutas.
- **Purga Total en Desinstalación (`uninstall.php`)**: Rutina exhaustiva de limpieza que elimina datos de la Red de Agencia, CVE Scanner, transitorios y ganchos cron en desinstalaciones individuales y redes Multisite.

## Novedades 1.50.0

- **Red Global de Inteligencia de Amenazas (Threat Network)**: Conexión distribuida y opcional para sincronizar en tiempo real listas negras y listas blancas de IPs de ciberseguridad directamente con el servidor central de Solutiontech.
- **Soporte de Rol Dual (Modo Nodo vs Modo Hub Central)**: Capacidad para funcionar como un nodo cliente que recibe directivas de protección o como un servidor central Hub para agencias digitales que gestionan y protegen múltiples sitios de clientes.
- **Generador Criptográfico de Claves API**: Consola integrada en modo Hub para emitir, copiar en un clic, revocar y administrar claves seguras (`st_net_...`) para sitios clientes autorizados.
- **Jerarquía Estricta Anti-Autobloqueo**: Prioridad absoluta (#1) de la Lista Blanca Local del cliente, la cual invalida cualquier bloqueo global y previene bloqueos no deseados de los administradores.
- **Stream de Telemetría de Amenazas en Vivo**: Panel en tiempo real en el Hub para visualizar ataques interceptados por los clientes con acción rápida de bloqueo en toda la red con 1 clic.

## Novedades 1.40.0

- **Escáner de Vulnerabilidades Conocidas (CVE)**: Inspección exhaustiva del núcleo de WordPress, plugins y temas contra registros públicos oficiales de CVEs y vulnerabilidades conocidas, evaluando operadores de versiones afectadas y versiones con parche disponible.
- **Pestaña y Menú Lateral "Escáner CVE"**: Acceso directo desde la barra de navegación del plugin a una interfaz dedicada con métricas de severidad (Crítica, Alta, Media, Baja), botón de escaneo inmediato, resumen de componentes analizados y tabla con enlace directo a CVE.org / NVD.
- **Alertas Proactivas Programadas (WP-Cron)**: Tarea periódica desatendida que comprueba si los componentes instalados han reportado nuevas vulnerabilidades críticas y envía alertas de inmediato a tus correos y canales Webhook (Discord, Slack, Telegram o JSON).
- **Chequeo en Salud del Sitio (`WP_Site_Health`)**: 6º control nativo de seguridad que certifica si la instalación cuenta con plugins o temas vulnerables sin parchar.

## Novedades 1.30.0

- **Perfiles de Configuración en 1 Clic (Presets)**: Configuración instantánea en el panel de Resumen con 4 perfiles preoptimizados: *Básico*, *Recomendado (⭐)*, *Tienda / WooCommerce* y *Blindaje Total*. Aplica directivas recomendadas sin sobrescribir secretos, claves API ni emails configurados.
- **Webhooks de Notificación Instantánea**: Envío de alertas de seguridad críticas en tiempo real a Discord (rich embeds), Slack (bloques con markdown), Telegram (Bot API) y Webhooks Genéricos REST JSON. Despacho asíncrono y no bloqueante con botón de prueba integrado.
- **Integración con Salud del Sitio (`WP_Site_Health`)**: 5 chequeos oficiales de seguridad en `Herramientas > Salud del sitio` para certificar el Micro-WAF, 2FA en administradores, integridad criptográfica del núcleo CMS, blindaje de la carpeta `/uploads/` y protección de la ruta `wp-login.php`.

## Novedades 1.24.0

- **Centro de Monitoreo de Amenazas (Threat Defense Center)**: Nueva pestaña analítica dedicada con indicador de Nivel de Amenaza dinámico, 5 tarjetas KPI (Total Neutralizado, Ataques WAF, Fuerza Bruta, Bots de Spam, Perímetro GeoIP/Blacklist), gráfico de barras de distribución de vectores y ranking de las Top 5 IPs hostiles reincidentes con botón de bloqueo rápido.
- **Generador de Informes Forenses por Rangos de Fechas (CSV)**: Selector de fecha de inicio ("Desde") y fecha de fin ("Hasta"), con filtros por categoría de ataque (WAF, Fuerza Bruta, Anti-Bot, GeoIP/Blacklist) y severidad (Crítica, Alta) para exportar reportes forenses completos en formato CSV para auditorías de ciberseguridad y centros de datos.
- **Lista Negra Automática ante Ataques Críticos**: Neutralización activa que agrega de inmediato a la Lista Negra permanente a cualquier IP que intente inyecciones SQL (SQLi), ejecución remota o inclusión de archivos (LFI/RCE) o escaneos hostiles automáticos (sqlmap, wpscan, nikto, etc.), protegiendo IPs locales y listas blancas.
- **Gestor de Actualizaciones Automáticas de Seguridad**: Módulo centralizado en la sección de Hardening que permite forzar con un solo clic la aplicación automática de parches de seguridad del Core de WordPress, así como la actualización desatendida para todos los plugins y temas instalados.

## Novedades 1.23.2

- **Internacionalización completa (12 idiomas y variantes)**: Inclusión nativa de paquetes de traducción completos (`.po` y `.mo` compilados) para Español (Chile `es_CL`, México `es_MX`, Argentina `es_AR`, Colombia `es_CO`, Perú `es_PE`, España `es_ES`), Inglés (`en_US`), Portugués (`pt_BR`, `pt_PT`), Francés (`fr_FR`), Italiano (`it_IT`), Ruso (`ru_RU`) y Chino Simplificado (`zh_CN`), cargados automáticamente en el panel de administración según el idioma del sitio.

## Novedades 1.23.1

- **URL de acceso protegida desactivada por defecto**: La funcionalidad de ocultar y cambiar la ruta de login ahora viene desactivada por defecto en nuevas instalaciones. El administrador puede activarla explícitamente y configurar su slug personalizada cuando lo desee, eliminando cualquier riesgo de bloqueo accidental tras la activación.

## Novedades 1.23.0

- **Códigos de Recuperación de Emergencia para 2FA (Backup Codes)**: Generación segura de lotes de 8 códigos de un solo uso protegidos criptográficamente en el perfil de usuario para contingencias ante pérdida de app o correo.
- **Protección Anti-Bot con Cloudflare Turnstile**: Integración completa con el desafío inteligente y sin fricción de Cloudflare Turnstile en formularios de acceso, registro y recuperación de contraseña.
- **Escáner de Scripts en Subidas (Malware Upload Shield)**: Verificación automática de la carpeta `/wp-content/uploads/` desde el panel de diagnósticos para detectar y alertar sobre la presencia indebida de scripts PHP ejecutables.
- **Filtro y Búsqueda en Vivo en Audit Log**: Interfaz interactiva instantánea con buscador por texto (usuario, IP, detalle) y selector por categoría de evento en el registro de auditoría.

## Novedades 1.22.0

- **2FA con Aplicaciones Authenticator (TOTP - RFC 6238)**: Integración pura en PHP del estándar RFC 6238 para vincular Google Authenticator, Microsoft Authenticator o Authy mediante código QR y clave secreta Base32 desde el perfil de usuario.
- **Alertas de Seguridad por Correo en Tiempo Real**: Notificaciones instantáneas con plantilla HTML formateada y control anti-saturación de 1 hora por IP/evento para bloqueos de fuerza bruta, ataques detectados por el Micro-WAF y discrepancias en archivos del núcleo de WordPress.
- **Restricción Geográfica por Países (GeoIP)**: Control perimetral basado en cabeceras de proxy inverso y Cloudflare (`CF-IPCountry`, `X-Country-Code`, etc.) en modos Lista Blanca o Lista Negra para proteger el login/admin o todo el sitio.
- **Widget de Seguridad en el Escritorio de WordPress**: Monitor de control en el panel de inicio (`wp_dashboard_setup`) con medidor circular de score de seguridad, estado de protecciones clave y conteo de amenazas neutralizadas en las últimas 24 horas.

## Novedades 1.21.0

- **Micro-WAF (Firewall de Aplicación Web Ligero)**: Inspección temprana de peticiones entrantes para detectar y neutralizar inyecciones SQL (SQLi), Cross-Site Scripting (XSS), inclusión de archivos y ejecución remota de comandos (LFI / Path Traversal / RCE) y herramientas/scanners maliciosos (`sqlmap`, `nikto`, `wpscan`, etc.) con registro en el Audit Log (`waf_blocked_request`).
- **Listas de Control de Acceso por IP**: Gestión de Lista Blanca (Whitelist) de IPs exentas de bloqueos y Lista Negra (Blacklist) permanente para denegar de forma inmediata cualquier acceso al sitio con respuesta HTTP 403 (compatible con IPv4, IPv6 y notación de subredes CIDR).
- **Verificador de Integridad del Core de WordPress (Core Checksums)**: Comprobación automatizada de los archivos del CMS instalados contra los hashes criptográficos MD5 oficiales provistos por la API de WordPress.org, identificando archivos alterados o faltantes desde la pestaña de Diagnóstico.
- **Puntuación y Diagnóstico de Salud**: Integración del Micro-WAF, Core Integrity y reglas de IP en la evaluación de seguridad del panel principal.

## Novedades 1.20.0

- **Autenticación en Dos Pasos (2FA por Correo / Email OTP)**: Envío automático de códigos de seguridad numéricos de 6 dígitos con validez de 10 minutos para autorizar inicios de sesión en cuentas administrativas o globales.
- **Límite de Intentos para Códigos 2FA**: Protección con revocación automática del token tras 3 intentos fallidos y registro en el Audit Log (`2fa_code_sent`, `2fa_login_success`, `2fa_login_failed`).
- **Políticas de Contraseñas Fuertes**: Validación estricta de complejidad mínima (12 caracteres, mayúsculas, minúsculas, números y símbolos) al crear o modificar contraseñas en perfiles y formularios de restablecimiento.
- **Caducidad Periódica de Contraseñas**: Opción de aviso de seguridad tras 30, 60, 90 o 180 días del último cambio de contraseña.
- **Integración con Evaluación de Seguridad**: Nuevos controles incorporados en el cálculo de salud de seguridad del dashboard.

## Novedades 1.19.0

- **Infraestructura Oficial de Internacionalización (i18n)**: Inclusión de la plantilla estándar GNU gettext `languages/solutiontech-seguridad-de-acceso.pot` con más de 500 cadenas traducibles catalogadas con sus líneas de origen y metadatos.
- **Carga Automática de Textdomain**: Declaración estándar de `Domain Path: /languages` en la cabecera para localización nativa automática por el núcleo de WordPress.
- **Soporte de Traducción Universal**: Totalmente compatible con Poedit, Loco Translate, WP-CLI y el sistema GlotPress del repositorio oficial de WordPress.org.

## Novedades 1.18.0

- **Trampa Honeypot Anti-Spam Invisible**: Inyección de campos ocultos señuelo en los formularios de acceso, recuperación de contraseña, registro y comentarios para interceptar y bloquear automáticamente robots de spam sin requerir CAPTCHAs invasivos.
- **Bloqueo de Pingbacks y Protección Anti-DDoS**: Retira la cabecera `X-Pingback` y desactiva los métodos XML-RPC de pingback (`pingback.ping` y `pingback.extensions.getPingbacks`) para impedir ataques de amplificación de denegación de servicio.
- **Filtro de Velocidad de Envío (Time-Gate)**: Descarte opcional de envíos de formularios completados en menos de 2 segundos mediante tokens firmados.
- **Integración de Salud y Puntuación**: Nuevas comprobaciones añadidas al cálculo de seguridad del panel de administración.

## Novedades 1.17.0

- **Hardening del Core y Ocultación de Huellas**: Elimina la metaetiqueta `generator` del `<head>`, la versión de WordPress en feeds RSS/Atom y los parámetros `?ver=` en scripts y estilos públicos del frontend que revelan la versión exacta del CMS.
- **Limpieza de Enlaces de Descubrimiento**: Retira del encabezado HTML las etiquetas obsoletas o innecesarias: RSD (*Really Simple Discovery*), WLWManifest (*Windows Live Writer*) y los discovery links de oEmbed.
- **Desactivación del Editor de Archivos Integrado**: Bloquea el editor de código de temas y plugins dentro del panel de administración (`DISALLOW_FILE_EDIT` y filtro de capacidades `edit_themes`, `edit_plugins`, `edit_files`) para evitar la inyección de puertas traseras si una cuenta administrativa es vulnerada.
- **Diagnósticos y Evaluación de Seguridad**: Integración de los nuevos módulos de hardening en el cálculo de salud de seguridad y comprobación del estado del editor en el panel de diagnósticos.

## Novedades 1.16.0

- **Limpieza programada con WP-Cron**: Tarea asíncrona diaria (`solutiontech_seguridad_acceso_daily_cleanup`) para depuración automática de eventos de auditoría y errores 404 fuera de los días de retención.
- **Exportación a CSV Segura**: Descarga de historiales de *Audit Log* y *Monitor 404* en formato `.csv` con cabecera BOM UTF-8 (compatibilidad completa con Excel) y protección contra inyección de fórmulas CSV.
- **Caché en Memoria (*Runtime Caching*)**: Consulta de configuración optimizada con almacenamiento en memoria por ciclo de petición para evitar llamadas redundantes a la base de datos.

## Novedades 1.15.0

- **Google reCAPTCHA v3**: Protección invisible contra bots y ataques automatizados en formularios de login y recuperación de contraseña, con umbral de puntuación configurable (0.1 a 0.9).
- **Cabeceras de Seguridad HTTP (Security Headers)**: Inyección directa de directivas de respuesta (`X-Frame-Options`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` y `Strict-Transport-Security` / HSTS).
- **Bloqueo Progresivo por Fuerza Bruta**: Escalamiento exponencial del tiempo de bloqueo ante reincidencias de una misma dirección IP (1.er bloqueo: tiempo base, 2.º bloqueo: 4x, 3.er bloqueo: 24 horas).
- **Puntuación y Diagnóstico**: Integración de los nuevos módulos en el cálculo de salud de seguridad del dashboard.

## Novedades 1.14.4

- Corrige la advertencia `update_modification_detected` reportada por Plugin Check al retirar el módulo de gestión de actualizaciones automáticas para cumplir estrictamente con las directrices de WordPress.org.

## Novedades 1.14.3

- Aclara que eliminar una fila 404 solo borra el historial y no corrige la URL inexistente.
- Renombra la acción de redirección como “Resolver permanentemente”.
- Al resolver desde el monitor, muestra un formulario específico y guarda una redirección 301 permanente por defecto.
- El registro 404 se retira automáticamente cuando la redirección se guarda correctamente.

## Novedades 1.14.2

- Corrige los hallazgos del nuevo reporte de Plugin Check sobre metadatos, saneamiento de entradas, verificación de nonce y prefijos globales.
- Incorpora `Tested up to: 7.1` y adapta el `readme.txt` al inglés estándar requerido por WordPress.org.
- Sustituye el filtro de actualización de plugins por las preferencias nativas de WordPress, sin intervenir en el actualizador durante su ejecución.
- Refuerza el tratamiento de rutas, REST, parámetros conservados en redirecciones y archivos JSON importados.
- Documenta las lecturas legítimas sin nonce y amplía las pruebas preventivas del paquete.

## Novedades 1.14.1

- Corrige la cadena traducible del correo de bloqueo para evitar que PHP interprete `$s` como una variable.
- Mantiene los marcadores `%1$s`, `%2$s` y `%3$s` como texto estático y ordenable por los traductores.
- Añade una prueba del contenido final del correo y una regresión contra interpolación en cadenas traducibles.

## Novedades 1.14.0

- Añade un modo catálogo de WooCommerce dentro de la sección Contenido.
- Permite ocultar los botones de compra y redirigir carrito y pago hacia la tienda.
- Bloquea la compra también a nivel de producto para impedir accesos manuales mediante `?add-to-cart=` o solicitudes de WooCommerce.
- Puede aplicar las restricciones a administradores o permitirles probar el proceso de compra.
- Oculta opcionalmente los selectores y datos de variaciones.
- Conserva disponibles los enlaces de pago y confirmación de pedidos existentes.

## Novedades 1.13.5

- Resuelve los 32 hallazgos de internacionalización informados por Plugin Check.
- Añade contexto para traductores en todas las cadenas con variables.
- Numera los marcadores de cadenas con varios valores para que las traducciones puedan reordenarlos con seguridad.
- Documenta la consulta exacta e indexada de sesiones para evitar el falso positivo genérico de consulta lenta.

## Novedades 1.13.4

- Evita que el cierre por inactividad intercepte las llamadas REST del editor de bloques antes de que WordPress defina `REST_REQUEST`.
- Detecta REST mediante la constante, el prefijo configurable de la API y el parámetro `rest_route` para instalaciones sin enlaces permanentes.
- Aplica la misma detección al motor de redirecciones y al monitor 404.
- Elimina variables sin uso en el enrutado del acceso.
- Enmascara las IP en la tabla visible del Audit Log, conservando el dato completo únicamente en el almacenamiento local para trazabilidad.

## Novedades 1.13.3

- Restringe las redirecciones para que tanto el origen como el destino pertenezcan al dominio actual.
- Rechaza dominios externos escritos con protocolo, sin protocolo o como URL relativa (`//dominio/ruta`).
- Desactiva en la práctica las reglas externas antiguas al descartarlas durante la lectura segura.
- Actualiza las ayudas y avisos del formulario para explicar la restricción antes de guardar.

## Novedades 1.13.2

- Corrige las redirecciones cuyo origen se pega sin `http://` o `https://`, incluyendo instalaciones en subdirectorios.
- Repara al leerlas las reglas antiguas que habían guardado el dominio como parte de la ruta, sin exigir crearlas nuevamente.
- Acepta como equivalentes los accesos HTTP y HTTPS del mismo host cuando utilizan sus puertos estándar.
- Corrige destinos escritos como URL relativa al protocolo (`//dominio/ruta`).
- Evita detener la respuesta si otro componente de WordPress cancela la cabecera de redirección.

## Novedades 1.13.1

- El panel administrativo utiliza todo el ancho disponible en pantallas grandes.
- Elimina el límite anterior de 1380 px sin alterar los puntos de quiebre de tablet y móvil.

## Novedades 1.13.0

- Muestra las sesiones abiertas de otros usuarios, agrupadas por cuenta y dispositivo.
- Permite cerrar una sesión concreta sin afectar las demás, además de conservar el cierre masivo por cuenta.
- Protege la sesión actual del administrador contra cierres accidentales.
- Usa identificadores HMAC en los formularios para no exponer cookies, tokens ni verificadores almacenados.
- Adapta las tablas de sesiones a tarjetas legibles en pantallas móviles.

## Novedades 1.12.5

- Corrige la normalización de rutas en instalaciones de WordPress dentro de subdirectorios y los puertos HTTP(S) predeterminados.
- Refuerza la validación de redirecciones, descarta reglas guardadas corruptas, duplicadas o cíclicas y permite respuestas externas válidas para accesos bloqueados.
- Corrige la anonimización de IPv6, la etiqueta de orígenes 404 y la conservación de valores seguros al importar respaldos antiguos.
- Valida extensión, tamaño, estado y origen de los archivos JSON importados.
- Mantiene visible el mensaje de espera del limitador, añade compatibilidad de copia sin Clipboard API y respeta todos los campos editables.
- Elimina correctamente los datos por sitio en WordPress Multisite y amplía las pruebas automáticas y responsive.

## Novedades 1.12.4

- Rediseña Diagnóstico con filas uniformes de ancho completo y estados alineados.
- Separa sus estilos de los accesos interactivos del Resumen para evitar proporciones incorrectas.
- Normaliza tarjetas y cabeceras en pantallas pequeñas para mejorar la consistencia del panel completo.

## Novedades 1.12.3

- Retira la cabecera promocional superior del panel para aprovechar mejor el espacio disponible.
- El contenido comienza directamente con la navegación y la sección seleccionada.

## Novedades 1.12.2

- Convierte los 12 controles del resumen en accesos directos a su sección de configuración.
- Añade navegación por teclado, foco visible y desplazamiento adaptado a las preferencias de movimiento del navegador.

## Novedades 1.12.1

- Mejora el contraste del botón «Copiar URL» en sus estados normal, foco, hover y confirmación.
- Renombra la sección técnica como «Protección del sitio» para utilizar un lenguaje más claro.

## Novedades 1.12.0

- Nuevo monitor de errores 404 agrupado por ruta.
- Contadores, primera y última detección, origen sin parámetros y dispositivo general.
- Creación de redirecciones con la URL 404 precargada.
- Exclusión de bots conocidos, rutas críticas y solicitudes técnicas.
- Retención configurable entre 7 y 90 días y límite de 100, 250 o 500 URLs.
- Eliminación individual y vaciado seguro del historial.
- El monitor no guarda direcciones IP ni parámetros de consulta.
- Nueva identidad visual basada en azul `#223C6A` y naranja `#EF9618`.
- Rediseño del gestor de redirecciones para eliminar la antigua paleta verde.

## Novedades 1.11.0

- Nueva sección lateral «Sesiones» con los dispositivos activos de la cuenta actual.
- Vista administrativa de cuentas con sesiones y revocación segura por usuario.
- Acción para cerrar las demás sesiones sin expulsar al administrador actual.
- Política opcional de una sola sesión activa por cuenta.
- Cierre por inactividad configurable entre 15 minutos y 24 horas.
- Alertas opcionales por dispositivo nuevo usando IP y navegador de los tokens nativos de WordPress.
- Alcance configurable para aplicar las políticas solo a administradores o a todos los usuarios.
- Nuevos eventos de sesiones integrados con Audit Log.

## Novedades 1.10.0

- Gestor de redirecciones desde una ruta específica del sitio hacia una URL específica.
- Alta, edición, activación, desactivación y eliminación de reglas.
- Códigos HTTP 301, 302, 307 y 308.
- Conservación opcional de parámetros de consulta y contador de usos.
- Protección contra duplicados, bucles y rutas críticas de WordPress.
- Integración con exportación, importación, restablecimiento y desinstalación.

## Novedades 1.9.0

- Nueva navegación lateral organizada en Resumen, Acceso, Protección, Supervisión y Herramientas.
- Barra lateral fija en escritorio y menú «Secciones» desplegable en pantallas pequeñas.
- Sección activa reflejada en la URL y recordada durante la sesión.
- Estados accesibles mediante `aria-current` y `aria-expanded`.
- Versión visible al pie del menú.
- Corrección del guardado de la política de conservación de datos al desinstalar.

## Novedades 1.8.0

- Modo de emergencia con `SOLUTIONTECH_ACCESS_RECOVERY`.
- Exportar e importar configuración en JSON.
- Restablecimiento seguro.
- Exclusiones de IP para rate limiting.
- Auditoría de cambios de configuración.
- Conservación opcional de datos al desinstalar.
- Nueva sección de herramientas y recuperación.

## Novedades 1.7.0

- Acceso directo desde el menú lateral de WordPress.
- Icono de candado con `dashicons-lock`.
- Menú visible solo para usuarios con `manage_options`.
- Redirecciones y enlace de ajustes adaptados al nuevo panel principal.

## Novedades 1.6.0

- Excepciones para el bloqueo de creación de usuarios.
- Permitir creación manual por administradores.
- Permitir registro de clientes de WooCommerce.
- Selección de roles permitidos para nuevas cuentas.
- Validación de roles contra los roles registrados en WordPress.

## Novedades 1.5.0

- Nueva opción para bloquear la creación de usuarios.
- Bloquea registro público, creación desde el administrador y REST API.
- Añade compatibilidad con Multisite.
- No afecta a los usuarios existentes.

## Novedades 1.4.2

- Tres estados de autoactualización por plugin:
  - Usar configuración de WordPress.
  - Forzar autoactualización.
  - Forzar desactivada.
- Acciones masivas para aplicar una política a todos.
- Compatibilidad con la selección de plugins guardada en 1.4.1.

## Novedades 1.4.1

- Selector individual de plugins para autoactualizaciones.
- Botones “Seleccionar todos” y “Ninguno”.
- Validación de los plugins seleccionados contra la lista instalada.
- El selector no altera la configuración nativa de WordPress cuando está desactivado.

## Novedades 1.4.0

- Controles opcionales para actualizaciones automáticas de WordPress y plugins.
- Diagnóstico de compatibilidad para Multisite, subdirectorios, proxy/CDN, WooCommerce y Recovery Mode.
