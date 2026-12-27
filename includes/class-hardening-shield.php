<?php
/**
 * Módulo de Blindaje Avanzado Anti-Intrusión y Anti-Sabotaje (v3.2.0).
 *
 * Incluye:
 * - Escudos .htaccess a nivel de servidor web (Pre-PHP) para /wp-content/upgrade/ (CVE-2026-119977)
 *   y /wp-content/uploads/ (bloqueo de ejecución PHP).
 * - Auditoría y endurecimiento seguro de permisos (chmod) para wp-config.php y .htaccess.
 * - Cortafuegos de Subidas en Tiempo Real (wp_handle_upload_prefilter).
 * - Candado Temporal de Escritura (Modo Solo-Lectura con desbloqueo temporal por 15/30/60 min).
 * - Propietario Protegido (Owner Lock) y PIN Anti-Sabotaje / Anti-Desactivación.
 * - Auditor y Limpiador de Tareas WP-Cron maliciosas u ocultas.
 * - Firewall y Monitor de Conexiones HTTP Salientes (pre_http_request).
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Hardening_Shield {

	const MARKER_START              = '# BEGIN Solutiontech Hardening Shield';
	const MARKER_END                = '# END Solutiontech Hardening Shield';
	const OPTION_EGRESS_LOG         = 'solutiontech_seguridad_acceso_egress_log';
	const OPTION_PIN_HASH           = 'solutiontech_seguridad_acceso_tamper_pin';
	const OPTION_PLUGIN_ALLOWLIST   = 'solutiontech_seguridad_acceso_plugin_allowlist';
	const OPTION_OS_DIR_LOCK        = 'solutiontech_seguridad_acceso_os_dir_lock';
	const TRANSIENT_WRITE_UNLOCK    = 'solutiontech_write_lock_unlocked_until';
	const TRANSIENT_PIN_UNLOCK      = 'solutiontech_tamper_pin_unlocked_';
	const TRANSIENT_PLUGIN_WATCHDOG = 'solutiontech_plugin_watchdog_cache';

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Inicializa WP_Filesystem en modo directo cuando está disponible.
	 *
	 * @return WP_Filesystem_Base|null
	 */
	private function get_filesystem() {
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( function_exists( 'WP_Filesystem' ) ) {
			if ( ! $wp_filesystem ) {
				WP_Filesystem();
			}
			if ( is_object( $wp_filesystem ) ) {
				return $wp_filesystem;
			}
		}
		return null;
	}

	/* =========================================================================
	   1. Escudos .htaccess a nivel de servidor web (Pre-PHP)
	   ========================================================================= */

	/**
	 * Devuelve la ruta destino y reglas Apache/LiteSpeed para cada escudo soportado.
	 *
	 * @param string $target 'upgrade' o 'uploads'.
	 * @return array|WP_Error
	 */
	public function get_htaccess_target_spec( $target ) {
		$target = sanitize_key( (string) $target );
		if ( 'upgrade' === $target ) {
			$dir   = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/upgrade' : ABSPATH . 'wp-content/upgrade';
			$rules = implode(
				"\n",
				array(
					self::MARKER_START,
					'# Bloqueo total de acceso HTTP a /wp-content/upgrade/ (mitigacion Pre-PHP CVE-2026-119977).',
					'<IfModule mod_authz_core.c>',
					'    Require all denied',
					'</IfModule>',
					'<IfModule !mod_authz_core.c>',
					'    Order allow,deny',
					'    Deny from all',
					'</IfModule>',
					'<IfModule mod_php.c>',
					'    php_flag engine off',
					'</IfModule>',
					self::MARKER_END,
				)
			);
			return array(
				'target' => 'upgrade',
				'dir'    => $dir,
				'path'   => trailingslashit( $dir ) . '.htaccess',
				'rules'  => $rules,
			);
		}

		if ( 'uploads' === $target ) {
			$uploads = function_exists( 'wp_upload_dir' ) ? wp_upload_dir() : array();
			$dir     = ! empty( $uploads['basedir'] ) ? $uploads['basedir'] : ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/uploads' : ABSPATH . 'wp-content/uploads' );
			$rules   = implode(
				"\n",
				array(
					self::MARKER_START,
					'# Impide la ejecucion directa de scripts PHP/CGI en /wp-content/uploads/ manteniendo medios intactos.',
					'<FilesMatch "\.(?:php[0-9]?|phtml|phar|phps|pht|inc|shtml|cgi|pl|py|jsp|asp|aspx|sh)$">',
					'    <IfModule mod_authz_core.c>',
					'        Require all denied',
					'    </IfModule>',
					'    <IfModule !mod_authz_core.c>',
					'        Order allow,deny',
					'        Deny from all',
					'    </IfModule>',
					'</FilesMatch>',
					'<IfModule mod_php.c>',
					'    php_flag engine off',
					'</IfModule>',
					self::MARKER_END,
				)
			);
			return array(
				'target' => 'uploads',
				'dir'    => $dir,
				'path'   => trailingslashit( $dir ) . '.htaccess',
				'rules'  => $rules,
			);
		}

		return new WP_Error( 'invalid_target', __( 'Destino de escudo .htaccess no válido.', 'solutiontech-seguridad-de-acceso' ) );
	}

	/**
	 * Comprueba el estado actual de los escudos .htaccess en /upgrade/ y /uploads/.
	 *
	 * @return array
	 */
	public function get_htaccess_shields_status() {
		$out = array();
		foreach ( array( 'upgrade', 'uploads' ) as $key ) {
			$spec     = $this->get_htaccess_target_spec( $key );
			$dir      = $spec['dir'];
			$path     = $spec['path'];
			$exists   = is_file( $path );
			$active   = false;
			$writable = is_dir( $dir ) ? wp_is_writable( $dir ) : wp_is_writable( dirname( $dir ) );
			if ( $exists && is_readable( $path ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
				$raw    = (string) @file_get_contents( $path );
				$active = ( false !== strpos( $raw, self::MARKER_START ) && false !== strpos( $raw, self::MARKER_END ) );
			}
			$out[ $key ] = array(
				'target'   => $key,
				'dir'      => $dir,
				'path'     => $path,
				'exists'   => $exists,
				'active'   => $active,
				'writable' => $writable,
			);
		}
		return $out;
	}

	/**
	 * Despliega o actualiza de forma no destructiva el bloque .htaccess en /upgrade/ o /uploads/.
	 *
	 * @param string $target 'upgrade' o 'uploads'.
	 * @return true|WP_Error
	 */
	public function deploy_htaccess_shield( $target ) {
		$spec = $this->get_htaccess_target_spec( $target );
		if ( is_wp_error( $spec ) ) {
			return $spec;
		}
		$dir  = $spec['dir'];
		$path = $spec['path'];

		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return new WP_Error( 'dir_create_failed', __( 'No se pudo crear el directorio destino para el escudo .htaccess.', 'solutiontech-seguridad-de-acceso' ) );
		}
		if ( ! wp_is_writable( $dir ) ) {
			return new WP_Error( 'dir_not_writable', __( 'El directorio destino no tiene permisos de escritura para crear .htaccess.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$existing = '';
		if ( is_file( $path ) && is_readable( $path ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			$existing = (string) @file_get_contents( $path );
		}

		// Reemplazar bloque previo si existe, preservando cualquier otra regla del usuario.
		$pattern = '/' . preg_quote( self::MARKER_START, '/' ) . '.*?' . preg_quote( self::MARKER_END, '/' ) . '\s*/s';
		$cleaned = trim( (string) preg_replace( $pattern, '', $existing ) );
		$final   = '' !== $cleaned ? $spec['rules'] . "\n\n" . $cleaned . "\n" : $spec['rules'] . "\n";

		$fs = $this->get_filesystem();
		if ( $fs && $fs->put_contents( $path, $final, FS_CHMOD_FILE ) ) {
			return true;
		}

		// Fallback seguro solo en entornos headless/CLI donde WP_Filesystem no use método direct.
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		if ( false !== @file_put_contents( $path, $final ) ) {
			return true;
		}

		return new WP_Error( 'write_failed', __( 'No fue posible escribir el archivo .htaccess de protección.', 'solutiontech-seguridad-de-acceso' ) );
	}

	/**
	 * Retira limpiamente únicamente el bloque de Solutiontech del archivo .htaccess destino.
	 *
	 * @param string $target 'upgrade' o 'uploads'.
	 * @return true|WP_Error
	 */
	public function remove_htaccess_shield( $target ) {
		$spec = $this->get_htaccess_target_spec( $target );
		if ( is_wp_error( $spec ) ) {
			return $spec;
		}
		$path = $spec['path'];
		if ( ! is_file( $path ) ) {
			return true;
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$existing = (string) @file_get_contents( $path );
		$pattern  = '/' . preg_quote( self::MARKER_START, '/' ) . '.*?' . preg_quote( self::MARKER_END, '/' ) . '\s*/s';
		$cleaned  = trim( (string) preg_replace( $pattern, '', $existing ) );

		$fs = $this->get_filesystem();
		if ( '' === $cleaned ) {
			if ( $fs && $fs->delete( $path ) ) {
				return true;
			}
			if ( function_exists( 'wp_delete_file' ) ) {
				wp_delete_file( $path );
			}
			return ! file_exists( $path );
		}

		if ( $fs && $fs->put_contents( $path, $cleaned . "\n", FS_CHMOD_FILE ) ) {
			return true;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		return false !== @file_put_contents( $path, $cleaned . "\n" );
	}

	/**
	 * Audita los permisos actuales de wp-config.php y .htaccess en raíz.
	 *
	 * @return array
	 */
	public function get_critical_file_permissions() {
		$items  = array();
		$wp_cfg = ABSPATH . 'wp-config.php';
		if ( ! is_file( $wp_cfg ) && is_file( dirname( ABSPATH ) . '/wp-config.php' ) ) {
			$wp_cfg = dirname( ABSPATH ) . '/wp-config.php';
		}
		$targets = array(
			'wp-config' => array(
				'label'       => 'wp-config.php',
				'path'        => $wp_cfg,
				'recommended' => '0440',
				'rec_octal'   => 0440,
			),
			'htaccess'  => array(
				'label'       => '.htaccess',
				'path'        => ABSPATH . '.htaccess',
				'recommended' => '0444',
				'rec_octal'   => 0444,
			),
		);

		foreach ( $targets as $k => $info ) {
			$exists = is_file( $info['path'] );
			$perms  = $exists ? substr( sprintf( '%o', @fileperms( $info['path'] ) ), -4 ) : '—';
			$hard   = false;
			if ( $exists && '—' !== $perms ) {
				$oct = octdec( $perms );
				// Para wp-config: sin lectura/escritura pública ni escritura de grupo/propietario (<= 0440 o 0600/0400).
				if ( 'wp-config' === $k ) {
					$hard = ( 0 === ( $oct & 0x0097 ) );
				} else {
					// Para .htaccess: solo lectura (sin bits de escritura 0222).
					$hard = ( 0 === ( $oct & 0x0092 ) );
				}
			}
			$items[ $k ] = array(
				'key'         => $k,
				'label'       => $info['label'],
				'path'        => $info['path'],
				'exists'      => $exists,
				'perms'       => $perms,
				'recommended' => $info['recommended'],
				'hardened'    => $hard,
			);
		}
		return $items;
	}

	/**
	 * Aplica permisos seguros (0440 para wp-config.php y 0444 para .htaccess) mediante WP_Filesystem.
	 *
	 * @param string $file_key 'wp-config' o 'htaccess'.
	 * @return true|WP_Error
	 */
	public function harden_critical_file_permission( $file_key ) {
		$file_key = sanitize_key( (string) $file_key );
		$items    = $this->get_critical_file_permissions();
		if ( ! isset( $items[ $file_key ] ) || empty( $items[ $file_key ]['exists'] ) ) {
			return new WP_Error( 'missing_file', __( 'El archivo objetivo no existe en el servidor.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$path = $items[ $file_key ]['path'];
		$mode = 'wp-config' === $file_key ? 0440 : 0444;
		$fs   = $this->get_filesystem();
		if ( $fs && $fs->chmod( $path, $mode ) ) {
			return true;
		}
		return new WP_Error( 'chmod_failed', __( 'El servidor no permitió cambiar los permisos mediante WP_Filesystem. Aplícalo desde cPanel o SSH.', 'solutiontech-seguridad-de-acceso' ) );
	}

	/* =========================================================================
	   2. Cortafuegos de Subidas en Tiempo Real (wp_handle_upload_prefilter)
	   ========================================================================= */

	/**
	 * Inspecciona cualquier archivo subido antes de que WordPress lo mueva a /uploads/.
	 *
	 * @param array $file Entrada $_FILES sanitizada por WordPress.
	 * @return array
	 */
	public function inspect_upload_file( $file ) {
		if ( ! is_array( $file ) || ! empty( $file['error'] ) ) {
			return $file;
		}
		$name     = isset( $file['name'] ) ? (string) $file['name'] : '';
		$tmp_name = isset( $file['tmp_name'] ) ? (string) $file['tmp_name'] : '';
		$ext      = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );

		// 1. Bloquear extensiones ejecutables / de configuración directamente.
		$blocked_exts = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phar', 'pht', 'shtml', 'cgi', 'pl', 'py', 'sh', 'bash', 'exe', 'bat', 'cmd', 'jsp', 'asp', 'aspx', 'htaccess', 'htpasswd', 'ini' );
		if ( in_array( $ext, $blocked_exts, true ) || '.htaccess' === strtolower( basename( $name ) ) || '.user.ini' === strtolower( basename( $name ) ) ) {
			$file['error'] = __( 'Subida bloqueada por Solutiontech: los archivos ejecutables o de configuración del servidor no están permitidos.', 'solutiontech-seguridad-de-acceso' );
			return $file;
		}

		// 2. Bloquear dobles extensiones sospechosas (ej. foto.php.jpg, factura.phtml.pdf).
		if ( preg_match( '/\.(?:php[0-9]?|phtml|phar|phps|pht|cgi|pl|jsp|asp|aspx)\.[a-z0-9]{1,8}$/i', $name ) ) {
			$file['error'] = __( 'Subida bloqueada por Solutiontech: archivo con doble extensión potencialmente maliciosa detectado.', 'solutiontech-seguridad-de-acceso' );
			return $file;
		}

		// 3. Inspeccionar los primeros 16 KB del archivo temporal en busca de etiquetas PHP ocultas o SVG con XSS.
		if ( '' !== $tmp_name && is_file( $tmp_name ) && is_readable( $tmp_name ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			$head = (string) @file_get_contents( $tmp_name, false, null, 0, 16384 );
			if ( '' !== $head ) {
				// Detectar código PHP incrustado en imágenes/documentos/SVG (webshells poliglota GIF89a; <?php ...).
				$binary_media_exts = array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'ico', 'bmp', 'svg', 'svgz', 'pdf', 'txt', 'csv', 'json', 'xml' );
				if ( in_array( $ext, $binary_media_exts, true ) ) {
					if ( preg_match( '/<\?(?:php\b|=)/i', $head ) ) {
						$file['error'] = __( 'Subida bloqueada por Solutiontech: se detectó código PHP incrustado dentro del archivo subido.', 'solutiontech-seguridad-de-acceso' );
						return $file;
					}
				}

				// Detectar XSS / scripts dentro de archivos SVG.
				if ( in_array( $ext, array( 'svg', 'svgz' ), true ) ) {
					if ( preg_match( '/(?:<\s*script\b|javascript:|on(?:load|error|click|mouseover|focus|begin)\s*=|<\s*foreignObject\b)/i', $head ) ) {
						$file['error'] = __( 'Subida bloqueada por Solutiontech: el archivo SVG contiene scripts o manejadores de eventos inseguros.', 'solutiontech-seguridad-de-acceso' );
						return $file;
					}
				}
			}
		}

		return $file;
	}

	/* =========================================================================
	   3. Candado Temporal de Escritura (Modo Solo-Lectura con Ventana Temporal)
	   ========================================================================= */

	/**
	 * Devuelve el estado del Candado Temporal de Escritura.
	 *
	 * @param array $settings Ajustes del plugin.
	 * @return array
	 */
	public function get_write_lock_status( $settings ) {
		$enabled        = ! empty( $settings['timed_write_lock_enabled'] );
		$unlocked_until = (int) get_transient( self::TRANSIENT_WRITE_UNLOCK );
		$now            = time();
		$is_unlocked    = $unlocked_until > $now;
		$locked_now     = $enabled && ! $is_unlocked;

		return array(
			'enabled'        => $enabled,
			'locked_now'     => $locked_now,
			'is_unlocked'    => $is_unlocked,
			'unlocked_until' => $is_unlocked ? $unlocked_until : 0,
			'remaining_sec'  => $is_unlocked ? max( 0, $unlocked_until - $now ) : 0,
		);
	}

	/**
	 * Abre temporalmente la ventana de escritura durante N minutos (5 a 120).
	 * Si el bloqueo OS de directorios (0555) estaba activo, los restaura a 0755 durante la ventana.
	 *
	 * @param int $minutes Minutos de desbloqueo.
	 * @return int Timestamp de expiración.
	 */
	public function unlock_write_window( $minutes = 15 ) {
		$mins  = max( 5, min( 120, absint( $minutes ) ) );
		$until = time() + ( $mins * MINUTE_IN_SECONDS );
		set_transient( self::TRANSIENT_WRITE_UNLOCK, $until, $mins * MINUTE_IN_SECONDS );
		$os_lock = get_option( self::OPTION_OS_DIR_LOCK, array() );
		if ( is_array( $os_lock ) ) {
			foreach ( array( 'plugins', 'mu-plugins' ) as $dir_k ) {
				if ( ! empty( $os_lock[ $dir_k ] ) ) {
					$this->apply_directory_chmod( $dir_k, false );
				}
			}
		}
		return $until;
	}

	/**
	 * Vuelve a cerrar inmediatamente la ventana de escritura.
	 * Reaplica chmod 0555 en los directorios protegidos si el bloqueo OS está habilitado.
	 */
	public function relock_write_window() {
		delete_transient( self::TRANSIENT_WRITE_UNLOCK );
		$os_lock = get_option( self::OPTION_OS_DIR_LOCK, array() );
		if ( is_array( $os_lock ) ) {
			foreach ( array( 'plugins', 'mu-plugins' ) as $dir_k ) {
				if ( ! empty( $os_lock[ $dir_k ] ) ) {
					$this->apply_directory_chmod( $dir_k, true );
				}
			}
		}
	}

	/**
	 * Sincroniza el estado de chmod 0555 cuando la ventana temporal de escritura ha expirado.
	 *
	 * @param array $settings Ajustes del plugin.
	 */
	public function sync_os_dir_lock_after_expiry( $settings ) {
		$wl = $this->get_write_lock_status( $settings );
		if ( ! empty( $wl['is_unlocked'] ) ) {
			return;
		}
		$os_lock = get_option( self::OPTION_OS_DIR_LOCK, array() );
		if ( ! is_array( $os_lock ) || empty( $os_lock ) ) {
			return;
		}
		$status = $this->get_plugin_dir_lock_status();
		foreach ( array( 'plugins', 'mu-plugins' ) as $dir_k ) {
			if ( ! empty( $os_lock[ $dir_k ] ) && isset( $status[ $dir_k ] ) && ! empty( $status[ $dir_k ]['exists'] ) && empty( $status[ $dir_k ]['is_readonly'] ) ) {
				$this->apply_directory_chmod( $dir_k, true );
			}
		}
	}

	/* =========================================================================
	   3B. Candado de Directorios a Nivel OS (chmod 0555) y Lista Blanca HMAC de Plugins
	   ========================================================================= */

	/**
	 * Devuelve la ruta física de /wp-content/plugins o /wp-content/mu-plugins.
	 *
	 * @param string $target 'plugins' o 'mu-plugins'.
	 * @return string
	 */
	private function get_protected_dir_path( $target ) {
		if ( 'plugins' === $target ) {
			return defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/plugins' : ABSPATH . 'wp-content/plugins' );
		}
		if ( 'mu-plugins' === $target ) {
			return defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/mu-plugins' : ABSPATH . 'wp-content/mu-plugins' );
		}
		return '';
	}

	/**
	 * Aplica chmod 0555 (solo lectura) o 0755 (escritura normal) a un directorio protegido.
	 *
	 * @param string $target   'plugins' o 'mu-plugins'.
	 * @param bool   $readonly true => 0555, false => 0755.
	 * @return true|WP_Error
	 */
	private function apply_directory_chmod( $target, $readonly ) {
		$path = $this->get_protected_dir_path( $target );
		if ( '' === $path || ! is_dir( $path ) ) {
			return new WP_Error( 'dir_missing', __( 'El directorio objetivo no existe en el servidor.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$mode = $readonly ? 0555 : 0755;
		$fs   = $this->get_filesystem();
		if ( $fs && $fs->chmod( $path, $mode ) ) {
			return true;
		}
		return new WP_Error( 'chmod_failed', __( 'El servidor no permitió modificar permisos del directorio mediante WP_Filesystem. Aplícalo desde cPanel o SSH (chmod 0555).', 'solutiontech-seguridad-de-acceso' ) );
	}

	/**
	 * Activa o desactiva el bloqueo de solo lectura a nivel OS (chmod 0555) en /plugins/ o /mu-plugins/.
	 *
	 * @param string $target   'plugins' o 'mu-plugins'.
	 * @param bool   $readonly true para bloquear (0555), false para desbloquear (0755).
	 * @return true|WP_Error
	 */
	public function set_directory_readonly_lock( $target, $readonly ) {
		$target = sanitize_key( (string) $target );
		if ( ! in_array( $target, array( 'plugins', 'mu-plugins' ), true ) ) {
			return new WP_Error( 'invalid_dir_target', __( 'Directorio objetivo no válido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$res = $this->apply_directory_chmod( $target, (bool) $readonly );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$os_lock = get_option( self::OPTION_OS_DIR_LOCK, array() );
		if ( ! is_array( $os_lock ) ) {
			$os_lock = array();
		}
		$os_lock[ $target ] = $readonly ? 1 : 0;
		update_option( self::OPTION_OS_DIR_LOCK, $os_lock, false );
		return true;
	}

	/**
	 * Devuelve el estado de permisos OS actuales para /wp-content/plugins/ y /wp-content/mu-plugins/.
	 *
	 * @return array
	 */
	public function get_plugin_dir_lock_status() {
		$os_lock = get_option( self::OPTION_OS_DIR_LOCK, array() );
		$os_lock = is_array( $os_lock ) ? $os_lock : array();
		$out     = array();
		foreach ( array( 'plugins' => '/wp-content/plugins/', 'mu-plugins' => '/wp-content/mu-plugins/' ) as $k => $label ) {
			$path        = $this->get_protected_dir_path( $k );
			$exists      = '' !== $path && is_dir( $path );
			$perms       = $exists ? substr( sprintf( '%o', @fileperms( $path ) ), -4 ) : '—';
			$is_readonly = false;
			if ( $exists && '—' !== $perms ) {
				$oct         = octdec( $perms );
				$is_readonly = ( 0 === ( $oct & 0x0092 ) );
			}
			$out[ $k ] = array(
				'key'          => $k,
				'label'        => $label,
				'path'         => $path,
				'exists'       => $exists,
				'perms'        => $perms,
				'is_readonly'  => $is_readonly,
				'desired_lock' => ! empty( $os_lock[ $k ] ),
			);
		}
		return $out;
	}

	/**
	 * Extrae el slug de carpeta o archivo raíz a partir de un plugin_file (ej. heatmappro/heatmappro.php => heatmappro).
	 *
	 * @param string $plugin_file Ruta relativa del plugin.
	 * @return string
	 */
	public function extract_plugin_slug( $plugin_file ) {
		$plugin_file = ltrim( str_replace( '\\', '/', trim( (string) $plugin_file ) ), '/' );
		if ( '' === $plugin_file ) {
			return '';
		}
		if ( false !== strpos( $plugin_file, '/' ) ) {
			return explode( '/', $plugin_file, 2 )[0];
		}
		return $plugin_file;
	}

	/**
	 * Enumera directamente en disco todas las carpetas y archivos PHP de primer nivel en /wp-content/plugins/.
	 *
	 * @return array Lista ordenada de slugs.
	 */
	public function get_current_plugin_slugs_on_disk() {
		$dir = $this->get_protected_dir_path( 'plugins' );
		if ( '' === $dir || ! is_dir( $dir ) ) {
			return array();
		}
		$entries = @scandir( $dir );
		if ( ! is_array( $entries ) ) {
			return array();
		}
		$slugs = array();
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry || 'index.php' === $entry || '.' === $entry[0] ) {
				continue;
			}
			$full = trailingslashit( $dir ) . $entry;
			if ( is_dir( $full ) ) {
				$slugs[] = $entry;
			} elseif ( is_file( $full ) && 'php' === strtolower( pathinfo( $entry, PATHINFO_EXTENSION ) ) ) {
				$slugs[] = $entry;
			}
		}
		sort( $slugs );
		return array_values( array_unique( $slugs ) );
	}

	/**
	 * Devuelve una clave HMAC determinística basada en constantes de wp-config.php,
	 * disponible incluso antes de que WordPress cargue wp-includes/pluggable.php (wp_salt()).
	 *
	 * @return string
	 */
	private function get_plugin_allowlist_hmac_key() {
		$auth_key  = defined( 'AUTH_KEY' ) ? AUTH_KEY : '';
		$auth_salt = defined( 'AUTH_SALT' ) ? AUTH_SALT : '';
		$sec_salt  = defined( 'SECURE_AUTH_SALT' ) ? SECURE_AUTH_SALT : '';
		$root      = defined( 'ABSPATH' ) ? ABSPATH : __FILE__;
		return $auth_key . '|' . $auth_salt . '|' . $sec_salt . '|' . $root . '|plugin_allowlist';
	}

	/**
	 * Calcula la firma HMAC-SHA256 de la lista blanca de plugins autorizados.
	 *
	 * @param array $slugs Lista ordenada de slugs.
	 * @return string
	 */
	private function compute_plugin_allowlist_hmac( $slugs ) {
		sort( $slugs );
		return hash_hmac( 'sha256', wp_json_encode( array_values( $slugs ) ), $this->get_plugin_allowlist_hmac_key() );
	}

	/**
	 * Sella criptográficamente con HMAC-SHA256 los plugins legítimos actuales en disco.
	 *
	 * @param array|null $slugs Lista explícita o null para leer del disco.
	 * @return array
	 */
	public function seal_plugin_allowlist( $slugs = null ) {
		$list = is_array( $slugs ) ? $slugs : $this->get_current_plugin_slugs_on_disk();
		$list = array_values( array_unique( array_filter( array_map( 'strval', $list ) ) ) );
		if ( ! in_array( 'solutiontech-seguridad-de-acceso', $list, true ) ) {
			$list[] = 'solutiontech-seguridad-de-acceso';
		}
		sort( $list );
		$record = array(
			'slugs'      => $list,
			'updated_at' => time(),
			'hmac'       => $this->compute_plugin_allowlist_hmac( $list ),
		);
		update_option( self::OPTION_PLUGIN_ALLOWLIST, $record, false );
		delete_transient( self::TRANSIENT_PLUGIN_WATCHDOG );
		return $record;
	}

	/**
	 * Agrega un plugin legítimo (por slug o archivo) a la lista blanca sellada y vuelve a firmar con HMAC.
	 *
	 * @param string $slug_or_file Slug o plugin_file.
	 * @return array
	 */
	public function authorize_plugin_in_allowlist( $slug_or_file ) {
		$slug = $this->extract_plugin_slug( $slug_or_file );
		$cur  = $this->get_plugin_allowlist();
		$list = ! empty( $cur['initialized'] ) ? $cur['slugs'] : $this->get_current_plugin_slugs_on_disk();
		if ( '' !== $slug && ! in_array( $slug, $list, true ) ) {
			$list[] = $slug;
		}
		return $this->seal_plugin_allowlist( $list );
	}

	/**
	 * Lee y verifica criptográficamente la lista blanca HMAC de plugins autorizados.
	 *
	 * @return array
	 */
	public function get_plugin_allowlist() {
		$data = get_option( self::OPTION_PLUGIN_ALLOWLIST, array() );
		if ( ! is_array( $data ) || ! isset( $data['slugs'] ) || ! is_array( $data['slugs'] ) || empty( $data['hmac'] ) ) {
			return array(
				'initialized' => false,
				'valid'       => true,
				'slugs'       => array(),
				'updated_at'  => 0,
			);
		}
		$slugs    = array_values( array_unique( array_map( 'strval', $data['slugs'] ) ) );
		$expected = $this->compute_plugin_allowlist_hmac( $slugs );
		$valid    = hash_equals( $expected, (string) $data['hmac'] );
		if ( ! $valid && function_exists( 'wp_salt' ) ) {
			$sorted = $slugs;
			sort( $sorted );
			$legacy_expected = hash_hmac( 'sha256', wp_json_encode( array_values( $sorted ) ), wp_salt( 'auth' ) . '|plugin_allowlist' );
			if ( hash_equals( $legacy_expected, (string) $data['hmac'] ) ) {
				$valid = true;
				$this->seal_plugin_allowlist( $slugs );
			}
		}
		return array(
			'initialized' => true,
			'valid'       => $valid,
			'slugs'       => $slugs,
			'updated_at'  => isset( $data['updated_at'] ) ? absint( $data['updated_at'] ) : 0,
		);
	}

	/**
	 * Audita /wp-content/plugins/ en disco comparando contra la lista blanca HMAC sellada.
	 * Detecta plugins soltados fuera de WordPress (SFTP / uid:48 / webshell / dropper).
	 *
	 * @return array
	 */
	public function audit_plugins_against_allowlist() {
		$allow = $this->get_plugin_allowlist();
		$disk  = $this->get_current_plugin_slugs_on_disk();
		if ( ! $allow['initialized'] ) {
			return array(
				'initialized'   => false,
				'valid'         => true,
				'status'        => 'uninitialized',
				'allowed_count' => 0,
				'disk_count'    => count( $disk ),
				'unauthorized'  => array(),
			);
		}

		$plugins_dir  = $this->get_protected_dir_path( 'plugins' );
		$unauthorized = array();
		foreach ( $disk as $slug ) {
			if ( 'solutiontech-seguridad-de-acceso' === $slug || in_array( $slug, $allow['slugs'], true ) ) {
				continue;
			}
			$full      = trailingslashit( $plugins_dir ) . $slug;
			$is_dir    = is_dir( $full );
			$main_file = $is_dir ? '' : $slug;
			if ( $is_dir ) {
				$cand = trailingslashit( $full ) . $slug . '.php';
				if ( is_file( $cand ) ) {
					$main_file = $slug . '/' . $slug . '.php';
				} else {
					$sub = @scandir( $full );
					if ( is_array( $sub ) ) {
						foreach ( $sub as $sf ) {
							if ( 'php' === strtolower( pathinfo( $sf, PATHINFO_EXTENSION ) ) && 'index.php' !== $sf ) {
								$main_file = $slug . '/' . $sf;
								break;
							}
						}
					}
				}
			}
			$owner_uid      = function_exists( 'fileowner' ) ? @fileowner( $full ) : false;
			$unauthorized[] = array(
				'slug'      => $slug,
				'path'      => $full,
				'is_dir'    => $is_dir,
				'main_file' => $main_file,
				'mtime'     => is_readable( $full ) ? (int) @filemtime( $full ) : 0,
				'owner_uid' => false !== $owner_uid ? (int) $owner_uid : -1,
			);
		}

		$status = ( ! empty( $unauthorized ) || ! $allow['valid'] ) ? 'danger' : 'clean';
		return array(
			'initialized'   => true,
			'valid'         => $allow['valid'],
			'status'        => $status,
			'allowed_count' => count( $allow['slugs'] ),
			'disk_count'    => count( $disk ),
			'unauthorized'  => $unauthorized,
		);
	}

	/**
	 * Neutraliza un plugin intruso no autorizado: lo saca de active_plugins, respalda su archivo
	 * principal en la Bóveda de Cuarentena y elimina completamente la carpeta/archivo de /wp-content/plugins/.
	 *
	 * @param string $slug             Nombre de carpeta o archivo raíz dentro de /wp-content/plugins/.
	 * @param bool   $quarantine_first Si true, guarda evidencia del PHP principal en Cuarentena antes de borrar.
	 * @return array|WP_Error
	 */
	public function neutralize_unauthorized_plugin( $slug, $quarantine_first = true ) {
		$slug = basename( trim( (string) $slug ) );
		if ( '' === $slug || '.' === $slug || '..' === $slug || 'solutiontech-seguridad-de-acceso' === $slug ) {
			return new WP_Error( 'protected_slug', __( 'No se permite neutralizar este plugin protegido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$plugins_dir = $this->get_protected_dir_path( 'plugins' );
		$target_path = trailingslashit( $plugins_dir ) . $slug;
		if ( ! file_exists( $target_path ) ) {
			return new WP_Error( 'not_found', __( 'El plugin intruso ya no existe en disco.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// 1. Retirar de active_plugins si figuraba activo.
		$active = get_option( 'active_plugins', array() );
		if ( is_array( $active ) ) {
			$filtered = array();
			foreach ( $active as $pf ) {
				if ( $this->extract_plugin_slug( $pf ) !== $slug ) {
					$filtered[] = $pf;
				}
			}
			if ( count( $filtered ) !== count( $active ) ) {
				update_option( 'active_plugins', array_values( $filtered ) );
			}
		}

		// 2. Si el directorio plugins estaba en solo-lectura OS (0555), abrir temporalmente para poder borrar al intruso.
		$dir_status    = $this->get_plugin_dir_lock_status();
		$was_readonly  = ! empty( $dir_status['plugins']['is_readonly'] );
		if ( $was_readonly ) {
			$this->apply_directory_chmod( 'plugins', false );
		}

		// 3. Aislar evidencia del archivo principal en Cuarentena FIM (si existe).
		$quarantined = false;
		if ( $quarantine_first && class_exists( 'Solutiontech_Seguridad_Acceso_FIM' ) ) {
			$main_abs = is_dir( $target_path ) ? trailingslashit( $target_path ) . $slug . '.php' : $target_path;
			if ( is_dir( $target_path ) && ! is_file( $main_abs ) ) {
				$scan = @scandir( $target_path );
				if ( is_array( $scan ) ) {
					foreach ( $scan as $sf ) {
						if ( 'php' === strtolower( pathinfo( $sf, PATHINFO_EXTENSION ) ) && 'index.php' !== $sf ) {
							$main_abs = trailingslashit( $target_path ) . $sf;
							break;
						}
					}
				}
			}
			if ( is_file( $main_abs ) ) {
				$rel = ltrim( str_replace( wp_normalize_path( ABSPATH ), '', wp_normalize_path( $main_abs ) ), '/' );
				$q   = Solutiontech_Seguridad_Acceso_FIM::instance()->quarantine_file( $rel, 'Plugin intruso no autorizado detectado por Candado HMAC de Plugins (' . $slug . ')' );
				$quarantined = ! is_wp_error( $q );
			}
		}

		// 4. Eliminar carpeta o archivo residual del intruso mediante WP_Filesystem.
		$deleted = ! file_exists( $target_path );
		if ( ! $deleted ) {
			$fs = $this->get_filesystem();
			if ( $fs ) {
				$deleted = (bool) $fs->delete( $target_path, true );
			}
		}

		// Restaurar chmod 0555 si estaba activo.
		if ( $was_readonly ) {
			$this->apply_directory_chmod( 'plugins', true );
		}

		delete_transient( self::TRANSIENT_PLUGIN_WATCHDOG );
		if ( function_exists( 'wp_clean_plugins_cache' ) ) {
			wp_clean_plugins_cache( true );
		}

		if ( ! $deleted ) {
			return new WP_Error( 'delete_failed', __( 'No se pudo eliminar por completo la carpeta del plugin intruso; verifica permisos del servidor.', 'solutiontech-seguridad-de-acceso' ) );
		}

		return array(
			'slug'        => $slug,
			'quarantined' => $quarantined,
			'deleted'     => true,
		);
	}

	/**
	 * Captura un backtrace forense compacto excluyendo el core de opciones y Solutiontech
	 * para identificar el archivo y línea exactos de un dropper que intenta activar un plugin intruso.
	 *
	 * @return string
	 */
	public function capture_culprit_backtrace() {
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Forensic security audit trace to locate hidden malware droppers tampering with active_plugins.
		$trace  = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 18 );
		$frames = array();
		$root   = wp_normalize_path( ABSPATH );

		foreach ( $trace as $fr ) {
			if ( empty( $fr['file'] ) ) {
				continue;
			}
			$rel = ltrim( str_replace( $root, '', wp_normalize_path( (string) $fr['file'] ) ), '/' );
			if (
				false !== strpos( $rel, 'solutiontech-seguridad-de-acceso/' )
				|| 'wp-includes/class-wp-hook.php' === $rel
				|| 'wp-includes/plugin.php' === $rel
				|| 'wp-includes/option.php' === $rel
			) {
				continue;
			}
			$line     = isset( $fr['line'] ) ? absint( $fr['line'] ) : 0;
			$fn       = isset( $fr['function'] ) ? (string) $fr['function'] : '';
			$frames[] = $rel . ':' . $line . ( '' !== $fn ? ' (' . $fn . ')' : '' );
			if ( count( $frames ) >= 3 ) {
				break;
			}
		}

		return ! empty( $frames ) ? implode( ' <- ', $frames ) : 'desconocido / hook temprano';
	}

	/* =========================================================================
	   4. PIN Anti-Sabotaje / Anti-Desactivación
	   ========================================================================= */

	/**
	 * Indica si existe un PIN de seguridad Anti-Sabotaje configurado.
	 *
	 * @return bool
	 */
	public function has_tamper_pin() {
		$hash = get_option( self::OPTION_PIN_HASH, '' );
		return is_string( $hash ) && '' !== $hash;
	}

	/**
	 * Configura o elimina el PIN Anti-Sabotaje (almacenado siempre con hash criptográfico).
	 *
	 * @param string $plain_pin PIN de al menos 6 caracteres (o vacío para eliminar).
	 * @return true|WP_Error
	 */
	public function set_tamper_pin( $plain_pin ) {
		$plain_pin = trim( (string) $plain_pin );
		if ( '' === $plain_pin ) {
			delete_option( self::OPTION_PIN_HASH );
			return true;
		}
		if ( strlen( $plain_pin ) < 6 ) {
			return new WP_Error( 'pin_too_short', __( 'El PIN Anti-Sabotaje debe tener al menos 6 caracteres.', 'solutiontech-seguridad-de-acceso' ) );
		}
		update_option( self::OPTION_PIN_HASH, wp_hash_password( $plain_pin ), false );
		return true;
	}

	/**
	 * Verifica el PIN Anti-Sabotaje introducido.
	 *
	 * @param string $plain_pin PIN ingresado.
	 * @return bool
	 */
	public function verify_tamper_pin( $plain_pin ) {
		$hash = get_option( self::OPTION_PIN_HASH, '' );
		if ( ! is_string( $hash ) || '' === $hash ) {
			return true;
		}
		return (bool) wp_check_password( (string) $plain_pin, $hash );
	}

	/**
	 * Desbloquea la sesión administrativa actual con el PIN durante 15 minutos.
	 *
	 * @param int $user_id ID de usuario.
	 */
	public function grant_pin_session( $user_id = 0 ) {
		$uid = $user_id > 0 ? absint( $user_id ) : get_current_user_id();
		if ( $uid > 0 ) {
			set_transient( self::TRANSIENT_PIN_UNLOCK . $uid, time() + ( 15 * MINUTE_IN_SECONDS ), 15 * MINUTE_IN_SECONDS );
		}
	}

	/**
	 * Revoca inmediatamente el desbloqueo por PIN del usuario actual.
	 *
	 * @param int $user_id ID de usuario.
	 */
	public function revoke_pin_session( $user_id = 0 ) {
		$uid = $user_id > 0 ? absint( $user_id ) : get_current_user_id();
		if ( $uid > 0 ) {
			delete_transient( self::TRANSIENT_PIN_UNLOCK . $uid );
		}
	}

	/**
	 * Indica si el usuario actual tiene el PIN desbloqueado (o si no hay PIN configurado / modo recuperación).
	 *
	 * @param int $user_id ID de usuario.
	 * @return bool
	 */
	public function is_pin_unlocked( $user_id = 0 ) {
		if ( defined( 'SOLUTIONTECH_ACCESS_RECOVERY' ) && true === SOLUTIONTECH_ACCESS_RECOVERY ) {
			return true;
		}
		if ( ! $this->has_tamper_pin() ) {
			return true;
		}
		$uid   = $user_id > 0 ? absint( $user_id ) : get_current_user_id();
		$until = $uid > 0 ? (int) get_transient( self::TRANSIENT_PIN_UNLOCK . $uid ) : 0;
		return $until > time();
	}

	/* =========================================================================
	   5. Auditor y Limpiador de Tareas Programadas WP-Cron (Corte de Reinfecciones)
	   ========================================================================= */

	/**
	 * Audita todas las tareas programadas en WP-Cron detectando eventos sospechosos,
	 * huérfanos o con callbacks desde /uploads/, /mu-plugins/ o código eval().
	 *
	 * @return array
	 */
	public function audit_wp_cron() {
		global $wp_filter;

		$crons = function_exists( '_get_cron_array' ) ? _get_cron_array() : get_option( 'cron', array() );
		if ( ! is_array( $crons ) ) {
			return array(
				'total'            => 0,
				'suspicious_count' => 0,
				'orphan_count'     => 0,
				'events'           => array(),
			);
		}

		$core_hooks = array(
			'wp_version_check',
			'wp_update_plugins',
			'wp_update_themes',
			'wp_update_user_counts',
			'wp_scheduled_delete',
			'wp_scheduled_auto_draft_delete',
			'wp_privacy_delete_old_export_files',
			'wp_privacy_personal_data_cleanup_requests',
			'wp_delete_temp_updater_backups',
			'wp_update_comment_type_batch',
			'wp_site_health_scheduled_check',
			'wp_https_detection',
			'recovery_mode_clean_expired_keys',
			'delete_expired_transients',
			'publish_future_post',
			'do_pings',
			'importer_scheduled_cleanup',
			'upgrader_scheduled_cleanup',
		);

		$events           = array();
		$suspicious_count = 0;
		$orphan_count     = 0;

		foreach ( $crons as $timestamp => $hooks ) {
			if ( ! is_numeric( $timestamp ) || ! is_array( $hooks ) ) {
				continue;
			}
			foreach ( $hooks as $hook => $instances ) {
				if ( ! is_array( $instances ) ) {
					continue;
				}
				$hook_str = (string) $hook;
				$is_core  = in_array( $hook_str, $core_hooks, true );
				$is_own   = ( 0 === strpos( $hook_str, 'solutiontech_' ) );

				$callbacks_info = array();
				$has_callbacks  = false;
				$suspicious     = false;
				$reason         = '';

				if ( isset( $wp_filter[ $hook_str ] ) && $wp_filter[ $hook_str ] instanceof WP_Hook && ! empty( $wp_filter[ $hook_str ]->callbacks ) ) {
					foreach ( $wp_filter[ $hook_str ]->callbacks as $prio_cbs ) {
						foreach ( $prio_cbs as $cb ) {
							$has_callbacks = true;
							$fn            = isset( $cb['function'] ) ? $cb['function'] : null;
							$src_file      = '';
							$cb_label      = 'callback';
							try {
								if ( is_string( $fn ) && function_exists( $fn ) ) {
									$rf       = new ReflectionFunction( $fn );
									$src_file = (string) $rf->getFileName();
									$cb_label = $fn;
								} elseif ( is_array( $fn ) && 2 === count( $fn ) ) {
									$cls      = is_object( $fn[0] ) ? get_class( $fn[0] ) : (string) $fn[0];
									$cb_label = $cls . '::' . (string) $fn[1];
									if ( method_exists( $fn[0], (string) $fn[1] ) ) {
										$rm       = new ReflectionMethod( $fn[0], (string) $fn[1] );
										$src_file = (string) $rm->getFileName();
									}
								} elseif ( $fn instanceof Closure ) {
									$rf       = new ReflectionFunction( $fn );
									$src_file = (string) $rf->getFileName();
									$cb_label = 'Closure (' . basename( $src_file ) . ':' . $rf->getStartLine() . ')';
								}
							} catch ( Exception $e ) {
								// Fail-safe.
							}
							$norm_src = wp_normalize_path( $src_file );
							if ( '' !== $norm_src ) {
								if ( false !== strpos( $norm_src, "eval()'d code" ) || false !== strpos( $norm_src, '/uploads/' ) || false !== strpos( $norm_src, '/tmp/' ) ) {
									$suspicious = true;
									$reason     = __( 'Callback registrado desde código eval(), /uploads/ o /tmp/ (fuerte indicador de malware persistente).', 'solutiontech-seguridad-de-acceso' );
								} elseif ( false !== strpos( $norm_src, '/mu-plugins/' ) && false === strpos( $norm_src, 'solutiontech-waf-bridge.php' ) ) {
									$suspicious = true;
									$reason     = __( 'Tarea cron controlada por un script en /wp-content/mu-plugins/.', 'solutiontech-seguridad-de-acceso' );
								}
							}
							$callbacks_info[] = $cb_label;
						}
					}
				}

				if ( ! $is_core && ! $is_own && preg_match( '/(?:^[a-f0-9]{16,}$|eval|base64|rot13|shell|backdoor|dropper|wp_vcd|wp_tmp)/i', $hook_str ) ) {
					$suspicious = true;
					$reason     = __( 'Nombre de hook cron anómalo o con patrón típico de reinfección.', 'solutiontech-seguridad-de-acceso' );
				}

				foreach ( $instances as $sig => $ev_data ) {
					$schedule = isset( $ev_data['schedule'] ) && is_string( $ev_data['schedule'] ) && '' !== $ev_data['schedule'] ? $ev_data['schedule'] : 'once';
					$interval = isset( $ev_data['interval'] ) ? absint( $ev_data['interval'] ) : 0;
					$args     = isset( $ev_data['args'] ) && is_array( $ev_data['args'] ) ? $ev_data['args'] : array();
					$is_orph  = ( ! $is_core && ! $is_own && ! $has_callbacks );

					$ev_susp = $suspicious;
					$ev_rsn  = $reason;
					if ( ! $ev_susp && ! $is_core && ! $is_own && $interval > 0 && $interval < 300 ) {
						$ev_susp = true;
						$ev_rsn  = __( 'Intervalo de ejecución extremadamente corto (< 5 min); revisar si es legítimo o un script de reinfección.', 'solutiontech-seguridad-de-acceso' );
					}

					if ( $ev_susp ) {
						$suspicious_count++;
					} elseif ( $is_orph ) {
						$orphan_count++;
					}

					$events[] = array(
						'timestamp'  => absint( $timestamp ),
						'hook'       => $hook_str,
						'sig'        => (string) $sig,
						'args'       => $args,
						'schedule'   => $schedule,
						'interval'   => $interval,
						'is_core'    => $is_core,
						'is_own'     => $is_own,
						'callbacks'  => $callbacks_info,
						'is_orphan'  => $is_orph,
						'suspicious' => $ev_susp,
						'reason'     => $ev_rsn,
						'status'     => $ev_susp ? 'suspicious' : ( $is_orph ? 'orphan' : ( $is_core ? 'core' : ( $is_own ? 'solutiontech' : 'normal' ) ) ),
					);
				}
			}
		}

		usort(
			$events,
			static function ( $a, $b ) {
				$rank = array(
					'suspicious'   => 0,
					'orphan'       => 1,
					'normal'       => 2,
					'solutiontech' => 3,
					'core'         => 4,
				);
				$ra = isset( $rank[ $a['status'] ] ) ? $rank[ $a['status'] ] : 5;
				$rb = isset( $rank[ $b['status'] ] ) ? $rank[ $b['status'] ] : 5;
				if ( $ra !== $rb ) {
					return $ra <=> $rb;
				}
				return $a['timestamp'] <=> $b['timestamp'];
			}
		);

		return array(
			'total'            => count( $events ),
			'suspicious_count' => $suspicious_count,
			'orphan_count'     => $orphan_count,
			'events'           => array_slice( $events, 0, 200 ),
		);
	}

	/**
	 * Elimina una tarea WP-Cron específica (por hook + timestamp + firma) protegiendo hooks del Core y Solutiontech.
	 *
	 * @param string $hook      Nombre del hook cron.
	 * @param int    $timestamp Marca de tiempo programada.
	 * @param string $sig       Firma MD5 de argumentos.
	 * @return true|WP_Error
	 */
	public function delete_cron_event( $hook, $timestamp, $sig ) {
		$hook      = sanitize_text_field( (string) $hook );
		$timestamp = absint( $timestamp );
		$sig       = sanitize_key( (string) $sig );

		if ( '' === $hook || 0 === strpos( $hook, 'solutiontech_' ) ) {
			return new WP_Error( 'protected_cron', __( 'No se permite eliminar tareas internas protegidas.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$crons = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		if ( ! is_array( $crons ) || ! isset( $crons[ $timestamp ][ $hook ][ $sig ] ) ) {
			return new WP_Error( 'cron_not_found', __( 'La tarea WP-Cron ya no existe o ya se ejecutó.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$args = isset( $crons[ $timestamp ][ $hook ][ $sig ]['args'] ) && is_array( $crons[ $timestamp ][ $hook ][ $sig ]['args'] )
			? $crons[ $timestamp ][ $hook ][ $sig ]['args']
			: array();

		$res = wp_unschedule_event( $timestamp, $hook, $args );
		if ( false === $res || is_wp_error( $res ) ) {
			return new WP_Error( 'cron_delete_failed', __( 'No fue posible desprogramar el evento WP-Cron.', 'solutiontech-seguridad-de-acceso' ) );
		}
		return true;
	}

	/* =========================================================================
	   6. Firewall y Monitor de Conexiones HTTP Salientes (pre_http_request)
	   ========================================================================= */

	/**
	 * Devuelve el registro reciente de conexiones salientes (anillo acotado de 50 entradas).
	 *
	 * @return array
	 */
	public function get_egress_log() {
		$log = get_option( self::OPTION_EGRESS_LOG, array() );
		return is_array( $log ) ? $log : array();
	}

	/**
	 * Limpia el registro de conexiones HTTP salientes.
	 */
	public function clear_egress_log() {
		update_option( self::OPTION_EGRESS_LOG, array(), false );
	}

	/**
	 * Inspecciona peticiones HTTP salientes de WordPress (pre_http_request) para auditar
	 * o bloquear descargas hacia IPs crudas (C2) y dominios bloqueados.
	 *
	 * @param false|array|WP_Error $preempt     Valor previo del filtro.
	 * @param array                $parsed_args Argumentos de la solicitud HTTP.
	 * @param string               $url         URL destino.
	 * @param array                $settings    Ajustes del plugin.
	 * @return false|array|WP_Error
	 */
	public function filter_outbound_request( $preempt, $parsed_args, $url, $settings ) {
		if ( false !== $preempt ) {
			return $preempt;
		}
		$mode = isset( $settings['egress_firewall_mode'] ) ? (string) $settings['egress_firewall_mode'] : 'disabled';
		if ( 'disabled' === $mode || ! is_string( $url ) || '' === $url ) {
			return $preempt;
		}

		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		if ( '' === $host ) {
			return $preempt;
		}

		$own_host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		if ( '' !== $own_host && $host === $own_host ) {
			return $preempt;
		}
		if ( in_array( $host, array( 'localhost', '127.0.0.1', '::1' ), true ) ) {
			return $preempt;
		}

		// Dominios esenciales del núcleo y servicios de seguridad siempre permitidos (incluye subdominios).
		$core_allowed = array(
			'wordpress.org',
			'wpvulnerability.net',
			'pwnedpasswords.com',
			'solutiontech.cl',
		);

		$custom_allow = isset( $settings['egress_allowed_domains'] ) && is_array( $settings['egress_allowed_domains'] ) ? $settings['egress_allowed_domains'] : array();
		$custom_block = isset( $settings['egress_blocked_domains'] ) && is_array( $settings['egress_blocked_domains'] ) ? $settings['egress_blocked_domains'] : array();
		$allowed_all  = array_merge( $core_allowed, $custom_allow );

		$matches_domain = static function ( $target_host, $domain_list ) {
			foreach ( $domain_list as $d ) {
				$d = strtolower( trim( (string) $d ) );
				if ( '' === $d ) {
					continue;
				}
				if ( $target_host === $d || ( strlen( $target_host ) > strlen( $d ) && '.' . $d === substr( $target_host, - ( strlen( $d ) + 1 ) ) ) ) {
					return true;
				}
			}
			return false;
		};

		$is_allowed = $matches_domain( $host, $allowed_all );
		$is_blocked = false;
		$block_rsn  = '';

		if ( 'block_suspicious' === $mode && ! $is_allowed ) {
			if ( $matches_domain( $host, $custom_block ) ) {
				$is_blocked = true;
				$block_rsn  = __( 'Dominio incluido en lista negra saliente.', 'solutiontech-seguridad-de-acceso' );
			} elseif ( false !== filter_var( trim( $host, '[]' ), FILTER_VALIDATE_IP ) ) {
				$is_blocked = true;
				$block_rsn  = __( 'Conexión saliente hacia dirección IP directa bloqueada (vector típico de descarga C2/dropper).', 'solutiontech-seguridad-de-acceso' );
			}
		}

		// Registrar en anillo acotado de 50 entradas (evitando escrituras excesivas si ya se registró el mismo host en los últimos 5 minutos).
		$log      = $this->get_egress_log();
		$method   = isset( $parsed_args['method'] ) ? strtoupper( (string) $parsed_args['method'] ) : 'GET';
		$status   = $is_blocked ? 'blocked' : 'allowed';
		$skip_log = false;
		if ( ! $is_blocked && ! empty( $log[0] ) && isset( $log[0]['host'], $log[0]['time'] ) && $log[0]['host'] === $host && ( time() - (int) $log[0]['time'] ) < 300 ) {
			$skip_log = true;
		}
		if ( ! $skip_log ) {
			array_unshift(
				$log,
				array(
					'time'   => time(),
					'host'   => $host,
					'method' => $method,
					'url'    => substr( $url, 0, 180 ),
					'status' => $status,
					'reason' => $block_rsn,
				)
			);
			update_option( self::OPTION_EGRESS_LOG, array_slice( $log, 0, 50 ), false );
		}

		if ( $is_blocked ) {
			return new WP_Error(
				'solutiontech_egress_blocked',
				sprintf(
					/* translators: 1: blocked host, 2: block reason */
					__( 'Solutiontech Egress Firewall bloqueó una petición HTTP saliente hacia %1$s (%2$s).', 'solutiontech-seguridad-de-acceso' ),
					$host,
					$block_rsn
				)
			);
		}

		return $preempt;
	}
}
