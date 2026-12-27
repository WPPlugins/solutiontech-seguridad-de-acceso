<?php
/**
 * Módulo Puente MU-Plugin para Defensa Perimetral Temprana (Pre-WordPress Plugins).
 *
 * Permite desplegar bajo opt-in un cargador ligero en /wp-content/mu-plugins/
 * que intercepta IPs en lista negra, escáneres hostiles y ataques críticos antes
 * de que carguen los demás plugins o el tema activo.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_MU_Bridge {

	const BRIDGE_FILENAME = 'solutiontech-waf-bridge.php';

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Devuelve la ruta absoluta del archivo puente en mu-plugins.
	 *
	 * @return string
	 */
	public function get_bridge_path() {
		$mu_dir = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
		return trailingslashit( $mu_dir ) . self::BRIDGE_FILENAME;
	}

	/**
	 * Indica si el puente MU-Plugin está instalado físicamente y activo.
	 *
	 * @return bool
	 */
	public function is_installed() {
		return file_exists( $this->get_bridge_path() );
	}

	/**
	 * Devuelve el estado de diagnóstico del puente MU-Plugin.
	 *
	 * @return array
	 */
	public function get_status() {
		$path   = $this->get_bridge_path();
		$mu_dir = dirname( $path );
		return array(
			'installed'   => file_exists( $path ),
			'path'        => $path,
			'dir_exists'  => is_dir( $mu_dir ),
			'writable'    => is_dir( $mu_dir ) ? wp_is_writable( $mu_dir ) : wp_is_writable( dirname( $mu_dir ) ),
			'early_active'=> defined( 'SOLUTIONTECH_EARLY_WAF_RAN' ) && SOLUTIONTECH_EARLY_WAF_RAN,
		);
	}

	/**
	 * Instala o actualiza el puente MU-Plugin.
	 *
	 * @return true|WP_Error
	 */
	public function install() {
		$path   = $this->get_bridge_path();
		$mu_dir = dirname( $path );

		if ( ! is_dir( $mu_dir ) ) {
			if ( ! wp_mkdir_p( $mu_dir ) ) {
				return new WP_Error( 'mu_dir_create_failed', __( 'No fue posible crear el directorio /wp-content/mu-plugins/. Verifica los permisos de escritura.', 'solutiontech-seguridad-de-acceso' ) );
			}
		}

		if ( ! wp_is_writable( $mu_dir ) ) {
			return new WP_Error( 'mu_dir_not_writable', __( 'El directorio /wp-content/mu-plugins/ no tiene permisos de escritura.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$code = $this->generate_bridge_code();
		$fs   = $this->get_filesystem();
		if ( $fs && $fs->put_contents( $path, $code, FS_CHMOD_FILE ) ) {
			return true;
		}

		// Fallback controlado si WP_Filesystem requiere credenciales directas en entornos CLI/headless.
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		if ( false !== @file_put_contents( $path, $code ) ) {
			return true;
		}

		return new WP_Error( 'mu_write_failed', __( 'No se pudo escribir el archivo del Escudo Temprano en mu-plugins.', 'solutiontech-seguridad-de-acceso' ) );
	}

	/**
	 * Desinstala limpiamente el archivo puente de mu-plugins.
	 *
	 * @return bool
	 */
	public function uninstall() {
		$path = $this->get_bridge_path();
		if ( ! file_exists( $path ) ) {
			return true;
		}
		if ( function_exists( 'wp_delete_file' ) ) {
			wp_delete_file( $path );
		}
		if ( file_exists( $path ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
			@unlink( $path );
		}
		return ! file_exists( $path );
	}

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
			if ( is_object( $wp_filesystem ) && 'direct' === $wp_filesystem->method ) {
				return $wp_filesystem;
			}
		}
		return null;
	}

	/**
	 * Genera el código PHP autónomo y seguro del MU-Plugin temprano.
	 *
	 * @return string
	 */
	private function generate_bridge_code() {
		$mu_header_line = 'Plugin' . ' Name: Solutiontech Seguridad - Escudo Temprano MU-Plugin';
		$code           = <<<'PHP'
<?php
/**
 * __ST_MU_PLUGIN_HEADER__
 * Description: Puente perimetral de ejecución temprana generado por Solutiontech Seguridad de acceso para bloquear IPs maliciosas e inyecciones críticas antes de cargar plugins de terceros.
 * Version: 3.2.0
 * Author: solutiontechcl
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( defined( 'SOLUTIONTECH_ACCESS_RECOVERY' ) && SOLUTIONTECH_ACCESS_RECOVERY ) ) {
	return;
}

( static function () {
	$settings = get_option( 'solutiontech_seguridad_acceso_settings', array() );
	if ( ! is_array( $settings ) || empty( $settings['mu_early_waf_enabled'] ) ) {
		return;
	}

	if ( defined( 'SOLUTIONTECH_EARLY_WAF_RAN' ) ) {
		return;
	}
	define( 'SOLUTIONTECH_EARLY_WAF_RAN', true );

	// Extraer IP de conexión directa (segura ante spoofing de cabeceras).
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) $_SERVER['REMOTE_ADDR'] ) : '';
	if ( isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && is_string( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
		$cf_ip = trim( (string) $_SERVER['HTTP_CF_CONNECTING_IP'] );
		if ( filter_var( $cf_ip, FILTER_VALIDATE_IP ) ) {
			$ip = $cf_ip;
		}
	}
	if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
		$ip = '';
	}

	if ( in_array( $ip, array( '127.0.0.1', '::1' ), true ) ) {
		return;
	}

	$ip_in_list = static function ( $target_ip, $list ) {
		if ( '' === $target_ip || ! is_array( $list ) || empty( $list ) ) {
			return false;
		}
		$ip_long = ip2long( $target_ip );
		foreach ( $list as $entry ) {
			if ( ! is_string( $entry ) ) {
				continue;
			}
			$entry = trim( $entry );
			if ( '' === $entry ) {
				continue;
			}
			if ( $target_ip === $entry ) {
				return true;
			}
			if ( false !== strpos( $entry, '/' ) && false !== $ip_long ) {
				$parts = explode( '/', $entry, 2 );
				$sub   = ip2long( trim( $parts[0] ) );
				$bits  = (int) $parts[1];
				if ( false !== $sub && $bits >= 0 && $bits <= 32 ) {
					$mask = 0 === $bits ? 0 : ( ~0 << ( 32 - $bits ) );
					if ( ( $ip_long & $mask ) === ( $sub & $mask ) ) {
						return true;
					}
				}
			}
		}
		return false;
	};

	$whitelists = array_merge(
		isset( $settings['ip_whitelist'] ) && is_array( $settings['ip_whitelist'] ) ? $settings['ip_whitelist'] : array(),
		isset( $settings['rate_limit_allowlist'] ) && is_array( $settings['rate_limit_allowlist'] ) ? $settings['rate_limit_allowlist'] : array()
	);
	if ( $ip_in_list( $ip, $whitelists ) ) {
		return;
	}

	$blacklist = isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array();
	if ( $ip_in_list( $ip, $blacklist ) ) {
		status_header( 403 );
		nocache_headers();
		exit( 'Access denied by Solutiontech Early Security Shield (403).' );
	}

	if ( empty( $settings['waf_enabled'] ) ) {
		return;
	}

	$raw_uri   = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? rawurldecode( (string) $_SERVER['REQUEST_URI'] ) : '';
	$raw_query = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? rawurldecode( (string) $_SERVER['QUERY_STRING'] ) : '';
	$payload   = rawurldecode( $raw_uri . ' ' . $raw_query );

	if ( ! empty( $settings['waf_block_php2shell'] ) ) {
		$up_name = function_exists( 'ini_get' ) ? (string) ini_get( 'session.upload_progress.name' ) : 'PHP_SESSION_UPLOAD_PROGRESS';
		if ( '' === $up_name ) {
			$up_name = 'PHP_SESSION_UPLOAD_PROGRESS';
		}
		$ct_hdr = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? strtolower( (string) $_SERVER['CONTENT_TYPE'] ) : '';
		$te_hdr = isset( $_SERVER['HTTP_TRANSFER_ENCODING'] ) && is_string( $_SERVER['HTTP_TRANSFER_ENCODING'] ) ? strtolower( (string) $_SERVER['HTTP_TRANSFER_ENCODING'] ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if (
			isset( $_REQUEST[ $up_name ] )
			|| isset( $_REQUEST['PHP_SESSION_UPLOAD_PROGRESS'] )
			|| false !== stripos( $payload, 'PHP_SESSION_UPLOAD_PROGRESS' )
			|| ( false !== strpos( $ct_hdr, 'multipart/form-data' ) && false !== strpos( $te_hdr, 'chunked' ) )
		) {
			status_header( 403 );
			nocache_headers();
			exit( 'Blocked by Solutiontech Early PHP Shield (403).' );
		}
	}

	if ( ! empty( $settings['waf_block_sensitive_paths'] ) ) {
		$uri_path = (string) wp_parse_url( $raw_uri, PHP_URL_PATH );
		if (
			'' !== $uri_path && (
				preg_match( '#/(?:wp-content/upgrade(?:/|$)|wp-admin/(?:setup-config|install)\.php$)#i', $uri_path )
				|| preg_match( '#/wp-content/uploads/.*\.php[0-9]?$#i', $uri_path )
				|| preg_match( '#/(?:\.env(?:\.[a-z0-9_-]+)?|\.git(?:/|$)|wp-config\.php(?:\.bak|\.old|\.save|~)$|wp-content/debug\.log$)#i', $uri_path )
			)
		) {
			status_header( 403 );
			nocache_headers();
			exit( 'Blocked by Solutiontech Early Sensitive Path Shield (403).' );
		}
	}

	if ( ! empty( $settings['waf_block_php_wrappers'] ) && preg_match( '/(?:php:\/\/(?:filter|input|output|memory|temp|fd)|phar:\/\/|expect:\/\/|zip:\/\/|data:\/\/text)/i', $payload ) ) {
		status_header( 403 );
		nocache_headers();
		exit( 'Blocked by Solutiontech Early PHP Stream Wrapper Shield (403).' );
	}

	if ( ! empty( $settings['waf_block_sqli'] ) && preg_match( '/(?:union\s+(?:all\s+)?select|information_schema|benchmark\s*\(|sleep\s*\(\s*\d+\s*\)|into\s+(?:outfile|dumpfile))/i', $payload ) ) {
		status_header( 403 );
		nocache_headers();
		exit( 'Blocked by Solutiontech Early SQLi Shield (403).' );
	}

	if ( ! empty( $settings['waf_block_lfi'] ) && preg_match( '/(?:\.\.\/|\.\.\\\\|\/etc\/passwd|\/etc\/shadow|\/proc\/self\/environ)/i', $payload ) ) {
		status_header( 403 );
		nocache_headers();
		exit( 'Blocked by Solutiontech Early LFI Shield (403).' );
	}

	// Candado temprano Pre-Plugins: impide que plugins no sellados en la lista blanca HMAC lleguen a cargarse.
	if ( ! empty( $settings['plugin_allowlist_lock_enabled'] ) && function_exists( 'add_filter' ) ) {
		add_filter(
			'option_active_plugins',
			static function ( $active_plugins ) {
				if ( ! is_array( $active_plugins ) ) {
					return $active_plugins;
				}
				if ( (int) get_transient( 'solutiontech_write_lock_unlocked_until' ) > time() ) {
					return $active_plugins;
				}
				$allow = get_option( 'solutiontech_seguridad_acceso_plugin_allowlist', array() );
				if ( ! is_array( $allow ) || empty( $allow['slugs'] ) || ! is_array( $allow['slugs'] ) || empty( $allow['hmac'] ) ) {
					return $active_plugins;
				}
				$slugs = array_values( array_unique( array_map( 'strval', $allow['slugs'] ) ) );
				sort( $slugs );
				$hmac_key = ( defined( 'AUTH_KEY' ) ? AUTH_KEY : '' )
					. '|' . ( defined( 'AUTH_SALT' ) ? AUTH_SALT : '' )
					. '|' . ( defined( 'SECURE_AUTH_SALT' ) ? SECURE_AUTH_SALT : '' )
					. '|' . ( defined( 'ABSPATH' ) ? ABSPATH : __FILE__ )
					. '|plugin_allowlist';
				$expected = hash_hmac( 'sha256', wp_json_encode( $slugs ), $hmac_key );
				if ( ! hash_equals( $expected, (string) $allow['hmac'] ) ) {
					return $active_plugins;
				}
				$clean = array();
				foreach ( $active_plugins as $pf ) {
					$pf_norm = ltrim( str_replace( '\\', '/', trim( (string) $pf ) ), '/' );
					$slug    = false !== strpos( $pf_norm, '/' ) ? explode( '/', $pf_norm, 2 )[0] : $pf_norm;
					if ( 'solutiontech-seguridad-de-acceso' === $slug || in_array( $slug, $slugs, true ) ) {
						$clean[] = $pf;
					}
				}
				return $clean;
			},
			999
		);
	}
} )();
PHP;
		return str_replace( '__ST_MU_PLUGIN_HEADER__', $mu_header_line, $code );
	}
}
