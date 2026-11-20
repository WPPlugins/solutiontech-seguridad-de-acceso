<?php
/**
 * Módulo de Monitor de Integridad de Archivos (FIM) y Cuarentena Segura de Malware.
 *
 * Sella criptográficamente (HMAC-SHA256) una línea base SHA-256 de plugins, temas,
 * wp-config.php y .htaccess para detectar alteraciones o inyecciones no autorizadas,
 * además de aislar archivos sospechosos en una bóveda de cuarentena no ejecutable.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_FIM {

	const OPTION_BASELINE  = 'solutiontech_seguridad_acceso_fim_baseline';
	const OPTION_LAST_SCAN = 'solutiontech_seguridad_acceso_fim_last_scan';
	const OPTION_QUARANTINE = 'solutiontech_seguridad_acceso_quarantine';
	const QUARANTINE_DIR   = 'solutiontech-quarantine';
	const MAX_FILES        = 15000;

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Devuelve la clave HMAC del sitio para sellar la línea base FIM.
	 *
	 * @return string
	 */
	private function get_hmac_key() {
		if ( function_exists( 'wp_salt' ) ) {
			return (string) wp_salt( 'auth' );
		}
		return defined( 'AUTH_KEY' ) ? (string) AUTH_KEY : 'solutiontech-fim-fallback';
	}

	/**
	 * Escanea y calcula los hashes SHA-256 actuales de los directorios vigilados.
	 *
	 * @param string|null $custom_root Raíz personalizada opcional (para pruebas unitarias).
	 * @return array
	 */
	public function collect_current_hashes( $custom_root = null ) {
		$hashes     = array();
		$extensions = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phps', 'phar', 'inc', 'js', 'htaccess' );
		$count      = 0;

		if ( null !== $custom_root && is_dir( $custom_root ) ) {
			$targets = array( $custom_root );
			$base    = rtrim( wp_normalize_path( $custom_root ), '/' ) . '/';
		} else {
			$base    = rtrim( wp_normalize_path( ABSPATH ), '/' ) . '/';
			$targets = array();

			foreach ( array( ABSPATH . 'wp-config.php', ABSPATH . '.htaccess', ABSPATH . 'index.php' ) as $single ) {
				if ( is_file( $single ) ) {
					$targets[] = $single;
				}
			}

			$plugins_dir = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';
			$themes_dir  = function_exists( 'get_theme_root' ) ? get_theme_root() : WP_CONTENT_DIR . '/themes';
			$mu_dir      = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';

			foreach ( array( $plugins_dir, $themes_dir, $mu_dir ) as $dir ) {
				if ( is_string( $dir ) && is_dir( $dir ) ) {
					$targets[] = $dir;
				}
			}
		}

		foreach ( $targets as $target ) {
			if ( $count >= self::MAX_FILES ) {
				break;
			}
			if ( is_file( $target ) ) {
				$rel            = ltrim( str_replace( $base, '', wp_normalize_path( $target ) ), '/' );
				$hash           = @hash_file( 'sha256', $target );
				if ( false !== $hash ) {
					$hashes[ $rel ] = $hash;
					$count++;
				}
				continue;
			}
			if ( ! is_dir( $target ) ) {
				continue;
			}
			try {
				$it = new RecursiveIteratorIterator(
					new RecursiveDirectoryIterator( $target, RecursiveDirectoryIterator::SKIP_DOTS ),
					RecursiveIteratorIterator::SELF_FIRST
				);
				foreach ( $it as $item ) {
					if ( $count >= self::MAX_FILES ) {
						break;
					}
					if ( ! $item->isFile() ) {
						continue;
					}
					$pathname = wp_normalize_path( $item->getPathname() );
					if ( false !== strpos( $pathname, '/node_modules/' ) || false !== strpos( $pathname, '/.git/' ) || false !== strpos( $pathname, '/' . self::QUARANTINE_DIR . '/' ) ) {
						continue;
					}
					$fname = $item->getFilename();
					$ext   = strtolower( pathinfo( $fname, PATHINFO_EXTENSION ) );
					if ( '.htaccess' !== $fname && ! in_array( $ext, $extensions, true ) ) {
						continue;
					}
					if ( $item->getSize() > 5 * 1024 * 1024 ) {
						continue;
					}
					$rel  = ltrim( str_replace( $base, '', $pathname ), '/' );
					$hash = @hash_file( 'sha256', $pathname );
					if ( false !== $hash ) {
						$hashes[ $rel ] = $hash;
						$count++;
					}
				}
			} catch ( Exception $e ) {
				// Fail-safe ante permisos restringidos en subdirectorios.
			}
		}

		ksort( $hashes );
		return $hashes;
	}

	/**
	 * Genera y sella criptográficamente la línea base FIM.
	 *
	 * @param string|null $custom_root Raíz opcional para pruebas.
	 * @return array
	 */
	public function build_baseline( $custom_root = null ) {
		$hashes  = $this->collect_current_hashes( $custom_root );
		$payload = wp_json_encode( $hashes );
		$sig     = hash_hmac( 'sha256', (string) $payload, $this->get_hmac_key() );

		$baseline = array(
			'created_at' => time(),
			'file_count' => count( $hashes ),
			'hmac'       => $sig,
			'hashes'     => $hashes,
		);

		if ( null === $custom_root ) {
			update_option( self::OPTION_BASELINE, $baseline, false );
			update_option(
				self::OPTION_LAST_SCAN,
				array(
					'checked_at' => time(),
					'status'     => 'clean',
					'total'      => count( $hashes ),
					'modified'   => array(),
					'added'      => array(),
					'deleted'    => array(),
					'tampered'   => false,
				),
				false
			);
		}

		return $baseline;
	}

	/**
	 * Compara los archivos actuales en disco contra la línea base sellada.
	 *
	 * @param string|null $custom_root     Raíz opcional para pruebas.
	 * @param array|null  $custom_baseline Línea base opcional para pruebas.
	 * @return array
	 */
	public function scan_integrity( $custom_root = null, $custom_baseline = null ) {
		$baseline = null !== $custom_baseline ? $custom_baseline : get_option( self::OPTION_BASELINE, array() );
		if ( empty( $baseline ) || ! is_array( $baseline ) || empty( $baseline['hashes'] ) || ! is_array( $baseline['hashes'] ) ) {
			$baseline = $this->build_baseline( $custom_root );
		}

		$expected_hmac = hash_hmac( 'sha256', (string) wp_json_encode( $baseline['hashes'] ), $this->get_hmac_key() );
		$tampered      = ! isset( $baseline['hmac'] ) || ! hash_equals( $expected_hmac, (string) $baseline['hmac'] );

		$current  = $this->collect_current_hashes( $custom_root );
		$old      = $baseline['hashes'];
		$modified = array();
		$added    = array();
		$deleted  = array();

		foreach ( $current as $file => $hash ) {
			if ( ! isset( $old[ $file ] ) ) {
				$added[] = $file;
			} elseif ( ! hash_equals( $old[ $file ], $hash ) ) {
				$modified[] = $file;
			}
		}

		foreach ( $old as $file => $hash ) {
			if ( ! isset( $current[ $file ] ) ) {
				$deleted[] = $file;
			}
		}

		$is_clean = ! $tampered && empty( $modified ) && empty( $added ) && empty( $deleted );
		$result   = array(
			'checked_at' => time(),
			'status'     => $is_clean ? 'clean' : 'warning',
			'total'      => count( $current ),
			'modified'   => $modified,
			'added'      => $added,
			'deleted'    => $deleted,
			'tampered'   => $tampered,
		);

		if ( null === $custom_root ) {
			update_option( self::OPTION_LAST_SCAN, $result, false );
		}

		return $result;
	}

	/**
	 * Devuelve el último resultado de escaneo FIM guardado.
	 *
	 * @return array
	 */
	public function get_last_scan() {
		$data = get_option( self::OPTION_LAST_SCAN, array() );
		return is_array( $data ) ? $data : array();
	}

	/**
	 * Devuelve la ruta de la bóveda de cuarentena y asegura su protección con .htaccess e index.php.
	 *
	 * @param string|null $base_dir Directorio base opcional para pruebas.
	 * @return string
	 */
	public function ensure_quarantine_vault( $base_dir = null ) {
		if ( null !== $base_dir ) {
			$vault_dir = rtrim( $base_dir, '/\\' ) . '/' . self::QUARANTINE_DIR;
		} else {
			$uploads   = function_exists( 'wp_upload_dir' ) ? wp_upload_dir() : array();
			$vault_dir = ! empty( $uploads['basedir'] )
				? trailingslashit( $uploads['basedir'] ) . self::QUARANTINE_DIR
				: WP_CONTENT_DIR . '/' . self::QUARANTINE_DIR;
		}

		if ( ! is_dir( $vault_dir ) ) {
			wp_mkdir_p( $vault_dir );
		}

		$fs = $this->get_filesystem();

		$htaccess = $vault_dir . '/.htaccess';
		if ( is_dir( $vault_dir ) && ! file_exists( $htaccess ) ) {
			$ht_content = "Order deny,allow\nDeny from all\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n";
			if ( $fs ) {
				$fs->put_contents( $htaccess, $ht_content, FS_CHMOD_FILE );
			} else {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite
				@file_put_contents( $htaccess, $ht_content );
			}
		}
		$idx = $vault_dir . '/index.php';
		if ( is_dir( $vault_dir ) && ! file_exists( $idx ) ) {
			$idx_content = "<?php\n// Silence is golden.\n";
			if ( $fs ) {
				$fs->put_contents( $idx, $idx_content, FS_CHMOD_FILE );
			} else {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite
				@file_put_contents( $idx, $idx_content );
			}
		}

		return $vault_dir;
	}

	/**
	 * Inicializa WP_Filesystem directo cuando está disponible.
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
	 * Resuelve de forma segura una ruta relativa dentro de ABSPATH previniendo Path Traversal.
	 *
	 * @param string      $rel_path Ruta relativa desde la raíz.
	 * @param string|null $root_dir Raíz alternativa opcional para pruebas.
	 * @return string|WP_Error
	 */
	private function resolve_safe_path( $rel_path, $root_dir = null ) {
		$rel_path = ltrim( str_replace( '\\', '/', (string) $rel_path ), '/' );
		if ( '' === $rel_path || false !== strpos( $rel_path, '..' ) || false !== strpos( $rel_path, "\0" ) ) {
			return new WP_Error( 'invalid_path', __( 'Ruta de archivo inválida o insegura.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$base      = wp_normalize_path( null !== $root_dir ? $root_dir : ABSPATH );
		$real_base = realpath( $base );
		$full      = wp_normalize_path( trailingslashit( $base ) . $rel_path );
		$real_file = realpath( $full );
		if ( false === $real_base || false === $real_file ) {
			return new WP_Error( 'file_missing', __( 'El archivo especificado no existe en el servidor.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$norm_base = trailingslashit( wp_normalize_path( $real_base ) );
		$norm_file = wp_normalize_path( $real_file );
		if ( 0 !== strpos( $norm_file, $norm_base ) ) {
			return new WP_Error( 'outside_root', __( 'Acceso denegado fuera del directorio de WordPress.', 'solutiontech-seguridad-de-acceso' ) );
		}
		// Proteger archivos críticos del propio plugin y wp-config.php de cuarentena accidental.
		if ( 'wp-config.php' === $rel_path || false !== strpos( $rel_path, 'solutiontech-seguridad-de-acceso/' ) ) {
			return new WP_Error( 'protected_file', __( 'Este archivo crítico del sistema está protegido y no puede enviarse a cuarentena.', 'solutiontech-seguridad-de-acceso' ) );
		}
		return $norm_file;
	}

	/**
	 * Lee de forma segura las primeras N líneas de un archivo sospechoso para inspección visual.
	 *
	 * @param string      $rel_path
	 * @param int         $max_lines
	 * @param string|null $root_dir
	 * @return array|WP_Error
	 */
	public function inspect_file_preview( $rel_path, $max_lines = 120, $root_dir = null ) {
		$full = $this->resolve_safe_path( $rel_path, $root_dir );
		if ( is_wp_error( $full ) ) {
			return $full;
		}
		if ( ! is_readable( $full ) ) {
			return new WP_Error( 'unreadable', __( 'El archivo no tiene permisos de lectura.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$size = (int) filesize( $full );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$raw   = @file_get_contents( $full, false, null, 0, 65536 );
		$lines = false !== $raw ? preg_split( '/\r\n|\r|\n/', $raw ) : array();
		$slice = array_slice( $lines, 0, max( 10, absint( $max_lines ) ) );

		return array(
			'rel_path' => $rel_path,
			'size'     => $size,
			'sha256'   => (string) @hash_file( 'sha256', $full ),
			'modified' => (int) @filemtime( $full ),
			'preview'  => implode( "\n", $slice ),
			'truncated'=> count( $lines ) > count( $slice ) || $size > 65536,
		);
	}

	/**
	 * Envía un archivo sospechoso a la bóveda de cuarentena (renombrado a .quar y bloqueado).
	 *
	 * @param string      $rel_path
	 * @param string      $reason
	 * @param string|null $root_dir
	 * @return array|WP_Error
	 */
	public function quarantine_file( $rel_path, $reason = '', $root_dir = null ) {
		$full = $this->resolve_safe_path( $rel_path, $root_dir );
		if ( is_wp_error( $full ) ) {
			return $full;
		}
		$vault = $this->ensure_quarantine_vault( null !== $root_dir ? $root_dir : null );
		if ( ! is_dir( $vault ) || ! wp_is_writable( $vault ) ) {
			return new WP_Error( 'vault_unwritable', __( 'La bóveda de cuarentena no tiene permisos de escritura.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$id         = substr( md5( $rel_path . microtime( true ) ), 0, 12 );
		$quar_name  = $id . '_' . sanitize_file_name( basename( $rel_path ) ) . '.quar';
		$quar_path  = trailingslashit( $vault ) . $quar_name;
		$sha256     = (string) @hash_file( 'sha256', $full );

		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
		if ( ! @rename( $full, $quar_path ) ) {
			return new WP_Error( 'move_failed', __( 'No fue posible mover el archivo a cuarentena.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$entry = array(
			'id'            => $id,
			'original_path' => ltrim( str_replace( '\\', '/', $rel_path ), '/' ),
			'quar_path'     => $quar_path,
			'sha256'        => $sha256,
			'reason'        => sanitize_text_field( $reason ),
			'quarantined_at'=> time(),
		);

		if ( null === $root_dir ) {
			$list        = $this->get_quarantine_list();
			$list[ $id ] = $entry;
			update_option( self::OPTION_QUARANTINE, $list, false );
		}

		return $entry;
	}

	/**
	 * Restaura un archivo desde cuarentena a su ruta original.
	 *
	 * @param string      $id
	 * @param string|null $root_dir
	 * @return true|WP_Error
	 */
	public function restore_quarantined_file( $id, $root_dir = null ) {
		$id   = sanitize_key( $id );
		$list = $this->get_quarantine_list();
		if ( empty( $list[ $id ] ) ) {
			return new WP_Error( 'not_found', __( 'Elemento en cuarentena no encontrado.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$entry    = $list[ $id ];
		$base     = wp_normalize_path( null !== $root_dir ? $root_dir : trailingslashit( WP_CONTENT_DIR ) . '..' );
		$real_b   = realpath( $base );
		$dest     = trailingslashit( $real_b ? wp_normalize_path( $real_b ) : $base ) . ltrim( $entry['original_path'], '/' );
		$dest_dir = dirname( $dest );
		if ( ! is_dir( $dest_dir ) ) {
			wp_mkdir_p( $dest_dir );
		}
		if ( ! file_exists( $entry['quar_path'] ) ) {
			unset( $list[ $id ] );
			update_option( self::OPTION_QUARANTINE, $list, false );
			return new WP_Error( 'missing_quar', __( 'El archivo respaldado en cuarentena ya no existe.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$fs    = $this->get_filesystem();
		$moved = $fs ? $fs->move( $entry['quar_path'], $dest, true ) : false;
		if ( ! $moved ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite
			$moved = @rename( $entry['quar_path'], $dest );
		}
		if ( ! $moved ) {
			return new WP_Error( 'restore_failed', __( 'No fue posible restaurar el archivo desde cuarentena.', 'solutiontech-seguridad-de-acceso' ) );
		}
		unset( $list[ $id ] );
		update_option( self::OPTION_QUARANTINE, $list, false );
		return true;
	}

	/**
	 * Elimina permanentemente un archivo aislado en cuarentena.
	 *
	 * @param string $id
	 * @return bool
	 */
	public function delete_quarantined_file( $id ) {
		$id   = sanitize_key( $id );
		$list = $this->get_quarantine_list();
		if ( empty( $list[ $id ] ) ) {
			return false;
		}
		$quar_path = $list[ $id ]['quar_path'];
		if ( is_string( $quar_path ) && file_exists( $quar_path ) ) {
			if ( function_exists( 'wp_delete_file' ) ) {
				wp_delete_file( $quar_path );
			}
			if ( file_exists( $quar_path ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
				@unlink( $quar_path );
			}
		}
		unset( $list[ $id ] );
		update_option( self::OPTION_QUARANTINE, $list, false );
		return true;
	}

	/**
	 * Lista de archivos en cuarentena.
	 *
	 * @return array
	 */
	public function get_quarantine_list() {
		$list = get_option( self::OPTION_QUARANTINE, array() );
		return is_array( $list ) ? $list : array();
	}
}
