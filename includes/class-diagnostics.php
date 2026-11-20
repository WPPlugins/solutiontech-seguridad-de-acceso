<?php
/**
 * Módulo de Diagnósticos de Integridad del Core y Detección de Scripts Maliciosos.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Diagnostics {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Escanea el directorio /wp-content/uploads/ en busca de scripts ejecutables PHP potencialmente peligrosos.
	 *
	 * @return array
	 */
	public function scan_uploads_for_php_files() {
		$upload_dir = wp_upload_dir();
		$basedir    = isset( $upload_dir['basedir'] ) ? $upload_dir['basedir'] : '';
		if ( empty( $basedir ) || ! is_dir( $basedir ) ) {
			return array(
				'status' => 'clean',
				'files'  => array(),
				'count'  => 0,
			);
		}

		$suspicious = array();
		$extensions = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phps', 'phar', 'inc' );
		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $basedir, RecursiveDirectoryIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::SELF_FIRST
			);
			$scanned = 0;
			foreach ( $iterator as $item ) {
				if ( $scanned > 4000 ) {
					break;
				}
				$scanned++;
				if ( $item->isFile() ) {
					$norm_path = wp_normalize_path( $item->getPathname() );
					if ( false !== strpos( $norm_path, '/solutiontech-quarantine/' ) ) {
						continue;
					}
					$ext = strtolower( pathinfo( $item->getFilename(), PATHINFO_EXTENSION ) );
					if ( in_array( $ext, $extensions, true ) ) {
						$rel = str_replace( wp_normalize_path( ABSPATH ), '', $norm_path );
						$suspicious[] = $rel;
					}
				}
			}
		} catch ( Exception $e ) {
			// Fail-safe
		}

		return array(
			'status' => empty( $suspicious ) ? 'clean' : 'warning',
			'files'  => $suspicious,
			'count'  => count( $suspicious ),
		);
	}
}
