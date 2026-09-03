<?php
/**
 * Módulo de Restricción Geográfica por Países (GeoIP).
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_GeoIP {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Detecta el código de país ISO 3166-1 alpha-2 del cliente a partir de cabeceras de proxy inverso/Cloudflare.
	 *
	 * @return string Código de 2 letras en mayúsculas o cadena vacía.
	 */
	public function get_client_country_code() {
		$headers = array(
			'HTTP_CF_IPCOUNTRY',        // Cloudflare
			'HTTP_X_COUNTRY_CODE',      // Reverse Proxies / CDN genéricos
			'HTTP_GEOIP_COUNTRY_CODE',  // Módulos Nginx / Apache GeoIP
			'GEOIP_COUNTRY_CODE',
			'HTTP_CLOUDFRONT_VIEWER_COUNTRY', // AWS CloudFront
			'HTTP_X_GEO_COUNTRY',
			'HTTP_X_APPENGINE_COUNTRY', // Google App Engine
		);

		foreach ( $headers as $header ) {
			if ( ! empty( $_SERVER[ $header ] ) && is_string( $_SERVER[ $header ] ) ) {
				// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				$code = strtoupper( trim( sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) ) );
				if ( 2 === strlen( $code ) && preg_match( '/^[A-Z]{2}$/', $code ) && 'XX' !== $code && 'T1' !== $code ) {
					return $code;
				}
			}
		}
		return '';
	}
}
