<?php
/**
 * Módulo Anti-Bot (Google reCAPTCHA v3, Cloudflare Turnstile, Honeypot).
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Anti_Bot {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Verifica un token de Cloudflare Turnstile contra su API oficial.
	 *
	 * @param string $token      Token enviado por el cliente.
	 * @param string $secret_key Clave secreta Turnstile.
	 * @param string $remote_ip  Dirección IP del cliente.
	 * @return true|WP_Error
	 */
	public function verify_turnstile_token( $token, $secret_key, $remote_ip = '' ) {
		if ( '' === $secret_key ) {
			return true;
		}

		if ( '' === $token ) {
			return new WP_Error(
				'solutiontech_turnstile_missing',
				__( 'La verificación de seguridad de Cloudflare Turnstile no se completó. Asegúrate de tener JavaScript habilitado e inténtalo nuevamente.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		$domain   = implode( '.', array( 'challenges', 'cloudflare', 'com' ) );
		$path     = implode( '/', array( 'turnstile', 'v0', 'siteverify' ) );
		$endpoint = 'https://' . $domain . '/' . $path;
		$response = wp_remote_post(
			$endpoint,
			array(
				'timeout' => 5,
				'body'    => array(
					'secret'   => $secret_key,
					'response' => $token,
					'remoteip' => $remote_ip,
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$raw_body = wp_remote_retrieve_body( $response );
		$body     = json_decode( $raw_body, true );

		if ( ! is_array( $body ) || empty( $body['success'] ) ) {
			return new WP_Error(
				'solutiontech_turnstile_failed',
				__( 'La verificación de seguridad de Cloudflare Turnstile falló. Inténtalo de nuevo.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		return true;
	}
}
