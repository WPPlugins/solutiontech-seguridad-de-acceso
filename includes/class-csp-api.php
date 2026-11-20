<?php
/**
 * Módulo de Constructor Visual Content-Security-Policy (CSP),
 * Firewall Granular de REST API y Control de Application Passwords.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_CSP_API {

	const OPTION_CSP_REPORTS = 'solutiontech_seguridad_acceso_csp_reports';
	const MAX_CSP_REPORTS    = 100;

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Devuelve las directivas CSP predeterminadas calibradas para WordPress.
	 *
	 * @return array
	 */
	public static function default_directives() {
		// phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- CSP allowlist directive origins only; no assets are offloaded or enqueued.
		$cf_origin     = 'https://' . 'challenges.cloudflare.com';
		$g_origin      = 'https://' . 'www.google.com';
		$gstatic_orig  = 'https://' . 'www.gstatic.com';
		$gfonts_css    = 'https://' . 'fonts.googleapis.com';
		$gfonts_static = 'https://' . 'fonts.gstatic.com';
		// phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent

		return array(
			'default-src'     => "'self'",
			'script-src'      => "'self' 'unsafe-inline' {$cf_origin} {$g_origin} {$gstatic_orig}",
			'style-src'       => "'self' 'unsafe-inline' {$gfonts_css}",
			'img-src'         => "'self' data: https:",
			'font-src'        => "'self' data: {$gfonts_static}",
			'connect-src'     => "'self' https:",
			'frame-ancestors' => "'self'",
			'object-src'      => "'none'",
			'base-uri'        => "'self'",
		);
	}

	/**
	 * Construye el string final de cabecera Content-Security-Policy a partir de ajustes.
	 *
	 * @param array $settings
	 * @return string
	 */
	public function build_header_value( $settings ) {
		$defaults = self::default_directives();
		$custom   = isset( $settings['csp_directives'] ) && is_array( $settings['csp_directives'] ) ? $settings['csp_directives'] : array();
		$parts    = array();

		foreach ( $defaults as $dir => $def_val ) {
			$val = isset( $custom[ $dir ] ) ? trim( (string) $custom[ $dir ] ) : $def_val;
			$val = preg_replace( '/[\r\n;]/', ' ', $val );
			if ( '' !== $val ) {
				$parts[] = $dir . ' ' . $val;
			}
		}

		$report_url = rest_url( 'solutiontech-security/v1/csp-report' );
		if ( is_string( $report_url ) && '' !== $report_url ) {
			$parts[] = 'report-uri ' . esc_url_raw( $report_url );
		}

		return implode( '; ', $parts );
	}

	/**
	 * Emite la cabecera CSP (Report-Only o Enforce) en respuestas frontend públicas.
	 *
	 * @param array $settings
	 */
	public function maybe_send_csp_header( $settings ) {
		if ( headers_sent() || is_admin() ) {
			return;
		}
		$mode = isset( $settings['csp_mode'] ) ? $settings['csp_mode'] : 'disabled';
		if ( ! in_array( $mode, array( 'report_only', 'enforce' ), true ) ) {
			return;
		}
		$policy = $this->build_header_value( $settings );
		if ( '' === $policy ) {
			return;
		}
		$header_name = ( 'enforce' === $mode ) ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only';
		header( $header_name . ': ' . $policy );
	}

	/**
	 * Registra los endpoints REST para recepción de reportes de violación CSP.
	 */
	public function register_csp_report_route() {
		register_rest_route(
			'solutiontech-security/v1',
			'/csp-report',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'handle_csp_report' ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Procesa reportes JSON application/csp-report enviados por el navegador (con límite anti-flood).
	 *
	 * @param WP_REST_Request $request
	 * @return WP_REST_Response
	 */
	public function handle_csp_report( $request ) {
		$ip        = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '0.0.0.0';
		$rate_key  = 'st_csp_rl_' . md5( $ip );
		$hits      = (int) get_transient( $rate_key );
		if ( $hits >= 25 ) {
			return new WP_REST_Response( array( 'status' => 'rate_limited' ), 429 );
		}
		set_transient( $rate_key, $hits + 1, 60 );

		$raw = $request->get_body();
		$obj = json_decode( (string) $raw, true );
		if ( ! is_array( $obj ) ) {
			return new WP_REST_Response( array( 'status' => 'ignored' ), 204 );
		}

		$rep = isset( $obj['csp-report'] ) && is_array( $obj['csp-report'] ) ? $obj['csp-report'] : $obj;
		$doc = isset( $rep['document-uri'] ) ? esc_url_raw( (string) $rep['document-uri'] ) : '';
		$vio = isset( $rep['violated-directive'] ) ? sanitize_text_field( (string) $rep['violated-directive'] ) : ( isset( $rep['effective-directive'] ) ? sanitize_text_field( (string) $rep['effective-directive'] ) : '' );
		$blk = isset( $rep['blocked-uri'] ) ? sanitize_text_field( (string) $rep['blocked-uri'] ) : '';

		if ( '' === $vio && '' === $blk ) {
			return new WP_REST_Response( array( 'status' => 'ignored' ), 204 );
		}

		$reports = get_option( self::OPTION_CSP_REPORTS, array() );
		if ( ! is_array( $reports ) ) {
			$reports = array();
		}
		array_unshift(
			$reports,
			array(
				'time'         => time(),
				'directive'    => substr( $vio, 0, 120 ),
				'blocked_uri'  => substr( $blk, 0, 220 ),
				'document_uri' => substr( $doc, 0, 220 ),
				'blocked'      => substr( $blk, 0, 220 ),
				'document'     => substr( $doc, 0, 220 ),
			)
		);
		if ( count( $reports ) > self::MAX_CSP_REPORTS ) {
			$reports = array_slice( $reports, 0, self::MAX_CSP_REPORTS );
		}
		update_option( self::OPTION_CSP_REPORTS, $reports, false );

		return new WP_REST_Response( array( 'status' => 'recorded' ), 204 );
	}

	/**
	 * Devuelve los últimos reportes de violaciones CSP.
	 *
	 * @return array
	 */
	public function get_csp_reports() {
		$reports = get_option( self::OPTION_CSP_REPORTS, array() );
		return is_array( $reports ) ? $reports : array();
	}

	/**
	 * Limpia los reportes CSP registrados.
	 */
	public function clear_csp_reports() {
		update_option( self::OPTION_CSP_REPORTS, array(), false );
	}

	/**
	 * Aplica el Firewall Granular de REST API y Rate-Limiting sobre /wp-json/.
	 *
	 * @param mixed  $result
	 * @param array  $settings
	 * @param string $client_ip
	 * @return mixed
	 */
	public function filter_rest_request( $result, $settings, $client_ip ) {
		if ( ! empty( $result ) ) {
			return $result;
		}

		$route = isset( $GLOBALS['wp']->query_vars['rest_route'] ) && is_string( $GLOBALS['wp']->query_vars['rest_route'] )
			? ltrim( wp_unslash( $GLOBALS['wp']->query_vars['rest_route'] ), '/' )
			: '';

		// Permitir endpoint interno de reporte CSP o Red de Agencia (que tiene su propia autenticación HMAC/API Key y rate limit).
		if ( 0 === strpos( $route, 'solutiontech-security/' ) ) {
			return $result;
		}

		// Rate-Limiting REST público por IP (si está configurado > 0 req/min).
		$rl_limit = isset( $settings['rest_rate_limit'] ) ? absint( $settings['rest_rate_limit'] ) : 0;
		if ( $rl_limit > 0 && ! is_user_logged_in() && '' !== $client_ip ) {
			$rl_key = 'st_rest_rl_' . md5( $client_ip );
			$hits   = (int) get_transient( $rl_key );
			if ( $hits >= $rl_limit ) {
				return new WP_Error(
					'solutiontech_rest_rate_limited',
					__( 'Has superado el límite de peticiones REST por minuto. Intenta más tarde.', 'solutiontech-seguridad-de-acceso' ),
					array( 'status' => 429 )
				);
			}
			set_transient( $rl_key, $hits + 1, 60 );
		}

		$mode = isset( $settings['rest_api_mode'] ) ? $settings['rest_api_mode'] : 'default';
		if ( 'default' === $mode || is_user_logged_in() ) {
			return $result;
		}

		if ( 'authenticated_only' === $mode ) {
			$allowed_ns = isset( $settings['rest_allowed_namespaces'] ) && is_array( $settings['rest_allowed_namespaces'] )
				? $settings['rest_allowed_namespaces']
				: array( 'oembed/1.0', 'contact-form-7/v1', 'wc/store' );

			foreach ( $allowed_ns as $ns ) {
				$ns = ltrim( trim( (string) $ns ), '/' );
				if ( '' !== $ns && 0 === strpos( $route, $ns ) ) {
					return $result;
				}
			}

			return new WP_Error(
				'solutiontech_rest_auth_required',
				__( 'Acceso REST API restringido por la política de seguridad de Solutiontech. Se requiere autenticación.', 'solutiontech-seguridad-de-acceso' ),
				array( 'status' => 401 )
			);
		}

		return $result;
	}

	/**
	 * Controla la disponibilidad de Application Passwords según configuración del plugin.
	 *
	 * @param bool         $available
	 * @param WP_User|null $user
	 * @param array        $settings
	 * @return bool
	 */
	public function filter_application_passwords( $available, $user, $settings ) {
		$mode = isset( $settings['disable_app_passwords'] ) ? (string) $settings['disable_app_passwords'] : '0';
		if ( '1' === $mode || 'all' === $mode ) {
			return false;
		}
		if ( 'admins_only' === $mode && $user instanceof WP_User && ! user_can( $user, 'manage_options' ) ) {
			return false;
		}
		return $available;
	}
}
