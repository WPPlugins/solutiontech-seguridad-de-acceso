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
	 * Verifica si una dirección IP pertenece a un bloque CIDR.
	 *
	 * @param string $ip
	 * @param string $cidr
	 * @return bool
	 */
	public function ip_in_range( $ip, $cidr ) {
		if ( false === strpos( $cidr, '/' ) ) {
			return $ip === $cidr;
		}

		list( $subnet, $bits ) = explode( '/', $cidr, 2 );
		$bits = (int) $bits;

		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) && filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$ip_dec     = ip2long( $ip );
			$subnet_dec = ip2long( $subnet );
			if ( false === $ip_dec || false === $subnet_dec || $bits < 0 || $bits > 32 ) {
				return false;
			}
			$mask = -1 << ( 32 - $bits );
			$subnet_dec &= $mask;
			return ( $ip_dec & $mask ) === $subnet_dec;
		}

		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) && filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$ip_bin     = inet_pton( $ip );
			$subnet_bin = inet_pton( $subnet );
			if ( false === $ip_bin || false === $subnet_bin || $bits < 0 || $bits > 128 ) {
				return false;
			}
			$bytes    = (int) floor( $bits / 8 );
			$rem_bits = $bits % 8;

			if ( substr( $ip_bin, 0, $bytes ) !== substr( $subnet_bin, 0, $bytes ) ) {
				return false;
			}

			if ( $rem_bits > 0 ) {
				$mask = 0xFF << ( 8 - $rem_bits );
				if ( ( ord( $ip_bin[ $bytes ] ) & $mask ) !== ( ord( $subnet_bin[ $bytes ] ) & $mask ) ) {
					return false;
				}
			}

			return true;
		}

		return false;
	}

	/**
	 * Valida si la IP remota es un nodo oficial de Cloudflare.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public function is_cloudflare_ip( $ip ) {
		$cf_ranges = array(
			// IPv4
			'173.245.48.0/20',
			'103.21.244.0/22',
			'103.22.200.0/22',
			'103.31.4.0/22',
			'141.101.64.0/18',
			'108.162.192.0/18',
			'190.93.240.0/20',
			'188.114.96.0/20',
			'197.234.240.0/22',
			'198.41.128.0/17',
			'162.158.0.0/15',
			'104.16.0.0/13',
			'104.24.0.0/14',
			'172.64.0.0/13',
			'131.0.72.0/22',
			// IPv6
			'2400:cb00::/32',
			'2606:4700::/32',
			'2803:f800::/32',
			'2405:b500::/32',
			'2405:8100::/32',
			'2a06:98c0::/29',
			'2c0f:f248::/32',
		);

		foreach ( $cf_ranges as $range ) {
			if ( $this->ip_in_range( $ip, $range ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Detecta el código de país ISO 3166-1 alpha-2 del cliente validando orígenes confiables.
	 *
	 * @param string $ip Dirección IP opcional a evaluar.
	 * @return string Código de 2 letras en mayúsculas o cadena vacía.
	 */
	public function get_client_country_code( $ip = '' ) {
		$remote_addr = '' !== $ip ? $ip : ( isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '' );

		// 1. Variable nativa del servidor web (Nginx/Apache mod_geoip/GeoIP2 no alterable por cabecera HTTP del cliente)
		if ( ! empty( $_SERVER['GEOIP_COUNTRY_CODE'] ) && is_string( $_SERVER['GEOIP_COUNTRY_CODE'] ) ) {
			$raw_geoip = sanitize_text_field( wp_unslash( $_SERVER['GEOIP_COUNTRY_CODE'] ) );
			$code      = $this->sanitize_country_code( $raw_geoip );
			if ( '' !== $code ) {
				return $code;
			}
		}

		// 2. Cloudflare CF-IPCountry: Validar que REMOTE_ADDR sea un proxy real de Cloudflare
		if ( ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) && is_string( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) {
			$is_trusted = $this->is_cloudflare_ip( $remote_addr ) || apply_filters( 'solutiontech_is_trusted_cf_proxy', false, $remote_addr );
			if ( $is_trusted ) {
				$raw_cf = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) );
				$code   = $this->sanitize_country_code( $raw_cf );
				if ( '' !== $code ) {
					return $code;
				}
			}
		}

		// 3. AWS CloudFront / Google AppEngine si están configurados en entorno confiable
		$env_trusted = apply_filters( 'solutiontech_trust_upstream_country_headers', false, $remote_addr );
		if ( $env_trusted ) {
			$headers = array(
				'HTTP_CLOUDFRONT_VIEWER_COUNTRY',
				'HTTP_X_APPENGINE_COUNTRY',
				'HTTP_GEOIP_COUNTRY_CODE',
			);
			foreach ( $headers as $header ) {
				if ( ! empty( $_SERVER[ $header ] ) && is_string( $_SERVER[ $header ] ) ) {
					$raw_env = sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) );
					$code    = $this->sanitize_country_code( $raw_env );
					if ( '' !== $code ) {
						return $code;
					}
				}
			}
		}

		return apply_filters( 'solutiontech_client_country_code', '', $remote_addr );
	}

	/**
	 * Devuelve el nombre legible de un país según su código ISO 3166-1 alpha-2.
	 *
	 * @param string $code
	 * @return string
	 */
	public static function get_country_name( $code ) {
		$code  = strtoupper( trim( (string) $code ) );
		$names = array(
			'US' => __( 'Estados Unidos', 'solutiontech-seguridad-de-acceso' ),
			'CN' => __( 'China', 'solutiontech-seguridad-de-acceso' ),
			'RU' => __( 'Rusia', 'solutiontech-seguridad-de-acceso' ),
			'DE' => __( 'Alemania', 'solutiontech-seguridad-de-acceso' ),
			'FR' => __( 'Francia', 'solutiontech-seguridad-de-acceso' ),
			'GB' => __( 'Reino Unido', 'solutiontech-seguridad-de-acceso' ),
			'NL' => __( 'Países Bajos', 'solutiontech-seguridad-de-acceso' ),
			'BR' => __( 'Brasil', 'solutiontech-seguridad-de-acceso' ),
			'CL' => __( 'Chile', 'solutiontech-seguridad-de-acceso' ),
			'AR' => __( 'Argentina', 'solutiontech-seguridad-de-acceso' ),
			'ES' => __( 'España', 'solutiontech-seguridad-de-acceso' ),
			'MX' => __( 'México', 'solutiontech-seguridad-de-acceso' ),
			'CO' => __( 'Colombia', 'solutiontech-seguridad-de-acceso' ),
			'PE' => __( 'Perú', 'solutiontech-seguridad-de-acceso' ),
			'IN' => __( 'India', 'solutiontech-seguridad-de-acceso' ),
			'UA' => __( 'Ucrania', 'solutiontech-seguridad-de-acceso' ),
			'VN' => __( 'Vietnam', 'solutiontech-seguridad-de-acceso' ),
			'SG' => __( 'Singapur', 'solutiontech-seguridad-de-acceso' ),
			'CA' => __( 'Canadá', 'solutiontech-seguridad-de-acceso' ),
			'IT' => __( 'Italia', 'solutiontech-seguridad-de-acceso' ),
			'JP' => __( 'Japón', 'solutiontech-seguridad-de-acceso' ),
			'KR' => __( 'Corea del Sur', 'solutiontech-seguridad-de-acceso' ),
			'ID' => __( 'Indonesia', 'solutiontech-seguridad-de-acceso' ),
			'TR' => __( 'Turquía', 'solutiontech-seguridad-de-acceso' ),
			'PL' => __( 'Polonia', 'solutiontech-seguridad-de-acceso' ),
			'SE' => __( 'Suecia', 'solutiontech-seguridad-de-acceso' ),
			'RO' => __( 'Rumania', 'solutiontech-seguridad-de-acceso' ),
			'AU' => __( 'Australia', 'solutiontech-seguridad-de-acceso' ),
		);
		return isset( $names[ $code ] ) ? $names[ $code ] : $code;
	}

	/**
	 * Devuelve el emoji de bandera correspondiente al código de país ISO 3166-1.
	 *
	 * @param string $code
	 * @return string
	 */
	public static function get_country_flag( $code ) {
		$code = strtoupper( trim( (string) $code ) );
		if ( 2 !== strlen( $code ) || ! preg_match( '/^[A-Z]{2}$/', $code ) ) {
			return '🌐';
		}
		$c1 = ord( $code[0] ) - ord( 'A' );
		$c2 = ord( $code[1] ) - ord( 'A' );
		if ( function_exists( 'mb_chr' ) ) {
			$f1 = mb_chr( 0x1F1E6 + $c1, 'UTF-8' );
			$f2 = mb_chr( 0x1F1E6 + $c2, 'UTF-8' );
			if ( $f1 && $f2 ) {
				return $f1 . $f2;
			}
		}
		return chr( 0xF0 ) . chr( 0x9F ) . chr( 0x87 ) . chr( 0xA6 + $c1 ) . chr( 0xF0 ) . chr( 0x9F ) . chr( 0x87 ) . chr( 0xA6 + $c2 );
	}

	/**
	 * Sanitiza y valida formato de código de país.
	 *
	 * @param string $raw_code
	 * @return string
	 */
	public function sanitize_country_code( $raw_code ) {
		$code = strtoupper( trim( sanitize_text_field( (string) $raw_code ) ) );
		if ( 2 === strlen( $code ) && preg_match( '/^[A-Z]{2}$/', $code ) && 'XX' !== $code && 'T1' !== $code ) {
			return $code;
		}
		return '';
	}
}
