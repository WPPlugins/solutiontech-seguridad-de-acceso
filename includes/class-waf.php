<?php
/**
 * Micro-WAF (Web Application Firewall) y Control de Listas de IP.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_WAF {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Verifica si una dirección IP pertenece a una lista de IPs o subredes CIDR.
	 *
	 * @param string $ip   Dirección IP a verificar.
	 * @param array  $list Lista de IPs o notación CIDR.
	 * @return bool
	 */
	public function ip_in_list( $ip, $list ) {
		if ( '' === $ip || ! is_array( $list ) || empty( $list ) ) {
			return false;
		}
		$ip_long = ip2long( $ip );
		foreach ( $list as $entry ) {
			if ( ! is_string( $entry ) ) {
				continue;
			}
			$entry = trim( $entry );
			if ( '' === $entry ) {
				continue;
			}
			// Coincidencia exacta (IPv4 o IPv6).
			if ( $ip === $entry ) {
				return true;
			}
			// Coincidencia con notación CIDR IPv4 (ej. 192.168.1.0/24).
			if ( false !== strpos( $entry, '/' ) && false !== $ip_long ) {
				list( $subnet, $bits ) = explode( '/', $entry, 2 );
				$subnet_long = ip2long( trim( $subnet ) );
				$bits        = absint( $bits );
				if ( false !== $subnet_long && $bits >= 0 && $bits <= 32 ) {
					$mask = 0 === $bits ? 0 : ( ~0 << ( 32 - $bits ) );
					if ( ( $ip_long & $mask ) === ( $subnet_long & $mask ) ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Comprueba si la IP del cliente está en la lista blanca de confianza.
	 *
	 * @param string $ip       Dirección IP.
	 * @param array  $settings Ajustes del plugin.
	 * @return bool
	 */
	public function is_ip_whitelisted( $ip, $settings ) {
		if ( '' === $ip ) {
			return false;
		}
		$whitelists = array_merge(
			isset( $settings['ip_whitelist'] ) && is_array( $settings['ip_whitelist'] ) ? $settings['ip_whitelist'] : array(),
			isset( $settings['rate_limit_allowlist'] ) && is_array( $settings['rate_limit_allowlist'] ) ? $settings['rate_limit_allowlist'] : array()
		);
		return $this->ip_in_list( $ip, $whitelists );
	}
}
