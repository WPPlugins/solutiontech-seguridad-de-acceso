<?php
/**
 * Módulo de Control y Gestión de Sesiones y Dispositivos.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Session_Manager {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Identifica el navegador y sistema operativo a partir de la cadena de User-Agent.
	 *
	 * @param string $user_agent Cadena User-Agent.
	 * @return string Etiqueta legible del dispositivo.
	 */
	public function get_device_label( $user_agent ) {
		$user_agent = (string) $user_agent;
		if ( '' === trim( $user_agent ) ) {
			return __( 'Dispositivo no identificado', 'solutiontech-seguridad-de-acceso' );
		}
		$browser = __( 'Navegador desconocido', 'solutiontech-seguridad-de-acceso' );
		if ( false !== strpos( $user_agent, 'Edg/' ) ) {
			$browser = 'Microsoft Edge';
		} elseif ( false !== strpos( $user_agent, 'OPR/' ) || false !== strpos( $user_agent, 'Opera' ) ) {
			$browser = 'Opera';
		} elseif ( false !== strpos( $user_agent, 'Chrome/' ) || false !== strpos( $user_agent, 'CriOS/' ) ) {
			$browser = 'Google Chrome';
		} elseif ( false !== strpos( $user_agent, 'Firefox/' ) || false !== strpos( $user_agent, 'FxiOS/' ) ) {
			$browser = 'Mozilla Firefox';
		} elseif ( false !== strpos( $user_agent, 'Safari/' ) ) {
			$browser = 'Safari';
		}
		$system = __( 'sistema desconocido', 'solutiontech-seguridad-de-acceso' );
		if ( false !== strpos( $user_agent, 'Android' ) ) {
			$system = 'Android';
		} elseif ( false !== strpos( $user_agent, 'iPhone' ) || false !== strpos( $user_agent, 'iPad' ) ) {
			$system = 'iOS/iPadOS';
		} elseif ( false !== strpos( $user_agent, 'Windows' ) ) {
			$system = 'Windows';
		} elseif ( false !== strpos( $user_agent, 'Macintosh' ) || false !== strpos( $user_agent, 'Mac OS X' ) ) {
			$system = 'macOS';
		} elseif ( false !== strpos( $user_agent, 'Linux' ) ) {
			$system = 'Linux';
		}
		return $browser . ' · ' . $system;
	}
}
