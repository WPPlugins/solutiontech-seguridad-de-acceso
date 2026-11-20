<?php
/**
 * Comandos WP-CLI para administración rápida, auditoría y respuesta ante incidentes.
 *
 * Uso: wp solutiontech <subcomando>
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! defined( 'WP_CLI' ) || ! WP_CLI ) {
	return;
}

final class Solutiontech_Seguridad_Acceso_CLI {

	/**
	 * Muestra el estado general de seguridad, score, motor PHP y logs.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech status
	 */
	public function status() {
		$plugin   = Solutiontech_Seguridad_Acceso::instance();
		$settings = $plugin->get_settings();
		$status   = $plugin->security_status( $settings );
		$php_info = $plugin->get_php2shell_status();
		$storage  = Solutiontech_Seguridad_Acceso_Storage::instance();
		$mu       = Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->get_status();
		$quar     = Solutiontech_Seguridad_Acceso_FIM::instance()->get_quarantine_list();

		WP_CLI::log( sprintf( 'Solutiontech Seguridad de acceso v%s', Solutiontech_Seguridad_Acceso::VERSION ) );
		WP_CLI::log( sprintf( 'Score de Seguridad: %d%% (%s) - %d/%d controles activos', $status['score'], $status['level'], $status['enabled'], $status['total'] ) );
		WP_CLI::log( sprintf( 'Motor PHP: %s (%s)', $php_info['clean_version'], ! empty( $php_info['is_vulnerable'] ) ? 'VULNERABLE -> ' . $php_info['patched_version'] : 'Parcheado / Seguro' ) );
		WP_CLI::log( sprintf( 'Escudo MU-Plugin Temprano: %s', ! empty( $mu['installed'] ) ? 'Instalado' : 'No instalado' ) );
		WP_CLI::log( sprintf( 'Eventos en Audit Log SQL: %d | Archivos en Cuarentena: %d', $storage->count_audit_logs(), count( $quar ) ) );
	}

	/**
	 * Ejecuta el escáner CVE completo (PHP, Core, Plugins y Temas).
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech scan-cve
	 *
	 * @subcommand scan-cve
	 */
	public function scan_cve() {
		WP_CLI::log( 'Ejecutando escaneo CVE en vivo...' );
		$res = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->perform_scan();
		WP_CLI::log( sprintf( 'Total vulnerabilidades: %d (Críticas: %d, Altas: %d, Medias: %d)', $res['total_vulnerabilities'], $res['critical_count'], $res['high_count'], $res['medium_count'] ) );
		if ( ! empty( $res['vulnerable_items'] ) ) {
			WP_CLI\Utils\format_items( 'table', $res['vulnerable_items'], array( 'type', 'name', 'installed_version', 'cve_id', 'severity', 'fixed_in' ) );
		} else {
			WP_CLI::success( '0 vulnerabilidades detectadas.' );
		}
	}

	/**
	 * Ejecuta el Monitor de Integridad de Archivos (FIM SHA-256) o resincroniza la línea base.
	 *
	 * ## OPTIONS
	 *
	 * [--resync]
	 * : Regenera y sella criptográficamente una nueva línea base SHA-256.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech scan-fim
	 *     wp solutiontech scan-fim --resync
	 *
	 * @subcommand scan-fim
	 */
	public function scan_fim( $args, $assoc_args ) {
		unset( $args );
		$fim = Solutiontech_Seguridad_Acceso_FIM::instance();
		if ( ! empty( $assoc_args['resync'] ) ) {
			$base = $fim->build_baseline();
			WP_CLI::success( sprintf( 'Línea base FIM sellada correctamente (%d archivos indexados).', $base['file_count'] ) );
			return;
		}
		$res = $fim->scan_integrity();
		WP_CLI::log( sprintf( 'Estado FIM: %s | Archivos escaneados: %d | Modificados: %d | Nuevos: %d | Eliminados: %d', $res['status'], $res['total'], count( $res['modified'] ), count( $res['added'] ), count( $res['deleted'] ) ) );
		if ( 'clean' === $res['status'] ) {
			WP_CLI::success( 'Integridad verificada sin discrepancias.' );
		} else {
			WP_CLI::warning( 'Se detectaron cambios de integridad.' );
		}
	}

	/**
	 * Elimina una IP de la lista negra permanente.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : Dirección IP a desbloquear.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech unban 198.51.100.25
	 */
	public function unban( $args ) {
		$ip = isset( $args[0] ) ? trim( (string) $args[0] ) : '';
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			WP_CLI::error( 'Dirección IP no válida.' );
		}
		$settings = get_option( Solutiontech_Seguridad_Acceso::OPTION_SETTINGS, array() );
		$bl       = isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array();
		$new_bl   = array_values( array_diff( $bl, array( $ip ) ) );
		if ( count( $new_bl ) === count( $bl ) ) {
			WP_CLI::warning( sprintf( 'La IP %s no estaba en la lista negra.', $ip ) );
			return;
		}
		$settings['ip_blacklist'] = $new_bl;
		update_option( Solutiontech_Seguridad_Acceso::OPTION_SETTINGS, $settings, false );
		WP_CLI::success( sprintf( 'IP %s removida de la lista negra.', $ip ) );
	}

	/**
	 * Activa el Botón de Pánico Global cerrando todas las sesiones activas de WordPress.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech panic-logout
	 *
	 * @subcommand panic-logout
	 */
	public function panic_logout() {
		$users = get_users( array( 'fields' => 'ID' ) );
		$count = 0;
		foreach ( $users as $uid ) {
			WP_Session_Tokens::get_instance( (int) $uid )->destroy_all();
			$count++;
		}
		WP_CLI::success( sprintf( 'Se cerraron todas las sesiones activas en %d cuentas de usuario.', $count ) );
	}

	/**
	 * Resincroniza las firmas HMAC-SHA256 del Centinela de Base de Datos (Administradores Fantasma y Opciones).
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech resync-sentinel
	 *
	 * @subcommand resync-sentinel
	 */
	public function resync_sentinel() {
		Solutiontech_Seguridad_Acceso::instance()->cli_resync_sentinel();
		WP_CLI::success( 'Firmas HMAC-SHA256 de administradores y opciones críticas resincronizadas.' );
	}
}

WP_CLI::add_command( 'solutiontech', 'Solutiontech_Seguridad_Acceso_CLI' );
