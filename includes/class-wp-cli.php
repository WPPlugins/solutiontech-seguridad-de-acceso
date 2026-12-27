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
		$mu_audit = class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) ? Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->audit_mu_plugins() : array( 'status' => 'clean', 'total_files' => 0, 'threats' => array(), 'unauthorized_files' => array() );

		WP_CLI::log( sprintf( 'Solutiontech Seguridad de acceso v%s', Solutiontech_Seguridad_Acceso::VERSION ) );
		WP_CLI::log( sprintf( 'Score de Seguridad: %d%% (%s) - %d/%d controles activos', $status['score'], $status['level'], $status['enabled'], $status['total'] ) );
		WP_CLI::log( sprintf( 'Motor PHP: %s (%s)', $php_info['clean_version'], ! empty( $php_info['is_vulnerable'] ) ? 'VULNERABLE -> ' . $php_info['patched_version'] : 'Parcheado / Seguro' ) );
		WP_CLI::log( sprintf( 'Escudo MU-Plugin Temprano: %s | MU-Plugins: %d archivo(s) (Amenazas: %d, No autorizados: %d)', ! empty( $mu['installed'] ) ? 'Instalado' : 'No instalado', (int) $mu_audit['total_files'], count( $mu_audit['threats'] ), count( $mu_audit['unauthorized_files'] ) ) );
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Hardening_Shield' ) ) {
			$ht = Solutiontech_Seguridad_Acceso_Hardening_Shield::instance()->get_htaccess_shields_status();
			WP_CLI::log( sprintf( 'Escudos .htaccess Pre-PHP: /upgrade/=%s | /uploads/=%s', ! empty( $ht['upgrade']['active'] ) ? 'Activo' : 'Inactivo', ! empty( $ht['uploads']['active'] ) ? 'Activo' : 'Inactivo' ) );
		}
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

	/**
	 * Ejecuta el analizador profundo de scripts y código malicioso (MU-Plugins, Uploads, Upgrade, Raíz, BD, Plugins y Temas).
	 *
	 * ## OPTIONS
	 *
	 * [--scope=<scope>]
	 * : Alcance del escaneo: quick (por defecto) o deep.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech scan-malware
	 *     wp solutiontech scan-malware --scope=deep
	 *
	 * @subcommand scan-malware
	 */
	public function scan_malware( $args, $assoc_args ) {
		unset( $args );
		$scope = isset( $assoc_args['scope'] ) && 'deep' === $assoc_args['scope'] ? 'deep' : 'quick';
		WP_CLI::log( sprintf( 'Ejecutando escaneo de malware (%s)...', $scope ) );
		$res = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->run_scan( $scope );
		WP_CLI::log(
			sprintf(
				'Archivos analizados: %d (%d ms) | Hallazgos: %d (Críticos: %d, Altos: %d, Medios: %d) | MU-Plugins no autorizados: %d',
				$res['files_scanned'],
				$res['duration_ms'],
				$res['total_findings'],
				$res['critical_count'],
				$res['high_count'],
				$res['medium_count'],
				$res['mu_unauthorized']
			)
		);
		if ( ! empty( $res['findings'] ) ) {
			WP_CLI\Utils\format_items( 'table', $res['findings'], array( 'severity', 'score', 'context', 'file', 'line', 'type' ) );
			WP_CLI::warning( 'Se detectaron amenazas o archivos sospechosos.' );
		} else {
			WP_CLI::success( 'Sin amenazas de código malicioso detectadas.' );
		}
	}

	/**
	 * Audita o sella criptográficamente el directorio /wp-content/mu-plugins/.
	 *
	 * ## OPTIONS
	 *
	 * [--seal]
	 * : Sella todos los archivos actuales de /wp-content/mu-plugins/ en la lista blanca HMAC-SHA256.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech audit-mu
	 *     wp solutiontech audit-mu --seal
	 *
	 * @subcommand audit-mu
	 */
	public function audit_mu( $args, $assoc_args ) {
		unset( $args );
		$scanner = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance();
		if ( ! empty( $assoc_args['seal'] ) ) {
			$sealed = $scanner->seal_current_mu_plugins();
			WP_CLI::success( sprintf( 'Línea base HMAC de MU-Plugins sellada (%d archivo(s)).', count( $sealed['files'] ) ) );
			return;
		}
		$audit = $scanner->audit_mu_plugins();
		WP_CLI::log( sprintf( 'Estado MU-Plugins: %s | Archivos: %d | Amenazas: %d | No autorizados/Modificados: %d', $audit['status'], $audit['total_files'], count( $audit['threats'] ), count( $audit['unauthorized_files'] ) ) );
		if ( ! empty( $audit['files'] ) ) {
			WP_CLI\Utils\format_items( 'table', $audit['files'], array( 'rel_path', 'trust_state', 'severity', 'risk_score', 'size' ) );
		}
		if ( 'clean' === $audit['status'] ) {
			WP_CLI::success( 'Directorio /wp-content/mu-plugins/ verificado sin anomalías.' );
		} else {
			WP_CLI::warning( 'Se detectaron archivos sospechosos o no autorizados en /wp-content/mu-plugins/.' );
		}
	}

	/**
	 * Limpia restos temporales de /wp-content/upgrade/ y lista/limpia carpetas huérfanas que causan "La carpeta de destino ya existe".
	 *
	 * ## OPTIONS
	 *
	 * [--purge-orphans]
	 * : Elimina también las carpetas huérfanas/corruptas sin cabecera válida en plugins y temas.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech clean-upgrade
	 *     wp solutiontech clean-upgrade --purge-orphans
	 *
	 * @subcommand clean-upgrade
	 */
	public function clean_upgrade( $args, $assoc_args ) {
		unset( $args );
		$plugin  = Solutiontech_Seguridad_Acceso::instance();
		$removed = $plugin->clean_upgrade_directory();
		WP_CLI::log( sprintf( 'Elementos temporales eliminados de /wp-content/upgrade/: %d', $removed ) );

		$scan    = $plugin->scan_orphan_upgrader_folders();
		$orphans = array_merge( $scan['plugins'], $scan['themes'] );
		if ( empty( $orphans ) ) {
			WP_CLI::success( 'No hay carpetas huérfanas conflictivas en plugins o temas.' );
			return;
		}
		WP_CLI\Utils\format_items( 'table', $orphans, array( 'type', 'name', 'rel_path' ) );
		if ( ! empty( $assoc_args['purge-orphans'] ) ) {
			$purged = 0;
			foreach ( $orphans as $orph ) {
				$res = $plugin->delete_orphan_upgrader_folder( $orph['type'], $orph['name'] );
				if ( true === $res ) {
					$purged++;
				}
			}
			WP_CLI::success( sprintf( 'Se eliminaron %d carpeta(s) huérfana(s).', $purged ) );
		} else {
			WP_CLI::warning( 'Ejecuta con --purge-orphans para eliminar las carpetas huérfanas listadas.' );
		}
	}

	/**
	 * Lista todos los plugins instalados con auditoría de origen (quién los instaló, método y fecha).
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Formato de salida: table (por defecto), json o csv.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech plugins
	 *     wp solutiontech plugins --format=json
	 */
	public function plugins( $args, $assoc_args ) {
		unset( $args );
		$format = isset( $assoc_args['format'] ) && in_array( $assoc_args['format'], array( 'table', 'json', 'csv' ), true ) ? $assoc_args['format'] : 'table';
		$inv    = Solutiontech_Seguridad_Acceso::instance()->get_installed_plugins_inventory();
		$rows   = array();
		foreach ( $inv as $p ) {
			$rows[] = array(
				'plugin'       => $p['file'],
				'version'      => $p['version'],
				'status'       => ! empty( $p['active'] ) ? 'active' : 'inactive',
				'installed_by' => $p['installer_label'],
				'source'       => $p['source_label'],
				'date'         => ! empty( $p['event_time'] ) ? wp_date( 'Y-m-d H:i', (int) $p['event_time'] ) : '—',
			);
		}
		WP_CLI\Utils\format_items( $format, $rows, array( 'plugin', 'version', 'status', 'installed_by', 'source', 'date' ) );
	}

	/**
	 * Audita y despliega Escudos .htaccess Pre-PHP (/upgrade/ y /uploads/) y audita tareas WP-Cron.
	 *
	 * ## OPTIONS
	 *
	 * [--deploy-upgrade]
	 * : Despliega el escudo .htaccess en /wp-content/upgrade/ (CVE-2026-119977).
	 *
	 * [--deploy-uploads]
	 * : Despliega el escudo .htaccess anti-PHP en /wp-content/uploads/.
	 *
	 * [--cron-audit]
	 * : Muestra la auditoría de tareas WP-Cron sospechosas o huérfanas.
	 *
	 * [--seal-plugins]
	 * : Sella con HMAC-SHA256 la lista actual de plugins instalados en /wp-content/plugins/.
	 *
	 * [--audit-plugins]
	 * : Compara los plugins en disco contra la lista blanca HMAC sellada.
	 *
	 * ## EXAMPLES
	 *
	 *     wp solutiontech shields
	 *     wp solutiontech shields --deploy-upgrade --deploy-uploads --seal-plugins
	 *     wp solutiontech shields --cron-audit --audit-plugins
	 *
	 * @subcommand shields
	 */
	public function shields( $args, $assoc_args ) {
		unset( $args );
		$shield = Solutiontech_Seguridad_Acceso_Hardening_Shield::instance();

		if ( ! empty( $assoc_args['deploy-upgrade'] ) ) {
			$res = $shield->deploy_htaccess_shield( 'upgrade' );
			if ( is_wp_error( $res ) ) {
				WP_CLI::error( $res->get_error_message() );
			}
			WP_CLI::success( 'Escudo .htaccess Pre-PHP desplegado en /wp-content/upgrade/.' );
		}
		if ( ! empty( $assoc_args['deploy-uploads'] ) ) {
			$res = $shield->deploy_htaccess_shield( 'uploads' );
			if ( is_wp_error( $res ) ) {
				WP_CLI::error( $res->get_error_message() );
			}
			WP_CLI::success( 'Escudo .htaccess Anti-PHP desplegado en /wp-content/uploads/.' );
		}
		if ( ! empty( $assoc_args['seal-plugins'] ) ) {
			$sealed = $shield->seal_plugin_allowlist();
			WP_CLI::success( sprintf( 'Lista blanca HMAC-SHA256 de plugins sellada (%d plugins autorizados).', count( $sealed['slugs'] ) ) );
		}

		$st = $shield->get_htaccess_shields_status();
		WP_CLI::log(
			sprintf(
				'Escudos .htaccess: /wp-content/upgrade/ = %s | /wp-content/uploads/ = %s',
				! empty( $st['upgrade']['active'] ) ? 'ACTIVO' : 'INACTIVO',
				! empty( $st['uploads']['active'] ) ? 'ACTIVO' : 'INACTIVO'
			)
		);

		if ( ! empty( $assoc_args['audit-plugins'] ) ) {
			$pa = $shield->audit_plugins_against_allowlist();
			WP_CLI::log( sprintf( 'Candado HMAC Plugins: %s | Autorizados: %d | En disco: %d | Intrusos: %d', $pa['status'], $pa['allowed_count'], $pa['disk_count'], count( $pa['unauthorized'] ) ) );
			if ( ! empty( $pa['unauthorized'] ) ) {
				WP_CLI\Utils\format_items( 'table', $pa['unauthorized'], array( 'slug', 'owner_uid', 'main_file' ) );
				WP_CLI::warning( 'Se detectaron plugins intrusos no autorizados en disco.' );
			} else {
				WP_CLI::success( 'Sin plugins no autorizados en /wp-content/plugins/.' );
			}
		}

		if ( ! empty( $assoc_args['cron-audit'] ) ) {
			$cron = $shield->audit_wp_cron();
			WP_CLI::log( sprintf( 'WP-Cron: %d tareas totales | %d sospechosas | %d huérfanas', $cron['total'], $cron['suspicious_count'], $cron['orphan_count'] ) );
			if ( ! empty( $cron['events'] ) ) {
				$rows = array();
				foreach ( array_slice( $cron['events'], 0, 50 ) as $ev ) {
					$rows[] = array(
						'hook'     => $ev['hook'],
						'status'   => $ev['status'],
						'schedule' => $ev['schedule'],
						'reason'   => $ev['reason'],
					);
				}
				WP_CLI\Utils\format_items( 'table', $rows, array( 'hook', 'status', 'schedule', 'reason' ) );
			}
		}
	}
}

WP_CLI::add_command( 'solutiontech', 'Solutiontech_Seguridad_Acceso_CLI' );
