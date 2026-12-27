<?php
/**
 * Módulo Avanzado de Informes Ejecutivos de Ciberseguridad (HTML/PDF, JSON y Correo).
 *
 * Genera reportes corporativos interactivos, con gráficos SVG vectoriales, comparativas
 * temporales, tabla de CVEs activas, estado FIM, matriz de cumplimiento OWASP/ISO 27001
 * y recomendaciones priorizadas dinámicamente según los hallazgos reales del sitio.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Reports {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Calcula el rango temporal (start/end/prev_start/prev_end/label) según el parámetro period.
	 *
	 * @param string $period
	 * @param string $date_from
	 * @param string $date_to
	 * @return array
	 */
	public function resolve_period( $period = '30d', $date_from = '', $date_to = '' ) {
		$now = time();
		$day = DAY_IN_SECONDS;

		if ( 'custom' === $period && '' !== $date_from ) {
			$start = strtotime( $date_from . ' 00:00:00' );
			$end   = '' !== $date_to ? strtotime( $date_to . ' 23:59:59' ) : $now;
			if ( $start && $end && $end >= $start ) {
				$span = max( $day, $end - $start );
				return array(
					'key'        => 'custom',
					'label'      => wp_date( 'Y-m-d', $start ) . ' → ' . wp_date( 'Y-m-d', $end ),
					'start'      => $start,
					'end'        => $end,
					'prev_start' => $start - $span,
					'prev_end'   => $start - 1,
					'days'       => max( 1, (int) ceil( $span / $day ) ),
				);
			}
		}

		$map = array(
			'24h' => array( 'secs' => $day, 'days' => 1, 'label' => __( 'Últimas 24 horas', 'solutiontech-seguridad-de-acceso' ) ),
			'7d'  => array( 'secs' => 7 * $day, 'days' => 7, 'label' => __( 'Últimos 7 días', 'solutiontech-seguridad-de-acceso' ) ),
			'30d' => array( 'secs' => 30 * $day, 'days' => 30, 'label' => __( 'Últimos 30 días', 'solutiontech-seguridad-de-acceso' ) ),
			'90d' => array( 'secs' => 90 * $day, 'days' => 90, 'label' => __( 'Últimos 90 días', 'solutiontech-seguridad-de-acceso' ) ),
			'all' => array( 'secs' => 0, 'days' => 30, 'label' => __( 'Todo el historial disponible', 'solutiontech-seguridad-de-acceso' ) ),
		);

		$chosen = isset( $map[ $period ] ) ? $map[ $period ] : $map['30d'];
		$key    = isset( $map[ $period ] ) ? $period : '30d';
		$start  = $chosen['secs'] > 0 ? ( $now - $chosen['secs'] ) : 0;

		return array(
			'key'        => $key,
			'label'      => $chosen['label'],
			'start'      => $start,
			'end'        => $now,
			'prev_start' => $chosen['secs'] > 0 ? ( $start - $chosen['secs'] ) : 0,
			'prev_end'   => $chosen['secs'] > 0 ? ( $start - 1 ) : 0,
			'days'       => $chosen['days'],
		);
	}

	/**
	 * Filtra un arreglo de logs por ventana de tiempo [start, end].
	 *
	 * @param array $logs
	 * @param int   $start
	 * @param int   $end
	 * @return array
	 */
	public function filter_logs_by_window( $logs, $start, $end ) {
		if ( ! is_array( $logs ) ) {
			return array();
		}
		if ( $start <= 0 ) {
			return $logs;
		}
		$out = array();
		foreach ( $logs as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$ts = isset( $row['time'] ) ? absint( $row['time'] ) : ( isset( $row['timestamp'] ) ? absint( $row['timestamp'] ) : 0 );
			if ( $ts >= $start && ( $end <= 0 || $ts <= $end ) ) {
				$out[] = $row;
			}
		}
		return $out;
	}

	/**
	 * Agrupa los eventos de amenaza por día para el gráfico SVG de línea temporal.
	 *
	 * @param array $threat_events
	 * @param array $period_info
	 * @return array
	 */
	public function build_timeline_series( $threat_events, $period_info ) {
		$days    = min( 30, max( 7, (int) $period_info['days'] ) );
		$end_ts  = $period_info['end'] > 0 ? $period_info['end'] : time();
		$buckets = array();

		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$day_key             = gmdate( 'Y-m-d', $end_ts - ( $i * DAY_IN_SECONDS ) );
			$buckets[ $day_key ] = 0;
		}

		foreach ( (array) $threat_events as $ev ) {
			$ts = isset( $ev['time'] ) ? absint( $ev['time'] ) : 0;
			if ( $ts <= 0 ) {
				continue;
			}
			$k = gmdate( 'Y-m-d', $ts );
			if ( isset( $buckets[ $k ] ) ) {
				$buckets[ $k ]++;
			}
		}

		return $buckets;
	}

	/**
	 * Genera recomendaciones técnicas dinámicas priorizadas según los hallazgos reales.
	 *
	 * @param array $ctx
	 * @return array
	 */
	public function build_recommendations( $ctx ) {
		$recs       = array();
		$settings   = $ctx['settings'];
		$php_status = $ctx['php_status'];
		$cve_data   = $ctx['cve_data'];
		$fim_scan   = $ctx['fim_scan'];
		$sys_checks   = $ctx['sys_checks'];
		$inactive     = $ctx['inactive_admins'];
		$mu_status    = $ctx['mu_status'];
		$malware_scan     = isset( $ctx['malware_scan'] ) && is_array( $ctx['malware_scan'] ) ? $ctx['malware_scan'] : array();
		$mu_audit         = isset( $ctx['mu_audit'] ) && is_array( $ctx['mu_audit'] ) ? $ctx['mu_audit'] : array();
		$htaccess_shields = isset( $ctx['htaccess_shields'] ) && is_array( $ctx['htaccess_shields'] ) ? $ctx['htaccess_shields'] : array();
		$cron_audit       = isset( $ctx['cron_audit'] ) && is_array( $ctx['cron_audit'] ) ? $ctx['cron_audit'] : array();

		if ( ! empty( $cron_audit['suspicious_count'] ) ) {
			$recs[] = array(
				'priority' => 'CRÍTICA',
				'color'    => '#dc2626',
				'title'    => sprintf(
					/* translators: %d: suspicious cron event count */
					__( 'Eliminar %d tarea(s) WP-Cron sospechosas detectadas', 'solutiontech-seguridad-de-acceso' ),
					absint( $cron_audit['suspicious_count'] )
				),
				'detail'   => __( 'El Auditor WP-Cron detectó tareas programadas con callbacks inyectados, nombres ofuscados o intervalos anómalos (< 5 min). Revisa Blindaje Avanzado para cortar posibles reinfecciones.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( ! empty( $htaccess_shields ) && ( empty( $htaccess_shields['upgrade']['active'] ) || empty( $htaccess_shields['uploads']['active'] ) ) ) {
			$recs[] = array(
				'priority' => 'ALTA',
				'color'    => '#d97706',
				'title'    => __( 'Activar Escudos .htaccess Pre-PHP en /wp-content/upgrade/ y /uploads/', 'solutiontech-seguridad-de-acceso' ),
				'detail'   => __( 'Despliega en 1 clic los escudos .htaccess desde Blindaje Avanzado para bloquear accesos HTTP a /upgrade/ (CVE-2026-119977) y ejecución PHP en /uploads/ antes de que PHP arranque.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( ! empty( $malware_scan['critical_count'] ) || ! empty( $malware_scan['high_count'] ) || ( isset( $mu_audit['status'] ) && 'danger' === $mu_audit['status'] ) ) {
			$mal_total = isset( $malware_scan['total_findings'] ) ? (int) $malware_scan['total_findings'] : count( isset( $mu_audit['threats'] ) ? $mu_audit['threats'] : array() );
			$recs[]    = array(
				'priority' => 'CRÍTICA',
				'color'    => '#dc2626',
				'title'    => sprintf(
					/* translators: %d: malware finding count */
					__( 'Aislar %d amenaza(s) detectadas por el Escáner de Malware y MU-Plugins', 'solutiontech-seguridad-de-acceso' ),
					max( 1, $mal_total )
				),
				'detail'   => __( 'El analizador profundo detectó scripts sospechosos, código ofuscado o puertas traseras en /wp-content/mu-plugins/, /uploads/, /upgrade/ o base de datos. Revisa la pestaña Escáner Malware y aísla los archivos en Cuarentena.', 'solutiontech-seguridad-de-acceso' ),
			);
		} elseif ( ! empty( $mu_audit['unauthorized_files'] ) ) {
			$recs[] = array(
				'priority' => 'ALTA',
				'color'    => '#d97706',
				'title'    => sprintf(
					/* translators: %d: unauthorized MU-plugin file count */
					__( 'Revisar %d archivo(s) no autorizados o modificados en /wp-content/mu-plugins/', 'solutiontech-seguridad-de-acceso' ),
					count( $mu_audit['unauthorized_files'] )
				),
				'detail'   => __( 'El Centinela HMAC de MU-Plugins detectó cambios respecto a la línea base sellada. Inspecciona cada archivo y autorízalo o envíalo a Cuarentena.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( ! empty( $php_status['is_vulnerable'] ) ) {
			$recs[] = array(
				'priority' => 'CRÍTICA',
				'color'    => '#dc2626',
				'title'    => sprintf(
					/* translators: 1: current PHP, 2: target patched PHP */
					__( 'Actualizar PHP del servidor de %1$s a %2$s', 'solutiontech-seguridad-de-acceso' ),
					$php_status['clean_version'],
					$php_status['patched_version']
				),
				'detail'   => __( 'El Micro-WAF mitiga vectores HTTP/multipart y php://input, pero actualizar el binario PHP cierra por completo las vulnerabilidades del motor (phpAfterShell, PHP-FPM Request Smuggling y UAF).', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( ! empty( $cve_data['total_vulnerabilities'] ) && (int) $cve_data['total_vulnerabilities'] > 0 ) {
			$recs[] = array(
				'priority' => 'ALTA',
				'color'    => '#d97706',
				'title'    => sprintf(
					/* translators: %d: CVE count */
					__( 'Aplicar parches a %d vulnerabilidad(es) CVE detectadas', 'solutiontech-seguridad-de-acceso' ),
					(int) $cve_data['total_vulnerabilities']
				),
				'detail'   => __( 'Revisa la tabla de vulnerabilidades en este informe y actualiza los plugins, temas o motor PHP afectados a las versiones corregidas.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( empty( $settings['two_factor_enabled'] ) && empty( $settings['webauthn_enabled'] ) ) {
			$recs[] = array(
				'priority' => 'ALTA',
				'color'    => '#d97706',
				'title'    => __( 'Activar 2FA o Passkeys FIDO2 para Administradores', 'solutiontech-seguridad-de-acceso' ),
				'detail'   => __( 'Exigir un segundo factor (TOTP/Email) o Passkey bloquea el 99.9% de accesos con contraseñas robadas o filtradas.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( empty( $mu_status['installed'] ) ) {
			$recs[] = array(
				'priority' => 'MEDIA',
				'color'    => '#0284c7',
				'title'    => __( 'Habilitar Escudo Temprano MU-Plugin', 'solutiontech-seguridad-de-acceso' ),
				'detail'   => __( 'Despliega el puente ligero en /wp-content/mu-plugins/ para bloquear IPs hostiles e inyecciones antes de cargar plugins de terceros.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( isset( $settings['csp_mode'] ) && 'disabled' === $settings['csp_mode'] ) {
			$recs[] = array(
				'priority' => 'MEDIA',
				'color'    => '#0284c7',
				'title'    => __( 'Configurar Content-Security-Policy (CSP) en modo Report-Only', 'solutiontech-seguridad-de-acceso' ),
				'detail'   => __( 'Activa la política CSP en modo observación para detectar scripts no autorizados sin afectar la visualización de la web antes de pasar a modo Enforce.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		$idle_count = 0;
		foreach ( $inactive as $adm ) {
			if ( ! empty( $adm['is_inactive'] ) ) {
				$idle_count++;
			}
		}
		if ( $idle_count > 0 ) {
			$recs[] = array(
				'priority' => 'MEDIA',
				'color'    => '#d97706',
				'title'    => sprintf(
					/* translators: %d: inactive admin count */
					__( 'Revisar %d cuenta(s) de Administrador sin actividad reciente', 'solutiontech-seguridad-de-acceso' ),
					$idle_count
				),
				'detail'   => __( 'Aplica el principio de mínimo privilegio degradando o poniendo en cuarentena cuentas administrativas inactivas.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		if ( ! empty( $fim_scan['status'] ) && 'warning' === $fim_scan['status'] ) {
			$recs[] = array(
				'priority' => 'ALTA',
				'color'    => '#dc2626',
				'title'    => __( 'Auditar discrepancias en Monitor de Integridad FIM', 'solutiontech-seguridad-de-acceso' ),
				'detail'   => __( 'Se registraron archivos modificados o añadidos frente a la línea base SHA-256. Verifica si corresponden a actualizaciones legítimas y resincroniza la firma.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		foreach ( $sys_checks as $sc ) {
			if ( 'warn' === $sc['status'] ) {
				$recs[] = array(
					'priority' => 'MEDIA',
					'color'    => '#0284c7',
					'title'    => $sc['label'],
					'detail'   => $sc['note'],
				);
			}
		}

		if ( empty( $recs ) ) {
			$recs[] = array(
				'priority' => 'ÓPTIMO',
				'color'    => '#10b981',
				'title'    => __( 'Postura de Ciberseguridad Consolidada', 'solutiontech-seguridad-de-acceso' ),
				'detail'   => __( 'Todas las capas críticas (WAF, 2FA/Passkeys, FIM, PHP y CVE Scanner) operan en estado óptimo. Mantener revisiones mensuales periódicas.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		return $recs;
	}

	/**
	 * Recopila el contexto completo del informe para HTML/PDF, JSON o Correo.
	 *
	 * @param Solutiontech_Seguridad_Acceso $plugin
	 * @param array                         $params
	 * @return array
	 */
	public function gather_report_context( $plugin, $params = array() ) {
		$settings   = $plugin->get_settings();
		$period_key = isset( $params['period'] ) ? sanitize_key( $params['period'] ) : '30d';
		$date_from  = isset( $params['date_from'] ) ? sanitize_text_field( $params['date_from'] ) : '';
		$date_to    = isset( $params['date_to'] ) ? sanitize_text_field( $params['date_to'] ) : '';
		$scope      = isset( $params['scope'] ) ? sanitize_key( $params['scope'] ) : '';
		$client_id  = isset( $params['client_id'] ) ? sanitize_text_field( $params['client_id'] ) : '';

		$period     = $this->resolve_period( $period_key, $date_from, $date_to );
		$agency_net = class_exists( 'Solutiontech_Seguridad_Acceso_Agency_Network' ) ? Solutiontech_Seguridad_Acceso_Agency_Network::instance() : null;
		$node_data  = $agency_net ? $agency_net->get_node_data() : array();
		$hub_data   = $agency_net ? $agency_net->get_hub_data() : array();

		$report_type = 'site';
		$client_info = array();
		$client_keys = isset( $hub_data['keys'] ) && is_array( $hub_data['keys'] ) ? $hub_data['keys'] : array();
		$hub_threats = isset( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ? $hub_data['recent_threats'] : array();
		$hub_b       = isset( $hub_data['global_blacklist'] ) && is_array( $hub_data['global_blacklist'] ) ? $hub_data['global_blacklist'] : array();

		if ( '' !== $client_id && ! empty( $client_keys ) ) {
			foreach ( $client_keys as $k_entry ) {
				if ( ( isset( $k_entry['id'] ) && $k_entry['id'] === $client_id ) || ( isset( $k_entry['key'] ) && $k_entry['key'] === $client_id ) ) {
					$client_info = $k_entry;
					$report_type = 'client';
					break;
				}
			}
		} elseif ( 'network' === $scope || 'agency' === $scope ) {
			$report_type = 'network';
		}

		$agency = ( ! empty( $settings['client_report_agency_name'] ) && 'Solutiontech Security Agency' !== $settings['client_report_agency_name'] )
			? $settings['client_report_agency_name']
			: 'Solutiontech';
		$logo_url = ! empty( $settings['client_report_logo_url'] ) ? esc_url_raw( $settings['client_report_logo_url'] ) : '';

		if ( 'client' === $report_type && ! empty( $client_info ) ) {
			$c_name    = isset( $client_info['client_name'] ) ? $client_info['client_name'] : __( 'Cliente de Agencia', 'solutiontech-seguridad-de-acceso' );
			$c_dom     = isset( $client_info['domain'] ) ? $client_info['domain'] : '';
			$site_name = $c_name;
			$site_url  = $c_dom ? ( 0 === strpos( $c_dom, 'http' ) ? $c_dom : 'https://' . $c_dom ) : home_url();

			$raw_logs = array();
			foreach ( $hub_threats as $ht ) {
				if ( ( $c_dom && isset( $ht['site_url'] ) && false !== strpos( $ht['site_url'], $c_dom ) ) || ( isset( $ht['client_id'] ) && $ht['client_id'] === $client_id ) ) {
					$raw_logs[] = $ht;
				}
			}
			$sys_status   = $plugin->security_status( $settings );
			$score        = ( isset( $client_info['status'] ) && 'active' === $client_info['status'] ) ? 95 : 60;
			$c_plan       = isset( $client_info['plan_tier'] ) ? $client_info['plan_tier'] : 'basic';
			$c_custom     = isset( $client_info['custom_plan'] ) ? $client_info['custom_plan'] : '';
			$plan_names   = Solutiontech_Seguridad_Acceso_Agency_Network::get_plan_tiers();
			$plan_label   = ( 'custom' === $c_plan && ! empty( $c_custom ) ) ? $c_custom : ( isset( $plan_names[ $c_plan ] ) ? $plan_names[ $c_plan ] : __( 'Plan Básico', 'solutiontech-seguridad-de-acceso' ) );
			/* translators: %s: Plan name */
			$report_badge = sprintf( __( 'CLIENTE DE AGENCIA PROTEGIDO — %s', 'solutiontech-seguridad-de-acceso' ), strtoupper( $plan_label ) );
			/* translators: %s: Client Name */
			$report_title = sprintf( __( 'Informe Ejecutivo de Ciberseguridad — %s', 'solutiontech-seguridad-de-acceso' ), $c_name );
			$filename_raw = 'informe-seguridad-cliente-' . sanitize_file_name( $c_name );
		} elseif ( 'network' === $report_type ) {
			/* translators: %d: count of client sites */
			$site_name    = sprintf( __( 'Red Global de Clientes (%d Sitios Protegidos)', 'solutiontech-seguridad-de-acceso' ), count( $client_keys ) );
			$site_url     = ! empty( $node_data['hub_url'] ) ? $node_data['hub_url'] : home_url();
			$raw_logs     = $hub_threats;
			$sys_status   = $plugin->security_status( $settings );
			$score        = 98;
			$report_badge = __( 'RED DE CIBERDEFENSA DE AGENCIA', 'solutiontech-seguridad-de-acceso' );
			$report_title = __( 'Informe Ejecutivo Consolidado — Red de Agencia', 'solutiontech-seguridad-de-acceso' );
			$filename_raw = 'informe-seguridad-red-agencia-' . sanitize_file_name( $agency );
		} else {
			$storage      = Solutiontech_Seguridad_Acceso_Storage::instance();
			$raw_logs     = $storage->get_audit_logs( 15000 );
			$sys_status   = $plugin->security_status( $settings );
			$score        = isset( $sys_status['score'] ) ? (int) $sys_status['score'] : 0;
			$site_name    = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			$site_url     = home_url();
			$report_badge = __( 'INFORME DE CIBERSEGURIDAD', 'solutiontech-seguridad-de-acceso' );
			/* translators: %s: Site Name */
			$report_title = sprintf( __( 'Informe Ejecutivo de Ciberseguridad — %s', 'solutiontech-seguridad-de-acceso' ), $site_name );
			$filename_raw = 'informe-seguridad-' . sanitize_file_name( $site_name );
		}

		$window_logs = $this->filter_logs_by_window( $raw_logs, $period['start'], $period['end'] );
		$prev_logs   = $period['prev_start'] > 0 ? $this->filter_logs_by_window( $raw_logs, $period['prev_start'], $period['prev_end'] ) : array();

		$stats      = $plugin->get_threat_statistics( $window_logs );
		$prev_stats = $plugin->get_threat_statistics( $prev_logs );

		$delta_pct = null;
		if ( $prev_stats['total'] > 0 ) {
			$delta_pct = (int) round( ( ( $stats['total'] - $prev_stats['total'] ) / $prev_stats['total'] ) * 100 );
		}

		$cve_data        = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->get_scan_results( false );
		$cve_count       = isset( $cve_data['total_vulnerabilities'] ) ? (int) $cve_data['total_vulnerabilities'] : 0;
		$php_status      = $plugin->get_php2shell_status();
		$fim             = Solutiontech_Seguridad_Acceso_FIM::instance();
		$fim_scan        = $fim->get_last_scan();
		$quarantine_list = $fim->get_quarantine_list();
		$mu_status       = Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->get_status();
		$malware_scanner  = class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) ? Solutiontech_Seguridad_Acceso_Malware_Scanner::instance() : null;
		$malware_scan     = $malware_scanner ? $malware_scanner->get_last_scan() : array();
		$mu_audit         = $malware_scanner ? $malware_scanner->audit_mu_plugins() : array();
		$hardening_shield = class_exists( 'Solutiontech_Seguridad_Acceso_Hardening_Shield' ) ? Solutiontech_Seguridad_Acceso_Hardening_Shield::instance() : null;
		$htaccess_shields = $hardening_shield ? $hardening_shield->get_htaccess_shields_status() : array();
		$cron_audit       = $hardening_shield ? $hardening_shield->audit_wp_cron() : array();
		$core_info        = get_option( Solutiontech_Seguridad_Acceso::OPTION_CORE_INTEGRITY, array() );
		$logs_404        = Solutiontech_Seguridad_Acceso_Storage::instance()->get_404_logs( 100 );

		$auditor         = Solutiontech_Seguridad_Acceso_Compliance_Auditor::instance();
		$sys_checks      = $auditor->audit_system_posture();
		$inactive_admins = $auditor->audit_inactive_admins( isset( $settings['inactive_admin_days'] ) ? (int) $settings['inactive_admin_days'] : 90 );
		$compliance      = $auditor->get_compliance_matrix( $settings, $php_status, $fim_scan, $cve_count, $malware_scan );

		$timeline        = $this->build_timeline_series( $stats['threat_events'], $period );

		$ctx = array(
			'generated_at'    => time(),
			'date_local'      => wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), time() ),
			'report_type'     => $report_type,
			'scope'           => $scope,
			'client_id'       => $client_id,
			'client_info'     => $client_info,
			'client_keys'     => $client_keys,
			'hub_blacklist'   => $hub_b,
			'agency'          => $agency,
			'logo_url'        => $logo_url,
			'site_name'       => $site_name,
			'site_url'        => $site_url,
			'report_badge'    => $report_badge,
			'report_title'    => $report_title,
			'filename_raw'    => $filename_raw,
			'period'          => $period,
			'settings'        => $settings,
			'sys_status'      => $sys_status,
			'score'           => $score,
			'stats'           => $stats,
			'prev_stats'      => $prev_stats,
			'delta_pct'       => $delta_pct,
			'timeline'        => $timeline,
			'cve_data'        => $cve_data,
			'cve_count'       => $cve_count,
			'php_status'      => $php_status,
			'fim_scan'        => $fim_scan,
			'quarantine_list' => $quarantine_list,
			'mu_status'       => $mu_status,
			'malware_scan'     => $malware_scan,
			'mu_audit'         => $mu_audit,
			'htaccess_shields' => $htaccess_shields,
			'cron_audit'       => $cron_audit,
			'core_info'        => is_array( $core_info ) ? $core_info : array(),
			'logs_404'        => array_slice( array_values( $logs_404 ), 0, 10 ),
			'sys_checks'      => $sys_checks,
			'inactive_admins' => $inactive_admins,
			'compliance'      => $compliance,
		);
		$ctx['recommendations'] = $this->build_recommendations( $ctx );

		return $ctx;
	}

	/**
	 * Renderiza el SVG de gráfico de barras de línea temporal (sin dependencias JS).
	 *
	 * @param array $timeline Mapa 'Y-m-d' => int.
	 * @return string
	 */
	public function render_timeline_svg( $timeline ) {
		if ( empty( $timeline ) ) {
			return '';
		}
		$max_val = max( 1, max( $timeline ) );
		$count   = count( $timeline );
		$w       = 840;
		$h       = 170;
		$pad_l   = 32;
		$pad_r   = 12;
		$pad_t   = 16;
		$pad_b   = 28;
		$plot_w  = $w - $pad_l - $pad_r;
		$plot_h  = $h - $pad_t - $pad_b;
		$step    = $plot_w / max( 1, $count );
		$bar_w   = max( 4, min( 26, $step * 0.68 ) );

		$svg  = '<svg viewBox="0 0 ' . $w . ' ' . $h . '" style="width:100%;height:auto;display:block;" role="img" aria-label="Incident Timeline">';
		// Líneas de guía horizontales.
		for ( $g = 0; $g <= 3; $g++ ) {
			$gy   = $pad_t + ( $plot_h * $g / 3 );
			$gval = (int) round( $max_val * ( 3 - $g ) / 3 );
			$svg .= '<line x1="' . $pad_l . '" y1="' . round( $gy, 1 ) . '" x2="' . ( $w - $pad_r ) . '" y2="' . round( $gy, 1 ) . '" stroke="#e2e8f0" stroke-dasharray="3,3" />';
			$svg .= '<text x="' . ( $pad_l - 6 ) . '" y="' . round( $gy + 4, 1 ) . '" font-size="10" fill="#64748b" text-anchor="end">' . $gval . '</text>';
		}

		$idx = 0;
		foreach ( $timeline as $day => $val ) {
			$bar_h = ( $val / $max_val ) * $plot_h;
			$x     = $pad_l + ( $idx * $step ) + ( ( $step - $bar_w ) / 2 );
			$y     = $pad_t + $plot_h - $bar_h;
			$fill  = $val > 0 ? '#0284c7' : '#cbd5e1';
			if ( $val > 0 && $val >= $max_val * 0.75 ) {
				$fill = '#ef4444';
			}
			$svg .= '<rect x="' . round( $x, 1 ) . '" y="' . round( $y, 1 ) . '" width="' . round( $bar_w, 1 ) . '" height="' . round( max( 2, $bar_h ), 1 ) . '" rx="3" fill="' . $fill . '"><title>' . esc_html( $day . ': ' . $val ) . '</title></rect>';

			if ( 0 === $idx || $idx === $count - 1 || 0 === $idx % max( 1, (int) floor( $count / 6 ) ) ) {
				$lbl  = substr( $day, 5 );
				$svg .= '<text x="' . round( $x + $bar_w / 2, 1 ) . '" y="' . ( $h - 8 ) . '" font-size="10" fill="#64748b" text-anchor="middle">' . esc_html( $lbl ) . '</text>';
			}
			$idx++;
		}
		$svg .= '</svg>';
		return $svg;
	}

	/**
	 * Exporta o renderiza el informe completo en formato JSON, descarga HTML o vista interactiva PDF.
	 *
	 * @param Solutiontech_Seguridad_Acceso $plugin
	 * @param array                         $params
	 */
	public function output_report( $plugin, $params = array() ) {
		$format = isset( $params['format'] ) ? sanitize_key( $params['format'] ) : 'view';
		$ctx    = $this->gather_report_context( $plugin, $params );

		if ( 'json' === $format ) {
			$json_payload = array(
				'schema_version'  => '3.2.0',
				'generated_at'    => gmdate( 'c', $ctx['generated_at'] ),
				'agency'          => $ctx['agency'],
				'site_name'       => $ctx['site_name'],
				'site_url'        => $ctx['site_url'],
				'period'          => $ctx['period'],
				'security_score'  => $ctx['score'],
				'controls_active' => isset( $ctx['sys_status']['enabled'] ) ? $ctx['sys_status']['enabled'] : 0,
				'controls_total'  => isset( $ctx['sys_status']['total'] ) ? $ctx['sys_status']['total'] : 0,
				'threat_stats'    => array(
					'total'        => $ctx['stats']['total'],
					'total_24h'    => $ctx['stats']['total_24h'],
					'total_7d'     => $ctx['stats']['total_7d'],
					'delta_pct'    => $ctx['delta_pct'],
					'waf_total'    => $ctx['stats']['waf_total'],
					'waf_sqli'     => $ctx['stats']['waf_sqli'],
					'waf_xss'      => $ctx['stats']['waf_xss'],
					'waf_lfi'      => $ctx['stats']['waf_lfi'],
					'waf_php2shell'=> $ctx['stats']['waf_php2shell'],
					'waf_scanners' => $ctx['stats']['waf_scanners'],
					'brute_force'  => $ctx['stats']['brute_force'],
					'antibot'      => $ctx['stats']['antibot'],
					'geoip'        => $ctx['stats']['geoip'],
					'blacklist'    => $ctx['stats']['blacklist'],
				),
				'timeline'        => $ctx['timeline'],
				'top_countries'   => $ctx['stats']['top_countries'],
				'php_runtime'     => $ctx['php_status'],
				'cve_summary'     => array(
					'total'  => $ctx['cve_count'],
					'items'  => isset( $ctx['cve_data']['vulnerable_items'] ) ? $ctx['cve_data']['vulnerable_items'] : array(),
				),
				'fim_integrity'   => $ctx['fim_scan'],
				'malware_scan'    => $ctx['malware_scan'],
				'mu_plugins_audit'=> array(
					'status'             => isset( $ctx['mu_audit']['status'] ) ? $ctx['mu_audit']['status'] : 'clean',
					'total_files'        => isset( $ctx['mu_audit']['total_files'] ) ? (int) $ctx['mu_audit']['total_files'] : 0,
					'threats_count'      => isset( $ctx['mu_audit']['threats'] ) ? count( $ctx['mu_audit']['threats'] ) : 0,
					'unauthorized_count' => isset( $ctx['mu_audit']['unauthorized_files'] ) ? count( $ctx['mu_audit']['unauthorized_files'] ) : 0,
				),
				'htaccess_shields'=> array(
					'upgrade_active' => ! empty( $ctx['htaccess_shields']['upgrade']['active'] ),
					'uploads_active' => ! empty( $ctx['htaccess_shields']['uploads']['active'] ),
				),
				'cron_audit'      => array(
					'total'            => isset( $ctx['cron_audit']['total'] ) ? (int) $ctx['cron_audit']['total'] : 0,
					'suspicious_count' => isset( $ctx['cron_audit']['suspicious_count'] ) ? (int) $ctx['cron_audit']['suspicious_count'] : 0,
					'orphan_count'     => isset( $ctx['cron_audit']['orphan_count'] ) ? (int) $ctx['cron_audit']['orphan_count'] : 0,
				),
				'quarantine_count'=> count( $ctx['quarantine_list'] ),
				'system_checks'   => $ctx['sys_checks'],
				'compliance'      => $ctx['compliance'],
				'recommendations' => $ctx['recommendations'],
			);
			nocache_headers();
			header( 'Content-Type: application/json; charset=UTF-8' );
			header( 'Content-Disposition: attachment; filename="' . esc_attr( $ctx['filename_raw'] . '-' . gmdate( 'Y-m-d' ) . '.json' ) . '"' );
			header( 'X-Content-Type-Options: nosniff' );
			echo wp_json_encode( $json_payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE );
			exit;
		}

		$filename = $ctx['filename_raw'] . '-' . gmdate( 'Y-m-d' ) . '.html';
		nocache_headers();
		header( 'Content-Type: text/html; charset=UTF-8' );
		if ( 'download' === $format ) {
			header( 'Content-Disposition: attachment; filename="' . esc_attr( $filename ) . '"' );
		}
		header( 'X-Content-Type-Options: nosniff' );

		$this->render_html_document( $ctx, $plugin );
		exit;
	}

	/**
	 * Renderiza el documento HTML autónomo (imprimible en PDF y descargable offline).
	 *
	 * @param array                         $ctx
	 * @param Solutiontech_Seguridad_Acceso $plugin
	 */
	private function render_html_document( $ctx, $plugin ) {
		$score           = (int) $ctx['score'];
		$score_color     = $score >= 80 ? '#10b981' : ( $score >= 55 ? '#f59e0b' : '#ef4444' );
		$score_level     = $score >= 80 ? __( 'Nivel de Protección Alto', 'solutiontech-seguridad-de-acceso' ) : ( $score >= 55 ? __( 'Nivel de Protección Moderado', 'solutiontech-seguridad-de-acceso' ) : __( 'Atención Requerida', 'solutiontech-seguridad-de-acceso' ) );
		$radius          = 36;
		$circ            = 2 * M_PI * $radius;
		$offset          = $circ - ( ( max( 0, min( 100, $score ) ) / 100 ) * $circ );
		$stats           = $ctx['stats'];
		$period          = $ctx['period'];
		$admin_panel_url = admin_url( 'admin.php?page=' . Solutiontech_Seguridad_Acceso::SETTINGS_PAGE );

		$base_args = array(
			'action' => 'solutiontech_seguridad_acceso_export_client_report',
			'period' => $period['key'],
		);
		if ( 'network' === $ctx['report_type'] ) {
			$base_args['scope'] = 'network';
		} elseif ( 'client' === $ctx['report_type'] && ! empty( $ctx['client_id'] ) ) {
			$base_args['client_id'] = $ctx['client_id'];
		}
		if ( 'custom' === $period['key'] ) {
			$base_args['date_from'] = wp_date( 'Y-m-d', $period['start'] );
			$base_args['date_to']   = wp_date( 'Y-m-d', $period['end'] );
		}

		$download_html_url = wp_nonce_url( add_query_arg( array_merge( $base_args, array( 'format' => 'download' ) ), admin_url( 'admin-post.php' ) ), 'solutiontech_seguridad_acceso_export_client_report' );
		$download_json_url = wp_nonce_url( add_query_arg( array_merge( $base_args, array( 'format' => 'json' ) ), admin_url( 'admin-post.php' ) ), 'solutiontech_seguridad_acceso_export_client_report' );

		$vectors = array(
			array( 'label' => __( 'Escudo PHP2Shell / phpAfterShell / Smuggling', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) $stats['waf_php2shell'], 'sev' => __( 'Crítica', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'danger' ),
			array( 'label' => __( 'Inyección SQL (SQLi)', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) $stats['waf_sqli'], 'sev' => __( 'Crítica', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'danger' ),
			array( 'label' => __( 'Inclusión de Archivos y RCE (LFI)', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) $stats['waf_lfi'], 'sev' => __( 'Crítica', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'danger' ),
			array( 'label' => __( 'Cross-Site Scripting (XSS)', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) $stats['waf_xss'], 'sev' => __( 'Alta', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'warning' ),
			array( 'label' => __( 'Escáneres Maliciosos y Bots', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) ( $stats['waf_scanners'] + $stats['antibot'] ), 'sev' => __( 'Alta', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'warning' ),
			array( 'label' => __( 'Fuerza Bruta al Acceso', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) $stats['brute_force'], 'sev' => __( 'Media', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'info' ),
			array( 'label' => __( 'GeoIP y Lista Negra IP', 'solutiontech-seguridad-de-acceso' ), 'count' => (int) ( $stats['geoip'] + $stats['blacklist'] ), 'sev' => __( 'Perimetral', 'solutiontech-seguridad-de-acceso' ), 'cls' => 'info' ),
		);
		$max_vec = 1;
		foreach ( $vectors as $vc ) {
			if ( $vc['count'] > $max_vec ) {
				$max_vec = $vc['count'];
			}
		}

		$recent_incidents = array_slice( $stats['threat_events'], 0, 25 );
		$cve_items        = isset( $ctx['cve_data']['vulnerable_items'] ) && is_array( $ctx['cve_data']['vulnerable_items'] ) ? $ctx['cve_data']['vulnerable_items'] : array();
		$php              = $ctx['php_status'];
		$fim              = $ctx['fim_scan'];
		?>
<!DOCTYPE html>
<html lang="<?php echo esc_attr( get_locale() ); ?>">
<head>
	<meta charset="UTF-8">
	<meta name="viewport" content="width=device-width, initial-scale=1.0">
	<title><?php echo esc_html( $ctx['report_title'] ); ?></title>
	<style>
		:root { --st-primary: #0284c7; --st-navy: #223c6a; --st-dark: #0f172a; --st-slate: #334155; --st-muted: #64748b; --st-border: #e2e8f0; --st-bg: #f1f5f9; }
		* { box-sizing: border-box; margin: 0; padding: 0; }
		body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: var(--st-bg); color: var(--st-dark); line-height: 1.5; }
		.st-topbar { background: #fff; border-bottom: 1px solid var(--st-border); padding: 10px 22px; position: sticky; top: 0; z-index: 100; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; box-shadow: 0 2px 6px rgba(15,23,42,.06); }
		.st-topbar-group { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
		.st-btn { display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px; font-size: 12.5px; font-weight: 700; border-radius: 6px; text-decoration: none; cursor: pointer; border: 1px solid var(--st-border); background: #fff; color: var(--st-slate); }
		.st-btn:hover { background: #f8fafc; }
		.st-btn-primary { background: var(--st-navy); color: #fff; border-color: var(--st-navy); }
		.st-btn-primary:hover { background: #182f57; }
		.st-btn-accent { background: var(--st-primary); color: #fff; border-color: var(--st-primary); }
		.st-select { padding: 6px 10px; border-radius: 6px; border: 1px solid #cbd5e1; font-size: 12.5px; font-weight: 600; color: var(--st-dark); background: #fff; }
		.st-container { max-width: 1020px; margin: 28px auto; background: #fff; border: 1px solid var(--st-border); border-radius: 12px; overflow: hidden; box-shadow: 0 8px 24px rgba(15,23,42,.06); }
		.st-header { background: linear-gradient(135deg, #0f172a 0%, #223c6a 100%); color: #fff; padding: 34px 38px; display: flex; justify-content: space-between; align-items: center; gap: 20px; flex-wrap: wrap; }
		.st-agency-pill { display: inline-block; font-size: 11px; font-weight: 800; letter-spacing: .07em; text-transform: uppercase; background: rgba(56,189,248,.18); color: #7dd3fc; border: 1px solid rgba(56,189,248,.35); padding: 4px 10px; border-radius: 999px; margin-bottom: 10px; }
		.st-header h1 { font-size: 24px; font-weight: 800; line-height: 1.25; margin-bottom: 6px; color: #fff; }
		.st-header-sub { font-size: 13px; color: #cbd5e1; }
		.st-header-sub a { color: #7dd3fc; text-decoration: none; }
		.st-score-box { display: flex; align-items: center; gap: 14px; background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.16); padding: 12px 18px; border-radius: 12px; }
		.st-body { padding: 32px 38px; }
		.st-kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 26px; }
		.st-kpi { background: #f8fafc; border: 1px solid var(--st-border); border-radius: 10px; padding: 16px; }
		.st-kpi-lbl { font-size: 11px; text-transform: uppercase; letter-spacing: .05em; font-weight: 700; color: var(--st-muted); }
		.st-kpi-val { font-size: 26px; font-weight: 800; color: var(--st-dark); margin: 4px 0 2px; line-height: 1.1; }
		.st-kpi-sub { font-size: 12px; color: var(--st-slate); }
		.st-sec { margin-bottom: 28px; break-inside: avoid; }
		.st-sec-title { font-size: 15.5px; font-weight: 800; color: var(--st-dark); border-bottom: 2px solid #f1f5f9; padding-bottom: 8px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
		.st-card { border: 1px solid var(--st-border); border-radius: 10px; padding: 18px; background: #fff; }
		.st-grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
		.st-grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
		table.st-tbl { width: 100%; border-collapse: collapse; font-size: 12.5px; }
		table.st-tbl th { text-align: left; padding: 9px 10px; background: #f8fafc; color: var(--st-muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; border-bottom: 1px solid var(--st-border); }
		table.st-tbl td { padding: 9px 10px; border-bottom: 1px solid #f1f5f9; color: var(--st-slate); vertical-align: top; }
		.st-badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
		.st-b-ok { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
		.st-b-warn { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
		.st-b-danger { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
		.st-b-info { background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; }
		.st-bar-track { height: 8px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }
		.st-bar-fill { height: 100%; background: var(--st-primary); border-radius: 999px; }
		.st-rec-item { display: flex; gap: 12px; align-items: flex-start; padding: 12px 14px; border: 1px solid var(--st-border); border-radius: 8px; margin-bottom: 10px; background: #f8fafc; }
		.st-footer { background: #f8fafc; border-top: 1px solid var(--st-border); padding: 18px 38px; display: flex; justify-content: space-between; font-size: 12px; color: var(--st-muted); }
		@media (max-width: 768px) { .st-kpi-grid, .st-grid-2, .st-grid-3 { grid-template-columns: 1fr; } .st-body, .st-header { padding: 22px; } }
		@media print { body { background: #fff !important; } .st-no-print { display: none !important; } .st-container { border: none; box-shadow: none; margin: 0; max-width: 100%; } .st-header { background: #0f172a !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; } }
	</style>
</head>
<body>
	<aside class="st-topbar st-no-print">
		<div class="st-topbar-group">
			<a href="<?php echo esc_url( $admin_panel_url ); ?>" class="st-btn">← <?php esc_html_e( 'Volver al Panel', 'solutiontech-seguridad-de-acceso' ); ?></a>
			<form method="get" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="st-topbar-group" style="margin:0;">
				<input type="hidden" name="action" value="solutiontech_seguridad_acceso_export_client_report">
				<input type="hidden" name="_wpnonce" value="<?php echo esc_attr( wp_create_nonce( 'solutiontech_seguridad_acceso_export_client_report' ) ); ?>">
				<?php if ( 'network' === $ctx['report_type'] ) : ?><input type="hidden" name="scope" value="network"><?php endif; ?>
				<?php if ( 'client' === $ctx['report_type'] && ! empty( $ctx['client_id'] ) ) : ?><input type="hidden" name="client_id" value="<?php echo esc_attr( $ctx['client_id'] ); ?>"><?php endif; ?>
				<select name="period" class="st-select" onchange="this.form.submit()">
					<option value="24h" <?php selected( $period['key'], '24h' ); ?>><?php esc_html_e( 'Últimas 24 horas', 'solutiontech-seguridad-de-acceso' ); ?></option>
					<option value="7d" <?php selected( $period['key'], '7d' ); ?>><?php esc_html_e( 'Últimos 7 días', 'solutiontech-seguridad-de-acceso' ); ?></option>
					<option value="30d" <?php selected( $period['key'], '30d' ); ?>><?php esc_html_e( 'Últimos 30 días', 'solutiontech-seguridad-de-acceso' ); ?></option>
					<option value="90d" <?php selected( $period['key'], '90d' ); ?>><?php esc_html_e( 'Últimos 90 días', 'solutiontech-seguridad-de-acceso' ); ?></option>
					<option value="all" <?php selected( $period['key'], 'all' ); ?>><?php esc_html_e( 'Todo el historial', 'solutiontech-seguridad-de-acceso' ); ?></option>
				</select>
			</form>
			<label style="font-size:12px;font-weight:600;color:#475569;display:inline-flex;align-items:center;gap:4px;cursor:pointer;">
				<input type="checkbox" id="st-toggle-appendix" checked> <?php esc_html_e( 'Apéndice Técnico Completo', 'solutiontech-seguridad-de-acceso' ); ?>
			</label>
		</div>
		<div class="st-topbar-group">
			<button type="button" onclick="window.print();" class="st-btn st-btn-accent">🖨️ <?php esc_html_e( 'Imprimir / PDF', 'solutiontech-seguridad-de-acceso' ); ?></button>
			<a href="<?php echo esc_url( $download_html_url ); ?>" class="st-btn st-btn-primary">📥 <?php esc_html_e( 'HTML', 'solutiontech-seguridad-de-acceso' ); ?></a>
			<a href="<?php echo esc_url( $download_json_url ); ?>" class="st-btn">{} <?php esc_html_e( 'JSON', 'solutiontech-seguridad-de-acceso' ); ?></a>
		</div>
	</aside>

	<main class="st-container">
		<header class="st-header">
			<div>
				<?php if ( ! empty( $ctx['logo_url'] ) ) : ?>
					<img src="<?php echo esc_url( $ctx['logo_url'] ); ?>" alt="<?php echo esc_attr( $ctx['agency'] ); ?>" style="max-height:42px;width:auto;display:block;margin-bottom:10px;">
				<?php endif; ?>
				<span class="st-agency-pill"><?php echo esc_html( $ctx['agency'] ); ?> · <?php echo esc_html( $ctx['report_badge'] ); ?></span>
				<h1><?php echo esc_html( $ctx['report_title'] ); ?></h1>
				<div class="st-header-sub">
					<strong><?php echo esc_html( $ctx['site_name'] ); ?></strong> ·
					<a href="<?php echo esc_url( $ctx['site_url'] ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( $ctx['site_url'] ); ?></a>
					<br>
					<?php esc_html_e( 'Período analizado:', 'solutiontech-seguridad-de-acceso' ); ?> <strong><?php echo esc_html( $period['label'] ); ?></strong> ·
					<?php esc_html_e( 'Emitido:', 'solutiontech-seguridad-de-acceso' ); ?> <?php echo esc_html( $ctx['date_local'] ); ?> ·
					v<?php echo esc_html( Solutiontech_Seguridad_Acceso::VERSION ); ?>
				</div>
			</div>
			<div class="st-score-box">
				<div style="position:relative;width:82px;height:82px;">
					<svg width="82" height="82" viewBox="0 0 82 82" style="transform:rotate(-90deg);display:block;">
						<circle cx="41" cy="41" r="<?php echo esc_attr( (string) $radius ); ?>" fill="none" stroke="rgba(255,255,255,0.16)" stroke-width="7" />
						<circle cx="41" cy="41" r="<?php echo esc_attr( (string) $radius ); ?>" fill="none" stroke="<?php echo esc_attr( $score_color ); ?>" stroke-width="7" stroke-dasharray="<?php echo esc_attr( sprintf( '%.2f', $circ ) ); ?>" stroke-dashoffset="<?php echo esc_attr( sprintf( '%.2f', $offset ) ); ?>" stroke-linecap="round" />
					</svg>
					<div style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:19px;font-weight:800;color:#fff;"><?php echo esc_html( (string) $score ); ?>%</div>
				</div>
				<div>
					<div style="font-size:11px;text-transform:uppercase;color:#94a3b8;font-weight:700;"><?php esc_html_e( 'Índice de Blindaje', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div style="font-size:15px;font-weight:800;color:#fff;"><?php echo esc_html( $score_level ); ?></div>
					<div style="font-size:12px;color:#cbd5e1;"><?php echo esc_html( sprintf( '%d / %d %s', (int) $ctx['sys_status']['enabled'], (int) $ctx['sys_status']['total'], __( 'controles activos', 'solutiontech-seguridad-de-acceso' ) ) ); ?></div>
				</div>
			</div>
		</header>

		<div class="st-body">
			<!-- KPIs -->
			<section class="st-kpi-grid">
				<div class="st-kpi">
					<div class="st-kpi-lbl"><?php esc_html_e( 'Amenazas Neutralizadas', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-kpi-val" style="color:var(--st-navy);"><?php echo esc_html( number_format_i18n( $stats['total'] ) ); ?></div>
					<div class="st-kpi-sub">
						<?php
						if ( null !== $ctx['delta_pct'] ) {
							$sign = $ctx['delta_pct'] > 0 ? '+' : '';
							echo esc_html( sprintf( '%s%d%% %s', $sign, $ctx['delta_pct'], __( 'vs período previo', 'solutiontech-seguridad-de-acceso' ) ) );
						} else {
							echo esc_html( sprintf( '%s %s', number_format_i18n( $stats['total_24h'] ), __( 'en las últimas 24h', 'solutiontech-seguridad-de-acceso' ) ) );
						}
						?>
					</div>
				</div>
				<div class="st-kpi">
					<div class="st-kpi-lbl"><?php esc_html_e( 'Bloqueos Micro-WAF', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-kpi-val" style="color:var(--st-primary);"><?php echo esc_html( number_format_i18n( $stats['waf_total'] ) ); ?></div>
					<div class="st-kpi-sub"><?php esc_html_e( 'SQLi, XSS, LFI y Escudos PHP', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-kpi">
					<div class="st-kpi-lbl"><?php esc_html_e( 'Vulnerabilidades CVE', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-kpi-val" style="color:<?php echo 0 === $ctx['cve_count'] ? '#059669' : '#dc2626'; ?>;"><?php echo esc_html( (string) $ctx['cve_count'] ); ?></div>
					<div class="st-kpi-sub"><?php echo 0 === $ctx['cve_count'] ? esc_html__( 'Core, plugins y PHP al día', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Hallazgos abiertos', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-kpi">
					<div class="st-kpi-lbl"><?php esc_html_e( 'Integridad, Malware & MU', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<?php
					$mal_ok = ( empty( $ctx['malware_scan']['status'] ) || 'clean' === $ctx['malware_scan']['status'] ) && ( empty( $ctx['mu_audit']['status'] ) || 'clean' === $ctx['mu_audit']['status'] );
					$fim_ok = ( empty( $fim['status'] ) || 'clean' === $fim['status'] ) && $mal_ok;
					?>
					<div class="st-kpi-val" style="font-size:20px;padding-top:4px;color:<?php echo $fim_ok ? '#059669' : '#dc2626'; ?>;">
						<?php echo $fim_ok ? esc_html__( 'Verificada', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Revisar', 'solutiontech-seguridad-de-acceso' ); ?>
					</div>
					<div class="st-kpi-sub"><?php echo esc_html( sprintf( '%d MU · %d %s', isset( $ctx['mu_audit']['total_files'] ) ? (int) $ctx['mu_audit']['total_files'] : 0, count( $ctx['quarantine_list'] ), __( 'en cuarentena', 'solutiontech-seguridad-de-acceso' ) ) ); ?></div>
				</div>
			</section>

			<!-- Timeline SVG -->
			<section class="st-sec">
				<h2 class="st-sec-title">
					<span>📈 <?php esc_html_e( 'Evolución Diaria de Amenazas Neutralizadas', 'solutiontech-seguridad-de-acceso' ); ?></span>
					<span class="st-badge st-b-info"><?php echo esc_html( $period['label'] ); ?></span>
				</h2>
				<div class="st-card">
					<?php echo $this->render_timeline_svg( $ctx['timeline'] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
				</div>
			</section>

			<!-- Vectors & Geo -->
			<section class="st-sec">
				<div class="st-grid-2">
					<div class="st-card">
						<h3 style="font-size:14px;font-weight:800;margin-bottom:12px;">🛡️ <?php esc_html_e( 'Distribución por Vector de Ataque', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<table class="st-tbl">
							<tbody>
								<?php foreach ( $vectors as $vc ) :
									$pct = (int) round( ( $vc['count'] / $max_vec ) * 100 );
								?>
								<tr>
									<td style="width:55%;"><strong><?php echo esc_html( $vc['label'] ); ?></strong></td>
									<td style="width:30%;"><div class="st-bar-track"><div class="st-bar-fill" style="width:<?php echo esc_attr( (string) $pct ); ?>%;"></div></div></td>
									<td style="text-align:right;font-weight:800;"><?php echo esc_html( number_format_i18n( $vc['count'] ) ); ?></td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
					<div class="st-card">
						<h3 style="font-size:14px;font-weight:800;margin-bottom:12px;">🌐 <?php esc_html_e( 'Procedencia Geográfica y Nivel de Amenaza', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<?php if ( ! empty( $stats['top_countries'] ) ) : ?>
							<table class="st-tbl">
								<tbody>
									<?php foreach ( array_slice( $stats['top_countries'], 0, 7 ) as $c_item ) : ?>
									<tr>
										<td><?php echo esc_html( $c_item['flag'] . ' ' . $c_item['name'] ); ?> <code><?php echo esc_html( $c_item['code'] ); ?></code></td>
										<td style="text-align:right;font-weight:800;"><?php echo esc_html( number_format_i18n( $c_item['count'] ) ); ?> (<?php echo esc_html( (string) $c_item['percentage'] ); ?>%)</td>
									</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						<?php else : ?>
							<p style="font-size:13px;color:var(--st-muted);"><?php esc_html_e( 'No se registraron ataques geolocalizados fuera de lo normal en el período.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<?php endif; ?>
					</div>
				</div>
			</section>

			<!-- Recommendations -->
			<section class="st-sec">
				<h2 class="st-sec-title">📌 <?php esc_html_e( 'Plan de Acción y Recomendaciones Priorizadas', 'solutiontech-seguridad-de-acceso' ); ?></h2>
				<?php foreach ( $ctx['recommendations'] as $rec ) : ?>
					<div class="st-rec-item" style="border-left:4px solid <?php echo esc_attr( $rec['color'] ); ?>;">
						<span class="st-badge" style="background:<?php echo esc_attr( $rec['color'] ); ?>;color:#fff;flex-shrink:0;"><?php echo esc_html( $rec['priority'] ); ?></span>
						<div>
							<strong style="display:block;font-size:13.5px;color:var(--st-dark);"><?php echo esc_html( $rec['title'] ); ?></strong>
							<span style="font-size:12.5px;color:var(--st-slate);"><?php echo esc_html( $rec['detail'] ); ?></span>
						</div>
					</div>
				<?php endforeach; ?>
			</section>

			<!-- Technical Appendix (Toggleable) -->
			<div id="st-technical-appendix">
				<!-- Server Posture -->
				<section class="st-sec">
					<h2 class="st-sec-title">🖥️ <?php esc_html_e( 'Postura Técnica del Servidor, PHP e Integridad', 'solutiontech-seguridad-de-acceso' ); ?></h2>
					<div class="st-grid-3">
						<div class="st-card">
							<div class="st-kpi-lbl"><?php esc_html_e( 'Motor PHP del Servidor', 'solutiontech-seguridad-de-acceso' ); ?></div>
							<div style="font-size:16px;font-weight:800;margin:6px 0;">PHP <?php echo esc_html( $php['clean_version'] ); ?></div>
							<span class="st-badge <?php echo empty( $php['is_vulnerable'] ) ? 'st-b-ok' : 'st-b-warn'; ?>">
								<?php echo empty( $php['is_vulnerable'] ) ? esc_html__( 'Parcheado', 'solutiontech-seguridad-de-acceso' ) : esc_html( sprintf( '%s %s', __( 'Actualizar a', 'solutiontech-seguridad-de-acceso' ), $php['patched_version'] ) ); ?>
							</span>
						</div>
						<div class="st-card">
							<div class="st-kpi-lbl"><?php esc_html_e( 'Escudo MU-Plugin & CSP', 'solutiontech-seguridad-de-acceso' ); ?></div>
							<div style="font-size:14px;font-weight:800;margin:6px 0;">
								MU: <?php echo ! empty( $ctx['mu_status']['installed'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?> ·
								CSP: <?php echo esc_html( strtoupper( isset( $ctx['settings']['csp_mode'] ) ? $ctx['settings']['csp_mode'] : 'disabled' ) ); ?>
							</div>
							<span class="st-badge st-b-info"><?php esc_html_e( 'Defensa Perimetral', 'solutiontech-seguridad-de-acceso' ); ?></span>
						</div>
						<div class="st-card">
							<div class="st-kpi-lbl"><?php esc_html_e( 'Base de Datos y Permisos', 'solutiontech-seguridad-de-acceso' ); ?></div>
							<div style="font-size:13px;font-weight:700;margin:6px 0;">
								<?php
								$warns = 0;
								foreach ( $ctx['sys_checks'] as $sc ) {
									if ( 'warn' === $sc['status'] ) {
										$warns++;
									}
								}
								echo 0 === $warns ? esc_html__( 'Todos los controles OK', 'solutiontech-seguridad-de-acceso' ) : esc_html( sprintf( '%d %s', $warns, __( 'observaciones de entorno', 'solutiontech-seguridad-de-acceso' ) ) );
								?>
							</div>
							<span class="st-badge <?php echo 0 === $warns ? 'st-b-ok' : 'st-b-warn'; ?>"><?php echo 0 === $warns ? 'OK' : esc_html__( 'Revisar', 'solutiontech-seguridad-de-acceso' ); ?></span>
						</div>
					</div>
				</section>

				<!-- Compliance Matrix -->
				<section class="st-sec">
					<h2 class="st-sec-title">⚖️ <?php esc_html_e( 'Matriz de Cumplimiento OWASP Top 10 / ISO 27001', 'solutiontech-seguridad-de-acceso' ); ?></h2>
					<div class="st-card" style="padding:0;overflow:hidden;">
						<table class="st-tbl">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Dominio OWASP', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Referencia ISO', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Controles Verificados', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $ctx['compliance'] as $comp ) :
									$cls = 'compliant' === $comp['status'] ? 'st-b-ok' : ( 'partial' === $comp['status'] ? 'st-b-warn' : 'st-b-danger' );
									$lbl = 'compliant' === $comp['status'] ? __( 'Cumple', 'solutiontech-seguridad-de-acceso' ) : ( 'partial' === $comp['status'] ? __( 'Parcial', 'solutiontech-seguridad-de-acceso' ) : __( 'Atención', 'solutiontech-seguridad-de-acceso' ) );
								?>
								<tr>
									<td><strong><?php echo esc_html( $comp['standard'] ); ?></strong></td>
									<td><code><?php echo esc_html( $comp['iso_ref'] ); ?></code></td>
									<td><?php echo esc_html( $comp['control'] ); ?></td>
									<td><span class="st-badge <?php echo esc_attr( $cls ); ?>"><?php echo esc_html( $lbl ); ?></span></td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				</section>

				<!-- Active CVE Table -->
				<?php if ( ! empty( $cve_items ) ) : ?>
				<section class="st-sec">
					<h2 class="st-sec-title">🧬 <?php esc_html_e( 'Detalle de Vulnerabilidades CVE Detectadas', 'solutiontech-seguridad-de-acceso' ); ?></h2>
					<div class="st-card" style="padding:0;overflow:hidden;">
						<table class="st-tbl">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Componente', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'CVE', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Severidad', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Parche Recomendado', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( array_slice( $cve_items, 0, 20 ) as $cv ) : ?>
								<tr>
									<td><strong><?php echo esc_html( isset( $cv['name'] ) ? $cv['name'] : '' ); ?></strong> (v<?php echo esc_html( isset( $cv['installed_version'] ) ? $cv['installed_version'] : '' ); ?>)</td>
									<td><code><?php echo esc_html( isset( $cv['cve_id'] ) ? $cv['cve_id'] : '' ); ?></code></td>
									<td><span class="st-badge st-b-danger"><?php echo esc_html( ( isset( $cv['severity'] ) ? $cv['severity'] : '' ) . ' (' . ( isset( $cv['cvss_score'] ) ? $cv['cvss_score'] : '—' ) . ')' ); ?></span></td>
									<td><?php echo esc_html( isset( $cv['fixed_in'] ) ? $cv['fixed_in'] : '—' ); ?></td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				</section>
				<?php endif; ?>

				<!-- Top Hostile IPs & Filterable Recent Incidents -->
				<section class="st-sec">
					<h2 class="st-sec-title">
						<span>🔍 <?php esc_html_e( 'Incidentes Recientes Neutralizados', 'solutiontech-seguridad-de-acceso' ); ?></span>
						<input type="search" id="st-report-filter" placeholder="<?php esc_attr_e( 'Filtrar incidentes...', 'solutiontech-seguridad-de-acceso' ); ?>" class="st-select st-no-print" style="min-width:210px;">
					</h2>
					<div class="st-card" style="padding:0;overflow:hidden;">
						<?php if ( empty( $recent_incidents ) ) : ?>
							<p style="padding:18px;font-size:13px;color:var(--st-muted);"><?php esc_html_e( 'No se registraron incidentes hostiles dentro del período seleccionado.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<?php else : ?>
							<table class="st-tbl" id="st-report-incidents-table">
								<thead>
									<tr>
										<th><?php esc_html_e( 'Fecha / Hora', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'IP Origen', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Categoría', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Detalle Forense', 'solutiontech-seguridad-de-acceso' ); ?></th>
									</tr>
								</thead>
								<tbody>
									<?php foreach ( $recent_incidents as $inc ) :
										$inc_ip = isset( $inc['ip'] ) ? $plugin->mask_ip_public( $inc['ip'] ) : '—';
									?>
									<tr class="st-inc-row">
										<td style="white-space:nowrap;"><?php echo esc_html( wp_date( 'Y-m-d H:i', absint( $inc['time'] ) ) ); ?></td>
										<td><code><?php echo esc_html( $inc_ip ); ?></code></td>
										<td><strong><?php echo esc_html( $inc['category'] ); ?></strong></td>
										<td><?php echo esc_html( $inc['details'] ); ?></td>
									</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						<?php endif; ?>
					</div>
				</section>
			</div>
		</div>

		<footer class="st-footer">
			<div><?php echo esc_html( $ctx['agency'] ); ?> — <?php echo esc_html( $ctx['site_name'] ); ?></div>
			<div><?php esc_html_e( 'Generado por Solutiontech Seguridad de acceso', 'solutiontech-seguridad-de-acceso' ); ?> v<?php echo esc_html( Solutiontech_Seguridad_Acceso::VERSION ); ?></div>
		</footer>
	</main>

	<script>
	(function(){
		var chk = document.getElementById('st-toggle-appendix');
		var app = document.getElementById('st-technical-appendix');
		if (chk && app) {
			chk.addEventListener('change', function(){ app.style.display = chk.checked ? 'block' : 'none'; });
		}
		var inp = document.getElementById('st-report-filter');
		if (inp) {
			inp.addEventListener('input', function(){
				var q = inp.value.toLowerCase();
				document.querySelectorAll('#st-report-incidents-table tbody tr.st-inc-row').forEach(function(tr){
					tr.style.display = (!q || tr.textContent.toLowerCase().indexOf(q) !== -1) ? '' : 'none';
				});
			});
		}
	})();
	</script>
</body>
</html>
		<?php
	}

	/**
	 * Construye la versión HTML enriquecida compatible con clientes de correo (tablas).
	 *
	 * @param array  $ctx
	 * @param string $subject
	 * @return string
	 */
	public function build_email_html( $ctx, $subject ) {
		$score       = (int) $ctx['score'];
		$score_color = $score >= 80 ? '#10b981' : ( $score >= 55 ? '#f59e0b' : '#ef4444' );
		$score_label = $score >= 80 ? __( 'Protección Alta', 'solutiontech-seguridad-de-acceso' ) : ( $score >= 55 ? __( 'Protección Moderada', 'solutiontech-seguridad-de-acceso' ) : __( 'Atención Requerida', 'solutiontech-seguridad-de-acceso' ) );
		$stats       = $ctx['stats'];
		$php         = $ctx['php_status'];
		$admin_url   = admin_url( 'admin.php?page=' . Solutiontech_Seguridad_Acceso::SETTINGS_PAGE );

		$html  = '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>' . esc_html( $subject ) . '</title></head>';
		$html .= '<body style="margin:0;padding:24px;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,Helvetica,Arial,sans-serif;color:#334155;">';
		$html .= '<table role="presentation" style="width:100%;max-width:660px;margin:0 auto;background:#ffffff;border-radius:12px;border:1px solid #e2e8f0;border-collapse:collapse;overflow:hidden;">';

		// Header.
		$html .= '<tr><td style="background:#0f172a;padding:28px 24px;color:#ffffff;">';
		if ( ! empty( $ctx['logo_url'] ) ) {
			$html .= '<img src="' . esc_url( $ctx['logo_url'] ) . '" alt="' . esc_attr( $ctx['agency'] ) . '" style="max-height:36px;margin-bottom:10px;display:block;">';
		}
		$html .= '<div style="font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:#38bdf8;margin-bottom:6px;">' . esc_html( $ctx['agency'] ) . ' · ' . esc_html( $ctx['period']['label'] ) . '</div>';
		$html .= '<h1 style="margin:0;font-size:21px;color:#ffffff;line-height:1.3;">' . esc_html( $ctx['report_title'] ) . '</h1>';
		$html .= '<div style="margin-top:6px;font-size:12px;color:#94a3b8;">' . esc_html( $ctx['site_url'] ) . ' · ' . esc_html( $ctx['date_local'] ) . '</div>';
		$html .= '</td></tr>';

		// Body.
		$html .= '<tr><td style="padding:24px;">';

		// Score table.
		$html .= '<table role="presentation" style="width:100%;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;border-collapse:collapse;margin-bottom:18px;"><tr>';
		$html .= '<td style="padding:16px;"><div style="font-size:11px;font-weight:700;text-transform:uppercase;color:#64748b;">' . esc_html__( 'Índice General de Ciberseguridad', 'solutiontech-seguridad-de-acceso' ) . '</div><div style="font-size:15px;font-weight:700;color:#0f172a;margin-top:2px;">' . esc_html( $score_label ) . '</div></td>';
		$html .= '<td style="padding:16px;text-align:right;"><span style="display:inline-block;background:' . esc_attr( $score_color ) . ';color:#ffffff;font-size:20px;font-weight:800;padding:8px 16px;border-radius:8px;">' . esc_html( (string) $score ) . '/100</span></td>';
		$html .= '</tr></table>';

		// 4 KPIs.
		$html .= '<table role="presentation" style="width:100%;border-collapse:collapse;margin-bottom:18px;"><tr>';
		$html .= '<td style="width:50%;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;"><div style="font-size:11px;color:#64748b;font-weight:700;">' . esc_html__( 'AMENAZAS NEUTRALIZADAS', 'solutiontech-seguridad-de-acceso' ) . '</div><div style="font-size:22px;font-weight:800;color:#223c6a;margin-top:4px;">' . esc_html( number_format_i18n( $stats['total'] ) ) . '</div></td>';
		$html .= '<td style="width:50%;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;"><div style="font-size:11px;color:#64748b;font-weight:700;">' . esc_html__( 'BLOQUEOS MICRO-WAF', 'solutiontech-seguridad-de-acceso' ) . '</div><div style="font-size:22px;font-weight:800;color:#0284c7;margin-top:4px;">' . esc_html( number_format_i18n( $stats['waf_total'] ) ) . '</div></td>';
		$html .= '</tr><tr>';
		$html .= '<td style="width:50%;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;"><div style="font-size:11px;color:#64748b;font-weight:700;">' . esc_html__( 'MOTOR PHP', 'solutiontech-seguridad-de-acceso' ) . '</div><div style="font-size:16px;font-weight:800;color:' . ( empty( $php['is_vulnerable'] ) ? '#059669' : '#d97706' ) . ';margin-top:4px;">PHP ' . esc_html( $php['clean_version'] ) . '</div></td>';
		$html .= '<td style="width:50%;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;"><div style="font-size:11px;color:#64748b;font-weight:700;">' . esc_html__( 'VULNERABILIDADES CVE', 'solutiontech-seguridad-de-acceso' ) . '</div><div style="font-size:18px;font-weight:800;color:' . ( $ctx['cve_count'] > 0 ? '#dc2626' : '#059669' ) . ';margin-top:4px;">' . esc_html( (string) $ctx['cve_count'] ) . '</div></td>';
		$html .= '</tr></table>';

		// Top recommendations.
		$html .= '<div style="margin-bottom:18px;"><h3 style="font-size:13.5px;color:#0f172a;margin:0 0 8px;">' . esc_html__( 'Prioridades y Estado Técnico', 'solutiontech-seguridad-de-acceso' ) . '</h3>';
		foreach ( array_slice( $ctx['recommendations'], 0, 3 ) as $rec ) {
			$html .= '<div style="padding:10px 12px;background:#f8fafc;border-left:3px solid ' . esc_attr( $rec['color'] ) . ';margin-bottom:8px;font-size:12.5px;">';
			$html .= '<strong>[' . esc_html( $rec['priority'] ) . '] ' . esc_html( $rec['title'] ) . '</strong><br>';
			$html .= '<span style="color:#475569;">' . esc_html( $rec['detail'] ) . '</span></div>';
		}
		$html .= '</div>';

		$html .= '<div style="text-align:center;margin:22px 0 6px;"><a href="' . esc_url( $admin_url ) . '" style="display:inline-block;background:#223c6a;color:#ffffff;text-decoration:none;font-size:13.5px;font-weight:700;padding:11px 22px;border-radius:8px;">' . esc_html__( 'Abrir Panel de Ciberseguridad', 'solutiontech-seguridad-de-acceso' ) . ' &rarr;</a></div>';
		$html .= '</td></tr>';

		$html .= '<tr><td style="padding:14px 24px;background:#f8fafc;border-top:1px solid #e2e8f0;text-align:center;font-size:11px;color:#94a3b8;">';
		/* translators: %s: Plugin version number. */
		$html .= esc_html( sprintf( __( 'Generado automáticamente por Solutiontech Seguridad de acceso v%s.', 'solutiontech-seguridad-de-acceso' ), Solutiontech_Seguridad_Acceso::VERSION ) );
		$html .= '</td></tr></table></body></html>';

		return $html;
	}
}
