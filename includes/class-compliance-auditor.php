<?php
/**
 * Módulo Auditor de Cumplimiento (OWASP / ISO 27001), Permisos del Sistema
 * y Detección de Administradores Inactivos.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Compliance_Auditor {

	const USER_META_LAST_LOGIN = 'solutiontech_last_login_at';

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Registra el timestamp del último inicio de sesión legítimo del usuario.
	 *
	 * @param int $user_id
	 */
	public function record_user_login_timestamp( $user_id ) {
		if ( $user_id > 0 ) {
			update_user_meta( absint( $user_id ), self::USER_META_LAST_LOGIN, time() );
		}
	}

	/**
	 * Audita cuentas con rol Administrador que no han iniciado sesión en N días (por defecto 90).
	 *
	 * @param int $inactive_days
	 * @return array
	 */
	public function audit_inactive_admins( $inactive_days = 90 ) {
		$days    = max( 7, absint( $inactive_days ) );
		$cutoff  = time() - ( $days * DAY_IN_SECONDS );
		$current = get_current_user_id();
		$admins  = get_users(
			array(
				'role'   => 'administrator',
				'number' => 200,
			)
		);

		$list = array();
		foreach ( $admins as $admin ) {
			if ( ! $admin instanceof WP_User ) {
				continue;
			}
			$last_login = (int) get_user_meta( $admin->ID, self::USER_META_LAST_LOGIN, true );
			// Si nunca se registró en nuestro meta, revisar tokens de sesión activos como referencia.
			if ( 0 === $last_login ) {
				$tokens = get_user_meta( $admin->ID, 'session_tokens', true );
				if ( is_array( $tokens ) && ! empty( $tokens ) ) {
					foreach ( $tokens as $t ) {
						if ( isset( $t['login'] ) && (int) $t['login'] > $last_login ) {
							$last_login = (int) $t['login'];
						}
					}
				}
			}

			$registered_ts = strtotime( (string) $admin->user_registered );
			$ref_ts        = $last_login > 0 ? $last_login : ( $registered_ts ? $registered_ts : 0 );
			$is_inactive   = ( (int) $admin->ID !== $current ) && $ref_ts > 0 && $ref_ts < $cutoff;

			$list[] = array(
				'id'           => (int) $admin->ID,
				'login'        => $admin->user_login,
				'email'        => $admin->user_email,
				'registered'   => $admin->user_registered,
				'last_login'   => $last_login,
				'days_idle'    => $ref_ts > 0 ? (int) floor( ( time() - $ref_ts ) / DAY_IN_SECONDS ) : 0,
				'is_inactive'  => $is_inactive,
				'has_tracked'  => $last_login > 0,
			);
		}

		return $list;
	}

	/**
	 * Ejecuta la auditoría técnica de permisos, prefijo de BD y entorno PHP/WP.
	 *
	 * @return array
	 */
	public function audit_system_posture() {
		global $wpdb;
		$checks = array();

		// 1. Prefijo de base de datos.
		$prefix    = isset( $wpdb->prefix ) ? (string) $wpdb->prefix : 'wp_';
		$is_def_px = ( 'wp_' === $prefix );
		$checks[]  = array(
			'key'    => 'db_prefix',
			'label'  => __( 'Prefijo de Base de Datos', 'solutiontech-seguridad-de-acceso' ),
			'status' => $is_def_px ? 'warn' : 'ok',
			'value'  => $prefix,
			'note'   => $is_def_px
				? __( 'Usa el prefijo predeterminado "wp_". Cambiarlo dificulta ataques automatizados de SQLi.', 'solutiontech-seguridad-de-acceso' )
				: __( 'Prefijo personalizado no predecible configurado.', 'solutiontech-seguridad-de-acceso' ),
		);

		// 2. Permisos de wp-config.php.
		$wp_cfg = ABSPATH . 'wp-config.php';
		if ( ! file_exists( $wp_cfg ) && file_exists( dirname( ABSPATH ) . '/wp-config.php' ) ) {
			$wp_cfg = dirname( ABSPATH ) . '/wp-config.php';
		}
		if ( file_exists( $wp_cfg ) ) {
			$perms     = substr( sprintf( '%o', @fileperms( $wp_cfg ) ), -4 );
			$perm_int  = octdec( $perms );
			$world_r   = ( 0 !== ( $perm_int & 0x0004 ) ) || ( 0 !== ( $perm_int & 0x0002 ) );
			$checks[]  = array(
				'key'    => 'wp_config_perms',
				'label'  => __( 'Permisos de wp-config.php', 'solutiontech-seguridad-de-acceso' ),
				'status' => $world_r ? 'warn' : 'ok',
				'value'  => $perms,
				'note'   => $world_r
					? __( 'Lectura pública o escritura amplia detectada. Se recomienda 0600 o 0640.', 'solutiontech-seguridad-de-acceso' )
					: __( 'Permisos restringidos correctamente en wp-config.php.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		// 3. WP_DEBUG en producción.
		$debug_on   = defined( 'WP_DEBUG' ) && WP_DEBUG;
		$display_on = defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY;
		$checks[]   = array(
			'key'    => 'wp_debug',
			'label'  => __( 'Modo Depuración (WP_DEBUG)', 'solutiontech-seguridad-de-acceso' ),
			'status' => ( $debug_on && $display_on ) ? 'warn' : 'ok',
			'value'  => $debug_on ? ( $display_on ? 'DEBUG + DISPLAY' : 'DEBUG (Oculto)' ) : 'Desactivado',
			'note'   => ( $debug_on && $display_on )
				? __( 'WP_DEBUG_DISPLAY está activo: puede filtrar rutas del servidor o trazas PHP en pantalla.', 'solutiontech-seguridad-de-acceso' )
				: __( 'Sin exposición pública de errores de depuración PHP.', 'solutiontech-seguridad-de-acceso' ),
		);

		// 4. SSL / HTTPS.
		$ssl      = is_ssl();
		$checks[] = array(
			'key'    => 'ssl_https',
			'label'  => __( 'Cifrado de Transporte TLS/HTTPS', 'solutiontech-seguridad-de-acceso' ),
			'status' => $ssl ? 'ok' : 'warn',
			'value'  => $ssl ? 'HTTPS Activo' : 'Sin HTTPS',
			'note'   => $ssl
				? __( 'El sitio opera sobre TLS/HTTPS cifrado.', 'solutiontech-seguridad-de-acceso' )
				: __( 'Activa un certificado SSL/TLS válido para proteger credenciales y cookies.', 'solutiontech-seguridad-de-acceso' ),
		);

		// 5. Residuos ejecutables en /wp-content/upgrade/ (CVE-2026-119977 CISA KEV).
		$upgrade_dir      = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/upgrade' : ABSPATH . 'wp-content/upgrade';
		$upgrade_php_hits = 0;
		if ( is_dir( $upgrade_dir ) ) {
			try {
				$up_it = new RecursiveIteratorIterator(
					new RecursiveDirectoryIterator( $upgrade_dir, RecursiveDirectoryIterator::SKIP_DOTS ),
					RecursiveIteratorIterator::SELF_FIRST
				);
				foreach ( $up_it as $up_item ) {
					if ( $up_item->isFile() && preg_match( '/\.php[0-9]?$/i', $up_item->getFilename() ) ) {
						if ( class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) && Solutiontech_Seguridad_Acceso_Malware_Scanner::is_benign_index_stub( $up_item->getPathname() ) ) {
							continue;
						}
						$upgrade_php_hits++;
						if ( $upgrade_php_hits >= 20 ) {
							break;
						}
					}
				}
			} catch ( Exception $e ) {
				// Fail-safe.
			}
		}
		$checks[] = array(
			'key'    => 'upgrade_dir_residue',
			'label'  => __( 'Directorio /wp-content/upgrade/ (CVE-2026-119977)', 'solutiontech-seguridad-de-acceso' ),
			'status' => $upgrade_php_hits > 0 ? 'warn' : 'ok',
			/* translators: %d: number of residual PHP files */
			'value'  => $upgrade_php_hits > 0 ? sprintf( __( '%d archivo(s) PHP residuales', 'solutiontech-seguridad-de-acceso' ), $upgrade_php_hits ) : __( 'Limpio', 'solutiontech-seguridad-de-acceso' ),
			'note'   => $upgrade_php_hits > 0
				? __( 'Se detectaron scripts PHP residuales en /wp-content/upgrade/. Limpia ese directorio y actualiza a WordPress 7.1.4+ para cerrar el vector Upgrade-Window RCE.', 'solutiontech-seguridad-de-acceso' )
				: __( 'Sin archivos PHP residuales expuestos en /wp-content/upgrade/.', 'solutiontech-seguridad-de-acceso' ),
		);

		// 6. Versión de WordPress Core frente a CVE-2026-119977 (< 7.1.4).
		global $wp_version;
		$wp_clean = ! empty( $wp_version ) ? explode( '-', (string) $wp_version )[0] : '';
		if ( '' !== $wp_clean ) {
			$wp_vuln  = version_compare( $wp_clean, '4.7', '>=' ) && version_compare( $wp_clean, '7.1.4', '<' );
			$checks[] = array(
				'key'    => 'wp_core_kev',
				'label'  => __( 'Núcleo WordPress (Parche CVE-2026-119977)', 'solutiontech-seguridad-de-acceso' ),
				'status' => $wp_vuln ? 'warn' : 'ok',
				'value'  => 'WordPress ' . $wp_clean,
				'note'   => $wp_vuln
					? __( 'WordPress anterior a 7.1.4 está expuesto a CVE-2026-119977 (Upgrade-Window RCE, CISA KEV). Actualiza a 7.1.4+ y mantén activo el bloqueo de rutas sensibles en el WAF.', 'solutiontech-seguridad-de-acceso' )
					: __( 'Versión del núcleo libre de la ventana vulnerable de CVE-2026-119977.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		// 7. Escudos .htaccess Pre-PHP en /wp-content/upgrade/ y /wp-content/uploads/.
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Hardening_Shield' ) ) {
			$ht_st   = Solutiontech_Seguridad_Acceso_Hardening_Shield::instance()->get_htaccess_shields_status();
			$up_on   = ! empty( $ht_st['upgrade']['active'] );
			$ul_on   = ! empty( $ht_st['uploads']['active'] );
			$both_on = $up_on && $ul_on;
			$checks[] = array(
				'key'    => 'htaccess_pre_php_shields',
				'label'  => __( 'Escudos .htaccess Pre-PHP (/upgrade/ y /uploads/)', 'solutiontech-seguridad-de-acceso' ),
				'status' => $both_on ? 'ok' : 'warn',
				'value'  => $both_on
					? __( 'Ambos activos', 'solutiontech-seguridad-de-acceso' )
					: sprintf(
						/* translators: 1: upgrade shield state, 2: uploads shield state */
						__( '/upgrade/: %1$s · /uploads/: %2$s', 'solutiontech-seguridad-de-acceso' ),
						$up_on ? 'OK' : 'Off',
						$ul_on ? 'OK' : 'Off'
					),
				'note'   => $both_on
					? __( 'El servidor web bloquea accesos HTTP a /wp-content/upgrade/ y la ejecución PHP en /uploads/ antes de iniciar WordPress.', 'solutiontech-seguridad-de-acceso' )
					: __( 'Despliega en 1 clic los escudos .htaccess desde Blindaje Avanzado para mitigar CVE-2026-119977 y webshells en /uploads/ antes de PHP.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		return $checks;
	}

	/**
	 * Genera la Matriz de Cumplimiento OWASP Top 10 / ISO 27001 / Protección de Datos.
	 *
	 * @param array $settings
	 * @param array $php_status
	 * @param array $fim_scan
	 * @param int   $cve_count
	 * @param array $malware_scan
	 * @return array
	 */
	public function get_compliance_matrix( $settings, $php_status = array(), $fim_scan = array(), $cve_count = 0, $malware_scan = array() ) {
		$has_waf     = ! empty( $settings['waf_enabled'] ) && ! empty( $settings['waf_block_sqli'] ) && ! empty( $settings['waf_block_xss'] ) && ! empty( $settings['waf_block_sensitive_paths'] );
		$has_auth    = ! empty( $settings['limit_attempts'] ) && ( ! empty( $settings['two_factor_enabled'] ) || ! empty( $settings['webauthn_enabled'] ) );
		$has_crypto  = ! empty( $settings['security_headers_enabled'] ) && ( ! empty( $settings['header_hsts'] ) || is_ssl() );
		$malware_ok  = empty( $malware_scan ) || 'clean' === ( isset( $malware_scan['status'] ) ? $malware_scan['status'] : 'clean' );
		$has_fim     = ! empty( $settings['ghost_admin_sentinel'] ) && ! empty( $settings['mu_watchdog_enabled'] ) && $malware_ok && ( empty( $fim_scan ) || 'clean' === ( isset( $fim_scan['status'] ) ? $fim_scan['status'] : 'clean' ) );
		$has_php_ok  = empty( $php_status['is_vulnerable'] ) || ( ! empty( $settings['waf_enabled'] ) && ! empty( $settings['waf_block_php2shell'] ) );
		$has_audit   = ! empty( $settings['activity_log'] );
		$has_zero_c  = ( 0 === (int) $cve_count );

		return array(
			array(
				'standard' => 'OWASP A01:2021 · Control de Acceso',
				'iso_ref'  => 'ISO 27001 A.5.15 / A.8.2',
				'control'  => __( 'Control de Acceso, Login Oculto, Restricción REST y GeoIP', 'solutiontech-seguridad-de-acceso' ),
				'status'   => ( ! empty( $settings['protect_rest_users'] ) && ! empty( $settings['block_enumeration'] ) ) ? 'compliant' : 'partial',
			),
			array(
				'standard' => 'OWASP A02:2021 · Fallas Criptográficas',
				'iso_ref'  => 'ISO 27001 A.8.24',
				'control'  => __( 'Transporte HTTPS/HSTS, Firmas HMAC-SHA256 y Contraseñas k-Anonymity', 'solutiontech-seguridad-de-acceso' ),
				'status'   => ( $has_crypto && ! empty( $settings['block_pwned_passwords'] ) ) ? 'compliant' : 'partial',
			),
			array(
				'standard' => 'OWASP A03:2021 · Inyección (SQLi/XSS/RCE)',
				'iso_ref'  => 'ISO 27001 A.8.26',
				'control'  => __( 'Micro-WAF Perimetral, Cortafuegos de Subidas, Escudo PHP2Shell/phpAfterShell y CSP', 'solutiontech-seguridad-de-acceso' ),
				'status'   => ( $has_waf && $has_php_ok && ! empty( $settings['upload_firewall_enabled'] ) ) ? 'compliant' : 'attention',
			),
			array(
				'standard' => 'OWASP A06:2021 · Componentes Vulnerables',
				'iso_ref'  => 'ISO 27001 A.8.8',
				'control'  => __( 'Escáner CVE en Vivo (Core, Plugins, Temas y Motor PHP)', 'solutiontech-seguridad-de-acceso' ),
				'status'   => $has_zero_c ? 'compliant' : 'attention',
			),
			array(
				'standard' => 'OWASP A07:2021 · Identidad y Autenticación',
				'iso_ref'  => 'ISO 27001 A.8.5',
				'control'  => __( '2FA (TOTP/Email), Passkeys FIDO2 y Bloqueo Progresivo', 'solutiontech-seguridad-de-acceso' ),
				'status'   => $has_auth ? 'compliant' : 'partial',
			),
			array(
				'standard' => 'OWASP A08:2021 · Integridad de Software',
				'iso_ref'  => 'ISO 27001 A.8.9',
				'control'  => __( 'Monitor FIM SHA-256, Escáner de Malware, Centinela MU-Plugins y Ghost Admin', 'solutiontech-seguridad-de-acceso' ),
				'status'   => $has_fim ? 'compliant' : 'attention',
			),
			array(
				'standard' => 'OWASP A09:2021 · Registro y Monitoreo',
				'iso_ref'  => 'ISO 27001 A.8.15 / A.8.16',
				'control'  => __( 'Audit Log SQL Persistente, Alertas Multicanal e Informes', 'solutiontech-seguridad-de-acceso' ),
				'status'   => $has_audit ? 'compliant' : 'attention',
			),
		);
	}
}
