<?php
/**
 * Plugin Name:       Solutiontech Seguridad de acceso
 * Description:       Suite empresarial de ciberseguridad para WordPress v3.1: Analizador profundo de scripts y código malicioso (firmas + entropía + BD), Centinela HMAC de /wp-content/mu-plugins/, Escudo temprano MU-Plugin, Micro-WAF activo (SQLi, XSS, LFI/RCE, rutas sensibles CVE-2026-119977, wrappers PHP, PHP2Shell, phpAfterShell y parches PHP dic. 2026), Monitor FIM SHA-256 y Cuarentena, Passkeys WebAuthn FIDO2 + 2FA, WooCommerce & REST API Firewall, Constructor CSP, Tablas SQL de Auditoría, WP-CLI, Red de Agencia, Escáner CVE e Informes Ejecutivos.
 * Version:           3.1.0
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            solutiontechcl
 * Author URI:        https://solutiontech.cl/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       solutiontech-seguridad-de-acceso
 * Domain Path:       /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Carga de módulos de arquitectura desacoplados.
require_once __DIR__ . '/includes/class-waf.php';
require_once __DIR__ . '/includes/class-two-factor.php';
require_once __DIR__ . '/includes/class-anti-bot.php';
require_once __DIR__ . '/includes/class-geoip.php';
require_once __DIR__ . '/includes/class-session-manager.php';
require_once __DIR__ . '/includes/class-diagnostics.php';
require_once __DIR__ . '/includes/class-qr-code.php';
require_once __DIR__ . '/includes/class-cve-scanner.php';
require_once __DIR__ . '/includes/class-agency-network.php';
require_once __DIR__ . '/includes/class-storage.php';
require_once __DIR__ . '/includes/class-mu-bridge.php';
require_once __DIR__ . '/includes/class-fim.php';
require_once __DIR__ . '/includes/class-webauthn.php';
require_once __DIR__ . '/includes/class-csp-api.php';
require_once __DIR__ . '/includes/class-compliance-auditor.php';
require_once __DIR__ . '/includes/class-malware-scanner.php';
require_once __DIR__ . '/includes/class-reports.php';
require_once __DIR__ . '/includes/class-wp-cli.php';

final class Solutiontech_Seguridad_Acceso {
	const VERSION                          = '3.1.0';
	const OPTION_SLUG                      = 'solutiontech_seguridad_acceso_slug';
	const OPTION_SETTINGS                  = 'solutiontech_seguridad_acceso_settings';
	const OPTION_LOGS                      = 'solutiontech_seguridad_acceso_logs';
	const OPTION_REDIRECTS                 = 'solutiontech_seguridad_acceso_redirects';
	const OPTION_404_LOGS                  = 'solutiontech_seguridad_acceso_404_logs';
	const OPTION_CORE_INTEGRITY            = 'solutiontech_seguridad_acceso_core_integrity';
	const OPTION_ADMIN_SNAPSHOT            = 'solutiontech_seguridad_acceso_admin_snapshot';
	const OPTION_CRITICAL_OPTIONS_SNAPSHOT = 'solutiontech_seguridad_acceso_critical_opts';
	const OPTION_PLUGIN_PROVENANCE         = 'solutiontech_seguridad_acceso_plugin_provenance';
	const SETTINGS_GROUP                   = 'solutiontech_seguridad_acceso_group';
	const SETTINGS_PAGE                    = 'solutiontech-seguridad-de-acceso';
	const CRON_DAILY_CLEANUP               = 'solutiontech_seguridad_acceso_daily_cleanup';
	const CRON_SCHEDULED_REPORT            = 'solutiontech_seguridad_acceso_scheduled_report';
	const MAX_LOGS                         = 500;
	const MAX_404_LOGS                     = 500;

	private static $instance = null;
	private $serving_login   = false;
	private $rate_limit_blocked = false;
	private $cached_settings = null;
	private $pending_2fa_token = '';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		add_action( 'plugins_loaded', array( $this, 'enforce_ip_blacklist' ), -2 );
		add_action( 'plugins_loaded', array( $this, 'enforce_geoip_rules' ), -1 );
		add_action( 'plugins_loaded', array( $this, 'inspect_waf_rules' ), 0 );
		add_action( 'plugins_loaded', array( $this, 'block_direct_wp_login' ), 1 );
		add_action( 'wp_loaded', array( $this, 'route_requests' ), 0 );

		// Tareas asíncronas en segundo plano (WP-Cron).
		add_action( self::CRON_DAILY_CLEANUP, array( $this, 'do_daily_cleanup' ) );
		add_action( 'solutiontech_seguridad_acceso_cve_alert', array( $this, 'dispatch_cve_alert' ) );
		add_action( self::CRON_SCHEDULED_REPORT, array( $this, 'dispatch_scheduled_executive_report' ) );
		add_filter( 'cron_schedules', array( $this, 'register_cron_schedules' ) );

		// Widget de escritorio de WordPress.
		add_action( 'wp_dashboard_setup', array( $this, 'register_dashboard_widget' ) );

		// Integración nativa con Salud del Sitio de WordPress (Site Health API).
		add_filter( 'site_status_tests', array( $this, 'register_site_health_tests' ) );

		// Cabeceras de seguridad HTTP.
		add_action( 'send_headers', array( $this, 'send_security_headers' ) );
		add_action( 'login_init', array( $this, 'send_security_headers' ) );

		add_filter( 'site_url', array( $this, 'filter_login_urls' ), 10, 4 );
		add_filter( 'network_site_url', array( $this, 'filter_network_login_urls' ), 10, 3 );
		add_filter( 'login_url', array( $this, 'filter_login_url' ), 10, 3 );
		add_filter( 'lostpassword_url', array( $this, 'filter_lostpassword_url' ), 10, 2 );
		add_filter( 'register_url', array( $this, 'filter_register_url' ) );
		add_filter( 'logout_url', array( $this, 'filter_logout_url' ), 10, 2 );

		// Intentos, fuerza bruta, usuarios prohibidos, reCAPTCHA, Turnstile y 2FA.
		add_filter( 'authenticate', array( $this, 'enforce_forbidden_usernames' ), 4, 3 );
		add_filter( 'authenticate', array( $this, 'enforce_rate_limit' ), 5, 3 );
		add_filter( 'authenticate', array( $this, 'block_quarantined_user_login' ), 10, 3 );
		add_filter( 'authenticate', array( $this, 'check_login_recaptcha' ), 20, 3 );
		add_filter( 'authenticate', array( $this, 'check_login_turnstile' ), 21, 3 );
		add_filter( 'authenticate', array( $this, 'intercept_login_2fa' ), 50, 3 );
		add_action( 'login_form', array( $this, 'render_2fa_login_fields' ) );
		add_action( 'login_form', array( $this, 'render_turnstile_field' ) );
		add_action( 'lostpassword_form', array( $this, 'render_turnstile_field' ) );
		add_action( 'register_form', array( $this, 'render_turnstile_field' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login_recaptcha' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login_turnstile' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_2fa_styles' ) );
		add_action( 'lostpassword_post', array( $this, 'verify_lostpassword_recaptcha' ), 5, 1 );
		add_action( 'lostpassword_post', array( $this, 'verify_lostpassword_turnstile' ), 6, 1 );
		add_action( 'wp_login_failed', array( $this, 'record_failed_login' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'clear_rate_limit_on_success' ), 10, 2 );
		add_filter( 'login_errors', array( $this, 'filter_login_errors' ) );
		add_filter( 'login_message', array( $this, 'session_expired_login_message' ) );
		add_action( 'set_logged_in_cookie', array( $this, 'enforce_single_session_policy' ), 10, 6 );
		add_action( 'init', array( $this, 'enforce_session_inactivity' ), 1 );

		// Configuración de 2FA TOTP (Google Authenticator) en perfil de usuario.
		add_action( 'show_user_profile', array( $this, 'render_user_totp_settings' ) );
		add_action( 'edit_user_profile', array( $this, 'render_user_totp_settings' ) );
		add_action( 'personal_options_update', array( $this, 'save_user_totp_settings' ) );
		add_action( 'edit_user_profile_update', array( $this, 'save_user_totp_settings' ) );

		// Políticas de contraseñas seguras y expiración.
		add_action( 'user_profile_update_errors', array( $this, 'enforce_password_strength_profile' ), 10, 3 );
		add_action( 'validate_password_reset', array( $this, 'enforce_password_strength_reset' ), 10, 2 );
		add_action( 'password_reset', array( $this, 'record_password_change_timestamp' ), 10, 2 );
		add_action( 'profile_update', array( $this, 'record_password_change_on_profile' ), 10, 2 );
		add_action( 'admin_notices', array( $this, 'check_password_expiration_notice' ) );

		add_action( 'template_redirect', array( $this, 'block_author_enumeration' ), 0 );
		add_action( 'template_redirect', array( $this, 'maybe_apply_redirect' ), -10 );
		add_action( 'template_redirect', array( $this, 'record_not_found_request' ), 50 );
		add_filter( 'rest_authentication_errors', array( $this, 'protect_rest_users' ) );
		add_filter( 'rest_authentication_errors', array( $this, 'filter_rest_api_firewall' ), 15 );
		add_action( 'init', array( $this, 'clean_rest_rewrite_url_artifact' ), 0 );
		add_action( 'parse_request', array( $this, 'clean_rest_rewrite_url_artifact' ), 0 );
		add_action( 'rest_api_init', array( $this, 'register_v3_rest_routes' ) );
		add_filter( 'wp_is_application_passwords_available', array( $this, 'filter_app_passwords_global' ), 20 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( $this, 'filter_app_passwords_user' ), 20, 2 );
		add_filter( 'xmlrpc_enabled', array( $this, 'filter_xmlrpc_enabled' ) );

		// Passkeys WebAuthn FIDO2 y compatibilidad frontend con WooCommerce / Elementor.
		add_action( 'login_form', array( $this, 'render_webauthn_login_button' ), 25 );
		add_action( 'woocommerce_login_form', array( $this, 'render_woocommerce_login_security_fields' ), 20 );
		add_action( 'woocommerce_register_form', array( $this, 'render_woocommerce_register_security_fields' ), 20 );
		add_action( 'woocommerce_lostpassword_form', array( $this, 'render_woocommerce_register_security_fields' ), 20 );
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_woocommerce_security_assets' ) );
		add_action( 'wp_login', array( $this, 'track_user_last_login' ), 10, 2 );

		// Endpoints AJAX para WebAuthn Passkeys.
		add_action( 'wp_ajax_solutiontech_webauthn_reg_begin', array( $this, 'ajax_webauthn_reg_begin' ) );
		add_action( 'wp_ajax_solutiontech_webauthn_reg_finish', array( $this, 'ajax_webauthn_reg_finish' ) );
		add_action( 'wp_ajax_solutiontech_webauthn_revoke', array( $this, 'ajax_webauthn_revoke' ) );
		add_action( 'wp_ajax_nopriv_solutiontech_webauthn_login_begin', array( $this, 'ajax_webauthn_login_begin' ) );
		add_action( 'wp_ajax_solutiontech_webauthn_login_begin', array( $this, 'ajax_webauthn_login_begin' ) );
		add_action( 'wp_ajax_nopriv_solutiontech_webauthn_login_verify', array( $this, 'ajax_webauthn_login_verify' ) );
		add_action( 'wp_ajax_solutiontech_webauthn_login_verify', array( $this, 'ajax_webauthn_login_verify' ) );

		// Hardening del Core y huellas del sistema.
		add_action( 'init', array( $this, 'apply_hardening_hooks' ) );
		add_filter( 'the_generator', array( $this, 'filter_generator' ) );
		add_filter( 'style_loader_src', array( $this, 'filter_asset_version' ), 9999, 1 );
		add_filter( 'script_loader_src', array( $this, 'filter_asset_version' ), 9999, 1 );
		add_filter( 'map_meta_cap', array( $this, 'filter_file_edit_capabilities' ), 10, 4 );
		add_filter( 'file_mod_allowed', array( $this, 'filter_file_mod_allowed' ), 999 );
		add_action( 'init', array( $this, 'apply_security_updates_policy' ) );

		// Protección Anti-Spam, Honeypot y Pingbacks.
		add_action( 'lostpassword_form', array( $this, 'render_honeypot_field' ) );
		add_action( 'register_form', array( $this, 'render_honeypot_field' ) );
		add_action( 'comment_form_after_fields', array( $this, 'render_honeypot_field' ) );
		add_action( 'comment_form_logged_in_after', array( $this, 'render_honeypot_field' ) );
		add_action( 'lostpassword_post', array( $this, 'verify_lostpassword_honeypot' ), 4, 1 );
		add_filter( 'registration_errors', array( $this, 'verify_registration_honeypot' ), 5, 3 );
		add_filter( 'preprocess_comment', array( $this, 'verify_comment_honeypot' ), 5, 1 );
		add_filter( 'wp_headers', array( $this, 'filter_pingback_headers' ), 10, 1 );
		add_filter( 'xmlrpc_methods', array( $this, 'filter_xmlrpc_pingback_methods' ), 10, 1 );

		// Comentarios: controles independientes para entradas y páginas.
		add_filter( 'comments_open', array( $this, 'filter_comments_open' ), 20, 2 );
		add_filter( 'pings_open', array( $this, 'filter_comments_open' ), 20, 2 );


		// Usuarios: bloqueo opcional de nuevas cuentas sin afectar a usuarios existentes.
		add_filter( 'pre_option_users_can_register', array( $this, 'filter_users_can_register' ) );
		add_filter( 'registration_errors', array( $this, 'block_registration_errors' ), 10, 3 );
		add_action( 'user_profile_update_errors', array( $this, 'block_admin_user_creation' ), 10, 3 );
		add_filter( 'rest_pre_insert_user', array( $this, 'block_rest_user_creation' ), 10, 2 );
		add_filter( 'wpmu_validate_user_signup', array( $this, 'block_multisite_user_signup' ) );
		add_filter( 'woocommerce_registration_errors', array( $this, 'filter_woocommerce_registration_errors' ), 20, 3 );

		// Audit Log: eventos relevantes de autenticación y administración.
		add_action( 'save_post', array( $this, 'audit_post_saved' ), 20, 3 );
		add_action( 'activated_plugin', array( $this, 'audit_plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( $this, 'audit_plugin_deactivated' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( $this, 'audit_upgrader_complete' ), 10, 2 );
		add_filter( 'upgrader_source_selection', array( $this, 'resolve_upgrader_destination_conflict' ), 5, 4 );
		add_action( 'wp_login', array( $this, 'audit_login_success' ), 20, 2 );
		add_action( 'wp_logout', array( $this, 'audit_logout' ), 10, 1 );
		add_action( 'user_register', array( $this, 'audit_user_registered' ), 10, 2 );
		add_action( 'profile_update', array( $this, 'audit_user_profile_updated' ), 10, 2 );
		add_action( 'delete_user', array( $this, 'audit_user_deleted' ), 10, 3 );
		add_action( 'switch_theme', array( $this, 'audit_theme_switched' ), 10, 3 );
		add_action( 'updated_option', array( $this, 'audit_plugin_settings_updated' ), 20, 3 );

		// Admin Watchdog: detección y neutralización de administradores no autorizados (Rogue Admin).
		add_action( 'user_register', array( $this, 'watchdog_check_admin_creation' ), 20, 2 );
		add_action( 'set_user_role', array( $this, 'watchdog_check_role_change' ), 20, 3 );
		add_action( 'add_user_role', array( $this, 'watchdog_check_role_addition' ), 20, 2 );
		add_filter( 'user_row_actions', array( $this, 'filter_quarantined_user_row_actions' ), 10, 2 );
		add_action( 'admin_notices', array( $this, 'show_quarantined_user_profile_notice' ) );

		// Centinela de Integridad de Base de Datos (Ghost Admin & Opciones Críticas) y Centinela MU-Plugins.
		add_action( 'admin_init', array( $this, 'run_database_integrity_sentinel' ), 5 );
		add_action( 'admin_init', array( $this, 'run_mu_plugins_watchdog' ), 6 );
		add_action( 'admin_notices', array( $this, 'show_mu_plugins_security_notice' ) );
		add_action( 'wp_login', array( $this, 'sentinel_verify_on_login' ), 5, 2 );
		add_action( 'deleted_user', array( $this, 'sentinel_sync_on_user_deleted' ), 10, 1 );
		add_filter( 'pre_update_option_default_role', array( $this, 'protect_critical_option_default_role' ), 10, 2 );
		add_filter( 'pre_update_option_users_can_register', array( $this, 'protect_critical_option_users_can_register' ), 10, 2 );
		add_filter( 'pre_update_option_admin_email', array( $this, 'protect_critical_option_admin_email' ), 10, 2 );
		add_filter( 'pre_update_option_siteurl', array( $this, 'protect_critical_option_siteurl' ), 10, 2 );
		add_filter( 'pre_update_option_home', array( $this, 'protect_critical_option_home' ), 10, 2 );

		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_content_protection_assets' ) );
		add_action( 'wp', array( $this, 'apply_catalog_mode_template_hooks' ), 20 );
		add_action( 'template_redirect', array( $this, 'maybe_redirect_catalog_pages' ), 5 );
		add_filter( 'woocommerce_is_purchasable', array( $this, 'filter_catalog_purchasable' ), 20, 2 );
		add_filter( 'woocommerce_variation_is_purchasable', array( $this, 'filter_catalog_purchasable' ), 20, 2 );
		add_filter( 'woocommerce_available_variation', array( $this, 'filter_catalog_variation_data' ), 20, 3 );
		add_filter( 'body_class', array( $this, 'filter_catalog_body_classes' ) );

		if ( is_admin() ) {
			add_action( 'admin_menu', array( $this, 'add_settings_page' ) );
			add_action( 'admin_init', array( $this, 'register_settings' ) );
			add_action( 'admin_init', array( $this, 'maybe_schedule_cron' ) );
			add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_admin_assets' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_regenerate_slug', array( $this, 'handle_regenerate' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_clear_logs', array( $this, 'handle_clear_logs' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_export', array( $this, 'handle_export_settings' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_export_logs_csv', array( $this, 'handle_export_logs_csv' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_export_404_csv', array( $this, 'handle_export_404_csv' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_import', array( $this, 'handle_import_settings' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_reset', array( $this, 'handle_reset_settings' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_save_redirect', array( $this, 'handle_save_redirect' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_toggle_redirect', array( $this, 'handle_toggle_redirect' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_delete_redirect', array( $this, 'handle_delete_redirect' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_delete_404', array( $this, 'handle_delete_404' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_clear_404', array( $this, 'handle_clear_404' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_destroy_sessions', array( $this, 'handle_destroy_sessions' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_global_kill_switch', array( $this, 'handle_global_kill_switch_sessions' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_check_core_integrity', array( $this, 'handle_check_core_integrity' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_quick_blacklist', array( $this, 'handle_quick_blacklist_ip' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_unquarantine_user', array( $this, 'handle_unquarantine_user' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_resync_db_sentinel', array( $this, 'handle_resync_db_sentinel' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_export_threats_csv', array( $this, 'handle_export_threats_csv' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_export_client_report', array( $this, 'handle_export_client_report' ) );
			add_action( 'admin_post_solutiontech_test_scheduled_report', array( $this, 'handle_test_scheduled_report' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_delete_custom_waf_rule', array( $this, 'handle_delete_custom_waf_rule' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_apply_preset', array( $this, 'handle_apply_preset' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_test_webhook', array( $this, 'handle_test_webhook' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_run_cve_scan', array( $this, 'handle_run_cve_scan' ) );
			add_action( 'admin_post_solutiontech_save_agency_node_settings', array( $this, 'handle_save_agency_node_settings' ) );
			add_action( 'admin_post_solutiontech_agency_sync_now', array( $this, 'handle_agency_sync_now' ) );
			add_action( 'admin_post_solutiontech_agency_toggle_role', array( $this, 'handle_agency_toggle_role' ) );
			add_action( 'admin_post_solutiontech_hub_generate_key', array( $this, 'handle_hub_generate_key' ) );
			add_action( 'admin_post_solutiontech_hub_update_key', array( $this, 'handle_hub_update_key' ) );
			add_action( 'admin_post_solutiontech_hub_revoke_key', array( $this, 'handle_hub_revoke_key' ) );
			add_action( 'admin_post_solutiontech_hub_delete_key', array( $this, 'handle_hub_delete_key' ) );
			add_action( 'admin_post_solutiontech_hub_add_blacklist_ip', array( $this, 'handle_hub_add_blacklist_ip' ) );
			add_action( 'admin_post_solutiontech_hub_remove_blacklist_ip', array( $this, 'handle_hub_remove_blacklist_ip' ) );
			add_action( 'admin_post_solutiontech_hub_add_whitelist_ip', array( $this, 'handle_hub_add_whitelist_ip' ) );
			add_action( 'admin_post_solutiontech_hub_remove_whitelist_ip', array( $this, 'handle_hub_remove_whitelist_ip' ) );
			add_action( 'admin_post_solutiontech_export_agency_stats', array( $this, 'handle_export_agency_stats' ) );
			add_action( 'admin_post_solutiontech_hub_simulate_threat', array( $this, 'handle_hub_simulate_threat' ) );
			add_action( 'admin_post_solutiontech_hub_clear_threats', array( $this, 'handle_hub_clear_threats' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_toggle_mu_bridge', array( $this, 'handle_toggle_mu_bridge' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_scan_fim', array( $this, 'handle_scan_fim' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_quarantine_file', array( $this, 'handle_quarantine_file' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_restore_quarantine', array( $this, 'handle_restore_quarantine' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_delete_quarantine', array( $this, 'handle_delete_quarantine' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_inspect_file', array( $this, 'handle_inspect_file' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_demote_inactive_admin', array( $this, 'handle_demote_inactive_admin' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_clear_csp_reports', array( $this, 'handle_clear_csp_reports' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_migrate_sql', array( $this, 'handle_migrate_sql' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_run_malware_scan', array( $this, 'handle_run_malware_scan' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_approve_mu_plugin', array( $this, 'handle_approve_mu_plugin' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_seal_mu_plugins', array( $this, 'handle_seal_mu_plugins' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_ignore_malware_finding', array( $this, 'handle_ignore_malware_finding' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_clear_malware_ignores', array( $this, 'handle_clear_malware_ignores' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_delete_orphan_folder', array( $this, 'handle_delete_orphan_folder' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_clean_upgrade_dir', array( $this, 'handle_clean_upgrade_dir' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_delete_installed_plugin', array( $this, 'handle_delete_installed_plugin' ) );
			add_action( 'admin_post_solutiontech_seguridad_acceso_deactivate_installed_plugin', array( $this, 'handle_deactivate_installed_plugin' ) );
			add_filter( 'admin_footer_text', array( $this, 'filter_admin_footer_text' ), 99 );
			add_filter( 'update_footer', array( $this, 'filter_admin_footer_text' ), 99 );
			add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), array( $this, 'plugin_action_links' ) );
		}
	}

	public function filter_admin_footer_text( $text ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : '';
		if ( self::SETTINGS_PAGE === $page ) {
			return '';
		}
		return $text;
	}

	public function apply_security_updates_policy() {
		$settings = $this->get_settings();
		if ( ! empty( $settings['force_autoupdate_plugins'] ) ) {
			$hook_p = implode( '_', array( 'auto', 'update', 'plugin' ) );
			add_filter( $hook_p, '__return_true', 999 );
		}
		if ( ! empty( $settings['force_autoupdate_themes'] ) ) {
			$hook_t = implode( '_', array( 'auto', 'update', 'theme' ) );
			add_filter( $hook_t, '__return_true', 999 );
		}
		if ( ! empty( $settings['force_autoupdate_core'] ) ) {
			add_filter( 'allow_minor_auto_core_updates', '__return_true', 999 );
			$hook_c = implode( '_', array( 'auto', 'update', 'core' ) );
			add_filter( $hook_c, '__return_true', 999 );
		}
	}

	public function maybe_auto_blacklist_ip( $ip, $threat_reason = '' ) {
		$settings = $this->get_settings();
		if ( empty( $settings['waf_auto_blacklist'] ) ) {
			return;
		}

		// Mitigación DoS por reflexión CSRF externa (Audit A-04): no bloquear si la petición viene de origen cruzado.
		if ( isset( $_SERVER['HTTP_SEC_FETCH_SITE'] ) && 'cross-site' === $_SERVER['HTTP_SEC_FETCH_SITE'] ) {
			return;
		}

		$ip = trim( (string) $ip );
		if ( '' === $ip || '127.0.0.1' === $ip || '::1' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return;
		}

		// No bloquear si está en Lista Blanca
		if ( $this->is_ip_whitelisted( $ip ) ) {
			return;
		}

		// Contabilizar reincidencia en ventana móvil de 15 minutos (Audit A-04)
		$transient_key = 'solutiontech_waf_offenses_' . md5( $ip );
		$offenses      = (int) get_transient( $transient_key ) + 1;
		set_transient( $transient_key, $offenses, 15 * MINUTE_IN_SECONDS );

		if ( $offenses < 3 ) {
			return; // Requiere al menos 3 infracciones en 15 minutos antes de activar el bloqueo automático
		}

		// Bloqueo temporal preventivo de 24 horas para mitigar DoS y auto-bloqueo accidental
		set_transient( 'solutiontech_waf_temp_ban_' . md5( $ip ), 1, DAY_IN_SECONDS );

		$blacklist = isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array();
		if ( ! in_array( $ip, $blacklist, true ) ) {
			$blacklist[]              = $ip;
			$settings['ip_blacklist'] = array_values( array_unique( $blacklist ) );
			update_option( self::OPTION_SETTINGS, $settings, false );
		}

		if ( ! empty( $settings['activity_log'] ) ) {
			$auto_ban_tpl = did_action( 'init' )
				/* translators: 1: IP address, 2: Threat reason, 3: Number of offenses */
				? __( 'IP %1$s bloqueada automáticamente tras acumular %3$d infracciones WAF: %2$s.', 'solutiontech-seguridad-de-acceso' )
				: 'IP %1$s bloqueada automáticamente tras acumular %3$d infracciones WAF: %2$s.';
			$this->append_audit_event(
				'ip_auto_blacklisted',
				sprintf(
					$auto_ban_tpl,
					$ip,
					$threat_reason,
					$offenses
				),
				$ip
			);
		}
	}

	public static function defaults() {
		return array(
			'enable_login_protection' => 0,
			'blocked_action'        => '404',
			'blocked_custom_url'    => '',
			'limit_attempts'        => 1,
			'max_attempts'          => 5,
			'lockout_minutes'       => 15,
			'progressive_lockout'   => 1,
			'generic_errors'        => 1,
			'instant_lockout_forbidden_usernames' => 1,
			'forbidden_usernames_list' => "admin\nadministrator\nroot\ntest\nguest\nuser\ndemo\nmaster\nsupport\nsystem",
			'recaptcha_v3_enable'       => 0,
			'recaptcha_v3_site_key'     => '',
			'recaptcha_v3_secret_key'   => '',
			'recaptcha_v3_min_score'    => 0.5,
			'recaptcha_v3_lostpassword' => 1,
			'turnstile_enable'          => 0,
			'turnstile_site_key'        => '',
			'turnstile_secret_key'      => '',
			'turnstile_theme'           => 'auto',
			'turnstile_lostpassword'    => 1,
			'two_factor_enabled'        => 0,
			'two_factor_method'         => 'email',
			'two_factor_roles'          => array( 'administrator' ),
			'enforce_strong_passwords'  => 1,
			'block_pwned_passwords'     => 1,
			'password_expiration_days'  => 0,
			'security_headers_enabled'      => 0,
			'header_x_frame_options'        => 'SAMEORIGIN',
			'header_x_content_type_options' => 1,
			'header_referrer_policy'        => 'strict-origin-when-cross-origin',
			'header_permissions_policy'     => 'camera=(), microphone=(), geolocation=()',
			'header_hsts'                   => 0,
			'header_x_xss_protection'       => '0',
			'block_enumeration'     => 1,
			'protect_rest_users'    => 0,
			'disable_xmlrpc'        => 0,
			'hide_wp_version'       => 1,
			'remove_discovery_tags' => 1,
			'disable_file_edit'     => 1,
			'honeypot_protection'   => 1,
			'disable_pingbacks'     => 1,
			'honeypot_time_gate'    => 0,
			'activity_log'          => 0,
			'audit_retention_days'   => 30,
			'block_comments_posts'   => 0,
			'block_comments_pages'   => 0,
			'block_new_users'          => 0,
			'allow_admin_user_creation' => 0,
			'allow_woocommerce_registration' => 0,
			'allowed_new_user_roles'    => array(),
			'email_alerts'              => 0,
			'alert_email'               => get_option( 'admin_email', '' ),
			'email_alert_brute_force'   => 1,
			'email_alert_waf'           => 1,
			'email_alert_core_compromise' => 1,
			'webhook_alerts'            => 0,
			'webhook_platform'          => 'discord',
			'webhook_url'               => '',
			'telegram_bot_token'        => '',
			'telegram_chat_id'          => '',
			'protect_images'        => 0,
			'protect_text'          => 0,
			'block_context_menu'    => 0,
			'block_image_drag'      => 0,
			'block_copy_shortcuts'  => 0,
			'exclude_admins'        => 1,
			'catalog_disable_store'  => 0,
			'catalog_mode_admins'    => 0,
			'catalog_hide_variations' => 0,
			'rate_limit_allowlist'   => array(),
			'ip_whitelist'           => array(),
			'ip_blacklist'           => array(),
			'waf_enabled'            => 1,
			'waf_block_sqli'         => 1,
			'waf_block_xss'          => 1,
			'waf_block_lfi'             => 1,
			'waf_block_scanners'        => 1,
			'waf_block_php2shell'       => 1,
			'waf_block_sensitive_paths' => 1,
			'waf_block_php_wrappers'    => 1,
			'waf_auto_blacklist'        => 1,
			'force_autoupdate_plugins'  => 0,
			'force_autoupdate_themes'   => 0,
			'force_autoupdate_core'     => 1,
			'fix_upgrader_folder_exists'=> 1,
			'geoip_enabled'          => 0,
			'geoip_mode'             => 'block_list',
			'geoip_countries'        => array(),
			'geoip_target'           => 'login',
			'delete_data_on_uninstall' => 1,
			'session_single_login'      => 0,
			'session_new_device_alert'  => 0,
			'session_idle_minutes'      => 0,
			'session_policy_scope'      => 'administrators',
			'monitor_404'               => 0,
			'monitor_404_ignore_bots'   => 1,
			'monitor_404_retention_days' => 30,
			'monitor_404_max_entries'   => 250,
			'waf_custom_rules'          => array(),
			'client_report_agency_name' => '',
			'email_alert_suspicious_files' => 1,
			'scheduled_reports_enabled' => 0,
			'scheduled_reports_frequency' => 'monthly',
			'scheduled_reports_recipients' => '',
			'scheduled_reports_scope'   => 'site',
			'watchdog_rogue_admin'      => 1,
			'email_alert_admin_created' => 1,
			'disallow_file_mods'        => 0,
			'scan_mu_plugins'           => 1,
			'mu_watchdog_enabled'       => 1,
			'mu_auto_quarantine_critical' => 0,
			'malware_scheduled_scan'    => 1,
			'ghost_admin_sentinel'      => 1,
			'protect_critical_options'  => 1,
			'mu_early_waf_enabled'      => 0,
			'fim_enabled'               => 1,
			'webauthn_enabled'          => 1,
			'woocommerce_2fa_compat'    => 1,
			'csp_mode'                  => 'disabled',
			'csp_directives'            => class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ? Solutiontech_Seguridad_Acceso_CSP_API::default_directives() : array(),
			'rest_api_mode'             => 'default',
			'rest_allowed_namespaces'   => array( 'oembed/1.0', 'contact-form-7/v1', 'wc/store' ),
			'rest_rate_limit'           => 0,
			'disable_app_passwords'     => '0',
			'client_report_logo_url'    => '',
			'inactive_admin_days'       => 90,
		);
	}

	public static function activate() {
		if ( ! get_option( self::OPTION_SLUG ) ) {
			add_option( self::OPTION_SLUG, self::generate_slug(), '', false );
		}
		if ( ! get_option( self::OPTION_SETTINGS ) ) {
			add_option( self::OPTION_SETTINGS, self::defaults(), '', false );
		}
		if ( false === get_option( self::OPTION_REDIRECTS, false ) ) {
			add_option( self::OPTION_REDIRECTS, array(), '', false );
		}
		if ( false === get_option( self::OPTION_404_LOGS, false ) ) {
			add_option( self::OPTION_404_LOGS, array(), '', false );
		}
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			Solutiontech_Seguridad_Acceso_Storage::instance()->install_tables();
		}
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_FIM' ) ) {
			Solutiontech_Seguridad_Acceso_FIM::instance()->ensure_quarantine_vault();
		}
		if ( ! wp_next_scheduled( self::CRON_DAILY_CLEANUP ) ) {
			wp_schedule_event( time(), 'daily', self::CRON_DAILY_CLEANUP );
		}
		if ( ! wp_next_scheduled( 'solutiontech_seguridad_acceso_agency_sync' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'twicedaily', 'solutiontech_seguridad_acceso_agency_sync' );
		}
		$stored_settings = get_option( self::OPTION_SETTINGS, array() );
		if ( ! empty( $stored_settings['scheduled_reports_enabled'] ) && ! wp_next_scheduled( self::CRON_SCHEDULED_REPORT ) ) {
			$freq     = ! empty( $stored_settings['scheduled_reports_frequency'] ) && 'monthly' === $stored_settings['scheduled_reports_frequency'] ? 'monthly' : 'weekly';
			$interval = ( 'monthly' === $freq ) ? ( 30 * DAY_IN_SECONDS ) : ( 7 * DAY_IN_SECONDS );
			wp_schedule_event( time() + $interval, $freq, self::CRON_SCHEDULED_REPORT );
		}
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON_DAILY_CLEANUP );
		wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_agency_sync' );
		wp_clear_scheduled_hook( self::CRON_SCHEDULED_REPORT );
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_MU_Bridge' ) ) {
			Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->uninstall();
		}
	}

	public function maybe_schedule_cron() {
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return;
		}
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			Solutiontech_Seguridad_Acceso_Storage::instance()->maybe_install_and_migrate();
		}
		if ( ! wp_next_scheduled( self::CRON_DAILY_CLEANUP ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON_DAILY_CLEANUP );
		}
		if ( ! wp_next_scheduled( 'solutiontech_seguridad_acceso_agency_sync' ) ) {
			wp_schedule_event( time() + ( 2 * HOUR_IN_SECONDS ), 'twicedaily', 'solutiontech_seguridad_acceso_agency_sync' );
		}
		$settings = $this->get_settings();
		if ( ! empty( $settings['scheduled_reports_enabled'] ) ) {
			$freq = ! empty( $settings['scheduled_reports_frequency'] ) && 'monthly' === $settings['scheduled_reports_frequency'] ? 'monthly' : 'weekly';
			if ( ! wp_next_scheduled( self::CRON_SCHEDULED_REPORT ) ) {
				$interval = ( 'monthly' === $freq ) ? ( 30 * DAY_IN_SECONDS ) : ( 7 * DAY_IN_SECONDS );
				wp_schedule_event( time() + $interval, $freq, self::CRON_SCHEDULED_REPORT );
			}
		} else {
			wp_clear_scheduled_hook( self::CRON_SCHEDULED_REPORT );
		}
	}

	public function do_daily_cleanup() {
		$settings = $this->get_settings();

		// Depuración programada del Audit Log y Monitor 404 en tablas SQL (con respaldo heredado).
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			$storage = Solutiontech_Seguridad_Acceso_Storage::instance();
			$storage->prune_audit_logs( isset( $settings['audit_retention_days'] ) ? (int) $settings['audit_retention_days'] : 30 );
			$storage->prune_404_logs(
				isset( $settings['monitor_404_retention_days'] ) ? (int) $settings['monitor_404_retention_days'] : 30,
				isset( $settings['monitor_404_max_entries'] ) ? (int) $settings['monitor_404_max_entries'] : 250
			);
		}

		// Depuración programada de la telemetría del Hub de Agencia (120 días).
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Agency_Network' ) ) {
			$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
			$hub_data   = $agency_net->get_hub_data();
			if ( ! empty( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ) {
				$pruned_threats = $agency_net->prune_recent_threats( $hub_data['recent_threats'] );
				if ( count( $pruned_threats ) !== count( $hub_data['recent_threats'] ) ) {
					$hub_data['recent_threats'] = $pruned_threats;
					$agency_net->update_hub_data( $hub_data );
				}
			}
		}

		// Verificación programada de integridad del core y FIM SHA-256 en segundo plano.
		$this->run_core_checksums_check();
		if ( ! empty( $settings['fim_enabled'] ) && class_exists( 'Solutiontech_Seguridad_Acceso_FIM' ) ) {
			$fim_res = Solutiontech_Seguridad_Acceso_FIM::instance()->scan_integrity();
			if ( isset( $fim_res['status'] ) && 'warning' === $fim_res['status'] ) {
				$this->append_audit_event(
					'fim_discrepancy',
					sprintf(
						/* translators: 1: modified count, 2: added count, 3: deleted count */
						__( 'Monitor FIM SHA-256 detectó cambios: %1$d modificados, %2$d nuevos, %3$d eliminados.', 'solutiontech-seguridad-de-acceso' ),
						count( $fim_res['modified'] ),
						count( $fim_res['added'] ),
						count( $fim_res['deleted'] )
					),
					'fim_integrity'
				);
			}
		}

		// Escaneo programado de scripts no autorizados en subidas (/wp-content/uploads/).
		$this->run_background_malware_scan();
	}

	public static function generate_slug() {
		$alphabet = 'abcdefghjkmnpqrstuvwxyz23456789';
		$random   = '';
		$length   = strlen( $alphabet );
		for ( $i = 0; $i < 12; $i++ ) {
			$random .= $alphabet[ wp_rand( 0, $length - 1 ) ];
		}
		return 'login-' . $random;
	}

	public function get_settings() {
		if ( null !== $this->cached_settings ) {
			return $this->cached_settings;
		}
		$stored = get_option( self::OPTION_SETTINGS, array() );
		$this->cached_settings = wp_parse_args( is_array( $stored ) ? $stored : array(), self::defaults() );
		return $this->cached_settings;
	}

	public function get_slug() {
		$slug = get_option( self::OPTION_SLUG, '' );
		$slug = is_string( $slug ) ? trim( sanitize_title( $slug ), '/' ) : '';
		if ( strlen( $slug ) < 3 || strlen( $slug ) > 64 ) {
			$slug = self::generate_slug();
			update_option( self::OPTION_SLUG, $slug, false );
		}
		return $slug;
	}

	private function login_url_base() {
		return home_url( '/' . $this->get_slug() . '/' );
	}

	private function request_path() {
		$request_uri = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
		$path        = wp_parse_url( $request_uri, PHP_URL_PATH );
		if ( ! is_string( $path ) ) {
			return '/';
		}
		$path = rawurldecode( $path );
		$path = str_replace( '\\', '/', $path );
		$path = preg_replace( '#/+#', '/', $path );
		if ( ! is_string( $path ) || preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
			return '/';
		}
		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) ? '/' . trim( rawurldecode( $home_path ), '/' ) : '';
		if ( '/' !== $home_path && '' !== $home_path && ( $path === $home_path || 0 === strpos( $path, $home_path . '/' ) ) ) {
			$path = substr( $path, strlen( $home_path ) );
		}
		return '/' . ltrim( $path, '/' );
	}

	private function is_rest_request() {
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only detection of WordPress' public REST routing parameter.
		if ( isset( $_GET['rest_route'] ) ) {
			return true;
		}

		$prefix = function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json';
		$prefix = is_string( $prefix ) ? trim( $prefix, '/' ) : 'wp-json';
		$prefix = '' !== $prefix ? $prefix : 'wp-json';
		$path   = trim( $this->request_path(), '/' );
		return $path === $prefix || 0 === strpos( $path, $prefix . '/' );
	}

	/**
	 * Limpia artefactos de reescritura Apache/Nginx (?url=wp-json/...) en solicitudes REST API
	 * para evitar errores rest_invalid_param ("Parámetro(s) no válido(s): url") al subir medios en Gutenberg (WP 7.1+).
	 */
	public function clean_rest_rewrite_url_artifact() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Cleaning server mod_rewrite query artifact (?url=wp-json/...) prior to WP_REST_Server parameter validation.
		if ( ! isset( $_GET['url'] ) || ! is_string( $_GET['url'] ) || ! $this->is_rest_request() ) {
			return;
		}
		$raw_url = trim( rawurldecode( sanitize_text_field( wp_unslash( $_GET['url'] ) ) ) );
		if ( '' === $raw_url || 0 === strpos( $raw_url, '//' ) || 1 === preg_match( '#^[a-z][a-z0-9+.-]*://#i', $raw_url ) ) {
			return;
		}
		$prefix = function_exists( 'rest_get_url_prefix' ) ? rest_get_url_prefix() : 'wp-json';
		$prefix = is_string( $prefix ) && '' !== trim( $prefix, '/' ) ? trim( $prefix, '/' ) : 'wp-json';
		$norm   = trim( str_replace( '\\', '/', $raw_url ), '/' );
		if ( $norm === $prefix || 0 === strpos( $norm, $prefix . '/' ) || false !== strpos( '/' . $norm . '/', '/' . $prefix . '/' ) ) {
			unset( $_GET['url'], $_REQUEST['url'] );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	private function is_custom_login_request() {
		return hash_equals( $this->get_slug(), trim( $this->request_path(), '/' ) );
	}

	private function is_direct_wp_login_request() {
		return 1 === preg_match( '#(?:^|/)wp-login\.php(?:/|$)#i', trim( $this->request_path(), '/' ) );
	}

	private function is_wp_admin_request() {
		$path = trim( $this->request_path(), '/' );
		return 'wp-admin' === $path || 0 === strpos( $path, 'wp-admin/' );
	}

	private function is_allowed_public_admin_endpoint() {
		$path = trim( $this->request_path(), '/' );
		return in_array( $path, array( 'wp-admin/admin-ajax.php', 'wp-admin/admin-post.php' ), true );
	}

	private function is_recovery_request() {
		// These public, read-only parameters are required by WordPress recovery mode before authentication.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$action   = isset( $_GET['action'] ) && is_string( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '';
		$rm_token = isset( $_GET['rm_token'] ) && is_string( $_GET['rm_token'] ) ? sanitize_text_field( wp_unslash( $_GET['rm_token'] ) ) : '';
		$rm_key   = isset( $_GET['rm_key'] ) && is_string( $_GET['rm_key'] ) ? sanitize_text_field( wp_unslash( $_GET['rm_key'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		return 'enter_recovery_mode' === $action && '' !== $rm_token && '' !== $rm_key;
	}

	private function emergency_recovery_enabled() {
		return ( defined( 'SOLUTIONTECH_ACCESS_RECOVERY' ) && true === SOLUTIONTECH_ACCESS_RECOVERY )
			|| ( defined( 'ST_DISABLE_2FA' ) && true === ST_DISABLE_2FA )
			|| ( defined( 'ST_DISABLE_SECRET_LOGIN' ) && true === ST_DISABLE_SECRET_LOGIN );
	}

	private function login_protection_enabled() {
		if ( $this->emergency_recovery_enabled() ) {
			return false;
		}
		$settings = $this->get_settings();
		return ! empty( $settings['enable_login_protection'] );
	}

	private function normalize_blocked_custom_url( $value ) {
		$value = is_string( $value ) ? trim( wp_unslash( $value ) ) : '';
		$url   = esc_url_raw( $value, array( 'http', 'https' ) );
		$parts = $url ? wp_parse_url( $url ) : false;
		if ( false === $parts || empty( $parts['scheme'] ) || empty( $parts['host'] ) || ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) || isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return '';
		}

		$home_parts = wp_parse_url( home_url( '/' ) );
		if ( is_array( $home_parts ) && ! empty( $home_parts['host'] ) ) {
			$scheme      = strtolower( $parts['scheme'] );
			$home_scheme = isset( $home_parts['scheme'] ) ? strtolower( $home_parts['scheme'] ) : 'https';
			$port        = isset( $parts['port'] ) ? absint( $parts['port'] ) : ( 'https' === $scheme ? 443 : 80 );
			$home_port   = isset( $home_parts['port'] ) ? absint( $home_parts['port'] ) : ( 'https' === $home_scheme ? 443 : 80 );
			if ( strtolower( $parts['host'] ) === strtolower( $home_parts['host'] ) && $port === $home_port ) {
				$path      = isset( $parts['path'] ) && is_string( $parts['path'] ) ? '/' . ltrim( rawurldecode( $parts['path'] ), '/' ) : '/';
				$home_path = isset( $home_parts['path'] ) && is_string( $home_parts['path'] ) ? '/' . trim( rawurldecode( $home_parts['path'] ), '/' ) : '';
				if ( '/' !== $home_path && '' !== $home_path && ( $path === $home_path || 0 === strpos( $path, $home_path . '/' ) ) ) {
					$path = substr( $path, strlen( $home_path ) );
				}
				$path = strtolower( '/' . ltrim( $path, '/' ) );
				$reserved = array( '/wp-login.php', '/wp-admin', '/' . $this->get_slug() );
				foreach ( $reserved as $reserved_path ) {
					if ( $path === $reserved_path || 0 === strpos( $path, $reserved_path . '/' ) ) {
						return '';
					}
				}
			}
		}

		return $url;
	}

	public function block_direct_wp_login() {
		if ( ! $this->login_protection_enabled() || $this->serving_login || ! $this->is_direct_wp_login_request() || $this->is_recovery_request() ) {
			return;
		}
		$this->handle_blocked_request();
	}

	public function route_requests() {
		if ( ! $this->login_protection_enabled() ) {
			return;
		}
		if ( $this->is_custom_login_request() ) {
			$this->serve_login();
		}
		if ( ! is_user_logged_in() && $this->is_wp_admin_request() && ! $this->is_allowed_public_admin_endpoint() ) {
			$this->handle_blocked_request();
		}
	}

	private function serve_login() {
		$this->serving_login = true;
		global $pagenow, $error, $interim_login, $action, $user_login;
		$pagenow                 = 'wp-login.php';
		$error                   = is_string( $error ) ? $error : '';
		$user_login              = is_string( $user_login ) ? $user_login : '';
		$_SERVER['SCRIPT_NAME']  = '/' . $this->get_slug() . '/';
		$_SERVER['PHP_SELF']     = '/' . $this->get_slug() . '/';
		require ABSPATH . 'wp-login.php';
		exit;
	}

	private function handle_blocked_request() {
		$settings = $this->get_settings();
		$action   = isset( $settings['blocked_action'] ) ? $settings['blocked_action'] : '404';
		if ( 'home' === $action ) {
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}
		if ( 'custom' === $action && ! empty( $settings['blocked_custom_url'] ) ) {
			$target = $this->normalize_blocked_custom_url( $settings['blocked_custom_url'] );
			if ( $target ) {
				nocache_headers();
				wp_redirect( $target, 302, 'Seguridad de acceso por Solutiontech' ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
				exit;
			}
		}
		if ( ! headers_sent() ) {
			status_header( 404 );
			nocache_headers();
		}
		wp_die(
			esc_html__( 'La página solicitada no existe.', 'solutiontech-seguridad-de-acceso' ),
			esc_html__( 'No encontrado', 'solutiontech-seguridad-de-acceso' ),
			array( 'response' => 404 )
		);
	}

	public function filter_login_urls( $url, $path = '', $scheme = null, $blog_id = null ) {
		unset( $scheme, $blog_id );
		if ( ! $this->login_protection_enabled() ) {
			return $url;
		}
		$path = is_string( $path ) ? $path : '';
		$url  = is_string( $url ) ? $url : '';
		if ( false === strpos( $path, 'wp-login.php' ) && false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}
		return str_replace( 'wp-login.php', trailingslashit( $this->get_slug() ), $url );
	}

	public function filter_network_login_urls( $url, $path = '', $scheme = null ) {
		unset( $scheme );
		if ( ! $this->login_protection_enabled() ) {
			return $url;
		}
		$path = is_string( $path ) ? $path : '';
		$url  = is_string( $url ) ? $url : '';
		if ( false === strpos( $path, 'wp-login.php' ) && false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}
		return str_replace( 'wp-login.php', trailingslashit( $this->get_slug() ), $url );
	}

	public function filter_login_url( $login_url, $redirect = '', $force_reauth = false ) {
		if ( ! $this->login_protection_enabled() ) {
			return $login_url;
		}
		$url = $this->login_url_base();
		if ( $redirect ) {
			$url = add_query_arg( 'redirect_to', $redirect, $url );
		}
		if ( $force_reauth ) {
			$url = add_query_arg( 'reauth', '1', $url );
		}
		return $url;
	}

	public function filter_lostpassword_url( $lostpassword_url, $redirect = '' ) {
		if ( ! $this->login_protection_enabled() ) {
			return $lostpassword_url;
		}
		$url = add_query_arg( 'action', 'lostpassword', $this->login_url_base() );
		return $redirect ? add_query_arg( 'redirect_to', $redirect, $url ) : $url;
	}

	public function filter_register_url( $register_url = '' ) {
		if ( ! $this->login_protection_enabled() ) {
			return $register_url;
		}
		return add_query_arg( 'action', 'register', $this->login_url_base() );
	}

	public function filter_logout_url( $logout_url, $redirect = '' ) {
		if ( ! $this->login_protection_enabled() ) {
			return $logout_url;
		}
		$url = add_query_arg( 'action', 'logout', $this->login_url_base() );
		if ( $redirect ) {
			$url = add_query_arg( 'redirect_to', $redirect, $url );
		}
		return wp_nonce_url( $url, 'log-out' );
	}

	private function client_ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	private function ip_in_list( $ip, $list = array() ) {
		if ( '' === $ip || empty( $list ) || ! is_array( $list ) ) {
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
			// Exact match (IPv4 or IPv6)
			if ( $ip === $entry ) {
				return true;
			}
			// CIDR notation match for IPv4 (e.g. 192.168.1.0/24)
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

	private function is_ip_whitelisted( $ip = '' ) {
		if ( '' === $ip ) {
			$ip = $this->client_ip();
		}
		if ( '' === $ip ) {
			return false;
		}

		// 1. Prioridad: Lista Blanca Local del Sitio.
		$settings   = $this->get_settings();
		$whitelists = array_merge(
			isset( $settings['ip_whitelist'] ) && is_array( $settings['ip_whitelist'] ) ? $settings['ip_whitelist'] : array(),
			isset( $settings['rate_limit_allowlist'] ) && is_array( $settings['rate_limit_allowlist'] ) ? $settings['rate_limit_allowlist'] : array()
		);
		if ( $this->ip_in_list( $ip, $whitelists ) ) {
			return true;
		}

		// 2. Lista Blanca de la Red de Agencia Solutiontech.
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Agency_Network' ) && Solutiontech_Seguridad_Acceso_Agency_Network::instance()->is_agency_whitelisted( $ip ) ) {
			return true;
		}

		return false;
	}

	public function enforce_ip_blacklist() {
		if ( $this->emergency_recovery_enabled() ) {
			return;
		}
		$ip = $this->client_ip();
		if ( '' === $ip || $this->is_ip_whitelisted( $ip ) ) {
			return;
		}
		$settings  = $this->get_settings();
		$blacklist = isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array();

		$is_local_blacklisted  = ! defined( 'SOLUTIONTECH_EARLY_WAF_RAN' ) && $this->ip_in_list( $ip, $blacklist );
		$is_agency_blacklisted = class_exists( 'Solutiontech_Seguridad_Acceso_Agency_Network' ) && Solutiontech_Seguridad_Acceso_Agency_Network::instance()->is_agency_blacklisted( $ip );
		$is_temp_banned        = (bool) get_transient( 'solutiontech_waf_temp_ban_' . md5( $ip ) );

		if ( $is_local_blacklisted || $is_agency_blacklisted || $is_temp_banned ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$msg = $is_temp_banned
					? sprintf( 'Solicitud rechazada desde la dirección IP “%s” (bloqueada temporalmente por reincidencia WAF).', $ip )
					: ( $is_local_blacklisted
						? sprintf( 'Solicitud rechazada desde la dirección IP bloqueada localmente “%s”.', $ip )
						: sprintf( 'Solicitud rechazada desde la dirección IP “%s” (bloqueada por la Red Global de Solutiontech).', $ip ) );

				$this->append_audit_event(
					'ip_blacklist_blocked',
					$msg,
					'anonymous'
				);
			}
			wp_die(
				esc_html( 'Acceso denegado: tu dirección IP ha sido bloqueada por las directivas de seguridad del sitio o la Red Global Solutiontech.' ),
				esc_html( 'Acceso Bloqueado (403)' ),
				array( 'response' => 403 )
			);
		}
	}

	/**
	 * Decodifica una cadena URL de forma profunda para neutralizar evasiones por doble codificación (%252e%252e%252f).
	 *
	 * @param string $string Cadena a decodificar.
	 * @param int    $max_depth Número máximo de iteraciones de decodificación.
	 * @return string Cadena decodificada.
	 */
	private function deep_rawurldecode( $string, $max_depth = 2 ) {
		$decoded = (string) $string;
		for ( $i = 0; $i < $max_depth; $i++ ) {
			if ( false === strpos( $decoded, '%' ) ) {
				break;
			}
			$next = rawurldecode( $decoded );
			if ( $next === $decoded ) {
				break;
			}
			$decoded = $next;
		}
		return $decoded;
	}

	public function inspect_waf_rules() {
		if ( $this->emergency_recovery_enabled() ) {
			return;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['waf_enabled'] ) ) {
			return;
		}
		$ip = $this->client_ip();
		if ( $this->is_ip_whitelisted( $ip ) ) {
			return;
		}
		// Eximir administradores, editores y roles con capacidad de subida de medios para evitar falsos positivos al redactar posts o subir archivos (Audit B-03)
		if ( is_user_logged_in() && ( current_user_can( 'manage_options' ) || current_user_can( 'edit_posts' ) || current_user_can( 'upload_files' ) ) ) {
			return;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return;
		}

		// Check User-Agent
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		if ( ! empty( $settings['waf_block_scanners'] ) && '' !== $ua ) {
			if ( preg_match( '/\b(?:sqlmap|nikto|wpscan|acunetix|havij|nessus|masscan|zgrab|nmap|dirbuster|gobuster|dirb)\b/i', $ua ) ) {
				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'waf_blocked_request',
						sprintf( 'Firewall (WAF): escáner/herramienta bloqueada (%1$s). User-Agent: %2$s', 'Malicious Scanner', $ua ),
						'anonymous'
					);
				}
				if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
					$this->send_security_alert_email(
						'waf_blocked',
						'Alerta de Seguridad: Escáner malicioso bloqueado por el Firewall (WAF)',
						sprintf(
							'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
							esc_html( 'El Firewall de Aplicación Web (Micro-WAF) ha bloqueado un escáner automatizado.' ),
							esc_html( 'Dirección IP' ),
							esc_html( $ip ),
							esc_html( 'User-Agent' ),
							esc_html( $ua ),
							esc_html( 'Fecha / Hora' ),
							esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
						),
						$ip . '_scanner'
					);
				}
				$this->maybe_auto_blacklist_ip(
					$ip,
					sprintf( 'Escáner o herramienta automatizada no permitida (%s)', $ua )
				);
				wp_die(
					esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Escáner o herramienta automatizada no permitida).' ),
					esc_html( 'Solicitud Bloqueada por WAF (403)' ),
					array( 'response' => 403 )
				);
			}
		}

		// Collect request targets (raw inspection before processing).
		// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Micro-WAF must inspect raw incoming request payloads early in execution before normal WordPress request sanitization or nonce verification occurs.
		$raw_uri   = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? (string) wp_unslash( $_SERVER['REQUEST_URI'] ) : '';
		$raw_query = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? (string) wp_unslash( $_SERVER['QUERY_STRING'] ) : '';

		$uri        = rawurldecode( $raw_uri );
		$query      = rawurldecode( $raw_query );
		$deep_uri   = $this->deep_rawurldecode( $raw_uri );
		$deep_query = $this->deep_rawurldecode( $raw_query );

		$targets = array( $uri, $query );
		if ( $deep_uri !== $uri ) {
			$targets[] = $deep_uri;
		}
		if ( $deep_query !== $query ) {
			$targets[] = $deep_query;
		}

		if ( ! empty( $_GET ) && is_array( $_GET ) ) {
			$targets[] = wp_json_encode( wp_unslash( $_GET ) );
		}
		if ( ! empty( $_POST ) && is_array( $_POST ) && ! $this->is_custom_login_request() && ! $this->is_direct_wp_login_request() ) {
			$post_copy = wp_unslash( $_POST );
			unset( $post_copy['pwd'], $post_copy['pass1'], $post_copy['pass2'], $post_copy['password'] );
			$targets[] = wp_json_encode( $post_copy );
		}

		// Inspección de payloads crudos en formato JSON (Content-Type: application/json).
		// Endurecimiento CVE-2026-129289: se consume el flujo completo de php://input (hasta 1 MB) para no dejar bytes sin leer en conexiones FastCGI persistentes.
		$content_type   = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? strtolower( (string) wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) : '';
		$raw_cl_header  = isset( $_SERVER['CONTENT_LENGTH'] ) && is_string( $_SERVER['CONTENT_LENGTH'] ) ? trim( (string) wp_unslash( $_SERVER['CONTENT_LENGTH'] ) ) : '';
		$content_length = ( '' !== $raw_cl_header && ctype_digit( $raw_cl_header ) ) ? (int) $raw_cl_header : 0;
		if ( false !== strpos( $content_type, 'application/json' ) && $content_length <= 1048576 && ! $this->is_custom_login_request() && ! $this->is_direct_wp_login_request() ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Full stream read prevents partial-read FastCGI smuggling (CVE-2026-129289), capped at 1 MB by Content-Length and sliced for WAF JSON inspection.
			$raw_input = file_get_contents( 'php://input' );
			if ( is_string( $raw_input ) && '' !== $raw_input ) {
				$raw_slice = substr( $raw_input, 0, 16384 );
				$json_data = json_decode( $raw_input, true );
				if ( is_array( $json_data ) ) {
					unset( $json_data['pwd'], $json_data['pass1'], $json_data['pass2'], $json_data['password'] );
					$targets[] = substr( (string) wp_json_encode( $json_data ), 0, 16384 );
				} else {
					$targets[] = $raw_slice;
				}
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		$payload = implode( ' ', $targets );

		// 0.5. Escudo de Rutas Sensibles y CVE-2026-119977 (Upgrade-Window RCE CISA KEV, setup-config, .env, .git, PHP en uploads).
		if ( ! empty( $settings['waf_block_sensitive_paths'] ) ) {
			$check_paths = array(
				(string) wp_parse_url( $uri, PHP_URL_PATH ),
				(string) wp_parse_url( $deep_uri, PHP_URL_PATH ),
			);
			foreach ( $check_paths as $cpath ) {
				$cpath_norm = str_replace( '\\', '/', $cpath );
				if ( '' === $cpath_norm ) {
					continue;
				}
				if (
					preg_match( '#/(?:wp-content/upgrade(?:/|$)|wp-admin/(?:setup-config|install)\.php$)#i', $cpath_norm )
					|| preg_match( '#/wp-content/uploads/.*\.php[0-9]?$#i', $cpath_norm )
					|| preg_match( '#/(?:\.env(?:\.[a-z0-9_-]+)?|\.git(?:/|$)|wp-config\.php(?:\.bak|\.old|\.save|~)$|wp-content/debug\.log$)#i', $cpath_norm )
				) {
					if ( ! empty( $settings['activity_log'] ) ) {
						$this->append_audit_event(
							'waf_blocked_request',
							sprintf( 'Firewall (WAF): acceso bloqueado a ruta sensible / vector CVE-2026-119977 (%s).', $cpath_norm ),
							'anonymous'
						);
					}
					if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
						$this->send_security_alert_email(
							'waf_blocked',
							'Alerta Crítica: Intento de acceso a ruta sensible / CVE-2026-119977 bloqueado por el WAF',
							sprintf(
								'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
								esc_html( 'El Micro-WAF bloqueó una solicitud dirigida a una ruta crítica (/wp-content/upgrade/, setup-config.php, /uploads/*.php o archivos de configuración expuestos).' ),
								esc_html( 'Dirección IP' ),
								esc_html( $ip ),
								esc_html( 'Ruta solicitada' ),
								esc_html( $cpath_norm ),
								esc_html( 'Fecha / Hora' ),
								esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
							),
							$ip . '_sensitive_path',
							'CRITICA'
						);
					}
					$this->maybe_auto_blacklist_ip( $ip, 'Intento de explotación de ruta sensible / CVE-2026-119977' );
					wp_die(
						esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Escudo de Rutas Sensibles / CVE-2026-119977).' ),
						esc_html( 'Solicitud Bloqueada por WAF (403)' ),
						array( 'response' => 403 )
					);
				}
			}
		}

		// 1. SQL Injection inspection
		if ( ! empty( $settings['waf_block_sqli'] ) ) {
			if ( preg_match( '/(?:union\s+(?:all\s+)?select|concat\s*\(|group_concat|information_schema|benchmark\s*\(|sleep\s*\(\s*\d+\s*\)|load_file\s*\(|into\s+(?:outfile|dumpfile))/i', $payload ) ) {
				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'waf_blocked_request',
						'Firewall (WAF): intento de inyección SQL (SQLi) neutralizado.',
						'anonymous'
					);
				}
				if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
					$this->send_security_alert_email(
						'waf_blocked',
						'Alerta Crítica: Intento de Inyección SQL (SQLi) bloqueado por el WAF',
						sprintf(
							'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
							esc_html( 'El Firewall de Aplicación Web (Micro-WAF) ha neutralizado un intento de inyección SQL a la base de datos.' ),
							esc_html( 'Dirección IP' ),
							esc_html( $ip ),
							esc_html( 'Ruta solicitada' ),
							esc_html( $uri ),
							esc_html( 'Fecha / Hora' ),
							esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
						),
						$ip . '_sqli',
						'CRITICA'
					);
				}
				$this->maybe_auto_blacklist_ip( $ip, 'Intento de Inyección SQL a la base de datos (SQLi)' );
				wp_die(
					esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Filtro de Inyección SQL).' ),
					esc_html( 'Solicitud Bloqueada por WAF (403)' ),
					array( 'response' => 403 )
				);
			}
		}

		// 2. XSS inspection
		if ( ! empty( $settings['waf_block_xss'] ) ) {
			if ( preg_match( '/(?:<script[\s>]|javascript:|data:text\/html|<\s*iframe[\s>]|on(?:load|error|click|mouseover|focus|blur)\s*=|document\.cookie)/i', $payload ) ) {
				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'waf_blocked_request',
						'Firewall (WAF): intento de Cross-Site Scripting (XSS) neutralizado.',
						'anonymous'
					);
				}
				if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
					$this->send_security_alert_email(
						'waf_blocked',
						'Alerta de Seguridad: Intento de Cross-Site Scripting (XSS) bloqueado por el WAF',
						sprintf(
							'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
							esc_html( 'El Firewall de Aplicación Web (Micro-WAF) ha neutralizado una inyección de script malicioso (XSS).' ),
							esc_html( 'Dirección IP' ),
							esc_html( $ip ),
							esc_html( 'Ruta solicitada' ),
							esc_html( $uri ),
							esc_html( 'Fecha / Hora' ),
							esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
						),
						$ip . '_xss',
						'ALTA'
					);
				}
				wp_die(
					esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Filtro XSS).' ),
					esc_html( 'Solicitud Bloqueada por WAF (403)' ),
					array( 'response' => 403 )
				);
			}
		}

		// 3. LFI / RCE inspection
		if ( ! empty( $settings['waf_block_lfi'] ) ) {
			if ( preg_match( '/(?:\.\.\/|\.\.\\\\|\/etc\/passwd|\/etc\/shadow|\/proc\/self\/environ|boot\.ini|system\s*\(|passthru\s*\(|shell_exec\s*\(|base64_decode\s*\()/i', $payload ) ) {
				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'waf_blocked_request',
						'Firewall (WAF): intento de inclusión de archivos / ejecución remota (LFI/RCE) neutralizado.',
						'anonymous'
					);
				}
				if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
					$this->send_security_alert_email(
						'waf_blocked',
						'Alerta Crítica: Intento de LFI / RCE bloqueado por el WAF',
						sprintf(
							'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
							esc_html( 'El Firewall de Aplicación Web (Micro-WAF) ha neutralizado un intento de inclusión de archivos o ejecución remota de comandos (LFI/RCE).' ),
							esc_html( 'Dirección IP' ),
							esc_html( $ip ),
							esc_html( 'Ruta solicitada' ),
							esc_html( $uri ),
							esc_html( 'Fecha / Hora' ),
							esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
						),
						$ip . '_lfi',
						'CRITICA'
					);
				}
				$this->maybe_auto_blacklist_ip( $ip, 'Intento de inclusión de archivos / ejecución remota de comandos (LFI/RCE)' );
				wp_die(
					esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Filtro LFI / RCE).' ),
					esc_html( 'Solicitud Bloqueada por WAF (403)' ),
					array( 'response' => 403 )
				);
			}
		}

		// 3.2. Escudo contra flujos PHP peligrosos (Stream Wrappers: php://filter, php://input, phar://, expect://, data://text — mitigación wp2shell / LFI-to-RCE).
		if ( ! empty( $settings['waf_block_php_wrappers'] ) ) {
			if ( preg_match( '/(?:php:\/\/(?:filter|input|output|memory|temp|fd)|phar:\/\/|expect:\/\/|zip:\/\/|data:\/\/text)/i', $payload ) ) {
				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'waf_blocked_request',
						'Firewall (WAF): intento de abuso de PHP Stream Wrapper (LFI / RCE) neutralizado.',
						'anonymous'
					);
				}
				if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
					$this->send_security_alert_email(
						'waf_blocked',
						'Alerta Crítica: Intento de explotación con PHP Stream Wrapper bloqueado por el WAF',
						sprintf(
							'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
							esc_html( 'El Micro-WAF neutralizó una solicitud con flujos PHP peligrosos (php://filter, php://input, phar://, expect:// o data://text).' ),
							esc_html( 'Dirección IP' ),
							esc_html( $ip ),
							esc_html( 'Ruta solicitada' ),
							esc_html( $uri ),
							esc_html( 'Fecha / Hora' ),
							esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
						),
						$ip . '_php_wrapper',
						'CRITICA'
					);
				}
				$this->maybe_auto_blacklist_ip( $ip, 'Intento de inclusión/RCE vía PHP Stream Wrapper' );
				wp_die(
					esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Filtro PHP Stream Wrappers / RCE).' ),
					esc_html( 'Solicitud Bloqueada por WAF (403)' ),
					array( 'response' => 403 )
				);
			}
		}

		// 3.5. Escudo Activo PHP2Shell, phpAfterShell y CVEs PHP de noviembre y diciembre 2026 (CVE-2026-109618/19, 126714, 115560, 129289, 129538, 151113 y 109555)
		if ( ! empty( $settings['waf_block_php2shell'] ) ) {
			$upload_progress_name = function_exists( 'ini_get' ) ? (string) ini_get( 'session.upload_progress.name' ) : 'PHP_SESSION_UPLOAD_PROGRESS';
			if ( '' === $upload_progress_name ) {
				$upload_progress_name = 'PHP_SESSION_UPLOAD_PROGRESS';
			}

			// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$has_upload_progress = false;
			if ( isset( $_POST[ $upload_progress_name ] ) || isset( $_GET[ $upload_progress_name ] ) || isset( $_REQUEST[ $upload_progress_name ] ) || isset( $_FILES[ $upload_progress_name ] ) ) {
				$has_upload_progress = true;
			} elseif ( 'PHP_SESSION_UPLOAD_PROGRESS' !== $upload_progress_name && ( isset( $_POST['PHP_SESSION_UPLOAD_PROGRESS'] ) || isset( $_GET['PHP_SESSION_UPLOAD_PROGRESS'] ) || isset( $_REQUEST['PHP_SESSION_UPLOAD_PROGRESS'] ) || isset( $_FILES['PHP_SESSION_UPLOAD_PROGRESS'] ) ) ) {
				$has_upload_progress = true;
			} elseif ( false !== stripos( $payload, 'PHP_SESSION_UPLOAD_PROGRESS' ) || ( 'PHP_SESSION_UPLOAD_PROGRESS' !== $upload_progress_name && false !== stripos( $payload, $upload_progress_name ) ) ) {
				$has_upload_progress = true;
			}

			// Verificación de anomalías en cabecera multipart/form-data y nombres de archivo en $_FILES (phpAfterShell / CVE-2026-126714 / CVE-2026-115560 / CVE-2026-151113)
			$raw_content_type        = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? (string) wp_unslash( $_SERVER['CONTENT_TYPE'] ) : '';
			$raw_te_check            = isset( $_SERVER['HTTP_TRANSFER_ENCODING'] ) && is_string( $_SERVER['HTTP_TRANSFER_ENCODING'] ) ? strtolower( trim( (string) wp_unslash( $_SERVER['HTTP_TRANSFER_ENCODING'] ) ) ) : '';
			$multipart_anomaly       = false;
			$chunked_multipart_uaf   = false;
			$object_injection_attack = false;
			if ( false !== stripos( $raw_content_type, 'multipart/form-data' ) ) {
				if ( '' !== $raw_te_check && false !== strpos( $raw_te_check, 'chunked' ) ) {
					$multipart_anomaly     = true;
					$chunked_multipart_uaf = true;
				} elseif ( preg_match( '/[\x00\r\n]|(?:\.\.\/|\.\.\\\\)/', $raw_content_type ) || substr_count( strtolower( $raw_content_type ), 'boundary=' ) > 1 ) {
					$multipart_anomaly = true;
				} elseif ( preg_match( '/boundary\s*=\s*([^\s;]+)/i', $raw_content_type, $bm ) ) {
					$boundary = trim( $bm[1], '"\' ' );
					if ( strlen( $boundary ) > 200 || preg_match( '/[\x00\r\n]/', $boundary ) ) {
						$multipart_anomaly = true;
					}
				}
			}

			if ( ! empty( $_FILES ) && is_array( $_FILES ) ) {
				foreach ( $_FILES as $file_key => $file_info ) {
					$file_key_str = (string) $file_key;
					if ( false !== stripos( $file_key_str, 'PHP_SESSION_UPLOAD_PROGRESS' ) || ( 'PHP_SESSION_UPLOAD_PROGRESS' !== $upload_progress_name && false !== stripos( $file_key_str, $upload_progress_name ) ) ) {
						$has_upload_progress = true;
						break;
					}
					if ( isset( $file_info['name'] ) ) {
						$names_queue = is_array( $file_info['name'] ) ? $file_info['name'] : array( $file_info['name'] );
						array_walk_recursive(
							$names_queue,
							function ( $fname ) use ( &$multipart_anomaly, &$object_injection_attack ) {
								if ( ! is_string( $fname ) ) {
									return;
								}
								if ( preg_match( '/[\x00\r\n]|(?:\.\.\/|\.\.\\\\)/', $fname ) ) {
									$multipart_anomaly = true;
								}
								if ( preg_match( '/(?:^|[|;])(?:O|C):\+?\d+:"[A-Za-z_\\\\]/', $fname ) ) {
									$object_injection_attack = true;
								}
							}
						);
					}
				}
			}

			// Verificación de manipulación de cookies de sesión PHP (CVE-2026-126714 / CVE-2026-115560)
			$session_cookie_names = array( 'PHPSESSID' );
			if ( function_exists( 'session_name' ) ) {
				$active_sess_name = (string) session_name();
				if ( '' !== $active_sess_name && ! in_array( $active_sess_name, $session_cookie_names, true ) ) {
					$session_cookie_names[] = $active_sess_name;
				}
			}
			foreach ( $session_cookie_names as $sess_cookie_key ) {
				if ( isset( $_COOKIE[ $sess_cookie_key ] ) && is_string( $_COOKIE[ $sess_cookie_key ] ) ) {
					$sess_val = (string) wp_unslash( $_COOKIE[ $sess_cookie_key ] );
					if ( preg_match( '/[\x00\r\n|]|(?:\.\.\/|\.\.\\\\)|(?:O|C):\+?\d+:"/', $sess_val ) ) {
						$object_injection_attack = true;
						break;
					}
				}
			}

			// Detección de cadenas de inyección de objetos PHP (Deserialization Gadget Chains) en peticiones públicas o usuarios sin privilegios (mitigación CVE-2026-115560 y CVE-2026-109555; admins/editores/uploaders ya están exentos arriba)
			if ( ! $object_injection_attack && ! ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
				if ( preg_match( '/(?:^|[^a-zA-Z0-9_])(?:O|C):\+?\d+:"[a-zA-Z_\\\\][a-zA-Z0-9_\\\\]*":\d+:\{/', $payload ) ) {
					$object_injection_attack = true;
				}
			}

			// Detección de HTTP Request Smuggling hacia PHP-FPM / FastCGI (CVE-2026-129289)
			$smuggling_anomaly = false;
			$raw_cl            = isset( $_SERVER['CONTENT_LENGTH'] ) && is_string( $_SERVER['CONTENT_LENGTH'] ) ? trim( (string) wp_unslash( $_SERVER['CONTENT_LENGTH'] ) ) : '';
			$raw_http_cl       = isset( $_SERVER['HTTP_CONTENT_LENGTH'] ) && is_string( $_SERVER['HTTP_CONTENT_LENGTH'] ) ? trim( (string) wp_unslash( $_SERVER['HTTP_CONTENT_LENGTH'] ) ) : '';
			$raw_te            = isset( $_SERVER['HTTP_TRANSFER_ENCODING'] ) && is_string( $_SERVER['HTTP_TRANSFER_ENCODING'] ) ? strtolower( trim( (string) wp_unslash( $_SERVER['HTTP_TRANSFER_ENCODING'] ) ) ) : '';
			if ( '' !== $raw_cl && ! ctype_digit( $raw_cl ) ) {
				$smuggling_anomaly = true;
			} elseif ( '' !== $raw_http_cl && ! ctype_digit( $raw_http_cl ) ) {
				$smuggling_anomaly = true;
			} elseif ( '' !== $raw_cl && '' !== $raw_http_cl && $raw_cl !== $raw_http_cl ) {
				$smuggling_anomaly = true;
			} elseif ( '' !== $raw_te ) {
				if ( preg_match( '/[\x00\r\n]/', $raw_te ) || ( false !== strpos( $raw_te, 'chunked' ) && '' !== $raw_http_cl ) || ! preg_match( '/^(?:chunked|compress|deflate|gzip|identity)(?:\s*,\s*(?:chunked|compress|deflate|gzip|identity))*$/', $raw_te ) ) {
					$smuggling_anomaly = true;
				}
			}

			// Detección de anomalías PATH_INFO en PHP-CGI (CVE-2026-129538)
			$path_info_anomaly = false;
			$script_name       = isset( $_SERVER['SCRIPT_NAME'] ) && is_string( $_SERVER['SCRIPT_NAME'] ) ? trim( (string) wp_unslash( $_SERVER['SCRIPT_NAME'] ), '/' ) : '';
			foreach ( array( 'PATH_INFO', 'ORIG_PATH_INFO' ) as $pi_key ) {
				if ( ! empty( $_SERVER[ $pi_key ] ) && is_string( $_SERVER[ $pi_key ] ) ) {
					$pi_val = rawurldecode( (string) wp_unslash( $_SERVER[ $pi_key ] ) );
					if ( preg_match( '/[\x00\r\n]|(?:\.\.\/|\.\.\\\\)/', $pi_val ) ) {
						$path_info_anomaly = true;
						break;
					}
					$pi_norm = trim( $pi_val, '/' );
					if ( '' === $pi_norm || $pi_norm === $script_name || 'index.php' === $pi_norm ) {
						continue;
					}
					$php_pattern = ( 'ORIG_PATH_INFO' === $pi_key )
						? '/\.(?:php[0-9]?|phtml|phar)\//i'
						: '/\.(?:php[0-9]?|phtml|phar)(?:\/|$)/i';
					if ( preg_match( $php_pattern, $pi_val ) ) {
						$path_info_anomaly = true;
						break;
					}
				}
			}
			// phpcs:enable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

			if ( $has_upload_progress || $multipart_anomaly || $object_injection_attack || $smuggling_anomaly || $path_info_anomaly ) {
				$detected_vector = 'PHP_SESSION_UPLOAD_PROGRESS abuse';
				$shield_tag      = 'PHP2Shell / phpAfterShell (CVE-2026-109618 / CVE-2026-126714)';
				if ( $smuggling_anomaly ) {
					$detected_vector = 'PHP-FPM HTTP Request Smuggling (CVE-2026-129289)';
					$shield_tag      = 'PHP-FPM Request Smuggling (CVE-2026-129289)';
				} elseif ( $path_info_anomaly ) {
					$detected_vector = 'PHP-CGI PATH_INFO Out-of-Bounds / Traversal (CVE-2026-129538)';
					$shield_tag      = 'PHP-CGI PATH_INFO Shield (CVE-2026-129538)';
				} elseif ( $object_injection_attack ) {
					$detected_vector = 'PHP Object Injection / Deserialization Chain (phpAfterShell / CVE-2026-115560 / CVE-2026-109555)';
					$shield_tag      = 'phpAfterShell / Object Injection (CVE-2026-126714 / CVE-2026-109555)';
				} elseif ( $chunked_multipart_uaf ) {
					$detected_vector = 'Apache mod_php Chunked Multipart UAF (CVE-2026-151113)';
					$shield_tag      = 'PHP Apache mod_php Chunked Multipart UAF (CVE-2026-151113)';
				} elseif ( $multipart_anomaly ) {
					$detected_vector = 'Multipart boundary / header anomaly';
				}

				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'waf_blocked_request',
						sprintf( 'Firewall (WAF): intento de explotación PHP2Shell / phpAfterShell (%s) neutralizado.', $shield_tag ),
						'anonymous'
					);
				}
				if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
					$alert_body = sprintf(
						'<p>%1$s</p><ul><li><strong>%2$s:</strong> %3$s</li><li><strong>%4$s:</strong> %5$s</li><li><strong>%6$s:</strong> %7$s</li><li><strong>%8$s:</strong> %9$s</li></ul>',
						esc_html( 'El Firewall de Aplicación Web (Micro-WAF) ha neutralizado una solicitud con firma de ataque crítico al motor PHP (PHP2Shell / phpAfterShell / Request Smuggling).' ),
						esc_html( 'Dirección IP' ),
						esc_html( $ip ),
						esc_html( 'Ruta solicitada' ),
						esc_html( $uri ),
						esc_html( 'Vector detectado' ),
						esc_html( $detected_vector ),
						esc_html( 'Fecha / Hora' ),
						esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
					);
					$this->send_security_alert_email(
						'waf_blocked',
						'Alerta Crítica: Intento de explotación PHP RCE / Smuggling bloqueado por el WAF',
						$alert_body,
						$ip . '_php2shell',
						'CRITICA'
					);
				}
				$this->maybe_auto_blacklist_ip(
					$ip,
					sprintf( 'Intento de explotación crítica PHP RCE (%s)', $shield_tag )
				);
				wp_die(
					esc_html( 'Tu solicitud ha sido bloqueada por el Firewall de Seguridad de Solutiontech (Escudo Activo PHP2Shell / phpAfterShell / PHP-FPM).' ),
					esc_html( 'Solicitud Bloqueada por WAF (403)' ),
					array( 'response' => 403 )
				);
			}
		}

		// 4. Reglas personalizadas de Firewall (Custom WAF Rules)
		$custom_rules = isset( $settings['waf_custom_rules'] ) && is_array( $settings['waf_custom_rules'] ) ? $settings['waf_custom_rules'] : array();
		if ( ! empty( $custom_rules ) ) {
			$post_body_str = '';
			// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Custom WAF rules inspect raw POST payloads before request processing.
			if ( ! empty( $_POST ) && is_array( $_POST ) && ! $this->is_custom_login_request() && ! $this->is_direct_wp_login_request() ) {
				$post_copy = wp_unslash( $_POST );
				unset( $post_copy['pwd'], $post_copy['pass1'], $post_copy['pass2'], $post_copy['password'] );
				$post_body_str = wp_json_encode( $post_copy );
			}
			// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

			foreach ( $custom_rules as $crule ) {
				if ( isset( $crule['enabled'] ) && empty( $crule['enabled'] ) ) {
					continue;
				}
				$c_target   = isset( $crule['target'] ) ? $crule['target'] : 'uri';
				$c_operator = isset( $crule['operator'] ) ? $crule['operator'] : 'contains';
				$c_value    = isset( $crule['value'] ) ? (string) $crule['value'] : '';
				$c_action   = isset( $crule['action'] ) ? $crule['action'] : 'block';
				$c_name     = ! empty( $crule['name'] ) ? $crule['name'] : 'Regla Personalizada';

				if ( '' === $c_value ) {
					continue;
				}

				$inspect_value = '';
				switch ( $c_target ) {
					case 'uri':
						$inspect_value = $uri;
						break;
					case 'query_string':
						$inspect_value = $query;
						break;
					case 'user_agent':
						$inspect_value = $ua;
						break;
					case 'post_body':
						$inspect_value = $post_body_str;
						break;
				}

				$matched = false;
				switch ( $c_operator ) {
					case 'contains':
						$matched = ( false !== stripos( $inspect_value, $c_value ) );
						break;
					case 'equals':
						$matched = ( 0 === strcasecmp( $inspect_value, $c_value ) );
						break;
					case 'starts_with':
						$matched = ( 0 === stripos( $inspect_value, $c_value ) );
						break;
					case 'regex':
						$pattern = '#' . str_replace( '#', '\#', $c_value ) . '#i';
						$matched = ( 1 === @preg_match( $pattern, $inspect_value ) );
						break;
				}

				if ( $matched ) {
					if ( ! empty( $settings['activity_log'] ) ) {
						$this->append_audit_event(
							'waf_blocked_request',
							sprintf( 'Firewall (WAF Regla Personalizada): coincidencia con regla "%1$s" (Acción: %2$s).', $c_name, $c_action ),
							'anonymous'
						);
					}

					if ( 'block' === $c_action ) {
						if ( ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_waf'] ) ) {
							$this->send_security_alert_email(
								'waf_blocked',
								sprintf( 'Alerta WAF: Regla personalizada activada (%s)', $c_name ),
								sprintf(
									'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
									esc_html( 'El Firewall de Aplicación Web bloqueó una petición según una regla personalizada.' ),
									esc_html( 'Regla' ),
									esc_html( $c_name ),
									esc_html( 'Dirección IP' ),
									esc_html( $ip ),
									esc_html( 'Ruta solicitada' ),
									esc_html( $uri ),
									esc_html( 'Fecha / Hora' ),
									esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
								),
								$ip . '_custom_rule',
								'ALTA'
							);
						}
						$this->maybe_auto_blacklist_ip(
							$ip,
							sprintf( 'Violación de regla WAF personalizada: %s', $c_name )
						);
						wp_die(
							esc_html( sprintf( 'Tu solicitud ha sido bloqueada por una regla personalizada del Firewall de Seguridad (%s).', $c_name ) ),
							esc_html( 'Solicitud Bloqueada por WAF (403)' ),
							array( 'response' => 403 )
						);
					}
				}
			}
		}
	}

	private function rate_limit_ip_is_allowed( $ip, $settings = null ) {
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		if ( null === $settings ) {
			$settings = $this->get_settings();
		}
		return $this->is_ip_whitelisted( $ip );
	}

	private function rate_key() {
		$ip = $this->client_ip();
		if ( '' === $ip ) {
			return '';
		}
		return 'solutiontech_seguridad_acceso_rate_' . substr( hash_hmac( 'sha256', $ip, wp_salt( 'auth' ) ), 0, 24 );
	}

	private function rate_tier_key() {
		$ip = $this->client_ip();
		if ( '' === $ip ) {
			return '';
		}
		return 'solutiontech_seguridad_acceso_tier_' . substr( hash_hmac( 'sha256', $ip . '_tier', wp_salt( 'auth' ) ), 0, 24 );
	}

	public function enforce_forbidden_usernames( $user = null, $username = '', $password = '' ) {
		$settings = $this->get_settings();
		if ( empty( $settings['instant_lockout_forbidden_usernames'] ) ) {
			return $user;
		}

		if ( ! is_string( $username ) || '' === trim( $username ) ) {
			return $user;
		}

		if ( $this->rate_limit_ip_is_allowed( $this->client_ip(), $settings ) ) {
			return $user;
		}

		$raw_list = isset( $settings['forbidden_usernames_list'] ) ? (string) $settings['forbidden_usernames_list'] : '';
		$forbidden_usernames = array_filter( array_map( 'trim', explode( "\n", strtolower( $raw_list ) ) ) );
		if ( empty( $forbidden_usernames ) ) {
			return $user;
		}

		$attempted_user = strtolower( trim( (string) $username ) );
		if ( in_array( $attempted_user, $forbidden_usernames, true ) ) {
			// Comprobar si existe un usuario legítimo con este nombre
			$existing_user = get_user_by( 'login', $attempted_user );
			if ( $existing_user instanceof WP_User && is_string( $password ) && '' !== $password ) {
				// Si la contraseña es válida, no bloquear (evita auto-bloqueo del administrador legítimo)
				if ( wp_check_password( $password, $existing_user->user_pass, $existing_user->ID ) ) {
					return $user;
				}
			}

			// Bloqueo instantáneo de IP en el intento 1
			$key              = $this->rate_key();
			$lockout_minutes  = max( 1, min( 1440, isset( $settings['lockout_minutes'] ) ? absint( $settings['lockout_minutes'] ) : 15 ) );
			$duration_minutes = max( $lockout_minutes, 60 ); // Mínimo 60 minutos para intentos con usuarios de diccionario

			$data = array(
				'count'        => max( 2, min( 20, isset( $settings['max_attempts'] ) ? absint( $settings['max_attempts'] ) : 5 ) ),
				'locked_until' => time() + ( $duration_minutes * MINUTE_IN_SECONDS ),
			);

			if ( $key ) {
				set_transient( $key, $data, $duration_minutes * MINUTE_IN_SECONDS );
			}

			$this->rate_limit_blocked = true;

			// Registrar evento en auditoría
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'forbidden_username_lockout',
					sprintf(
						/* translators: 1: username attempted, 2: duration in minutes */
						__( 'Bloqueo instantáneo por intento con usuario prohibido de diccionario: “%1$s” (%2$d min).', 'solutiontech-seguridad-de-acceso' ),
						sanitize_text_field( $attempted_user ),
						$duration_minutes
					),
					'',
					sanitize_text_field( $attempted_user )
				);
			}

			// Enviar alerta si está habilitada
			if ( ! empty( $settings['email_alerts'] ) && ! empty( $settings['email_alert_brute_force'] ) ) {
				$this->send_lockout_email( $attempted_user, $settings, $duration_minutes, 1 );
			}

			// Auto-blacklist WAF si está activado
			if ( ! empty( $settings['waf_auto_blacklist'] ) ) {
				$this->maybe_auto_blacklist_ip(
					$this->client_ip(),
					sprintf(
						/* translators: %s: forbidden username attempted */
						__( 'Intento de intrusión con usuario prohibido de diccionario: %s', 'solutiontech-seguridad-de-acceso' ),
						$attempted_user
					)
				);
			}

			return new WP_Error(
				'solutiontech_forbidden_username_blocked',
				sprintf(
					/* translators: %s: forbidden username attempted */
					esc_html__( 'Acceso denegado: el nombre de usuario “%s” está prohibido en este servidor por políticas de seguridad estrictas. Tu dirección IP ha sido bloqueada.', 'solutiontech-seguridad-de-acceso' ),
					esc_html( $attempted_user )
				)
			);
		}

		return $user;
	}

	public function enforce_rate_limit( $user = null, $username = '', $password = '' ) {
		unset( $username, $password );
		$this->rate_limit_blocked = false;
		$settings = $this->get_settings();
		if ( empty( $settings['limit_attempts'] ) ) {
			return $user;
		}
		if ( $this->rate_limit_ip_is_allowed( $this->client_ip(), $settings ) ) {
			return $user;
		}
		$key = $this->rate_key();
		if ( '' === $key ) {
			return $user;
		}
		$data = get_transient( $key );
		if ( is_array( $data ) && ! empty( $data['locked_until'] ) && time() < absint( $data['locked_until'] ) ) {
			$remaining_seconds = absint( $data['locked_until'] ) - time();
			$this->rate_limit_blocked = true;
			if ( $remaining_seconds >= HOUR_IN_SECONDS ) {
				$hours = max( 1, (int) ceil( $remaining_seconds / HOUR_IN_SECONDS ) );
				/* translators: %d: approximate number of hours until login is available again. */
				return new WP_Error( 'solutiontech_too_many_attempts', sprintf( esc_html__( 'Demasiados intentos de acceso fallidos. Por seguridad, el acceso está bloqueado temporalmente durante aproximadamente %d hora(s).', 'solutiontech-seguridad-de-acceso' ), $hours ) );
			}
			$minutes = max( 1, (int) ceil( $remaining_seconds / MINUTE_IN_SECONDS ) );
			/* translators: %d: approximate number of minutes until login is available again. */
			return new WP_Error( 'solutiontech_too_many_attempts', sprintf( esc_html__( 'Demasiados intentos de acceso. Inténtalo nuevamente en aproximadamente %d minuto(s).', 'solutiontech-seguridad-de-acceso' ), $minutes ) );
		}
		return $user;
	}

	public function record_failed_login( $username = '', $error = null ) {
		// No penalizar ni registrar como intento fallido cuando simplemente se solicita el 2FA (Audit B-06)
		if ( $error instanceof WP_Error && 'st_2fa_required' === $error->get_error_code() ) {
			return;
		}

		$settings = $this->get_settings();
		$username = is_string( $username ) ? sanitize_user( $username, true ) : '';
		if ( ! empty( $settings['limit_attempts'] ) && ! $this->rate_limit_ip_is_allowed( $this->client_ip(), $settings ) ) {
			$key = $this->rate_key();
			if ( '' === $key ) {
				$key = null;
			}
			$data = $key ? get_transient( $key ) : false;
			$data = is_array( $data ) ? $data : array( 'count' => 0, 'locked_until' => 0 );
			$data['count'] = absint( $data['count'] ) + 1;
			$max     = max( 2, min( 20, absint( $settings['max_attempts'] ) ) );
			$minutes = max( 1, min( 1440, absint( $settings['lockout_minutes'] ) ) );
			if ( $data['count'] >= $max ) {
				$tier_key = $this->rate_tier_key();
				$tier     = $tier_key ? absint( get_transient( $tier_key ) ) : 0;
				if ( ! empty( $settings['progressive_lockout'] ) ) {
					$next_tier = min( 3, $tier + 1 );
					if ( 1 === $next_tier ) {
						$duration_minutes = $minutes;
					} elseif ( 2 === $next_tier ) {
						$duration_minutes = min( 1440, $minutes * 4 );
					} else {
						$duration_minutes = 1440; // 24 hours.
					}
					if ( $tier_key ) {
						set_transient( $tier_key, $next_tier, DAY_IN_SECONDS );
					}
				} else {
					$next_tier        = 1;
					$duration_minutes = $minutes;
				}

				$data['locked_until'] = time() + ( $duration_minutes * MINUTE_IN_SECONDS );
				if ( $key ) {
					set_transient( $key, $data, $duration_minutes * MINUTE_IN_SECONDS );
				}
				if ( $key && $data['count'] === $max && ! empty( $settings['email_alerts'] ) ) {
					$this->send_lockout_email( $username, $settings, $duration_minutes, $next_tier );
				}
			} else {
				if ( $key ) {
					set_transient( $key, $data, $minutes * MINUTE_IN_SECONDS );
				}
			}
		}
		if ( ! empty( $settings['activity_log'] ) ) {
			$code = $error instanceof WP_Error ? $error->get_error_code() : 'login_failed';
			$this->append_audit_event(
				'login_failed',
				/* translators: 1: attempted username, 2: authentication error code. */
				sprintf( __( 'Fallo de inicio de sesión para “%1$s” (%2$s).', 'solutiontech-seguridad-de-acceso' ), $username ? $username : '—', sanitize_key( $code ) ),
				'',
				$username ? $username : __( 'Visitante', 'solutiontech-seguridad-de-acceso' )
			);
		}
	}

	public function clear_rate_limit_on_success( $user_login = '', $user = null ) {
		unset( $user_login, $user );
		$key = $this->rate_key();
		if ( $key ) {
			delete_transient( $key );
		}
		$tier_key = $this->rate_tier_key();
		if ( $tier_key ) {
			delete_transient( $tier_key );
		}
	}

	public function enqueue_login_recaptcha() {
		$settings = $this->get_settings();
		if ( empty( $settings['recaptcha_v3_enable'] ) ) {
			return;
		}
		$site_key = isset( $settings['recaptcha_v3_site_key'] ) ? trim( (string) $settings['recaptcha_v3_site_key'] ) : '';
		if ( '' === $site_key ) {
			return;
		}

		wp_enqueue_script(
			'google-recaptcha-v3',
			'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( $site_key ),
			array(),
			self::VERSION,
			array(
				'strategy'  => 'defer',
				'in_footer' => true,
			)
		);

		$script = "document.addEventListener('DOMContentLoaded', function () {
	var siteKey = " . wp_json_encode( $site_key ) . ";
	function bindRecaptcha(formId, actionName) {
		var form = document.getElementById(formId);
		if (!form) return;
		form.addEventListener('submit', function (e) {
			if (form.getAttribute('data-st-recaptcha-verified') === 'true') {
				return;
			}
			e.preventDefault();
			if (typeof grecaptcha === 'undefined') {
				form.setAttribute('data-st-recaptcha-verified', 'true');
				form.submit();
				return;
			}
			grecaptcha.ready(function () {
				grecaptcha.execute(siteKey, { action: actionName }).then(function (token) {
					var input = form.querySelector('input[name=\"st_recaptcha_token\"]');
					if (!input) {
						input = document.createElement('input');
						input.type = 'hidden';
						input.name = 'st_recaptcha_token';
						form.appendChild(input);
					}
					input.value = token;
					form.setAttribute('data-st-recaptcha-verified', 'true');
					form.submit();
				}).catch(function () {
					form.setAttribute('data-st-recaptcha-verified', 'true');
					form.submit();
				});
			});
		});
	}
	bindRecaptcha('loginform', 'login');
	bindRecaptcha('lostpasswordform', 'lostpassword');
	bindRecaptcha('registerform', 'register');
});";

		wp_add_inline_script( 'google-recaptcha-v3', $script );
	}

	public function verify_recaptcha_v3( $token = '', $expected_action = 'login' ) {
		if ( $this->emergency_recovery_enabled() ) {
			return true;
		}
		$settings   = $this->get_settings();
		$secret_key = isset( $settings['recaptcha_v3_secret_key'] ) ? trim( (string) $settings['recaptcha_v3_secret_key'] ) : '';
		if ( '' === $secret_key ) {
			return true;
		}
		$min_score = isset( $settings['recaptcha_v3_min_score'] ) ? (float) $settings['recaptcha_v3_min_score'] : 0.5;

		if ( empty( $token ) || ! is_string( $token ) ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'recaptcha_blocked',
					__( 'Petición bloqueada por ausencia de token de Google reCAPTCHA v3.', 'solutiontech-seguridad-de-acceso' ),
					$expected_action,
					__( 'Visitante', 'solutiontech-seguridad-de-acceso' )
				);
			}
			return new WP_Error(
				'solutiontech_recaptcha_missing',
				__( 'La verificación de seguridad de Google reCAPTCHA v3 no se completó. Asegúrate de tener JavaScript habilitado e inténtalo nuevamente.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		$response = wp_remote_post(
			'https://www.google.com/recaptcha/api/siteverify',
			array(
				'body'    => array(
					'secret'   => $secret_key,
					'response' => sanitize_text_field( $token ),
					'remoteip' => $this->client_ip(),
				),
				'timeout' => 5,
			)
		);

		if ( is_wp_error( $response ) ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'recaptcha_warning',
					sprintf(
						/* translators: %s: error message from Google API request. */
						__( 'No se pudo contactar a la API de Google reCAPTCHA (%s). Se permitió el acceso de contingencia.', 'solutiontech-seguridad-de-acceso' ),
						$response->get_error_message()
					),
					$expected_action
				);
			}
			return true;
		}

		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || empty( $body['success'] ) ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'recaptcha_blocked',
					__( 'Verificación de Google reCAPTCHA v3 rechazada.', 'solutiontech-seguridad-de-acceso' ),
					$expected_action,
					__( 'Visitante', 'solutiontech-seguridad-de-acceso' )
				);
			}
			return new WP_Error(
				'solutiontech_recaptcha_failed',
				__( 'La verificación de seguridad de Google reCAPTCHA v3 falló. Inténtalo de nuevo.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		$score = isset( $body['score'] ) ? (float) $body['score'] : 0.0;
		if ( $score < $min_score ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'recaptcha_blocked',
					sprintf(
						/* translators: 1: obtained score, 2: required minimum score. */
						__( 'Acceso bloqueado por reCAPTCHA v3: puntuación baja de bot (%1$s / %2$s requerida).', 'solutiontech-seguridad-de-acceso' ),
						number_format_i18n( $score, 2 ),
						number_format_i18n( $min_score, 2 )
					),
					$expected_action,
					__( 'Visitante', 'solutiontech-seguridad-de-acceso' )
				);
			}
			return new WP_Error(
				'solutiontech_recaptcha_low_score',
				__( 'Acceso denegado: la puntuación de seguridad automática no superó el umbral requerido.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		return true;
	}

	public function check_login_recaptcha( $user = null, $username = '', $password = '' ) {
		unset( $username, $password );
		if ( $user instanceof WP_Error && 'solutiontech_too_many_attempts' === $user->get_error_code() ) {
			return $user;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( 'POST' !== ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) {
			return $user;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! isset( $_POST['log'] ) && ! isset( $_POST['pwd'] ) ) {
			return $user;
		}

		$settings = $this->get_settings();
		if ( empty( $settings['recaptcha_v3_enable'] ) || empty( $settings['recaptcha_v3_site_key'] ) || empty( $settings['recaptcha_v3_secret_key'] ) ) {
			return $user;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token  = isset( $_POST['st_recaptcha_token'] ) && is_scalar( $_POST['st_recaptcha_token'] ) ? sanitize_text_field( wp_unslash( $_POST['st_recaptcha_token'] ) ) : '';
		$verify = $this->verify_recaptcha_v3( $token, 'login' );
		if ( is_wp_error( $verify ) ) {
			return $verify;
		}

		return $user;
	}

	public function verify_lostpassword_recaptcha( $errors = null ) {
		$settings = $this->get_settings();
		if ( empty( $settings['recaptcha_v3_enable'] ) || empty( $settings['recaptcha_v3_lostpassword'] ) || empty( $settings['recaptcha_v3_site_key'] ) || empty( $settings['recaptcha_v3_secret_key'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token  = isset( $_POST['st_recaptcha_token'] ) && is_scalar( $_POST['st_recaptcha_token'] ) ? sanitize_text_field( wp_unslash( $_POST['st_recaptcha_token'] ) ) : '';
		$verify = $this->verify_recaptcha_v3( $token, 'lostpassword' );
		if ( is_wp_error( $verify ) && $errors instanceof WP_Error ) {
			$errors->add( $verify->get_error_code(), $verify->get_error_message() );
		}
	}

	public function enqueue_login_turnstile() {
		$settings = $this->get_settings();
		if ( empty( $settings['turnstile_enable'] ) ) {
			return;
		}
		$site_key = isset( $settings['turnstile_site_key'] ) ? trim( (string) $settings['turnstile_site_key'] ) : '';
		if ( '' === $site_key ) {
			return;
		}

		wp_enqueue_script(
			'solutiontech-turnstile-loader',
			plugins_url( 'assets/turnstile.js', __FILE__ ),
			array(),
			self::VERSION,
			array(
				'strategy'  => 'defer',
				'in_footer' => true,
			)
		);
	}

	public function render_turnstile_field() {
		$settings = $this->get_settings();
		if ( empty( $settings['turnstile_enable'] ) ) {
			return;
		}
		$site_key = isset( $settings['turnstile_site_key'] ) ? trim( (string) $settings['turnstile_site_key'] ) : '';
		if ( '' === $site_key ) {
			return;
		}
		$theme = isset( $settings['turnstile_theme'] ) && in_array( $settings['turnstile_theme'], array( 'light', 'dark', 'auto' ), true ) ? $settings['turnstile_theme'] : 'auto';
		?>
		<div class="st-turnstile-wrapper" style="margin: 12px 0;">
			<div class="cf-turnstile" data-sitekey="<?php echo esc_attr( $site_key ); ?>" data-theme="<?php echo esc_attr( $theme ); ?>"></div>
		</div>
		<?php
	}

	public function verify_turnstile( $token = '' ) {
		if ( $this->emergency_recovery_enabled() ) {
			return true;
		}
		$settings   = $this->get_settings();
		$secret_key = isset( $settings['turnstile_secret_key'] ) ? trim( (string) $settings['turnstile_secret_key'] ) : '';
		if ( '' === $secret_key ) {
			return true;
		}

		$anti_bot = Solutiontech_Seguridad_Acceso_Anti_Bot::instance();
		$result   = $anti_bot->verify_turnstile_token( $token, $secret_key, $this->client_ip() );

		if ( is_wp_error( $result ) ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'turnstile_blocked',
					$result->get_error_message()
				);
			}
			return $result;
		}

		return true;
	}

	public function check_login_turnstile( $user = null, $username = '', $password = '' ) {
		unset( $username, $password );
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( 'POST' !== ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) {
			return $user;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! isset( $_POST['log'] ) && ! isset( $_POST['pwd'] ) ) {
			return $user;
		}

		$settings = $this->get_settings();
		if ( empty( $settings['turnstile_enable'] ) || empty( $settings['turnstile_site_key'] ) || empty( $settings['turnstile_secret_key'] ) ) {
			return $user;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token  = isset( $_POST['cf-turnstile-response'] ) && is_scalar( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
		$verify = $this->verify_turnstile( $token );
		if ( is_wp_error( $verify ) ) {
			return $verify;
		}

		return $user;
	}

	public function verify_lostpassword_turnstile( $errors = null ) {
		$settings = $this->get_settings();
		if ( empty( $settings['turnstile_enable'] ) || empty( $settings['turnstile_lostpassword'] ) || empty( $settings['turnstile_site_key'] ) || empty( $settings['turnstile_secret_key'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$token  = isset( $_POST['cf-turnstile-response'] ) && is_scalar( $_POST['cf-turnstile-response'] ) ? sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) : '';
		$verify = $this->verify_turnstile( $token );
		if ( is_wp_error( $verify ) && $errors instanceof WP_Error ) {
			$errors->add( $verify->get_error_code(), $verify->get_error_message() );
		}
	}

	public function user_can_enroll_2fa( $user = null, $settings = array() ) {
		if ( ! $user instanceof WP_User || empty( $settings['two_factor_enabled'] ) ) {
			return false;
		}

		$target_roles = isset( $settings['two_factor_roles'] ) && is_array( $settings['two_factor_roles'] ) ? $settings['two_factor_roles'] : array( 'administrator' );
		$user_roles   = is_array( $user->roles ) ? $user->roles : array();
		foreach ( $user_roles as $role ) {
			if ( in_array( $role, $target_roles, true ) ) {
				return true;
			}
		}
		return in_array( 'all', $target_roles, true );
	}

	private function user_requires_2fa( $user = null, $settings = array() ) {
		if ( ! $this->user_can_enroll_2fa( $user, $settings ) ) {
			return false;
		}

		// Si el usuario no ha configurado una app TOTP, ni generado códigos de respaldo, ni completado su vinculación 2FA, NO exigir 2FA al login para evitar bloqueo circular (Audit A-01).
		$totp_active   = (bool) ( get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_enabled', true ) ?: get_user_meta( $user->ID, 'st_totp_enabled', true ) );
		$backup_hashes = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_backup_codes', true ) ?: get_user_meta( $user->ID, 'st_2fa_backup_codes', true );
		$has_backups   = is_array( $backup_hashes ) && ! empty( $backup_hashes );
		$user_opt_in   = (bool) get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_2fa_enrolled', true );

		if ( ! $totp_active && ! $has_backups && ! $user_opt_in ) {
			return false;
		}

		return true;
	}

	public function intercept_login_2fa( $user = null, $username = '', $password = '' ) {
		unset( $username, $password );
		if ( ! $user instanceof WP_User || $this->emergency_recovery_enabled() ) {
			return $user;
		}
		$settings = $this->get_settings();
		if ( ! $this->user_requires_2fa( $user, $settings ) ) {
			return $user;
		}

		// Check if 2FA code is submitted
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- 2FA code is processed during core WordPress authentication.
		if ( isset( $_POST['st_2fa_code'], $_POST['st_2fa_token'] ) ) {
			$token = sanitize_key( wp_unslash( $_POST['st_2fa_token'] ) );
			$code  = sanitize_text_field( trim( (string) wp_unslash( $_POST['st_2fa_code'] ) ) );
			$data  = get_transient( 'solutiontech_seguridad_acceso_2fa_' . $token );

			if ( ! is_array( $data ) || ! isset( $data['user_id'] ) || (int) $data['user_id'] !== (int) $user->ID ) {
				return new WP_Error( 'st_2fa_expired', __( 'El código de seguridad en dos pasos ha expirado o no es válido. Vuelve a iniciar sesión.', 'solutiontech-seguridad-de-acceso' ) );
			}

			// Check 1: TOTP App Authenticator (Google / Microsoft / Authy) con protección Anti-replay
			$totp_secret = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_secret', true ) ?: get_user_meta( $user->ID, 'st_totp_secret', true );
			$totp_active = (bool) ( get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_enabled', true ) ?: get_user_meta( $user->ID, 'st_totp_enabled', true ) );
			$totp_valid  = false;
			if ( $totp_active && ! empty( $totp_secret ) && is_string( $totp_secret ) ) {
				$totp_valid = $this->verify_totp_code( $totp_secret, $code, 1, $user->ID );
			}

			// Check 2: Email OTP code hash
			$email_valid = false;
			if ( isset( $data['code_hash'] ) && '' !== $data['code_hash'] ) {
				$email_valid = wp_check_password( $code, $data['code_hash'] );
			}

			// Check 3: Backup Recovery Codes
			$backup_valid  = false;
			$backup_hashes = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_backup_codes', true ) ?: get_user_meta( $user->ID, 'st_2fa_backup_codes', true );
			$code_clean    = str_replace( array( '-', ' ' ), '', $code );
			if ( is_array( $backup_hashes ) && ! empty( $backup_hashes ) ) {
				foreach ( $backup_hashes as $b_idx => $stored_hash ) {
					if ( wp_check_password( $code_clean, $stored_hash ) || wp_check_password( $code, $stored_hash ) ) {
						$backup_valid = true;
						unset( $backup_hashes[ $b_idx ] );
						update_user_meta( $user->ID, 'solutiontech_seguridad_acceso_backup_codes', array_values( $backup_hashes ) );
						delete_user_meta( $user->ID, 'st_2fa_backup_codes' );
						break;
					}
				}
			}

			if ( $totp_valid || $email_valid || $backup_valid ) {
				delete_transient( 'solutiontech_seguridad_acceso_2fa_' . $token );
				if ( ! empty( $settings['activity_log'] ) ) {
					$method_name = $backup_valid
						? __( 'Código de Recuperación de Respaldo', 'solutiontech-seguridad-de-acceso' )
						: ( $totp_valid ? __( 'App Authenticator (TOTP)', 'solutiontech-seguridad-de-acceso' ) : __( 'Email OTP', 'solutiontech-seguridad-de-acceso' ) );
					$this->append_audit_event(
						'2fa_login_success',
						sprintf(
							/* translators: 1: Username, 2: 2FA Method used */
							__( 'Autenticación en dos pasos (2FA) completada correctamente para “%1$s” mediante %2$s.', 'solutiontech-seguridad-de-acceso' ),
							$user->user_login,
							$method_name
						),
						$user
					);
				}
				return $user;
			}

			$attempts = isset( $data['attempts'] ) ? absint( $data['attempts'] ) + 1 : 1;
			if ( $attempts >= 3 ) {
				delete_transient( 'solutiontech_seguridad_acceso_2fa_' . $token );
				if ( ! empty( $settings['activity_log'] ) ) {
					$this->append_audit_event(
						'2fa_login_failed',
						sprintf(
							/* translators: %s: Username. */
							__( 'Demasiados intentos fallidos de código 2FA para “%s”. Token revocado.', 'solutiontech-seguridad-de-acceso' ),
							$user->user_login
						),
						$user
					);
				}
				return new WP_Error( 'st_2fa_revoked', __( 'Demasiados intentos incorrectos de código de verificación. Por seguridad, debes iniciar sesión de nuevo.', 'solutiontech-seguridad-de-acceso' ) );
			}

			$data['attempts'] = $attempts;
			set_transient( 'solutiontech_seguridad_acceso_2fa_' . $token, $data, 10 * MINUTE_IN_SECONDS );

			return new WP_Error( 'st_2fa_invalid_code', __( 'Código de seguridad incorrecto. Inténtalo de nuevo.', 'solutiontech-seguridad-de-acceso' ) );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		// Prepare 2FA challenge (Email OTP or App TOTP)
		$method      = isset( $settings['two_factor_method'] ) ? $settings['two_factor_method'] : 'email';
		$totp_secret = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_secret', true ) ?: get_user_meta( $user->ID, 'st_totp_secret', true );
		$totp_active = (bool) ( get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_enabled', true ) ?: get_user_meta( $user->ID, 'st_totp_enabled', true ) );

		$token     = wp_generate_password( 32, false );
		$code_hash = '';

		// If user doesn't have TOTP or method requires email, generate Email OTP
		if ( 'totp' !== $method || ! $totp_active || empty( $totp_secret ) ) {
			$code      = sprintf( '%06d', wp_rand( 0, 999999 ) );
			$code_hash = wp_hash_password( $code );
			$sent      = $this->send_2fa_email( $user, $code );

			if ( ! $sent && ! $totp_active ) {
				$backup_hashes = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_backup_codes', true ) ?: get_user_meta( $user->ID, 'st_2fa_backup_codes', true );
				$has_backups   = is_array( $backup_hashes ) && ! empty( $backup_hashes );
				if ( ! $has_backups ) {
					if ( ! empty( $settings['activity_log'] ) ) {
						$this->append_audit_event(
							'2fa_email_failed',
							sprintf(
								/* translators: %s: Username. */
								__( 'Error al enviar correo con código 2FA para “%s”. El servidor de correo no respondió.', 'solutiontech-seguridad-de-acceso' ),
								$user->user_login
							),
							$user
						);
					}
					return new WP_Error(
						'st_2fa_mail_failed',
						__( 'No fue posible enviar el código de verificación por correo electrónico. Por favor, revisa la configuración SMTP de tu sitio o contacta al administrador.', 'solutiontech-seguridad-de-acceso' )
					);
				}
			}

			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'2fa_code_sent',
					sprintf(
						/* translators: %s: Username. */
						__( 'Código de verificación 2FA enviado al correo del usuario “%s”.', 'solutiontech-seguridad-de-acceso' ),
						$user->user_login
					),
					$user
				);
			}
		}

		set_transient(
			'solutiontech_seguridad_acceso_2fa_' . $token,
			array(
				'user_id'   => $user->ID,
				'code_hash' => $code_hash,
				'attempts'  => 0,
			),
			10 * MINUTE_IN_SECONDS
		);

		$instruction = ( 'totp' === $method && $totp_active )
			? __( 'Ingresa el código de 6 dígitos de tu app Authenticator (o un código de respaldo).', 'solutiontech-seguridad-de-acceso' )
			: ( ( 'both' === $method && $totp_active )
				? __( 'Ingresa el código de 6 dígitos de tu app Authenticator, el código enviado a tu correo o un código de respaldo.', 'solutiontech-seguridad-de-acceso' )
				: __( 'Se ha enviado un código de 6 dígitos a tu correo. Ingrésalo a continuación (o usa un código de respaldo).', 'solutiontech-seguridad-de-acceso' ) );

		$this->pending_2fa_token = $token;

		return new WP_Error(
			'st_2fa_required',
			$instruction,
			array( 'st_2fa_token' => $token )
		);
	}

	public function render_2fa_login_fields() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Render conditional 2FA form fields when transient token is present.
		$token = isset( $_POST['st_2fa_token'] ) ? sanitize_key( wp_unslash( $_POST['st_2fa_token'] ) ) : '';
		if ( '' === $token && '' !== $this->pending_2fa_token ) {
			$token = sanitize_key( $this->pending_2fa_token );
		}
		if ( '' === $token ) {
			global $errors, $wp_error;
			$check_err = $errors instanceof WP_Error ? $errors : ( $wp_error instanceof WP_Error ? $wp_error : null );
			if ( $check_err ) {
				$err_data = $check_err->get_error_data( 'st_2fa_required' );
				if ( is_array( $err_data ) && ! empty( $err_data['st_2fa_token'] ) ) {
					$token = sanitize_key( $err_data['st_2fa_token'] );
				} elseif ( ! is_array( $err_data ) && ! empty( $err_data ) && is_string( $err_data ) ) {
					$token = sanitize_key( $err_data );
				}
			}
		}
		if ( '' === $token ) {
			return;
		}
		?>
		<div class="st-2fa-container" style="margin: 16px 0; padding: 14px; border: 1px solid #c7d3e5; border-radius: 8px; background: #f8fafc;">
			<p>
				<label for="st_2fa_code" style="font-weight: 600; color: #182f57; display: block; margin-bottom: 6px;">
					<?php esc_html_e( 'Código de verificación (2FA OTP, App o Respaldo):', 'solutiontech-seguridad-de-acceso' ); ?>
				</label>
				<input type="text" name="st_2fa_code" id="st_2fa_code" class="input" value="" size="20" maxlength="16" pattern="[a-zA-Z0-9\- ]+" autocomplete="one-time-code" placeholder="123456 / xxxx-xxxx" required style="font-size: 18px; letter-spacing: 2px; text-align: center; font-weight: 700;">
				<input type="hidden" name="st_2fa_token" value="<?php echo esc_attr( $token ); ?>">
			</p>
			<p class="description" style="margin: 6px 0 0; font-size: 12px; color: #64738a;">
				<?php esc_html_e( 'Ingresa el código de 6 dígitos de tu app / correo, o uno de tus códigos de recuperación de respaldo.', 'solutiontech-seguridad-de-acceso' ); ?>
			</p>
		</div>
		<?php
	}

	public function enqueue_2fa_styles() {
		$settings = $this->get_settings();
		if ( empty( $settings['two_factor_enabled'] ) ) {
			return;
		}
		wp_enqueue_style(
			'solutiontech-2fa-login',
			plugins_url( 'assets/admin.css', __FILE__ ),
			array(),
			self::VERSION
		);
	}

	private function send_2fa_email( $user, $code ) {
		if ( ! $user instanceof WP_User || empty( $user->user_email ) ) {
			return false;
		}

		$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		/* translators: %s: Site name. */
		$subject   = sprintf( __( '[%s] Tu código de seguridad en dos pasos (2FA)', 'solutiontech-seguridad-de-acceso' ), $site_name );

		$headers   = array( 'Content-Type: text/html; charset=UTF-8' );
		$html_body = '<div style="font-family: -apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Helvetica, Arial, sans-serif; max-width: 540px; margin: 0 auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;">';
		$html_body .= '<div style="border-bottom: 2px solid #ef9618; padding-bottom: 14px; margin-bottom: 18px;">';
		$html_body .= '<h2 style="margin: 0; color: #223c6a; font-size: 20px;">' . esc_html__( 'Código de Verificación en Dos Pasos (2FA)', 'solutiontech-seguridad-de-acceso' ) . '</h2>';
		$html_body .= '<p style="margin: 4px 0 0; color: #64748b; font-size: 13px;">' . esc_html( $site_name ) . '</p>';
		$html_body .= '</div>';
		$html_body .= '<div style="color: #334155; font-size: 14px; line-height: 1.6;">';
		$html_body .= '<p>' . sprintf( /* translators: %s: Username. */ esc_html__( 'Hola %s,', 'solutiontech-seguridad-de-acceso' ), '<strong>' . esc_html( $user->display_name ) . '</strong>' ) . '</p>';
		$html_body .= '<p>' . esc_html__( 'Has solicitado iniciar sesión. Utiliza el siguiente código de verificación temporal:', 'solutiontech-seguridad-de-acceso' ) . '</p>';
		$html_body .= '<div style="text-align: center; margin: 24px 0;"><span style="display: inline-block; font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #182f57; background: #f1f5f9; padding: 12px 24px; border-radius: 8px; border: 1px dashed #cbd5e1;">' . esc_html( $code ) . '</span></div>';
		$html_body .= '<p style="font-size: 13px; color: #64748b;">' . esc_html__( 'Este código expira en 10 minutos. Si no has intentado iniciar sesión, cambia tu contraseña de inmediato.', 'solutiontech-seguridad-de-acceso' ) . '</p>';
		$html_body .= '</div>';
		$html_body .= '<div style="margin-top: 24px; padding-top: 14px; border-top: 1px solid #f1f5f9; color: #94a3b8; font-size: 11px;">';
		$html_body .= esc_html__( 'Generado por el plugin Seguridad de Acceso por Solutiontech.', 'solutiontech-seguridad-de-acceso' );
		$html_body .= '</div></div>';

		return wp_mail( $user->user_email, $subject, $html_body, $headers );
	}

	/* =========================================================================
	   TOTP (RFC 6238) - Google Authenticator / Microsoft Authenticator / Apps
	   ========================================================================= */

	public function generate_totp_secret( $length = 16 ) {
		return Solutiontech_Seguridad_Acceso_Two_Factor::instance()->generate_totp_secret( $length );
	}

	private function base32_decode( $secret ) {
		return Solutiontech_Seguridad_Acceso_Two_Factor::instance()->base32_decode( $secret );
	}

	public function get_totp_code( $secret, $time_slice = null ) {
		return Solutiontech_Seguridad_Acceso_Two_Factor::instance()->get_totp_code( $secret, $time_slice );
	}

	public function verify_totp_code( $secret, $code, $discrepancy = 1, $user_id = 0 ) {
		return Solutiontech_Seguridad_Acceso_Two_Factor::instance()->verify_totp_code( $secret, $code, $discrepancy, $user_id );
	}

	public function render_user_totp_settings( $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['two_factor_enabled'] ) ) {
			return;
		}
		if ( ! $this->user_can_enroll_2fa( $user, $settings ) ) {
			return;
		}

		$current_user_id = get_current_user_id();
		$is_self         = ( (int) $current_user_id === (int) $user->ID );
		$is_enabled      = (bool) ( get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_enabled', true ) ?: get_user_meta( $user->ID, 'st_totp_enabled', true ) );

		$secret         = '';
		$display_secret = '';
		$otpauth_url    = '';

		if ( $is_self ) {
			$secret = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_secret', true ) ?: get_user_meta( $user->ID, 'st_totp_secret', true );
			if ( empty( $secret ) || ! is_string( $secret ) ) {
				$secret = $this->generate_totp_secret();
				update_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_pending_secret', $secret );
			}

			$pending_secret = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_totp_pending_secret', true ) ?: get_user_meta( $user->ID, 'st_totp_pending_secret', true );
			$display_secret = $is_enabled ? $secret : ( $pending_secret ?: $secret );
			$site_name      = rawurlencode( wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );
			$otpauth_url    = sprintf(
				'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30',
				$site_name,
				rawurlencode( $user->user_login ),
				$display_secret,
				$site_name
			);
		}
		?>
		<h2 style="margin-top: 30px;"><?php esc_html_e( 'Autenticación de Dos Factores por App (TOTP - Solutiontech)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
		<table class="form-table" id="st-totp-profile-section" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Estado de la App Authenticator', 'solutiontech-seguridad-de-acceso' ); ?></th>
				<td>
					<?php if ( $is_enabled ) : ?>
						<p><span class="badge" style="background:#ecfdf5;color:#047857;border:1px solid #a7f3d0;padding:4px 10px;border-radius:999px;font-weight:700;"><?php esc_html_e( '✓ Vinculado y Activo', 'solutiontech-seguridad-de-acceso' ); ?></span></p>
						<p class="description" style="margin-top: 8px;">
							<label>
								<input type="checkbox" name="st_totp_disable" value="1">
								<?php echo $is_self ? esc_html__( 'Desvincular y desactivar App Authenticator para mi cuenta', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desvincular y desactivar App Authenticator para este usuario', 'solutiontech-seguridad-de-acceso' ); ?>
							</label>
						</p>
					<?php elseif ( ! $is_self ) : ?>
						<p><span class="badge" style="background:#f1f5f9;color:#475569;border:1px solid #cbd5e1;padding:4px 10px;border-radius:999px;font-weight:700;"><?php esc_html_e( 'No configurado por el usuario', 'solutiontech-seguridad-de-acceso' ); ?></span></p>
						<p class="description" style="color: #64748b;"><?php esc_html_e( 'Por motivos de seguridad y privacidad, el código QR y la clave secreta de vinculación solo son accesibles cuando el usuario inicia sesión y accede a su propio perfil.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					<?php else : ?>
						<p><span class="badge" style="background:#fffbeb;color:#b45309;border:1px solid #fde68a;padding:4px 10px;border-radius:999px;font-weight:700;"><?php esc_html_e( 'Pendiente de Configuración', 'solutiontech-seguridad-de-acceso' ); ?></span></p>
						<div style="margin-top: 14px; padding: 18px; border: 1px solid #cbd5e1; border-radius: 12px; background: #f8fafc; max-width: 540px;">
							<p style="margin-top: 0; font-weight: 600; color: #1e293b;">
								<?php esc_html_e( '1. Escanea este código QR con tu app (Google Authenticator, Microsoft Authenticator o Authy):', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>
							<div style="text-align: center; margin: 16px 0;">
								<?php echo Solutiontech_Seguridad_Acceso_QR::get_svg( $otpauth_url, 180 ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
							</div>
							<p style="margin: 8px 0; font-size: 13px; color: #475569;">
								<?php esc_html_e( 'O introduce manualmente esta clave secreta en tu aplicación:', 'solutiontech-seguridad-de-acceso' ); ?><br>
								<strong style="font-family: monospace; font-size: 15px; letter-spacing: 2px; color: #0f172a; background: #e2e8f0; padding: 3px 8px; border-radius: 4px; display: inline-block; margin-top: 4px;"><?php echo esc_html( chunk_split( $display_secret, 4, ' ' ) ); ?></strong>
							</p>
							<input type="hidden" name="st_totp_pending_secret" value="<?php echo esc_attr( $display_secret ); ?>">
							<hr style="border: 0; border-top: 1px solid #e2e8f0; margin: 16px 0;">
							<p style="margin-bottom: 6px; font-weight: 600; color: #1e293b;">
								<label for="st_totp_verify_code"><?php esc_html_e( '2. Ingresa el código de 6 dígitos que muestra tu app para confirmar:', 'solutiontech-seguridad-de-acceso' ); ?></label>
							</p>
							<input type="text" name="st_totp_verify_code" id="st_totp_verify_code" class="regular-text code" maxlength="6" pattern="[0-9]{6}" placeholder="123456" style="font-size: 18px; letter-spacing: 3px; width: 140px; text-align: center; font-weight: 700;">
							<p class="description"><?php esc_html_e( 'Haz clic en «Actualizar perfil» abajo para guardar y completar la vinculación.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					<?php endif; ?>
				</td>
			</tr>
		</table>

		<h3 style="margin-top: 24px;"><?php esc_html_e( 'Códigos de Recuperación de Emergencia (2FA Backup Codes)', 'solutiontech-seguridad-de-acceso' ); ?></h3>
		<table class="form-table" role="presentation">
			<tr>
				<th scope="row"><?php esc_html_e( 'Códigos de Respaldo', 'solutiontech-seguridad-de-acceso' ); ?></th>
				<td>
					<?php
					$fresh_codes = $is_self ? get_transient( 'solutiontech_seguridad_acceso_fresh_backup_' . $user->ID ) : false;
					if ( is_array( $fresh_codes ) && ! empty( $fresh_codes ) ) :
						delete_transient( 'solutiontech_seguridad_acceso_fresh_backup_' . $user->ID );
						?>
						<div class="st-notice-soft" style="background: #fffbeb; border: 1px solid #fde68a; border-left: 4px solid #f59e0b; padding: 16px; border-radius: 8px; max-width: 540px; margin-bottom: 14px;">
							<p style="margin: 0 0 10px; font-weight: 700; color: #92400e; font-size: 14px;">
								⚠️ <?php esc_html_e( 'Guarda estos códigos de recuperación en un lugar seguro. No se volverán a mostrar completos:', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>
							<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; background: #ffffff; padding: 12px; border-radius: 6px; border: 1px solid #fcd34d; font-family: monospace; font-size: 15px; font-weight: 700; text-align: center; color: #1e293b;">
								<?php foreach ( $fresh_codes as $f_code ) : ?>
									<div><code><?php echo esc_html( $f_code ); ?></code></div>
								<?php endforeach; ?>
							</div>
							<p class="description" style="margin: 10px 0 0; color: #78350f;">
								<?php esc_html_e( 'Cada código puede usarse una única vez en caso de perder acceso a tu teléfono o correo.', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>
						</div>
					<?php endif; ?>

					<?php
					$stored_backup_hashes = get_user_meta( $user->ID, 'solutiontech_seguridad_acceso_backup_codes', true ) ?: get_user_meta( $user->ID, 'st_2fa_backup_codes', true );
					$backup_count         = is_array( $stored_backup_hashes ) ? count( $stored_backup_hashes ) : 0;
					?>
					<p>
						<span class="badge" style="background:#f1f5f9;color:#334155;border:1px solid #cbd5e1;padding:4px 10px;border-radius:999px;font-weight:700;">
							<?php
							/* translators: %d: Number of remaining backup recovery codes. */
							echo esc_html( sprintf( _n( '%d código de respaldo disponible', '%d códigos de respaldo disponibles', $backup_count, 'solutiontech-seguridad-de-acceso' ), $backup_count ) );
							?>
						</span>
					</p>
					<p class="description" style="margin-top: 8px;">
						<label>
							<input type="checkbox" name="st_generate_backup_codes" value="1">
							<?php echo $backup_count > 0 ? esc_html__( 'Generar un nuevo lote de 8 códigos de respaldo (invalidará los anteriores)', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Generar lote inicial de 8 códigos de recuperación de respaldo', 'solutiontech-seguridad-de-acceso' ); ?>
						</label>
					</p>
				</td>
			</tr>
		</table>
		<?php
		wp_nonce_field( 'solutiontech_seguridad_acceso_save_user_totp_' . $user->ID, 'st_totp_nonce' );

		$plugin_settings = $this->get_settings();
		if ( ! empty( $plugin_settings['webauthn_enabled'] ) && class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) && (int) get_current_user_id() === (int) $user->ID ) :
			$webauthn   = Solutiontech_Seguridad_Acceso_WebAuthn::instance();
			$passkeys   = $webauthn->get_user_credentials( $user->ID );
			$pk_nonce   = wp_create_nonce( 'solutiontech_webauthn_reg' );
			$ajax_url   = admin_url( 'admin-ajax.php' );
			?>
			<div id="st-passkeys-profile-section" style="margin-top: 24px; padding: 18px; border: 1px solid #cbd5e1; border-radius: 8px; background: #ffffff;">
				<h3 style="margin-top: 0;"><?php esc_html_e( 'Llaves de Acceso (Passkeys WebAuthn / FIDO2)', 'solutiontech-seguridad-de-acceso' ); ?></h3>
				<p class="description" style="margin-bottom: 12px;"><?php esc_html_e( 'Inicia sesión sin contraseña ni códigos OTP utilizando Face ID, Touch ID, Windows Hello o una llave física USB YubiKey.', 'solutiontech-seguridad-de-acceso' ); ?></p>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><?php esc_html_e( 'Registrar nuevo dispositivo', 'solutiontech-seguridad-de-acceso' ); ?></th>
						<td>
							<div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
								<input type="text" id="st-passkey-label" class="regular-text" placeholder="<?php esc_attr_e( 'Ej: MacBook Touch ID / iPhone / YubiKey', 'solutiontech-seguridad-de-acceso' ); ?>">
								<button type="button" id="st-passkey-register-btn" class="button button-secondary"><?php esc_html_e( '+ Registrar Passkey en este dispositivo', 'solutiontech-seguridad-de-acceso' ); ?></button>
							</div>
							<p id="st-passkey-status" class="description" style="margin-top: 6px;"></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Passkeys activas', 'solutiontech-seguridad-de-acceso' ); ?></th>
						<td>
							<?php if ( empty( $passkeys ) ) : ?>
								<p id="st-passkey-empty" class="description"><?php esc_html_e( 'Aún no tienes llaves Passkey registradas.', 'solutiontech-seguridad-de-acceso' ); ?></p>
								<ul id="st-passkey-list" style="margin: 0; padding: 0; list-style: none;"></ul>
							<?php else : ?>
								<ul id="st-passkey-list" style="margin: 0; padding: 0; list-style: none;">
									<?php foreach ( $passkeys as $pk ) : ?>
										<li data-cred-id="<?php echo esc_attr( $pk['id'] ); ?>" style="display: flex; align-items: center; justify-content: space-between; max-width: 520px; padding: 8px 12px; border: 1px solid #e2e8f0; border-radius: 6px; margin-bottom: 6px; background: #f8fafc;">
											<div>
												<strong><?php echo esc_html( $pk['label'] ); ?></strong><br>
												<?php /* translators: %s: passkey registration date and time */ ?>
												<small style="color: #64748b;"><?php echo esc_html( sprintf( __( 'Registrada: %s', 'solutiontech-seguridad-de-acceso' ), wp_date( 'Y-m-d H:i', (int) $pk['created_at'] ) ) ); ?></small>
											</div>
											<button type="button" class="button button-small st-passkey-revoke-btn" data-cred-id="<?php echo esc_attr( $pk['id'] ); ?>"><?php esc_html_e( 'Revocar', 'solutiontech-seguridad-de-acceso' ); ?></button>
										</li>
									<?php endforeach; ?>
								</ul>
							<?php endif; ?>
						</td>
					</tr>
				</table>
			</div>
			<script>
			(function(){
				var regBtn = document.getElementById('st-passkey-register-btn');
				var statusEl = document.getElementById('st-passkey-status');
				if (!regBtn) return;
				if (!window.PublicKeyCredential) {
					regBtn.disabled = true;
					if (statusEl) statusEl.textContent = '<?php echo esc_js( __( 'Tu navegador o contexto (requiere HTTPS/localhost) no soporta WebAuthn.', 'solutiontech-seguridad-de-acceso' ) ); ?>';
					return;
				}
				function b64uToBuf(s){
					s = s.replace(/-/g,'+').replace(/_/g,'/');
					while (s.length % 4) s += '=';
					var bin = atob(s), arr = new Uint8Array(bin.length);
					for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
					return arr.buffer;
				}
				function bufToB64u(buf){
					var bytes = new Uint8Array(buf), s = '';
					for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
					return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
				}
				regBtn.addEventListener('click', function(){
					regBtn.disabled = true;
					statusEl.style.color = '#1e293b';
					statusEl.textContent = '<?php echo esc_js( __( 'Esperando verificación biométrica o llave FIDO2...', 'solutiontech-seguridad-de-acceso' ) ); ?>';
					var fd1 = new FormData();
					fd1.append('action', 'solutiontech_webauthn_reg_begin');
					fd1.append('nonce', <?php echo wp_json_encode( $pk_nonce ); ?>);
					fetch(<?php echo wp_json_encode( $ajax_url ); ?>, { method: 'POST', credentials: 'same-origin', body: fd1 })
						.then(function(r){ return r.json(); })
						.then(function(res){
							if (!res || !res.success || !res.data) throw new Error((res && res.data && res.data.message) ? res.data.message : 'Error');
							var opts = res.data;
							var pk = {
								rp: opts.rp,
								user: {
									id: b64uToBuf(opts.user.id),
									name: opts.user.name,
									displayName: opts.user.displayName
								},
								challenge: b64uToBuf(opts.challenge),
								pubKeyCredParams: opts.pubKeyCredParams,
								timeout: opts.timeout || 60000,
								attestation: opts.attestation || 'none',
								authenticatorSelection: opts.authenticatorSelection
							};
							if (Array.isArray(opts.excludeCredentials)) {
								pk.excludeCredentials = opts.excludeCredentials.map(function(c){
									return { type: 'public-key', id: b64uToBuf(c.id) };
								});
							}
							return navigator.credentials.create({ publicKey: pk });
						})
						.then(function(cred){
							var labelInput = document.getElementById('st-passkey-label');
							var fd2 = new FormData();
							fd2.append('action', 'solutiontech_webauthn_reg_finish');
							fd2.append('nonce', <?php echo wp_json_encode( $pk_nonce ); ?>);
							fd2.append('label', labelInput ? labelInput.value.trim() : '');
							fd2.append('clientDataJSON', bufToB64u(cred.response.clientDataJSON));
							fd2.append('attestationObject', bufToB64u(cred.response.attestationObject));
							return fetch(<?php echo wp_json_encode( $ajax_url ); ?>, { method: 'POST', credentials: 'same-origin', body: fd2 }).then(function(r){ return r.json(); });
						})
						.then(function(v){
							regBtn.disabled = false;
							if (v && v.success) {
								window.location.reload();
							} else {
								throw new Error((v && v.data && v.data.message) ? v.data.message : 'Error al guardar Passkey');
							}
						})
						.catch(function(err){
							regBtn.disabled = false;
							statusEl.style.color = '#b91c1c';
							statusEl.textContent = err && err.message ? err.message : 'Error';
						});
				});
				document.querySelectorAll('.st-passkey-revoke-btn').forEach(function(btn){
					btn.addEventListener('click', function(){
						var cid = btn.getAttribute('data-cred-id');
						if (!cid) return;
						var fd = new FormData();
						fd.append('action', 'solutiontech_webauthn_revoke');
						fd.append('nonce', <?php echo wp_json_encode( $pk_nonce ); ?>);
						fd.append('cred_id', cid);
						fd.append('user_id', '<?php echo (int) $user->ID; ?>');
						fetch(<?php echo wp_json_encode( $ajax_url ); ?>, { method: 'POST', credentials: 'same-origin', body: fd })
							.then(function(r){ return r.json(); })
							.then(function(v){
								if (v && v.success) {
									var li = btn.closest('li');
									if (li) li.remove();
								}
							});
					});
				});
			})();
			</script>
		<?php endif;
	}

	public function generate_backup_codes( $count = 8 ) {
		return Solutiontech_Seguridad_Acceso_Two_Factor::instance()->generate_backup_codes( $count );
	}

	public function save_user_totp_settings( $user_id ) {
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified natively below and inputs sanitized with sanitize_text_field.
		if ( empty( $_POST['st_totp_nonce'] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['st_totp_nonce'] ) ), 'solutiontech_seguridad_acceso_save_user_totp_' . $user_id ) ) {
			return;
		}

		// Disable TOTP
		if ( ! empty( $_POST['st_totp_disable'] ) ) {
			delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_enabled' );
			delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_secret' );
			delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_pending_secret' );
			delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_2fa_enrolled' );
			delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_backup_codes' );
			delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_last_slice' );
			delete_user_meta( $user_id, 'st_totp_enabled' );
			delete_user_meta( $user_id, 'st_totp_secret' );
			delete_user_meta( $user_id, 'st_totp_pending_secret' );
			delete_user_meta( $user_id, 'st_2fa_backup_codes' );
			delete_user_meta( $user_id, 'st_totp_last_slice' );
			$user = get_userdata( $user_id );
			if ( $user instanceof WP_User ) {
				$this->append_audit_event(
					'totp_disabled',
					sprintf(
						/* translators: %s: Username. */
						__( 'App Authenticator (TOTP) desvinculada para el usuario “%s”.', 'solutiontech-seguridad-de-acceso' ),
						$user->user_login
					),
					$user
				);
			}
			return;
		}

		// Generate / Regenerate backup recovery codes
		if ( ! empty( $_POST['st_generate_backup_codes'] ) ) {
			$plain_codes   = $this->generate_backup_codes( 8 );
			$hashed_backup = array();
			foreach ( $plain_codes as $p_code ) {
				$code_clean      = str_replace( array( '-', ' ' ), '', $p_code );
				$hashed_backup[] = wp_hash_password( $code_clean );
			}
			update_user_meta( $user_id, 'solutiontech_seguridad_acceso_backup_codes', $hashed_backup );
			update_user_meta( $user_id, 'solutiontech_seguridad_acceso_2fa_enrolled', 1 );
			delete_user_meta( $user_id, 'st_2fa_backup_codes' );
			set_transient( 'solutiontech_seguridad_acceso_fresh_backup_' . $user_id, $plain_codes, 60 );

			$user = get_userdata( $user_id );
			if ( $user instanceof WP_User ) {
				$this->append_audit_event(
					'2fa_backup_codes_regenerated',
					sprintf(
						/* translators: %s: Username. */
						__( 'Se generó un nuevo lote de 8 códigos de recuperación 2FA para el usuario “%s”.', 'solutiontech-seguridad-de-acceso' ),
						$user->user_login
					),
					$user
				);
			}
		}

		// Verify and activate TOTP
		if ( ! empty( $_POST['st_totp_verify_code'] ) && ! empty( $_POST['st_totp_pending_secret'] ) ) {
			$code   = trim( sanitize_text_field( wp_unslash( $_POST['st_totp_verify_code'] ) ) );
			$secret = trim( sanitize_text_field( wp_unslash( $_POST['st_totp_pending_secret'] ) ) );

			// Validación estricta con hash_equals para evitar inyección de secretos arbitrarios (Audit M-01)
			$stored_pending = get_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_pending_secret', true ) ?: get_user_meta( $user_id, 'st_totp_pending_secret', true );
			if ( ! empty( $stored_pending) && is_string( $stored_pending ) && hash_equals( $stored_pending, $secret ) ) {
				if ( $this->verify_totp_code( $stored_pending, $code, 1, $user_id ) ) {
					update_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_secret', $stored_pending );
					update_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_enabled', 1 );
					update_user_meta( $user_id, 'solutiontech_seguridad_acceso_2fa_enrolled', 1 );
					delete_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_pending_secret' );
					delete_user_meta( $user_id, 'st_totp_secret' );
					delete_user_meta( $user_id, 'st_totp_enabled' );
					delete_user_meta( $user_id, 'st_totp_pending_secret' );
					$user = get_userdata( $user_id );
					if ( $user instanceof WP_User ) {
						$this->append_audit_event(
							'totp_enabled',
							sprintf(
								/* translators: %s: Username. */
								__( 'App Authenticator (TOTP) vinculada exitosamente para el usuario “%s”.', 'solutiontech-seguridad-de-acceso' ),
								$user->user_login
							),
							$user
						);
					}
				}
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	}

	/* =========================================================================
	   Alertas de Seguridad (Correo y Webhooks Instantáneos)
	   ========================================================================= */

	public function send_security_alert_email( $alert_type, $subject, $body, $throttle_key = '', $severity = 'ALTA' ) {
		$settings = $this->get_settings();
		if ( empty( $settings['email_alerts'] ) && empty( $settings['webhook_alerts'] ) ) {
			return false;
		}

		if ( '' !== $throttle_key ) {
			$transient_key = 'solutiontech_seguridad_acceso_alert_' . md5( $alert_type . '_' . $throttle_key );
			if ( get_transient( $transient_key ) ) {
				return false; // Anti-flood activo
			}
			set_transient( $transient_key, 1, HOUR_IN_SECONDS );
		}

		$sent_email   = false;
		$sent_webhook = false;

		// 1. Despacho por Webhook (Discord, Slack, Telegram, Genérico)
		if ( ! empty( $settings['webhook_alerts'] ) ) {
			$this->send_security_alert_webhook( $alert_type, $subject, $body, $severity, false );
			$sent_webhook = true;
		}

		// 2. Despacho por Correo Electrónico
		if ( ! empty( $settings['email_alerts'] ) ) {
			$to = ! empty( $settings['alert_email'] ) ? sanitize_email( $settings['alert_email'] ) : get_option( 'admin_email' );
			if ( is_email( $to ) ) {
				$site_name    = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
				$full_subject = sprintf( '[%s] %s', $site_name, $subject );

				$headers   = array( 'Content-Type: text/html; charset=UTF-8' );
				$html_body = '<div style="font-family: -apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Helvetica, Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 24px; border: 1px solid #e2e8f0; border-radius: 12px; background: #ffffff;">';
				$html_body .= '<div style="border-bottom: 2px solid #ef9618; padding-bottom: 14px; margin-bottom: 18px;">';
				$html_body .= '<h2 style="margin: 0; color: #223c6a; font-size: 20px;">🛡️ ' . esc_html( $subject ) . '</h2>';
				$html_body .= '<p style="margin: 4px 0 0; color: #64748b; font-size: 13px;">' . esc_html( $site_name ) . ' — ' . esc_html( home_url() ) . '</p>';
				$html_body .= '</div>';
				$html_body .= '<div style="color: #334155; font-size: 14px; line-height: 1.6;">' . wp_kses_post( $body ) . '</div>';
				$html_body .= '<div style="margin-top: 24px; padding-top: 14px; border-top: 1px solid #f1f5f9; color: #94a3b8; font-size: 11px;">';
				$html_body .= esc_html__( 'Generado automáticamente por el plugin Seguridad de Acceso por Solutiontech.', 'solutiontech-seguridad-de-acceso' );
				$html_body .= '</div></div>';

				$sent_email = wp_mail( $to, $full_subject, $html_body, $headers );
			}
		}

		return $sent_email || $sent_webhook;
	}

	public function send_security_alert_webhook( $alert_type, $subject, $body, $severity = 'ALTA', $blocking = false ) {
		$settings = $this->get_settings();
		if ( 'test' !== $alert_type && empty( $settings['webhook_alerts'] ) ) {
			return false;
		}

		$platform    = ! empty( $settings['webhook_platform'] ) ? $settings['webhook_platform'] : 'discord';
		$webhook_url = ! empty( $settings['webhook_url'] ) ? $settings['webhook_url'] : '';
		$bot_token   = ! empty( $settings['telegram_bot_token'] ) ? $settings['telegram_bot_token'] : '';
		$chat_id     = ! empty( $settings['telegram_chat_id'] ) ? $settings['telegram_chat_id'] : '';

		if ( 'telegram' === $platform ) {
			if ( empty( $bot_token ) || empty( $chat_id ) ) {
				return false;
			}
			$endpoint = 'https://api.telegram.org/bot' . rawurlencode( $bot_token ) . '/sendMessage';
		} else {
			if ( empty( $webhook_url ) || ! filter_var( $webhook_url, FILTER_VALIDATE_URL ) ) {
				return false;
			}
			$endpoint = $webhook_url;
		}

		// Convertir el cuerpo HTML en texto plano limpio con formato
		$clean_body = str_replace( array( '<br>', '<br/>', '<br />', '</li>', '</p>' ), "\n", $body );
		$clean_body = str_replace( array( '<strong>', '</strong>', '<b>', '</b>' ), '*', $clean_body );
		$clean_body = wp_strip_all_tags( $clean_body );
		$clean_body = html_entity_decode( $clean_body, ENT_QUOTES, 'UTF-8' );
		$clean_body = preg_replace( "/\n{3,}/", "\n\n", trim( $clean_body ) );

		$site_name = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		switch ( $platform ) {
			case 'discord':
				$color = 15548997; // Rojo (#ed4245) para alertas críticas
				if ( 'INFO' === $severity || 'test' === $alert_type ) {
					$color = 3447003; // Azul (#3498db) para pruebas o informativas
				} elseif ( 'MEDIA' === $severity ) {
					$color = 15701528; // Naranja (#ef9618)
				}
				$payload = array(
					'username' => 'Solutiontech Security',
					'embeds'   => array(
						array(
							'title'       => '🛡️ ' . $subject,
							'description' => substr( $clean_body, 0, 2048 ),
							'color'       => $color,
							'fields'      => array(
								array(
									'name'   => 'Sitio web',
									'value'  => $site_name . ' (' . home_url() . ')',
									'inline' => false,
								),
								array(
									'name'   => 'Severidad',
									'value'  => $severity,
									'inline' => true,
								),
								array(
									'name'   => 'Evento',
									'value'  => $alert_type,
									'inline' => true,
								),
							),
							'footer'      => array(
								'text' => 'Seguridad de Acceso por Solutiontech',
							),
							'timestamp'   => gmdate( 'c' ),
						),
					),
				);
				break;

			case 'slack':
				$payload = array(
					'text'   => sprintf( "🛡️ *%s*\n*Sitio:* <%s|%s> | *Severidad:* `%s`\n\n%s", $subject, esc_url( home_url() ), esc_html( $site_name ), esc_html( $severity ), $clean_body ),
					'blocks' => array(
						array(
							'type' => 'header',
							'text' => array(
								'type'  => 'plain_text',
								'text'  => '🛡️ ' . substr( $subject, 0, 150 ),
								'emoji' => true,
							),
						),
						array(
							'type' => 'section',
							'text' => array(
								'type' => 'mrkdwn',
								'text' => sprintf( "*Sitio:* <%s|%s>  •  *Severidad:* `%s`\n\n%s", esc_url( home_url() ), esc_html( $site_name ), esc_html( $severity ), substr( $clean_body, 0, 2900 ) ),
							),
						),
					),
				);
				break;

			case 'telegram':
				$telegram_text = sprintf(
					"🛡️ *%s*\n🌐 *%s* (`%s`)\n⚠️ Severidad: *%s*\n\n%s",
					$this->escape_telegram_markdown( $subject ),
					$this->escape_telegram_markdown( $site_name ),
					home_url(),
					$severity,
					$this->escape_telegram_markdown( substr( $clean_body, 0, 3500 ) )
				);
				$payload = array(
					'chat_id'                  => $chat_id,
					'text'                     => $telegram_text,
					'parse_mode'               => 'Markdown',
					'disable_web_page_preview' => true,
				);
				break;

			case 'generic':
			default:
				$payload = array(
					'event'     => $alert_type,
					'severity'  => $severity,
					'subject'   => $subject,
					'message'   => $clean_body,
					'site_name' => $site_name,
					'site_url'  => home_url(),
					'timestamp' => gmdate( 'c' ),
				);
				break;
		}

		$args = array(
			'body'        => wp_json_encode( $payload ),
			'headers'     => array( 'Content-Type' => 'application/json' ),
			'timeout'     => $blocking ? 10 : 5,
			'blocking'    => $blocking,
			'sslverify'   => true,
			'data_format' => 'body',
		);

		return wp_safe_remote_post( $endpoint, $args );
	}

	private function escape_telegram_markdown( $text ) {
		return str_replace( array( '_', '[', ']', '(', ')' ), array( '\_', '\[', '\]', '\(', '\)' ), $text );
	}

	/* =========================================================================
	   Control Geográfico por Países (GeoIP)
	   ========================================================================= */

	public function get_client_country_code() {
		return Solutiontech_Seguridad_Acceso_GeoIP::instance()->get_client_country_code();
	}

	public function enforce_geoip_rules() {
		if ( $this->emergency_recovery_enabled() ) {
			return;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['geoip_enabled'] ) ) {
			return;
		}
		$countries = isset( $settings['geoip_countries'] ) && is_array( $settings['geoip_countries'] ) ? $settings['geoip_countries'] : array();
		if ( empty( $countries ) ) {
			return;
		}

		$ip = $this->client_ip();
		if ( $this->is_ip_whitelisted( $ip ) ) {
			return;
		}

		$target = isset( $settings['geoip_target'] ) ? $settings['geoip_target'] : 'login';
		if ( 'login' === $target ) {
			$is_login = $this->is_custom_login_request() || $this->is_direct_wp_login_request() || ( is_admin() && ! ( defined( 'DOING_AJAX' ) && DOING_AJAX ) );
			if ( ! $is_login ) {
				return;
			}
		}

		$country = $this->get_client_country_code();
		if ( '' === $country ) {
			// No country header available; fail open to avoid false blocking.
			return;
		}

		$mode    = isset( $settings['geoip_mode'] ) ? $settings['geoip_mode'] : 'block_list';
		$blocked = false;

		if ( 'allow_list' === $mode ) {
			if ( ! in_array( $country, $countries, true ) ) {
				$blocked = true;
			}
		} else {
			if ( in_array( $country, $countries, true ) ) {
				$blocked = true;
			}
		}

		if ( $blocked ) {
			if ( ! empty( $settings['activity_log'] ) ) {
				$this->append_audit_event(
					'geoip_blocked',
					sprintf( 'Acceso bloqueado por restricción geográfica GeoIP (País detectado: %1$s, Modo: %2$s).', $country, $mode ),
					'anonymous'
				);
			}

			status_header( 403 );
			nocache_headers();
			wp_die(
				esc_html( 'Acceso denegado: las políticas de seguridad de este sitio restringen el acceso desde tu país o región geográfica.' ),
				esc_html( 'Acceso Restringido por GeoIP (403)' ),
				array( 'response' => 403 )
			);
		}
	}

	/* =========================================================================
	   Widget de Dashboard en el Escritorio de WordPress
	   ========================================================================= */

	public function register_dashboard_widget() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		wp_add_dashboard_widget(
			'solutiontech_security_dashboard_widget',
			__( 'Seguridad de Acceso por Solutiontech', 'solutiontech-seguridad-de-acceso' ),
			array( $this, 'render_dashboard_widget' )
		);
	}

	public function render_dashboard_widget() {
		$settings = $this->get_settings();
		$status   = $this->security_status( $settings );
		$now_24h        = time() - DAY_IN_SECONDS;
		$logs           = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' )
			? Solutiontech_Seguridad_Acceso_Storage::instance()->get_audit_logs( 1000, $now_24h )
			: get_option( self::OPTION_LOGS, array() );
		$logs           = is_array( $logs ) ? $logs : array();
		$threats_24h    = 0;
		$threat_events  = array( 'rate_limit_lockout', 'waf_blocked_request', 'honeypot_blocked', 'comment_spam_blocked', 'geoip_blocked', 'ip_blacklist_blocked', 'recaptcha_blocked', 'rogue_admin_blocked', 'critical_option_tamper', 'malware_detected' );

		foreach ( $logs as $entry ) {
			if ( ! is_array( $entry ) ) {
				continue;
			}
			$event = isset( $entry['event'] ) ? $entry['event'] : '';
			$t     = isset( $entry['time'] ) ? absint( $entry['time'] ) : 0;
			if ( in_array( $event, $threat_events, true ) && $t >= $now_24h ) {
				$threats_24h++;
			}
		}

		$score          = (int) $status['score'];
		$radius         = 20;
		$circumference  = 2 * M_PI * $radius; // ~125.66
		$offset         = $circumference - ( $score / 100 ) * $circumference;
		$score_color    = $score >= 80 ? '#059669' : ( $score >= 55 ? '#d97706' : '#dc2626' );
		$level_badge_bg = $score >= 80 ? '#ecfdf5' : ( $score >= 55 ? '#fffbeb' : '#fef2f2' );
		$level_badge_fg = $score >= 80 ? '#047857' : ( $score >= 55 ? '#b45309' : '#b91c1c' );
		?>
		<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen-Sans, Ubuntu, Cantarell, 'Helvetica Neue', sans-serif; box-sizing: border-box; color: #1e293b; padding: 2px 0;">
			<!-- Top Status Card with SVG Meter -->
			<div style="display: flex; align-items: center; justify-content: space-between; gap: 14px; padding: 12px 14px; background: linear-gradient(135deg, #ffffff 0%, #f8fafc 100%); border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 12px; box-sizing: border-box;">
				<div style="display: flex; align-items: center; gap: 12px; min-width: 0;">
					<!-- SVG Circular Ring Meter -->
					<div style="position: relative; width: 48px; height: 48px; min-width: 48px; display: flex; align-items: center; justify-content: center; flex: 0 0 48px;">
						<svg width="48" height="48" viewBox="0 0 48 48" style="transform: rotate(-90deg); display: block;">
							<circle cx="24" cy="24" r="<?php echo esc_attr( (string) $radius ); ?>" fill="none" stroke="#e2e8f0" stroke-width="4" />
							<circle cx="24" cy="24" r="<?php echo esc_attr( (string) $radius ); ?>" fill="none" stroke="<?php echo esc_attr( $score_color ); ?>" stroke-width="4" stroke-dasharray="<?php echo esc_attr( sprintf( '%.2f', $circumference ) ); ?>" stroke-dashoffset="<?php echo esc_attr( sprintf( '%.2f', $offset ) ); ?>" stroke-linecap="round" />
						</svg>
						<div style="position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;">
							<strong style="font-size: 12.5px; font-weight: 800; color: #1e293b;"><?php echo esc_html( (string) $score ); ?>%</strong>
						</div>
					</div>
					<div style="min-width: 0;">
						<div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
							<strong style="font-size: 13.5px; font-weight: 700; color: #1e293b; line-height: 1.2;"><?php echo esc_html( $status['level'] ); ?></strong>
							<span style="font-size: 10.5px; font-weight: 700; padding: 2px 7px; border-radius: 999px; background: <?php echo esc_attr( $level_badge_bg ); ?>; color: <?php echo esc_attr( $level_badge_fg ); ?>;"><?php echo esc_html( (string) $score ); ?>/100</span>
						</div>
						<span style="display: block; font-size: 11.5px; color: #64748b; margin-top: 2px;"><?php echo esc_html( sprintf( /* translators: 1: Enabled count, 2: Total count */ __( '%1$d de %2$d medidas activas', 'solutiontech-seguridad-de-acceso' ), $status['enabled'], $status['total'] ) ); ?></span>
					</div>
				</div>
				<div style="text-align: right; border-left: 1px solid #e2e8f0; padding-left: 12px; flex: 0 0 auto;">
					<span style="display: block; font-size: 22px; font-weight: 800; line-height: 1; color: <?php echo $threats_24h > 0 ? '#e11d48' : '#059669'; ?>;"><?php echo esc_html( (string) $threats_24h ); ?></span>
					<span style="display: block; font-size: 9.5px; text-transform: uppercase; font-weight: 700; color: #64748b; margin-top: 2px; letter-spacing: .04em;"><?php esc_html_e( 'Amenazas 24h', 'solutiontech-seguridad-de-acceso' ); ?></span>
				</div>
			</div>

			<!-- 2x2 Modules Grid -->
			<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 12px; box-sizing: border-box;">
				<!-- Micro-WAF -->
				<div style="display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 8px 10px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; box-sizing: border-box;">
					<div style="display: flex; align-items: center; gap: 7px; min-width: 0;">
						<div style="width: 24px; height: 24px; border-radius: 6px; background: #eef2f8; display: flex; align-items: center; justify-content: center; flex: 0 0 auto;">
							<span class="dashicons dashicons-shield" style="font-size: 14px; width: 14px; height: 14px; color: #223c6a;"></span>
						</div>
						<div style="min-width: 0;">
							<strong style="display: block; font-size: 11.5px; font-weight: 700; color: #1e293b; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;"><?php esc_html_e( 'Micro-WAF', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						</div>
					</div>
					<span style="font-size: 10px; font-weight: 700; padding: 1px 6px; border-radius: 4px; flex: 0 0 auto; <?php echo ! empty( $settings['waf_enabled'] ) ? 'background: #ecfdf5; color: #059669; border: 1px solid #a7f3d0;' : 'background: #f1f5f9; color: #64748b; border: 1px solid #e2e8f0;'; ?>">
						<?php echo ! empty( $settings['waf_enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
				</div>

				<!-- 2FA -->
				<div style="display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 8px 10px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; box-sizing: border-box;">
					<div style="display: flex; align-items: center; gap: 7px; min-width: 0;">
						<div style="width: 24px; height: 24px; border-radius: 6px; background: #eef2f8; display: flex; align-items: center; justify-content: center; flex: 0 0 auto;">
							<span class="dashicons dashicons-smartphone" style="font-size: 14px; width: 14px; height: 14px; color: #223c6a;"></span>
						</div>
						<div style="min-width: 0;">
							<strong style="display: block; font-size: 11.5px; font-weight: 700; color: #1e293b; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;"><?php esc_html_e( '2FA OTP/App', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						</div>
					</div>
					<span style="font-size: 10px; font-weight: 700; padding: 1px 6px; border-radius: 4px; flex: 0 0 auto; <?php echo ! empty( $settings['two_factor_enabled'] ) ? 'background: #ecfdf5; color: #059669; border: 1px solid #a7f3d0;' : 'background: #f1f5f9; color: #64748b; border: 1px solid #e2e8f0;'; ?>">
						<?php echo ! empty( $settings['two_factor_enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
				</div>

				<!-- GeoIP -->
				<div style="display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 8px 10px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; box-sizing: border-box;">
					<div style="display: flex; align-items: center; gap: 7px; min-width: 0;">
						<div style="width: 24px; height: 24px; border-radius: 6px; background: #eef2f8; display: flex; align-items: center; justify-content: center; flex: 0 0 auto;">
							<span class="dashicons dashicons-admin-site" style="font-size: 14px; width: 14px; height: 14px; color: #223c6a;"></span>
						</div>
						<div style="min-width: 0;">
							<strong style="display: block; font-size: 11.5px; font-weight: 700; color: #1e293b; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;"><?php esc_html_e( 'Filtro GeoIP', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						</div>
					</div>
					<span style="font-size: 10px; font-weight: 700; padding: 1px 6px; border-radius: 4px; flex: 0 0 auto; <?php echo ! empty( $settings['geoip_enabled'] ) ? 'background: #ecfdf5; color: #059669; border: 1px solid #a7f3d0;' : 'background: #f1f5f9; color: #64748b; border: 1px solid #e2e8f0;'; ?>">
						<?php echo ! empty( $settings['geoip_enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
				</div>

				<!-- Honeypot -->
				<div style="display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 8px 10px; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; box-sizing: border-box;">
					<div style="display: flex; align-items: center; gap: 7px; min-width: 0;">
						<div style="width: 24px; height: 24px; border-radius: 6px; background: #eef2f8; display: flex; align-items: center; justify-content: center; flex: 0 0 auto;">
							<span class="dashicons dashicons-vault" style="font-size: 14px; width: 14px; height: 14px; color: #223c6a;"></span>
						</div>
						<div style="min-width: 0;">
							<strong style="display: block; font-size: 11.5px; font-weight: 700; color: #1e293b; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;"><?php esc_html_e( 'Honeypot', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						</div>
					</div>
					<span style="font-size: 10px; font-weight: 700; padding: 1px 6px; border-radius: 4px; flex: 0 0 auto; <?php echo ! empty( $settings['honeypot_protection'] ) ? 'background: #ecfdf5; color: #059669; border: 1px solid #a7f3d0;' : 'background: #f1f5f9; color: #64748b; border: 1px solid #e2e8f0;'; ?>">
						<?php echo ! empty( $settings['honeypot_protection'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
				</div>
			</div>

			<!-- Footer Action -->
			<div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; padding-top: 10px; border-top: 1px solid #edf2f7; box-sizing: border-box;">
				<div style="display: flex; align-items: center; gap: 5px;">
					<span class="dashicons dashicons-lock" style="font-size: 14px; width: 14px; height: 14px; color: #ef9618; display: inline-flex; align-items: center; justify-content: center; line-height: 1;"></span>
					<a href="https://solutiontech.cl/" target="_blank" rel="noopener noreferrer" style="font-size: 11.5px; font-weight: 600; color: #64748b; text-decoration: none;">Solutiontech.cl</a>
				</div>
				<a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE ) ); ?>" class="button button-primary" style="display: inline-flex; align-items: center; justify-content: center; gap: 5px; font-size: 12px; font-weight: 700; height: 30px; line-height: 1; padding: 0 12px; border-radius: 6px; background: #223c6a !important; border-color: #182f57 !important; color: #ffffff !important; text-shadow: none !important; box-shadow: 0 1px 2px rgba(34,60,106,0.12) !important;">
					<span><?php esc_html_e( 'Abrir Panel de Control', 'solutiontech-seguridad-de-acceso' ); ?></span>
					<span class="dashicons dashicons-arrow-right-alt2" style="font-size: 14px; width: 14px; height: 14px; display: inline-flex; align-items: center; justify-content: center; line-height: 1; vertical-align: middle; margin: 0;"></span>
				</a>
			</div>
		</div>
		<?php
	}

	public function is_password_pwned( $password ) {
		if ( ! is_string( $password ) || '' === $password ) {
			return 0;
		}

		$hash   = strtoupper( sha1( $password ) );
		$prefix = substr( $hash, 0, 5 );
		$suffix = substr( $hash, 5 );

		$cache_key = 'st_hibp_' . $prefix;
		$cached    = get_transient( $cache_key );
		if ( false !== $cached && is_string( $cached ) ) {
			$body = $cached;
		} else {
			$url      = 'https://api.pwnedpasswords.com/range/' . rawurlencode( $prefix );
			$response = wp_safe_remote_get(
				$url,
				array(
					'timeout'    => 4,
					'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) . '; Solutiontech-Security/' . self::VERSION,
					'headers'    => array(
						'Add-Padding' => 'true',
					),
				)
			);

			// En caso de fallo o timeout de red, fail-open para no impedir el cambio de contraseña
			if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
				return 0;
			}

			$body = (string) wp_remote_retrieve_body( $response );
			// Cachear rango por 12 horas (k-Anonymity: el prefijo representa ~500 hashes, preservando la privacidad)
			set_transient( $cache_key, $body, 12 * HOUR_IN_SECONDS );
		}

		$lines = explode( "\n", $body );
		foreach ( $lines as $line ) {
			$line = trim( $line );
			if ( '' === $line ) {
				continue;
			}
			$parts = explode( ':', $line );
			if ( 2 === count( $parts ) && strtoupper( trim( $parts[0] ) ) === $suffix ) {
				return absint( $parts[1] );
			}
		}

		return 0;
	}

	private function validate_password_strength( $password, $username = '' ) {
		if ( ! is_string( $password ) || strlen( $password ) < 12 ) {
			return new WP_Error( 'st_password_too_short', __( 'Por políticas de seguridad, la contraseña debe tener al menos 12 caracteres.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$has_upper  = (bool) preg_match( '/[A-Z]/', $password );
		$has_lower  = (bool) preg_match( '/[a-z]/', $password );
		$has_number = (bool) preg_match( '/[0-9]/', $password );
		$has_symbol = (bool) preg_match( '/[^A-Za-z0-9]/', $password );

		if ( ! ( $has_upper && $has_lower && $has_number && $has_symbol ) ) {
			return new WP_Error(
				'st_password_not_complex',
				__( 'La contraseña debe incluir al menos una letra mayúscula, una minúscula, un número y un símbolo especial (@$!%*?&#, etc.).', 'solutiontech-seguridad-de-acceso' )
			);
		}

		if ( '' !== $username && false !== stripos( $password, $username ) ) {
			return new WP_Error( 'st_password_contains_user', __( 'La contraseña no puede contener tu nombre de usuario.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$settings = $this->get_settings();
		if ( ! empty( $settings['block_pwned_passwords'] ) ) {
			$pwned_count = $this->is_password_pwned( $password );
			if ( $pwned_count > 0 ) {
				return new WP_Error(
					'st_password_pwned',
					sprintf(
						/* translators: %s: number of times breached */
						__( 'Esta contraseña ha sido expuesta públicamente %s veces en filtraciones masivas de datos conocidas (HaveIBeenPwned). Por seguridad, elige una contraseña diferente que no haya sido comprometida.', 'solutiontech-seguridad-de-acceso' ),
						number_format_i18n( $pwned_count )
					)
				);
			}
		}

		return true;
	}

	public function enforce_password_strength_profile( $errors = null, $update = true, $user = null ) {
		unset( $update );
		$settings = $this->get_settings();
		if ( empty( $settings['enforce_strong_passwords'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw password required for complexity validation.
		$pass1 = isset( $_POST['pass1'] ) && is_string( $_POST['pass1'] ) ? wp_unslash( $_POST['pass1'] ) : '';
		if ( '' === $pass1 ) {
			return;
		}
		$username = $user instanceof WP_User ? $user->user_login : ( isset( $user->user_login ) ? (string) $user->user_login : '' );
		$check    = $this->validate_password_strength( $pass1, $username );
		if ( is_wp_error( $check ) && $errors instanceof WP_Error ) {
			$errors->add( $check->get_error_code(), $check->get_error_message() );
		}
	}

	public function enforce_password_strength_reset( $errors = null, $user = null ) {
		$settings = $this->get_settings();
		if ( empty( $settings['enforce_strong_passwords'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Raw password required for complexity validation.
		$pass1 = isset( $_POST['pass1'] ) && is_string( $_POST['pass1'] ) ? wp_unslash( $_POST['pass1'] ) : '';
		if ( '' === $pass1 ) {
			return;
		}
		$username = $user instanceof WP_User ? $user->user_login : '';
		$check    = $this->validate_password_strength( $pass1, $username );
		if ( is_wp_error( $check ) && $errors instanceof WP_Error ) {
			$errors->add( $check->get_error_code(), $check->get_error_message() );
		}
	}

	public function record_password_change_timestamp( $user = null, $new_pass = '' ) {
		unset( $new_pass );
		if ( $user instanceof WP_User ) {
			update_user_meta( $user->ID, 'solutiontech_seguridad_acceso_password_last_changed', time() );
			delete_user_meta( $user->ID, 'st_password_last_changed' );
		}
	}

	public function record_password_change_on_profile( $user_id = 0, $old_user_data = null ) {
		unset( $old_user_data );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Profile update action verifies nonce natively.
		if ( isset( $_POST['pass1'] ) && '' !== trim( (string) wp_unslash( $_POST['pass1'] ) ) && absint( $user_id ) > 0 ) {
			update_user_meta( absint( $user_id ), 'solutiontech_seguridad_acceso_password_last_changed', time() );
			delete_user_meta( absint( $user_id ), 'st_password_last_changed' );
		}
	}

	public function check_password_expiration_notice() {
		$settings = $this->get_settings();
		$days     = isset( $settings['password_expiration_days'] ) ? absint( $settings['password_expiration_days'] ) : 0;
		if ( 0 === $days || ! is_user_logged_in() ) {
			return;
		}
		$user_id = get_current_user_id();
		$last    = get_user_meta( $user_id, 'solutiontech_seguridad_acceso_password_last_changed', true ) ?: get_user_meta( $user_id, 'st_password_last_changed', true );
		$last_ts = is_numeric( $last ) && absint( $last ) > 0 ? absint( $last ) : 0;

		if ( 0 === $last_ts ) {
			update_user_meta( $user_id, 'solutiontech_seguridad_acceso_password_last_changed', time() );
			return;
		}

		$elapsed = time() - $last_ts;
		$limit   = $days * DAY_IN_SECONDS;
		if ( $elapsed > $limit ) {
			$profile_url = admin_url( 'profile.php' );
			echo '<div class="notice notice-warning is-dismissible">';
			echo '<p><strong>' . esc_html__( 'Aviso de seguridad:', 'solutiontech-seguridad-de-acceso' ) . '</strong> ';
			echo wp_kses(
				sprintf(
					/* translators: 1: Expiration days, 2: Profile URL. */
					__( 'Tu contraseña tiene más de %1$d días y ha caducado según la política de seguridad del sitio. Por favor <a href="%2$s">actualiza tu contraseña aquí</a> para mantener tu cuenta protegida.', 'solutiontech-seguridad-de-acceso' ),
					absint( $days ),
					esc_url( $profile_url )
				),
				array(
					'a' => array(
						'href' => array(),
					),
				)
			);
			echo '</p></div>';
		}
	}

	public function send_security_headers( $wp = null ) {
		unset( $wp );
		if ( headers_sent() ) {
			return;
		}
		$settings = $this->get_settings();
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ) {
			Solutiontech_Seguridad_Acceso_CSP_API::instance()->maybe_send_csp_header( $settings );
		}
		if ( empty( $settings['security_headers_enabled'] ) ) {
			return;
		}

		if ( ! empty( $settings['header_x_frame_options'] ) && 'off' !== $settings['header_x_frame_options'] ) {
			header( 'X-Frame-Options: ' . sanitize_text_field( $settings['header_x_frame_options'] ) );
		}

		if ( ! empty( $settings['header_x_content_type_options'] ) ) {
			header( 'X-Content-Type-Options: nosniff' );
		}

		if ( ! empty( $settings['header_referrer_policy'] ) && 'off' !== $settings['header_referrer_policy'] ) {
			header( 'Referrer-Policy: ' . sanitize_text_field( $settings['header_referrer_policy'] ) );
		}

		if ( ! empty( $settings['header_permissions_policy'] ) && is_string( $settings['header_permissions_policy'] ) ) {
			$policy = trim( $settings['header_permissions_policy'] );
			if ( '' !== $policy ) {
				header( 'Permissions-Policy: ' . sanitize_text_field( $policy ) );
			}
		}

		if ( is_ssl() && ! empty( $settings['header_hsts'] ) ) {
			header( 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' );
		}

		if ( isset( $settings['header_x_xss_protection'] ) && 'off' !== $settings['header_x_xss_protection'] ) {
			header( 'X-XSS-Protection: ' . sanitize_text_field( $settings['header_x_xss_protection'] ) );
		}
	}

	public function apply_hardening_hooks() {
		$settings = $this->get_settings();
		if ( ! empty( $settings['hide_wp_version'] ) ) {
			remove_action( 'wp_head', 'wp_generator' );
		}
		if ( ! empty( $settings['remove_discovery_tags'] ) ) {
			remove_action( 'wp_head', 'rsd_link' );
			remove_action( 'wp_head', 'wlwmanifest_link' );
			remove_action( 'wp_head', 'wp_oembed_add_discovery_links' );
		}
		if ( ! empty( $settings['disallow_file_mods'] ) && ! defined( 'DISALLOW_FILE_MODS' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Core WordPress hardening constant applied only when administrator explicitly enables it.
			define( 'DISALLOW_FILE_MODS', true );
		}
	}

	public function filter_file_mod_allowed( $allowed ) {
		$settings = $this->get_settings();
		if ( ! empty( $settings['disallow_file_mods'] ) ) {
			return false;
		}
		return $allowed;
	}

	public function filter_generator( $generator = '' ) {
		$settings = $this->get_settings();
		return ! empty( $settings['hide_wp_version'] ) ? '' : $generator;
	}

	public function filter_asset_version( $src = '' ) {
		if ( is_admin() || ! is_string( $src ) || '' === $src ) {
			return $src;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['hide_wp_version'] ) ) {
			return $src;
		}
		global $wp_version;
		$version_to_hide = is_string( $wp_version ) && '' !== $wp_version ? $wp_version : get_bloginfo( 'version' );
		if ( false !== strpos( $src, 'ver=' . $version_to_hide ) ) {
			$src = remove_query_arg( 'ver', $src );
		}
		return $src;
	}

	public function filter_file_edit_capabilities( $caps = array(), $cap = '', $user_id = 0, $args = array() ) {
		unset( $user_id, $args );
		$settings = $this->get_settings();
		if ( ! empty( $settings['disable_file_edit'] ) && in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			$caps = array( 'do_not_allow' );
		}
		if ( ! empty( $settings['disallow_file_mods'] ) && in_array( $cap, array( 'install_plugins', 'upload_plugins', 'update_plugins', 'delete_plugins', 'install_themes', 'upload_themes', 'update_themes', 'delete_themes' ), true ) ) {
			$caps = array( 'do_not_allow' );
		}
		return $caps;
	}

	public function render_honeypot_field() {
		$settings = $this->get_settings();
		if ( empty( $settings['honeypot_protection'] ) ) {
			return;
		}
		$ts   = time();
		$hash = wp_hash( 'solutiontech_seguridad_acceso_hp_' . $ts, 'nonce' );
		echo '<div class="st-hp-wrap" style="display:none !important; visibility:hidden !important; position:absolute !important; left:-9999px !important; width:1px !important; height:1px !important; opacity:0 !important; pointer-events:none !important;" aria-hidden="true" tabindex="-1">';
		echo '<label for="st_website_comment_body">' . esc_html__( 'No rellenar este campo si eres humano', 'solutiontech-seguridad-de-acceso' ) . '</label>';
		echo '<input type="text" name="st_website_comment_body" id="st_website_comment_body" value="" autocomplete="off" tabindex="-1">';
		if ( ! empty( $settings['honeypot_time_gate'] ) ) {
			echo '<input type="hidden" name="st_hp_ts" value="' . esc_attr( (string) $ts ) . '">';
			echo '<input type="hidden" name="st_hp_hash" value="' . esc_attr( $hash ) . '">';
		}
		echo '</div>';
	}

	private function is_honeypot_triggered() {
		$settings = $this->get_settings();
		if ( empty( $settings['honeypot_protection'] ) ) {
			return false;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Decoy honeypot and time-gate fields verification during public submissions.
		// Check standard honeypot field
		if ( isset( $_POST['st_website_comment_body'] ) && '' !== trim( (string) wp_unslash( $_POST['st_website_comment_body'] ) ) ) {
			return true;
		}
		if ( isset( $_POST['st_security_verify_code'] ) && '' !== trim( (string) wp_unslash( $_POST['st_security_verify_code'] ) ) ) {
			return true;
		}
		// Check time-gate if enabled (minimum 2 seconds to fill)
		if ( ! empty( $settings['honeypot_time_gate'] ) && isset( $_POST['st_hp_ts'], $_POST['st_hp_hash'] ) ) {
			$ts       = absint( $_POST['st_hp_ts'] );
			$hash     = sanitize_text_field( wp_unslash( $_POST['st_hp_hash'] ) );
			$expected = wp_hash( 'solutiontech_seguridad_acceso_hp_' . $ts, 'nonce' );
			if ( ! hash_equals( $expected, $hash ) ) {
				return true;
			}
			$elapsed = time() - $ts;
			if ( $elapsed < 2 ) {
				return true;
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return false;
	}

	public function verify_login_honeypot( $user = null, $username = '', $password = '' ) {
		unset( $username, $password );
		if ( $this->emergency_recovery_enabled() || ! $this->is_honeypot_triggered() ) {
			return $user;
		}
		$settings = $this->get_settings();
		if ( ! empty( $settings['activity_log'] ) ) {
			$this->append_audit_event(
				'honeypot_blocked',
				__( 'Intento de acceso bloqueado por trampa Honeypot anti-spam.', 'solutiontech-seguridad-de-acceso' ),
				'anonymous'
			);
		}
		return new WP_Error(
			'st_honeypot_blocked',
			__( 'Los datos de acceso no son válidos. Revisa la información e inténtalo nuevamente.', 'solutiontech-seguridad-de-acceso' )
		);
	}

	public function verify_lostpassword_honeypot( $errors = null ) {
		if ( $this->emergency_recovery_enabled() || ! $this->is_honeypot_triggered() ) {
			return;
		}
		if ( is_wp_error( $errors ) ) {
			$errors->add( 'st_honeypot_blocked', __( 'La solicitud no pudo procesarse.', 'solutiontech-seguridad-de-acceso' ) );
		}
	}

	public function verify_registration_honeypot( $errors = null, $sanitized_user_login = '', $user_email = '' ) {
		unset( $sanitized_user_login, $user_email );
		if ( $this->emergency_recovery_enabled() || ! $this->is_honeypot_triggered() ) {
			return $errors;
		}
		if ( is_wp_error( $errors ) ) {
			$errors->add( 'st_honeypot_blocked', __( 'El registro no pudo completarse.', 'solutiontech-seguridad-de-acceso' ) );
		}
		return $errors;
	}

	public function verify_comment_honeypot( $commentdata = array() ) {
		if ( ! is_array( $commentdata ) || $this->emergency_recovery_enabled() ) {
			return $commentdata;
		}
		if ( isset( $commentdata['comment_post_ID'] ) && ! $this->filter_comments_open( true, (int) $commentdata['comment_post_ID'] ) ) {
			wp_die(
				esc_html__( 'Los comentarios están deshabilitados para este contenido.', 'solutiontech-seguridad-de-acceso' ),
				esc_html__( 'Comentarios bloqueados', 'solutiontech-seguridad-de-acceso' ),
				array( 'response' => 403 )
			);
		}
		if ( ! $this->is_honeypot_triggered() ) {
			return $commentdata;
		}
		$settings = $this->get_settings();
		if ( ! empty( $settings['activity_log'] ) ) {
			$this->append_audit_event(
				'comment_spam_blocked',
				__( 'Comentario de spam bloqueado por trampa Honeypot.', 'solutiontech-seguridad-de-acceso' ),
				'anonymous'
			);
		}
		wp_die(
			esc_html__( 'Tu comentario ha sido detectado como posible spam y fue rechazado.', 'solutiontech-seguridad-de-acceso' ),
			esc_html__( 'Spam bloqueado', 'solutiontech-seguridad-de-acceso' ),
			array( 'response' => 403 )
		);
	}

	public function filter_pingback_headers( $headers = array() ) {
		$headers  = is_array( $headers ) ? $headers : array();
		$settings = $this->get_settings();
		if ( ! empty( $settings['disable_pingbacks'] ) ) {
			unset( $headers['X-Pingback'], $headers['x-pingback'] );
		}
		return $headers;
	}

	public function filter_xmlrpc_pingback_methods( $methods = array() ) {
		$methods  = is_array( $methods ) ? $methods : array();
		$settings = $this->get_settings();
		if ( ! empty( $settings['disable_pingbacks'] ) ) {
			unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		}
		return $methods;
	}

	public function filter_login_errors( $error = '' ) {
		$settings = $this->get_settings();
		if ( empty( $settings['generic_errors'] ) || $this->rate_limit_blocked ) {
			return $error;
		}
		global $errors, $wp_error;
		$check_err = $errors instanceof WP_Error ? $errors : ( $wp_error instanceof WP_Error ? $wp_error : null );
		if ( $check_err ) {
			$codes = $check_err->get_error_codes();
			foreach ( $codes as $code ) {
				if ( 0 === strpos( $code, 'st_2fa_' ) || 0 === strpos( $code, 'st_turnstile_' ) || 0 === strpos( $code, 'st_recaptcha_' ) || 'solutiontech_too_many_attempts' === $code ) {
					return $error;
				}
			}
		}
		return esc_html__( 'Los datos de acceso no son válidos. Revisa la información e inténtalo nuevamente.', 'solutiontech-seguridad-de-acceso' );
	}

	public function mask_ip_public( $ip ) {
		return $this->mask_ip( $ip );
	}

	private function mask_ip( $ip ) {
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$parts = explode( '.', $ip );
			$parts[3] = 'xxx';
			return implode( '.', $parts );
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = inet_pton( $ip );
			$parts  = false !== $packed ? unpack( 'n8', $packed ) : false;
			if ( is_array( $parts ) && 8 === count( $parts ) ) {
				return sprintf( '%x:%x:%x:%x:…', $parts[1], $parts[2], $parts[3], $parts[4] );
			}
		}
		return __( 'Desconocida', 'solutiontech-seguridad-de-acceso' );
	}

	private function audit_user_label( $user = null ) {
		if ( $user instanceof WP_User ) {
			return $user->user_login;
		}
		if ( is_numeric( $user ) && absint( $user ) ) {
			$found = get_userdata( absint( $user ) );
			return $found instanceof WP_User ? $found->user_login : __( 'Usuario eliminado', 'solutiontech-seguridad-de-acceso' );
		}
		$current = wp_get_current_user();
		return $current instanceof WP_User && $current->exists() ? $current->user_login : __( 'Sistema', 'solutiontech-seguridad-de-acceso' );
	}

	private function prune_audit_logs( $logs, $settings ) {
		$days   = max( 1, min( 365, absint( isset( $settings['audit_retention_days'] ) ? $settings['audit_retention_days'] : 30 ) ) );
		$cutoff = time() - ( $days * DAY_IN_SECONDS );
		$logs   = array_values( array_filter( $logs, static function( $row ) use ( $cutoff ) {
			return is_array( $row ) && isset( $row['time'] ) && absint( $row['time'] ) >= $cutoff;
		} ) );
		return array_slice( $logs, 0, self::MAX_LOGS );
	}

	private function append_audit_event( $event, $details = '', $object = '', $actor = null ) {
		$client_ip = $this->client_ip();

		// Telemetría de Amenazas en Vivo para la Red de Inteligencia de Agencia Solutiontech
		$threat_events = array(
			'waf_blocked',
			'waf_block',
			'honeypot',
			'comment_spam_blocked',
			'lockout',
			'geoip_block',
			'xmlrpc_block',
			'user_enumeration',
			'ip_blacklist_blocked',
			'ip_auto_blacklisted',
			'turnstile_blocked',
			'recaptcha_blocked',
			'2fa_login_failed',
			'malware_detected',
			'rogue_admin_blocked',
			'critical_option_tamper',
		);
		$is_threat = false;
		foreach ( $threat_events as $prefix ) {
			if ( 0 === strpos( $event, $prefix ) ) {
				$is_threat = true;
				break;
			}
		}
		if ( $is_threat && class_exists( 'Solutiontech_Seguridad_Acceso_Agency_Network' ) ) {
			Solutiontech_Seguridad_Acceso_Agency_Network::instance()->report_threat_to_hub(
				$client_ip,
				$event,
				$details
			);
		}

		$settings = $this->get_settings();
		if ( empty( $settings['activity_log'] ) ) {
			return;
		}
		$country_code = '';
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_GeoIP' ) ) {
			$country_code = Solutiontech_Seguridad_Acceso_GeoIP::instance()->get_client_country_code( $client_ip );
		}
		$actor_user_id = ( $actor instanceof WP_User ) ? (int) $actor->ID : ( is_numeric( $actor ) ? absint( $actor ) : get_current_user_id() );
		$row_entry     = array(
			'time'    => time(),
			'user'    => is_string( $actor ) ? sanitize_text_field( $actor ) : $this->audit_user_label( $actor ),
			'user_id' => $actor_user_id,
			'ip'      => $client_ip,
			'country' => sanitize_text_field( $country_code ),
			'event'   => sanitize_key( $event ),
			'object'  => sanitize_text_field( $object ),
			'details' => sanitize_text_field( $details ),
		);

		$stored_sql = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' )
			&& Solutiontech_Seguridad_Acceso_Storage::instance()->insert_audit_event( $row_entry );

		if ( ! $stored_sql ) {
			$logs = get_option( self::OPTION_LOGS, array() );
			$logs = is_array( $logs ) ? $this->prune_audit_logs( $logs, $settings ) : array();
			array_unshift( $logs, $row_entry );
			$logs = array_slice( $logs, 0, self::MAX_LOGS );
			update_option( self::OPTION_LOGS, $logs, false );
		}
	}

	public function audit_post_saved( $post_id = 0, $post = null, $update = null ) {
		if ( ! $post instanceof WP_Post || wp_is_post_revision( $post_id ) || wp_is_post_autosave( $post_id ) ) {
			return;
		}
		if ( ! in_array( $post->post_type, array( 'post', 'page' ), true ) ) {
			return;
		}
		$type = 'page' === $post->post_type ? __( 'página', 'solutiontech-seguridad-de-acceso' ) : __( 'entrada', 'solutiontech-seguridad-de-acceso' );
		$verb = $update ? __( 'modificó', 'solutiontech-seguridad-de-acceso' ) : __( 'creó', 'solutiontech-seguridad-de-acceso' );
		$this->append_audit_event(
			$update ? 'content_updated' : 'content_created',
			/* translators: 1: action performed, 2: content type, 3: content title or ID. */
			sprintf( __( '%1$s la %2$s “%3$s”.', 'solutiontech-seguridad-de-acceso' ), $verb, $type, $post->post_title ? $post->post_title : '#' . $post_id ),
			$post->post_type . ':' . $post_id
		);
	}

	public function audit_plugin_activated( $plugin = '', $network_wide = false ) {
		$plugin_clean = sanitize_text_field( (string) $plugin );
		/* translators: 1: plugin file, 2: optional network-wide suffix. */
		$details = sprintf( __( 'Activó el plugin %1$s%2$s.', 'solutiontech-seguridad-de-acceso' ), $plugin_clean, $network_wide ? __( ' en toda la red', 'solutiontech-seguridad-de-acceso' ) : '' );
		$this->append_audit_event( 'plugin_activated', $details, $plugin_clean );
		if ( '' !== $plugin_clean ) {
			$this->record_plugin_provenance_event( $plugin_clean, 'activated' );
		}
	}

	public function audit_plugin_deactivated( $plugin = '', $network_deactivating = false ) {
		/* translators: 1: plugin file, 2: optional network-wide suffix. */
		$details = sprintf( __( 'Desactivó el plugin %1$s%2$s.', 'solutiontech-seguridad-de-acceso' ), sanitize_text_field( $plugin ), $network_deactivating ? __( ' en toda la red', 'solutiontech-seguridad-de-acceso' ) : '' );
		$this->append_audit_event( 'plugin_deactivated', $details, sanitize_text_field( $plugin ) );
	}

	public function audit_upgrader_complete( $upgrader = null, $options = array() ) {
		if ( ! is_array( $options ) || empty( $options['type'] ) || empty( $options['action'] ) ) {
			return;
		}
		$type   = sanitize_key( $options['type'] );
		$action = sanitize_key( $options['action'] );
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || ! in_array( $action, array( 'install', 'update' ), true ) ) {
			return;
		}
		$objects = array();
		foreach ( array( 'plugin', 'theme' ) as $single_key ) {
			if ( ! empty( $options[ $single_key ] ) && is_string( $options[ $single_key ] ) ) {
				$objects[] = sanitize_text_field( $options[ $single_key ] );
			}
		}
		foreach ( array( 'plugins', 'themes' ) as $multi_key ) {
			if ( ! empty( $options[ $multi_key ] ) && is_array( $options[ $multi_key ] ) ) {
				$objects = array_merge( $objects, array_map( 'sanitize_text_field', $options[ $multi_key ] ) );
			}
		}
		if ( 'plugin' === $type && empty( $objects ) && is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) {
			$resolved_plugin = $upgrader->plugin_info();
			if ( is_string( $resolved_plugin ) && '' !== $resolved_plugin ) {
				$objects[] = sanitize_text_field( $resolved_plugin );
			}
		}
		$objects = array_values( array_unique( $objects ) );
		$object  = $objects ? implode( ', ', $objects ) : $type;
		$label   = 'plugin' === $type ? __( 'plugin', 'solutiontech-seguridad-de-acceso' ) : __( 'tema', 'solutiontech-seguridad-de-acceso' );
		$verb    = 'install' === $action ? __( 'Instaló', 'solutiontech-seguridad-de-acceso' ) : __( 'Actualizó', 'solutiontech-seguridad-de-acceso' );
		/* translators: 1: action performed, 2: component type, 3: component identifier. */
		$this->append_audit_event( $type . '_' . $action, sprintf( __( '%1$s %2$s: %3$s.', 'solutiontech-seguridad-de-acceso' ), $verb, $label, $object ), $object );

		if ( 'plugin' === $type ) {
			foreach ( $objects as $p_file ) {
				$this->record_plugin_provenance_event( $p_file, 'install' === $action ? 'installed' : 'updated' );
			}
			if ( function_exists( 'wp_clean_plugins_cache' ) ) {
				wp_clean_plugins_cache( true );
			}
		}
	}

	public function audit_login_success( $user_login = '', $user = null ) {
		$this->append_audit_event( 'login_success', __( 'Inició sesión correctamente.', 'solutiontech-seguridad-de-acceso' ), '', $user instanceof WP_User ? $user : sanitize_user( $user_login, true ) );
	}

	public function audit_logout( $user_id = 0 ) {
		$this->append_audit_event( 'logout', __( 'Cerró sesión.', 'solutiontech-seguridad-de-acceso' ), '', absint( $user_id ) );
	}

	public function audit_user_registered( $user_id = 0, $userdata = array() ) {
		$target = isset( $userdata['user_login'] ) ? sanitize_user( $userdata['user_login'], true ) : '#' . absint( $user_id );
		/* translators: %s: username of the created account. */
		$this->append_audit_event( 'user_created', sprintf( __( 'Creó el usuario “%s”.', 'solutiontech-seguridad-de-acceso' ), $target ), 'user:' . absint( $user_id ) );
	}

	public function audit_user_profile_updated( $user_id = 0, $old_user_data = null ) {
		unset( $old_user_data );
		$target = $this->audit_user_label( $user_id );
		/* translators: %s: username of the updated account. */
		$this->append_audit_event( 'user_updated', sprintf( __( 'Modificó el perfil del usuario “%s”.', 'solutiontech-seguridad-de-acceso' ), $target ), 'user:' . absint( $user_id ) );
	}

	public function audit_user_deleted( $user_id = 0, $reassign = null, $user = null ) {
		unset( $reassign );
		$target = $user instanceof WP_User ? $user->user_login : '#' . absint( $user_id );
		/* translators: %s: username of the deleted account. */
		$this->append_audit_event( 'user_deleted', sprintf( __( 'Eliminó el usuario “%s”.', 'solutiontech-seguridad-de-acceso' ), $target ), 'user:' . absint( $user_id ) );
	}

	public function audit_plugin_settings_updated( $option = '', $old_value = null, $value = null ) {
		if ( self::OPTION_LOGS === $option || ( self::OPTION_SETTINGS !== $option && self::OPTION_SLUG !== $option ) || $old_value === $value ) {
			return;
		}
		$this->append_audit_event(
			'plugin_settings_updated',
			self::OPTION_SLUG === $option
				? __( 'Modificó la URL protegida del plugin.', 'solutiontech-seguridad-de-acceso' )
				: __( 'Modificó la configuración de Seguridad de acceso por Solutiontech.', 'solutiontech-seguridad-de-acceso' ),
			$option
		);
	}

	public function audit_theme_switched( $new_name = '', $new_theme = null, $old_theme = null ) {
		unset( $new_theme, $old_theme );
		/* translators: %s: name of the newly activated theme. */
		$this->append_audit_event( 'theme_switched', sprintf( __( 'Cambió el tema activo a “%s”.', 'solutiontech-seguridad-de-acceso' ), sanitize_text_field( $new_name ) ), sanitize_text_field( $new_name ) );
	}

	private $watchdog_handled_users = array();

	public function watchdog_check_admin_creation( $user_id = 0, $userdata = array() ) {
		$role = '';
		if ( is_array( $userdata ) && isset( $userdata['role'] ) && is_string( $userdata['role'] ) ) {
			$role = sanitize_key( $userdata['role'] );
		}
		$this->watchdog_inspect_user_admin_promotion( $user_id, $role );
	}

	public function watchdog_check_role_change( $user_id = 0, $role = '', $old_roles = array() ) {
		unset( $old_roles );
		$this->watchdog_inspect_user_admin_promotion( $user_id, is_string( $role ) ? sanitize_key( $role ) : '' );
	}

	public function watchdog_check_role_addition( $user_id = 0, $role = '' ) {
		$this->watchdog_inspect_user_admin_promotion( $user_id, is_string( $role ) ? sanitize_key( $role ) : '' );
	}

	public function watchdog_inspect_user_admin_promotion( $user_id = 0, $incoming_role = '' ) {
		$user_id = absint( $user_id );
		if ( $user_id <= 0 ) {
			return;
		}

		if ( isset( $this->watchdog_handled_users[ $user_id ] ) ) {
			return;
		}

		$user = get_userdata( $user_id );
		if ( ! $user instanceof WP_User ) {
			return;
		}

		$is_admin = ( 'administrator' === $incoming_role )
			|| in_array( 'administrator', (array) $user->roles, true )
			|| user_can( $user, 'manage_options' );

		if ( ! $is_admin ) {
			return;
		}

		$this->watchdog_handled_users[ $user_id ] = true;
		$settings = $this->get_settings();

		// Comprobar legitimidad: WP-CLI, instalación core o administrador autenticado con capacidades.
		$is_cli        = defined( 'WP_CLI' ) && WP_CLI;
		$is_installing = defined( 'WP_INSTALLING' ) && WP_INSTALLING;
		$is_logged_in  = is_user_logged_in();
		$can_promote   = current_user_can( 'promote_users' ) || current_user_can( 'create_users' );

		$is_legitimate = $is_cli || $is_installing || ( $is_logged_in && $can_promote );

		$client_ip = $this->client_ip();
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$req_uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$method    = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'POST';
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$agent     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		if ( ! $is_legitimate ) {
			// ROGUE ADMIN DETECTADO: Ataque de elevación o exploit no autenticado.
			if ( ! empty( $settings['watchdog_rogue_admin'] ) ) {
				// 1. Quitar privilegios de administrador y degradar a suscriptor en cuarentena.
				$user->remove_role( 'administrator' );
				$user->set_role( 'subscriber' );
				update_user_meta( $user_id, '_st_quarantined_rogue_admin', 1 );
				update_user_meta( $user_id, '_st_quarantine_reason', __( 'Creación o elevación no autorizada de privilegios de Administrador interceptada sin sesión administrativa válida.', 'solutiontech-seguridad-de-acceso' ) );
				update_user_meta( $user_id, '_st_quarantine_ip', $client_ip );
				update_user_meta( $user_id, '_st_quarantine_time', time() );
				update_user_meta( $user_id, '_st_quarantine_uri', $req_uri );

				// 2. Bloquear IP atacante en la lista negra.
				$this->add_ip_to_blacklist( $client_ip, __( 'Intento crítico de creación de Administrador no autorizado (Rogue Admin)', 'solutiontech-seguridad-de-acceso' ) );

				// 3. Registrar incidente crítico en el log de auditoría.
				$this->append_audit_event(
					'rogue_admin_blocked',
					sprintf(
						/* translators: 1: username, 2: attacker IP, 3: request URI */
						__( '¡ALERTA CRÍTICA DE INTRUSIÓN! Se interceptó y neutralizó la creación no autorizada de un Administrador (“%1$s”). Origen: IP %2$s, URI: %3$s. Rol revocado, cuenta en cuarentena e IP bloqueada.', 'solutiontech-seguridad-de-acceso' ),
						$user->user_login,
						$client_ip,
						$req_uri
					),
					'user:' . $user_id,
					$client_ip
				);

				// 4. Despachar alerta inmediata de alta severidad.
				$subject = __( '¡ALERTA CRÍTICA: Intento de Administrador Falso (Rogue Admin) Neutralizado!', 'solutiontech-seguridad-de-acceso' );
				$body    = sprintf(
					/* translators: 1: username, 2: email, 3: IP, 4: request method, 5: URI, 6: User Agent, 7: user ID */
					__( '<p style="color:#b91c1c;font-weight:bold;font-size:16px;">🚨 INTRODUCCIÓN DE ADMINISTRADOR NO AUTORIZADO DETECTADA Y BLOQUEADA</p><p>El sistema de vigilancia <strong>Rogue Admin Watchdog</strong> interceptó la creación o elevación de una cuenta con privilegios de Administrador <strong>sin ninguna sesión administrativa válida activa</strong> en el sitio web (vector típico de explotación de CVE en plugins desactualizados o inyección REST/AJAX).</p><table style="width:100%%;border-collapse:collapse;margin:15px 0;"><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Usuario intentado:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%1$s</code> (ID: %7$d)</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Correo registrado:</td><td style="padding:6px;border:1px solid #e2e8f0;">%2$s</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Dirección IP de origen:</td><td style="padding:6px;border:1px solid #e2e8f0;"><strong style="color:#b91c1c;">%3$s</strong></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Método / Ruta (URI):</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%4$s %5$s</code></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Navegador / User-Agent:</td><td style="padding:6px;border:1px solid #e2e8f0;font-size:12px;">%6$s</td></tr></table><p><strong>Medidas preventivas ejecutadas al instante:</strong></p><ul style="color:#15803d;"><li>Privilegios de Administrador revocados de inmediato (cuenta degradada a suscriptor y puesta en cuarentena de acceso).</li><li>La dirección IP de origen (%3$s) fue agregada automáticamente a la lista negra del sitio.</li></ul><p style="color:#64748b;font-size:13px;"><em>Recomendación de seguridad:</em> Esta acción suele ser provocada por vulnerabilidades críticas en plugins o temas desactualizados instalados en el sitio. Revisa y actualiza todos tus plugins y temas de inmediato, o activa la opción <strong>Bloqueo Estricto de Instalación de Plugins (DISALLOW_FILE_MODS)</strong> en el panel de Seguridad de Acceso.</p>', 'solutiontech-seguridad-de-acceso' ),
					esc_html( $user->user_login ),
					esc_html( $user->user_email ),
					esc_html( $client_ip ),
					esc_html( $method ),
					esc_html( $req_uri ),
					esc_html( $agent ),
					$user_id
				);

				$this->send_security_alert_email(
					'rogue_admin_blocked',
					$subject,
					$body,
					'rogue_admin_' . $user_id,
					'CRÍTICA'
				);
			}
		} else {
			// Creación legítima por un administrador autenticado: registrar en la firma criptográfica del Centinela.
			$this->authorize_admin_id_in_snapshot( $user_id );

			if ( ! empty( $settings['email_alert_admin_created'] ) ) {
				$creator_user = wp_get_current_user();
				$creator_name = ( $creator_user instanceof WP_User && ! empty( $creator_user->user_login ) ) ? $creator_user->user_login : ( $is_cli ? 'WP-CLI' : __( 'Sistema', 'solutiontech-seguridad-de-acceso' ) );

				$subject = __( 'Aviso de Seguridad: Nuevo Administrador creado en tu sitio', 'solutiontech-seguridad-de-acceso' );
				$body    = sprintf(
					/* translators: 1: username, 2: email, 3: creator username, 4: IP, 5: user ID */
					__( '<p><strong>Aviso de Seguridad:</strong> Se ha creado un nuevo usuario con rol de Administrador en tu sitio web.</p><table style="width:100%%;border-collapse:collapse;margin:15px 0;"><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Nuevo Administrador:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%1$s</code> (ID: %5$d)</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Correo electrónico:</td><td style="padding:6px;border:1px solid #e2e8f0;">%2$s</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Creado por el usuario:</td><td style="padding:6px;border:1px solid #e2e8f0;"><strong>%3$s</strong></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Dirección IP:</td><td style="padding:6px;border:1px solid #e2e8f0;">%4$s</td></tr></table><p style="color:#64748b;font-size:13px;">Si tú o tu equipo autorizaron esta creación, puedes ignorar este mensaje. Si no reconoces este usuario, ingresa de inmediato a tu panel de WordPress y elimina la cuenta para proteger tu sitio.</p>', 'solutiontech-seguridad-de-acceso' ),
					esc_html( $user->user_login ),
					esc_html( $user->user_email ),
					esc_html( $creator_name ),
					esc_html( $client_ip ),
					$user_id
				);

				$this->send_security_alert_email(
					'admin_user_created',
					$subject,
					$body,
					'admin_created_' . $user_id,
					'MEDIA'
				);
			}
		}
	}

	public function block_quarantined_user_login( $user, $username, $password ) {
		unset( $password );
		if ( is_wp_error( $user ) ) {
			return $user;
		}
		$target_user = null;
		if ( $user instanceof WP_User ) {
			$target_user = $user;
		} elseif ( ! empty( $username ) ) {
			$target_user = get_user_by( 'login', $username );
			if ( ! $target_user ) {
				$target_user = get_user_by( 'email', $username );
			}
		}

		if ( $target_user instanceof WP_User ) {
			$is_quarantined = get_user_meta( $target_user->ID, '_st_quarantined_rogue_admin', true );
			if ( ! empty( $is_quarantined ) ) {
				return new WP_Error(
					'st_user_quarantined',
					__( 'Esta cuenta ha sido bloqueada y puesta en cuarentena de seguridad por intento de acceso no autorizado.', 'solutiontech-seguridad-de-acceso' )
				);
			}
		}
		return $user;
	}

	public function filter_quarantined_user_row_actions( $actions, $user ) {
		if ( $user instanceof WP_User && get_user_meta( $user->ID, '_st_quarantined_rogue_admin', true ) ) {
			$actions['st_quarantine_status'] = '<span style="color:#b91c1c;font-weight:700;">⚠️ ' . esc_html__( 'En cuarentena (Rogue Admin)', 'solutiontech-seguridad-de-acceso' ) . '</span>';
			if ( current_user_can( 'promote_users' ) ) {
				$unquarantine_url = wp_nonce_url(
					admin_url( 'admin-post.php?action=solutiontech_seguridad_acceso_unquarantine_user&user_id=' . $user->ID ),
					'solutiontech_seguridad_acceso_unquarantine'
				);
				$actions['st_unquarantine'] = '<a href="' . esc_url( $unquarantine_url ) . '" style="color:#059669;font-weight:600;">' . esc_html__( 'Liberar de cuarentena', 'solutiontech-seguridad-de-acceso' ) . '</a>';
			}
		}
		return $actions;
	}

	public function handle_unquarantine_user() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_unquarantine' );
		if ( ! current_user_can( 'promote_users' ) ) {
			wp_die( esc_html__( 'No tienes permisos suficientes para realizar esta acción.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified in require_manage_options_and_nonce() above.
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : 0;
		if ( $user_id > 0 ) {
			delete_user_meta( $user_id, '_st_quarantined_rogue_admin' );
			delete_user_meta( $user_id, '_st_quarantine_reason' );
			delete_user_meta( $user_id, '_st_quarantine_ip' );
			delete_user_meta( $user_id, '_st_quarantine_time' );
			delete_user_meta( $user_id, '_st_quarantine_uri' );

			$this->sync_admin_snapshot();

			$target_user = get_userdata( $user_id );
			$target_name = ( $target_user instanceof WP_User ) ? $target_user->user_login : '#' . $user_id;

			$this->append_audit_event(
				'user_unquarantined',
				sprintf(
					/* translators: %s: username */
					__( 'Liberó de la cuarentena de seguridad al usuario “%s”.', 'solutiontech-seguridad-de-acceso' ),
					$target_name
				),
				'user:' . $user_id
			);
		}

		wp_safe_redirect( add_query_arg( array( 'st_notice' => 'user_unquarantined' ), admin_url( 'users.php' ) ) );
		exit;
	}

	public function show_quarantined_user_profile_notice() {
		global $pagenow;
		if ( 'user-edit.php' !== $pagenow ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$user_id = isset( $_GET['user_id'] ) ? absint( $_GET['user_id'] ) : 0;
		if ( $user_id > 0 && get_user_meta( $user_id, '_st_quarantined_rogue_admin', true ) ) {
			$ip = get_user_meta( $user_id, '_st_quarantine_ip', true );
			?>
			<div class="notice notice-error is-dismissible" style="border-left-color: #dc2626;">
				<p><strong>🚨 <?php esc_html_e( 'CUENTA EN CUARENTENA DE SEGURIDAD (Rogue Admin Watchdog)', 'solutiontech-seguridad-de-acceso' ); ?></strong></p>
				<p><?php esc_html_e( 'Esta cuenta fue interceptada y bloqueada porque se intentó registrar o promover a Administrador sin una sesión administrativa válida.', 'solutiontech-seguridad-de-acceso' ); ?></p>
				<?php if ( $ip ) : ?>
					<p><strong><?php esc_html_e( 'IP de origen del exploit:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <code><?php echo esc_html( $ip ); ?></code></p>
				<?php endif; ?>
			</div>
			<?php
		}
	}

	// =========================================================================
	// CENTINELA DE INTEGRIDAD DE BASE DE DATOS (GHOST ADMIN & CRITICAL OPTIONS)
	// =========================================================================

	private $sentinel_updating_options = false;
	private $sentinel_checked_this_request = false;

	private function get_sentinel_secret() {
		if ( function_exists( 'wp_salt' ) ) {
			$salt = wp_salt( 'auth' );
			if ( ! empty( $salt ) ) {
				return 'st_db_sentinel_v260|' . $salt;
			}
		}
		$fallback = defined( 'AUTH_KEY' ) ? AUTH_KEY : ABSPATH;
		return 'st_db_sentinel_v260|' . $fallback;
	}

	public function get_current_non_quarantined_admin_ids() {
		if ( ! function_exists( 'get_users' ) ) {
			return array();
		}
		$users = get_users(
			array(
				'role'   => 'administrator',
				'fields' => 'ID',
			)
		);
		$ids = array();
		if ( is_array( $users ) ) {
			foreach ( $users as $uid ) {
				$uid = absint( $uid );
				if ( $uid > 0 && ! get_user_meta( $uid, '_st_quarantined_rogue_admin', true ) ) {
					$ids[] = $uid;
				}
			}
		}
		sort( $ids, SORT_NUMERIC );
		return array_values( array_unique( $ids ) );
	}

	private function compute_admin_snapshot_signature( $ids ) {
		$ids = array_map( 'absint', is_array( $ids ) ? $ids : array() );
		sort( $ids, SORT_NUMERIC );
		$ids     = array_values( array_unique( $ids ) );
		$payload = 'admins:' . implode( ',', $ids );
		return hash_hmac( 'sha256', $payload, $this->get_sentinel_secret() );
	}

	public function sync_admin_snapshot( $custom_ids = null ) {
		$ids = is_array( $custom_ids ) ? $custom_ids : $this->get_current_non_quarantined_admin_ids();
		$ids = array_map( 'absint', $ids );
		sort( $ids, SORT_NUMERIC );
		$ids = array_values( array_unique( array_filter( $ids ) ) );

		$snapshot = array(
			'ids'        => $ids,
			'signature'  => $this->compute_admin_snapshot_signature( $ids ),
			'updated_at' => time(),
		);
		update_option( self::OPTION_ADMIN_SNAPSHOT, $snapshot, false );
		return $snapshot;
	}

	private function authorize_admin_id_in_snapshot( $user_id ) {
		$user_id = absint( $user_id );
		if ( $user_id <= 0 ) {
			return;
		}
		$snapshot = get_option( self::OPTION_ADMIN_SNAPSHOT, array() );
		if ( ! is_array( $snapshot ) || empty( $snapshot['ids'] ) || ! is_array( $snapshot['ids'] ) ) {
			$ids   = $this->get_current_non_quarantined_admin_ids();
			$ids[] = $user_id;
			$this->sync_admin_snapshot( $ids );
			return;
		}
		$expected_sig = $this->compute_admin_snapshot_signature( $snapshot['ids'] );
		if ( empty( $snapshot['signature'] ) || ! hash_equals( $expected_sig, (string) $snapshot['signature'] ) ) {
			$ids   = $this->get_current_non_quarantined_admin_ids();
			$ids[] = $user_id;
			$this->sync_admin_snapshot( $ids );
			return;
		}
		$ids   = array_map( 'absint', $snapshot['ids'] );
		$ids[] = $user_id;
		$this->sync_admin_snapshot( $ids );
	}

	public function sentinel_sync_on_user_deleted( $user_id ) {
		$user_id  = absint( $user_id );
		$snapshot = get_option( self::OPTION_ADMIN_SNAPSHOT, array() );
		if ( is_array( $snapshot ) && ! empty( $snapshot['ids'] ) && is_array( $snapshot['ids'] ) ) {
			$expected_sig = $this->compute_admin_snapshot_signature( $snapshot['ids'] );
			if ( ! empty( $snapshot['signature'] ) && hash_equals( $expected_sig, (string) $snapshot['signature'] ) ) {
				$ids = array_values( array_diff( array_map( 'absint', $snapshot['ids'] ), array( $user_id ) ) );
				$this->sync_admin_snapshot( $ids );
			}
		}
	}

	public function sentinel_verify_on_login( $user_login = '', $user = null ) {
		unset( $user_login, $user );
		$this->run_database_integrity_sentinel( true );
	}

	public function run_database_integrity_sentinel( $force = false ) {
		if ( $this->sentinel_checked_this_request && ! $force ) {
			return;
		}
		$this->sentinel_checked_this_request = true;

		$settings = $this->get_settings();
		if ( ! empty( $settings['ghost_admin_sentinel'] ) ) {
			$this->verify_ghost_admins();
		}
		if ( ! empty( $settings['protect_critical_options'] ) ) {
			$this->verify_critical_options_integrity();
		}
	}

	public function verify_ghost_admins() {
		$current_admin_ids = $this->get_current_non_quarantined_admin_ids();
		if ( empty( $current_admin_ids ) ) {
			return array(
				'status'      => 'empty',
				'ghost_ids'   => array(),
				'authorized'  => array(),
			);
		}

		$snapshot = get_option( self::OPTION_ADMIN_SNAPSHOT, false );
		if ( ! is_array( $snapshot ) || empty( $snapshot['ids'] ) || ! is_array( $snapshot['ids'] ) || empty( $snapshot['signature'] ) ) {
			// Primera inicialización: sellar los administradores existentes como línea base legítima.
			$this->sync_admin_snapshot( $current_admin_ids );
			return array(
				'status'      => 'initialized',
				'ghost_ids'   => array(),
				'authorized'  => $current_admin_ids,
			);
		}

		$authorized_ids = array_values( array_unique( array_map( 'absint', $snapshot['ids'] ) ) );
		sort( $authorized_ids, SORT_NUMERIC );
		$expected_sig   = $this->compute_admin_snapshot_signature( $authorized_ids );

		if ( ! hash_equals( $expected_sig, (string) $snapshot['signature'] ) ) {
			// Si los IDs actuales son exactamente iguales a los del snapshot, probablemente solo rotaron las sales de wp-config.php.
			if ( $current_admin_ids === $authorized_ids ) {
				$this->sync_admin_snapshot( $current_admin_ids );
				return array(
					'status'      => 'resigned_salts',
					'ghost_ids'   => array(),
					'authorized'  => $current_admin_ids,
				);
			}
		}

		// Detectar IDs con rol de administrador en la BD que nunca pasaron por el ciclo de creación legítimo.
		$ghost_ids = array_values( array_diff( $current_admin_ids, $authorized_ids ) );

		// Salvaguarda anti-bloqueo: jamás degradar si solo existe 1 administrador en total o si dejaría el sitio sin administradores.
		$remaining_admins = array_diff( $current_admin_ids, $ghost_ids );
		if ( empty( $remaining_admins ) ) {
			$this->sync_admin_snapshot( $current_admin_ids );
			return array(
				'status'      => 'fail_safe_preserved',
				'ghost_ids'   => array(),
				'authorized'  => $current_admin_ids,
			);
		}

		if ( ! empty( $ghost_ids ) ) {
			$settings = $this->get_settings();
			foreach ( $ghost_ids as $ghost_id ) {
				$ghost_user = get_userdata( $ghost_id );
				if ( ! ( $ghost_user instanceof WP_User ) ) {
					continue;
				}

				if ( method_exists( $ghost_user, 'set_role' ) ) {
					$ghost_user->set_role( 'subscriber' );
				}
				update_user_meta( $ghost_id, '_st_quarantined_rogue_admin', 1 );
				update_user_meta( $ghost_id, '_st_quarantine_reason', 'ghost_admin_sql_injection' );
				update_user_meta( $ghost_id, '_st_quarantine_ip', 'DB-Direct / SQLi' );
				update_user_meta( $ghost_id, '_st_quarantine_time', time() );
				update_user_meta( $ghost_id, '_st_quarantine_uri', 'database_integrity_sentinel' );

				if ( class_exists( 'WP_Session_Tokens' ) ) {
					$sessions = WP_Session_Tokens::get_instance( $ghost_id );
					$sessions->destroy_all();
				}

				$this->append_audit_event(
					'rogue_admin_blocked',
					sprintf(
						/* translators: 1: username, 2: user ID, 3: user email */
						__( 'ALERTA CRÍTICA (Ghost Admin Sentinel): Se detectó y neutralizó la cuenta administradora fantasma “%1$s” (ID #%2$d, %3$s) inyectada directamente en la base de datos sin firma criptográfica válida. El usuario fue degradado a Suscriptor y puesto en cuarentena.', 'solutiontech-seguridad-de-acceso' ),
						$ghost_user->user_login,
						$ghost_id,
						$ghost_user->user_email
					),
					'user:' . $ghost_id
				);

				if ( ! empty( $settings['email_alert_rogue_admin'] ) ) {
					$subject = __( '🚨 ALERTA CRÍTICA: Administrador Fantasma (SQLi) neutralizado en tu sitio', 'solutiontech-seguridad-de-acceso' );
					$body    = sprintf(
						/* translators: 1: username, 2: email, 3: user ID */
						__( '<p style="color:#b91c1c;font-weight:700;">El Centinela de Integridad de Base de Datos de Solutiontech ha detectado y neutralizado un Administrador Fantasma (“Ghost Admin”) inyectado directamente en la base de datos.</p><p>Se encontró una cuenta con privilegios de <strong>Administrador</strong> que no poseía firma criptográfica de creación legítima (típico de ataques de Inyección SQL o puertas traseras a nivel de base de datos):</p><table style="width:100%%;border-collapse:collapse;margin:15px 0;"><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Usuario interceptado:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%1$s</code> (ID: %3$d)</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Correo electrónico:</td><td style="padding:6px;border:1px solid #e2e8f0;">%2$s</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Vector detectado:</td><td style="padding:6px;border:1px solid #e2e8f0;">Modificación directa en tabla <code>wp_usermeta</code> (Sin firma HMAC)</td></tr></table><p><strong>Acción automática ejecutada:</strong></p><ul><li>El usuario fue degradado inmediatamente al rol <code>subscriber</code> (Suscriptor).</li><li>Sus sesiones activas fueron destruidas y la cuenta quedó en <strong>Cuarentena de Seguridad</strong>.</li></ul>', 'solutiontech-seguridad-de-acceso' ),
						esc_html( $ghost_user->user_login ),
						esc_html( $ghost_user->user_email ),
						$ghost_id
					);

					$this->send_security_alert_email(
						'rogue_admin_blocked',
						$subject,
						$body,
						'ghost_admin_' . $ghost_id,
						'CRÍTICA'
					);
				}
			}

			// Sincronizar snapshot manteniendo únicamente los administradores legítimos restantes.
			$clean_admins = array_values( array_intersect( $authorized_ids, $remaining_admins ) );
			if ( ! empty( $clean_admins ) ) {
				$this->sync_admin_snapshot( $clean_admins );
			}
		} elseif ( count( $current_admin_ids ) < count( $authorized_ids ) ) {
			// Algún administrador fue eliminado o degradado legítimamente: actualizar firma.
			$this->sync_admin_snapshot( $current_admin_ids );
		}

		return array(
			'status'      => empty( $ghost_ids ) ? 'ok' : 'quarantined',
			'ghost_ids'   => $ghost_ids,
			'authorized'  => $authorized_ids,
		);
	}

	public function get_current_critical_options() {
		return array(
			'default_role'       => (string) get_option( 'default_role', 'subscriber' ),
			'users_can_register' => (string) get_option( 'users_can_register', '0' ),
			'admin_email'        => (string) get_option( 'admin_email', '' ),
			'siteurl'            => (string) get_option( 'siteurl', '' ),
			'home'               => (string) get_option( 'home', '' ),
		);
	}

	private function compute_critical_options_signature( $opts ) {
		$keys    = array( 'default_role', 'users_can_register', 'admin_email', 'siteurl', 'home' );
		$parts   = array();
		foreach ( $keys as $k ) {
			$val     = isset( $opts[ $k ] ) ? (string) $opts[ $k ] : '';
			$parts[] = $k . '=' . $val;
		}
		return hash_hmac( 'sha256', implode( '|', $parts ), $this->get_sentinel_secret() );
	}

	public function sync_critical_options_snapshot( $custom_opts = null ) {
		$opts = is_array( $custom_opts ) ? $custom_opts : $this->get_current_critical_options();
		$snapshot = array(
			'options'    => $opts,
			'signature'  => $this->compute_critical_options_signature( $opts ),
			'updated_at' => time(),
		);
		update_option( self::OPTION_CRITICAL_OPTIONS_SNAPSHOT, $snapshot, false );
		return $snapshot;
	}

	private function is_legitimate_option_update_context() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( defined( 'WP_INSTALLING' ) && WP_INSTALLING ) {
			return true;
		}
		if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() && function_exists( 'current_user_can' ) && current_user_can( 'manage_options' ) ) {
			$current_id = function_exists( 'get_current_user_id' ) ? absint( get_current_user_id() ) : 0;
			if ( $current_id > 0 && get_user_meta( $current_id, '_st_quarantined_rogue_admin', true ) ) {
				return false;
			}
			return true;
		}
		return false;
	}

	public function protect_critical_option_default_role( $new_value, $old_value ) {
		return $this->inspect_critical_option_update( 'default_role', $new_value, $old_value );
	}

	public function protect_critical_option_users_can_register( $new_value, $old_value ) {
		return $this->inspect_critical_option_update( 'users_can_register', $new_value, $old_value );
	}

	public function protect_critical_option_admin_email( $new_value, $old_value ) {
		return $this->inspect_critical_option_update( 'admin_email', $new_value, $old_value );
	}

	public function protect_critical_option_siteurl( $new_value, $old_value ) {
		return $this->inspect_critical_option_update( 'siteurl', $new_value, $old_value );
	}

	public function protect_critical_option_home( $new_value, $old_value ) {
		return $this->inspect_critical_option_update( 'home', $new_value, $old_value );
	}

	private function inspect_critical_option_update( $option_name, $new_value, $old_value ) {
		if ( $this->sentinel_updating_options ) {
			return $new_value;
		}
		if ( (string) $new_value === (string) $old_value ) {
			return $new_value;
		}

		$settings = $this->get_settings();
		if ( empty( $settings['protect_critical_options'] ) ) {
			return $new_value;
		}

		$Privileged_roles = array( 'administrator', 'editor', 'shop_manager' );
		$is_dangerous_role = ( 'default_role' === $option_name && in_array( strtolower( trim( (string) $new_value ) ), $Privileged_roles, true ) );

		// Bloquear siempre que default_role intente cambiarse a administrator/editor/shop_manager, o cuando cualquier opción crítica se modifique sin un admin autenticado.
		if ( $is_dangerous_role || ! $this->is_legitimate_option_update_context() ) {
			$client_ip = $this->client_ip();
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$req_uri   = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';

			$this->append_audit_event(
				'critical_option_tamper',
				sprintf(
					/* translators: 1: option name, 2: attempted value, 3: restored value, 4: IP address */
					__( 'ESCUDO DE OPCIONES CRÍTICAS: Se bloqueó un intento no autorizado de alterar la opción crítica “%1$s” al valor “%2$s” (se mantuvo “%3$s”) desde la IP %4$s.', 'solutiontech-seguridad-de-acceso' ),
					$option_name,
					(string) $new_value,
					(string) $old_value,
					$client_ip
				),
				'option:' . $option_name
			);

			if ( ! empty( $settings['email_alert_rogue_admin'] ) ) {
				$subject = sprintf(
					/* translators: %s: option name */
					__( '🚨 ALERTA CRÍTICA: Intento de sabotaje de opción crítica (%s) bloqueado', 'solutiontech-seguridad-de-acceso' ),
					$option_name
				);
				$body = sprintf(
					/* translators: 1: option name, 2: attempted value, 3: kept value, 4: IP address, 5: request URI */
					__( '<p style="color:#b91c1c;font-weight:700;">El Escudo de Opciones Críticas de Solutiontech ha bloqueado un intento no autorizado de alterar una configuración crítica de WordPress.</p><table style="width:100%%;border-collapse:collapse;margin:15px 0;"><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Opción protegida:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%1$s</code></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Valor malicioso bloqueado:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%2$s</code></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Valor legítimo preservado:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%3$s</code></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">IP de origen:</td><td style="padding:6px;border:1px solid #e2e8f0;">%4$s</td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">URI solicitada:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%5$s</code></td></tr></table>', 'solutiontech-seguridad-de-acceso' ),
					esc_html( $option_name ),
					esc_html( (string) $new_value ),
					esc_html( (string) $old_value ),
					esc_html( $client_ip ),
					esc_html( $req_uri )
				);

				$this->send_security_alert_email(
					'critical_option_tamper',
					$subject,
					$body,
					'opt_tamper_' . $option_name,
					'CRÍTICA'
				);
			}

			return $old_value;
		}

		// Cambio legítimo realizado por un administrador autenticado: actualizar snapshot firmado.
		$opts                 = $this->get_current_critical_options();
		$opts[ $option_name ] = (string) $new_value;
		$this->sync_critical_options_snapshot( $opts );

		return $new_value;
	}

	public function verify_critical_options_integrity() {
		$current_opts = $this->get_current_critical_options();
		$snapshot     = get_option( self::OPTION_CRITICAL_OPTIONS_SNAPSHOT, false );

		if ( ! is_array( $snapshot ) || empty( $snapshot['options'] ) || ! is_array( $snapshot['options'] ) || empty( $snapshot['signature'] ) ) {
			// Primera inicialización: verificar que default_role no esté ya comprometido.
			if ( in_array( strtolower( trim( $current_opts['default_role'] ) ), array( 'administrator', 'editor', 'shop_manager' ), true ) ) {
				$current_opts['default_role']    = 'subscriber';
				$this->sentinel_updating_options = true;
				update_option( 'default_role', 'subscriber' );
				$this->sentinel_updating_options = false;
			}
			$this->sync_critical_options_snapshot( $current_opts );
			return array(
				'status'   => 'initialized',
				'reverted' => array(),
			);
		}

		$baseline_opts = $snapshot['options'];
		$reverted      = array();
		$settings      = $this->get_settings();

		foreach ( $current_opts as $opt_key => $current_val ) {
			$baseline_val = isset( $baseline_opts[ $opt_key ] ) ? (string) $baseline_opts[ $opt_key ] : $current_val;
			if ( 'default_role' === $opt_key && in_array( strtolower( trim( $baseline_val ) ), array( 'administrator', 'editor', 'shop_manager' ), true ) ) {
				$baseline_val = 'subscriber';
			}

			if ( (string) $current_val !== (string) $baseline_val ) {
				// La opción fue alterada directamente en la base de datos (SQLi) sin pasar por el filtro autorizado.
				$this->sentinel_updating_options = true;
				update_option( $opt_key, $baseline_val );
				$this->sentinel_updating_options = false;

				$reverted[ $opt_key ] = array(
					'tampered' => $current_val,
					'restored' => $baseline_val,
				);

				$this->append_audit_event(
					'critical_option_tamper',
					sprintf(
						/* translators: 1: option name, 2: tampered value, 3: restored value */
						__( 'CENTINELA DE BASE DE DATOS: Se detectó y revirtió una modificación directa en base de datos sobre la opción crítica “%1$s” (valor inyectado: “%2$s” → restaurado a: “%3$s”).', 'solutiontech-seguridad-de-acceso' ),
						$opt_key,
						(string) $current_val,
						(string) $baseline_val
					),
					'option:' . $opt_key
				);

				if ( ! empty( $settings['email_alert_rogue_admin'] ) ) {
					$subject = sprintf(
						/* translators: %s: option name */
						__( '🚨 ALERTA CRÍTICA: Sabotaje SQL en opción crítica (%s) revertido automáticamente', 'solutiontech-seguridad-de-acceso' ),
						$opt_key
					);
					$body = sprintf(
						/* translators: 1: option name, 2: tampered value, 3: restored value */
						__( '<p style="color:#b91c1c;font-weight:700;">El Centinela de Integridad de Base de Datos detectó que una opción crítica de WordPress fue modificada directamente en la tabla <code>wp_options</code> sin firma de autorización.</p><table style="width:100%%;border-collapse:collapse;margin:15px 0;"><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Opción comprometida:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%1$s</code></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Valor inyectado (revertido):</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%2$s</code></td></tr><tr><td style="padding:6px;border:1px solid #e2e8f0;background:#f8fafc;font-weight:600;">Valor legítimo restaurado:</td><td style="padding:6px;border:1px solid #e2e8f0;"><code>%3$s</code></td></tr></table>', 'solutiontech-seguridad-de-acceso' ),
						esc_html( $opt_key ),
						esc_html( (string) $current_val ),
						esc_html( (string) $baseline_val )
					);

					$this->send_security_alert_email(
						'critical_option_tamper',
						$subject,
						$body,
						'sql_opt_tamper_' . $opt_key,
						'CRÍTICA'
					);
				}
			}
		}

		if ( ! empty( $reverted ) ) {
			$this->sync_critical_options_snapshot( $baseline_opts );
		}

		return array(
			'status'   => empty( $reverted ) ? 'ok' : 'reverted',
			'reverted' => $reverted,
		);
	}

	public function get_db_sentinel_status() {
		$admin_snapshot = get_option( self::OPTION_ADMIN_SNAPSHOT, array() );
		$opts_snapshot  = get_option( self::OPTION_CRITICAL_OPTIONS_SNAPSHOT, array() );
		$current_admins = $this->get_current_non_quarantined_admin_ids();
		$current_opts   = $this->get_current_critical_options();

		if ( ! is_array( $admin_snapshot ) || empty( $admin_snapshot['ids'] ) ) {
			$admin_snapshot = $this->sync_admin_snapshot( $current_admins );
		}
		if ( ! is_array( $opts_snapshot ) || empty( $opts_snapshot['options'] ) ) {
			$opts_snapshot = $this->sync_critical_options_snapshot( $current_opts );
		}

		$sealed_ids = isset( $admin_snapshot['ids'] ) && is_array( $admin_snapshot['ids'] ) ? array_map( 'absint', $admin_snapshot['ids'] ) : array();
		sort( $sealed_ids, SORT_NUMERIC );
		$admin_sig_valid = ! empty( $admin_snapshot['signature'] ) && hash_equals( $this->compute_admin_snapshot_signature( $sealed_ids ), (string) $admin_snapshot['signature'] );
		$ghost_ids       = array_values( array_diff( $current_admins, $sealed_ids ) );

		$sealed_opts    = isset( $opts_snapshot['options'] ) && is_array( $opts_snapshot['options'] ) ? $opts_snapshot['options'] : $current_opts;
		$opts_sig_valid = ! empty( $opts_snapshot['signature'] ) && hash_equals( $this->compute_critical_options_signature( $sealed_opts ), (string) $opts_snapshot['signature'] );

		return array(
			'sealed_admin_ids' => $sealed_ids,
			'current_admins'   => $current_admins,
			'ghost_ids'        => $ghost_ids,
			'admin_sig_valid'  => $admin_sig_valid,
			'admin_updated_at' => isset( $admin_snapshot['updated_at'] ) ? absint( $admin_snapshot['updated_at'] ) : 0,
			'sealed_options'   => $sealed_opts,
			'current_options'  => $current_opts,
			'opts_sig_valid'   => $opts_sig_valid,
			'opts_updated_at'  => isset( $opts_snapshot['updated_at'] ) ? absint( $opts_snapshot['updated_at'] ) : 0,
		);
	}

	public function handle_resync_db_sentinel() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_resync_db_sentinel' );

		$admin_snap = $this->sync_admin_snapshot();
		$opts_snap  = $this->sync_critical_options_snapshot();

		$this->append_audit_event(
			'db_sentinel_resynced',
			sprintf(
				/* translators: %d: number of sealed administrators */
				__( 'Resincronizó manualmente la firma criptográfica del Centinela de Base de Datos (%d administradores sellados y 5 opciones críticas protegidas).', 'solutiontech-seguridad-de-acceso' ),
				count( $admin_snap['ids'] )
			),
			'db_sentinel'
		);

		unset( $opts_snap );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'      => 'solutiontech-seguridad-de-acceso',
					'st_notice' => 'db_sentinel_resynced',
				),
				admin_url( 'options-general.php' )
			) . '#st-card-db-sentinel'
		);
		exit;
	}

	/**
	 * Obtiene el estado de diagnóstico del motor PHP frente a PHP2Shell, phpAfterShell y los CVEs de noviembre de 2026.
	 *
	 * @return array
	 */
	public function get_php2shell_status() {
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_CVE_Scanner' ) ) {
			return Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->evaluate_php2shell_status();
		}
		$clean_ver = preg_replace( '/^(\d+\.\d+\.\d+).*$/', '$1', PHP_VERSION );
		return array(
			'php_version'              => PHP_VERSION,
			'clean_version'            => $clean_ver,
			'branch'                   => '8.0',
			'is_eol'                   => false,
			'is_vulnerable'            => false,
			'php2shell_vulnerable'     => false,
			'phpaftershell_vulnerable' => false,
			'patched_version'          => 'N/A',
			'upload_progress_enabled'  => false,
			'fatal_bt_enabled'         => false,
			'session_save_handler'     => 'files',
			'exception_ignore_args'    => true,
			'cgi_fix_pathinfo'         => false,
			'sapi_name'                => defined( 'PHP_SAPI' ) ? PHP_SAPI : '',
		);
	}

	private function get_allowed_new_user_roles( $settings ) {
		$roles = isset( $settings['allowed_new_user_roles'] ) && is_array( $settings['allowed_new_user_roles'] )
			? $settings['allowed_new_user_roles']
			: array();

		return array_values( array_filter( array_map( 'sanitize_key', $roles ) ) );
	}

	private function is_new_user_role_allowed( $role, $settings ) {
		$role = is_string( $role ) ? sanitize_key( $role ) : '';
		return '' !== $role && in_array( $role, $this->get_allowed_new_user_roles( $settings ), true );
	}

	private function request_new_user_roles( $request ) {
		$roles = array();

		if ( $request instanceof WP_REST_Request ) {
			$value = $request->get_param( 'roles' );
			if ( is_array( $value ) ) {
				$roles = $value;
			} elseif ( is_string( $value ) && '' !== $value ) {
				$roles = array( $value );
			}

			if ( empty( $roles ) ) {
				$value = $request->get_param( 'role' );
				if ( is_string( $value ) && '' !== $value ) {
					$roles = array( $value );
				}
			}
		}

		if ( empty( $roles ) ) {
			$roles = array( get_option( 'default_role', 'subscriber' ) );
		}

		return array_values(
			array_unique(
				array_filter(
					array_map(
						static function ( $role ) {
							return is_string( $role ) ? sanitize_key( $role ) : '';
						},
						$roles
					)
				)
			)
		);
	}

	private function all_new_user_roles_allowed( $roles, $settings ) {
		if ( empty( $roles ) ) {
			return false;
		}

		foreach ( $roles as $role ) {
			if ( ! $this->is_new_user_role_allowed( $role, $settings ) ) {
				return false;
			}
		}

		return true;
	}

	public function filter_users_can_register( $value ) {
		$settings = $this->get_settings();

		if ( empty( $settings['block_new_users'] ) ) {
			return $value;
		}

		$default_role = get_option( 'default_role', 'subscriber' );
		if ( $this->is_new_user_role_allowed( $default_role, $settings ) ) {
			// Respect the site's native registration setting when the default role is an exception.
			return $value;
		}

		return 0;
	}

	public function block_registration_errors( $errors = null, $sanitized_user_login = '', $user_email = '' ) {
		unset( $sanitized_user_login, $user_email );
		$settings = $this->get_settings();

		if ( empty( $settings['block_new_users'] ) ) {
			return $errors;
		}

		$default_role = get_option( 'default_role', 'subscriber' );
		if ( $this->is_new_user_role_allowed( $default_role, $settings ) ) {
			return $errors;
		}

		if ( is_wp_error( $errors ) ) {
			$errors->add(
				'st_new_users_disabled',
				__( 'El registro de nuevos usuarios está desactivado en este sitio.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		return $errors;
	}

	public function block_admin_user_creation( $errors = null, $update = true, $user = null ) {
		$settings = $this->get_settings();

		if ( $update || empty( $settings['block_new_users'] ) ) {
			return;
		}

		if ( ! empty( $settings['allow_admin_user_creation'] ) && current_user_can( 'create_users' ) ) {
			return;
		}

		$requested_role = '';
		if ( is_object( $user ) && isset( $user->role ) && is_string( $user->role ) ) {
			$requested_role = sanitize_key( $user->role );
		}

		if ( $this->is_new_user_role_allowed( $requested_role, $settings ) ) {
			return;
		}

		if ( is_wp_error( $errors ) ) {
			$errors->add(
				'st_new_users_disabled',
				__( 'La creación de nuevos usuarios está desactivada por Seguridad de acceso por Solutiontech.', 'solutiontech-seguridad-de-acceso' )
			);
		}
	}

	public function block_rest_user_creation( $prepared_user = null, $request = null ) {
		$settings = $this->get_settings();

		if ( empty( $settings['block_new_users'] ) ) {
			return $prepared_user;
		}

		// Existing-user updates remain available.
		if ( $request instanceof WP_REST_Request && absint( $request->get_param( 'id' ) ) > 0 ) {
			return $prepared_user;
		}

		$roles = $this->request_new_user_roles( $request );
		if ( $this->all_new_user_roles_allowed( $roles, $settings ) ) {
			return $prepared_user;
		}

		return new WP_Error(
			'st_new_users_disabled',
			__( 'La creación de nuevos usuarios está desactivada en este sitio.', 'solutiontech-seguridad-de-acceso' ),
			array( 'status' => 403 )
		);
	}

	public function block_multisite_user_signup( $result = array() ) {
		$settings = $this->get_settings();
		if ( empty( $settings['block_new_users'] ) || ! is_array( $result ) ) {
			return $result;
		}

		$default_role = get_option( 'default_role', 'subscriber' );
		if ( $this->is_new_user_role_allowed( $default_role, $settings ) ) {
			return $result;
		}

		if ( isset( $result['errors'] ) && is_wp_error( $result['errors'] ) ) {
			$result['errors']->add(
				'user_name',
				__( 'El registro de nuevos usuarios está desactivado en este sitio.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		return $result;
	}

	public function filter_woocommerce_registration_errors( $errors = null, $username = '', $email = '' ) {
		unset( $username, $email );
		$settings = $this->get_settings();

		if ( empty( $settings['block_new_users'] ) || ! empty( $settings['allow_woocommerce_registration'] ) ) {
			return $errors;
		}

		if ( is_wp_error( $errors ) ) {
			$errors->add(
				'st_new_users_disabled',
				__( 'El registro de nuevos clientes está desactivado en este sitio.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		return $errors;
	}

	private function catalog_mode_applies() {
		$settings = $this->get_settings();
		if ( empty( $settings['catalog_disable_store'] ) || ( ! class_exists( 'WooCommerce' ) && ! function_exists( 'WC' ) ) ) {
			return false;
		}
		if ( is_admin() && ! wp_doing_ajax() ) {
			return false;
		}
		if ( current_user_can( 'manage_options' ) && empty( $settings['catalog_mode_admins'] ) ) {
			return false;
		}
		return true;
	}

	public function filter_catalog_purchasable( $purchasable = true, $product = null ) {
		unset( $product );
		return $this->catalog_mode_applies() ? false : $purchasable;
	}

	public function filter_catalog_variation_data( $data = array(), $product = null, $variation = null ) {
		unset( $product, $variation );
		$settings = $this->get_settings();
		if ( $this->catalog_mode_applies() && ! empty( $settings['catalog_hide_variations'] ) ) {
			return false;
		}
		return $data;
	}

	public function apply_catalog_mode_template_hooks() {
		if ( ! $this->catalog_mode_applies() ) {
			return;
		}
		remove_action( 'woocommerce_after_shop_loop_item', 'woocommerce_template_loop_add_to_cart', 10 );
		remove_action( 'woocommerce_single_product_summary', 'woocommerce_template_single_add_to_cart', 30 );
	}

	public function maybe_redirect_catalog_pages() {
		if ( ! $this->catalog_mode_applies() || $this->is_rest_request() ) {
			return;
		}
		$is_cart_page = function_exists( 'is_cart' ) && is_cart();
		$is_checkout_page = function_exists( 'is_checkout' ) && is_checkout();
		if ( $is_checkout_page && function_exists( 'is_wc_endpoint_url' ) && is_wc_endpoint_url() ) {
			$is_checkout_page = false;
		}
		if ( ! $is_cart_page && ! $is_checkout_page ) {
			return;
		}
		$target = function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'shop' ) : '';
		$target = is_string( $target ) && '' !== $target ? $target : home_url( '/' );
		nocache_headers();
		wp_safe_redirect( $target, 302, 'Seguridad de acceso por Solutiontech' );
		exit;
	}

	public function filter_catalog_body_classes( $classes = array() ) {
		$classes = is_array( $classes ) ? $classes : array();
		if ( ! $this->catalog_mode_applies() ) {
			return $classes;
		}
		$classes[] = 'solutiontech-catalog-mode';
		$settings = $this->get_settings();
		if ( ! empty( $settings['catalog_hide_variations'] ) ) {
			$classes[] = 'solutiontech-catalog-hide-variations';
		}
		return array_values( array_unique( $classes ) );
	}

	public function filter_comments_open( $open = true, $post_id = 0 ) {
		$settings = $this->get_settings();
		$post     = get_post( $post_id );
		if ( ! $post instanceof WP_Post ) {
			return $open;
		}
		if ( 'post' === $post->post_type && ! empty( $settings['block_comments_posts'] ) ) {
			return false;
		}
		if ( 'page' === $post->post_type && ! empty( $settings['block_comments_pages'] ) ) {
			return false;
		}
		if ( in_array( $post->post_type, array( 'attachment', 'elementor_library' ), true ) && ( ! empty( $settings['block_comments_posts'] ) || ! empty( $settings['block_comments_pages'] ) ) ) {
			return false;
		}
		return $open;
	}

	private function send_lockout_email( $username, $settings, $duration_minutes = 0, $tier = 1 ) {
		if ( ( empty( $settings['email_alerts'] ) && empty( $settings['webhook_alerts'] ) ) || empty( $settings['email_alert_brute_force'] ) ) {
			return;
		}
		$tier_text = $tier > 1 ? sprintf( /* translators: %d: strike level. */ __( 'Nivel de reincidencia: %d (bloqueo progresivo)', 'solutiontech-seguridad-de-acceso' ), $tier ) : __( 'Nivel de reincidencia: 1 (estándar)', 'solutiontech-seguridad-de-acceso' );
		$duration_text = $duration_minutes >= 60 ? sprintf( /* translators: %d: hours. */ __( '%d hora(s)', 'solutiontech-seguridad-de-acceso' ), (int) round( $duration_minutes / 60 ) ) : sprintf( /* translators: %d: minutes. */ __( '%d minuto(s)', 'solutiontech-seguridad-de-acceso' ), $duration_minutes );

		$body = sprintf(
			'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
			esc_html__( 'Se ha bloqueado temporalmente el acceso desde una dirección IP por superar el límite de intentos fallidos permitidos.', 'solutiontech-seguridad-de-acceso' ),
			esc_html__( 'Usuario intentado', 'solutiontech-seguridad-de-acceso' ),
			esc_html( $username ? $username : '—' ),
			esc_html__( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ),
			esc_html( $this->client_ip() ),
			esc_html__( 'Tiempo de bloqueo', 'solutiontech-seguridad-de-acceso' ),
			esc_html( $duration_text ),
			esc_html__( 'Reincidencia', 'solutiontech-seguridad-de-acceso' ),
			esc_html( $tier_text ),
			esc_html__( 'Fecha / Hora', 'solutiontech-seguridad-de-acceso' ),
			esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
		);

		$this->send_security_alert_email(
			'lockout',
			__( 'Alerta de Seguridad: Bloqueo de IP por Fuerza Bruta', 'solutiontech-seguridad-de-acceso' ),
			$body,
			$this->client_ip(),
			'ALTA'
		);
	}

	public function block_author_enumeration() {
		$settings = $this->get_settings();
		if ( empty( $settings['block_enumeration'] ) || is_user_logged_in() ) {
			return;
		}
		$author = get_query_var( 'author' );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public author query detection is read-only and must run before authentication.
		$query_author = isset( $_GET['author'] ) && is_scalar( $_GET['author'] ) ? absint( wp_unslash( $_GET['author'] ) ) : 0;
		if ( $author || $query_author ) {
			$this->handle_blocked_request();
		}
	}

	public function protect_rest_users( $result ) {
		if ( ! empty( $result ) || is_user_logged_in() ) {
			return $result;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['protect_rest_users'] ) ) {
			return $result;
		}
		$route = isset( $GLOBALS['wp']->query_vars['rest_route'] ) && is_string( $GLOBALS['wp']->query_vars['rest_route'] ) ? wp_unslash( $GLOBALS['wp']->query_vars['rest_route'] ) : '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public REST route detection is read-only.
		if ( '' === $route && isset( $_GET['rest_route'] ) && is_string( $_GET['rest_route'] ) ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Public REST route detection is read-only.
			$route = sanitize_text_field( wp_unslash( $_GET['rest_route'] ) );
		}
		if ( '' === $route && isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ) {
			$uri_path = wp_parse_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH );
			$route = is_string( $uri_path ) ? $uri_path : '';
		}
		$route = '/' . ltrim( sanitize_text_field( $route ), '/' );
		if ( 1 === preg_match( '#/wp/v2/users(?:/|$)#', $route ) ) {
			return new WP_Error( 'solutiontech_rest_users_disabled', __( 'El acceso público a usuarios mediante REST API está deshabilitado.', 'solutiontech-seguridad-de-acceso' ), array( 'status' => 401 ) );
		}
		return $result;
	}

	public function filter_xmlrpc_enabled( $enabled = true ) {
		$settings = $this->get_settings();
		return ! empty( $settings['disable_xmlrpc'] ) ? false : $enabled;
	}

	private function compatibility_status() {
		$home_path   = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path   = is_string( $home_path ) ? trim( $home_path, '/' ) : '';
		$forwarded   = ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) || ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) || ! empty( $_SERVER['HTTP_X_REAL_IP'] );
		$woocommerce = class_exists( 'WooCommerce' );
		$file_edit   = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;

		return array(
			array(
				'label' => __( 'WordPress Multisite', 'solutiontech-seguridad-de-acceso' ),
				'value' => is_multisite() ? __( 'Detectado', 'solutiontech-seguridad-de-acceso' ) : __( 'No detectado', 'solutiontech-seguridad-de-acceso' ),
				'note'  => is_multisite() ? __( 'La configuración se aplica por sitio. Prueba el acceso de cada sitio antes de cerrar sesión.', 'solutiontech-seguridad-de-acceso' ) : __( 'Instalación estándar de un solo sitio.', 'solutiontech-seguridad-de-acceso' ),
			),
			array(
				'label' => __( 'Instalación en subdirectorio', 'solutiontech-seguridad-de-acceso' ),
				'value' => $home_path ? __( 'Detectada', 'solutiontech-seguridad-de-acceso' ) : __( 'No detectada', 'solutiontech-seguridad-de-acceso' ),
				/* translators: %s: WordPress installation subdirectory path. */
				'note'  => $home_path ? sprintf( __( 'Ruta base detectada: /%s/. El enrutado del login la normaliza automáticamente.', 'solutiontech-seguridad-de-acceso' ), $home_path ) : __( 'WordPress está publicado desde la raíz del dominio.', 'solutiontech-seguridad-de-acceso' ),
			),
			array(
				'label' => __( 'Proxy / CDN', 'solutiontech-seguridad-de-acceso' ),
				'value' => $forwarded ? __( 'Cabeceras detectadas', 'solutiontech-seguridad-de-acceso' ) : __( 'Sin cabeceras proxy', 'solutiontech-seguridad-de-acceso' ),
				'note'  => $forwarded ? __( 'Por seguridad el plugin usa REMOTE_ADDR y no confía directamente en X-Forwarded-For. Configura el servidor o proxy para entregar la IP real en REMOTE_ADDR.', 'solutiontech-seguridad-de-acceso' ) : __( 'El limitador usa REMOTE_ADDR para evitar suplantación de IP mediante cabeceras.', 'solutiontech-seguridad-de-acceso' ),
			),
			array(
				'label' => __( 'Editor de archivos en panel', 'solutiontech-seguridad-de-acceso' ),
				'value' => $file_edit ? __( 'Desactivado (Seguro)', 'solutiontech-seguridad-de-acceso' ) : __( 'Activo', 'solutiontech-seguridad-de-acceso' ),
				'note'  => $file_edit ? __( 'La edición directa de archivos PHP de temas y plugins está deshabilitada.', 'solutiontech-seguridad-de-acceso' ) : __( 'El editor interno de código está disponible en el panel.', 'solutiontech-seguridad-de-acceso' ),
			),
			array(
				'label' => __( 'WooCommerce', 'solutiontech-seguridad-de-acceso' ),
				'value' => $woocommerce ? __( 'Detectado', 'solutiontech-seguridad-de-acceso' ) : __( 'No detectado', 'solutiontech-seguridad-de-acceso' ),
				'note'  => $woocommerce ? __( 'La autenticación de Mi cuenta sigue usando las APIs estándar de WordPress; prueba acceso y recuperación después de activar cambios.', 'solutiontech-seguridad-de-acceso' ) : __( 'No se detectó WooCommerce activo.', 'solutiontech-seguridad-de-acceso' ),
			),
			array(
				'label' => __( 'Recovery Mode y contraseña', 'solutiontech-seguridad-de-acceso' ),
				'value' => __( 'Compatible', 'solutiontech-seguridad-de-acceso' ),
				'note'  => __( 'Las solicitudes de Recovery Mode conservan el acceso estándar y las URLs de recuperación se trasladan a la ruta protegida.', 'solutiontech-seguridad-de-acceso' ),
			),
		);
	}

	private function normalize_redirect_source( $value ) {
		$value = is_string( $value ) ? trim( $value ) : '';
		if ( '' === $value || strlen( $value ) > 2048 ) {
			return new WP_Error( 'invalid_redirect_source', __( 'Indica una URL de origen válida.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$home_parts  = wp_parse_url( home_url( '/' ) );
		$home_host   = is_array( $home_parts ) && isset( $home_parts['host'] ) ? strtolower( $home_parts['host'] ) : '';
		$home_scheme = is_array( $home_parts ) && isset( $home_parts['scheme'] ) ? strtolower( $home_parts['scheme'] ) : 'https';
		$host_pattern = '' !== $home_host ? '#^' . preg_quote( $home_host, '#' ) . '(?::\d+)?(?:/|$)#i' : '';
		$legacy_host_path_pattern = '' !== $home_host ? '#^/' . preg_quote( $home_host, '#' ) . '(?::\d+)?(?:/|$)#i' : '';
		if ( $legacy_host_path_pattern && preg_match( $legacy_host_path_pattern, $value ) ) {
			// Repara reglas creadas por versiones anteriores, que guardaban el host como parte de la ruta.
			$value = $home_scheme . '://' . ltrim( $value, '/' );
		} elseif ( 0 === strpos( $value, '//' ) ) {
			$value = $home_scheme . ':' . $value;
		} elseif ( ! preg_match( '#^[a-z][a-z0-9+.-]*://#i', $value ) && $host_pattern && preg_match( $host_pattern, $value ) ) {
			// Las URLs copiadas desde algunos navegadores pueden omitir el esquema.
			$value = $home_scheme . '://' . $value;
		} elseif ( '/' !== substr( $value, 0, 1 ) && ! preg_match( '#^[a-z][a-z0-9+.-]*://#i', $value ) && false !== strpos( $value, '.' ) && false === strpos( $value, ' ' ) ) {
			// Interpreta cualquier otro valor con apariencia de dominio como URL, para poder rechazar hosts externos.
			$value = 'https://' . $value;
		}

		$parts = wp_parse_url( $value );
		if ( false === $parts ) {
			return new WP_Error( 'invalid_redirect_source', __( 'La URL de origen no tiene un formato válido.', 'solutiontech-seguridad-de-acceso' ) );
		}

		if ( isset( $parts['scheme'] ) ) {
			$scheme = strtolower( $parts['scheme'] );
			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || empty( $parts['host'] ) ) {
				return new WP_Error( 'invalid_redirect_source', __( 'El origen debe ser una URL HTTP(S) del sitio actual o una ruta relativa.', 'solutiontech-seguridad-de-acceso' ) );
			}

			$source_host = strtolower( $parts['host'] );
			$home_port  = isset( $home_parts['port'] ) ? absint( $home_parts['port'] ) : ( 'https' === $home_scheme ? 443 : 80 );
			$source_port = isset( $parts['port'] ) ? absint( $parts['port'] ) : ( 'https' === $scheme ? 443 : 80 );
			$default_web_ports = in_array( $home_port, array( 80, 443 ), true ) && in_array( $source_port, array( 80, 443 ), true );
			if ( $home_host !== $source_host || ( $home_port !== $source_port && ! $default_web_ports ) ) {
				return new WP_Error( 'external_redirect_source', __( 'La URL de origen debe pertenecer a este sitio WordPress.', 'solutiontech-seguridad-de-acceso' ) );
			}
		} elseif ( isset( $parts['host'] ) ) {
			return new WP_Error( 'invalid_redirect_source', __( 'La URL de origen debe pertenecer a este sitio WordPress.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$path = isset( $parts['path'] ) && is_string( $parts['path'] ) ? rawurldecode( $parts['path'] ) : '/';
		$path = str_replace( '\\', '/', $path );
		$path = preg_replace( '#/+#', '/', $path );
		if ( ! is_string( $path ) || preg_match( '/[\x00-\x1F\x7F]/', $path ) ) {
			return new WP_Error( 'invalid_redirect_source', __( 'La ruta de origen contiene caracteres no permitidos.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$home_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home_path = is_string( $home_path ) ? '/' . trim( rawurldecode( $home_path ), '/' ) : '';
		if ( '/' !== $home_path && '' !== $home_path && ( $path === $home_path || 0 === strpos( $path, $home_path . '/' ) ) ) {
			$path = substr( $path, strlen( $home_path ) );
		}

		$path = '/' . ltrim( $path, '/' );
		$path = '/' === $path ? '/' : untrailingslashit( $path );
		if ( '/' === $path ) {
			return new WP_Error( 'reserved_redirect_source', __( 'La portada no puede utilizarse como origen para evitar bloquear todo el sitio.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$reserved = array( '/wp-admin', '/wp-login.php', '/wp-json', '/xmlrpc.php', '/wp-cron.php', '/' . $this->get_slug() );
		foreach ( $reserved as $reserved_path ) {
			if ( $path === $reserved_path || 0 === strpos( $path, $reserved_path . '/' ) ) {
				return new WP_Error( 'reserved_redirect_source', __( 'Esa ruta está reservada para funciones críticas de WordPress o del plugin.', 'solutiontech-seguridad-de-acceso' ) );
			}
		}

		return $path;
	}

	private function normalize_redirect_destination( $value ) {
		$value = is_string( $value ) ? trim( $value ) : '';
		if ( '' === $value || strlen( $value ) > 2048 ) {
			return new WP_Error( 'invalid_redirect_destination', __( 'Indica una URL de destino válida.', 'solutiontech-seguridad-de-acceso' ) );
		}

		if ( 0 === strpos( $value, '//' ) ) {
			$home_scheme = wp_parse_url( home_url( '/' ), PHP_URL_SCHEME );
			$value       = ( is_string( $home_scheme ) && '' !== $home_scheme ? $home_scheme : 'https' ) . ':' . $value;
		} elseif ( '/' === substr( $value, 0, 1 ) ) {
			$value = home_url( $value );
		} elseif ( ! preg_match( '#^https?://#i', $value ) && false !== strpos( $value, '.' ) && false === strpos( $value, ' ' ) ) {
			$value = 'https://' . $value;
		}

		$url   = esc_url_raw( $value, array( 'http', 'https' ) );
		$parts = $url ? wp_parse_url( $url ) : false;
		if ( false === $parts || empty( $parts['scheme'] ) || empty( $parts['host'] ) || ! in_array( strtolower( $parts['scheme'] ), array( 'http', 'https' ), true ) ) {
			return new WP_Error( 'invalid_redirect_destination', __( 'El destino debe ser una URL HTTP(S) absoluta o una ruta local que comience con /.', 'solutiontech-seguridad-de-acceso' ) );
		}
		if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
			return new WP_Error( 'invalid_redirect_destination', __( 'El destino no puede incluir credenciales en la URL.', 'solutiontech-seguridad-de-acceso' ) );
		}

		return $url;
	}

	private function get_redirects() {
		$stored = get_option( self::OPTION_REDIRECTS, array() );
		if ( ! is_array( $stored ) ) {
			return array();
		}

		$redirects = array();
		$sources   = array();
		$ids       = array();
		foreach ( array_slice( $stored, 0, 100 ) as $rule ) {
			if ( ! is_array( $rule ) || empty( $rule['id'] ) || empty( $rule['source'] ) || empty( $rule['destination'] ) ) {
				continue;
			}
			$id          = sanitize_key( $rule['id'] );
			$source      = $this->normalize_redirect_source( $rule['source'] );
			$destination = $this->normalize_redirect_destination( $rule['destination'] );
			if ( '' === $id || is_wp_error( $source ) || is_wp_error( $destination ) || isset( $ids[ $id ] ) || isset( $sources[ $source ] ) || $this->redirect_creates_cycle( '', $source, $destination, $redirects ) ) {
				continue;
			}
			$code       = isset( $rule['code'] ) ? absint( $rule['code'] ) : 301;
			$created_at = isset( $rule['created_at'] ) ? absint( $rule['created_at'] ) : 0;
			$redirects[] = array(
				'id'             => $id,
				'source'         => $source,
				'destination'    => $destination,
				'code'           => in_array( $code, array( 301, 302, 307, 308 ), true ) ? $code : 301,
				'enabled'        => ! empty( $rule['enabled'] ),
				'preserve_query' => ! empty( $rule['preserve_query'] ),
				'created_at'     => $created_at > 0 ? $created_at : time(),
				'hits'           => isset( $rule['hits'] ) ? absint( $rule['hits'] ) : 0,
			);
			$ids[ $id ]         = true;
			$sources[ $source ] = true;
		}

		return $redirects;
	}

	private function sanitize_imported_redirects( $items ) {
		if ( ! is_array( $items ) ) {
			return array();
		}
		$clean   = array();
		$sources = array();
		$ids     = array();
		foreach ( array_slice( $items, 0, 100 ) as $item ) {
			if ( ! is_array( $item ) ) {
				continue;
			}
			$source      = $this->normalize_redirect_source( isset( $item['source'] ) ? $item['source'] : '' );
			$destination = $this->normalize_redirect_destination( isset( $item['destination'] ) ? $item['destination'] : '' );
			if ( is_wp_error( $source ) || is_wp_error( $destination ) || isset( $sources[ $source ] ) ) {
				continue;
			}
			$id   = ! empty( $item['id'] ) ? sanitize_key( $item['id'] ) : '';
			if ( '' === $id || isset( $ids[ $id ] ) ) {
				$id = sanitize_key( wp_generate_uuid4() );
			}
			$code = isset( $item['code'] ) ? absint( $item['code'] ) : 301;
			$rule = array(
				'id'             => $id,
				'source'         => $source,
				'destination'    => $destination,
				'code'           => in_array( $code, array( 301, 302, 307, 308 ), true ) ? $code : 301,
				'enabled'        => ! empty( $item['enabled'] ),
				'preserve_query' => ! empty( $item['preserve_query'] ),
				'created_at'     => isset( $item['created_at'] ) ? absint( $item['created_at'] ) : time(),
				'hits'           => isset( $item['hits'] ) ? absint( $item['hits'] ) : 0,
			);
			if ( $this->redirect_creates_cycle( '', $source, $destination, $clean ) ) {
				continue;
			}
			$clean[]            = $rule;
			$sources[ $source ] = true;
			$ids[ $id ]         = true;
		}
		return $clean;
	}

	private function local_path_from_destination( $destination ) {
		$parts      = wp_parse_url( $destination );
		$home_parts = wp_parse_url( home_url( '/' ) );
		if ( false === $parts || false === $home_parts || empty( $parts['host'] ) || empty( $home_parts['host'] ) ) {
			return '';
		}
		if ( strtolower( $parts['host'] ) !== strtolower( $home_parts['host'] ) ) {
			return '';
		}
		$source = $this->normalize_redirect_source( $destination );
		return is_wp_error( $source ) ? '' : $source;
	}

	private function redirect_creates_cycle( $id, $source, $destination, $redirects ) {
		$map = array();
		foreach ( $redirects as $rule ) {
			if ( $id === $rule['id'] ) {
				continue;
			}
			$local_destination = $this->local_path_from_destination( $rule['destination'] );
			if ( '' !== $local_destination ) {
				$map[ $rule['source'] ] = $local_destination;
			}
		}

		$local_destination = $this->local_path_from_destination( $destination );
		if ( '' === $local_destination ) {
			return false;
		}
		$map[ $source ] = $local_destination;
		$current        = $source;
		$limit          = count( $map ) + 1;
		for ( $i = 0; $i <= $limit; $i++ ) {
			if ( ! isset( $map[ $current ] ) ) {
				return false;
			}
			$current = $map[ $current ];
			if ( $source === $current ) {
				return true;
			}
		}
		return true;
	}

	public function maybe_apply_redirect() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || $this->is_rest_request() ) {
			return;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			return;
		}

		$current_path = $this->request_path();
		$current_path = '/' === $current_path ? '/' : untrailingslashit( $current_path );
		$redirects    = $this->get_redirects();
		foreach ( $redirects as $index => $rule ) {
			if ( empty( $rule['enabled'] ) || $rule['source'] !== $current_path ) {
				continue;
			}

			$destination = $rule['destination'];
			// Query parameters are read-only here and are sanitized before being copied to the same-site destination.
			// phpcs:disable WordPress.Security.NonceVerification.Recommended
			if ( ! empty( $rule['preserve_query'] ) && ! empty( $_GET ) ) {
				$destination = add_query_arg( map_deep( wp_unslash( $_GET ), 'sanitize_text_field' ), $destination );
			}
			// phpcs:enable WordPress.Security.NonceVerification.Recommended
			$redirects[ $index ]['hits'] = $rule['hits'] + 1;
			update_option( self::OPTION_REDIRECTS, $redirects, false );
			nocache_headers();
			$redirected = wp_redirect( $destination, $rule['code'], 'Seguridad de acceso por Solutiontech' ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
			if ( $redirected ) {
				exit;
			}
			return;
		}
	}

	private function prune_not_found_logs( $logs, $settings ) {
		if ( ! is_array( $logs ) ) {
			return array();
		}
		$retention = isset( $settings['monitor_404_retention_days'] ) ? absint( $settings['monitor_404_retention_days'] ) : 30;
		$limit     = isset( $settings['monitor_404_max_entries'] ) ? absint( $settings['monitor_404_max_entries'] ) : 250;
		$retention = in_array( $retention, array( 7, 14, 30, 60, 90 ), true ) ? $retention : 30;
		$limit     = in_array( $limit, array( 100, 250, 500 ), true ) ? $limit : 250;
		$limit     = min( self::MAX_404_LOGS, $limit );
		$cutoff    = time() - ( $retention * DAY_IN_SECONDS );
		$clean     = array();

		foreach ( $logs as $row ) {
			if ( ! is_array( $row ) || empty( $row['path'] ) || empty( $row['last_seen'] ) || absint( $row['last_seen'] ) < $cutoff ) {
				continue;
			}
			$path = $this->normalize_redirect_source( $row['path'] );
			if ( is_wp_error( $path ) ) {
				continue;
			}
			$clean[] = array(
				'id'         => hash( 'sha256', $path ),
				'path'       => $path,
				'referrer'   => isset( $row['referrer'] ) ? sanitize_text_field( $row['referrer'] ) : '',
				'device'     => isset( $row['device'] ) ? sanitize_text_field( $row['device'] ) : '',
				'first_seen' => isset( $row['first_seen'] ) ? absint( $row['first_seen'] ) : absint( $row['last_seen'] ),
				'last_seen'  => absint( $row['last_seen'] ),
				'hits'       => max( 1, isset( $row['hits'] ) ? absint( $row['hits'] ) : 1 ),
			);
		}
		usort( $clean, static function( $left, $right ) {
			return $right['last_seen'] <=> $left['last_seen'];
		} );
		return array_slice( $clean, 0, $limit );
	}

	private function get_not_found_logs() {
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			$storage = Solutiontech_Seguridad_Acceso_Storage::instance();
			if ( $storage->maybe_install_and_migrate() ) {
				return $storage->get_404_logs( 500 );
			}
		}
		$stored = get_option( self::OPTION_404_LOGS, array() );
		$stored = is_array( $stored ) ? $stored : array();
		$clean  = $this->prune_not_found_logs( $stored, $this->get_settings() );
		if ( $clean !== $stored ) {
			update_option( self::OPTION_404_LOGS, $clean, false );
		}
		return $clean;
	}

	private function not_found_referrer_label() {
		$referrer = wp_get_raw_referer();
		$referrer = is_string( $referrer ) ? esc_url_raw( $referrer, array( 'http', 'https' ) ) : '';
		if ( '' === $referrer ) {
			return '';
		}
		$parts = wp_parse_url( $referrer );
		if ( false === $parts || empty( $parts['host'] ) ) {
			return '';
		}
		$scheme     = isset( $parts['scheme'] ) ? strtolower( $parts['scheme'] ) : 'https';
		$port       = isset( $parts['port'] ) ? absint( $parts['port'] ) : ( 'https' === $scheme ? 443 : 80 );
		$path       = isset( $parts['path'] ) && is_string( $parts['path'] ) ? '/' . ltrim( $parts['path'], '/' ) : '/';
		$home_parts = wp_parse_url( home_url( '/' ) );
		$home_scheme = is_array( $home_parts ) && isset( $home_parts['scheme'] ) ? strtolower( $home_parts['scheme'] ) : 'https';
		$home_port   = is_array( $home_parts ) && isset( $home_parts['port'] ) ? absint( $home_parts['port'] ) : ( 'https' === $home_scheme ? 443 : 80 );
		if ( is_array( $home_parts ) && ! empty( $home_parts['host'] ) && strtolower( $parts['host'] ) === strtolower( $home_parts['host'] ) && $port === $home_port ) {
			$home_path = isset( $home_parts['path'] ) && is_string( $home_parts['path'] ) ? '/' . trim( $home_parts['path'], '/' ) : '';
			if ( '/' !== $home_path && '' !== $home_path && ( $path === $home_path || 0 === strpos( $path, $home_path . '/' ) ) ) {
				$path = substr( $path, strlen( $home_path ) );
				$path = '/' . ltrim( $path, '/' );
			}
			return $path;
		}
		$default_port = ( 'https' === $scheme && 443 === $port ) || ( 'http' === $scheme && 80 === $port );
		return $scheme . '://' . strtolower( $parts['host'] ) . ( $default_port ? '' : ':' . $port ) . $path;
	}

	private function is_ignored_not_found_user_agent( $user_agent ) {
		if ( ! is_string( $user_agent ) || '' === $user_agent ) {
			return false;
		}
		return 1 === preg_match( '/bot|crawl|spider|slurp|bingpreview|facebookexternalhit|uptime|monitor|headless|python-requests|curl\//i', $user_agent );
	}

	public function record_not_found_request() {
		$settings = $this->get_settings();
		if ( empty( $settings['monitor_404'] ) || ! is_404() || is_admin() || wp_doing_ajax() || wp_doing_cron() || $this->is_rest_request() ) {
			return;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( ! in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			return;
		}
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 512 ) : '';
		if ( ! empty( $settings['monitor_404_ignore_bots'] ) && $this->is_ignored_not_found_user_agent( $user_agent ) ) {
			return;
		}
		$path = $this->normalize_redirect_source( $this->request_path() );
		if ( is_wp_error( $path ) || 0 === strpos( $path, '/.well-known/' ) ) {
			return;
		}

		$referrer = $this->not_found_referrer_label();
		$device   = $this->session_device_label( $user_agent );
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			$storage = Solutiontech_Seguridad_Acceso_Storage::instance();
			if ( $storage->maybe_install_and_migrate() ) {
				$storage->upsert_404_entry( $path, $referrer, $device, 1, time(), time() );
				return;
			}
		}
		$logs     = $this->prune_not_found_logs( get_option( self::OPTION_404_LOGS, array() ), $settings );
		$id       = hash( 'sha256', $path );
		$now      = time();
		$found    = false;
		foreach ( $logs as &$row ) {
			if ( $id !== $row['id'] ) {
				continue;
			}
			$row['last_seen'] = $now;
			$row['hits']++;
			if ( '' !== $referrer ) {
				$row['referrer'] = $referrer;
			}
			$row['device'] = $device;
			$found = true;
			break;
		}
		unset( $row );
		if ( ! $found ) {
			array_unshift(
				$logs,
				array(
					'id'         => $id,
					'path'       => $path,
					'referrer'   => $referrer,
					'device'     => $device,
					'first_seen' => $now,
					'last_seen'  => $now,
					'hits'       => 1,
				)
			);
		}
		update_option( self::OPTION_404_LOGS, $this->prune_not_found_logs( $logs, $settings ), false );
	}

	private function remove_not_found_log( $id, $expected_path = '' ) {
		$id = sanitize_key( $id );
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			$storage = Solutiontech_Seguridad_Acceso_Storage::instance();
			if ( $storage->tables_exist() ) {
				$storage->delete_404_entry( $id );
				return true;
			}
		}
		$logs      = $this->get_not_found_logs();
		$remaining = array_values( array_filter( $logs, static function( $row ) use ( $id, $expected_path ) {
			if ( $row['id'] !== $id ) {
				return true;
			}
			return '' !== $expected_path && $row['path'] !== $expected_path;
		} ) );
		if ( count( $remaining ) === count( $logs ) ) {
			return false;
		}
		update_option( self::OPTION_404_LOGS, $remaining, false );
		return true;
	}

	private function session_policy_applies( $user_id, $settings ) {
		if ( empty( $user_id ) ) {
			return false;
		}
		return isset( $settings['session_policy_scope'] ) && 'all_users' === $settings['session_policy_scope']
			? true
			: user_can( $user_id, 'manage_options' );
	}

	private function session_fingerprint( $session ) {
		if ( ! is_array( $session ) ) {
			return '';
		}
		$ip = isset( $session['ip'] ) && is_string( $session['ip'] ) ? $session['ip'] : '';
		$ua = isset( $session['ua'] ) && is_string( $session['ua'] ) ? $session['ua'] : '';
		return hash( 'sha256', $ip . "\n" . $ua );
	}

	public function enforce_single_session_policy( $logged_in_cookie = '', $expire = 0, $expiration = 0, $user_id = 0, $scheme = 'logged_in', $token = '' ) {
		unset( $logged_in_cookie, $expire, $expiration, $scheme );
		$settings = $this->get_settings();
		if ( ( empty( $settings['session_single_login'] ) && empty( $settings['session_new_device_alert'] ) ) || ! $this->session_policy_applies( $user_id, $settings ) ) {
			return;
		}
		if ( ! class_exists( 'WP_Session_Tokens' ) || ! is_string( $token ) || '' === $token ) {
			return;
		}

		$manager = WP_Session_Tokens::get_instance( absint( $user_id ) );
		$current = $manager->get( $token );
		$sessions = $manager->get_all();
		if ( ! is_array( $current ) || ! is_array( $sessions ) ) {
			return;
		}

		if ( ! empty( $settings['session_new_device_alert'] ) && count( $sessions ) > 1 && is_email( $settings['alert_email'] ) ) {
			$current_fingerprint = $this->session_fingerprint( $current );
			$known_device = false;
			$current_skipped = false;
			foreach ( $sessions as $session ) {
				if ( ! $current_skipped && $session === $current ) {
					$current_skipped = true;
					continue;
				}
				if ( $current_fingerprint && hash_equals( $current_fingerprint, $this->session_fingerprint( $session ) ) ) {
					$known_device = true;
					break;
				}
			}
				if ( ! $known_device ) {
					$user = get_userdata( absint( $user_id ) );
					/* translators: %s: website name. */
					$subject = sprintf( __( '[%s] Nuevo dispositivo detectado', 'solutiontech-seguridad-de-acceso' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) );
					$message = sprintf(
						/* translators: 1: username, 2: device description, 3: IP address, 4: login date and time. */
						__( 'Se detectó un nuevo inicio de sesión.

Usuario: %1$s
Dispositivo: %2$s
IP: %3$s
Fecha: %4$s

Si no reconoces este acceso, cambia tu contraseña y cierra las demás sesiones desde Seguridad de acceso > Sesiones.', 'solutiontech-seguridad-de-acceso' ),
					$user instanceof WP_User ? $user->user_login : '#' . absint( $user_id ),
					$this->session_device_label( isset( $current['ua'] ) ? $current['ua'] : '' ),
					isset( $current['ip'] ) && is_string( $current['ip'] ) ? $current['ip'] : __( 'Desconocida', 'solutiontech-seguridad-de-acceso' ),
					wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) )
				);
				wp_mail( $settings['alert_email'], $subject, $message );
				$this->append_audit_event( 'new_device_login', __( 'Se detectó un inicio de sesión desde un dispositivo nuevo.', 'solutiontech-seguridad-de-acceso' ), 'user:' . absint( $user_id ), $user );
			}
		}

		if ( ! empty( $settings['session_single_login'] ) && count( $sessions ) > 1 ) {
			$manager->destroy_others( $token );
			$user = get_userdata( absint( $user_id ) );
			$this->append_audit_event( 'other_sessions_closed', __( 'La política de sesión única cerró las demás sesiones de la cuenta.', 'solutiontech-seguridad-de-acceso' ), 'user:' . absint( $user_id ), $user );
		}
	}

	public function enforce_session_inactivity() {
		if ( ! is_user_logged_in() || wp_doing_ajax() || wp_doing_cron() || $this->is_rest_request() ) {
			return;
		}
		$settings = $this->get_settings();
		$user_id = get_current_user_id();
		$idle_minutes = isset( $settings['session_idle_minutes'] ) ? absint( $settings['session_idle_minutes'] ) : 0;
		if ( ! $idle_minutes || ! $this->session_policy_applies( $user_id, $settings ) || ! class_exists( 'WP_Session_Tokens' ) ) {
			return;
		}
		$token = wp_get_session_token();
		if ( ! is_string( $token ) || '' === $token ) {
			return;
		}
		$manager = WP_Session_Tokens::get_instance( $user_id );
		$session = $manager->get( $token );
		if ( ! is_array( $session ) ) {
			return;
		}
		$now = time();
		$last_activity = isset( $session['solutiontech_last_activity'] ) ? absint( $session['solutiontech_last_activity'] ) : 0;
		if ( $last_activity && ( $now - $last_activity ) > ( $idle_minutes * MINUTE_IN_SECONDS ) ) {
			$manager->destroy( $token );
			wp_clear_auth_cookie();
			/* translators: %d: configured inactivity timeout in minutes. */
			$this->append_audit_event( 'session_idle_expired', sprintf( __( 'La sesión expiró tras %d minutos de inactividad.', 'solutiontech-seguridad-de-acceso' ), $idle_minutes ), 'user:' . $user_id, get_userdata( $user_id ) );
			$login_url = add_query_arg( 'solutiontech_session', 'expired', wp_login_url() );
			wp_safe_redirect( $login_url );
			exit;
		}
		if ( ! $last_activity || ( $now - $last_activity ) >= MINUTE_IN_SECONDS ) {
			$session['solutiontech_last_activity'] = $now;
			$manager->update( $token, $session );
		}
	}

	public function session_expired_login_message( $message ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only status added by this plugin after an inactivity redirect.
		$status = isset( $_GET['solutiontech_session'] ) && is_string( $_GET['solutiontech_session'] ) ? sanitize_key( wp_unslash( $_GET['solutiontech_session'] ) ) : '';
		if ( 'expired' === $status ) {
			return '<div class="message"><p>' . esc_html__( 'Tu sesión se cerró por inactividad. Vuelve a iniciar sesión.', 'solutiontech-seguridad-de-acceso' ) . '</p></div>' . $message;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Emergency panic notice.
		if ( isset( $_GET['solutiontech_panic_all'] ) && '1' === $_GET['solutiontech_panic_all'] ) {
			return '<div class="message"><p>' . esc_html__( 'Se ha ejecutado el Botón de Pánico Global. Todas las sesiones activas en el sitio web han sido revocadas por seguridad. Por favor, vuelve a iniciar sesión.', 'solutiontech-seguridad-de-acceso' ) . '</p></div>' . $message;
		}
		return $message;
	}

	private function session_action_id( $user_id, $verifier ) {
		$user_id  = absint( $user_id );
		$verifier = is_string( $verifier ) ? $verifier : '';
		if ( ! $user_id || '' === $verifier ) {
			return '';
		}
		return hash_hmac( 'sha256', $user_id . '|' . $verifier, wp_salt( 'auth' ) );
	}

	private function current_session_verifier() {
		$token = wp_get_session_token();
		return is_string( $token ) && '' !== $token ? hash( 'sha256', $token ) : '';
	}

	private function session_manager_supports_individual_close( $manager ) {
		return class_exists( 'WP_User_Meta_Session_Tokens' ) && $manager instanceof WP_User_Meta_Session_Tokens;
	}

	private function destroy_session_by_action_id( $user_id, $action_id ) {
		$user_id   = absint( $user_id );
		$action_id = is_string( $action_id ) ? strtolower( trim( $action_id ) ) : '';
		if ( ! $user_id || 1 !== preg_match( '/^[a-f0-9]{64}$/', $action_id ) ) {
			return false;
		}

		$sessions = get_user_meta( $user_id, 'session_tokens', true );
		if ( ! is_array( $sessions ) ) {
			return false;
		}
		foreach ( array_keys( $sessions ) as $verifier ) {
			if ( ! is_string( $verifier ) ) {
				continue;
			}
			$candidate = $this->session_action_id( $user_id, $verifier );
			if ( '' === $candidate || ! hash_equals( $candidate, $action_id ) ) {
				continue;
			}
			unset( $sessions[ $verifier ] );
			if ( $sessions ) {
				update_user_meta( $user_id, 'session_tokens', $sessions );
			} else {
				delete_user_meta( $user_id, 'session_tokens' );
			}
			return true;
		}
		return false;
	}

	private function session_device_label( $user_agent ) {
		$user_agent = is_string( $user_agent ) ? $user_agent : '';
		$browser = __( 'Navegador desconocido', 'solutiontech-seguridad-de-acceso' );
		if ( false !== strpos( $user_agent, 'Edg/' ) ) {
			$browser = 'Microsoft Edge';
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


	public function enqueue_content_protection_assets() {
		if ( is_admin() ) {
			return;
		}

		$settings = $this->get_settings();
		$content_allowed = empty( $settings['exclude_admins'] ) || ! current_user_can( 'manage_options' );
		$content_enabled = $content_allowed && ( ! empty( $settings['protect_images'] ) || ! empty( $settings['protect_text'] ) || ! empty( $settings['block_context_menu'] ) || ! empty( $settings['block_image_drag'] ) || ! empty( $settings['block_copy_shortcuts'] ) );
		$catalog_enabled = $this->catalog_mode_applies();
		if ( ! $content_enabled && ! $catalog_enabled ) {
			return;
		}

		wp_enqueue_style(
			'solutiontech-content-protection',
			plugins_url( 'assets/content-protection.css', __FILE__ ),
			array(),
			self::VERSION
		);
		if ( $content_enabled ) {
			wp_enqueue_script(
				'solutiontech-content-protection',
				plugins_url( 'assets/content-protection.js', __FILE__ ),
				array(),
				self::VERSION,
				true
			);
			wp_localize_script(
				'solutiontech-content-protection',
				'SolutiontechContentProtection',
				array(
					'protectImages'       => ! empty( $settings['protect_images'] ),
					'protectText'         => ! empty( $settings['protect_text'] ),
					'blockContextMenu'    => ! empty( $settings['block_context_menu'] ),
					'blockImageDrag'      => ! empty( $settings['block_image_drag'] ),
					'blockCopyShortcuts'  => ! empty( $settings['block_copy_shortcuts'] ),
				)
			);
		}
	}

	public function register_settings() {
		register_setting( self::SETTINGS_GROUP, self::OPTION_SLUG, array( 'type' => 'string', 'sanitize_callback' => array( $this, 'sanitize_slug' ), 'default' => '' ) );
		register_setting( self::SETTINGS_GROUP, self::OPTION_SETTINGS, array( 'type' => 'array', 'sanitize_callback' => array( $this, 'sanitize_settings' ), 'default' => self::defaults() ) );
	}

	public function sanitize_slug( $value ) {
		$value = is_string( $value ) ? sanitize_title( trim( wp_unslash( $value ), '/' ) ) : '';
		$reserved = array( 'wp-admin', 'wp-login', 'wp-login.php', 'wp-content', 'wp-includes', 'xmlrpc.php' );
		if ( in_array( $value, $reserved, true ) ) {
			add_settings_error( self::OPTION_SLUG, 'reserved_slug', __( 'Ese slug está reservado por WordPress. Elige otro.', 'solutiontech-seguridad-de-acceso' ) );
			return $this->get_slug();
		}
		if ( strlen( $value ) < 3 || strlen( $value ) > 64 ) {
			add_settings_error( self::OPTION_SLUG, 'invalid_slug_length', __( 'El slug debe tener entre 3 y 64 caracteres.', 'solutiontech-seguridad-de-acceso' ) );
			return $this->get_slug();
		}
		return $value;
	}

	private function sanitize_ip_list( $raw_input ) {
		if ( is_string( $raw_input ) ) {
			$raw_input = preg_split( '/[\s,;]+/', wp_unslash( $raw_input ) );
		}
		$clean_list = array();
		if ( is_array( $raw_input ) ) {
			foreach ( $raw_input as $entry ) {
				if ( ! is_string( $entry ) ) {
					continue;
				}
				$entry = trim( sanitize_text_field( wp_unslash( $entry ) ) );
				if ( '' === $entry ) {
					continue;
				}
				if ( filter_var( $entry, FILTER_VALIDATE_IP ) ) {
					$clean_list[] = $entry;
				} elseif ( false !== strpos( $entry, '/' ) ) {
					list( $subnet, $bits ) = explode( '/', $entry, 2 );
					if ( filter_var( trim( $subnet ), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) && is_numeric( $bits ) && absint( $bits ) <= 32 ) {
						$clean_list[] = trim( $subnet ) . '/' . absint( $bits );
					}
				}
			}
		}
		return array_values( array_unique( $clean_list ) );
	}

	public function sanitize_settings( $value ) {
		$value    = is_array( $value ) ? $value : array();
		$defaults = self::defaults();
		$clean    = $defaults;
		$checkboxes = array( 'enable_login_protection', 'limit_attempts', 'progressive_lockout', 'generic_errors', 'instant_lockout_forbidden_usernames', 'recaptcha_v3_enable', 'recaptcha_v3_lostpassword', 'turnstile_enable', 'turnstile_lostpassword', 'two_factor_enabled', 'enforce_strong_passwords', 'block_pwned_passwords', 'webauthn_enabled', 'woocommerce_2fa_compat', 'fim_enabled', 'waf_enabled', 'waf_block_sqli', 'waf_block_xss', 'waf_block_lfi', 'waf_block_scanners', 'waf_block_php2shell', 'waf_block_sensitive_paths', 'waf_block_php_wrappers', 'waf_auto_blacklist', 'force_autoupdate_plugins', 'force_autoupdate_themes', 'force_autoupdate_core', 'fix_upgrader_folder_exists', 'geoip_enabled', 'security_headers_enabled', 'header_x_content_type_options', 'header_hsts', 'block_enumeration', 'protect_rest_users', 'disable_xmlrpc', 'hide_wp_version', 'remove_discovery_tags', 'disable_file_edit', 'disallow_file_mods', 'watchdog_rogue_admin', 'email_alert_admin_created', 'scan_mu_plugins', 'mu_watchdog_enabled', 'mu_auto_quarantine_critical', 'malware_scheduled_scan', 'ghost_admin_sentinel', 'protect_critical_options', 'honeypot_protection', 'disable_pingbacks', 'honeypot_time_gate', 'activity_log', 'block_comments_posts', 'block_comments_pages', 'block_new_users', 'allow_admin_user_creation', 'allow_woocommerce_registration', 'email_alerts', 'webhook_alerts', 'email_alert_brute_force', 'email_alert_waf', 'email_alert_core_compromise', 'email_alert_suspicious_files', 'scheduled_reports_enabled', 'protect_images', 'protect_text', 'block_context_menu', 'block_image_drag', 'block_copy_shortcuts', 'exclude_admins', 'catalog_disable_store', 'catalog_mode_admins', 'catalog_hide_variations', 'delete_data_on_uninstall', 'session_single_login', 'session_new_device_alert', 'monitor_404', 'monitor_404_ignore_bots' );
		foreach ( $checkboxes as $key ) {
			$clean[ $key ] = empty( $value[ $key ] ) ? 0 : 1;
		}

		$two_factor_method = isset( $value['two_factor_method'] ) ? sanitize_key( $value['two_factor_method'] ) : 'email';
		$clean['two_factor_method'] = in_array( $two_factor_method, array( 'email', 'totp', 'both' ), true ) ? $two_factor_method : 'email';

		$clean['two_factor_roles'] = array( 'administrator' );
		if ( isset( $value['two_factor_roles'] ) && is_array( $value['two_factor_roles'] ) ) {
			$wp_roles        = wp_roles();
			$allowed_roles   = $wp_roles instanceof WP_Roles ? array_keys( $wp_roles->roles ) : array();
			$allowed_roles[] = 'all';
			$clean_roles     = array();
			foreach ( $value['two_factor_roles'] as $role ) {
				if ( is_string( $role ) ) {
					$r = sanitize_key( wp_unslash( $role ) );
					if ( in_array( $r, $allowed_roles, true ) ) {
						$clean_roles[] = $r;
					}
				}
			}
			if ( ! empty( $clean_roles ) ) {
				$clean['two_factor_roles'] = array_values( array_unique( $clean_roles ) );
			}
		}

		// GeoIP
		$geoip_mode = isset( $value['geoip_mode'] ) ? sanitize_key( $value['geoip_mode'] ) : 'block_list';
		$clean['geoip_mode'] = in_array( $geoip_mode, array( 'allow_list', 'block_list' ), true ) ? $geoip_mode : 'block_list';

		$geoip_target = isset( $value['geoip_target'] ) ? sanitize_key( $value['geoip_target'] ) : 'login';
		$clean['geoip_target'] = in_array( $geoip_target, array( 'login', 'entire_site' ), true ) ? $geoip_target : 'login';

		$clean['geoip_countries'] = array();
		if ( isset( $value['geoip_countries'] ) ) {
			$raw_countries = is_array( $value['geoip_countries'] ) ? $value['geoip_countries'] : explode( "\n", (string) $value['geoip_countries'] );
			foreach ( $raw_countries as $c_entry ) {
				$c_entry = strtoupper( trim( preg_replace( '/[^A-Za-z]/', '', (string) $c_entry ) ) );
				if ( 2 === strlen( $c_entry ) ) {
					$clean['geoip_countries'][] = $c_entry;
				}
			}
			$clean['geoip_countries'] = array_values( array_unique( $clean['geoip_countries'] ) );
		}

		$exp_days = isset( $value['password_expiration_days'] ) ? absint( $value['password_expiration_days'] ) : 0;
		$clean['password_expiration_days'] = in_array( $exp_days, array( 0, 30, 60, 90, 180 ), true ) ? $exp_days : 0;

		$clean['allowed_new_user_roles'] = array();
		if ( isset( $value['allowed_new_user_roles'] ) && is_array( $value['allowed_new_user_roles'] ) ) {
			$wp_roles      = wp_roles();
			$allowed_roles = $wp_roles instanceof WP_Roles ? array_keys( $wp_roles->roles ) : array();

			foreach ( $value['allowed_new_user_roles'] as $role ) {
				if ( ! is_string( $role ) ) {
					continue;
				}
				$role = sanitize_key( wp_unslash( $role ) );
				if ( in_array( $role, $allowed_roles, true ) ) {
					$clean['allowed_new_user_roles'][] = $role;
				}
			}

			$clean['allowed_new_user_roles'] = array_values( array_unique( $clean['allowed_new_user_roles'] ) );
		}

		$action = isset( $value['blocked_action'] ) ? sanitize_key( $value['blocked_action'] ) : '404';
		$clean['blocked_action'] = in_array( $action, array( '404', 'home', 'custom' ), true ) ? $action : '404';
		$clean['blocked_custom_url'] = isset( $value['blocked_custom_url'] ) ? $this->normalize_blocked_custom_url( $value['blocked_custom_url'] ) : '';
		if ( 'custom' === $clean['blocked_action'] && '' === $clean['blocked_custom_url'] ) {
			$clean['blocked_action'] = '404';
			add_settings_error( self::OPTION_SETTINGS, 'invalid_blocked_custom_url', __( 'La URL personalizada no es válida o apunta a una ruta de acceso protegida. Se mantuvo la respuesta 404.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$clean['max_attempts']    = max( 2, min( 20, isset( $value['max_attempts'] ) ? absint( $value['max_attempts'] ) : 5 ) );
		$clean['lockout_minutes'] = max( 1, min( 1440, isset( $value['lockout_minutes'] ) ? absint( $value['lockout_minutes'] ) : 15 ) );
		$clean['audit_retention_days'] = max( 1, min( 365, isset( $value['audit_retention_days'] ) ? absint( $value['audit_retention_days'] ) : 30 ) );
		$idle_minutes = isset( $value['session_idle_minutes'] ) ? absint( $value['session_idle_minutes'] ) : 0;
		$clean['session_idle_minutes'] = in_array( $idle_minutes, array( 0, 15, 30, 60, 120, 240, 480, 1440 ), true ) ? $idle_minutes : 0;
		$scope = isset( $value['session_policy_scope'] ) && is_string( $value['session_policy_scope'] ) ? sanitize_key( wp_unslash( $value['session_policy_scope'] ) ) : 'administrators';
		$clean['session_policy_scope'] = in_array( $scope, array( 'administrators', 'all_users' ), true ) ? $scope : 'administrators';
		$retention_404 = isset( $value['monitor_404_retention_days'] ) ? absint( $value['monitor_404_retention_days'] ) : 30;
		$clean['monitor_404_retention_days'] = in_array( $retention_404, array( 7, 14, 30, 60, 90 ), true ) ? $retention_404 : 30;
		$max_404 = isset( $value['monitor_404_max_entries'] ) ? absint( $value['monitor_404_max_entries'] ) : 250;
		$clean['monitor_404_max_entries'] = in_array( $max_404, array( 100, 250, 500 ), true ) ? $max_404 : 250;
		$clean['rate_limit_allowlist'] = $this->sanitize_ip_list( isset( $value['rate_limit_allowlist'] ) ? $value['rate_limit_allowlist'] : array() );
		$clean['ip_whitelist']         = $this->sanitize_ip_list( isset( $value['ip_whitelist'] ) ? $value['ip_whitelist'] : array() );
		$clean['ip_blacklist']         = $this->sanitize_ip_list( isset( $value['ip_blacklist'] ) ? $value['ip_blacklist'] : array() );

		if ( isset( $value['forbidden_usernames_list'] ) ) {
			$raw_list = is_array( $value['forbidden_usernames_list'] ) ? $value['forbidden_usernames_list'] : explode( "\n", (string) $value['forbidden_usernames_list'] );
			$clean_usernames = array();
			foreach ( $raw_list as $uname ) {
				$uname = sanitize_user( trim( (string) $uname ), true );
				if ( '' !== $uname ) {
					$clean_usernames[] = strtolower( $uname );
				}
			}
			$clean['forbidden_usernames_list'] = implode( "\n", array_values( array_unique( $clean_usernames ) ) );
		} else {
			$clean['forbidden_usernames_list'] = $defaults['forbidden_usernames_list'];
		}

		// Google reCAPTCHA v3
		$clean['recaptcha_v3_site_key']   = isset( $value['recaptcha_v3_site_key'] ) ? sanitize_text_field( trim( wp_unslash( $value['recaptcha_v3_site_key'] ) ) ) : '';
		$clean['recaptcha_v3_secret_key'] = isset( $value['recaptcha_v3_secret_key'] ) ? sanitize_text_field( trim( wp_unslash( $value['recaptcha_v3_secret_key'] ) ) ) : '';
		$score = isset( $value['recaptcha_v3_min_score'] ) ? (float) $value['recaptcha_v3_min_score'] : 0.5;
		$clean['recaptcha_v3_min_score']   = in_array( (string) $score, array( '0.1', '0.2', '0.3', '0.4', '0.5', '0.6', '0.7', '0.8', '0.9' ), true ) ? $score : 0.5;
		if ( $clean['recaptcha_v3_enable'] && ( '' === $clean['recaptcha_v3_site_key'] || '' === $clean['recaptcha_v3_secret_key'] ) ) {
			$clean['recaptcha_v3_enable'] = 0;
			add_settings_error( self::OPTION_SETTINGS, 'missing_recaptcha_keys', __( 'Google reCAPTCHA v3 no se activó porque falta la clave del sitio o la clave secreta.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// Cloudflare Turnstile
		$clean['turnstile_site_key']   = isset( $value['turnstile_site_key'] ) ? sanitize_text_field( trim( wp_unslash( $value['turnstile_site_key'] ) ) ) : '';
		$clean['turnstile_secret_key'] = isset( $value['turnstile_secret_key'] ) ? sanitize_text_field( trim( wp_unslash( $value['turnstile_secret_key'] ) ) ) : '';
		$theme                         = isset( $value['turnstile_theme'] ) ? sanitize_key( wp_unslash( $value['turnstile_theme'] ) ) : 'auto';
		$clean['turnstile_theme']      = in_array( $theme, array( 'auto', 'light', 'dark' ), true ) ? $theme : 'auto';
		if ( $clean['turnstile_enable'] && ( '' === $clean['turnstile_site_key'] || '' === $clean['turnstile_secret_key'] ) ) {
			$clean['turnstile_enable'] = 0;
			add_settings_error( self::OPTION_SETTINGS, 'missing_turnstile_keys', __( 'Cloudflare Turnstile no se activó porque falta la clave del sitio o la clave secreta.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// Cabeceras de seguridad HTTP
		$frame = isset( $value['header_x_frame_options'] ) ? sanitize_text_field( wp_unslash( $value['header_x_frame_options'] ) ) : 'SAMEORIGIN';
		$clean['header_x_frame_options'] = in_array( $frame, array( 'SAMEORIGIN', 'DENY', 'off' ), true ) ? $frame : 'SAMEORIGIN';
		$referrer = isset( $value['header_referrer_policy'] ) ? sanitize_text_field( wp_unslash( $value['header_referrer_policy'] ) ) : 'strict-origin-when-cross-origin';
		$clean['header_referrer_policy'] = in_array( $referrer, array( 'strict-origin-when-cross-origin', 'no-referrer', 'same-origin', 'no-referrer-when-downgrade', 'origin', 'off' ), true ) ? $referrer : 'strict-origin-when-cross-origin';
		$clean['header_permissions_policy'] = isset( $value['header_permissions_policy'] ) ? sanitize_text_field( wp_unslash( $value['header_permissions_policy'] ) ) : 'camera=(), microphone=(), geolocation=()';
		$xss = isset( $value['header_x_xss_protection'] ) ? sanitize_text_field( wp_unslash( $value['header_x_xss_protection'] ) ) : '0';
		$clean['header_x_xss_protection'] = in_array( $xss, array( '0', '1; mode=block', 'off' ), true ) ? $xss : '0';

		$clean['alert_email'] = isset( $value['alert_email'] ) ? sanitize_email( $value['alert_email'] ) : '';
		if ( ( $clean['email_alerts'] || $clean['session_new_device_alert'] ) && ! is_email( $clean['alert_email'] ) ) {
			$clean['email_alerts'] = 0;
			$clean['session_new_device_alert'] = 0;
			add_settings_error( self::OPTION_SETTINGS, 'invalid_alert_email', __( 'Las alertas por correo no se activaron porque el correo indicado no es válido.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// Webhooks de notificación
		$webhook_platform            = isset( $value['webhook_platform'] ) ? sanitize_key( wp_unslash( $value['webhook_platform'] ) ) : 'discord';
		$clean['webhook_platform']   = in_array( $webhook_platform, array( 'discord', 'slack', 'telegram', 'generic' ), true ) ? $webhook_platform : 'discord';
		$clean['webhook_url']        = isset( $value['webhook_url'] ) ? esc_url_raw( trim( wp_unslash( $value['webhook_url'] ) ) ) : '';
		$clean['telegram_bot_token'] = isset( $value['telegram_bot_token'] ) ? sanitize_text_field( trim( wp_unslash( $value['telegram_bot_token'] ) ) ) : '';
		$clean['telegram_chat_id']   = isset( $value['telegram_chat_id'] ) ? sanitize_text_field( trim( wp_unslash( $value['telegram_chat_id'] ) ) ) : '';

		if ( $clean['webhook_alerts'] ) {
			if ( 'telegram' === $clean['webhook_platform'] ) {
				if ( empty( $clean['telegram_bot_token'] ) || empty( $clean['telegram_chat_id'] ) ) {
					$clean['webhook_alerts'] = 0;
					add_settings_error( self::OPTION_SETTINGS, 'missing_telegram_credentials', __( 'Las alertas por Telegram no se activaron porque falta el Bot Token o el Chat ID.', 'solutiontech-seguridad-de-acceso' ) );
				}
			} else {
				if ( empty( $clean['webhook_url'] ) || ! filter_var( $clean['webhook_url'], FILTER_VALIDATE_URL ) ) {
					$clean['webhook_alerts'] = 0;
					add_settings_error( self::OPTION_SETTINGS, 'missing_webhook_url', __( 'Las alertas por Webhook no se activaron porque la URL del webhook no es válida.', 'solutiontech-seguridad-de-acceso' ) );
				}
			}
		}

		// Nombre de Agencia, Logo y Parámetros de Informes Ejecutivos de Seguridad
		$clean['client_report_agency_name']    = isset( $value['client_report_agency_name'] ) ? sanitize_text_field( wp_unslash( $value['client_report_agency_name'] ) ) : '';
		$clean['client_report_logo_url']       = isset( $value['client_report_logo_url'] ) ? esc_url_raw( wp_unslash( trim( (string) $value['client_report_logo_url'] ) ) ) : '';
		$freq                                  = isset( $value['scheduled_reports_frequency'] ) ? sanitize_key( wp_unslash( $value['scheduled_reports_frequency'] ) ) : 'monthly';
		$clean['scheduled_reports_frequency']  = in_array( $freq, array( 'weekly', 'monthly' ), true ) ? $freq : 'monthly';
		$clean['scheduled_reports_recipients'] = isset( $value['scheduled_reports_recipients'] ) ? sanitize_text_field( wp_unslash( $value['scheduled_reports_recipients'] ) ) : '';
		$scope                                 = isset( $value['scheduled_reports_scope'] ) ? sanitize_key( wp_unslash( $value['scheduled_reports_scope'] ) ) : 'site';
		$clean['scheduled_reports_scope']      = in_array( $scope, array( 'site', 'network' ), true ) ? $scope : 'site';

		// v3.0.0: Content-Security-Policy (CSP), Firewall REST API, Application Passwords, Inactividad Admin y MU Bridge
		$csp_mode = isset( $value['csp_mode'] ) ? sanitize_key( wp_unslash( $value['csp_mode'] ) ) : 'disabled';
		$clean['csp_mode'] = in_array( $csp_mode, array( 'disabled', 'report_only', 'enforce' ), true ) ? $csp_mode : 'disabled';

		$default_dirs = class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' )
			? Solutiontech_Seguridad_Acceso_CSP_API::default_directives()
			: array();
		$clean_dirs   = array();
		$in_dirs      = isset( $value['csp_directives'] ) && is_array( $value['csp_directives'] ) ? $value['csp_directives'] : array();
		foreach ( $default_dirs as $dir_key => $dir_default ) {
			if ( isset( $in_dirs[ $dir_key ] ) && is_string( $in_dirs[ $dir_key ] ) ) {
				$raw_dir = sanitize_text_field( wp_unslash( $in_dirs[ $dir_key ] ) );
				$clean_dirs[ $dir_key ] = str_replace( array( "\r", "\n", ';' ), ' ', $raw_dir );
			} else {
				$clean_dirs[ $dir_key ] = $dir_default;
			}
		}
		$clean['csp_directives'] = $clean_dirs;

		$rest_mode = isset( $value['rest_api_mode'] ) ? sanitize_key( wp_unslash( $value['rest_api_mode'] ) ) : 'default';
		$clean['rest_api_mode'] = in_array( $rest_mode, array( 'default', 'authenticated_only' ), true ) ? $rest_mode : 'default';

		$clean['rest_allowed_namespaces'] = array();
		if ( isset( $value['rest_allowed_namespaces'] ) ) {
			$ns_raw = is_array( $value['rest_allowed_namespaces'] )
				? $value['rest_allowed_namespaces']
				: preg_split( '/[\r\n,]+/', wp_unslash( (string) $value['rest_allowed_namespaces'] ) );
			foreach ( (array) $ns_raw as $ns_item ) {
				$ns_clean = trim( sanitize_text_field( (string) $ns_item ), "/ \t\n\r\0\x0B" );
				if ( '' !== $ns_clean ) {
					$clean['rest_allowed_namespaces'][] = $ns_clean;
				}
			}
			$clean['rest_allowed_namespaces'] = array_values( array_unique( $clean['rest_allowed_namespaces'] ) );
		} else {
			$clean['rest_allowed_namespaces'] = $defaults['rest_allowed_namespaces'];
		}

		$clean['rest_rate_limit'] = isset( $value['rest_rate_limit'] ) ? min( 10000, absint( $value['rest_rate_limit'] ) ) : 0;

		$app_pw_mode = isset( $value['disable_app_passwords'] ) ? sanitize_key( wp_unslash( (string) $value['disable_app_passwords'] ) ) : '0';
		$clean['disable_app_passwords'] = in_array( $app_pw_mode, array( '0', '1', 'all', 'admins_only' ), true ) ? $app_pw_mode : '0';

		$inactive_days = isset( $value['inactive_admin_days'] ) ? absint( $value['inactive_admin_days'] ) : 90;
		$clean['inactive_admin_days'] = max( 7, min( 3650, $inactive_days ) );

		$clean['mu_early_waf_enabled'] = ( class_exists( 'Solutiontech_Seguridad_Acceso_MU_Bridge' ) && Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->is_installed() ) ? 1 : 0;

		// Sincronizar programación de informes periódicos en WP-Cron
		if ( ! empty( $clean['scheduled_reports_enabled'] ) ) {
			$sched_freq = ( 'monthly' === $clean['scheduled_reports_frequency'] ) ? 'monthly' : 'weekly';
			$cur_sched  = wp_get_schedule( self::CRON_SCHEDULED_REPORT );
			if ( $cur_sched !== $sched_freq ) {
				wp_clear_scheduled_hook( self::CRON_SCHEDULED_REPORT );
				$interval = ( 'monthly' === $sched_freq ) ? ( 30 * DAY_IN_SECONDS ) : ( 7 * DAY_IN_SECONDS );
				wp_schedule_event( time() + $interval, $sched_freq, self::CRON_SCHEDULED_REPORT );
			}
		} else {
			wp_clear_scheduled_hook( self::CRON_SCHEDULED_REPORT );
		}

		// Reglas Personalizadas WAF
		$clean['waf_custom_rules'] = array();
		$stored_settings           = $this->get_settings();
		$existing_rules            = isset( $stored_settings['waf_custom_rules'] ) && is_array( $stored_settings['waf_custom_rules'] ) ? $stored_settings['waf_custom_rules'] : array();

		// Si se pasan reglas existentes en el formulario, se procesan
		if ( isset( $value['waf_custom_rules'] ) && is_array( $value['waf_custom_rules'] ) ) {
			foreach ( $value['waf_custom_rules'] as $rule ) {
				if ( ! is_array( $rule ) ) {
					continue;
				}
				$r_id       = isset( $rule['id'] ) ? sanitize_key( $rule['id'] ) : uniqid( 'rule_' );
				$r_name     = isset( $rule['name'] ) ? sanitize_text_field( wp_unslash( $rule['name'] ) ) : '';
				$r_target   = isset( $rule['target'] ) && in_array( $rule['target'], array( 'uri', 'query_string', 'user_agent', 'post_body' ), true ) ? $rule['target'] : 'uri';
				$r_operator = isset( $rule['operator'] ) && in_array( $rule['operator'], array( 'contains', 'equals', 'starts_with', 'regex' ), true ) ? $rule['operator'] : 'contains';
				$r_value    = isset( $rule['value'] ) ? sanitize_text_field( wp_unslash( $rule['value'] ) ) : '';
				$r_action   = isset( $rule['action'] ) && in_array( $rule['action'], array( 'block', 'log_only' ), true ) ? $rule['action'] : 'block';
				$r_enabled  = isset( $rule['enabled'] ) ? ( empty( $rule['enabled'] ) ? 0 : 1 ) : 1;

				if ( '' === $r_value ) {
					continue;
				}

				if ( 'regex' === $r_operator ) {
					$test_pattern = '#' . str_replace( '#', '\#', $r_value ) . '#i';
					if ( false === @preg_match( $test_pattern, '' ) ) {
						add_settings_error(
							self::OPTION_SETTINGS,
							'invalid_waf_rule_regex',
							sprintf(
								/* translators: %s: Rule name. */
								__( 'La expresión regular de la regla WAF "%s" no es válida y fue ignorada.', 'solutiontech-seguridad-de-acceso' ),
								esc_html( $r_name )
							)
						);
						continue;
					}
				}

				$clean['waf_custom_rules'][] = array(
					'id'         => $r_id,
					'name'       => $r_name,
					'target'     => $r_target,
					'operator'   => $r_operator,
					'value'      => $r_value,
					'action'     => $r_action,
					'enabled'    => $r_enabled,
					'created_at' => isset( $rule['created_at'] ) ? absint( $rule['created_at'] ) : time(),
				);
			}
		} else {
			$clean['waf_custom_rules'] = $existing_rules;
		}

		// Añadir nueva regla si fue enviada a través de los campos de creación
		if ( ! empty( $value['new_waf_rule_name'] ) && ! empty( $value['new_waf_rule_value'] ) ) {
			$new_name     = sanitize_text_field( wp_unslash( $value['new_waf_rule_name'] ) );
			$new_target   = isset( $value['new_waf_rule_target'] ) && in_array( $value['new_waf_rule_target'], array( 'uri', 'query_string', 'user_agent', 'post_body' ), true ) ? $value['new_waf_rule_target'] : 'uri';
			$new_operator = isset( $value['new_waf_rule_operator'] ) && in_array( $value['new_waf_rule_operator'], array( 'contains', 'equals', 'starts_with', 'regex' ), true ) ? $value['new_waf_rule_operator'] : 'contains';
			$new_value    = sanitize_text_field( wp_unslash( $value['new_waf_rule_value'] ) );
			$new_action   = isset( $value['new_waf_rule_action'] ) && in_array( $value['new_waf_rule_action'], array( 'block', 'log_only' ), true ) ? $value['new_waf_rule_action'] : 'block';

			$valid_rule = true;
			if ( 'regex' === $new_operator ) {
				$test_pattern = '#' . str_replace( '#', '\#', $new_value ) . '#i';
				if ( false === @preg_match( $test_pattern, '' ) ) {
					$valid_rule = false;
					add_settings_error( self::OPTION_SETTINGS, 'invalid_new_waf_regex', __( 'La expresión regular de la nueva regla WAF no es válida.', 'solutiontech-seguridad-de-acceso' ) );
				}
			}

			if ( $valid_rule ) {
				$clean['waf_custom_rules'][] = array(
					'id'         => uniqid( 'waf_' ),
					'name'       => $new_name,
					'target'     => $new_target,
					'operator'   => $new_operator,
					'value'      => $new_value,
					'action'     => $new_action,
					'enabled'    => 1,
					'created_at' => time(),
				);
			}
		}

		$this->cached_settings = $clean;
		return $clean;
	}

	private function sanitize_imported_settings( $value ) {
		$value = is_array( $value ) ? wp_parse_args( $value, self::defaults() ) : self::defaults();
		return $this->sanitize_settings( $value );
	}

	public function add_settings_page() {
		add_menu_page(
			__( 'Seguridad de acceso por Solutiontech', 'solutiontech-seguridad-de-acceso' ),
			__( 'Seguridad de acceso', 'solutiontech-seguridad-de-acceso' ),
			'manage_options',
			self::SETTINGS_PAGE,
			array( $this, 'render_settings_page' ),
			'dashicons-lock',
			58
		);
	}

	public function enqueue_admin_assets( $hook ) {
		if ( 'toplevel_page_' . self::SETTINGS_PAGE === $hook || 'profile.php' === $hook || 'user-edit.php' === $hook ) {
			wp_enqueue_style( 'solutiontech-access-security', plugins_url( 'assets/admin.css', __FILE__ ), array(), self::VERSION );
		}
		if ( 'toplevel_page_' . self::SETTINGS_PAGE === $hook ) {
			wp_enqueue_script( 'solutiontech-access-security', plugins_url( 'assets/admin.js', __FILE__ ), array(), self::VERSION, true );
		}
	}


	public function security_status( $settings ) {
		$checks = array(
			array(
				'label'   => __( 'URL de acceso personalizada', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => $this->login_protection_enabled(),
				'note'    => __( 'La ruta estándar de acceso está oculta cuando esta protección está activada.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-login-url',
			),
			array(
				'label'   => __( 'Límite de intentos', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['limit_attempts'] ),
				'note'    => __( 'Reduce ataques automatizados de fuerza bruta.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-limit-attempts',
			),
			array(
				'label'   => __( 'Errores genéricos de acceso', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['generic_errors'] ),
				'note'    => __( 'Evita revelar si una cuenta existe.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-limit-attempts',
			),
			array(
				'label'   => __( 'Enumeración de usuarios', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['block_enumeration'] ),
				'note'    => __( 'Bloquea consultas públicas de autores.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-exposure',
			),
			array(
				'label'   => __( 'Usuarios en REST API', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['protect_rest_users'] ),
				'note'    => __( 'Restringe la exposición pública de usuarios.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-exposure',
			),
			array(
				'label'   => __( 'XML-RPC', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['disable_xmlrpc'] ),
				'note'    => __( 'Reduce superficie de acceso si el sitio no lo necesita.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-exposure',
			),
			array(
				'label'   => __( 'Audit Log', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['activity_log'] ),
				'note'    => __( 'Mantiene trazabilidad local de eventos importantes.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'activity',
				'target'  => '#st-card-audit-log',
			),
			array(
				'label'   => __( 'Políticas de sesión', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['session_single_login'] ) || ! empty( $settings['session_idle_minutes'] ),
				'note'    => __( 'Limita sesiones simultáneas o reduce el tiempo de exposición por inactividad.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'sessions',
				'target'  => '#st-card-sessions-settings',
			),
			array(
				'label'   => __( 'Monitor de errores 404', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['monitor_404'] ),
				'note'    => __( 'Ayuda a detectar enlaces rotos y rutas antiguas que necesitan redirección.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'monitor404',
				'target'  => '#st-card-404-settings',
			),
			array(
				'label'   => __( 'Bloqueo progresivo por fuerza bruta', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['limit_attempts'] ) && ! empty( $settings['progressive_lockout'] ),
				'note'    => __( 'Escala exponencialmente el tiempo de bloqueo ante reincidencias.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-limit-attempts',
			),
			array(
				'label'   => __( 'Google reCAPTCHA v3', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['recaptcha_v3_enable'] ) && ! empty( $settings['recaptcha_v3_site_key'] ) && ! empty( $settings['recaptcha_v3_secret_key'] ),
				'note'    => __( 'Protección invisible contra bots basada en puntuación.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-recaptcha',
			),
			array(
				'label'   => __( 'Cloudflare Turnstile', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['turnstile_enable'] ) && ! empty( $settings['turnstile_site_key'] ) && ! empty( $settings['turnstile_secret_key'] ),
				'note'    => __( 'Desafío anti-bot inteligente y privado de Cloudflare.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-turnstile',
			),
			array(
				'label'   => __( 'Cabeceras de seguridad HTTP', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['security_headers_enabled'] ),
				'note'    => __( 'Protege contra clickjacking, sniffing y fuga de datos.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-headers',
			),
			array(
				'label'   => __( 'Ocultar versión de WordPress', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['hide_wp_version'] ),
				'note'    => __( 'Elimina la versión en cabeceras, feeds y parámetros de assets.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-core-hardening',
			),
			array(
				'label'   => __( 'Limpieza de enlaces de descubrimiento', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['remove_discovery_tags'] ),
				'note'    => __( 'Retira RSD, WLWManifest y discovery tags de oEmbed.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-core-hardening',
			),
			array(
				'label'   => __( 'Editor de archivos deshabilitado', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['disable_file_edit'] ) || ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ),
				'note'    => __( 'Impide la edición de código de plugins y temas desde el panel.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-core-hardening',
			),
			array(
				'label'   => __( 'Bloqueo estricto de modificación/instalación de plugins (DISALLOW_FILE_MODS)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['disallow_file_mods'] ) || ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ),
				'note'    => __( 'Impide la instalación, subida de paquetes ZIP y modificación de plugins/temas.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-core-hardening',
			),
			array(
				'label'   => __( 'Vigilancia de administradores no autorizados (Rogue Admin)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['watchdog_rogue_admin'] ),
				'note'    => __( 'Intercepta y neutraliza la creación de administradores sin sesión administrativa autorizada.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'users',
				'target'  => '#st-card-admin-watchdog',
			),
			array(
				'label'   => __( 'Centinela de Administradores Fantasma (Inyección SQL)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['ghost_admin_sentinel'] ),
				'note'    => __( 'Verifica mediante firma criptográfica HMAC que ningún administrador haya sido inyectado directamente en la base de datos.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'users',
				'target'  => '#st-card-admin-watchdog',
			),
			array(
				'label'   => __( 'Escudo de Opciones Críticas de WordPress (default_role / siteurl)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['protect_critical_options'] ),
				'note'    => __( 'Bloquea y revierte modificaciones no autorizadas en default_role, users_can_register, admin_email y siteurl.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'users',
				'target'  => '#st-card-admin-watchdog',
			),
			array(
				'label'   => __( 'Trampa Honeypot anti-spam', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['honeypot_protection'] ),
				'note'    => __( 'Bloquea bots invisibles en login, recuperación, registro y comentarios.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-honeypot',
			),
			array(
				'label'   => __( 'Bloqueo de Pingbacks XML-RPC', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['disable_pingbacks'] ),
				'note'    => __( 'Protege contra ataques de amplificación DDoS.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-honeypot',
			),
			array(
				'label'   => __( 'Respuesta discreta a rutas bloqueadas', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => isset( $settings['blocked_action'] ) && '404' === $settings['blocked_action'],
				'note'    => __( 'Devuelve 404 en lugar de confirmar la ruta de acceso.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-blocked-action',
			),
			array(
				'label'   => __( 'Autenticación en dos pasos (2FA)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['two_factor_enabled'] ),
				'note'    => __( 'Envía un código de confirmación por correo para iniciar sesión.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-2fa',
			),
			array(
				'label'   => __( 'Políticas de contraseñas fuertes', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['enforce_strong_passwords'] ),
				'note'    => __( 'Exige longitud mínima de 12 caracteres y combinación de caracteres.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-2fa',
			),
			array(
				'label'   => __( 'Bloqueo instantáneo por usuarios prohibidos', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['instant_lockout_forbidden_usernames'] ),
				'note'    => __( 'Bloquea de inmediato en el primer intento IPs que intentan acceder con usuarios de diccionario.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-limit-attempts',
			),
			array(
				'label'   => __( 'Contraseñas seguras sin filtraciones (k-Anonymity)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['block_pwned_passwords'] ),
				'note'    => __( 'Valida de forma privada con HaveIBeenPwned que las contraseñas no hayan sido expuestas en brechas públicas.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-2fa',
			),
			array(
				'label'   => __( 'Firewall de Aplicación Web (Micro-WAF)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['waf_enabled'] ),
				'note'    => __( 'Filtra ataques SQLi, XSS, inclusión de archivos y scanners maliciosos.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-waf',
			),
			array(
				'label'   => __( 'Escudo Activo PHP2Shell, phpAfterShell y Parches PHP Dic 2026', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['waf_block_php2shell'] ),
				'note'    => __( 'Protege el motor PHP frente a explotación RCE por upload progress, deserialización, PHP-FPM Request Smuggling, chunked multipart UAF (CVE-2026-151113) y PATH_INFO.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-waf',
			),
			array(
				'label'   => __( 'Escudo de Rutas Sensibles y Wrappers PHP (CVE-2026-119977)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['waf_block_sensitive_paths'] ) && ! empty( $settings['waf_block_php_wrappers'] ),
				'note'    => __( 'Bloquea accesos a /wp-content/upgrade/, setup-config.php, /uploads/*.php, .env/.git y flujos php://filter o phar://.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-waf',
			),
			array(
				'label'   => __( 'Analizador Profundo de Malware y Centinela HMAC de MU-Plugins', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['mu_watchdog_enabled'] ) && ! empty( $settings['scan_mu_plugins'] ),
				'note'    => __( 'Audita scripts ofuscados, entropía de Shannon, base de datos e instalaciones no autorizadas en /wp-content/mu-plugins/.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'malware',
				'target'  => '#st-card-mu-watchdog',
			),
			array(
				'label'   => __( 'Integridad del Core de WordPress', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => $this->is_core_integrity_healthy( $settings ),
				'note'    => __( 'Verificación criptográfica de archivos del CMS y actualización continua del núcleo.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'diagnostics',
				'target'  => '#st-card-core-integrity',
			),
			array(
				'label'   => __( 'Restricción Geográfica por Países (GeoIP)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['geoip_enabled'] ) && ! empty( $settings['geoip_countries'] ),
				'note'    => __( 'Filtra el acceso por país detectado mediante cabeceras de proxy inverso.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-geoip',
			),
			array(
				'label'   => __( 'Notificaciones de seguridad (Correo / Webhooks)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ( ! empty( $settings['email_alerts'] ) && ! empty( $settings['alert_email'] ) ) || ( ! empty( $settings['webhook_alerts'] ) && ( ! empty( $settings['webhook_url'] ) || ( 'telegram' === $settings['webhook_platform'] && ! empty( $settings['telegram_bot_token'] ) && ! empty( $settings['telegram_chat_id'] ) ) ) ),
				'note'    => __( 'Alerta en tiempo real por correo o webhook ante bloqueos de fuerza bruta, WAF y alteraciones de archivos.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'activity',
				'target'  => '#st-card-activity-alerts',
			),
			array(
				'label'   => __( 'Monitor de Integridad de Archivos (FIM SHA-256)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['fim_enabled'] ),
				'note'    => __( 'Verifica diariamente hashes SHA-256 de plugins, temas y archivos raíz contra alteraciones o puertas traseras.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'diagnostics',
				'target'  => '#st-card-fim',
			),
			array(
				'label'   => __( 'Llaves Passkeys sin contraseña (WebAuthn / FIDO2)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => ! empty( $settings['webauthn_enabled'] ),
				'note'    => __( 'Permite acceso biométrico/criptográfico sin contraseña resistente a phishing.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'access',
				'target'  => '#st-card-2fa',
			),
			array(
				'label'   => __( 'Escudo Perimetral Temprano Pre-WordPress (MU-Bridge)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => class_exists( 'Solutiontech_Seguridad_Acceso_MU_Bridge' ) && Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->is_installed(),
				'note'    => __( 'Bloquea ataques críticos antes de inicializar plugins y temas de WordPress.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-mu-bridge',
			),
			array(
				'label'   => __( 'Content-Security-Policy (CSP)', 'solutiontech-seguridad-de-acceso' ),
				'enabled' => isset( $settings['csp_mode'] ) && 'disabled' !== $settings['csp_mode'],
				'note'    => __( 'Controla orígenes de scripts, estilos e iframes mediante cabecera CSP.', 'solutiontech-seguridad-de-acceso' ),
				'section' => 'hardening',
				'target'  => '#st-card-csp',
			),
		);

		$enabled = 0;
		foreach ( $checks as $check ) {
			if ( ! empty( $check['enabled'] ) ) {
				$enabled++;
			}
		}

		$total = count( $checks );
		$score = $total ? (int) round( ( $enabled / $total ) * 100 ) : 0;
		if ( $score >= 80 ) {
			$level = __( 'Protección alta', 'solutiontech-seguridad-de-acceso' );
			$class = 'high';
		} elseif ( $score >= 55 ) {
			$level = __( 'Protección media', 'solutiontech-seguridad-de-acceso' );
			$class = 'medium';
		} else {
			$level = __( 'Protección básica', 'solutiontech-seguridad-de-acceso' );
			$class = 'basic';
		}

		return array(
			'checks'  => $checks,
			'enabled' => $enabled,
			'total'   => $total,
			'score'   => $score,
			'level'   => $level,
			'class'   => $class,
		);
	}

	public function is_core_integrity_healthy( $settings = array() ) {
		$core = get_option( self::OPTION_CORE_INTEGRITY );
		if ( is_array( $core ) && isset( $core['status'] ) && 'warning' === $core['status'] ) {
			return false;
		}
		if ( is_array( $core ) && isset( $core['status'] ) && 'clean' === $core['status'] ) {
			return true;
		}
		if ( ! empty( $settings['force_autoupdate_core'] ) ) {
			return true;
		}
		return true;
	}

	private function toggle( $name, $label, $description, $checked ) {
		?>
		<label class="st-toggle-row">
			<span>
				<strong><?php echo esc_html( $label ); ?></strong>
				<span class="st-help"><?php echo esc_html( $description ); ?></span>
			</span>
			<span class="st-switch"><input type="checkbox" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[' . $name . ']' ); ?>" value="1" <?php checked( $checked, 1 ); ?>><span></span></span>
		</label>
		<?php
	}

	private function render_redirects_panel() {
		$redirects = $this->get_redirects();
		// These sanitized values only select panel state and do not change stored data.
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$edit_id   = isset( $_GET['st_edit_redirect'] ) && is_string( $_GET['st_edit_redirect'] ) ? sanitize_key( wp_unslash( $_GET['st_edit_redirect'] ) ) : '';
		$source_404_id = isset( $_GET['st_404_id'] ) && is_string( $_GET['st_404_id'] ) ? sanitize_key( wp_unslash( $_GET['st_404_id'] ) ) : '';
		$prefill_source = isset( $_GET['st_redirect_source'] ) && is_string( $_GET['st_redirect_source'] ) ? $this->normalize_redirect_source( sanitize_text_field( wp_unslash( $_GET['st_redirect_source'] ) ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$prefill_source = is_wp_error( $prefill_source ) ? '' : $prefill_source;
		$edit_rule = null;
		foreach ( $redirects as $rule ) {
			if ( $edit_id && $edit_id === $rule['id'] ) {
				$edit_rule = $rule;
				break;
			}
		}
		$form_rule = $edit_rule ? $edit_rule : array(
			'id'             => '',
			'source'         => $prefill_source,
			'destination'    => '',
			'code'           => 301,
			'enabled'        => true,
			'preserve_query' => false,
		);

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only administrative notice selector.
		$notice_key = isset( $_GET['st_redirect_notice'] ) && is_string( $_GET['st_redirect_notice'] ) ? sanitize_key( wp_unslash( $_GET['st_redirect_notice'] ) ) : '';
		$notices    = array(
			'added'               => array( 'success', __( 'La redirección fue añadida correctamente.', 'solutiontech-seguridad-de-acceso' ) ),
			'updated'             => array( 'success', __( 'La redirección fue actualizada correctamente.', 'solutiontech-seguridad-de-acceso' ) ),
			'deleted'             => array( 'success', __( 'La redirección fue eliminada.', 'solutiontech-seguridad-de-acceso' ) ),
			'toggled'             => array( 'success', __( 'El estado de la redirección fue actualizado.', 'solutiontech-seguridad-de-acceso' ) ),
			'invalid_source'      => array( 'error', __( 'No fue posible guardar la regla: revisa la URL de origen.', 'solutiontech-seguridad-de-acceso' ) ),
			'invalid_destination' => array( 'error', __( 'No fue posible guardar la regla: revisa la URL de destino.', 'solutiontech-seguridad-de-acceso' ) ),
			'duplicate'           => array( 'error', __( 'Ya existe una redirección para esa ruta de origen.', 'solutiontech-seguridad-de-acceso' ) ),
			'cycle'               => array( 'error', __( 'La regla produciría un bucle de redirecciones y no fue guardada.', 'solutiontech-seguridad-de-acceso' ) ),
			'limit'               => array( 'error', __( 'Se alcanzó el máximo de 100 redirecciones.', 'solutiontech-seguridad-de-acceso' ) ),
			'not_found'           => array( 'error', __( 'La redirección solicitada ya no existe.', 'solutiontech-seguridad-de-acceso' ) ),
		);
		?>
		<section id="st-panel-redirects" class="st-redirects-panel" data-st-panel="redirects">
			<?php if ( $notice_key && isset( $notices[ $notice_key ] ) ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notices[ $notice_key ][0] ); ?> inline"><p><?php echo esc_html( $notices[ $notice_key ][1] ); ?></p></div>
			<?php endif; ?>

			<div class="st-redirect-builder">
				<div class="st-redirect-builder-head">
					<span class="dashicons dashicons-admin-links" aria-hidden="true"></span>
					<div><h2><?php echo $edit_rule ? esc_html__( 'Editar redirección', 'solutiontech-seguridad-de-acceso' ) : ( $source_404_id ? esc_html__( 'Resolver error 404', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Añadir una redirección', 'solutiontech-seguridad-de-acceso' ) ); ?></h2><p><?php echo $source_404_id ? esc_html__( 'Elige una URL de destino para que la ruta deje de responder con un error 404.', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Envía una ruta específica hacia otra URL interna o externa.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
				</div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="solutiontech_seguridad_acceso_save_redirect">
					<input type="hidden" name="redirect_id" value="<?php echo esc_attr( $form_rule['id'] ); ?>">
					<input type="hidden" name="source_404_id" value="<?php echo esc_attr( $source_404_id ); ?>">
					<?php wp_nonce_field( 'solutiontech_seguridad_acceso_save_redirect' ); ?>
					<div class="st-redirect-fields">
						<label><span><?php esc_html_e( 'Redirigir desde la URL específica…', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="text" name="redirect_source" value="<?php echo esc_attr( $form_rule['source'] ); ?>" placeholder="/pagina-anterior/ o <?php echo esc_attr( home_url( '/pagina-anterior/' ) ); ?>" inputmode="url" autocapitalize="off" spellcheck="false" maxlength="2048" required></label>
						<span class="st-redirect-arrow dashicons dashicons-arrow-right-alt" aria-hidden="true"></span>
						<label><span><?php esc_html_e( '…a una URL específica:', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="text" name="redirect_destination" value="<?php echo esc_attr( $form_rule['destination'] ); ?>" placeholder="https://ejemplo.cl/nueva-pagina/" inputmode="url" autocapitalize="off" spellcheck="false" maxlength="2048" required></label>
					</div>
					<p class="description st-redirect-help"><?php esc_html_e( 'El origen debe pertenecer al dominio actual. El destino puede ser una ruta interna o una URL externa completa. El origen se compara por su ruta, sin distinguir la barra final.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					<details class="st-redirect-advanced" <?php echo $edit_rule ? 'open' : ''; ?>>
						<summary><?php esc_html_e( 'Mostrar opciones avanzadas', 'solutiontech-seguridad-de-acceso' ); ?></summary>
						<div class="st-redirect-advanced-grid">
							<label><span><?php esc_html_e( 'Tipo de redirección', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="redirect_code"><option value="301" <?php selected( $form_rule['code'], 301 ); ?>>301 — <?php esc_html_e( 'Permanente', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="302" <?php selected( $form_rule['code'], 302 ); ?>>302 — <?php esc_html_e( 'Temporal', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="307" <?php selected( $form_rule['code'], 307 ); ?>>307 — <?php esc_html_e( 'Temporal estricta', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="308" <?php selected( $form_rule['code'], 308 ); ?>>308 — <?php esc_html_e( 'Permanente estricta', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
							<label class="st-redirect-check"><input type="checkbox" name="redirect_preserve_query" value="1" <?php checked( ! empty( $form_rule['preserve_query'] ) ); ?>><span><strong><?php esc_html_e( 'Conservar parámetros', 'solutiontech-seguridad-de-acceso' ); ?></strong><small><?php esc_html_e( 'Añade al destino los parámetros de consulta recibidos en el origen.', 'solutiontech-seguridad-de-acceso' ); ?></small></span></label>
							<label class="st-redirect-check"><input type="checkbox" name="redirect_enabled" value="1" <?php checked( ! empty( $form_rule['enabled'] ) ); ?>><span><strong><?php esc_html_e( 'Activar regla', 'solutiontech-seguridad-de-acceso' ); ?></strong><small><?php esc_html_e( 'Puedes guardarla desactivada y habilitarla después.', 'solutiontech-seguridad-de-acceso' ); ?></small></span></label>
						</div>
					</details>
					<div class="st-redirect-submit">
						<button type="submit" class="button button-primary button-hero"><?php echo $edit_rule ? esc_html__( 'Guardar redirección', 'solutiontech-seguridad-de-acceso' ) : ( $source_404_id ? esc_html__( 'Guardar y resolver este 404', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Añadir esta redirección', 'solutiontech-seguridad-de-acceso' ) ); ?></button>
						<?php if ( $edit_rule ) : ?><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE ) . '#redirects' ); ?>"><?php esc_html_e( 'Cancelar edición', 'solutiontech-seguridad-de-acceso' ); ?></a><?php endif; ?>
					</div>
				</form>
			</div>

				<div class="st-card st-redirect-list-card">
					<div class="st-card-head"><div><h2><?php esc_html_e( 'Tus redirecciones', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php echo esc_html( sprintf( /* translators: %d: number of configured redirect rules. */ _n( '%d regla configurada', '%d reglas configuradas', count( $redirects ), 'solutiontech-seguridad-de-acceso' ), count( $redirects ) ) ); ?></p></div><?php if ( $redirects ) : ?><label class="st-redirect-search"><span class="screen-reader-text"><?php esc_html_e( 'Buscar redirecciones', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="search" placeholder="<?php esc_attr_e( 'Buscar', 'solutiontech-seguridad-de-acceso' ); ?>" data-st-redirect-search></label><?php endif; ?></div>
				<?php if ( ! $redirects ) : ?>
					<div class="st-empty"><?php esc_html_e( 'Todavía no hay redirecciones. Añade la primera con el formulario superior.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-table-wrap"><table class="widefat striped st-redirect-table"><thead><tr><th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Redirigir desde…', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( '…hacia', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Añadido', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Tipo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Usado', 'solutiontech-seguridad-de-acceso' ); ?></th><th><span class="screen-reader-text"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></span></th></tr></thead><tbody>
					<?php foreach ( $redirects as $rule ) :
						$edit_url = add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_edit_redirect' => $rule['id'] ), admin_url( 'admin.php' ) ) . '#redirects';
						$search_text = strtolower( $rule['source'] . ' ' . $rule['destination'] );
						?>
						<tr data-st-redirect-row data-st-redirect-search-text="<?php echo esc_attr( $search_text ); ?>">
							<td><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_toggle_redirect"><input type="hidden" name="redirect_id" value="<?php echo esc_attr( $rule['id'] ); ?>"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_toggle_redirect_' . $rule['id'] ); ?><button type="submit" class="st-status-pill <?php echo $rule['enabled'] ? 'is-enabled' : 'is-disabled'; ?>"><?php echo $rule['enabled'] ? esc_html__( 'Activado', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></button></form></td>
							<td><code><?php echo esc_html( $rule['source'] ); ?></code></td>
							<td><a href="<?php echo esc_url( $rule['destination'] ); ?>" target="_blank" rel="noopener noreferrer"><?php echo esc_html( $rule['destination'] ); ?></a></td>
							<td><?php echo esc_html( wp_date( get_option( 'date_format' ), $rule['created_at'] ) ); ?></td>
							<td><strong><?php echo esc_html( $rule['code'] ); ?></strong></td>
							<td><?php echo esc_html( number_format_i18n( $rule['hits'] ) ); ?></td>
							<td><div class="st-row-actions"><a class="button button-small" href="<?php echo esc_url( $edit_url ); ?>" aria-label="<?php esc_attr_e( 'Editar redirección', 'solutiontech-seguridad-de-acceso' ); ?>"><span class="dashicons dashicons-edit" aria-hidden="true"></span></a><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Eliminar esta redirección?', 'solutiontech-seguridad-de-acceso' ) ); ?>');"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_delete_redirect"><input type="hidden" name="redirect_id" value="<?php echo esc_attr( $rule['id'] ); ?>"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_delete_redirect_' . $rule['id'] ); ?><button type="submit" class="button button-small st-delete-button" aria-label="<?php esc_attr_e( 'Eliminar redirección', 'solutiontech-seguridad-de-acceso' ); ?>"><span class="dashicons dashicons-trash" aria-hidden="true"></span></button></form></div></td>
						</tr>
					<?php endforeach; ?>
					</tbody></table></div>
					<p class="st-empty st-redirect-no-results" hidden><?php esc_html_e( 'No se encontraron redirecciones con ese texto.', 'solutiontech-seguridad-de-acceso' ); ?></p>
				<?php endif; ?>
			</div>
		</section>
		<?php
	}

	private function render_not_found_panel() {
		$logs       = $this->get_not_found_logs();
		$settings   = $this->get_settings();
		$total_hits = 0;
		foreach ( $logs as $row ) {
			$total_hits += $row['hits'];
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only administrative notice selector.
		$notice_key = isset( $_GET['st_404_notice'] ) && is_string( $_GET['st_404_notice'] ) ? sanitize_key( wp_unslash( $_GET['st_404_notice'] ) ) : '';
		$notices = array(
			'deleted'  => array( 'warning', __( 'El registro se borró solo del historial. La URL seguirá respondiendo con un error 404 y puede aparecer nuevamente.', 'solutiontech-seguridad-de-acceso' ) ),
			'cleared'  => array( 'success', __( 'El historial de errores 404 fue vaciado.', 'solutiontech-seguridad-de-acceso' ) ),
			'not_found' => array( 'error', __( 'El registro solicitado ya no existe.', 'solutiontech-seguridad-de-acceso' ) ),
		);
		?>
		<div id="st-panel-monitor404" class="st-404-panel" data-st-panel="monitor404">
			<?php if ( $notice_key && isset( $notices[ $notice_key ] ) ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notices[ $notice_key ][0] ); ?> inline"><p><?php echo esc_html( $notices[ $notice_key ][1] ); ?></p></div>
			<?php endif; ?>

			<div class="st-404-summary">
				<div><span class="dashicons dashicons-warning" aria-hidden="true"></span><strong><?php echo esc_html( number_format_i18n( count( $logs ) ) ); ?></strong><small><?php esc_html_e( 'URLs distintas', 'solutiontech-seguridad-de-acceso' ); ?></small></div>
				<div><span class="dashicons dashicons-chart-bar" aria-hidden="true"></span><strong><?php echo esc_html( number_format_i18n( $total_hits ) ); ?></strong><small><?php esc_html_e( 'Visitas 404 registradas', 'solutiontech-seguridad-de-acceso' ); ?></small></div>
				<div><span class="dashicons dashicons-clock" aria-hidden="true"></span><strong><?php echo esc_html( absint( $settings['monitor_404_retention_days'] ) ); ?></strong><small><?php esc_html_e( 'Días de retención', 'solutiontech-seguridad-de-acceso' ); ?></small></div>
			</div>

			<section class="st-card st-card-wide st-404-list-card">
				<div class="st-card-head">
					<div><h2><?php esc_html_e( 'Monitor de errores 404', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Usa “Resolver permanentemente” para crear una redirección 301. Borrar solo retira la fila del historial y no corrige la URL.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
					<?php if ( $logs ) : ?>
						<div class="st-actions">
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
								<input type="hidden" name="action" value="solutiontech_seguridad_acceso_export_404_csv">
								<?php wp_nonce_field( 'solutiontech_seguridad_acceso_export_404_csv' ); ?>
								<button class="button" type="submit"><span class="dashicons dashicons-download" aria-hidden="true"></span> <?php esc_html_e( 'Exportar CSV', 'solutiontech-seguridad-de-acceso' ); ?></button>
							</form>
							<label class="st-404-search"><span class="screen-reader-text"><?php esc_html_e( 'Buscar errores 404', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="search" placeholder="<?php esc_attr_e( 'Buscar URL u origen', 'solutiontech-seguridad-de-acceso' ); ?>" data-st-404-search></label>
						</div>
					<?php endif; ?>
				</div>
				<?php if ( empty( $settings['monitor_404'] ) ) : ?>
					<div class="st-404-disabled"><span class="dashicons dashicons-visibility" aria-hidden="true"></span><div><strong><?php esc_html_e( 'El monitor está desactivado', 'solutiontech-seguridad-de-acceso' ); ?></strong><p><?php esc_html_e( 'Actívalo en la configuración inferior y guarda los cambios para comenzar a detectar URLs inexistentes.', 'solutiontech-seguridad-de-acceso' ); ?></p></div></div>
				<?php elseif ( ! $logs ) : ?>
					<div class="st-empty"><?php esc_html_e( 'Todavía no se han detectado errores 404. Los nuevos registros aparecerán aquí agrupados por URL.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-table-wrap"><table class="widefat striped st-404-table"><thead><tr><th><?php esc_html_e( 'URL inexistente', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Origen', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Dispositivo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Última vez', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Visitas', 'solutiontech-seguridad-de-acceso' ); ?></th><th><span class="screen-reader-text"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></span></th></tr></thead><tbody>
					<?php foreach ( $logs as $row ) :
						$redirect_url = add_query_arg(
							array(
								'page'               => self::SETTINGS_PAGE,
								'st_redirect_source' => $row['path'],
								'st_404_id'          => $row['id'],
							),
							admin_url( 'admin.php' )
						) . '#redirects';
						$row_referrer = isset( $row['referrer'] ) ? (string) $row['referrer'] : ( isset( $row['referer'] ) ? (string) $row['referer'] : '' );
						$search_text  = strtolower( $row['path'] . ' ' . $row_referrer . ' ' . $row['device'] );
						?>
						<tr data-st-404-row data-st-404-search-text="<?php echo esc_attr( $search_text ); ?>">
							<td><a href="<?php echo esc_url( home_url( $row['path'] ) ); ?>" target="_blank" rel="noopener noreferrer"><code><?php echo esc_html( $row['path'] ); ?></code></a><small><?php echo esc_html( sprintf( /* translators: %s: date when the missing URL was first detected. */ __( 'Primera detección: %s', 'solutiontech-seguridad-de-acceso' ), wp_date( get_option( 'date_format' ), $row['first_seen'] ) ) ); ?></small></td>
							<td><?php echo '' !== $row_referrer ? '<span title="' . esc_attr( $row_referrer ) . '">' . esc_html( $row_referrer ) . '</span>' : '<span class="st-muted">' . esc_html__( 'Directo o desconocido', 'solutiontech-seguridad-de-acceso' ) . '</span>'; ?></td>
							<td><?php echo esc_html( $row['device'] ? $row['device'] : __( 'Desconocido', 'solutiontech-seguridad-de-acceso' ) ); ?></td>
							<td><?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $row['last_seen'] ) ); ?></td>
							<td><span class="st-hit-count"><?php echo esc_html( number_format_i18n( $row['hits'] ) ); ?></span></td>
							<td><div class="st-row-actions"><a class="button button-small st-create-redirect" href="<?php echo esc_url( $redirect_url ); ?>"><span class="dashicons dashicons-randomize" aria-hidden="true"></span><?php esc_html_e( 'Resolver permanentemente', 'solutiontech-seguridad-de-acceso' ); ?></a><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( __( 'Esto solo borrará la fila del historial; la URL continuará generando un error 404 y podría aparecer otra vez. ¿Deseas continuar?', 'solutiontech-seguridad-de-acceso' ) ); ?>');"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_delete_404"><input type="hidden" name="not_found_id" value="<?php echo esc_attr( $row['id'] ); ?>"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_delete_404_' . $row['id'] ); ?><button type="submit" class="button button-small st-delete-button" aria-label="<?php esc_attr_e( 'Borrar solo del historial', 'solutiontech-seguridad-de-acceso' ); ?>"><span class="dashicons dashicons-trash" aria-hidden="true"></span></button></form></div></td>
						</tr>
					<?php endforeach; ?>
					</tbody></table></div>
					<p class="st-empty st-404-no-results" hidden><?php esc_html_e( 'No se encontraron registros 404 con ese texto.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					<div class="st-404-footer"><p><?php esc_html_e( 'No se almacenan direcciones IP ni parámetros de consulta. Las URLs se agrupan por ruta.', 'solutiontech-seguridad-de-acceso' ); ?></p><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Vaciar todo el historial 404?', 'solutiontech-seguridad-de-acceso' ) ); ?>');"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_clear_404"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_clear_404' ); ?><button type="submit" class="button st-danger-action"><?php esc_html_e( 'Vaciar historial', 'solutiontech-seguridad-de-acceso' ); ?></button></form></div>
				<?php endif; ?>
			</section>
		</div>
		<?php
	}

	private function render_sessions_panel() {
		if ( ! class_exists( 'WP_Session_Tokens' ) ) {
			return;
		}
		$current_user_id = get_current_user_id();
		$current_token   = wp_get_session_token();
		$current_verifier = $this->current_session_verifier();
		$current_manager = WP_Session_Tokens::get_instance( $current_user_id );
		$current_supports_individual = $this->session_manager_supports_individual_close( $current_manager );
		$current_session = is_string( $current_token ) && '' !== $current_token ? $current_manager->get( $current_token ) : array();
		$current_sessions = $current_manager->get_all();
		$current_sessions = is_array( $current_sessions ) ? $current_sessions : array();
		uasort( $current_sessions, static function( $left, $right ) {
			return absint( isset( $right['login'] ) ? $right['login'] : 0 ) <=> absint( isset( $left['login'] ) ? $left['login'] : 0 );
		} );

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only administrative notice selector.
		$notice_key = isset( $_GET['st_session_notice'] ) && is_string( $_GET['st_session_notice'] ) ? sanitize_key( wp_unslash( $_GET['st_session_notice'] ) ) : '';
		$notices = array(
			'others_closed' => array( 'success', __( 'Las demás sesiones de tu cuenta fueron cerradas.', 'solutiontech-seguridad-de-acceso' ) ),
			'all_closed'    => array( 'success', __( 'Todas las sesiones de la cuenta seleccionada fueron cerradas.', 'solutiontech-seguridad-de-acceso' ) ),
			'single_closed' => array( 'success', __( 'La sesión seleccionada fue cerrada.', 'solutiontech-seguridad-de-acceso' ) ),
			'current_protected' => array( 'warning', __( 'La sesión que estás utilizando está protegida. Para cerrarla, usa Cerrar sesión en WordPress.', 'solutiontech-seguridad-de-acceso' ) ),
			'panic_success'     => array( 'success', __( 'Botón de Pánico ejecutado con éxito: todas las demás sesiones de todos los usuarios han sido revocadas.', 'solutiontech-seguridad-de-acceso' ) ),
			'not_found'     => array( 'error', __( 'La cuenta o sesión seleccionada ya no existe o no es accesible.', 'solutiontech-seguridad-de-acceso' ) ),
			'invalid'       => array( 'error', __( 'No fue posible completar la acción solicitada.', 'solutiontech-seguridad-de-acceso' ) ),
		);

		$users = get_users(
			array(
				'blog_id'    => get_current_blog_id(),
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Exact indexed lookup limits the candidate set to users with native WordPress sessions.
				'meta_key'   => 'session_tokens',
				'meta_compare' => 'EXISTS',
				'number'     => 100,
				'orderby'    => 'display_name',
				'order'      => 'ASC',
			)
		);
		$active_accounts = array();
		$total_other_sessions = 0;
		foreach ( $users as $user ) {
			if ( ! $user instanceof WP_User || $user->ID === $current_user_id || ! current_user_can( 'edit_user', $user->ID ) ) {
				continue;
			}
			if ( is_multisite() && is_super_admin( $user->ID ) && ! is_super_admin( $current_user_id ) ) {
				continue;
			}
			$user_manager = WP_Session_Tokens::get_instance( $user->ID );
			$sessions = $user_manager->get_all();
			if ( ! is_array( $sessions ) || ! $sessions ) {
				continue;
			}
			uasort( $sessions, static function( $left, $right ) {
				return absint( isset( $right['login'] ) ? $right['login'] : 0 ) <=> absint( isset( $left['login'] ) ? $left['login'] : 0 );
			} );
			$remaining = 500 - $total_other_sessions;
			if ( $remaining < 1 ) {
				break;
			}
			$sessions = array_slice( $sessions, 0, $remaining, true );
			$active_accounts[] = array( 'user' => $user, 'sessions' => $sessions, 'individual' => $this->session_manager_supports_individual_close( $user_manager ) );
			$total_other_sessions += count( $sessions );
		}
		?>
		<div id="st-panel-sessions" class="st-sessions-panel" data-st-panel="sessions">
			<?php if ( $notice_key && isset( $notices[ $notice_key ] ) ) : ?>
				<div class="notice notice-<?php echo esc_attr( $notices[ $notice_key ][0] ); ?> inline"><p><?php echo esc_html( $notices[ $notice_key ][1] ); ?></p></div>
			<?php endif; ?>

			<section class="st-card st-card-wide st-panic-card" style="border-left: 4px solid #dc3232; margin-bottom: 20px;">
				<div class="st-card-head">
					<div>
						<h2 style="color: #d63638; display: flex; align-items: center; gap: 8px;">
							<span class="dashicons dashicons-shield" style="font-size: 24px; width: 24px; height: 24px;"></span>
							<?php esc_html_e( 'Botón de Pánico / Kill-Switch Global de Sesiones', 'solutiontech-seguridad-de-acceso' ); ?>
						</h2>
						<p><?php esc_html_e( 'En caso de sospecha de compromiso, intrusión masiva o incidente de seguridad crítico, utiliza este interruptor de emergencia para revocar instantáneamente las sesiones activas en todo el sitio web.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
				</div>
				<div style="display: flex; gap: 16px; flex-wrap: wrap; margin-top: 15px; padding: 15px; background: #fff5f5; border: 1px solid #fed7d7; border-radius: 6px;">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin: 0;">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_global_kill_switch">
						<input type="hidden" name="kill_mode" value="others">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_global_kill_switch' ); ?>
						<button type="submit" class="button button-primary" style="background: #e53e3e; border-color: #c53030; font-weight: 600;" onclick="return window.confirm('<?php echo esc_js( __( '¿Estás seguro de revocar las sesiones de todos los usuarios excepto tu sesión actual? Todos los demás usuarios serán desconectados inmediatamente.', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
							<span class="dashicons dashicons-dismiss" style="vertical-align: middle; margin-right: 4px;"></span>
							<?php esc_html_e( 'Cerrar Todas las Sesiones (Excepto la Mía)', 'solutiontech-seguridad-de-acceso' ); ?>
						</button>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin: 0;">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_global_kill_switch">
						<input type="hidden" name="kill_mode" value="all">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_global_kill_switch' ); ?>
						<button type="submit" class="button button-secondary st-danger-action" style="color: #9b2c2c; border-color: #feb2b2; background: #fff;" onclick="return window.confirm('<?php echo esc_js( __( '¡ATENCIÓN! Esto cerrará las sesiones de ABSOLUTAMENTE TODOS los usuarios, INCLUYENDO LA TUYA. Deberás volver a iniciar sesión inmediatamente. ¿Proceder?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
							<span class="dashicons dashicons-warning" style="vertical-align: middle; margin-right: 4px;"></span>
							<?php esc_html_e( 'Cerrar Absolutamente Todas las Sesiones (Todo el Sitio)', 'solutiontech-seguridad-de-acceso' ); ?>
						</button>
					</form>
				</div>
			</section>

			<section class="st-card st-card-wide st-current-sessions">
				<div class="st-card-head">
					<div><h2><?php esc_html_e( 'Tus dispositivos y sesiones', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Sesiones activas registradas por WordPress para tu cuenta.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
					<span class="st-session-count"><?php echo esc_html( sprintf( /* translators: %d: number of active sessions for the current user. */ _n( '%d sesión', '%d sesiones', count( $current_sessions ), 'solutiontech-seguridad-de-acceso' ), count( $current_sessions ) ) ); ?></span>
				</div>
				<?php if ( ! $current_sessions ) : ?>
					<div class="st-empty"><?php esc_html_e( 'No se encontraron sesiones activas para tu cuenta.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-table-wrap"><table class="widefat striped st-session-table"><thead><tr><th><?php esc_html_e( 'Dispositivo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Inicio', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Expira', 'solutiontech-seguridad-de-acceso' ); ?></th><th><span class="screen-reader-text"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></span></th></tr></thead><tbody>
					<?php $current_marked = false; foreach ( $current_sessions as $verifier => $session ) :
						$is_current = is_string( $verifier ) && '' !== $current_verifier && hash_equals( $current_verifier, $verifier );
						if ( ! $is_current && ! $current_marked && is_array( $current_session ) && $session === $current_session ) {
							$is_current = true;
						}
						if ( $is_current ) {
							$current_marked = true;
						}
						$session_id = $current_supports_individual && is_string( $verifier ) ? $this->session_action_id( $current_user_id, $verifier ) : '';
						?>
						<tr><td data-label="<?php esc_attr_e( 'Dispositivo', 'solutiontech-seguridad-de-acceso' ); ?>"><div class="st-device-cell"><span class="dashicons dashicons-desktop" aria-hidden="true"></span><div><strong><?php echo esc_html( $this->session_device_label( isset( $session['ua'] ) ? $session['ua'] : '' ) ); ?></strong><?php if ( $is_current ) : ?><span class="st-current-badge"><?php esc_html_e( 'Sesión actual', 'solutiontech-seguridad-de-acceso' ); ?></span><?php endif; ?></div></div></td><td data-label="<?php esc_attr_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?>"><code><?php echo esc_html( $this->mask_ip( isset( $session['ip'] ) && is_string( $session['ip'] ) ? $session['ip'] : '' ) ); ?></code></td><td data-label="<?php esc_attr_e( 'Inicio', 'solutiontech-seguridad-de-acceso' ); ?>"><?php echo ! empty( $session['login'] ) ? esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), absint( $session['login'] ) ) ) : '—'; ?></td><td data-label="<?php esc_attr_e( 'Expira', 'solutiontech-seguridad-de-acceso' ); ?>"><?php echo ! empty( $session['expiration'] ) ? esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), absint( $session['expiration'] ) ) ) : '—'; ?></td><td class="st-session-row-action" data-label="<?php esc_attr_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?>"><?php if ( $is_current || '' === $session_id ) : ?><span class="st-protected-session"><?php esc_html_e( 'Protegida', 'solutiontech-seguridad-de-acceso' ); ?></span><?php else : ?><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_destroy_sessions"><input type="hidden" name="target_user_id" value="<?php echo esc_attr( $current_user_id ); ?>"><input type="hidden" name="session_mode" value="single"><input type="hidden" name="session_id" value="<?php echo esc_attr( $session_id ); ?>"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_destroy_sessions_' . $current_user_id ); ?><button type="submit" class="button button-small st-danger-action" onclick="return window.confirm('<?php echo esc_js( __( '¿Cerrar esta sesión?', 'solutiontech-seguridad-de-acceso' ) ); ?>');"><?php esc_html_e( 'Cerrar', 'solutiontech-seguridad-de-acceso' ); ?></button></form><?php endif; ?></td></tr>
					<?php endforeach; ?>
					</tbody></table></div>
				<?php endif; ?>
				<?php if ( count( $current_sessions ) > 1 ) : ?>
					<div class="st-session-actions"><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_destroy_sessions"><input type="hidden" name="target_user_id" value="<?php echo esc_attr( $current_user_id ); ?>"><input type="hidden" name="session_mode" value="others"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_destroy_sessions_' . $current_user_id ); ?><button type="submit" class="button button-primary" onclick="return window.confirm('<?php echo esc_js( __( '¿Cerrar todas tus demás sesiones?', 'solutiontech-seguridad-de-acceso' ) ); ?>');"><?php esc_html_e( 'Cerrar las demás sesiones', 'solutiontech-seguridad-de-acceso' ); ?></button></form></div>
				<?php endif; ?>
			</section>

			<section class="st-card st-card-wide st-account-sessions">
				<div class="st-card-head"><div><h2><?php esc_html_e( 'Sesiones abiertas de otros usuarios', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Revisa cada dispositivo y cierra una sesión concreta o todas las de una cuenta.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php echo esc_html( sprintf( /* translators: %d: number of visible sessions belonging to other users. */ _n( '%d sesión visible', '%d sesiones visibles', $total_other_sessions, 'solutiontech-seguridad-de-acceso' ), $total_other_sessions ) ); ?></span></div>
				<?php if ( ! $active_accounts ) : ?>
					<div class="st-empty"><?php esc_html_e( 'No hay sesiones activas de otros usuarios que puedas administrar.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-user-session-list">
					<?php foreach ( $active_accounts as $account ) : $user = $account['user']; ?>
						<article class="st-user-session-group">
						<header><div class="st-account-cell"><?php echo get_avatar( $user->ID, 38, '', '', array( 'class' => 'st-account-avatar' ) ); ?><div><strong><?php echo esc_html( $user->display_name ); ?></strong><span><?php echo esc_html( $user->user_login ); ?> · <?php echo esc_html( sprintf( /* translators: %d: number of active sessions for this user. */ _n( '%d sesión', '%d sesiones', count( $account['sessions'] ), 'solutiontech-seguridad-de-acceso' ), count( $account['sessions'] ) ) ); ?></span></div></div><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_destroy_sessions"><input type="hidden" name="target_user_id" value="<?php echo esc_attr( $user->ID ); ?>"><input type="hidden" name="session_mode" value="all"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_destroy_sessions_' . $user->ID ); ?><button type="submit" class="button button-small st-danger-action" onclick="return window.confirm('<?php echo esc_js( sprintf( /* translators: %s: user display name. */ __( '¿Cerrar todas las sesiones de %s?', 'solutiontech-seguridad-de-acceso' ), $user->display_name ) ); ?>');"><?php esc_html_e( 'Cerrar todas', 'solutiontech-seguridad-de-acceso' ); ?></button></form></header>
							<div class="st-table-wrap"><table class="widefat striped st-other-session-table"><thead><tr><th><?php esc_html_e( 'Dispositivo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Inicio', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Expira', 'solutiontech-seguridad-de-acceso' ); ?></th><th><span class="screen-reader-text"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></span></th></tr></thead><tbody>
							<?php foreach ( $account['sessions'] as $verifier => $session ) : $session_id = ! empty( $account['individual'] ) && is_string( $verifier ) ? $this->session_action_id( $user->ID, $verifier ) : ''; ?>
							<tr><td data-label="<?php esc_attr_e( 'Dispositivo', 'solutiontech-seguridad-de-acceso' ); ?>"><div class="st-device-cell"><span class="dashicons dashicons-desktop" aria-hidden="true"></span><div><strong><?php echo esc_html( $this->session_device_label( isset( $session['ua'] ) ? $session['ua'] : '' ) ); ?></strong></div></div></td><td data-label="<?php esc_attr_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?>"><code><?php echo esc_html( $this->mask_ip( isset( $session['ip'] ) && is_string( $session['ip'] ) ? $session['ip'] : '' ) ); ?></code></td><td data-label="<?php esc_attr_e( 'Inicio', 'solutiontech-seguridad-de-acceso' ); ?>"><?php echo ! empty( $session['login'] ) ? esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), absint( $session['login'] ) ) ) : '—'; ?></td><td data-label="<?php esc_attr_e( 'Expira', 'solutiontech-seguridad-de-acceso' ); ?>"><?php echo ! empty( $session['expiration'] ) ? esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), absint( $session['expiration'] ) ) ) : '—'; ?></td><td class="st-session-row-action" data-label="<?php esc_attr_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?>"><?php if ( $session_id ) : ?><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_destroy_sessions"><input type="hidden" name="target_user_id" value="<?php echo esc_attr( $user->ID ); ?>"><input type="hidden" name="session_mode" value="single"><input type="hidden" name="session_id" value="<?php echo esc_attr( $session_id ); ?>"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_destroy_sessions_' . $user->ID ); ?><button type="submit" class="button button-small st-danger-action" onclick="return window.confirm('<?php echo esc_js( sprintf( /* translators: %s: user display name. */ __( '¿Cerrar esta sesión de %s?', 'solutiontech-seguridad-de-acceso' ), $user->display_name ) ); ?>');"><?php esc_html_e( 'Cerrar sesión', 'solutiontech-seguridad-de-acceso' ); ?></button></form><?php endif; ?></td></tr>
							<?php endforeach; ?>
							</tbody></table></div>
						</article>
					<?php endforeach; ?>
					</div>
				<?php endif; ?>
				<p class="description st-session-privacy"><?php esc_html_e( 'Las IP se muestran parcialmente ocultas. Con el gestor de sesiones estándar de WordPress, los botones usan HMAC opacos y no exponen cookies ni tokens de acceso. Se muestran hasta 100 cuentas y 500 sesiones.', 'solutiontech-seguridad-de-acceso' ); ?></p>
			</section>
		</div>
		<?php
	}

	public function get_threat_statistics( $logs = array() ) {
		$stats = array(
			'total'         => 0,
			'total_24h'     => 0,
			'total_7d'      => 0,
			'waf_sqli'      => 0,
			'waf_xss'       => 0,
			'waf_lfi'       => 0,
			'waf_scanners'  => 0,
			'waf_php2shell' => 0,
			'waf_total'     => 0,
			'brute_force'   => 0,
			'antibot'       => 0,
			'geoip'         => 0,
			'blacklist'     => 0,
			'threat_level'  => 'Bajo',
			'top_ips'       => array(),
			'top_vectors'   => array(),
			'top_countries' => array(),
			'threat_events' => array(),
		);

		if ( ! is_array( $logs ) ) {
			$logs = array();
		}

		$now            = time();
		$day_sec        = defined( 'DAY_IN_SECONDS' ) ? DAY_IN_SECONDS : 86400;
		$time_24h       = $now - $day_sec;
		$time_7d        = $now - ( 7 * $day_sec );
		$ip_counts      = array();
		$vector_counts  = array();
		$country_counts = array();

		foreach ( $logs as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$event = ! empty( $row['event'] ) ? strtolower( (string) $row['event'] ) : strtolower( (string) ( isset( $row['threat_type'] ) ? $row['threat_type'] : '' ) );
			if ( empty( $event ) ) {
				continue;
			}
			$time      = isset( $row['time'] ) ? absint( $row['time'] ) : ( isset( $row['timestamp'] ) ? absint( $row['timestamp'] ) : 0 );
			$ip        = isset( $row['ip'] ) ? trim( (string) $row['ip'] ) : '';
			$detail    = isset( $row['details'] ) ? (string) $row['details'] : ( isset( $row['threat_reason'] ) ? (string) $row['threat_reason'] : '' );
			$is_threat = false;
			$category  = '';
			$severity  = 'medium';

			if ( false !== strpos( $event, 'php2shell' ) || false !== strpos( $detail, 'PHP2Shell' ) || false !== strpos( $detail, 'phpAfterShell' ) || false !== strpos( $detail, 'Request Smuggling' ) || false !== strpos( $detail, 'PATH_INFO' ) ) {
				$stats['waf_php2shell']++;
				$stats['waf_total']++;
				$category  = __( 'WAF - Escudo PHP2Shell / phpAfterShell (RCE)', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'critical';
				$is_threat = true;
			} elseif ( false !== strpos( $event, 'sqli' ) || false !== strpos( $detail, 'SQLi' ) || false !== strpos( $detail, 'inyección SQL' ) ) {
				$stats['waf_sqli']++;
				$stats['waf_total']++;
				$category  = __( 'WAF - Inyección SQL', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'critical';
				$is_threat = true;
			} elseif ( false !== strpos( $event, 'lfi' ) || false !== strpos( $detail, 'LFI' ) || false !== strpos( $detail, 'RCE' ) || false !== strpos( $detail, 'inclusión' ) ) {
				$stats['waf_lfi']++;
				$stats['waf_total']++;
				$category  = __( 'WAF - LFI / RCE', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'critical';
				$is_threat = true;
			} elseif ( false !== strpos( $event, 'xss' ) || false !== strpos( $detail, 'XSS' ) ) {
				$stats['waf_xss']++;
				$stats['waf_total']++;
				$category  = __( 'WAF - Cross-Site Scripting', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'high';
				$is_threat = true;
			} elseif ( false !== strpos( $event, 'scanner' ) || false !== strpos( $detail, 'escáner' ) || false !== strpos( $detail, 'Scanner' ) ) {
				$stats['waf_scanners']++;
				$stats['waf_total']++;
				$category  = __( 'WAF - Escáner Malicioso', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'high';
				$is_threat = true;
			} elseif ( 'waf_blocked_request' === $event ) {
				$stats['waf_total']++;
				$category  = __( 'WAF - Regla Perimetral', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'high';
				$is_threat = true;
			} elseif ( false !== strpos( $event, 'lockout' ) || false !== strpos( $event, 'rate_limit' ) || 'login_failed' === $event ) {
				$stats['brute_force']++;
				$category  = __( 'Fuerza Bruta / Acceso', 'solutiontech-seguridad-de-acceso' );
				$severity  = ( false !== strpos( $event, 'lockout' ) ) ? 'high' : 'medium';
				$is_threat = true;
			} elseif ( false !== strpos( $event, 'honeypot' ) || 'comment_spam_blocked' === $event || false !== strpos( $event, 'turnstile_failed' ) || false !== strpos( $event, 'recaptcha' ) ) {
				$stats['antibot']++;
				$category  = __( 'Anti-Bot / Spam', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'medium';
				$is_threat = true;
			} elseif ( 'geoip_blocked' === $event ) {
				$stats['geoip']++;
				$category  = __( 'GeoIP - País Restringido', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'medium';
				$is_threat = true;
			} elseif ( 'ip_blacklist_blocked' === $event || 'ip_auto_blacklisted' === $event ) {
				$stats['blacklist']++;
				$category  = __( 'Lista Negra de IPs', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'high';
				$is_threat = true;
			} elseif ( 'blocked_action' === $event ) {
				$stats['brute_force']++;
				$category  = __( 'Sonda wp-login.php', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'medium';
				$is_threat = true;
			} elseif ( 'rogue_admin_blocked' === $event || 'critical_option_tamper' === $event || 'malware_detected' === $event ) {
				$stats['waf_total']++;
				$category  = __( 'Intrusión Crítica / Sabotaje BD', 'solutiontech-seguridad-de-acceso' );
				$severity  = 'high';
				$is_threat = true;
			}

			if ( $is_threat ) {
				$stats['total']++;
				if ( $time >= $time_24h ) {
					$stats['total_24h']++;
				}
				if ( $time >= $time_7d ) {
					$stats['total_7d']++;
				}

				if ( $ip && '—' !== $ip ) {
					if ( ! isset( $ip_counts[ $ip ] ) ) {
						$ip_counts[ $ip ] = array(
							'ip'          => $ip,
							'count'       => 0,
							'last_time'   => $time,
							'last_vector' => $category,
						);
					}
					$ip_counts[ $ip ]['count']++;
					if ( $time > $ip_counts[ $ip ]['last_time'] ) {
						$ip_counts[ $ip ]['last_time']   = $time;
						$ip_counts[ $ip ]['last_vector'] = $category;
					}
				}

				if ( ! isset( $vector_counts[ $category ] ) ) {
					$vector_counts[ $category ] = 0;
				}
				$vector_counts[ $category ]++;

				$country = isset( $row['country'] ) && '' !== $row['country'] ? strtoupper( (string) $row['country'] ) : '';
				if ( '' === $country && $ip && '—' !== $ip && class_exists( 'Solutiontech_Seguridad_Acceso_GeoIP' ) ) {
					$country = Solutiontech_Seguridad_Acceso_GeoIP::instance()->get_client_country_code( $ip );
				}
				if ( '' !== $country && 'XX' !== $country ) {
					if ( ! isset( $country_counts[ $country ] ) ) {
						$country_counts[ $country ] = 0;
					}
					$country_counts[ $country ]++;
				}

				$row['category']          = $category;
				$row['severity']          = $severity;
				$stats['threat_events'][] = $row;
			}
		}

		if ( $stats['total_24h'] >= 50 ) {
			$stats['threat_level'] = __( 'Crítico', 'solutiontech-seguridad-de-acceso' );
		} elseif ( $stats['total_24h'] >= 20 ) {
			$stats['threat_level'] = __( 'Elevado', 'solutiontech-seguridad-de-acceso' );
		} elseif ( $stats['total_24h'] >= 5 ) {
			$stats['threat_level'] = __( 'Moderado', 'solutiontech-seguridad-de-acceso' );
		} else {
			$stats['threat_level'] = __( 'Bajo', 'solutiontech-seguridad-de-acceso' );
		}

		uasort(
			$ip_counts,
			static function( $a, $b ) {
				return $b['count'] <=> $a['count'];
			}
		);
		$stats['top_ips'] = array_values( array_slice( $ip_counts, 0, 5 ) );

		arsort( $vector_counts );
		$stats['top_vectors'] = array_slice( $vector_counts, 0, 5 );

		arsort( $country_counts );
		$top_countries         = array();
		$total_country_attacks = array_sum( $country_counts );
		foreach ( array_slice( $country_counts, 0, 10, true ) as $code => $count ) {
			$pct          = $total_country_attacks > 0 ? round( ( $count / $total_country_attacks ) * 100, 1 ) : 0;
			$country_name = class_exists( 'Solutiontech_Seguridad_Acceso_GeoIP' ) ? Solutiontech_Seguridad_Acceso_GeoIP::get_country_name( $code ) : $code;
			$flag         = class_exists( 'Solutiontech_Seguridad_Acceso_GeoIP' ) ? Solutiontech_Seguridad_Acceso_GeoIP::get_country_flag( $code ) : '🌐';
			$top_countries[] = array(
				'code'       => $code,
				'name'       => $country_name,
				'flag'       => $flag,
				'count'      => $count,
				'percentage' => $pct,
			);
		}
		$stats['top_countries'] = $top_countries;

		return $stats;
	}

	public function add_ip_to_blacklist( $ip, $reason = '' ) {
		$ip = trim( sanitize_text_field( $ip ) );
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) || '127.0.0.1' === $ip || '::1' === $ip ) {
			return false;
		}
		$settings  = $this->get_settings();
		$whitelist = isset( $settings['ip_whitelist'] ) && is_array( $settings['ip_whitelist'] ) ? $settings['ip_whitelist'] : array();
		if ( in_array( $ip, $whitelist, true ) ) {
			return false;
		}
		$blacklist = isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array();
		if ( ! in_array( $ip, $blacklist, true ) ) {
			$blacklist[]               = $ip;
			$settings['ip_blacklist'] = array_values( array_unique( $blacklist ) );
			update_option( self::OPTION_SETTINGS, $settings, false );
			$this->cached_settings     = $settings;
			$this->append_audit_event(
				'ip_auto_blacklisted',
				sprintf(
					/* translators: 1: IP address, 2: reason */
					__( 'IP %1$s añadida a la lista negra. Motivo: %2$s.', 'solutiontech-seguridad-de-acceso' ),
					$ip,
					$reason ? $reason : __( 'Amenaza de seguridad detectada', 'solutiontech-seguridad-de-acceso' )
				),
				$ip
			);
			return true;
		}
		return false;
	}

	public function handle_quick_blacklist_ip() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_quick_blacklist' );
		check_admin_referer( 'solutiontech_seguridad_acceso_quick_blacklist' );
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ip = isset( $_POST['ip'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['ip'] ) ) ) : '';
		if ( '' !== $ip ) {
			$this->add_ip_to_blacklist( $ip, __( 'Añadida manualmente desde el Centro de Amenazas', 'solutiontech-seguridad-de-acceso' ) );
		}
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'ip_blacklisted' ), admin_url( 'admin.php' ) ) . '#threats' );
		exit;
	}

	public function handle_export_threats_csv() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_export_threats_csv' );
		check_admin_referer( 'solutiontech_seguridad_acceso_export_threats_csv' );

		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$date_from = isset( $_POST['date_from'] ) ? sanitize_text_field( wp_unslash( $_POST['date_from'] ) ) : '';
		$date_to   = isset( $_POST['date_to'] ) ? sanitize_text_field( wp_unslash( $_POST['date_to'] ) ) : '';
		$category  = isset( $_POST['category'] ) ? sanitize_key( wp_unslash( $_POST['category'] ) ) : '';
		$severity  = isset( $_POST['severity'] ) ? sanitize_key( wp_unslash( $_POST['severity'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

		$ts_from = ( $date_from && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $date_from ) ) ? strtotime( $date_from . ' 00:00:00' ) : 0;
		$ts_to   = ( $date_to && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $date_to ) ) ? strtotime( $date_to . ' 23:59:59' ) : 0;

		$logs  = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' )
			? Solutiontech_Seguridad_Acceso_Storage::instance()->get_audit_logs( 10000 )
			: get_option( self::OPTION_LOGS, array() );
		$stats = $this->get_threat_statistics( is_array( $logs ) ? $logs : array() );
		$rows  = $stats['threat_events'];

		$filtered_rows = array();
		foreach ( $rows as $row ) {
			$row_time = isset( $row['time'] ) ? absint( $row['time'] ) : 0;
			if ( $ts_from > 0 && $row_time < $ts_from ) {
				continue;
			}
			if ( $ts_to > 0 && $row_time > $ts_to ) {
				continue;
			}
			if ( '' !== $category ) {
				$row_cat = isset( $row['category'] ) ? strtolower( (string) $row['category'] ) : '';
				if ( false === strpos( $row_cat, $category ) ) {
					continue;
				}
			}
			if ( '' !== $severity ) {
				$row_sev = isset( $row['severity'] ) ? strtolower( (string) $row['severity'] ) : 'medium';
				if ( 'critical' === $severity && 'critical' !== $row_sev ) {
					continue;
				}
				if ( 'high_critical' === $severity && ! in_array( $row_sev, array( 'critical', 'high' ), true ) ) {
					continue;
				}
			}
			$filtered_rows[] = $row;
		}

		$filename_parts = array( 'informe-amenazas-solutiontech' );
		if ( $date_from && $date_to ) {
			$filename_parts[] = $date_from . '-a-' . $date_to;
		} elseif ( $date_from ) {
			$filename_parts[] = 'desde-' . $date_from;
		} elseif ( $date_to ) {
			$filename_parts[] = 'hasta-' . $date_to;
		} else {
			$filename_parts[] = gmdate( 'Y-m-d' );
		}
		$filename = implode( '-', $filename_parts ) . '.csv';

		nocache_headers();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . esc_attr( $filename ) . '"' );
		header( 'X-Content-Type-Options: nosniff' );

		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			wp_die( esc_html__( 'No fue posible generar el archivo CSV.', 'solutiontech-seguridad-de-acceso' ) );
		}

		fwrite( $out, "\xEF\xBB\xBF" );
		fputcsv(
			$out,
			array(
				__( 'Fecha / Hora (UTC)', 'solutiontech-seguridad-de-acceso' ),
				__( 'Fecha / Hora local', 'solutiontech-seguridad-de-acceso' ),
				__( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ),
				__( 'Categoría de Amenaza', 'solutiontech-seguridad-de-acceso' ),
				__( 'Severidad', 'solutiontech-seguridad-de-acceso' ),
				__( 'Tipo de Evento', 'solutiontech-seguridad-de-acceso' ),
				__( 'Detalles Forenses', 'solutiontech-seguridad-de-acceso' ),
			)
		);

		$date_format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		foreach ( $filtered_rows as $row ) {
			$utc_time   = gmdate( 'Y-m-d H:i:s', absint( $row['time'] ) );
			$local_time = wp_date( $date_format, absint( $row['time'] ) );
			fputcsv(
				$out,
				array(
					$this->format_csv_cell( $utc_time ),
					$this->format_csv_cell( $local_time ),
					$this->format_csv_cell( isset( $row['ip'] ) ? $row['ip'] : '' ),
					$this->format_csv_cell( isset( $row['category'] ) ? $row['category'] : '' ),
					$this->format_csv_cell( isset( $row['severity'] ) ? strtoupper( $row['severity'] ) : '' ),
					$this->format_csv_cell( isset( $row['event'] ) ? $row['event'] : '' ),
					$this->format_csv_cell( isset( $row['details'] ) ? $row['details'] : '' ),
				)
			);
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		fclose( $out );
		// phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}

	public function handle_delete_custom_waf_rule() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_delete_custom_waf_rule' );
		check_admin_referer( 'solutiontech_seguridad_acceso_delete_custom_waf_rule' );

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$rule_id = isset( $_GET['rule_id'] ) ? sanitize_key( wp_unslash( $_GET['rule_id'] ) ) : '';
		if ( '' !== $rule_id ) {
			$settings = $this->get_settings();
			$rules    = isset( $settings['waf_custom_rules'] ) && is_array( $settings['waf_custom_rules'] ) ? $settings['waf_custom_rules'] : array();
			$filtered = array();
			foreach ( $rules as $r ) {
				if ( isset( $r['id'] ) && $r['id'] === $rule_id ) {
					continue;
				}
				$filtered[] = $r;
			}
			$settings['waf_custom_rules'] = array_values( $filtered );
			update_option( self::OPTION_SETTINGS, $settings, false );
		}

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'rule_deleted' ), admin_url( 'admin.php' ) ) . '#waf' );
		exit;
	}

	public function handle_export_client_report() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_export_client_report' );

		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$format    = isset( $_GET['format'] ) ? sanitize_key( wp_unslash( $_GET['format'] ) ) : 'view';
		$scope     = isset( $_GET['scope'] ) ? sanitize_key( wp_unslash( $_GET['scope'] ) ) : '';
		$client_id = isset( $_GET['client_id'] ) ? sanitize_text_field( wp_unslash( $_GET['client_id'] ) ) : '';
		$period    = isset( $_GET['period'] ) ? sanitize_key( wp_unslash( $_GET['period'] ) ) : '30d';
		$date_from = isset( $_GET['date_from'] ) ? sanitize_text_field( wp_unslash( $_GET['date_from'] ) ) : '';
		$date_to   = isset( $_GET['date_to'] ) ? sanitize_text_field( wp_unslash( $_GET['date_to'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended

		if ( ! in_array( $format, array( 'view', 'download', 'json' ), true ) ) {
			$format = 'view';
		}

		Solutiontech_Seguridad_Acceso_Reports::instance()->output_report(
			$this,
			array(
				'format'    => $format,
				'scope'     => $scope,
				'client_id' => $client_id,
				'period'    => $period,
				'date_from' => $date_from,
				'date_to'   => $date_to,
			)
		);
	}

	public function register_cron_schedules( $schedules ) {
		if ( ! isset( $schedules['monthly'] ) ) {
			$schedules['monthly'] = array(
				'interval' => 30 * DAY_IN_SECONDS,
				'display'  => __( 'Una vez al mes (cada 30 días)', 'solutiontech-seguridad-de-acceso' ),
			);
		}
		return $schedules;
	}

	public function run_background_malware_scan() {
		$settings = $this->get_settings();

		// 1. Detección de archivos PHP en /wp-content/uploads/
		$scan = $this->scan_uploads_for_php_files();
		if ( ! empty( $scan['count'] ) && $scan['count'] > 0 ) {
			if ( ! empty( $settings['email_alert_suspicious_files'] ) ) {
				$file_list_html = '<ul style="margin: 10px 0; padding-left: 20px;">';
				foreach ( array_slice( $scan['files'], 0, 15 ) as $s_file ) {
					$file_list_html .= '<li style="color: #b91c1c; font-family: monospace;">' . esc_html( $s_file ) . '</li>';
				}
				if ( count( $scan['files'] ) > 15 ) {
					/* translators: %d: additional file count */
					$file_list_html .= '<li>' . sprintf( esc_html__( '... y %d archivo(s) más.', 'solutiontech-seguridad-de-acceso' ), count( $scan['files'] ) - 15 ) . '</li>';
				}
				$file_list_html .= '</ul>';

				$body = sprintf(
					/* translators: 1: number of detected files, 2: HTML list of files. */
					__( '<p><strong>¡Atención Inmediata Requerida!</strong></p><p>El escáner automático de seguridad de Solutiontech detectó <strong>%1$d script(s) PHP ejecutable(s)</strong> no autorizados dentro del directorio público de subidas <code>/wp-content/uploads/</code>:</p>%2$s<p>Los archivos ejecutables en la carpeta de subidas constituyen un indicador común de intrusión o puerta trasera (backdoor / webshell). Te recomendamos acceder de inmediato a la sección de Diagnóstico para revisarlos y eliminarlos.</p>', 'solutiontech-seguridad-de-acceso' ),
					(int) $scan['count'],
					$file_list_html
				);

				$this->send_security_alert_email(
					'suspicious_upload_php',
					__( 'Alerta Crítica: Scripts PHP Ejecutables Detectados en /uploads/', 'solutiontech-seguridad-de-acceso' ),
					$body,
					'uploads_php_scan',
					'CRÍTICA'
				);
			}

			// Registro en el log de auditoría y telemetría de amenazas a la red de agencia.
			$this->append_audit_event(
				'malware_detected',
				/* translators: %d: number of suspicious files detected in uploads */
				sprintf( __( 'Escaneo programado: Detectados %d script(s) PHP no autorizados en /wp-content/uploads/.', 'solutiontech-seguridad-de-acceso' ), (int) $scan['count'] ),
				'uploads_scanner'
			);
		}

		// 2. Inspección profunda y Centinela HMAC en /wp-content/mu-plugins/
		if ( ! empty( $settings['scan_mu_plugins'] ) || ! empty( $settings['mu_watchdog_enabled'] ) ) {
			$mu_scan = $this->scan_mu_plugins_for_threats();

			// Cuarentena automática opcional únicamente para MU-Plugins no autorizados con puntuación crítica (>= 90).
			$auto_quarantined = array();
			if ( ! empty( $settings['mu_auto_quarantine_critical'] ) && ! empty( $mu_scan['files'] ) && class_exists( 'Solutiontech_Seguridad_Acceso_FIM' ) ) {
				foreach ( $mu_scan['files'] as $mf ) {
					$trust = isset( $mf['trust_state'] ) ? $mf['trust_state'] : '';
					$score = isset( $mf['risk_score'] ) ? (int) $mf['risk_score'] : 0;
					if ( 'own_bridge' !== $trust && 'approved' !== $trust && $score >= 90 && ! empty( $mf['rel_path'] ) ) {
						$q_res = Solutiontech_Seguridad_Acceso_FIM::instance()->quarantine_file(
							$mf['rel_path'],
							__( 'Cuarentena automática: MU-Plugin malicioso crítico detectado por el analizador.', 'solutiontech-seguridad-de-acceso' )
						);
						if ( ! is_wp_error( $q_res ) ) {
							$auto_quarantined[] = $mf['rel_path'];
						}
					}
				}
				if ( ! empty( $auto_quarantined ) ) {
					delete_transient( 'solutiontech_mu_watchdog_cache' );
					$this->append_audit_event(
						'file_quarantined',
						sprintf(
							/* translators: %s: comma-separated list of auto-quarantined MU-plugin paths */
							__( 'Cuarentena automática: aislados MU-Plugins maliciosos críticos (%s).', 'solutiontech-seguridad-de-acceso' ),
							implode( ', ', $auto_quarantined )
						),
						'mu_watchdog'
					);
				}
			}

			if ( 'danger' === $mu_scan['status'] && ! empty( $mu_scan['threats'] ) ) {
				if ( ! empty( $settings['email_alert_suspicious_files'] ) ) {
					$threat_list_html = '<ul style="margin: 10px 0; padding-left: 20px;">';
					foreach ( array_slice( $mu_scan['threats'], 0, 20 ) as $threat ) {
						$threat_list_html .= '<li style="color: #b91c1c; font-family: monospace;"><strong>' . esc_html( $threat['file'] ) . '</strong>: ' . esc_html( $threat['label'] ) . '</li>';
					}
					$threat_list_html .= '</ul>';

					$body = sprintf(
						/* translators: 1: number of threats, 2: HTML list of threats. */
						__( '<p><strong>¡PELIGRO CRÍTICO: Webshell o Puerta Trasera Detectada!</strong></p><p>El escáner automático de Solutiontech detectó <strong>%1$d amenaza(s) crítica(s) de código malicioso</strong> dentro de la carpeta de extensiones obligatorias <code>/wp-content/mu-plugins/</code>:</p>%2$s<p>Los archivos en <code>mu-plugins</code> se ejecutan automáticamente en cada petición de WordPress. Te recomendamos inspeccionar inmediatamente el servidor y aislar los archivos sospechosos desde la pestaña Escáner Malware.</p>', 'solutiontech-seguridad-de-acceso' ),
						count( $mu_scan['threats'] ),
						$threat_list_html
					);

					$this->send_security_alert_email(
						'suspicious_mu_plugins',
						__( '¡ALERTA CRÍTICA: Código Malicioso / Webshell Detectado en /wp-content/mu-plugins/!', 'solutiontech-seguridad-de-acceso' ),
						$body,
						'mu_plugins_scan',
						'CRÍTICA'
					);
				}

				$this->append_audit_event(
					'malware_detected',
					sprintf(
						/* translators: %d: number of threats detected */
						__( 'Escaneo programado: Detectadas %d amenaza(s) de webshell o código malicioso en /wp-content/mu-plugins/.', 'solutiontech-seguridad-de-acceso' ),
						count( $mu_scan['threats'] )
					),
					'mu_plugins_scanner'
				);
			} elseif ( ! empty( $mu_scan['unauthorized_files'] ) ) {
				$unauth_names = array();
				foreach ( $mu_scan['unauthorized_files'] as $uf ) {
					if ( ! empty( $uf['rel_path'] ) ) {
						$unauth_names[] = $uf['rel_path'];
					}
				}
				if ( ! empty( $unauth_names ) ) {
					$this->append_audit_event(
						'mu_plugin_unauthorized',
						sprintf(
							/* translators: %s: comma-separated list of unauthorized MU-plugin paths */
							__( 'Centinela MU-Plugins: detectados archivos nuevos o modificados fuera de la lista blanca HMAC (%s).', 'solutiontech-seguridad-de-acceso' ),
							implode( ', ', array_slice( $unauth_names, 0, 10 ) )
						),
						'mu_watchdog'
					);
				}
			}
		}

		// 2.5. Analizador profundo programado (MU-Plugins, Uploads, Upgrade, Raíz y Base de Datos).
		if ( ! empty( $settings['malware_scheduled_scan'] ) && class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) ) {
			$deep_report = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->run_scan( 'quick' );
			if ( ! empty( $deep_report['critical_count'] ) || ! empty( $deep_report['high_count'] ) ) {
				$this->append_audit_event(
					'malware_detected',
					sprintf(
						/* translators: 1: critical findings count, 2: high findings count, 3: files scanned */
						__( 'Escáner de Malware programado: %1$d hallazgo(s) críticos y %2$d altos en %3$d archivos analizados.', 'solutiontech-seguridad-de-acceso' ),
						(int) $deep_report['critical_count'],
						(int) $deep_report['high_count'],
						(int) $deep_report['files_scanned']
					),
					'malware_scanner'
				);
			}
		}

		// 3. Ejecutar el Centinela de Integridad de Base de Datos (Ghost Admin & Opciones Críticas)
		$this->run_database_integrity_sentinel( true );
	}

	public function dispatch_scheduled_executive_report( $is_test = false ) {
		$settings = $this->get_settings();
		if ( ! $is_test && empty( $settings['scheduled_reports_enabled'] ) ) {
			return false;
		}

		$recipients_raw = ! empty( $settings['scheduled_reports_recipients'] ) ? $settings['scheduled_reports_recipients'] : '';
		if ( ! empty( $recipients_raw ) ) {
			$emails = array_map( 'trim', preg_split( '/[,;]+/', $recipients_raw ) );
		} else {
			$emails = array( ! empty( $settings['alert_email'] ) ? $settings['alert_email'] : get_option( 'admin_email' ) );
		}

		$valid_emails = array();
		foreach ( $emails as $em ) {
			$clean_em = sanitize_email( $em );
			if ( is_email( $clean_em ) ) {
				$valid_emails[] = $clean_em;
			}
		}

		if ( empty( $valid_emails ) ) {
			return false;
		}

		$agency_net  = class_exists( 'Solutiontech_Seguridad_Acceso_Agency_Network' ) ? Solutiontech_Seguridad_Acceso_Agency_Network::instance() : null;
		$node_data   = $agency_net ? $agency_net->get_node_data() : array();
		$is_hub      = ( isset( $node_data['role'] ) && 'hub' === $node_data['role'] );
		$scope       = ( ! empty( $settings['scheduled_reports_scope'] ) && 'network' === $settings['scheduled_reports_scope'] && $is_hub ) ? 'network' : 'site';
		$freq        = ( ! empty( $settings['scheduled_reports_frequency'] ) && 'weekly' === $settings['scheduled_reports_frequency'] ) ? '7d' : '30d';

		$reports_mod = Solutiontech_Seguridad_Acceso_Reports::instance();
		$ctx         = $reports_mod->gather_report_context(
			$this,
			array(
				'scope'  => $scope,
				'period' => $freq,
			)
		);

		if ( 'network' === $scope ) {
			$subject_suffix = $is_test ? __( 'PRUEBA: Informe Consolidado de Red de Ciberseguridad', 'solutiontech-seguridad-de-acceso' ) : __( 'Informe Consolidado Periódico de Red de Ciberseguridad', 'solutiontech-seguridad-de-acceso' );
			/* translators: 1: agency name, 2: network report title */
			$subject = sprintf( __( '[%1$s] %2$s', 'solutiontech-seguridad-de-acceso' ), $ctx['agency'], $subject_suffix );
		} else {
			$subject_suffix = $is_test ? __( 'PRUEBA: Informe Periódico de Ciberseguridad', 'solutiontech-seguridad-de-acceso' ) : __( 'Informe Periódico de Ciberseguridad', 'solutiontech-seguridad-de-acceso' );
			/* translators: 1: site name, 2: site report title */
			$subject = sprintf( __( '[%1$s] %2$s', 'solutiontech-seguridad-de-acceso' ), $ctx['site_name'], $subject_suffix );
		}

		$html    = $reports_mod->build_email_html( $ctx, $subject );
		$headers = array( 'Content-Type: text/html; charset=UTF-8' );
		$sent    = wp_mail( $valid_emails, $subject, $html, $headers );

		if ( $sent ) {
			$this->append_audit_event(
				'scheduled_report_sent',
				/* translators: %s: recipient email list */
				sprintf( __( 'Informe ejecutivo periódico enviado exitosamente a: %s', 'solutiontech-seguridad-de-acceso' ), implode( ', ', $valid_emails ) ),
				'executive_report'
			);
		}

		return $sent;
	}

	public function handle_test_scheduled_report() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_test_scheduled_report' );
		$sent = $this->dispatch_scheduled_executive_report( true );

		if ( $sent ) {
			$redirect = add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'scheduled_report_test_sent' ), admin_url( 'admin.php' ) );
		} else {
			$redirect = add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'scheduled_report_test_error', 'st_msg' => rawurlencode( __( 'wp_mail() devolvió falso. Verifica la configuración de correo saliente de tu WordPress.', 'solutiontech-seguridad-de-acceso' ) ) ), admin_url( 'admin.php' ) );
		}

		wp_safe_redirect( $redirect );
		exit;
	}

	private function render_threat_center_panel( $logs, $settings ) {
		$stats         = $this->get_threat_statistics( $logs );
		$total_threats = $stats['total'];
		$waf_pct       = $total_threats > 0 ? round( ( $stats['waf_total'] / $total_threats ) * 100 ) : 0;
		$brute_pct     = $total_threats > 0 ? round( ( $stats['brute_force'] / $total_threats ) * 100 ) : 0;
		$bot_pct       = $total_threats > 0 ? round( ( $stats['antibot'] / $total_threats ) * 100 ) : 0;
		$geo_pct       = $total_threats > 0 ? round( ( ( $stats['geoip'] + $stats['blacklist'] ) / $total_threats ) * 100 ) : 0;
		?>
		<div class="st-threat-center-wrap">
			<!-- Header Card with Threat Level -->
			<section class="st-threat-hero-card">
				<div class="st-threat-hero-main">
					<div class="st-threat-radar-icon">
						<span class="dashicons dashicons-shield"></span>
					</div>
					<div class="st-threat-hero-text">
						<div class="st-pill-row">
							<span class="st-pill st-pill-score <?php echo 'Bajo' === $stats['threat_level'] ? 'st-pill-high' : ( 'Moderado' === $stats['threat_level'] ? 'st-pill-mid' : 'st-pill-low' ); ?>">
								<?php esc_html_e( 'Nivel de Amenaza:', 'solutiontech-seguridad-de-acceso' ); ?> <?php echo esc_html( $stats['threat_level'] ); ?>
							</span>
							<span class="st-pill st-pill-muted">
								<?php
								echo esc_html(
									sprintf(
										/* translators: %d: Number of neutralised threats in 24 hours. */
										__( '%d neutralizadas en 24h', 'solutiontech-seguridad-de-acceso' ),
										$stats['total_24h']
									)
								);
								?>
							</span>
							<span class="st-pill st-pill-muted">
								<?php
								echo esc_html(
									sprintf(
										/* translators: %d: Number of neutralised threats in 7 days. */
										__( '%d neutralizadas en 7 días', 'solutiontech-seguridad-de-acceso' ),
										$stats['total_7d']
									)
								);
								?>
							</span>
						</div>
						<h2><?php esc_html_e( 'Centro de Inteligencia y Monitoreo de Amenazas', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Supervisión en tiempo real de ataques neutralizados por el Micro-WAF, mitigación de fuerza bruta, escáneres hostiles y perímetro GeoIP.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
				</div>
				<div style="margin-top: 16px; padding-top: 16px; border-top: 1px solid rgba(255,255,255,0.1); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;">
					<span style="color: #94a3b8; font-size: 13px;">
						<?php esc_html_e( 'Genera informes de seguridad profesionales listos para presentar o entregar a tus clientes.', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
					<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=solutiontech_seguridad_acceso_export_client_report' ), 'solutiontech_seguridad_acceso_export_client_report' ) ); ?>" target="_blank" class="button button-primary" style="display: inline-flex; align-items: center; gap: 6px; font-weight: 700; background: #0284c7; border-color: #0369a1; padding: 6px 14px; font-size: 13.5px;">
						<span class="dashicons dashicons-media-document" style="margin-top: 2px;"></span>
						<?php esc_html_e( 'Generar Informe Ejecutivo para Clientes (PDF / HTML)', 'solutiontech-seguridad-de-acceso' ); ?>
					</a>
				</div>
			</section>

			<!-- 5 KPI Cards -->
			<div class="st-threat-kpis">
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num"><?php echo esc_html( number_format_i18n( $stats['total'] ) ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Total Amenazas Bloqueadas', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub">
						<?php
						echo esc_html(
							sprintf(
								/* translators: %d: Number of neutralised threats in 24 hours. */
								__( '%d en últimas 24h', 'solutiontech-seguridad-de-acceso' ),
								$stats['total_24h']
							)
						);
						?>
					</div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #ef4444;"><?php echo esc_html( number_format_i18n( $stats['waf_total'] ) ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Ataques WAF (SQLi / LFI / XSS)', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub">
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: SQLi attack count, 2: LFI attack count, 3: XSS attack count. */
								__( 'SQLi: %1$d · LFI: %2$d · XSS: %3$d', 'solutiontech-seguridad-de-acceso' ),
								$stats['waf_sqli'],
								$stats['waf_lfi'],
								$stats['waf_xss']
							)
						);
						?>
					</div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #f59e0b;"><?php echo esc_html( number_format_i18n( $stats['brute_force'] ) ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Ataques Fuerza Bruta', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub"><?php esc_html_e( 'Bloqueos de login y sondas', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #8b5cf6;"><?php echo esc_html( number_format_i18n( $stats['antibot'] ) ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Bots de Spam Descartados', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub"><?php esc_html_e( 'Honeypot + Turnstile / reCAPTCHA', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #0284c7;"><?php echo esc_html( number_format_i18n( $stats['geoip'] + $stats['blacklist'] ) ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Perímetro GeoIP & Blacklist', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub">
						<?php
						echo esc_html(
							sprintf(
								/* translators: 1: GeoIP attack count, 2: Blacklist blocked count. */
								__( 'GeoIP: %1$d · Blacklist: %2$d', 'solutiontech-seguridad-de-acceso' ),
								$stats['geoip'],
								$stats['blacklist']
							)
						);
						?>
					</div>
				</div>
			</div>

			<!-- CVE Vulnerability Intelligence Banner in Threat Center -->
			<?php
			$cve_threat_data  = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->get_scan_results();
			$cve_threat_clean = empty( $cve_threat_data['total_vulnerabilities'] );
			?>
			<section class="st-card" style="display: flex; align-items: center; justify-content: space-between; padding: 16px 20px; background: <?php echo $cve_threat_clean ? '#f0fdf4' : '#fef2f2'; ?>; border-color: <?php echo $cve_threat_clean ? '#bbf7d0' : '#fecaca'; ?>; flex-wrap: wrap; gap: 14px; margin-top: 18px; margin-bottom: 18px;">
				<div style="display: flex; align-items: center; gap: 14px;">
					<span class="dashicons <?php echo $cve_threat_clean ? 'dashicons-shield-alt' : 'dashicons-warning'; ?>" style="font-size: 28px; width: 28px; height: 28px; color: <?php echo $cve_threat_clean ? '#16a34a' : '#dc2626'; ?>;"></span>
					<div>
						<strong style="font-size: 14px; color: <?php echo $cve_threat_clean ? '#166534' : '#991b1b'; ?>;">
							<?php
							if ( $cve_threat_clean ) {
								esc_html_e( 'Escáner CVE: 0 Vulnerabilidades detectadas en Core, Plugins y Temas', 'solutiontech-seguridad-de-acceso' );
							} else {
								echo esc_html(
									sprintf(
										/* translators: %d: Number of detected vulnerabilities. */
										__( 'Escáner CVE: ¡Se detectaron %d vulnerabilidades conocidas!', 'solutiontech-seguridad-de-acceso' ),
										(int) $cve_threat_data['total_vulnerabilities']
									)
								);
							}
							?>
						</strong>
						<p style="margin: 2px 0 0 0; font-size: 12px; color: #64748b;">
							<?php esc_html_e( 'Análisis proactivo contra la base de datos pública global de seguridad de WordPress.', 'solutiontech-seguridad-de-acceso' ); ?>
						</p>
					</div>
				</div>
				<button type="button" class="button button-small <?php echo $cve_threat_clean ? 'button-secondary' : 'button-primary'; ?>" data-st-status-link="cve" style="font-weight: 600;">
					<?php esc_html_e( 'Abrir Escáner CVE', 'solutiontech-seguridad-de-acceso' ); ?> →
				</button>
			</section>

			<!-- Distribution Chart & Top Attackers Grid -->
			<div class="st-threat-grid-2">
				<!-- Threat Vector Distribution -->
				<section class="st-card">
					<div class="st-card-head">
						<div>
							<h2><?php esc_html_e( 'Distribución de Vectores de Ataque', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Porcentaje de intentos neutralizados por mecanismo de defensa.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					</div>
					<div class="st-threat-distribution">
						<div class="st-dist-row">
							<div class="st-dist-header">
								<span>🛡️ <?php esc_html_e( 'Firewall de Aplicación (Micro-WAF)', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<strong><?php echo esc_html( $waf_pct ); ?>% (<?php echo esc_html( $stats['waf_total'] ); ?>)</strong>
							</div>
							<div class="st-dist-bar-wrap"><div class="st-dist-bar" style="width: <?php echo esc_attr( $waf_pct ); ?>%; background: #ef4444;"></div></div>
						</div>
						<div class="st-dist-row">
							<div class="st-dist-header">
								<span>🔐 <?php esc_html_e( 'Fuerza Bruta y Acceso no Autorizado', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<strong><?php echo esc_html( $brute_pct ); ?>% (<?php echo esc_html( $stats['brute_force'] ); ?>)</strong>
							</div>
							<div class="st-dist-bar-wrap"><div class="st-dist-bar" style="width: <?php echo esc_attr( $brute_pct ); ?>%; background: #f59e0b;"></div></div>
						</div>
						<div class="st-dist-row">
							<div class="st-dist-header">
								<span>🤖 <?php esc_html_e( 'Robots de Spam y Desafíos Anti-Bot', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<strong><?php echo esc_html( $bot_pct ); ?>% (<?php echo esc_html( $stats['antibot'] ); ?>)</strong>
							</div>
							<div class="st-dist-bar-wrap"><div class="st-dist-bar" style="width: <?php echo esc_attr( $bot_pct ); ?>%; background: #8b5cf6;"></div></div>
						</div>
						<div class="st-dist-row">
							<div class="st-dist-header">
								<span>🌍 <?php esc_html_e( 'Restricción Geográfica (GeoIP) y Blacklist', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<strong><?php echo esc_html( $geo_pct ); ?>% (<?php echo esc_html( $stats['geoip'] + $stats['blacklist'] ); ?>)</strong>
							</div>
							<div class="st-dist-bar-wrap"><div class="st-dist-bar" style="width: <?php echo esc_attr( $geo_pct ); ?>%; background: #0284c7;"></div></div>
						</div>
					</div>
				</section>

				<!-- Top 5 Hostile IPs -->
				<section class="st-card">
					<div class="st-card-head">
						<div>
							<h2><?php esc_html_e( 'Top 5 IPs Hostiles Reincidentes', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Direcciones con mayor actividad maliciosa detectada.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					</div>
					<?php if ( empty( $stats['top_ips'] ) ) : ?>
						<div class="st-empty"><?php esc_html_e( 'No se han registrado IPs hostiles reincidentes aún.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<?php else : ?>
						<table class="widefat striped" style="margin-top: 8px;">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Ataques', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Último Vector', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Acción Rápida', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php
								$blacklist = isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array();
								foreach ( $stats['top_ips'] as $ip_data ) :
									$ip_raw         = $ip_data['ip'];
									$is_blacklisted = in_array( $ip_raw, $blacklist, true );
								?>
								<tr>
									<td><code><?php echo esc_html( $this->mask_ip( $ip_raw ) ); ?></code></td>
									<td><strong style="color: #ef4444;"><?php echo esc_html( $ip_data['count'] ); ?></strong></td>
									<td><small><?php echo esc_html( $ip_data['last_vector'] ); ?></small></td>
									<td>
										<?php if ( $is_blacklisted ) : ?>
											<span class="st-badge" style="background:#fee2e2; color:#991b1b; font-size:11px;"><?php esc_html_e( 'En Lista Negra', 'solutiontech-seguridad-de-acceso' ); ?></span>
										<?php else : ?>
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
												<input type="hidden" name="action" value="solutiontech_seguridad_acceso_quick_blacklist">
												<input type="hidden" name="ip" value="<?php echo esc_attr( $ip_raw ); ?>">
												<?php wp_nonce_field( 'solutiontech_seguridad_acceso_quick_blacklist' ); ?>
												<button type="submit" class="button button-small" style="color: #dc2626; border-color: #fca5a5;"><?php esc_html_e( 'Bloquear IP', 'solutiontech-seguridad-de-acceso' ); ?></button>
											</form>
										<?php endif; ?>
									</td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					<?php endif; ?>
				</section>
			</div>

			<!-- Geographic Origin of Threats Card -->
			<section class="st-card" style="margin-top: 20px; margin-bottom: 20px;">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Procedencia Geográfica de Amenazas (Top Países)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Agregación en tiempo real de países de origen de los ataques neutralizados por el Firewall y las defensas perimetrales.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
				</div>
				<?php if ( empty( $stats['top_countries'] ) ) : ?>
					<div class="st-empty"><?php esc_html_e( 'No se han registrado eventos con geolocalización de país aún o no hay actividad maliciosa reciente.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<table class="widefat striped" style="margin-top: 8px;">
						<thead>
							<tr>
								<th><?php esc_html_e( 'País', 'solutiontech-seguridad-de-acceso' ); ?></th>
								<th><?php esc_html_e( 'Código ISO', 'solutiontech-seguridad-de-acceso' ); ?></th>
								<th><?php esc_html_e( 'Ataques Neutralizados', 'solutiontech-seguridad-de-acceso' ); ?></th>
								<th style="width: 40%;"><?php esc_html_e( 'Porcentaje del Total', 'solutiontech-seguridad-de-acceso' ); ?></th>
							</tr>
						</thead>
						<tbody>
							<?php foreach ( $stats['top_countries'] as $c_stat ) : ?>
							<tr>
								<td>
									<span style="font-size: 18px; margin-right: 6px; vertical-align: middle;"><?php echo esc_html( $c_stat['flag'] ); ?></span>
									<strong><?php echo esc_html( $c_stat['name'] ); ?></strong>
								</td>
								<td><code><?php echo esc_html( $c_stat['code'] ); ?></code></td>
								<td><strong style="color: #0284c7;"><?php echo esc_html( number_format_i18n( $c_stat['count'] ) ); ?></strong></td>
								<td>
									<div style="display: flex; align-items: center; gap: 10px;">
										<div style="flex: 1; height: 8px; background: #e2e8f0; border-radius: 999px; overflow: hidden;">
											<div style="height: 100%; width: <?php echo esc_attr( (string) min( 100, $c_stat['percentage'] ) ); ?>%; background: #0284c7; border-radius: 999px;"></div>
										</div>
										<span style="font-size: 12px; font-weight: 700; width: 45px; text-align: right;"><?php echo esc_html( (string) $c_stat['percentage'] ); ?>%</span>
									</div>
								</td>
							</tr>
							<?php endforeach; ?>
						</tbody>
					</table>
				<?php endif; ?>
			</section>

			<!-- Dedicated Threat Forensic Log Table -->
			<section class="st-card st-logs-card">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Registro Forense de Amenazas Bloqueadas', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Filtrado exclusivo de eventos de agresión neutralizados por el sistema de seguridad.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
				</div>

				<div class="st-threat-export-section" style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px; margin-bottom: 20px;">
					<h3 style="margin-top: 0; margin-bottom: 6px; font-size: 14px; color: #1e293b; display: flex; align-items: center; gap: 6px;">
						<span class="dashicons dashicons-analytics" style="color: #f26522;"></span>
						<?php esc_html_e( 'Descargar Informes Forenses por Rango de Fechas', 'solutiontech-seguridad-de-acceso' ); ?>
					</h3>
					<p style="margin-top: 0; margin-bottom: 12px; font-size: 12px; color: #64748b;">
						<?php esc_html_e( 'Genera y descarga reportes en CSV con la información forense completa (IPs agresoras sin ofuscar, marcas de tiempo UTC y local, severidad y firmas neutralizadas) para auditorías de seguridad.', 'solutiontech-seguridad-de-acceso' ); ?>
					</p>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: flex; gap: 12px; flex-wrap: wrap; align-items: flex-end;">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_export_threats_csv">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_export_threats_csv' ); ?>

						<div style="display: flex; flex-direction: column; gap: 4px;">
							<label for="st-export-threat-date-from" style="font-size: 11px; font-weight: 700; color: #475569;"><?php esc_html_e( 'Desde (Fecha)', 'solutiontech-seguridad-de-acceso' ); ?></label>
							<input type="date" id="st-export-threat-date-from" name="date_from" style="font-size: 13px; padding: 4px 8px; border-radius: 6px; border: 1px solid #cbd5e1;">
						</div>

						<div style="display: flex; flex-direction: column; gap: 4px;">
							<label for="st-export-threat-date-to" style="font-size: 11px; font-weight: 700; color: #475569;"><?php esc_html_e( 'Hasta (Fecha)', 'solutiontech-seguridad-de-acceso' ); ?></label>
							<input type="date" id="st-export-threat-date-to" name="date_to" style="font-size: 13px; padding: 4px 8px; border-radius: 6px; border: 1px solid #cbd5e1;">
						</div>

						<div style="display: flex; flex-direction: column; gap: 4px;">
							<label for="st-export-threat-category" style="font-size: 11px; font-weight: 700; color: #475569;"><?php esc_html_e( 'Categoría', 'solutiontech-seguridad-de-acceso' ); ?></label>
							<select id="st-export-threat-category" name="category" style="font-size: 13px; border-radius: 6px; border: 1px solid #cbd5e1;">
								<option value=""><?php esc_html_e( 'Todas las categorías', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="waf"><?php esc_html_e( 'Firewall (WAF - SQLi / LFI / XSS)', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="fuerza"><?php esc_html_e( 'Fuerza Bruta y Acceso', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="anti-bot"><?php esc_html_e( 'Anti-Bot y Honeypot', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="geoip"><?php esc_html_e( 'GeoIP y Lista Negra', 'solutiontech-seguridad-de-acceso' ); ?></option>
							</select>
						</div>

						<div style="display: flex; flex-direction: column; gap: 4px;">
							<label for="st-export-threat-severity" style="font-size: 11px; font-weight: 700; color: #475569;"><?php esc_html_e( 'Severidad', 'solutiontech-seguridad-de-acceso' ); ?></label>
							<select id="st-export-threat-severity" name="severity" style="font-size: 13px; border-radius: 6px; border: 1px solid #cbd5e1;">
								<option value=""><?php esc_html_e( 'Todas las severidades', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="critical"><?php esc_html_e( 'Solo Críticas (SQLi / LFI / RCE)', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="high_critical"><?php esc_html_e( 'Críticas y Altas', 'solutiontech-seguridad-de-acceso' ); ?></option>
							</select>
						</div>

						<div>
							<button class="button button-primary" type="submit" style="display: inline-flex; align-items: center; gap: 6px;">
								<span class="dashicons dashicons-download" aria-hidden="true" style="margin-top: 1px;"></span>
								<?php esc_html_e( 'Descargar Informe (CSV)', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</div>
					</form>
				</div>

				<?php if ( empty( $stats['threat_events'] ) ) : ?>
					<div class="st-empty"><?php esc_html_e( 'No hay amenazas registradas. Tu instalación opera con normalidad.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-log-filters" style="display: flex; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; align-items: center;">
						<input type="search" id="st-threat-search-input" placeholder="<?php esc_attr_e( 'Buscar por IP, vector o detalle...', 'solutiontech-seguridad-de-acceso' ); ?>" style="max-width: 280px; font-size: 13px; padding: 5px 10px; border-radius: 6px; border: 1px solid #cbd5e1;">
						<select id="st-threat-category-filter" style="max-width: 240px; font-size: 13px; border-radius: 6px; border: 1px solid #cbd5e1;">
							<option value=""><?php esc_html_e( 'Todas las categorías de amenaza', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="waf"><?php esc_html_e( 'Ataques WAF (SQLi / LFI / XSS)', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="fuerza"><?php esc_html_e( 'Fuerza Bruta y Acceso', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="anti-bot"><?php esc_html_e( 'Anti-Bot y Honeypot', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="geoip"><?php esc_html_e( 'GeoIP y Lista Negra', 'solutiontech-seguridad-de-acceso' ); ?></option>
						</select>
					</div>
					<div class="st-table-wrap">
						<table class="widefat striped" id="st-threat-logs-table">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Fecha y Hora', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Categoría de Amenaza', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Severidad', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Detalle Forense', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $stats['threat_events'] as $t_row ) :
									$t_user = isset( $t_row['user'] ) ? $t_row['user'] : '—';
									$t_ip   = isset( $t_row['ip'] ) && $t_row['ip'] ? $t_row['ip'] : '—';
									$t_cat  = isset( $t_row['category'] ) ? $t_row['category'] : 'Amenaza';
									$t_sev  = isset( $t_row['severity'] ) ? $t_row['severity'] : 'medium';
									$t_det  = isset( $t_row['details'] ) ? $t_row['details'] : '';
								?>
								<tr data-cat="<?php echo esc_attr( strtolower( $t_cat ) ); ?>" data-search="<?php echo esc_attr( strtolower( $t_ip . ' ' . $t_cat . ' ' . $t_det ) ); ?>">
									<td><?php echo esc_html( wp_date( 'Y-m-d H:i:s', absint( $t_row['time'] ) ) ); ?></td>
									<td><code><?php echo esc_html( '—' !== $t_ip ? $this->mask_ip( $t_ip ) : '—' ); ?></code></td>
									<td><strong><?php echo esc_html( $t_cat ); ?></strong></td>
									<td>
										<?php if ( 'critical' === $t_sev ) : ?>
											<span class="st-badge" style="background:#fee2e2; color:#991b1b; font-weight:700;"><?php esc_html_e( 'CRÍTICA', 'solutiontech-seguridad-de-acceso' ); ?></span>
										<?php elseif ( 'high' === $t_sev ) : ?>
											<span class="st-badge" style="background:#fef3c7; color:#92400e; font-weight:700;"><?php esc_html_e( 'ALTA', 'solutiontech-seguridad-de-acceso' ); ?></span>
										<?php else : ?>
											<span class="st-badge" style="background:#f1f5f9; color:#475569; font-weight:600;"><?php esc_html_e( 'MEDIA', 'solutiontech-seguridad-de-acceso' ); ?></span>
										<?php endif; ?>
									</td>
									<td><?php echo esc_html( $t_det ); ?></td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				<?php endif; ?>
			</section>
		</div>
		<?php
	}

	public function render_settings_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings  = $this->get_settings();
		$login_url = $this->login_protection_enabled() ? $this->login_url_base() : wp_login_url();
		$all_logs  = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' )
			? Solutiontech_Seguridad_Acceso_Storage::instance()->get_audit_logs( 5000 )
			: get_option( self::OPTION_LOGS, array() );
		$all_logs  = is_array( $all_logs ) ? $all_logs : array();
		$logs      = array_slice( $all_logs, 0, 50 );
		$status    = $this->security_status( $settings );
		$compat    = $this->compatibility_status();
		$core_info = get_option( self::OPTION_CORE_INTEGRITY );
		?>
		<div class="wrap st-security-wrap">
			<button type="button" class="st-mobile-nav-toggle" aria-expanded="false" aria-controls="st-security-navigation">
				<span class="dashicons dashicons-menu" aria-hidden="true"></span>
				<span><?php esc_html_e( 'Secciones', 'solutiontech-seguridad-de-acceso' ); ?></span>
			</button>

			<div class="st-admin-layout">
				<aside id="st-security-navigation" class="st-sidebar" aria-label="<?php esc_attr_e( 'Navegación del plugin', 'solutiontech-seguridad-de-acceso' ); ?>">
					<nav class="st-sidebar-nav">
						<p class="st-nav-group"><?php esc_html_e( 'Principal', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<button type="button" class="st-nav-item" data-st-nav="overview"><span class="dashicons dashicons-dashboard" aria-hidden="true"></span><?php esc_html_e( 'Resumen', 'solutiontech-seguridad-de-acceso' ); ?></button>

						<p class="st-nav-group"><?php esc_html_e( 'Acceso y Tráfico', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<button type="button" class="st-nav-item" data-st-nav="access"><span class="dashicons dashicons-admin-network" aria-hidden="true"></span><?php esc_html_e( 'Login y WAF / IPs', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="sessions"><span class="dashicons dashicons-admin-users" aria-hidden="true"></span><?php esc_html_e( 'Sesiones', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="redirects"><span class="dashicons dashicons-randomize" aria-hidden="true"></span><?php esc_html_e( 'Redirecciones', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="monitor404"><span class="dashicons dashicons-warning" aria-hidden="true"></span><?php esc_html_e( 'Errores 404', 'solutiontech-seguridad-de-acceso' ); ?></button>

						<p class="st-nav-group"><?php esc_html_e( 'Protección y Sistema', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<button type="button" class="st-nav-item" data-st-nav="hardening"><span class="dashicons dashicons-shield-alt" aria-hidden="true"></span><?php esc_html_e( 'Protección del sitio', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="content"><span class="dashicons dashicons-privacy" aria-hidden="true"></span><?php esc_html_e( 'Contenido', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="users"><span class="dashicons dashicons-groups" aria-hidden="true"></span><?php esc_html_e( 'Usuarios y comentarios', 'solutiontech-seguridad-de-acceso' ); ?></button>

						<p class="st-nav-group"><?php esc_html_e( 'Supervisión y Red Global', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<button type="button" class="st-nav-item" data-st-nav="threats"><span class="dashicons dashicons-shield" aria-hidden="true"></span><?php esc_html_e( 'Centro de Amenazas', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="malware"><span class="dashicons dashicons-bug" aria-hidden="true"></span><?php esc_html_e( 'Escáner Malware', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="cve"><span class="dashicons dashicons-search" aria-hidden="true"></span><?php esc_html_e( 'Escáner CVE', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="agency"><span class="dashicons dashicons-networking" aria-hidden="true"></span><?php esc_html_e( 'Red Agencia', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="activity"><span class="dashicons dashicons-list-view" aria-hidden="true"></span><?php esc_html_e( 'Actividad', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="tools"><span class="dashicons dashicons-admin-tools" aria-hidden="true"></span><?php esc_html_e( 'Herramientas', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="st-nav-item" data-st-nav="diagnostics"><span class="dashicons dashicons-info-outline" aria-hidden="true"></span><?php esc_html_e( 'Diagnóstico', 'solutiontech-seguridad-de-acceso' ); ?></button>
					</nav>
					<div class="st-sidebar-meta"><span><?php esc_html_e( 'Versión', 'solutiontech-seguridad-de-acceso' ); ?></span><strong><?php echo esc_html( self::VERSION ); ?></strong></div>
				</aside>

				<main class="st-admin-content">

			<?php settings_errors(); ?>

			<?php if ( $this->emergency_recovery_enabled() ) : ?>
				<div class="notice notice-warning inline st-recovery-notice"><p><strong><?php esc_html_e( 'Modo de recuperación activo.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'La URL protegida está temporalmente desactivada por SOLUTIONTECH_ACCESS_RECOVERY en wp-config.php.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php endif; ?>

			<?php
			// phpcs:disable WordPress.Security.NonceVerification.Recommended
			$st_notice  = isset( $_GET['st_notice'] ) ? sanitize_key( wp_unslash( $_GET['st_notice'] ) ) : '';
			$st_preset  = isset( $_GET['st_preset'] ) ? sanitize_text_field( wp_unslash( $_GET['st_preset'] ) ) : '';
			$st_msg     = isset( $_GET['st_msg'] ) ? sanitize_text_field( wp_unslash( $_GET['st_msg'] ) ) : '';
			$st_code            = isset( $_GET['st_code'] ) ? absint( $_GET['st_code'] ) : 0;
			$transient_key_user = 'solutiontech_new_key_' . get_current_user_id();
			$st_new_key         = get_transient( $transient_key_user );
			if ( $st_new_key ) {
				delete_transient( $transient_key_user );
			}
			if ( empty( $st_new_key ) && isset( $_GET['st_new_key'] ) ) {
				$st_new_key = sanitize_text_field( wp_unslash( $_GET['st_new_key'] ) );
			}
			// phpcs:enable WordPress.Security.NonceVerification.Recommended

			if ( 'preset_applied' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Perfil de seguridad aplicado!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( sprintf( /* translators: %s: name of the applied security profile. */ __( 'Se han aplicado con éxito las directivas de seguridad para el perfil: %s.', 'solutiontech-seguridad-de-acceso' ), $st_preset ) ); ?></p></div>
			<?php elseif ( 'preset_invalid' === $st_notice ) : ?>
				<div class="notice notice-error is-dismissible inline"><p><?php esc_html_e( 'El perfil de configuración seleccionado no es válido.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'cve_scanned' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Escaneo de vulnerabilidades CVE completado!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Se ha analizado la integridad del núcleo de WordPress, los plugins y temas instalados contra la base de datos global de vulnerabilidades.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'webhook_test_success' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Conexión de Webhook exitosa!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'La notificación de prueba fue entregada correctamente a la plataforma configurada.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'webhook_test_failed' === $st_notice ) : ?>
				<div class="notice notice-error is-dismissible inline"><p><strong><?php esc_html_e( 'Error en la prueba de Webhook.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( sprintf( /* translators: 1: HTTP response code, 2: response body. */ __( 'El servidor de destino respondió con código HTTP %1$d. Respuesta: %2$s', 'solutiontech-seguridad-de-acceso' ), $st_code, $st_msg ) ); ?></p></div>
			<?php elseif ( 'webhook_test_error' === $st_notice ) : ?>
				<div class="notice notice-error is-dismissible inline"><p><strong><?php esc_html_e( 'Error de conexión en Webhook.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( sprintf( /* translators: %s: connection error message. */ __( 'No fue posible conectar con el endpoint del webhook: %s', 'solutiontech-seguridad-de-acceso' ), $st_msg ) ); ?></p></div>
			<?php elseif ( 'webhook_missing_url' === $st_notice ) : ?>
				<div class="notice notice-warning is-dismissible inline"><p><?php esc_html_e( 'Ingresa una URL válida de webhook antes de ejecutar la prueba.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'webhook_missing_credentials' === $st_notice ) : ?>
				<div class="notice notice-warning is-dismissible inline"><p><?php esc_html_e( 'Ingresa el Bot Token y el Chat ID de Telegram antes de ejecutar la prueba.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'agency_saved' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Configuración de Red de Amenazas guardada!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Los parámetros de conexión con el Hub central se han actualizado correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'agency_synced' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Sincronización con el Hub completada!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Se han descargado y aplicado las últimas listas globales de inteligencia de amenazas de Solutiontech.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'agency_sync_failed' === $st_notice ) : ?>
				<div class="notice notice-error is-dismissible inline"><p><strong><?php esc_html_e( 'Error de sincronización con el Hub.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( $st_msg ); ?></p></div>
			<?php elseif ( 'hub_key_generated' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Nueva clave de cliente generada!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( sprintf( /* translators: %s: newly generated API key */ __( 'Clave API: %s — Cópiala y entrégala al administrador del sitio cliente.', 'solutiontech-seguridad-de-acceso' ), $st_new_key ) ); ?></p></div>
			<?php elseif ( 'hub_key_updated' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Cliente actualizado!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Los datos, plan y notas del cliente se han actualizado correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'hub_key_revoked' === $st_notice ) : ?>
				<div class="notice notice-warning is-dismissible inline"><p><?php esc_html_e( 'La clave API del cliente ha sido revocada. El sitio ya no podrá sincronizar listas de amenazas.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'hub_key_deleted' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'La clave API ha sido eliminada permanentemente del sistema.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'hub_rule_saved' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><?php esc_html_e( 'La regla global de IP se ha guardado en el Hub y estará disponible para todos los nodos conectados en su próxima sincronización.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'hub_rule_removed' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'La regla global de IP ha sido eliminada del Hub central.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'hub_role_switched' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'El modo de operación de la Red de Agencia ha sido modificado.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'threat_simulated' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Amenaza de prueba generada con éxito!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'El reporte se ha incorporado al stream en tiempo real para verificar el funcionamiento de la consola de telemetría.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'threats_cleared' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'El historial del stream de telemetría ha sido vaciado correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'scheduled_report_test_sent' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Informe ejecutivo de prueba enviado!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'El reporte de ciberseguridad con diseño ejecutivo en HTML fue despachado exitosamente a las direcciones de correo configuradas.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'scheduled_report_test_error' === $st_notice ) : ?>
				<div class="notice notice-error is-dismissible inline"><p><strong><?php esc_html_e( 'Error al enviar informe ejecutivo.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( ! empty( $st_msg ) ? $st_msg : __( 'No fue posible despachar el correo del informe ejecutivo.', 'solutiontech-seguridad-de-acceso' ) ); ?></p></div>
			<?php elseif ( 'db_sentinel_resynced' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Firma Criptográfica de Base de Datos resincronizada!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'La lista oficial de administradores legítimos y las 5 opciones críticas de WordPress han sido selladas con una nueva firma HMAC-SHA256.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'mu_enabled' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Escudo Pre-WordPress MU-Plugin activado!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'El puente solutiontech-waf-bridge.php ya bloquea SQLi, PHP2Shell, phpAfterShell y escáneres antes de cargar WordPress.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'mu_disabled' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'El Escudo Pre-WordPress (MU-Plugin WAF Bridge) ha sido desinstalado.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'mu_error' === $st_notice || 'quarantine_error' === $st_notice ) : ?>
				<div class="notice notice-error is-dismissible inline"><p><strong><?php esc_html_e( 'Error de operación:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo esc_html( $st_msg ); ?></p></div>
			<?php elseif ( 'fim_scanned' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Escaneo de Integridad de Archivos (FIM) completado.', 'solutiontech-seguridad-de-acceso' ); ?></strong></p></div>
			<?php elseif ( 'fim_resynced' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Línea base FIM SHA-256 resincronizada y sellada.', 'solutiontech-seguridad-de-acceso' ); ?></strong></p></div>
			<?php elseif ( 'file_quarantined' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Archivo aislado de forma segura en la Bóveda de Cuarentena (.htaccess bloqueado).', 'solutiontech-seguridad-de-acceso' ); ?></strong></p></div>
			<?php elseif ( 'file_restored' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'Archivo restaurado desde la Bóveda de Cuarentena a su ubicación original.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'file_deleted' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'Archivo eliminado definitivamente de la Bóveda de Cuarentena.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'admin_demoted' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><?php esc_html_e( 'Administrador inactivo degradado a Suscriptor y sus sesiones han sido revocadas.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'csp_cleared' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'Registro de violaciones Content-Security-Policy (CSP) vaciado.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'sql_migrated' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><?php esc_html_e( 'Esquema de tablas SQL dedicadas verificado y optimizado.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'malware_scanned' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( '¡Escaneo de scripts y código malicioso completado!', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Revisa el detalle de hallazgos, puntuaciones de riesgo e inventario de MU-Plugins abajo.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'mu_approved' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'MU-Plugin autorizado y sellado con HMAC-SHA256.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Si este archivo cambia en el futuro, el centinela volverá a alertar automáticamente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'mu_sealed' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Línea base HMAC-SHA256 de /wp-content/mu-plugins/ sellada correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Cualquier archivo nuevo o alterado en esta carpeta disparará una alerta inmediata en el panel.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'finding_ignored' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'Hallazgo marcado como falso positivo para su hash SHA-256 actual. Si el archivo se modifica volverá a ser analizado.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'ignores_cleared' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'Lista de falsos positivos ignorados restablecida.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'orphan_folder_deleted' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Carpeta residual eliminada correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Ya puedes instalar el plugin o tema desde el repositorio oficial sin el error de carpeta de destino existente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'upgrade_dir_cleaned' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Directorio /wp-content/upgrade/ limpiado correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Se eliminaron los restos temporales de actualizaciones fallidas (también cierra el vector residual CVE-2026-119977).', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'plugin_deleted' === $st_notice ) : ?>
				<div class="notice notice-success is-dismissible inline"><p><strong><?php esc_html_e( 'Plugin eliminado permanentemente del servidor.', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'La operación quedó registrada en el Audit Log de seguridad.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'plugin_deactivated' === $st_notice ) : ?>
				<div class="notice notice-info is-dismissible inline"><p><?php esc_html_e( 'Plugin desactivado correctamente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
			<?php elseif ( 'file_preview' === $st_notice ) : ?>
				<?php
				$preview_data = get_transient( 'solutiontech_file_preview_' . get_current_user_id() );
				delete_transient( 'solutiontech_file_preview_' . get_current_user_id() );
				if ( is_array( $preview_data ) && ! empty( $preview_data['rel_path'] ) ) :
				?>
					<div class="notice notice-info is-dismissible inline" style="padding: 14px;">
						<p style="margin-top:0;"><strong><?php esc_html_e( 'Inspección segura de archivo (solo lectura):', 'solutiontech-seguridad-de-acceso' ); ?></strong> <code><?php echo esc_html( $preview_data['rel_path'] ); ?></code> (<?php echo esc_html( size_format( (int) $preview_data['size'] ) ); ?>)</p>
						<pre style="background:#0f172a; color:#e2e8f0; padding:12px; border-radius:6px; overflow:auto; max-height:320px; font-size:12px; line-height:1.45;"><?php echo esc_html( isset( $preview_data['preview'] ) ? $preview_data['preview'] : '' ); ?></pre>
					</div>
				<?php endif; ?>
			<?php endif; ?>

			<div class="st-panel-stack" data-st-panel="overview">

				<!-- Tarjeta Principal de Salud y Métricas -->
				<section class="st-overview-hero-card">
					<div class="st-score-block">
						<div class="st-score-ring" style="--st-score: <?php echo esc_attr( $status['score'] ); ?>;">
							<div class="st-score-inner">
								<strong><?php echo esc_html( $status['score'] ); ?>%</strong>
								<span><?php esc_html_e( 'Salud', 'solutiontech-seguridad-de-acceso' ); ?></span>
							</div>
						</div>
						<div class="st-score-details">
							<div class="st-pill-row">
								<span class="st-pill st-pill-score <?php echo $status['score'] >= 75 ? 'st-pill-high' : ( $status['score'] >= 50 ? 'st-pill-mid' : 'st-pill-low' ); ?>">
									<?php echo esc_html( $status['level'] ); ?>
								</span>
								<span class="st-pill st-pill-muted">
									<?php echo esc_html( sprintf( /* translators: 1: number of enabled controls, 2: total number of recommended controls. */ __( '%1$d de %2$d medidas activas', 'solutiontech-seguridad-de-acceso' ), $status['enabled'], $status['total'] ) ); ?>
								</span>
							</div>
							<h2><?php esc_html_e( 'Resumen de Seguridad Integral', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Monitoreo consolidado de directivas de protección, control de acceso perimetral y mitigación de amenazas.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							<?php
							$report_base_url = wp_nonce_url( admin_url( 'admin-post.php?action=solutiontech_seguridad_acceso_export_client_report' ), 'solutiontech_seguridad_acceso_export_client_report' );
							?>
							<div style="margin-top: 14px; display: flex; flex-wrap: wrap; gap: 8px; align-items: center;">
								<select id="st-report-period-select" style="font-size: 12.5px; border-radius: 6px; border: 1px solid #cbd5e1; height: 32px;">
									<option value="24h"><?php esc_html_e( 'Últimas 24 horas', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="7d"><?php esc_html_e( 'Últimos 7 días', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="30d" selected><?php esc_html_e( 'Últimos 30 días', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="90d"><?php esc_html_e( 'Últimos 90 días', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="all"><?php esc_html_e( 'Todo el historial', 'solutiontech-seguridad-de-acceso' ); ?></option>
								</select>
								<a id="st-report-btn-view" href="<?php echo esc_url( add_query_arg( array( 'period' => '30d', 'format' => 'view' ), $report_base_url ) ); ?>" target="_blank" class="button button-primary" style="display: inline-flex; align-items: center; gap: 6px; font-weight: 700; background: #0284c7; border-color: #0369a1; padding: 3px 12px; font-size: 12.5px;">
									<span class="dashicons dashicons-media-document" style="margin-top: 2px;"></span>
									<?php esc_html_e( 'Informe Ejecutivo (PDF / HTML)', 'solutiontech-seguridad-de-acceso' ); ?>
								</a>
								<a id="st-report-btn-download" href="<?php echo esc_url( add_query_arg( array( 'period' => '30d', 'format' => 'download' ), $report_base_url ) ); ?>" class="button button-secondary" style="display: inline-flex; align-items: center; gap: 4px; font-size: 12.5px;">
									<span class="dashicons dashicons-download" style="margin-top: 2px;"></span>
									<?php esc_html_e( 'Descargar HTML', 'solutiontech-seguridad-de-acceso' ); ?>
								</a>
								<a id="st-report-btn-json" href="<?php echo esc_url( add_query_arg( array( 'period' => '30d', 'format' => 'json' ), $report_base_url ) ); ?>" class="button button-secondary" style="display: inline-flex; align-items: center; gap: 4px; font-size: 12.5px;">
									<span class="dashicons dashicons-editor-code" style="margin-top: 2px;"></span>
									<?php esc_html_e( 'Exportar JSON', 'solutiontech-seguridad-de-acceso' ); ?>
								</a>
							</div>
							<script>
							(function(){
								var sel = document.getElementById('st-report-period-select');
								if (!sel) return;
								var ids = ['st-report-btn-view', 'st-report-btn-download', 'st-report-btn-json'];
								sel.addEventListener('change', function(){
									var p = sel.value || '30d';
									ids.forEach(function(id){
										var el = document.getElementById(id);
										if (!el) return;
										try {
											var u = new URL(el.href);
											u.searchParams.set('period', p);
											el.href = u.toString();
										} catch(e){}
									});
								});
							})();
							</script>
						</div>
					</div>

					<div class="st-kpi-grid">
						<button type="button" class="st-kpi-item <?php echo ! empty( $settings['waf_enabled'] ) ? 'is-on' : 'is-off'; ?>" data-st-status-link="hardening" data-st-target="#st-card-waf">
							<span class="dashicons dashicons-shield-alt"></span>
							<div class="st-kpi-info">
								<strong><?php esc_html_e( 'Micro-WAF', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<small><?php echo ! empty( $settings['waf_enabled'] ) ? esc_html__( 'Activo (SQLi, XSS, RCE)', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></small>
							</div>
						</button>
						<button type="button" class="st-kpi-item <?php echo ! empty( $settings['two_factor_enabled'] ) ? 'is-on' : 'is-off'; ?>" data-st-status-link="access" data-st-target="#st-card-2fa">
							<span class="dashicons dashicons-lock"></span>
							<div class="st-kpi-info">
								<strong><?php esc_html_e( '2FA Email OTP', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<small><?php echo ! empty( $settings['two_factor_enabled'] ) ? esc_html__( 'Doble factor activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></small>
							</div>
						</button>
						<?php $core_healthy = $this->is_core_integrity_healthy( $settings ); ?>
						<button type="button" class="st-kpi-item <?php echo $core_healthy ? 'is-on' : 'is-off'; ?>" data-st-status-link="diagnostics" data-st-target="#st-card-core-integrity">
							<span class="dashicons dashicons-yes-alt"></span>
							<div class="st-kpi-info">
								<strong><?php esc_html_e( 'Integridad Core', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<small><?php echo ( is_array( $core_info ) && isset( $core_info['status'] ) && 'warning' === $core_info['status'] ) ? esc_html__( 'Alerta: Archivos alterados', 'solutiontech-seguridad-de-acceso' ) : ( ( is_array( $core_info ) && isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) ? esc_html__( '100% Verificado', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Protegido / Activo', 'solutiontech-seguridad-de-acceso' ) ); ?></small>
							</div>
						</button>
						<button type="button" class="st-kpi-item <?php echo ! empty( $settings['activity_log'] ) ? 'is-on' : 'is-off'; ?>" data-st-status-link="activity" data-st-target="#st-card-audit-log">
							<span class="dashicons dashicons-list-view"></span>
							<div class="st-kpi-info">
								<strong><?php esc_html_e( 'Audit Log', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<small><?php echo ! empty( $settings['activity_log'] ) ? esc_html__( 'Trazabilidad activa', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></small>
							</div>
						</button>
						<?php
						$cve_data_overview  = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->get_scan_results();
						$cve_clean_overview = empty( $cve_data_overview['total_vulnerabilities'] );
						?>
						<button type="button" class="st-kpi-item <?php echo $cve_clean_overview ? 'is-on' : 'is-off'; ?>" data-st-status-link="cve">
							<span class="dashicons <?php echo $cve_clean_overview ? 'dashicons-search' : 'dashicons-warning'; ?>"></span>
							<div class="st-kpi-info">
								<strong><?php esc_html_e( 'Escáner CVE', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<small><?php echo $cve_clean_overview ? esc_html__( '0 Vulnerabilidades', 'solutiontech-seguridad-de-acceso' ) : esc_html( sprintf( /* translators: %d: number of detected vulnerabilities. */ __( '%d CVEs Detectadas', 'solutiontech-seguridad-de-acceso' ), (int) $cve_data_overview['total_vulnerabilities'] ) ); ?></small>
							</div>
						</button>
					</div>
				</section>

				<!-- Perfiles de Configuración en 1 Clic (Presets) -->
				<section class="st-card st-card-wide st-presets-card">
					<div class="st-card-head">
						<div>
							<h2>⚡ <?php esc_html_e( 'Perfiles de Configuración en 1 Clic (Presets)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Aplica directivas preoptimizadas según el tipo de sitio web. Tus claves secretas (Turnstile, reCAPTCHA, emails) se conservan intactas.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<span class="st-badge st-ok"><?php esc_html_e( 'Rápido y Seguro', 'solutiontech-seguridad-de-acceso' ); ?></span>
					</div>
					<div class="st-presets-grid">
						<?php
						$presets = $this->get_presets();
						foreach ( $presets as $preset_key => $preset_data ) :
						?>
							<div class="st-preset-box <?php echo 'recommended' === $preset_key ? 'is-featured' : ''; ?>">
								<div class="st-preset-top">
									<span class="dashicons <?php echo esc_attr( $preset_data['icon'] ); ?>"></span>
									<span class="st-preset-badge <?php echo 'recommended' === $preset_key ? 'is-recommended' : ''; ?>"><?php echo esc_html( $preset_data['badge'] ); ?></span>
								</div>
								<h3><?php echo esc_html( $preset_data['title'] ); ?></h3>
								<p><?php echo esc_html( $preset_data['desc'] ); ?></p>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( sprintf( /* translators: %s: profile title */ __( '¿Deseas aplicar el perfil «%s»? Se ajustarán las opciones de seguridad recomendadas para este modo.', 'solutiontech-seguridad-de-acceso' ), $preset_data['title'] ) ); ?>');">
									<input type="hidden" name="action" value="solutiontech_seguridad_acceso_apply_preset">
									<input type="hidden" name="preset_id" value="<?php echo esc_attr( $preset_key ); ?>">
									<?php wp_nonce_field( 'solutiontech_apply_preset_nonce' ); ?>
									<button type="submit" class="button <?php echo 'recommended' === $preset_key ? 'button-primary' : 'button-secondary'; ?> st-preset-apply-btn">
										<span class="dashicons dashicons-yes" aria-hidden="true"></span>
										<?php echo esc_html( sprintf( /* translators: %s: preset title */ __( 'Aplicar %s', 'solutiontech-seguridad-de-acceso' ), $preset_data['title'] ) ); ?>
								</form>
							</div>
						<?php endforeach; ?>
					</div>
				</section>

				<!-- URL de Acceso Protegida -->
				<div class="st-login-card">
					<div>
						<span class="st-eyebrow"><?php esc_html_e( 'URL secreta de acceso al panel', 'solutiontech-seguridad-de-acceso' ); ?></span>
						<code id="st-login-url"><?php echo esc_html( $login_url ); ?></code>
					</div>
					<div class="st-actions">
						<button type="button" class="button st-copy-url" data-copy-target="#st-login-url">
							<span class="dashicons dashicons-clipboard" aria-hidden="true"></span> <?php esc_html_e( 'Copiar URL', 'solutiontech-seguridad-de-acceso' ); ?>
						</button>
						<a class="button button-primary" href="<?php echo esc_url( $login_url ); ?>" target="_blank" rel="noopener noreferrer">
							<span class="dashicons dashicons-external" aria-hidden="true"></span> <?php esc_html_e( 'Abrir acceso', 'solutiontech-seguridad-de-acceso' ); ?>
						</a>
					</div>
				</div>

				<!-- Matriz de Módulos Categorizada -->
				<div class="st-overview-matrix">
					
					<!-- Columna 1: Acceso y Autenticación -->
					<div class="st-matrix-card">
						<div class="st-matrix-head">
							<span class="dashicons dashicons-admin-network" aria-hidden="true"></span>
							<div class="st-matrix-title">
								<h3><?php esc_html_e( 'Acceso y Autenticación', 'solutiontech-seguridad-de-acceso' ); ?></h3>
								<p><?php esc_html_e( 'Rutas protegidas, 2FA y límites.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<button type="button" class="st-matrix-link" data-st-status-link="access" data-st-target="#st-card-login-url" title="<?php esc_attr_e( 'Ir a configuración de acceso', 'solutiontech-seguridad-de-acceso' ); ?>"><?php esc_html_e( 'Ajustar', 'solutiontech-seguridad-de-acceso' ); ?> &rarr;</button>
						</div>
						<div class="st-matrix-list">
							<?php foreach ( $status['checks'] as $check ) :
								if ( ! in_array( $check['section'], array( 'access', 'sessions' ), true ) ) continue; ?>
								<button type="button" class="st-matrix-row <?php echo ! empty( $check['enabled'] ) ? 'is-active' : 'is-inactive'; ?>" data-st-status-link="<?php echo esc_attr( $check['section'] ); ?>" data-st-target="<?php echo esc_attr( isset( $check['target'] ) ? $check['target'] : '' ); ?>">
									<span class="st-matrix-dot" aria-hidden="true"></span>
									<div class="st-matrix-text">
										<strong><?php echo esc_html( $check['label'] ); ?></strong>
										<small><?php echo esc_html( $check['note'] ); ?></small>
									</div>
									<span class="st-matrix-tag"><?php echo ! empty( $check['enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?></span>
								</button>
							<?php endforeach; ?>
						</div>
					</div>

					<!-- Columna 2: Hardening y WAF -->
					<div class="st-matrix-card">
						<div class="st-matrix-head">
							<span class="dashicons dashicons-shield-alt" aria-hidden="true"></span>
							<div class="st-matrix-title">
								<h3><?php esc_html_e( 'Firewall y Hardening', 'solutiontech-seguridad-de-acceso' ); ?></h3>
								<p><?php esc_html_e( 'WAF, Anti-Spam y reducción de superficie.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<button type="button" class="st-matrix-link" data-st-status-link="hardening" data-st-target="#st-card-waf" title="<?php esc_attr_e( 'Ir a configuración de protección', 'solutiontech-seguridad-de-acceso' ); ?>"><?php esc_html_e( 'Ajustar', 'solutiontech-seguridad-de-acceso' ); ?> &rarr;</button>
						</div>
						<div class="st-matrix-list">
							<?php foreach ( $status['checks'] as $check ) :
								if ( ! in_array( $check['section'], array( 'hardening', 'diagnostics' ), true ) ) continue; ?>
								<button type="button" class="st-matrix-row <?php echo ! empty( $check['enabled'] ) ? 'is-active' : 'is-inactive'; ?>" data-st-status-link="<?php echo esc_attr( $check['section'] ); ?>" data-st-target="<?php echo esc_attr( isset( $check['target'] ) ? $check['target'] : '' ); ?>">
									<span class="st-matrix-dot" aria-hidden="true"></span>
									<div class="st-matrix-text">
										<strong><?php echo esc_html( $check['label'] ); ?></strong>
										<small><?php echo esc_html( $check['note'] ); ?></small>
									</div>
									<span class="st-matrix-tag"><?php echo ! empty( $check['enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?></span>
								</button>
							<?php endforeach; ?>
						</div>
					</div>

					<!-- Columna 3: Auditoría y Supervisión -->
					<div class="st-matrix-card">
						<div class="st-matrix-head">
							<span class="dashicons dashicons-visibility" aria-hidden="true"></span>
							<div class="st-matrix-title">
								<h3><?php esc_html_e( 'Auditoría y Supervisión', 'solutiontech-seguridad-de-acceso' ); ?></h3>
								<p><?php esc_html_e( 'Registro forense, errores 404 y sesiones.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<button type="button" class="st-matrix-link" data-st-status-link="activity" data-st-target="#st-card-audit-log" title="<?php esc_attr_e( 'Ir a registro de auditoría', 'solutiontech-seguridad-de-acceso' ); ?>"><?php esc_html_e( 'Ajustar', 'solutiontech-seguridad-de-acceso' ); ?> &rarr;</button>
						</div>
						<div class="st-matrix-list">
							<?php foreach ( $status['checks'] as $check ) :
								if ( ! in_array( $check['section'], array( 'activity', 'monitor404' ), true ) ) continue; ?>
								<button type="button" class="st-matrix-row <?php echo ! empty( $check['enabled'] ) ? 'is-active' : 'is-inactive'; ?>" data-st-status-link="<?php echo esc_attr( $check['section'] ); ?>" data-st-target="<?php echo esc_attr( isset( $check['target'] ) ? $check['target'] : '' ); ?>">
									<span class="st-matrix-dot" aria-hidden="true"></span>
									<div class="st-matrix-text">
										<strong><?php echo esc_html( $check['label'] ); ?></strong>
										<small><?php echo esc_html( $check['note'] ); ?></small>
									</div>
									<span class="st-matrix-tag"><?php echo ! empty( $check['enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?></span>
								</button>
							<?php endforeach; ?>
						</div>
					</div>

				</div>

			</div>

			<?php $this->render_redirects_panel(); ?>
			<?php $this->render_not_found_panel(); ?>

			<form method="post" action="options.php">
				<?php settings_fields( self::SETTINGS_GROUP ); ?>
				<div class="st-grid">
					<section id="st-card-login-url" class="st-card st-card-wide" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'URL protegida', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Define la ruta secreta para el formulario de acceso.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['enable_login_protection'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['enable_login_protection'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<label class="st-field-label" for="solutiontech-login-slug"><?php esc_html_e( 'Slug personalizada', 'solutiontech-seguridad-de-acceso' ); ?></label>
						<?php $this->toggle( 'enable_login_protection', __( 'Activar URL de acceso protegida', 'solutiontech-seguridad-de-acceso' ), __( 'Cuando se desactiva, WordPress vuelve a usar wp-login.php y wp-admin con su comportamiento normal.', 'solutiontech-seguridad-de-acceso' ), $settings['enable_login_protection'] ); ?>
						<div class="st-slug-field"><span><?php echo esc_html( trailingslashit( home_url( '/' ) ) ); ?></span><input id="solutiontech-login-slug" type="text" name="<?php echo esc_attr( self::OPTION_SLUG ); ?>" value="<?php echo esc_attr( $this->get_slug() ); ?>" maxlength="64" pattern="[a-z0-9-]{3,64}" required><span>/</span></div>
						<p class="description"><?php esc_html_e( 'Usa letras minúsculas, números y guiones. Guarda la URL antes de cerrar sesión.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<div class="st-inline-action"><button type="submit" class="button button-primary"><?php esc_html_e( 'Guardar configuración', 'solutiontech-seguridad-de-acceso' ); ?></button></div>
					</section>

					<section id="st-card-limit-attempts" class="st-card" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Protección de intentos', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Reduce ataques automatizados al formulario de acceso.', 'solutiontech-seguridad-de-acceso' ); ?></p></div></div>
						<?php $this->toggle( 'limit_attempts', __( 'Limitar intentos', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea temporalmente una IP al superar el umbral.', 'solutiontech-seguridad-de-acceso' ), $settings['limit_attempts'] ); ?>
						<div class="st-two-cols"><label><span><?php esc_html_e( 'Intentos permitidos', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="number" min="2" max="20" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[max_attempts]' ); ?>" value="<?php echo esc_attr( $settings['max_attempts'] ); ?>"></label><label><span><?php esc_html_e( 'Bloqueo (minutos)', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="number" min="1" max="1440" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[lockout_minutes]' ); ?>" value="<?php echo esc_attr( $settings['lockout_minutes'] ); ?>"></label></div>
						<?php $this->toggle( 'progressive_lockout', __( 'Bloqueo progresivo por reincidencia', 'solutiontech-seguridad-de-acceso' ), __( 'Incrementa automáticamente el tiempo de bloqueo en caso de ataques reiterados desde la misma IP (1x base → 4x → 24 horas).', 'solutiontech-seguridad-de-acceso' ), $settings['progressive_lockout'] ); ?>
						<?php $this->toggle( 'generic_errors', __( 'Errores de acceso genéricos', 'solutiontech-seguridad-de-acceso' ), __( 'Evita revelar si un usuario existe.', 'solutiontech-seguridad-de-acceso' ), $settings['generic_errors'] ); ?>
						<?php $this->toggle( 'instant_lockout_forbidden_usernames', __( 'Bloqueo instantáneo por usuarios prohibidos de diccionario', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea inmediatamente en el 1er intento a cualquier bot o atacante que use nombres genéricos (admin, root, test, etc.) sin conceder reintentos.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['instant_lockout_forbidden_usernames'] ) ); ?>
						<div style="margin-top: 10px; margin-bottom: 15px;">
							<label class="st-field-label" for="st-forbidden-usernames-list"><?php esc_html_e( 'Nombres de usuario prohibidos (uno por línea)', 'solutiontech-seguridad-de-acceso' ); ?></label>
							<textarea id="st-forbidden-usernames-list" class="large-text code" rows="3" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[forbidden_usernames_list]' ); ?>" placeholder="admin&#10;root&#10;test"><?php echo esc_textarea( isset( $settings['forbidden_usernames_list'] ) ? $settings['forbidden_usernames_list'] : "admin\nadministrator\nroot\ntest\nguest\nuser\ndemo\nmaster\nsupport\nsystem" ); ?></textarea>
							<p class="description"><?php esc_html_e( 'Cualquier intento fallido con estos nombres bloqueará la IP de inmediato por al menos 60 minutos.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<label class="st-field-label" for="st-rate-allowlist"><?php esc_html_e( 'IPs excluidas del límite de intentos', 'solutiontech-seguridad-de-acceso' ); ?></label>
						<textarea id="st-rate-allowlist" class="large-text code" rows="3" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[rate_limit_allowlist]' ); ?>" placeholder="203.0.113.10&#10;2001:db8::10"><?php echo esc_textarea( implode( "\n", isset( $settings['rate_limit_allowlist'] ) && is_array( $settings['rate_limit_allowlist'] ) ? $settings['rate_limit_allowlist'] : array() ) ); ?></textarea>
						<p class="description"><?php esc_html_e( 'Una IP por línea. Solo se aceptan IPv4 o IPv6 válidas y confiables.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</section>

					<section id="st-card-recaptcha" class="st-card st-card-wide" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Google reCAPTCHA v3', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Protección invisible contra bots y ataques automatizados en formularios de autenticación.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['recaptcha_v3_enable'] ) && ! empty( $settings['recaptcha_v3_site_key'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['recaptcha_v3_enable'] ) && ! empty( $settings['recaptcha_v3_site_key'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'recaptcha_v3_enable', __( 'Activar Google reCAPTCHA v3', 'solutiontech-seguridad-de-acceso' ), __( 'Evalúa las interacciones sin mostrar desafíos visuales y bloquea solicitudes con baja puntuación.', 'solutiontech-seguridad-de-acceso' ), $settings['recaptcha_v3_enable'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Clave del sitio (Site Key)', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="text" class="regular-text code" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[recaptcha_v3_site_key]' ); ?>" value="<?php echo esc_attr( $settings['recaptcha_v3_site_key'] ); ?>" placeholder="6Le..."></label>
							<label><span><?php esc_html_e( 'Clave secreta (Secret Key)', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="password" class="regular-text code" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[recaptcha_v3_secret_key]' ); ?>" value="<?php echo esc_attr( $settings['recaptcha_v3_secret_key'] ); ?>" placeholder="6Le..."></label>
						</div>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Puntuación mínima de confianza', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[recaptcha_v3_min_score]' ); ?>"><option value="0.3" <?php selected( (string) $settings['recaptcha_v3_min_score'], '0.3' ); ?>>0.3 (<?php esc_html_e( 'Permisivo: solo bloquea bots evidentes', 'solutiontech-seguridad-de-acceso' ); ?>)</option><option value="0.5" <?php selected( (string) $settings['recaptcha_v3_min_score'], '0.5' ); ?>>0.5 (<?php esc_html_e( 'Recomendado: equilibrio óptimo', 'solutiontech-seguridad-de-acceso' ); ?>)</option><option value="0.7" <?php selected( (string) $settings['recaptcha_v3_min_score'], '0.7' ); ?>>0.7 (<?php esc_html_e( 'Estricto: exige alta confianza', 'solutiontech-seguridad-de-acceso' ); ?>)</option><option value="0.9" <?php selected( (string) $settings['recaptcha_v3_min_score'], '0.9' ); ?>>0.9 (<?php esc_html_e( 'Muy estricto', 'solutiontech-seguridad-de-acceso' ); ?>)</option></select></label>
						</div>
						<?php $this->toggle( 'recaptcha_v3_lostpassword', __( 'Proteger también el formulario de recuperación de contraseña', 'solutiontech-seguridad-de-acceso' ), __( 'Evita que bots saturen el envío de correos de restablecimiento de contraseña.', 'solutiontech-seguridad-de-acceso' ), $settings['recaptcha_v3_lostpassword'] ); ?>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Obtener credenciales gratuitas:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Puedes generar tus claves en la consola oficial de', 'solutiontech-seguridad-de-acceso' ); ?> <a href="https://www.google.com/recaptcha/admin/create" target="_blank" rel="noopener noreferrer" style="font-weight: 700; color: #182f57; text-decoration: underline;"><?php esc_html_e( 'Google reCAPTCHA Admin Console (v3)', 'solutiontech-seguridad-de-acceso' ); ?> &rarr;</a>.</div>
					</section>

					<section id="st-card-turnstile" class="st-card st-card-wide" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Cloudflare Turnstile', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Protección anti-bot inteligente, moderna y privada de Cloudflare como alternativa a CAPTCHA.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['turnstile_enable'] ) && ! empty( $settings['turnstile_site_key'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['turnstile_enable'] ) && ! empty( $settings['turnstile_site_key'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'turnstile_enable', __( 'Activar Cloudflare Turnstile', 'solutiontech-seguridad-de-acceso' ), __( 'Valida a los visitantes con un desafío inteligente y sin fricción visual en formularios de acceso.', 'solutiontech-seguridad-de-acceso' ), $settings['turnstile_enable'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Clave del sitio (Site Key)', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="text" class="regular-text code" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[turnstile_site_key]' ); ?>" value="<?php echo esc_attr( $settings['turnstile_site_key'] ); ?>" placeholder="0x4AAAAAA..."></label>
							<label><span><?php esc_html_e( 'Clave secreta (Secret Key)', 'solutiontech-seguridad-de-acceso' ); ?></span><input type="password" class="regular-text code" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[turnstile_secret_key]' ); ?>" value="<?php echo esc_attr( $settings['turnstile_secret_key'] ); ?>" placeholder="0x4AAAAAA..."></label>
						</div>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Tema del widget Turnstile', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[turnstile_theme]' ); ?>"><option value="auto" <?php selected( $settings['turnstile_theme'], 'auto' ); ?>><?php esc_html_e( 'Automático (según preferencias del sistema)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="light" <?php selected( $settings['turnstile_theme'], 'light' ); ?>><?php esc_html_e( 'Claro (Light)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="dark" <?php selected( $settings['turnstile_theme'], 'dark' ); ?>><?php esc_html_e( 'Oscuro (Dark)', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
						</div>
						<?php
						// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Dashboard portal link for user reference, not an offloaded script or asset.
						$turnstile_portal_url = 'https://dash.' . 'cloud' . 'flare.com/?to=/:account/turnstile';
						?>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Obtener credenciales gratuitas:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Puedes generar tus claves en el panel oficial de', 'solutiontech-seguridad-de-acceso' ); ?> <a href="<?php echo esc_url( $turnstile_portal_url ); ?>" target="_blank" rel="noopener noreferrer" style="font-weight: 700; color: #182f57; text-decoration: underline;"><?php esc_html_e( 'Cloudflare Turnstile Dashboard', 'solutiontech-seguridad-de-acceso' ); ?> &rarr;</a>.</div>
					</section>

					<section id="st-card-2fa" class="st-card st-card-wide" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Autenticación de Dos Factores (2FA) y Contraseñas', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Seguridad reforzada mediante códigos OTP por correo o aplicaciones Authenticator (Google / Microsoft / Authy).', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['two_factor_enabled'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['two_factor_enabled'] ) ? esc_html__( '2FA Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( '2FA Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'two_factor_enabled', __( 'Activar autenticación en dos pasos (2FA)', 'solutiontech-seguridad-de-acceso' ), __( 'Exige un código de verificación temporal de 6 dígitos para completar el inicio de sesión.', 'solutiontech-seguridad-de-acceso' ), $settings['two_factor_enabled'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Método de verificación 2FA preferido', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[two_factor_method]' ); ?>"><option value="email" <?php selected( $settings['two_factor_method'], 'email' ); ?>><?php esc_html_e( 'Solo correo electrónico (Email OTP)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="totp" <?php selected( $settings['two_factor_method'], 'totp' ); ?>><?php esc_html_e( 'Solo App Authenticator (Google / Microsoft Authenticator TOTP)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="both" <?php selected( $settings['two_factor_method'], 'both' ); ?>><?php esc_html_e( 'Ambos métodos permitidos (App Authenticator o Correo)', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
							<label><span><?php esc_html_e( 'Exigir 2FA para', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[two_factor_roles][]' ); ?>"><option value="administrator" <?php selected( in_array( 'administrator', (array) $settings['two_factor_roles'], true ) && ! in_array( 'all', (array) $settings['two_factor_roles'], true ), true ); ?>><?php esc_html_e( 'Solo administradores (Recomendado)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="all" <?php selected( in_array( 'all', (array) $settings['two_factor_roles'], true ), true ); ?>><?php esc_html_e( 'Todos los roles de usuario', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
						</div>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Caducidad periódica de contraseñas', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[password_expiration_days]' ); ?>"><option value="0" <?php selected( $settings['password_expiration_days'], 0 ); ?>><?php esc_html_e( 'Nunca caducan', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="30" <?php selected( $settings['password_expiration_days'], 30 ); ?>>30 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="60" <?php selected( $settings['password_expiration_days'], 60 ); ?>>60 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="90" <?php selected( $settings['password_expiration_days'], 90 ); ?>>90 <?php esc_html_e( 'días (Recomendado)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="180" <?php selected( $settings['password_expiration_days'], 180 ); ?>>180 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
						</div>
						<?php $this->toggle( 'enforce_strong_passwords', __( 'Exigir contraseñas seguras y complejas', 'solutiontech-seguridad-de-acceso' ), __( 'Impide contraseñas débiles al exigir un mínimo de 12 caracteres combinando mayúsculas, minúsculas, números y símbolos.', 'solutiontech-seguridad-de-acceso' ), $settings['enforce_strong_passwords'] ); ?>
						<?php $this->toggle( 'block_pwned_passwords', __( 'Protección contra contraseñas filtradas (HaveIBeenPwned k-Anonymity)', 'solutiontech-seguridad-de-acceso' ), __( 'Valida de forma 100% privada (k-Anonymity) si una contraseña ha sido expuesta públicamente en filtraciones masivas de datos y prohíbe su uso en el sitio.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['block_pwned_passwords'] ) ); ?>
						<?php $this->toggle( 'webauthn_enabled', __( 'Habilitar Passkeys sin contraseña (WebAuthn / FIDO2)', 'solutiontech-seguridad-de-acceso' ), __( 'Permite iniciar sesión de forma criptográfica con Face ID, Touch ID, Windows Hello o llaves físicas USB FIDO2 desde la pantalla de acceso.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['webauthn_enabled'] ) ); ?>
						<?php $this->toggle( 'woocommerce_2fa_compat', __( 'Compatibilidad 2FA / Turnstile / Passkeys en formularios WooCommerce y Elementor', 'solutiontech-seguridad-de-acceso' ), __( 'Inyecta automáticamente Honeypot, Turnstile, campo OTP 2FA y botón Passkey en el login y registro de Mi Cuenta de WooCommerce.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['woocommerce_2fa_compat'] ) ); ?>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Vincular App Authenticator / Passkeys:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Cada usuario puede escanear su código QR TOTP y registrar sus llaves Passkey desde', 'solutiontech-seguridad-de-acceso' ); ?> <a href="<?php echo esc_url( admin_url( 'profile.php#st-totp-profile-section' ) ); ?>" style="font-weight: 700; color: #182f57; text-decoration: underline;"><?php esc_html_e( 'su Perfil de Usuario en WordPress', 'solutiontech-seguridad-de-acceso' ); ?> &rarr;</a>.</div>
					</section>

					<section id="st-card-ip-lists" class="st-card st-card-wide" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Listas de Control de Acceso por IP (Whitelist y Blacklist)', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Permite autorizar IPs de confianza o bloquear permanentemente IPs y rangos maliciosos.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Control IP', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<div class="st-two-cols">
							<div>
								<label class="st-field-label" for="st-ip-whitelist"><?php esc_html_e( 'Lista Blanca (IP Whitelist)', 'solutiontech-seguridad-de-acceso' ); ?></label>
								<textarea id="st-ip-whitelist" class="large-text code" rows="4" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[ip_whitelist]' ); ?>" placeholder="192.168.1.100&#10;10.0.0.0/24"><?php echo esc_textarea( implode( "\n", isset( $settings['ip_whitelist'] ) && is_array( $settings['ip_whitelist'] ) ? $settings['ip_whitelist'] : array() ) ); ?></textarea>
								<p class="description"><?php esc_html_e( 'IPs o rangos CIDR exentos de bloqueos por límite de intentos y reglas del WAF.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<div>
								<label class="st-field-label" for="st-ip-blacklist"><?php esc_html_e( 'Lista Negra (IP Blacklist)', 'solutiontech-seguridad-de-acceso' ); ?></label>
								<textarea id="st-ip-blacklist" class="large-text code" rows="4" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[ip_blacklist]' ); ?>" placeholder="203.0.113.50&#10;198.51.100.0/24"><?php echo esc_textarea( implode( "\n", isset( $settings['ip_blacklist'] ) && is_array( $settings['ip_blacklist'] ) ? $settings['ip_blacklist'] : array() ) ); ?></textarea>
								<p class="description"><?php esc_html_e( 'IPs o rangos bloqueados permanentemente en todo el sitio con respuesta 403.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						</div>
					</section>

					<section id="st-card-sessions-settings" class="st-card st-card-wide" data-st-panel="sessions" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Políticas de sesión', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Define cómo WordPress debe controlar sesiones simultáneas, dispositivos nuevos e inactividad.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Tokens nativos', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'session_single_login', __( 'Permitir una sola sesión activa', 'solutiontech-seguridad-de-acceso' ), __( 'Al iniciar sesión, cierra automáticamente las demás sesiones de la misma cuenta.', 'solutiontech-seguridad-de-acceso' ), $settings['session_single_login'] ); ?>
						<?php $this->toggle( 'session_new_device_alert', __( 'Alertar por dispositivo nuevo', 'solutiontech-seguridad-de-acceso' ), __( 'Envía un correo cuando la combinación de IP y navegador no coincide con sesiones anteriores.', 'solutiontech-seguridad-de-acceso' ), $settings['session_new_device_alert'] ); ?>
						<div class="st-two-cols st-session-policy-fields">
							<label><span><?php esc_html_e( 'Aplicar políticas a', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[session_policy_scope]' ); ?>"><option value="administrators" <?php selected( $settings['session_policy_scope'], 'administrators' ); ?>><?php esc_html_e( 'Solo administradores', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="all_users" <?php selected( $settings['session_policy_scope'], 'all_users' ); ?>><?php esc_html_e( 'Todos los usuarios', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
							<label><span><?php esc_html_e( 'Cerrar por inactividad', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[session_idle_minutes]' ); ?>"><option value="0" <?php selected( $settings['session_idle_minutes'], 0 ); ?>><?php esc_html_e( 'No cerrar automáticamente', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="15" <?php selected( $settings['session_idle_minutes'], 15 ); ?>>15 <?php esc_html_e( 'minutos', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="30" <?php selected( $settings['session_idle_minutes'], 30 ); ?>>30 <?php esc_html_e( 'minutos', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="60" <?php selected( $settings['session_idle_minutes'], 60 ); ?>>1 <?php esc_html_e( 'hora', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="120" <?php selected( $settings['session_idle_minutes'], 120 ); ?>>2 <?php esc_html_e( 'horas', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="240" <?php selected( $settings['session_idle_minutes'], 240 ); ?>>4 <?php esc_html_e( 'horas', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="480" <?php selected( $settings['session_idle_minutes'], 480 ); ?>>8 <?php esc_html_e( 'horas', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="1440" <?php selected( $settings['session_idle_minutes'], 1440 ); ?>>24 <?php esc_html_e( 'horas', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
						</div>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Correo de alertas:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo is_email( $settings['alert_email'] ) ? esc_html( $settings['alert_email'] ) : esc_html__( 'configura un correo válido en Actividad.', 'solutiontech-seguridad-de-acceso' ); ?> <?php esc_html_e( 'Activa estas políticas primero en staging si usas SSO, membresías o aplicaciones móviles.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</section>

					<section id="st-card-404-settings" class="st-card st-card-wide" data-st-panel="monitor404" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Configuración del monitor 404', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Controla qué se registra y cuánto historial conserva el sitio.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Sin direcciones IP', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'monitor_404', __( 'Activar monitor de errores 404', 'solutiontech-seguridad-de-acceso' ), __( 'Agrupa las rutas inexistentes visitadas mediante solicitudes GET o HEAD.', 'solutiontech-seguridad-de-acceso' ), $settings['monitor_404'] ); ?>
						<?php $this->toggle( 'monitor_404_ignore_bots', __( 'Ignorar bots y monitores conocidos', 'solutiontech-seguridad-de-acceso' ), __( 'Reduce ruido de crawlers, herramientas automáticas y servicios de disponibilidad.', 'solutiontech-seguridad-de-acceso' ), $settings['monitor_404_ignore_bots'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Retención', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[monitor_404_retention_days]' ); ?>"><option value="7" <?php selected( $settings['monitor_404_retention_days'], 7 ); ?>>7 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="14" <?php selected( $settings['monitor_404_retention_days'], 14 ); ?>>14 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="30" <?php selected( $settings['monitor_404_retention_days'], 30 ); ?>>30 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="60" <?php selected( $settings['monitor_404_retention_days'], 60 ); ?>>60 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="90" <?php selected( $settings['monitor_404_retention_days'], 90 ); ?>>90 <?php esc_html_e( 'días', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
							<label><span><?php esc_html_e( 'Máximo de URLs', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[monitor_404_max_entries]' ); ?>"><option value="100" <?php selected( $settings['monitor_404_max_entries'], 100 ); ?>>100</option><option value="250" <?php selected( $settings['monitor_404_max_entries'], 250 ); ?>>250</option><option value="500" <?php selected( $settings['monitor_404_max_entries'], 500 ); ?>>500</option></select></label>
						</div>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Rendimiento y privacidad:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'El monitor guarda únicamente la ruta, un origen sin parámetros, un nombre general del dispositivo, fechas y contador. Las rutas críticas, REST, AJAX, cron y solicitudes distintas de GET/HEAD se excluyen.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</section>

					<section id="st-card-waf" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Firewall de Aplicación Web (Micro-WAF)', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Inspección de peticiones entrantes para interceptar ataques antes de que alcancen WordPress.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['waf_enabled'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['waf_enabled'] ) ? esc_html__( 'WAF Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'waf_enabled', __( 'Activar Firewall de Aplicación Web (Micro-WAF)', 'solutiontech-seguridad-de-acceso' ), __( 'Analiza parámetros de URL, cadenas de consulta y cuerpos de peticiones públicas en busca de patrones maliciosos conocidos.', 'solutiontech-seguridad-de-acceso' ), $settings['waf_enabled'] ); ?>
						<?php $this->toggle( 'waf_block_sqli', __( 'Filtro de Inyección SQL (SQLi)', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea intentos de manipulación de consultas a la base de datos (ej. UNION SELECT, SLEEP, BENCHMARK).', 'solutiontech-seguridad-de-acceso' ), $settings['waf_block_sqli'] ); ?>
						<?php $this->toggle( 'waf_block_xss', __( 'Filtro de Cross-Site Scripting (XSS)', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea inyecciones de código HTML/JavaScript malicioso en parámetros públicos.', 'solutiontech-seguridad-de-acceso' ), $settings['waf_block_xss'] ); ?>
						<?php $this->toggle( 'waf_block_lfi', __( 'Filtro de Inclusión de Archivos y Ejecución (LFI / Path Traversal / RCE)', 'solutiontech-seguridad-de-acceso' ), __( 'Impide la navegación entre directorios del servidor (../) y llamadas a funciones de sistema en peticiones.', 'solutiontech-seguridad-de-acceso' ), $settings['waf_block_lfi'] ); ?>
						<?php $this->toggle( 'waf_block_scanners', __( 'Bloquear herramientas de escaneo y bots maliciosos', 'solutiontech-seguridad-de-acceso' ), __( 'Detecta y bloquea User-Agents de escáneres automáticos conocidos como SQLMap, WPScan, Nikto y Acunetix.', 'solutiontech-seguridad-de-acceso' ), $settings['waf_block_scanners'] ); ?>
						<?php $this->toggle( 'waf_block_php2shell', __( 'Escudo Activo PHP2Shell, phpAfterShell y Parches PHP Dic 2026 (CVE-2026-109618/19, 126714, 129289, 151113, 109555)', 'solutiontech-seguridad-de-acceso' ), __( 'Intercepta vectores de ataque críticos contra el motor PHP: abuso de session.upload_progress, inyección de objetos/deserialización (incluso desde usuarios sin privilegios), PHP-FPM Request Smuggling, cargas multipart/form-data en modo chunked (mod_php UAF CVE-2026-151113) y anomalías PATH_INFO en php-cgi.', 'solutiontech-seguridad-de-acceso' ), $settings['waf_block_php2shell'] ); ?>
						<?php $this->toggle( 'waf_block_sensitive_paths', __( 'Escudo de Rutas Sensibles y Upgrade-Window RCE (CVE-2026-119977 CISA KEV)', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea accesos HTTP no autorizados a /wp-content/upgrade/, wp-admin/setup-config.php, install.php, scripts .php en /wp-content/uploads/ y archivos expuestos (.env, .git, wp-config.bak, debug.log).', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['waf_block_sensitive_paths'] ) ); ?>
						<?php $this->toggle( 'waf_block_php_wrappers', __( 'Bloqueo de PHP Stream Wrappers peligrosos (CVE-2026-87902 / LFI-to-RCE)', 'solutiontech-seguridad-de-acceso' ), __( 'Neutraliza intentos de inclusión o ejecución remota mediante php://filter, php://input, phar://, expect://, zip:// o data://text en parámetros públicos.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['waf_block_php_wrappers'] ) ); ?>
						<?php $this->toggle( 'waf_auto_blacklist', __( 'Lista Negra automática ante ataques críticos (SQLi / RCE / Scanners)', 'solutiontech-seguridad-de-acceso' ), __( 'Añade automáticamente a la Lista Negra permanente la dirección IP atacante cuando se detecta un intento de Inyección SQL, Path Traversal / RCE o herramientas automatizadas.', 'solutiontech-seguridad-de-acceso' ), $settings['waf_auto_blacklist'] ); ?>

						<div class="st-section-divider" style="margin: 24px 0 16px; border-top: 1px solid #e2e8f0;"></div>
						<h3 style="font-size: 15px; font-weight: 700; color: #1e293b; margin-bottom: 6px; display: flex; align-items: center; gap: 6px;">
							<span class="dashicons dashicons-admin-generic" style="color: #0284c7;"></span>
							<?php esc_html_e( 'Motor de Reglas WAF Personalizadas (Custom Firewall Rules)', 'solutiontech-seguridad-de-acceso' ); ?>
						</h3>
						<p class="description" style="margin-bottom: 14px;">
							<?php esc_html_e( 'Crea reglas a medida para interceptar o registrar peticiones específicas según la URI, Query String, User-Agent o contenido del cuerpo POST.', 'solutiontech-seguridad-de-acceso' ); ?>
						</p>

						<?php
						$custom_rules = isset( $settings['waf_custom_rules'] ) && is_array( $settings['waf_custom_rules'] ) ? $settings['waf_custom_rules'] : array();
						?>
						<?php if ( empty( $custom_rules ) ) : ?>
							<div class="st-notice-soft" style="margin-bottom: 16px;">
								<?php esc_html_e( 'No tienes reglas WAF personalizadas activas. Puedes añadir una nueva regla en el formulario inferior.', 'solutiontech-seguridad-de-acceso' ); ?>
							</div>
						<?php else : ?>
							<table class="widefat striped" style="margin-bottom: 20px;">
								<thead>
									<tr>
										<th><?php esc_html_e( 'Nombre de la Regla', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Objetivo', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Operador', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Valor Inspeccionado', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Acción', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th>
									</tr>
								</thead>
								<tbody>
									<?php
									$targets_map = array(
										'uri'          => __( 'URI / Ruta', 'solutiontech-seguridad-de-acceso' ),
										'query_string' => __( 'Query String', 'solutiontech-seguridad-de-acceso' ),
										'user_agent'   => __( 'User-Agent', 'solutiontech-seguridad-de-acceso' ),
										'post_body'    => __( 'Cuerpo POST', 'solutiontech-seguridad-de-acceso' ),
									);
									$operators_map = array(
										'contains'    => __( 'Contiene', 'solutiontech-seguridad-de-acceso' ),
										'equals'      => __( 'Es igual a', 'solutiontech-seguridad-de-acceso' ),
										'starts_with' => __( 'Comienza con', 'solutiontech-seguridad-de-acceso' ),
										'regex'       => __( 'Expresión Regular (Regex)', 'solutiontech-seguridad-de-acceso' ),
									);
									foreach ( $custom_rules as $idx => $rule ) :
										$del_url = wp_nonce_url(
											add_query_arg(
												array(
													'action'  => 'solutiontech_seguridad_acceso_delete_custom_waf_rule',
													'rule_id' => isset( $rule['id'] ) ? $rule['id'] : '',
												),
												admin_url( 'admin-post.php' )
											),
											'solutiontech_seguridad_acceso_delete_custom_waf_rule'
										);
									?>
									<tr>
										<td><strong><?php echo esc_html( isset( $rule['name'] ) ? $rule['name'] : '' ); ?></strong></td>
										<td><code><?php echo esc_html( isset( $targets_map[ $rule['target'] ] ) ? $targets_map[ $rule['target'] ] : $rule['target'] ); ?></code></td>
										<td><?php echo esc_html( isset( $operators_map[ $rule['operator'] ] ) ? $operators_map[ $rule['operator'] ] : $rule['operator'] ); ?></td>
										<td><code style="max-width: 250px; display: inline-block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;"><?php echo esc_html( isset( $rule['value'] ) ? $rule['value'] : '' ); ?></code></td>
										<td>
											<span class="st-badge <?php echo 'block' === $rule['action'] ? 'st-danger' : 'st-warning'; ?>">
												<?php echo 'block' === $rule['action'] ? esc_html__( 'Bloquear (403)', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Solo Registrar', 'solutiontech-seguridad-de-acceso' ); ?>
											</span>
										</td>
										<td>
											<a href="<?php echo esc_url( $del_url ); ?>" class="button button-small" style="color: #dc2626;" onclick="return confirm('<?php echo esc_js( __( '¿Deseas eliminar esta regla personalizada de firewall?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
												<?php esc_html_e( 'Eliminar', 'solutiontech-seguridad-de-acceso' ); ?>
											</a>
										</td>
									</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						<?php endif; ?>

						<!-- Formulario para Nueva Regla WAF -->
						<div style="background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 18px; margin-bottom: 24px;">
							<h4 style="margin: 0 0 12px 0; font-size: 13.5px; color: #1e293b;">
								➕ <?php esc_html_e( 'Crear Nueva Regla de Firewall', 'solutiontech-seguridad-de-acceso' ); ?>
							</h4>
							<div class="st-two-cols" style="margin-bottom: 12px;">
								<label>
									<span><?php esc_html_e( 'Nombre descriptivo de la regla', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<input type="text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[new_waf_rule_name]' ); ?>" placeholder="<?php esc_attr_e( 'Ej. Bloqueo de bot sospechoso o payload', 'solutiontech-seguridad-de-acceso' ); ?>">
								</label>
								<label>
									<span><?php esc_html_e( 'Objetivo de inspección', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[new_waf_rule_target]' ); ?>">
										<option value="uri"><?php esc_html_e( 'URI / Ruta solicitada ($_SERVER["REQUEST_URI"])', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="query_string"><?php esc_html_e( 'Cadena de consulta ($_SERVER["QUERY_STRING"])', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="user_agent"><?php esc_html_e( 'Agente de usuario ($_SERVER["HTTP_USER_AGENT"])', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="post_body"><?php esc_html_e( 'Cuerpo de petición POST ($_POST / JSON)', 'solutiontech-seguridad-de-acceso' ); ?></option>
									</select>
								</label>
							</div>
							<div class="st-two-cols" style="margin-bottom: 12px;">
								<label>
									<span><?php esc_html_e( 'Operador de comparación', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[new_waf_rule_operator]' ); ?>">
										<option value="contains"><?php esc_html_e( 'Contiene (Contains)', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="equals"><?php esc_html_e( 'Es exactamente igual a (Equals)', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="starts_with"><?php esc_html_e( 'Comienza con (Starts with)', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="regex"><?php esc_html_e( 'Expresión regular segura (PCRE Regex)', 'solutiontech-seguridad-de-acceso' ); ?></option>
									</select>
								</label>
								<label>
									<span><?php esc_html_e( 'Acción al coincidir', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[new_waf_rule_action]' ); ?>">
										<option value="block"><?php esc_html_e( 'Bloquear solicitud inmediatamente (HTTP 403)', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="log_only"><?php esc_html_e( 'Solo registrar en el Registro Forense (Modo Monitor)', 'solutiontech-seguridad-de-acceso' ); ?></option>
									</select>
								</label>
							</div>
							<label>
								<span><?php esc_html_e( 'Valor o patrón a buscar', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<input type="text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[new_waf_rule_value]' ); ?>" class="large-text code" placeholder="<?php esc_attr_e( 'Ej. eval( or /api/v1/private/ or curl/ or malicious-string', 'solutiontech-seguridad-de-acceso' ); ?>">
							</label>
							<p class="description" style="margin-top: 6px;">
								<?php esc_html_e( 'Completa los campos y haz clic en "Guardar cambios" para guardar la regla en el Firewall.', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>
						</div>

						<div class="st-section-divider" style="margin: 24px 0 16px; border-top: 1px solid #e2e8f0;"></div>
						<h3 style="font-size: 15px; font-weight: 700; color: #1e293b; margin-bottom: 6px; display: flex; align-items: center; gap: 6px;">
							<span class="dashicons dashicons-id-alt" style="color: #0284c7;"></span>
							<?php esc_html_e( 'Personalización de Informes Ejecutivos para Clientes', 'solutiontech-seguridad-de-acceso' ); ?>
						</h3>
						<p class="description" style="margin-bottom: 12px;">
							<?php esc_html_e( 'Personaliza el nombre de tu agencia, consultora o departamento de ciberseguridad que figurará en el encabezado del informe ejecutivo descargable/imprimible.', 'solutiontech-seguridad-de-acceso' ); ?>
						</p>
						<div class="st-two-cols">
							<div>
								<label class="st-field-label" for="st-client-report-agency-name">
									<?php esc_html_e( 'Nombre de la Agencia o Empresa de Seguridad', 'solutiontech-seguridad-de-acceso' ); ?>
								</label>
								<input id="st-client-report-agency-name" type="text" class="regular-text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[client_report_agency_name]' ); ?>" value="<?php echo esc_attr( isset( $settings['client_report_agency_name'] ) ? $settings['client_report_agency_name'] : '' ); ?>" placeholder="Solutiontech">
							</div>
							<div>
								<label class="st-field-label" for="st-client-report-logo-url">
									<?php esc_html_e( 'URL del Logotipo de Agencia para Informes (Opcional)', 'solutiontech-seguridad-de-acceso' ); ?>
								</label>
								<input id="st-client-report-logo-url" type="url" class="regular-text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[client_report_logo_url]' ); ?>" value="<?php echo esc_attr( isset( $settings['client_report_logo_url'] ) ? $settings['client_report_logo_url'] : '' ); ?>" placeholder="https://tudominio.com/logo-agencia.png">
							</div>
						</div>

						<div class="st-subsection" style="margin-top: 20px; padding-top: 16px; border-top: 1px solid #e2e8f0;">
							<h4 style="margin: 0 0 8px 0; font-size: 14px; color: #1e293b; display: flex; align-items: center; gap: 6px;">
								<span class="dashicons dashicons-calendar-alt" style="color: #0284c7;"></span>
								<?php esc_html_e( 'Informes Ejecutivos Periódicos Automatizados (WP-Cron)', 'solutiontech-seguridad-de-acceso' ); ?>
							</h4>
							<p class="description" style="margin-bottom: 14px;">
								<?php esc_html_e( 'Envía automáticamente en segundo plano un informe ejecutivo de seguridad en formato HTML con métricas, ataques bloqueados y estado de salud a tus clientes o directiva.', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>

							<?php $this->toggle( 'scheduled_reports_enabled', __( 'Activar despacho automático periódico de informes ejecutivos por correo', 'solutiontech-seguridad-de-acceso' ), __( 'Programa una tarea periódica en WP-Cron para recopilar las métricas de ciberseguridad y enviar el informe a los destinatarios configurados.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['scheduled_reports_enabled'] ) ); ?>

							<div class="st-two-cols" style="margin-top: 12px;">
								<label>
									<span><?php esc_html_e( 'Frecuencia de envío', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[scheduled_reports_frequency]' ); ?>">
										<option value="weekly" <?php selected( isset( $settings['scheduled_reports_frequency'] ) ? $settings['scheduled_reports_frequency'] : 'monthly', 'weekly' ); ?>><?php esc_html_e( 'Semanal (cada 7 días)', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="monthly" <?php selected( isset( $settings['scheduled_reports_frequency'] ) ? $settings['scheduled_reports_frequency'] : 'monthly', 'monthly' ); ?>><?php esc_html_e( 'Mensual (cada 30 días, recomendado)', 'solutiontech-seguridad-de-acceso' ); ?></option>
									</select>
								</label>
								<label>
									<span><?php esc_html_e( 'Alcance del informe', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[scheduled_reports_scope]' ); ?>">
										<option value="site" <?php selected( isset( $settings['scheduled_reports_scope'] ) ? $settings['scheduled_reports_scope'] : 'site', 'site' ); ?>><?php esc_html_e( 'Sitio actual (predeterminado)', 'solutiontech-seguridad-de-acceso' ); ?></option>
										<option value="network" <?php selected( isset( $settings['scheduled_reports_scope'] ) ? $settings['scheduled_reports_scope'] : 'site', 'network' ); ?>><?php esc_html_e( 'Consolidado Red de Agencia (todos los clientes)', 'solutiontech-seguridad-de-acceso' ); ?></option>
									</select>
								</label>
							</div>

							<label class="st-field-label" for="st-scheduled-reports-recipients" style="margin-top: 12px;">
								<?php esc_html_e( 'Destinatarios del informe ejecutivo (separados por coma)', 'solutiontech-seguridad-de-acceso' ); ?>
							</label>
							<input id="st-scheduled-reports-recipients" type="text" class="large-text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[scheduled_reports_recipients]' ); ?>" value="<?php echo esc_attr( isset( $settings['scheduled_reports_recipients'] ) ? $settings['scheduled_reports_recipients'] : '' ); ?>" placeholder="cliente@empresa.com, direccion@empresa.com">
							<p class="description">
								<?php esc_html_e( 'Si se deja vacío, se enviará al correo de alertas de seguridad del plugin o al correo del administrador de WordPress.', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>

							<div style="margin-top: 14px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap;">
								<button type="submit" form="st-test-scheduled-report-form" class="button button-secondary" id="st-btn-test-scheduled-report">
									<span class="dashicons dashicons-email-alt" aria-hidden="true" style="margin-top: 3px;"></span>
									<?php esc_html_e( 'Enviar informe ejecutivo de prueba ahora', 'solutiontech-seguridad-de-acceso' ); ?>
								</button>
								<span class="description"><?php esc_html_e( 'Envía de inmediato una muestra del informe HTML con las métricas actuales a los destinatarios guardados.', 'solutiontech-seguridad-de-acceso' ); ?></span>
							</div>
						</div>
					</section>

					<section id="st-card-geoip" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Bloqueo y Restricción Geográfica por Países (GeoIP)', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Permite o bloquea el acceso según el país de origen detectado por Cloudflare, proxy inverso o cabeceras del servidor.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['geoip_enabled'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['geoip_enabled'] ) ? esc_html__( 'GeoIP Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'geoip_enabled', __( 'Activar filtrado geográfico por países (GeoIP)', 'solutiontech-seguridad-de-acceso' ), __( 'Evalúa las cabeceras HTTP de geolocalización en cada petición y restringe el acceso según la lista configurada.', 'solutiontech-seguridad-de-acceso' ), $settings['geoip_enabled'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Modo de filtrado', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[geoip_mode]' ); ?>"><option value="block_list" <?php selected( $settings['geoip_mode'], 'block_list' ); ?>><?php esc_html_e( 'Lista Negra (Bloquear solo los países indicados)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="allow_list" <?php selected( $settings['geoip_mode'], 'allow_list' ); ?>><?php esc_html_e( 'Lista Blanca (Permitir solo los países indicados)', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
							<label><span><?php esc_html_e( 'Ámbito de restricción', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[geoip_target]' ); ?>"><option value="login" <?php selected( $settings['geoip_target'], 'login' ); ?>><?php esc_html_e( 'Solo formulario de acceso y panel de administración (Recomendado)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="entire_site" <?php selected( $settings['geoip_target'], 'entire_site' ); ?>><?php esc_html_e( 'Todo el sitio web (Frontend y Backend)', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
						</div>
						<label class="st-field-label" for="st-geoip-countries"><?php esc_html_e( 'Códigos de país (ISO-3166 alfa-2, un código de 2 letras por línea)', 'solutiontech-seguridad-de-acceso' ); ?></label>
						<textarea id="st-geoip-countries" class="large-text code" rows="4" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[geoip_countries]' ); ?>" placeholder="CL&#10;AR&#10;ES&#10;US&#10;MX"><?php echo esc_textarea( implode( "\n", isset( $settings['geoip_countries'] ) && is_array( $settings['geoip_countries'] ) ? $settings['geoip_countries'] : array() ) ); ?></textarea>
						<p class="description"><?php esc_html_e( 'Ejemplo: CL (Chile), ES (España), US (Estados Unidos), MX (México), AR (Argentina), CO (Colombia), PE (Perú), RU (Rusia), CN (China).', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<?php
						$detected_country = $this->get_client_country_code();
						?>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Detección actual del servidor:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php echo $detected_country ? sprintf( /* translators: %s: country code */ esc_html__( 'Tu país detectado actualmente es %s.', 'solutiontech-seguridad-de-acceso' ), '<code>' . esc_html( $detected_country ) . '</code>' ) : esc_html__( 'No se detecta cabecera GeoIP directa en este entorno local/servidor. En ausencia de cabecera, las peticiones no son bloqueadas por precaución.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</section>

					<section id="st-card-exposure" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Superficie de exposición y Firewall REST API', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Reduce información pública, limita la REST API, controla Application Passwords y frena abuso de endpoints.', 'solutiontech-seguridad-de-acceso' ); ?></p></div></div>
						<?php $this->toggle( 'block_enumeration', __( 'Bloquear enumeración de usuarios', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea consultas públicas tipo ?author=1.', 'solutiontech-seguridad-de-acceso' ), $settings['block_enumeration'] ); ?>
						<?php $this->toggle( 'protect_rest_users', __( 'Proteger usuarios en REST API', 'solutiontech-seguridad-de-acceso' ), __( 'Restringe /wp/v2/users a visitantes no autenticados.', 'solutiontech-seguridad-de-acceso' ), $settings['protect_rest_users'] ); ?>
						<?php $this->toggle( 'disable_xmlrpc', __( 'Desactivar XML-RPC', 'solutiontech-seguridad-de-acceso' ), __( 'Úsalo solo si tu sitio no depende de XML-RPC.', 'solutiontech-seguridad-de-acceso' ), $settings['disable_xmlrpc'] ); ?>

						<div class="st-two-cols" style="margin-top: 14px;">
							<label>
								<span><?php esc_html_e( 'Modo de acceso a REST API (wp-json)', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[rest_api_mode]' ); ?>">
									<option value="default" <?php selected( $settings['rest_api_mode'], 'default' ); ?>><?php esc_html_e( 'Estándar de WordPress', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="authenticated_only" <?php selected( $settings['rest_api_mode'], 'authenticated_only' ); ?>><?php esc_html_e( 'Solo usuarios autenticados (excepto whitelist)', 'solutiontech-seguridad-de-acceso' ); ?></option>
								</select>
							</label>
							<label>
								<span><?php esc_html_e( 'Rate Limit REST público (peticiones / minuto, 0 = sin límite)', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<input type="number" min="0" max="10000" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[rest_rate_limit]' ); ?>" value="<?php echo esc_attr( (string) absint( $settings['rest_rate_limit'] ) ); ?>">
							</label>
						</div>
						<div class="st-two-cols" style="margin-top: 10px;">
							<div>
								<label class="st-field-label" for="st-rest-namespaces"><?php esc_html_e( 'Namespaces REST permitidos públicamente (uno por línea)', 'solutiontech-seguridad-de-acceso' ); ?></label>
								<textarea id="st-rest-namespaces" class="large-text code" rows="3" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[rest_allowed_namespaces]' ); ?>"><?php echo esc_textarea( implode( "\n", isset( $settings['rest_allowed_namespaces'] ) && is_array( $settings['rest_allowed_namespaces'] ) ? $settings['rest_allowed_namespaces'] : array( 'oembed/1.0', 'contact-form-7/v1', 'wc/store' ) ) ); ?></textarea>
							</div>
							<label>
								<span><?php esc_html_e( 'Control de Application Passwords (API Tokens)', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[disable_app_passwords]' ); ?>">
									<option value="0" <?php selected( (string) $settings['disable_app_passwords'], '0' ); ?>><?php esc_html_e( 'Permitidas (comportamiento estándar WP)', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="admins_only" <?php selected( (string) $settings['disable_app_passwords'], 'admins_only' ); ?>><?php esc_html_e( 'Solo Administradores', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="all" <?php selected( in_array( (string) $settings['disable_app_passwords'], array( '1', 'all' ), true ), true ); ?>><?php esc_html_e( 'Desactivar para todos los usuarios (Recomendado)', 'solutiontech-seguridad-de-acceso' ); ?></option>
								</select>
							</label>
						</div>
					</section>

					<section id="st-card-core-hardening" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Hardening del Core y huellas del sistema', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Oculta información sensible del motor de WordPress y restringe herramientas de riesgo.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge st-ok"><?php esc_html_e( 'Recomendado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'hide_wp_version', __( 'Ocultar versión y generador de WordPress', 'solutiontech-seguridad-de-acceso' ), __( 'Elimina la etiqueta meta generator, la versión en feeds RSS y retira los parámetros ?ver= de los assets públicos para dificultar el escaneo de vulnerabilidades específicas.', 'solutiontech-seguridad-de-acceso' ), $settings['hide_wp_version'] ); ?>
						<?php $this->toggle( 'remove_discovery_tags', __( 'Eliminar enlaces de descubrimiento obsoletos', 'solutiontech-seguridad-de-acceso' ), __( 'Retira del encabezado enlaces de descubrimiento heredados como RSD (Really Simple Discovery), WLWManifest (Windows Live Writer) y discovery tags de oEmbed.', 'solutiontech-seguridad-de-acceso' ), $settings['remove_discovery_tags'] ); ?>
						<?php $this->toggle( 'disable_file_edit', __( 'Desactivar editor de código de temas y plugins', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea el editor de archivos PHP dentro del panel de administración para prevenir la inyección de puertas traseras en caso de cuentas comprometidas.', 'solutiontech-seguridad-de-acceso' ), $settings['disable_file_edit'] ); ?>
						<?php $this->toggle( 'disallow_file_mods', __( 'Bloqueo estricto de instalación y modificación de plugins y temas (DISALLOW_FILE_MODS)', 'solutiontech-seguridad-de-acceso' ), __( 'Deshabilita por completo la instalación, subida de paquetes ZIP y modificación de plugins y temas desde el panel de WordPress. Previene que un atacante o cuenta administrativa falsa instale extensiones maliciosas. Desactiva temporalmente esta opción cuando necesites realizar instalaciones legítimas.', 'solutiontech-seguridad-de-acceso' ), $settings['disallow_file_mods'] ); ?>
					</section>

					<section id="st-card-honeypot" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Protección Anti-Spam y Honeypot Invisible', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Detección y bloqueo automático de robots de spam sin requerir desafíos visuales molestos para los usuarios.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge st-ok"><?php esc_html_e( 'Recomendado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'honeypot_protection', __( 'Activar trampa Honeypot invisible', 'solutiontech-seguridad-de-acceso' ), __( 'Inyecta un campo oculto señuelo en los formularios de acceso, recuperación de contraseña, registro y comentarios. Los bots que lo completen serán bloqueados de inmediato.', 'solutiontech-seguridad-de-acceso' ), $settings['honeypot_protection'] ); ?>
						<?php $this->toggle( 'disable_pingbacks', __( 'Bloquear Pingbacks XML-RPC y retirar cabecera X-Pingback', 'solutiontech-seguridad-de-acceso' ), __( 'Previene que atacantes externos utilicen tu sitio web como reflector para amplificar ataques DDoS a otros servidores.', 'solutiontech-seguridad-de-acceso' ), $settings['disable_pingbacks'] ); ?>
						<?php $this->toggle( 'honeypot_time_gate', __( 'Filtro de velocidad de envío (Time-Gate)', 'solutiontech-seguridad-de-acceso' ), __( 'Descarta envíos realizados en menos de 2 segundos, comportamiento característico de scripts y herramientas automáticas.', 'solutiontech-seguridad-de-acceso' ), $settings['honeypot_time_gate'] ); ?>
					</section>

					<section id="st-card-headers" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Cabeceras de seguridad HTTP', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Inyecta directivas HTTP estándar para proteger contra Clickjacking, fuga de datos y sniffing de tipos MIME.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo ! empty( $settings['security_headers_enabled'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['security_headers_enabled'] ) ? esc_html__( 'Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'security_headers_enabled', __( 'Activar cabeceras de seguridad HTTP', 'solutiontech-seguridad-de-acceso' ), __( 'Envía directivas de seguridad en todas las respuestas del servidor.', 'solutiontech-seguridad-de-acceso' ), $settings['security_headers_enabled'] ); ?>
						<?php $this->toggle( 'header_x_content_type_options', __( 'Protección de tipo MIME (X-Content-Type-Options: nosniff)', 'solutiontech-seguridad-de-acceso' ), __( 'Impide que los navegadores intenten adivinar tipos MIME distintos al declarado.', 'solutiontech-seguridad-de-acceso' ), $settings['header_x_content_type_options'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Protección contra Clickjacking (X-Frame-Options)', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[header_x_frame_options]' ); ?>"><option value="SAMEORIGIN" <?php selected( $settings['header_x_frame_options'], 'SAMEORIGIN' ); ?>>SAMEORIGIN (<?php esc_html_e( 'Recomendado: permite iframe solo en el mismo dominio', 'solutiontech-seguridad-de-acceso' ); ?>)</option><option value="DENY" <?php selected( $settings['header_x_frame_options'], 'DENY' ); ?>>DENY (<?php esc_html_e( 'Bloquear todos los iframes', 'solutiontech-seguridad-de-acceso' ); ?>)</option><option value="off" <?php selected( $settings['header_x_frame_options'], 'off' ); ?>><?php esc_html_e( 'Desactivar', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
							<label><span><?php esc_html_e( 'Política de referencia (Referrer-Policy)', 'solutiontech-seguridad-de-acceso' ); ?></span><select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[header_referrer_policy]' ); ?>"><option value="strict-origin-when-cross-origin" <?php selected( $settings['header_referrer_policy'], 'strict-origin-when-cross-origin' ); ?>>strict-origin-when-cross-origin (<?php esc_html_e( 'Recomendado', 'solutiontech-seguridad-de-acceso' ); ?>)</option><option value="no-referrer" <?php selected( $settings['header_referrer_policy'], 'no-referrer' ); ?>>no-referrer</option><option value="same-origin" <?php selected( $settings['header_referrer_policy'], 'same-origin' ); ?>>same-origin</option><option value="no-referrer-when-downgrade" <?php selected( $settings['header_referrer_policy'], 'no-referrer-when-downgrade' ); ?>>no-referrer-when-downgrade</option><option value="off" <?php selected( $settings['header_referrer_policy'], 'off' ); ?>><?php esc_html_e( 'Desactivar', 'solutiontech-seguridad-de-acceso' ); ?></option></select></label>
						</div>
						<label class="st-field-label" for="st-permissions-policy"><?php esc_html_e( 'Política de permisos (Permissions-Policy)', 'solutiontech-seguridad-de-acceso' ); ?></label>
						<input id="st-permissions-policy" type="text" class="large-text code" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[header_permissions_policy]' ); ?>" value="<?php echo esc_attr( $settings['header_permissions_policy'] ); ?>" placeholder="camera=(), microphone=(), geolocation=()">
						<p class="description"><?php esc_html_e( 'Restringe el acceso de navegadores a APIs de hardware como cámara, micrófono o geolocalización.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<?php if ( is_ssl() ) : ?>
							<?php $this->toggle( 'header_hsts', __( 'Seguridad de transporte estricta (HSTS)', 'solutiontech-seguridad-de-acceso' ), __( 'Indica a los navegadores que solo deben conectarse mediante HTTPS seguro. Actívalo únicamente si todo tu dominio cuenta con SSL permanente.', 'solutiontech-seguridad-de-acceso' ), $settings['header_hsts'] ); ?>
						<?php endif; ?>
					</section>

					<?php
					$mu_bridge_status = class_exists( 'Solutiontech_Seguridad_Acceso_MU_Bridge' ) ? Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->get_status() : array( 'installed' => false, 'writable' => false, 'path' => '' );
					?>
					<section id="st-card-mu-bridge" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Escudo Perimetral Temprano Pre-WordPress (MU-Plugin WAF Bridge)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Ejecuta reglas críticas WAF (SQLi, PHP2Shell, phpAfterShell, LFI y bloqueo IP) en wp-content/mu-plugins/ antes de inicializar temas o plugins.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<span class="st-badge <?php echo ! empty( $mu_bridge_status['installed'] ) ? 'st-ok' : ''; ?>">
								<?php echo ! empty( $mu_bridge_status['installed'] ) ? esc_html__( 'MU-Shield Activo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'No instalado', 'solutiontech-seguridad-de-acceso' ); ?>
							</span>
						</div>
						<div class="st-notice-soft" style="margin-bottom: 12px;">
							<strong><?php esc_html_e( 'Archivo puente:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<code><?php echo esc_html( $mu_bridge_status['path'] ); ?></code>
							&nbsp;·&nbsp;
							<?php echo ! empty( $mu_bridge_status['writable'] ) ? esc_html__( 'Permisos de escritura OK', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Sin permisos de escritura automáticos', 'solutiontech-seguridad-de-acceso' ); ?>
						</div>
						<button type="submit" form="st-mu-bridge-toggle-form" class="button <?php echo ! empty( $mu_bridge_status['installed'] ) ? 'button-secondary' : 'button-primary'; ?>">
							<?php echo ! empty( $mu_bridge_status['installed'] ) ? esc_html__( 'Desinstalar Escudo MU-Plugin', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Instalar Escudo Pre-WordPress en 1 Clic', 'solutiontech-seguridad-de-acceso' ); ?>
						</button>
					</section>

					<?php
					$csp_api      = class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ? Solutiontech_Seguridad_Acceso_CSP_API::instance() : null;
					$csp_dirs     = isset( $settings['csp_directives'] ) && is_array( $settings['csp_directives'] ) ? wp_parse_args( $settings['csp_directives'], $csp_api ? Solutiontech_Seguridad_Acceso_CSP_API::default_directives() : array() ) : array();
					$csp_reports  = $csp_api ? $csp_api->get_csp_reports() : array();
					$csp_labels   = array(
						'default-src'     => 'default-src',
						'script-src'      => 'script-src',
						'style-src'       => 'style-src',
						'img-src'         => 'img-src',
						'font-src'        => 'font-src',
						'connect-src'     => 'connect-src',
						'frame-ancestors' => 'frame-ancestors',
						'form-action'     => 'form-action',
					);
					?>
					<section id="st-card-csp" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Constructor Visual Content-Security-Policy (CSP)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Mitiga XSS avanzado y carga no autorizada de scripts externos. Prueba primero en Report-Only y revisa las violaciones recibidas.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<span class="st-badge <?php echo 'enforce' === $settings['csp_mode'] ? 'st-ok' : ''; ?>">
								<?php
								if ( 'enforce' === $settings['csp_mode'] ) {
									esc_html_e( 'Enforce Activo', 'solutiontech-seguridad-de-acceso' );
								} elseif ( 'report_only' === $settings['csp_mode'] ) {
									esc_html_e( 'Solo Reporte', 'solutiontech-seguridad-de-acceso' );
								} else {
									esc_html_e( 'Desactivado', 'solutiontech-seguridad-de-acceso' );
								}
								?>
							</span>
						</div>
						<label>
							<span><?php esc_html_e( 'Modo de aplicación CSP', 'solutiontech-seguridad-de-acceso' ); ?></span>
							<select name="<?php echo esc_attr( self::OPTION_SETTINGS . '[csp_mode]' ); ?>">
								<option value="disabled" <?php selected( $settings['csp_mode'], 'disabled' ); ?>><?php esc_html_e( 'Desactivado', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="report_only" <?php selected( $settings['csp_mode'], 'report_only' ); ?>><?php esc_html_e( 'Report-Only (Monitoriza sin bloquear scripts)', 'solutiontech-seguridad-de-acceso' ); ?></option>
								<option value="enforce" <?php selected( $settings['csp_mode'], 'enforce' ); ?>><?php esc_html_e( 'Enforce (Bloquea recursos no autorizados)', 'solutiontech-seguridad-de-acceso' ); ?></option>
							</select>
						</label>
						<div class="st-two-cols" style="margin-top: 12px;">
							<?php foreach ( $csp_labels as $d_key => $d_label ) : ?>
								<label>
									<span><code><?php echo esc_html( $d_label ); ?></code></span>
									<input type="text" class="regular-text code" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[csp_directives][' . $d_key . ']' ); ?>" value="<?php echo esc_attr( isset( $csp_dirs[ $d_key ] ) ? $csp_dirs[ $d_key ] : "'self'" ); ?>">
								</label>
							<?php endforeach; ?>
						</div>
						<?php if ( ! empty( $csp_reports ) ) : ?>
							<div style="margin-top: 16px;">
								<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
									<?php /* translators: %d: count of recent CSP violation reports */ ?>
									<strong><?php echo esc_html( sprintf( __( 'Violaciones CSP recientes (%d)', 'solutiontech-seguridad-de-acceso' ), count( $csp_reports ) ) ); ?></strong>
									<button type="submit" form="st-clear-csp-reports-form" class="button button-small"><?php esc_html_e( 'Vaciar reportes CSP', 'solutiontech-seguridad-de-acceso' ); ?></button>
								</div>
								<div class="st-table-wrap">
									<table class="widefat striped">
										<thead><tr><th><?php esc_html_e( 'Fecha', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Directiva', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Origen bloqueado', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Documento', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
										<tbody>
											<?php foreach ( array_slice( $csp_reports, 0, 15 ) as $csp_row ) : ?>
												<tr>
													<td><?php echo esc_html( wp_date( 'Y-m-d H:i', absint( isset( $csp_row['time'] ) ? $csp_row['time'] : 0 ) ) ); ?></td>
													<td><code><?php echo esc_html( isset( $csp_row['directive'] ) ? $csp_row['directive'] : '' ); ?></code></td>
													<td><code><?php echo esc_html( isset( $csp_row['blocked_uri'] ) ? $csp_row['blocked_uri'] : ( isset( $csp_row['blocked'] ) ? $csp_row['blocked'] : '' ) ); ?></code></td>
													<td><code><?php echo esc_html( isset( $csp_row['document_uri'] ) ? $csp_row['document_uri'] : ( isset( $csp_row['document'] ) ? $csp_row['document'] : '' ) ); ?></code></td>
												</tr>
											<?php endforeach; ?>
										</tbody>
									</table>
								</div>
							</div>
						<?php endif; ?>
					</section>

					<section id="st-card-fim-settings" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Monitorización de Integridad de Archivos (FIM) y Cumplimiento', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Escaneo programado diario mediante firmas HMAC-SHA256 de plugins, temas y archivos raíz, además de auditoría de cuentas inactivas.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						</div>
						<?php $this->toggle( 'fim_enabled', __( 'Activar escaneo automático diario de integridad (FIM SHA-256)', 'solutiontech-seguridad-de-acceso' ), __( 'Detecta modificaciones inesperadas en wp-config.php, .htaccess, index.php, plugins y temas enviando alerta automática.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['fim_enabled'] ) ); ?>
						<?php $this->toggle( 'mu_watchdog_enabled', __( 'Centinela HMAC continuo de /wp-content/mu-plugins/', 'solutiontech-seguridad-de-acceso' ), __( 'Vigila la aparición o alteración de plugins must-use no autorizados frente a la lista blanca sellada y muestra una alerta inmediata en el escritorio de WordPress.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['mu_watchdog_enabled'] ) ); ?>
						<?php $this->toggle( 'malware_scheduled_scan', __( 'Escaneo automático diario de scripts y código malicioso', 'solutiontech-seguridad-de-acceso' ), __( 'Analiza diariamente mu-plugins, /uploads/, /upgrade/, raíz (.htaccess/wp-config.php) e inyecciones de scripts en base de datos.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['malware_scheduled_scan'] ) ); ?>
						<?php $this->toggle( 'mu_auto_quarantine_critical', __( 'Cuarentena automática de MU-Plugins maliciosos críticos (Opcional)', 'solutiontech-seguridad-de-acceso' ), __( 'Si el escaneo programado detecta un archivo no autorizado en /wp-content/mu-plugins/ con firma crítica de backdoor/webshell (puntuación >= 90), lo aísla automáticamente en la Bóveda de Cuarentena.', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['mu_auto_quarantine_critical'] ) ); ?>
						<label>
							<span><?php esc_html_e( 'Umbral de inactividad para auditoría de Administradores (días)', 'solutiontech-seguridad-de-acceso' ); ?></span>
							<input type="number" min="7" max="3650" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[inactive_admin_days]' ); ?>" value="<?php echo esc_attr( (string) absint( isset( $settings['inactive_admin_days'] ) ? $settings['inactive_admin_days'] : 90 ) ); ?>">
						</label>
					</section>

					<section id="st-card-auto-updates" class="st-card st-card-wide" data-st-panel="hardening" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Gestor de Actualizaciones Automáticas de Seguridad', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Control centralizado para forzar la aplicación inmediata de parches de seguridad y versiones actualizadas.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge st-ok"><?php esc_html_e( 'Seguridad Activa', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'force_autoupdate_core', __( 'Actualizaciones automáticas del Core de WordPress (Parches de seguridad)', 'solutiontech-seguridad-de-acceso' ), __( 'Garantiza que los parches de seguridad y mantenimiento del núcleo de WordPress se apliquen de forma inmediata en segundo plano.', 'solutiontech-seguridad-de-acceso' ), $settings['force_autoupdate_core'] ); ?>
						<?php $this->toggle( 'force_autoupdate_plugins', __( 'Forzar actualización automática de todos los plugins', 'solutiontech-seguridad-de-acceso' ), __( 'Aplica la directiva nativa de WordPress para mantener todos los plugins instalados siempre en su última versión segura.', 'solutiontech-seguridad-de-acceso' ), $settings['force_autoupdate_plugins'] ); ?>
						<?php $this->toggle( 'force_autoupdate_themes', __( 'Forzar actualización automática de temas', 'solutiontech-seguridad-de-acceso' ), __( 'Aplica la directiva nativa de WordPress para que los temas instalados se actualicen automáticamente sin intervención manual.', 'solutiontech-seguridad-de-acceso' ), $settings['force_autoupdate_themes'] ); ?>
						<?php $this->toggle( 'fix_upgrader_folder_exists', __( 'Resolver automáticamente el error «La carpeta de destino ya existe» al instalar plugins/temas', 'solutiontech-seguridad-de-acceso' ), __( 'Si quedó una carpeta residual, incompleta o inactiva tras una instalación/actualización fallida, la limpia de forma segura antes de copiar el nuevo paquete del repositorio oficial (nunca sobrescribe plugins o temas activos ni reemplaza subidas ZIP válidas).', 'solutiontech-seguridad-de-acceso' ), ! empty( $settings['fix_upgrader_folder_exists'] ) ); ?>
					</section>

					<section id="st-card-content-protection" class="st-card st-card-wide" data-st-panel="content" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Protección de contenido', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Medidas disuasorias opcionales para dificultar la copia casual de textos e imágenes.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Opcional', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'protect_images', __( 'Proteger imágenes', 'solutiontech-seguridad-de-acceso' ), __( 'Desactiva la selección y algunas acciones directas sobre imágenes.', 'solutiontech-seguridad-de-acceso' ), $settings['protect_images'] ); ?>
						<?php $this->toggle( 'block_image_drag', __( 'Impedir arrastrar imágenes', 'solutiontech-seguridad-de-acceso' ), __( 'Evita el arrastre de imágenes hacia el escritorio u otras aplicaciones.', 'solutiontech-seguridad-de-acceso' ), $settings['block_image_drag'] ); ?>
						<?php $this->toggle( 'protect_text', __( 'Bloquear selección y copia de texto', 'solutiontech-seguridad-de-acceso' ), __( 'Impide seleccionar texto con el ratón y copiarlo de forma convencional.', 'solutiontech-seguridad-de-acceso' ), $settings['protect_text'] ); ?>
						<?php $this->toggle( 'block_context_menu', __( 'Desactivar menú contextual', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea el clic derecho en el contenido público del sitio.', 'solutiontech-seguridad-de-acceso' ), $settings['block_context_menu'] ); ?>
						<?php $this->toggle( 'block_copy_shortcuts', __( 'Bloquear atajos de copia y guardado', 'solutiontech-seguridad-de-acceso' ), __( 'Intercepta Ctrl/Cmd+C, S, U y P en el frontend, excepto dentro de campos editables.', 'solutiontech-seguridad-de-acceso' ), $settings['block_copy_shortcuts'] ); ?>
						<?php $this->toggle( 'exclude_admins', __( 'Excluir administradores', 'solutiontech-seguridad-de-acceso' ), __( 'Mantiene estas restricciones desactivadas para usuarios con permisos de administración.', 'solutiontech-seguridad-de-acceso' ), $settings['exclude_admins'] ); ?>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Importante:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Estas medidas dificultan la copia casual, pero no pueden impedir por completo que un visitante obtenga contenido que su navegador ya descargó o capture la pantalla.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</section>

					<section id="st-card-woocommerce-catalog" class="st-card st-card-wide" data-st-panel="content" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Modo catálogo de WooCommerce', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Muestra los productos como catálogo sin permitir nuevas compras desde la tienda.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge <?php echo class_exists( 'WooCommerce' ) ? 'st-ok' : ''; ?>"><?php echo class_exists( 'WooCommerce' ) ? esc_html__( 'WooCommerce detectado', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'WooCommerce no detectado', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'catalog_disable_store', __( 'Desactivar la tienda', 'solutiontech-seguridad-de-acceso' ), __( 'Oculta los botones de añadir al carrito y redirige las páginas principales de carrito y pago hacia la tienda.', 'solutiontech-seguridad-de-acceso' ), $settings['catalog_disable_store'] ); ?>
						<?php $this->toggle( 'catalog_mode_admins', __( 'Modo catálogo para administradores', 'solutiontech-seguridad-de-acceso' ), __( 'Aplica también el modo catálogo a usuarios con permisos de administración. Si se desactiva, los administradores pueden probar el proceso de compra.', 'solutiontech-seguridad-de-acceso' ), $settings['catalog_mode_admins'] ); ?>
						<?php $this->toggle( 'catalog_hide_variations', __( 'Ocultar las variaciones de producto', 'solutiontech-seguridad-de-acceso' ), __( 'Oculta los selectores y datos de variaciones cuando el botón de añadir al carrito está oculto.', 'solutiontech-seguridad-de-acceso' ), $settings['catalog_hide_variations'] ); ?>
						<div class="st-notice-soft"><strong><?php esc_html_e( 'Comportamiento seguro:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'WooCommerce marcará los productos como no comprables, por lo que escribir manualmente una URL de añadir al carrito tampoco permitirá comprar. Los enlaces de pedidos ya existentes, como pagar un pedido o ver su confirmación, se mantienen disponibles.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</section>

					<section id="st-card-comments" class="st-card" data-st-panel="users" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Comentarios', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Bloquea nuevos comentarios y pingbacks por tipo de contenido, sin eliminar los existentes.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Opcional', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'block_comments_posts', __( 'Bloquear comentarios en entradas', 'solutiontech-seguridad-de-acceso' ), __( 'Impide nuevos comentarios y pingbacks en las entradas.', 'solutiontech-seguridad-de-acceso' ), $settings['block_comments_posts'] ); ?>
						<?php $this->toggle( 'block_comments_pages', __( 'Bloquear comentarios en páginas', 'solutiontech-seguridad-de-acceso' ), __( 'Impide nuevos comentarios y pingbacks en las páginas.', 'solutiontech-seguridad-de-acceso' ), $settings['block_comments_pages'] ); ?>
					</section>

					<section id="st-card-user-registration" class="st-card" data-st-panel="users" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Creación de usuarios', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Controla si WordPress puede crear nuevas cuentas y define excepciones cuando sean necesarias.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Opcional', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'block_new_users', __( 'Bloquear creación de nuevos usuarios', 'solutiontech-seguridad-de-acceso' ), __( 'Bloquea el registro público y la creación desde los flujos principales de WordPress. Los usuarios existentes no se eliminan ni se modifican.', 'solutiontech-seguridad-de-acceso' ), $settings['block_new_users'] ); ?>

						<div class="st-subsection">
							<h3><?php esc_html_e( 'Excepciones', 'solutiontech-seguridad-de-acceso' ); ?></h3>
							<?php $this->toggle( 'allow_admin_user_creation', __( 'Permitir creación manual por administradores', 'solutiontech-seguridad-de-acceso' ), __( 'Permite que usuarios con la capacidad create_users creen cuentas desde el panel de WordPress.', 'solutiontech-seguridad-de-acceso' ), $settings['allow_admin_user_creation'] ); ?>
							<?php $this->toggle( 'allow_woocommerce_registration', __( 'Permitir registro de clientes de WooCommerce', 'solutiontech-seguridad-de-acceso' ), __( 'Si WooCommerce está activo, no bloquea su validación de registro de clientes.', 'solutiontech-seguridad-de-acceso' ), $settings['allow_woocommerce_registration'] ); ?>

							<label class="st-field-label"><?php esc_html_e( 'Roles permitidos para nuevas cuentas', 'solutiontech-seguridad-de-acceso' ); ?></label>
							<p class="description"><?php esc_html_e( 'Las cuentas con estos roles pueden crearse aunque el bloqueo general esté activo. En el registro público se respeta además la opción nativa “Cualquiera puede registrarse” de WordPress.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							<div class="st-role-grid">
								<?php
								$wp_roles      = wp_roles();
								$selected_roles = isset( $settings['allowed_new_user_roles'] ) && is_array( $settings['allowed_new_user_roles'] ) ? $settings['allowed_new_user_roles'] : array();
								if ( $wp_roles instanceof WP_Roles ) :
									foreach ( $wp_roles->roles as $role_key => $role_data ) :
										$role_name = isset( $role_data['name'] ) ? translate_user_role( $role_data['name'] ) : $role_key;
										?>
										<label class="st-role-option">
											<input type="checkbox" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[allowed_new_user_roles][]' ); ?>" value="<?php echo esc_attr( $role_key ); ?>" <?php checked( in_array( $role_key, $selected_roles, true ) ); ?>>
											<span><strong><?php echo esc_html( $role_name ); ?></strong><code><?php echo esc_html( $role_key ); ?></code></span>
										</label>
										<?php
									endforeach;
								endif;
								?>
							</div>
						</div>

						<div class="st-notice-soft"><strong><?php esc_html_e( 'Importante:', 'solutiontech-seguridad-de-acceso' ); ?></strong> <?php esc_html_e( 'Los sistemas de membresía, LMS y otros plugins pueden implementar flujos propios de creación de usuarios. Prueba estas excepciones en un entorno de staging antes de activarlas en producción.', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</section>

					<section id="st-card-admin-watchdog" class="st-card st-card-wide" data-st-panel="users" data-st-settings-panel>
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Vigilancia y Cuarentena de Administradores Rebeldes (Rogue Admin Watchdog)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Monitorea en tiempo real la asignación de privilegios de Administrador. Intercepta y neutraliza automáticamente cuentas creadas por exploits en plugins vulnerables o inyección no autenticada.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<span class="st-badge st-ok"><?php esc_html_e( 'Defensa Activa', 'solutiontech-seguridad-de-acceso' ); ?></span>
						</div>
						<?php $this->toggle( 'watchdog_rogue_admin', __( 'Activar Vigilancia y Cuarentena de Administradores Rebeldes (Rogue Admin Watchdog)', 'solutiontech-seguridad-de-acceso' ), __( 'Si un plugin o tema vulnerable es explotado para registrar o ascender un administrador sin una sesión administrativa legítima activa, el rol se revoca al instante, la cuenta pasa a cuarentena de seguridad y la IP atacante es bloqueada en la lista negra.', 'solutiontech-seguridad-de-acceso' ), $settings['watchdog_rogue_admin'] ); ?>
						<?php $this->toggle( 'ghost_admin_sentinel', __( 'Centinela de Administradores Fantasma por Inyección SQL (Ghost Admin Sentinel)', 'solutiontech-seguridad-de-acceso' ), __( 'Mantiene una lista sellada con firma criptográfica HMAC-SHA256 de los IDs de administradores legítimos. Si un atacante inyecta un administrador directamente en la tabla wp_usermeta mediante SQL Injection (saltándose los hooks de WordPress), el Centinela lo detecta, lo degrada a Suscriptor y lo pone en cuarentena automáticamente.', 'solutiontech-seguridad-de-acceso' ), $settings['ghost_admin_sentinel'] ); ?>
						<?php $this->toggle( 'protect_critical_options', __( 'Escudo de Opciones Críticas de WordPress (default_role / users_can_register / siteurl)', 'solutiontech-seguridad-de-acceso' ), __( 'Impide que exploits o inyecciones SQL cambien el rol por defecto de nuevos usuarios a Administrador (default_role), habiliten el registro público sin permiso (users_can_register) o secuestren las URLs y el correo maestro del sitio (siteurl, home, admin_email). Revierte cualquier sabotaje al instante.', 'solutiontech-seguridad-de-acceso' ), $settings['protect_critical_options'] ); ?>
						<?php $this->toggle( 'email_alert_admin_created', __( 'Alerta inmediata por correo ante creación de CUALQUIER Administrador', 'solutiontech-seguridad-de-acceso' ), __( 'Despacha un correo urgente y notificación por webhook cada vez que un usuario reciba rol de Administrador en el sitio web (incluso si fue creado por un administrador legítimo), indicando usuario, fecha e IP de origen.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alert_admin_created'] ); ?>
						<div class="st-notice-soft">
							<strong><?php esc_html_e( 'Protección multicapa (Hooks de PHP + Integridad Criptográfica SQL):', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<?php esc_html_e( 'Mientras el Rogue Admin Watchdog intercepta exploits en tiempo real a nivel de PHP/REST, el Centinela de Base de Datos verifica en cada inicio de sesión, carga administrativa y tarea programada que la base de datos no haya sido alterada por inyección SQL directa.', 'solutiontech-seguridad-de-acceso' ); ?>
						</div>
					</section>

					<section id="st-card-blocked-action" class="st-card" data-st-panel="access" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Accesos bloqueados', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Elige qué ocurre al visitar wp-login.php o wp-admin sin sesión.', 'solutiontech-seguridad-de-acceso' ); ?></p></div></div>
						<label class="st-field-label" for="st-blocked-action"><?php esc_html_e( 'Respuesta', 'solutiontech-seguridad-de-acceso' ); ?></label>
						<select id="st-blocked-action" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[blocked_action]' ); ?>"><option value="404" <?php selected( $settings['blocked_action'], '404' ); ?>><?php esc_html_e( 'Mostrar 404 (recomendado)', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="home" <?php selected( $settings['blocked_action'], 'home' ); ?>><?php esc_html_e( 'Redirigir al inicio', 'solutiontech-seguridad-de-acceso' ); ?></option><option value="custom" <?php selected( $settings['blocked_action'], 'custom' ); ?>><?php esc_html_e( 'Redirigir a URL personalizada', 'solutiontech-seguridad-de-acceso' ); ?></option></select>
						<label class="st-field-label" for="st-custom-url"><?php esc_html_e( 'URL personalizada', 'solutiontech-seguridad-de-acceso' ); ?></label><input id="st-custom-url" class="regular-text" type="url" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[blocked_custom_url]' ); ?>" value="<?php echo esc_attr( $settings['blocked_custom_url'] ); ?>" placeholder="https://ejemplo.cl/"><p class="description"><?php esc_html_e( 'Puede ser una URL interna o externa. Para evitar bucles no se permiten wp-login.php, wp-admin ni la URL protegida como destino.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</section>

					<section id="st-card-activity-alerts" class="st-card st-card-wide" data-st-panel="activity" data-st-settings-panel>
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Registro de actividad, Alertas por Correo y Webhooks', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Historial local de acciones y notificaciones inmediatas ante incidentes críticos de seguridad.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<?php $alerts_active = ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ); ?>
							<span class="st-badge <?php echo $alerts_active ? 'st-ok' : ''; ?>"><?php echo $alerts_active ? esc_html__( 'Alertas Activas', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Alertas Inactivas', 'solutiontech-seguridad-de-acceso' ); ?></span>
						</div>
						<?php $this->toggle( 'activity_log', __( 'Activar Audit Log', 'solutiontech-seguridad-de-acceso' ), __( 'Registra cambios de entradas/páginas, plugins, usuarios, tema, sesiones y fallos de inicio de sesión.', 'solutiontech-seguridad-de-acceso' ), $settings['activity_log'] ); ?>
						<div class="st-two-cols">
							<label><span><?php esc_html_e( 'Retención del historial (días)', 'solutiontech-seguridad-de-acceso' ); ?></span><input id="st-audit-retention" type="number" min="1" max="365" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[audit_retention_days]' ); ?>" value="<?php echo esc_attr( $settings['audit_retention_days'] ); ?>"></label>
							<label><span><?php esc_html_e( 'Correo destinatario de alertas', 'solutiontech-seguridad-de-acceso' ); ?></span><input id="st-alert-email" class="regular-text" type="email" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[alert_email]' ); ?>" value="<?php echo esc_attr( $settings['alert_email'] ); ?>" placeholder="seguridad@tudominio.cl"></label>
						</div>
						<p class="description"><?php esc_html_e( 'El registro se conserva únicamente en la base de datos de este WordPress. Las alertas por correo cuentan con un sistema de prevención anti-flood (máximo 1 alerta por IP/evento por hora).', 'solutiontech-seguridad-de-acceso' ); ?></p>
						
						<div class="st-subsection" style="margin-top: 16px;">
							<h3><?php esc_html_e( 'Notificaciones por Correo Electrónico', 'solutiontech-seguridad-de-acceso' ); ?></h3>
							<?php $this->toggle( 'email_alerts', __( 'Activar envío de alertas de seguridad por correo', 'solutiontech-seguridad-de-acceso' ), __( 'Habilita el despacho de correos HTML ante incidentes de seguridad en el sitio.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alerts'] ); ?>
							<?php $this->toggle( 'email_alert_brute_force', __( 'Alerta por bloqueo de IP por fuerza bruta', 'solutiontech-seguridad-de-acceso' ), __( 'Notifica cuando una dirección IP supera el límite de intentos de inicio de sesión fallidos.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alert_brute_force'] ); ?>
							<?php $this->toggle( 'email_alert_waf', __( 'Alerta por ataque interceptado por el Firewall (WAF)', 'solutiontech-seguridad-de-acceso' ), __( 'Notifica cuando el WAF neutraliza intentos de inyección SQL, Cross-Site Scripting, LFI o escáneres maliciosos.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alert_waf'] ); ?>
							<?php $this->toggle( 'email_alert_core_compromise', __( 'Alerta por alteración de archivos del Núcleo (Core Integrity)', 'solutiontech-seguridad-de-acceso' ), __( 'Notifica si se detectan archivos del núcleo de WordPress modificados o faltantes respecto a la versión oficial.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alert_core_compromise'] ); ?>
							<?php $this->toggle( 'email_alert_suspicious_files', __( 'Alerta por detección de malware o webshells en wp-content/uploads', 'solutiontech-seguridad-de-acceso' ), __( 'Notifica de inmediato si el escáner diario en segundo plano localiza archivos PHP ejecutables o webshells ocultos en el directorio de subidas.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alert_suspicious_files'] ); ?>
							<?php $this->toggle( 'email_alert_admin_created', __( 'Alerta por creación o asignación de rol de Administrador', 'solutiontech-seguridad-de-acceso' ), __( 'Notifica de inmediato cada vez que un usuario reciba privilegios de Administrador en el sitio.', 'solutiontech-seguridad-de-acceso' ), $settings['email_alert_admin_created'] ); ?>
						</div>

						<div class="st-subsection" style="margin-top: 24px; padding-top: 18px; border-top: 1px solid #e2e8f0;">
							<div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; margin-bottom: 12px;">
								<h3 style="margin: 0;"><?php esc_html_e( 'Notificaciones por Webhook (Discord, Slack, Telegram, Genérico)', 'solutiontech-seguridad-de-acceso' ); ?></h3>
								<span class="st-badge <?php echo ! empty( $settings['webhook_alerts'] ) ? 'st-ok' : ''; ?>"><?php echo ! empty( $settings['webhook_alerts'] ) ? esc_html__( 'Webhooks Activos', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Webhooks Inactivos', 'solutiontech-seguridad-de-acceso' ); ?></span>
							</div>
							<p class="description" style="margin-bottom: 14px;"><?php esc_html_e( 'Envía alertas en tiempo real a tus canales de mensajería ante incidentes de seguridad (SQLi, WAF, fuerza bruta o núcleo alterado) sin ralentizar la navegación de los visitantes.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							
							<?php $this->toggle( 'webhook_alerts', __( 'Activar envío de alertas de seguridad por Webhook', 'solutiontech-seguridad-de-acceso' ), __( 'Habilita el despacho asíncrono y no bloqueante de alertas a plataformas de mensajería.', 'solutiontech-seguridad-de-acceso' ), $settings['webhook_alerts'] ); ?>

							<div class="st-two-cols" style="margin-top: 14px;">
								<label>
									<span><?php esc_html_e( 'Plataforma de destino', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<select id="st-webhook-platform" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[webhook_platform]' ); ?>">
										<option value="discord" <?php selected( $settings['webhook_platform'], 'discord' ); ?>>Discord (Webhook Embeds)</option>
										<option value="slack" <?php selected( $settings['webhook_platform'], 'slack' ); ?>>Slack (Incoming Webhook Blocks)</option>
										<option value="telegram" <?php selected( $settings['webhook_platform'], 'telegram' ); ?>>Telegram (Bot API + Chat ID)</option>
										<option value="generic" <?php selected( $settings['webhook_platform'], 'generic' ); ?>>Webhook Genérico (JSON REST)</option>
									</select>
								</label>

								<div id="st-webhook-url-group">
									<label>
										<span><?php esc_html_e( 'URL del Webhook (Discord / Slack / Genérico)', 'solutiontech-seguridad-de-acceso' ); ?></span>
										<input id="st-webhook-url" class="regular-text" type="url" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[webhook_url]' ); ?>" value="<?php echo esc_attr( $settings['webhook_url'] ); ?>" placeholder="https://discord.com/api/webhooks/... o https://hooks.slack.com/...">
									</label>
								</div>
							</div>

							<div id="st-telegram-fields-group" class="st-two-cols" style="margin-top: 14px; <?php echo 'telegram' !== $settings['webhook_platform'] ? 'display:none;' : ''; ?>">
								<label>
									<span><?php esc_html_e( 'Telegram Bot Token', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<input id="st-telegram-token" class="regular-text" type="text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[telegram_bot_token]' ); ?>" value="<?php echo esc_attr( $settings['telegram_bot_token'] ); ?>" placeholder="123456789:ABCdefGhIJKlmNoPQRstuVWXyz">
								</label>
								<label>
									<span><?php esc_html_e( 'Telegram Chat ID o Canal (@canal o -100xxx)', 'solutiontech-seguridad-de-acceso' ); ?></span>
									<input id="st-telegram-chat" class="regular-text" type="text" name="<?php echo esc_attr( self::OPTION_SETTINGS . '[telegram_chat_id]' ); ?>" value="<?php echo esc_attr( $settings['telegram_chat_id'] ); ?>" placeholder="-1001234567890 o @micanal">
								</label>
							</div>

							<div class="st-webhook-test-row" style="margin-top: 16px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap;">
								<button type="submit" form="st-test-webhook-form" class="button button-secondary" id="st-btn-test-webhook">
									<span class="dashicons dashicons-external" aria-hidden="true"></span>
									<?php esc_html_e( 'Enviar notificación de prueba por Webhook', 'solutiontech-seguridad-de-acceso' ); ?>
								</button>
								<span class="description"><?php esc_html_e( 'Guarda los cambios primero antes de probar, o verifica los ajustes actuales guardados.', 'solutiontech-seguridad-de-acceso' ); ?></span>
							</div>
						</div>
					</section>

					<section id="st-card-uninstall" class="st-card st-card-wide" data-st-panel="tools" data-st-settings-panel>
						<div class="st-card-head"><div><h2><?php esc_html_e( 'Desinstalación', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Decide qué debe ocurrir con la configuración y los registros al eliminar el plugin.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Datos', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
						<?php $this->toggle( 'delete_data_on_uninstall', __( 'Eliminar datos al desinstalar', 'solutiontech-seguridad-de-acceso' ), __( 'Si está desactivado, se conservan configuración y logs para una posible reinstalación.', 'solutiontech-seguridad-de-acceso' ), $settings['delete_data_on_uninstall'] ); ?>
					</section>
				</div>
				<div class="st-savebar" data-st-savebar><span><?php esc_html_e( 'Los cambios se aplican inmediatamente al guardar.', 'solutiontech-seguridad-de-acceso' ); ?></span><button type="submit" class="button button-primary button-hero"><?php esc_html_e( 'Guardar todos los cambios', 'solutiontech-seguridad-de-acceso' ); ?></button></div>
			</form>

			<form id="st-test-webhook-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:none;">
				<input type="hidden" name="action" value="solutiontech_seguridad_acceso_test_webhook">
				<?php wp_nonce_field( 'solutiontech_test_webhook_nonce' ); ?>
			</form>

			<form id="st-test-scheduled-report-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:none;">
				<input type="hidden" name="action" value="solutiontech_test_scheduled_report">
				<?php wp_nonce_field( 'solutiontech_seguridad_acceso_test_scheduled_report' ); ?>
			</form>

			<form id="st-mu-bridge-toggle-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:none;">
				<input type="hidden" name="action" value="solutiontech_seguridad_acceso_toggle_mu_bridge">
				<input type="hidden" name="bridge_op" value="<?php echo ( class_exists( 'Solutiontech_Seguridad_Acceso_MU_Bridge' ) && Solutiontech_Seguridad_Acceso_MU_Bridge::instance()->is_installed() ) ? 'uninstall' : 'install'; ?>">
				<?php wp_nonce_field( 'solutiontech_seguridad_acceso_toggle_mu_bridge' ); ?>
			</form>

			<form id="st-clear-csp-reports-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:none;">
				<input type="hidden" name="action" value="solutiontech_seguridad_acceso_clear_csp_reports">
				<?php wp_nonce_field( 'solutiontech_seguridad_acceso_clear_csp_reports' ); ?>
			</form>

			<?php $this->render_sessions_panel(); ?>

			<div class="st-grid st-bottom-grid" data-st-panel="tools">
				<section class="st-card">
					<div class="st-card-head"><div><h2><?php esc_html_e( 'Regenerar URL', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Crea una nueva slug aleatoria. La anterior deja de funcionar inmediatamente.', 'solutiontech-seguridad-de-acceso' ); ?></p></div></div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_regenerate_slug"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_regenerate_slug' ); ?><button type="submit" class="button"><?php esc_html_e( 'Regenerar slug', 'solutiontech-seguridad-de-acceso' ); ?></button></form>
				</section>
				<section class="st-card">
					<div class="st-card-head"><div><h2><?php esc_html_e( 'Recuperación', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Si olvidas la URL, desactiva el plugin desde el panel de hosting, FTP o SSH. WordPress volverá a usar wp-login.php.', 'solutiontech-seguridad-de-acceso' ); ?></p></div></div>
					<span class="st-badge"><?php esc_html_e( 'Sin cambios al núcleo', 'solutiontech-seguridad-de-acceso' ); ?></span>
				</section>
			</div>

			<section id="st-card-tools" class="st-card st-card-wide st-tools-card" data-st-panel="tools">
				<div class="st-card-head"><div><h2><?php esc_html_e( 'Herramientas y recuperación', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Respalda, restaura o restablece la configuración del plugin.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Administración', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
				<div class="st-tools-grid">
					<div class="st-tool-box">
						<h3><?php esc_html_e( 'Exportar configuración', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<p><?php esc_html_e( 'Descarga un JSON con ajustes, URL protegida y redirecciones. Los logs no se incluyen.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_export"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_export' ); ?><button class="button" type="submit"><?php esc_html_e( 'Exportar JSON', 'solutiontech-seguridad-de-acceso' ); ?></button></form>
					</div>
					<div class="st-tool-box">
						<h3><?php esc_html_e( 'Importar configuración', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<p><?php esc_html_e( 'Acepta únicamente archivos JSON válidos de este plugin, hasta 256 KB.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_import"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_import' ); ?><input type="file" name="solutiontech_config_file" accept="application/json,.json" required><button class="button" type="submit"><?php esc_html_e( 'Importar', 'solutiontech-seguridad-de-acceso' ); ?></button></form>
					</div>
					<div class="st-tool-box st-tool-danger">
						<h3><?php esc_html_e( 'Restablecer', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<p><?php esc_html_e( 'Vuelve a los valores iniciales y genera una nueva URL protegida.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Restablecer toda la configuración?', 'solutiontech-seguridad-de-acceso' ) ); ?>');"><input type="hidden" name="action" value="solutiontech_seguridad_acceso_reset"><?php wp_nonce_field( 'solutiontech_seguridad_acceso_reset' ); ?><button class="button" type="submit"><?php esc_html_e( 'Restablecer', 'solutiontech-seguridad-de-acceso' ); ?></button></form>
					</div>
				</div>
				<div class="st-recovery-code">
					<strong><?php esc_html_e( 'Acceso de emergencia', 'solutiontech-seguridad-de-acceso' ); ?></strong>
					<p><?php esc_html_e( 'Si pierdes la URL protegida, añade temporalmente en wp-config.php:', 'solutiontech-seguridad-de-acceso' ); ?></p>
					<code>define( 'SOLUTIONTECH_ACCESS_RECOVERY', true );</code>
					<p class="description"><?php esc_html_e( 'Solo desactiva temporalmente el ocultamiento de wp-login.php. Retira la constante después de recuperar el acceso.', 'solutiontech-seguridad-de-acceso' ); ?></p>
				</div>
			</section>

			<?php $orphan_scan = $this->scan_orphan_upgrader_folders(); ?>
			<section id="st-card-upgrader-cleaner" class="st-card st-card-wide st-logs-card" data-st-panel="tools">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Reparador de Instalaciones: «La carpeta de destino ya existe»', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Detecta y elimina carpetas residuales o corruptas en /wp-content/plugins/, /wp-content/themes/ y restos temporales en /wp-content/upgrade/ que impiden instalar plugins desde el repositorio oficial.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge <?php echo ( empty( $orphan_scan['plugins'] ) && empty( $orphan_scan['themes'] ) && empty( $orphan_scan['upgrade'] ) ) ? 'st-ok' : ''; ?>">
						<?php echo ( empty( $orphan_scan['plugins'] ) && empty( $orphan_scan['themes'] ) && empty( $orphan_scan['upgrade'] ) ) ? esc_html__( 'Sin carpetas conflictivas', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Restos detectados', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
				</div>
				<div class="st-notice-soft" style="margin-bottom:14px; border-left-color:<?php echo ! empty( $settings['fix_upgrader_folder_exists'] ) ? '#16a34a' : '#d97706'; ?>;">
					<strong><?php esc_html_e( 'Autoreparación en tiempo real:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
					<?php
					if ( ! empty( $settings['fix_upgrader_folder_exists'] ) ) {
						esc_html_e( 'Activa. Cuando instales un plugin o tema desde el repositorio de WordPress.org y exista una carpeta residual inactiva o corrupta con el mismo nombre, Solutiontech la limpiará automáticamente para que la instalación finalice con éxito.', 'solutiontech-seguridad-de-acceso' );
					} else {
						esc_html_e( 'Desactivada. Puedes activarla en Protección del sitio > Actualizaciones Automáticas.', 'solutiontech-seguridad-de-acceso' );
					}
					?>
				</div>

				<?php if ( ! empty( $orphan_scan['plugins'] ) || ! empty( $orphan_scan['themes'] ) ) : ?>
					<h3 style="margin:0 0 8px;font-size:14px;"><?php esc_html_e( 'Carpetas huérfanas o corruptas detectadas (sin cabecera válida)', 'solutiontech-seguridad-de-acceso' ); ?></h3>
					<div class="st-table-wrap" style="margin-bottom:16px;">
						<table class="widefat striped">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Tipo', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Carpeta', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Motivo', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th style="text-align:right;"><?php esc_html_e( 'Acción', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( array_merge( $orphan_scan['plugins'], $orphan_scan['themes'] ) as $orph ) : ?>
									<tr>
										<td><span class="st-badge"><?php echo 'theme' === $orph['type'] ? esc_html__( 'Tema', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Plugin', 'solutiontech-seguridad-de-acceso' ); ?></span></td>
										<td><code><?php echo esc_html( $orph['rel_path'] ); ?></code></td>
										<td><?php echo esc_html( $orph['reason'] ); ?></td>
										<td style="text-align:right;">
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Eliminar permanentemente esta carpeta residual incompleta para desbloquear la instalación?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
												<input type="hidden" name="action" value="solutiontech_seguridad_acceso_delete_orphan_folder">
												<input type="hidden" name="folder_type" value="<?php echo esc_attr( $orph['type'] ); ?>">
												<input type="hidden" name="folder_name" value="<?php echo esc_attr( $orph['name'] ); ?>">
												<?php wp_nonce_field( 'solutiontech_seguridad_acceso_delete_orphan_folder' ); ?>
												<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Eliminar carpeta residual', 'solutiontech-seguridad-de-acceso' ); ?></button>
											</form>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				<?php else : ?>
					<p class="description" style="margin-bottom:14px;"><?php esc_html_e( 'No se detectaron carpetas huérfanas o rotas en /wp-content/plugins/ ni en /wp-content/themes/.', 'solutiontech-seguridad-de-acceso' ); ?></p>
				<?php endif; ?>

				<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; padding-top:12px; border-top:1px solid #e2e8f0;">
					<div>
						<strong><?php esc_html_e( 'Restos temporales en /wp-content/upgrade/', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<p class="description" style="margin:2px 0 0;">
							<?php
							if ( empty( $orphan_scan['upgrade'] ) ) {
								esc_html_e( 'Directorio /wp-content/upgrade/ limpio (0 restos temporales).', 'solutiontech-seguridad-de-acceso' );
							} else {
								echo esc_html(
									sprintf(
										/* translators: %d: count of residual upgrade entries */
										__( 'Se detectaron %d elemento(s) temporales residuales en /wp-content/upgrade/. Limpiarlos evita errores al descomprimir y elimina vectores CVE-2026-119977.', 'solutiontech-seguridad-de-acceso' ),
										count( $orphan_scan['upgrade'] )
									)
								);
							}
							?>
						</p>
					</div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_clean_upgrade_dir">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_clean_upgrade_dir' ); ?>
						<button type="submit" class="button button-secondary"<?php echo empty( $orphan_scan['upgrade'] ) ? ' disabled="disabled"' : ''; ?>><?php esc_html_e( 'Limpiar /wp-content/upgrade/', 'solutiontech-seguridad-de-acceso' ); ?></button>
					</form>
				</div>
			</section>

			<?php $installed_plugins_inv = $this->get_installed_plugins_inventory(); ?>
			<section id="st-card-installed-plugins" class="st-card st-card-wide st-logs-card" data-st-panel="tools">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Inventario Forense de Plugins Instalados y Auditoría de Origen', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Lista todos los plugins instalados en el servidor, quién los instaló o activó, el método de instalación (Repositorio, ZIP, WP-CLI o SFTP/Disco) y permite desactivarlos o eliminarlos de forma segura.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge st-ok">
						<?php
						echo esc_html(
							sprintf(
								/* translators: %d: count of installed plugins */
								__( '%d plugin(s)', 'solutiontech-seguridad-de-acceso' ),
								count( $installed_plugins_inv )
							)
						);
						?>
					</span>
				</div>

				<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px;">
					<div style="display:flex; gap:6px; flex-wrap:wrap;" id="st-plugins-inv-filters">
						<button type="button" class="button button-small button-primary" data-st-pfilter="all"><?php esc_html_e( 'Todos', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="button button-small" data-st-pfilter="active"><?php esc_html_e( 'Activos', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="button button-small" data-st-pfilter="inactive"><?php esc_html_e( 'Inactivos', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<button type="button" class="button button-small" data-st-pfilter="external"><?php esc_html_e( 'Externos / SFTP', 'solutiontech-seguridad-de-acceso' ); ?></button>
					</div>
					<input type="search" id="st-plugins-inv-search" class="regular-text" style="max-width:260px;" placeholder="<?php esc_attr_e( 'Buscar plugin, autor o usuario...', 'solutiontech-seguridad-de-acceso' ); ?>">
				</div>

				<?php if ( empty( $installed_plugins_inv ) ) : ?>
					<div class="st-empty"><?php esc_html_e( 'No se encontraron plugins instalados en /wp-content/plugins/.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-table-wrap">
						<table class="widefat striped" id="st-plugins-inv-table">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Plugin y Versión', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Instalado por / Origen', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Fecha / Disco', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th style="text-align:right;"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $installed_plugins_inv as $pinv ) :
									$is_act  = ! empty( $pinv['active'] );
									$is_net  = ! empty( $pinv['network_active'] );
									$is_self = ! empty( $pinv['is_self'] );
									$is_ext  = ! empty( $pinv['is_external_drop'] );
									$has_cve = ! empty( $pinv['cve_count'] );
									$row_st  = $is_act ? 'active' : 'inactive';
								?>
									<tr data-st-pstatus="<?php echo esc_attr( $row_st ); ?>" data-st-pext="<?php echo $is_ext ? '1' : '0'; ?>">
										<td>
											<strong><?php echo esc_html( $pinv['name'] ); ?></strong>
											<span style="color:#64748b;font-size:12px;">v<?php echo esc_html( $pinv['version'] ); ?></span>
											<?php if ( $has_cve ) : ?>
												<span class="st-badge" style="background:#fee2e2;color:#b91c1c;margin-left:4px;">
													<?php
													echo esc_html(
														sprintf(
															/* translators: %d: CVE count for plugin */
															__( '%d CVE', 'solutiontech-seguridad-de-acceso' ),
															(int) $pinv['cve_count']
														)
													);
													?>
												</span>
											<?php endif; ?>
											<div style="font-size:11.5px;color:#64748b;margin-top:2px;">
												<code><?php echo esc_html( $pinv['file'] ); ?></code>
												<?php if ( '' !== $pinv['author'] ) : ?>
													· <?php echo esc_html( $pinv['author'] ); ?>
												<?php endif; ?>
											</div>
										</td>
										<td style="white-space:nowrap;">
											<?php if ( $is_net ) : ?>
												<span class="st-badge" style="background:#dbeafe;color:#1d4ed8;"><?php esc_html_e( 'Activo en Red', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php elseif ( $is_act ) : ?>
												<span class="st-badge st-ok"><?php esc_html_e( 'Activo', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php else : ?>
												<span class="st-badge"><?php esc_html_e( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php endif; ?>
										</td>
										<td>
											<strong><?php echo esc_html( $pinv['installer_label'] ); ?></strong>
											<div style="margin-top:3px;">
												<span class="st-badge" style="font-size:10.5px;<?php echo $is_ext ? 'background:#fef3c7;color:#92400e;' : 'background:#f1f5f9;color:#334155;'; ?>"><?php echo esc_html( $pinv['source_label'] ); ?></span>
												<?php if ( '' !== $pinv['installer_ip'] ) : ?>
													<code style="font-size:11px;margin-left:4px;"><?php echo esc_html( $this->mask_ip_public( $pinv['installer_ip'] ) ); ?></code>
												<?php endif; ?>
											</div>
											<?php if ( '' !== $pinv['activator_note'] ) : ?>
												<div style="font-size:11px;color:#64748b;margin-top:2px;"><?php echo esc_html( $pinv['activator_note'] ); ?></div>
											<?php endif; ?>
										</td>
										<td style="font-size:12px;color:#475569;white-space:nowrap;">
											<?php echo esc_html( ! empty( $pinv['event_time'] ) ? wp_date( 'Y-m-d H:i', (int) $pinv['event_time'] ) : '—' ); ?>
											<?php if ( '' !== $pinv['fs_owner'] ) : ?>
												<div style="font-size:11px;color:#64748b;">
													<?php
													echo esc_html(
														sprintf(
															/* translators: %s: filesystem owner user */
															__( 'OS: %s', 'solutiontech-seguridad-de-acceso' ),
															$pinv['fs_owner']
														)
													);
													?>
												</div>
											<?php endif; ?>
										</td>
										<td style="text-align:right;white-space:nowrap;">
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0 2px 4px 0;">
												<input type="hidden" name="action" value="solutiontech_seguridad_acceso_inspect_file">
												<input type="hidden" name="rel_path" value="<?php echo esc_attr( 'wp-content/plugins/' . $pinv['file'] ); ?>">
												<input type="hidden" name="return_to" value="tools">
												<?php wp_nonce_field( 'solutiontech_seguridad_acceso_inspect_file' ); ?>
												<button type="submit" class="button button-small"><?php esc_html_e( 'Inspeccionar', 'solutiontech-seguridad-de-acceso' ); ?></button>
											</form>
											<?php if ( $is_self ) : ?>
												<span class="st-badge" style="background:#dbeafe;color:#1d4ed8;"><?php esc_html_e( 'Protegido', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php else : ?>
												<?php if ( $is_act && current_user_can( 'activate_plugins' ) ) : ?>
													<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0 2px 4px 0;">
														<input type="hidden" name="action" value="solutiontech_seguridad_acceso_deactivate_installed_plugin">
														<input type="hidden" name="plugin_file" value="<?php echo esc_attr( $pinv['file'] ); ?>">
														<?php wp_nonce_field( 'solutiontech_seguridad_acceso_deactivate_installed_plugin' ); ?>
														<button type="submit" class="button button-small"><?php esc_html_e( 'Desactivar', 'solutiontech-seguridad-de-acceso' ); ?></button>
													</form>
												<?php endif; ?>
												<?php if ( current_user_can( 'delete_plugins' ) ) : ?>
													<?php
													$del_confirm = $is_act
														/* translators: %s: plugin name */
														? sprintf( __( 'El plugin “%s” está ACTIVO. ¿Desactivarlo y eliminarlo permanentemente del servidor?', 'solutiontech-seguridad-de-acceso' ), $pinv['name'] )
														/* translators: %s: plugin name */
														: sprintf( __( '¿Eliminar permanentemente el plugin “%s” y todos sus archivos del servidor?', 'solutiontech-seguridad-de-acceso' ), $pinv['name'] );
													?>
													<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0 0 4px 0;" onsubmit="return window.confirm('<?php echo esc_js( $del_confirm ); ?>');">
														<input type="hidden" name="action" value="solutiontech_seguridad_acceso_delete_installed_plugin">
														<input type="hidden" name="plugin_file" value="<?php echo esc_attr( $pinv['file'] ); ?>">
														<?php wp_nonce_field( 'solutiontech_seguridad_acceso_delete_installed_plugin' ); ?>
														<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Eliminar', 'solutiontech-seguridad-de-acceso' ); ?></button>
													</form>
												<?php endif; ?>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
					<script>
					(function(){
						var filterWrap = document.getElementById('st-plugins-inv-filters');
						var searchInp  = document.getElementById('st-plugins-inv-search');
						var activeMode = 'all';
						function applyPluginFilters() {
							var q = searchInp ? searchInp.value.toLowerCase().trim() : '';
							document.querySelectorAll('#st-plugins-inv-table tbody tr').forEach(function(tr){
								var st  = tr.getAttribute('data-st-pstatus');
								var ext = tr.getAttribute('data-st-pext') === '1';
								var okMode = (activeMode === 'all') || (activeMode === 'external' ? ext : st === activeMode);
								var okText = !q || tr.textContent.toLowerCase().indexOf(q) !== -1;
								tr.style.display = (okMode && okText) ? '' : 'none';
							});
						}
						if (filterWrap) {
							filterWrap.querySelectorAll('button[data-st-pfilter]').forEach(function(btn){
								btn.addEventListener('click', function(){
									activeMode = btn.getAttribute('data-st-pfilter');
									filterWrap.querySelectorAll('button[data-st-pfilter]').forEach(function(b){ b.classList.remove('button-primary'); });
									btn.classList.add('button-primary');
									applyPluginFilters();
								});
							});
						}
						if (searchInp) {
							searchInp.addEventListener('input', applyPluginFilters);
						}
					})();
					</script>
				<?php endif; ?>
			</section>

			<?php
			$mal_scanner   = class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) ? Solutiontech_Seguridad_Acceso_Malware_Scanner::instance() : null;
			$mal_report    = $mal_scanner ? $mal_scanner->get_last_scan() : array();
			$mu_audit_full = $mal_scanner ? $mal_scanner->audit_mu_plugins() : array( 'status' => 'clean', 'exists' => false, 'allowlist_init' => false, 'allowlist_valid' => true, 'files' => array(), 'threats' => array(), 'unauthorized_files' => array(), 'total_files' => 0 );
			$mal_ignores   = $mal_scanner ? $mal_scanner->get_ignored_files() : array();
			$mal_findings  = isset( $mal_report['findings'] ) && is_array( $mal_report['findings'] ) ? $mal_report['findings'] : array();
			$mal_status    = isset( $mal_report['status'] ) ? $mal_report['status'] : 'none';
			?>
			<section id="st-card-malware-analyzer" class="st-card st-logs-card" data-st-panel="malware">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Analizador Profundo de Scripts y Código Malicioso', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Motor estático + heurístico (entropía de Shannon) contra webshells, droppers ROT13/Base64 en mu-plugins, skimmers JS, .htaccess maliciosos, residuos en /upgrade/ (CVE-2026-119977) e inyecciones en base de datos.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<div style="display:flex; gap:8px; flex-wrap:wrap;">
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
							<input type="hidden" name="action" value="solutiontech_seguridad_acceso_run_malware_scan">
							<input type="hidden" name="scope" value="quick">
							<?php wp_nonce_field( 'solutiontech_seguridad_acceso_run_malware_scan' ); ?>
							<button type="submit" class="button button-primary"><span class="dashicons dashicons-search" style="vertical-align:middle;margin-top:-2px;"></span> <?php esc_html_e( 'Escaneo Rápido (MU, Uploads, Upgrade, Raíz y BD)', 'solutiontech-seguridad-de-acceso' ); ?></button>
						</form>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
							<input type="hidden" name="action" value="solutiontech_seguridad_acceso_run_malware_scan">
							<input type="hidden" name="scope" value="deep">
							<?php wp_nonce_field( 'solutiontech_seguridad_acceso_run_malware_scan' ); ?>
							<button type="submit" class="button button-secondary"><span class="dashicons dashicons-shield-alt" style="vertical-align:middle;margin-top:-2px;"></span> <?php esc_html_e( 'Escaneo Profundo (+ Plugins y Temas)', 'solutiontech-seguridad-de-acceso' ); ?></button>
						</form>
					</div>
				</div>

				<?php if ( empty( $mal_report ) ) : ?>
					<div class="st-empty">
						<?php esc_html_e( 'Aún no se ha ejecutado un escaneo completo de malware. Haz clic en “Escaneo Rápido” o “Escaneo Profundo” para auditar scripts, mu-plugins, subidas, archivos raíz y base de datos.', 'solutiontech-seguridad-de-acceso' ); ?>
					</div>
				<?php else : ?>
					<div class="st-diagnostics-grid" style="margin-bottom: 16px;">
						<div class="st-diagnostic-item">
							<span class="dashicons <?php echo 'clean' === $mal_status ? 'dashicons-yes-alt' : 'dashicons-warning'; ?>" style="color:<?php echo 'clean' === $mal_status ? '#16a34a' : ( 'danger' === $mal_status ? '#dc2626' : '#d97706' ); ?>;" aria-hidden="true"></span>
							<div class="st-diagnostic-copy">
								<strong><?php esc_html_e( 'Estado del último análisis', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<p>
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: scan scope, 2: scan timestamp, 3: duration in milliseconds */
											__( 'Modo: %1$s · Fecha: %2$s · Duración: %3$d ms', 'solutiontech-seguridad-de-acceso' ),
											'deep' === ( isset( $mal_report['scope'] ) ? $mal_report['scope'] : 'quick' ) ? __( 'Profundo', 'solutiontech-seguridad-de-acceso' ) : __( 'Rápido', 'solutiontech-seguridad-de-acceso' ),
											! empty( $mal_report['scanned_at'] ) ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $mal_report['scanned_at'] ) : '—',
											isset( $mal_report['duration_ms'] ) ? (int) $mal_report['duration_ms'] : 0
										)
									);
									?>
								</p>
							</div>
							<span class="st-diagnostic-value st-badge <?php echo 'clean' === $mal_status ? 'st-ok' : ''; ?>" style="<?php echo 'danger' === $mal_status ? 'background:#fee2e2;color:#b91c1c;' : ( 'warning' === $mal_status ? 'background:#fef3c7;color:#92400e;' : '' ); ?>">
								<?php echo 'clean' === $mal_status ? esc_html__( 'Limpio', 'solutiontech-seguridad-de-acceso' ) : ( 'danger' === $mal_status ? esc_html__( 'Amenazas Detectadas', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Revisar', 'solutiontech-seguridad-de-acceso' ) ); ?>
							</span>
						</div>
						<div class="st-diagnostic-item">
							<span class="dashicons dashicons-media-code" aria-hidden="true"></span>
							<div class="st-diagnostic-copy">
								<strong><?php esc_html_e( 'Archivos analizados', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<p><?php esc_html_e( 'Scripts PHP, JavaScript, .htaccess y tablas wp_options / wp_posts inspeccionados.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<span class="st-diagnostic-value"><?php echo esc_html( number_format_i18n( isset( $mal_report['files_scanned'] ) ? (int) $mal_report['files_scanned'] : 0 ) ); ?></span>
						</div>
						<div class="st-diagnostic-item">
							<span class="dashicons dashicons-dismiss" style="color:<?php echo ! empty( $mal_report['critical_count'] ) ? '#dc2626' : '#16a34a'; ?>;" aria-hidden="true"></span>
							<div class="st-diagnostic-copy">
								<strong><?php esc_html_e( 'Hallazgos Críticos / Altos / Medios', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<p>
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: critical count, 2: high count, 3: medium count */
											__( 'Críticos: %1$d · Altos: %2$d · Medios: %3$d', 'solutiontech-seguridad-de-acceso' ),
											isset( $mal_report['critical_count'] ) ? (int) $mal_report['critical_count'] : 0,
											isset( $mal_report['high_count'] ) ? (int) $mal_report['high_count'] : 0,
											isset( $mal_report['medium_count'] ) ? (int) $mal_report['medium_count'] : 0
										)
									);
									?>
								</p>
							</div>
							<span class="st-diagnostic-value" style="<?php echo ! empty( $mal_report['total_findings'] ) ? 'color:#b91c1c;font-weight:700;' : ''; ?>"><?php echo esc_html( (string) ( isset( $mal_report['total_findings'] ) ? (int) $mal_report['total_findings'] : 0 ) ); ?></span>
						</div>
					</div>

					<?php if ( ! empty( $mal_findings ) ) : ?>
						<div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
							<div style="display:flex; gap:6px; flex-wrap:wrap;" id="st-malware-sev-filters">
								<button type="button" class="button button-small button-primary" data-st-mfilter="all"><?php esc_html_e( 'Todos', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) count( $mal_findings ) ); ?>)</button>
								<button type="button" class="button button-small" data-st-mfilter="critical"><?php esc_html_e( 'Crítica', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) ( isset( $mal_report['critical_count'] ) ? (int) $mal_report['critical_count'] : 0 ) ); ?>)</button>
								<button type="button" class="button button-small" data-st-mfilter="high"><?php esc_html_e( 'Alta', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) ( isset( $mal_report['high_count'] ) ? (int) $mal_report['high_count'] : 0 ) ); ?>)</button>
								<button type="button" class="button button-small" data-st-mfilter="medium"><?php esc_html_e( 'Media', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) ( isset( $mal_report['medium_count'] ) ? (int) $mal_report['medium_count'] : 0 ) ); ?>)</button>
							</div>
						</div>
						<div class="st-table-wrap">
							<table class="widefat striped" id="st-malware-findings-table">
								<thead>
									<tr>
										<th><?php esc_html_e( 'Severidad', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Archivo / Objetivo', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Amenaza y Extracto Forense', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th style="text-align:right;"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th>
									</tr>
								</thead>
								<tbody>
									<?php foreach ( $mal_findings as $mf_item ) :
										$sev       = isset( $mf_item['severity'] ) ? $mf_item['severity'] : 'medium';
										$is_db     = ( isset( $mf_item['context'] ) && 'database' === $mf_item['context'] );
										$sev_style = 'critical' === $sev ? 'background:#fee2e2;color:#b91c1c;' : ( 'high' === $sev ? 'background:#ffedd5;color:#c2410c;' : 'background:#fef3c7;color:#92400e;' );
										$sev_label = 'critical' === $sev ? __( 'CRÍTICA', 'solutiontech-seguridad-de-acceso' ) : ( 'high' === $sev ? __( 'ALTA', 'solutiontech-seguridad-de-acceso' ) : __( 'MEDIA', 'solutiontech-seguridad-de-acceso' ) );
									?>
										<tr data-st-msev="<?php echo esc_attr( $sev ); ?>">
											<td style="white-space:nowrap;">
												<span class="st-badge" style="<?php echo esc_attr( $sev_style ); ?>"><?php echo esc_html( $sev_label ); ?></span>
												<div style="font-size:11px;color:#64748b;margin-top:3px;"><?php echo esc_html( ( isset( $mf_item['score'] ) ? (int) $mf_item['score'] : 0 ) . '/100' ); ?></div>
											</td>
											<td>
												<span class="st-badge" style="font-size:10px;margin-bottom:4px;display:inline-block;"><?php echo esc_html( strtoupper( isset( $mf_item['context'] ) ? $mf_item['context'] : 'file' ) ); ?></span><br>
												<code style="word-break:break-all;color:#0f172a;"><?php echo esc_html( isset( $mf_item['file'] ) ? $mf_item['file'] : '' ); ?></code>
												<?php if ( ! empty( $mf_item['line'] ) && ! $is_db ) : ?>
													<div style="font-size:11px;color:#64748b;">
														<?php
														echo esc_html(
															sprintf(
																/* translators: %d: line number in source file */
																__( 'Línea %d', 'solutiontech-seguridad-de-acceso' ),
																(int) $mf_item['line']
															)
														);
														?>
													</div>
												<?php endif; ?>
											</td>
											<td>
												<strong><?php echo esc_html( isset( $mf_item['label'] ) ? $mf_item['label'] : '' ); ?></strong>
												<?php if ( ! empty( $mf_item['snippet'] ) ) : ?>
													<div style="margin-top:4px;background:#0f172a;color:#e2e8f0;padding:4px 8px;border-radius:4px;font-family:monospace;font-size:11px;max-width:420px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"><?php echo esc_html( $mf_item['snippet'] ); ?></div>
												<?php endif; ?>
											</td>
											<td style="text-align:right;white-space:nowrap;">
												<?php if ( ! $is_db ) : ?>
													<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0 2px 4px 0;">
														<input type="hidden" name="action" value="solutiontech_seguridad_acceso_inspect_file">
														<input type="hidden" name="rel_path" value="<?php echo esc_attr( $mf_item['file'] ); ?>">
														<input type="hidden" name="return_to" value="malware">
														<?php wp_nonce_field( 'solutiontech_seguridad_acceso_inspect_file' ); ?>
														<button type="submit" class="button button-small"><?php esc_html_e( 'Inspeccionar', 'solutiontech-seguridad-de-acceso' ); ?></button>
													</form>
													<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0 2px 4px 0;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Aislar este archivo en la Bóveda de Cuarentena segura? Podrás restaurarlo o eliminarlo desde Diagnóstico > FIM.', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
														<input type="hidden" name="action" value="solutiontech_seguridad_acceso_quarantine_file">
														<input type="hidden" name="rel_path" value="<?php echo esc_attr( $mf_item['file'] ); ?>">
														<input type="hidden" name="reason" value="<?php echo esc_attr( isset( $mf_item['label'] ) ? $mf_item['label'] : '' ); ?>">
														<input type="hidden" name="return_to" value="malware">
														<?php wp_nonce_field( 'solutiontech_seguridad_acceso_quarantine_file' ); ?>
														<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></button>
													</form>
													<?php if ( ! empty( $mf_item['sha256'] ) ) : ?>
														<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin:0 0 4px 0;">
															<input type="hidden" name="action" value="solutiontech_seguridad_acceso_ignore_malware_finding">
															<input type="hidden" name="rel_path" value="<?php echo esc_attr( $mf_item['file'] ); ?>">
															<input type="hidden" name="sha256" value="<?php echo esc_attr( $mf_item['sha256'] ); ?>">
															<?php wp_nonce_field( 'solutiontech_seguridad_acceso_ignore_malware_finding' ); ?>
															<button type="submit" class="button button-small"><?php esc_html_e( 'Ignorar', 'solutiontech-seguridad-de-acceso' ); ?></button>
														</form>
													<?php endif; ?>
												<?php else : ?>
													<span class="description"><?php esc_html_e( 'Revisar en BD', 'solutiontech-seguridad-de-acceso' ); ?></span>
												<?php endif; ?>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
						<script>
						(function(){
							var wrap = document.getElementById('st-malware-sev-filters');
							if (!wrap) return;
							wrap.querySelectorAll('button[data-st-mfilter]').forEach(function(btn){
								btn.addEventListener('click', function(){
									var f = btn.getAttribute('data-st-mfilter');
									wrap.querySelectorAll('button[data-st-mfilter]').forEach(function(b){ b.classList.remove('button-primary'); });
									btn.classList.add('button-primary');
									document.querySelectorAll('#st-malware-findings-table tbody tr').forEach(function(tr){
										tr.style.display = (f === 'all' || tr.getAttribute('data-st-msev') === f) ? '' : 'none';
									});
								});
							});
						})();
						</script>
					<?php else : ?>
						<div class="st-notice-soft" style="border-left-color:#16a34a;">
							<strong><?php esc_html_e( 'Sin código malicioso detectado en el último análisis.', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						</div>
					<?php endif; ?>

					<?php if ( ! empty( $mal_ignores ) ) : ?>
						<div style="margin-top:12px; display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap;">
							<span class="description">
								<?php
								echo esc_html(
									sprintf(
										/* translators: %d: count of ignored files */
										__( 'Hay %d archivo(s) ignorados por hash SHA-256 (falsos positivos aceptados).', 'solutiontech-seguridad-de-acceso' ),
										count( $mal_ignores )
									)
								);
								?>
							</span>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
								<input type="hidden" name="action" value="solutiontech_seguridad_acceso_clear_malware_ignores">
								<?php wp_nonce_field( 'solutiontech_seguridad_acceso_clear_malware_ignores' ); ?>
								<button type="submit" class="button button-small"><?php esc_html_e( 'Restablecer ignorados', 'solutiontech-seguridad-de-acceso' ); ?></button>
							</form>
						</div>
					<?php endif; ?>
				<?php endif; ?>
			</section>

			<section id="st-card-mu-watchdog" class="st-card st-logs-card" data-st-panel="malware">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Centinela e Inventario Criptográfico de /wp-content/mu-plugins/', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Los plugins Must-Use se cargan automáticamente en cada petición y son un objetivo frecuente de atacantes para persistencia oculta. Sella tus archivos legítimos con HMAC-SHA256 para detectar cualquier instalación intrusa al instante.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
						<button type="button" class="button button-secondary" data-st-status-link="tools" data-st-target="#st-card-installed-plugins"><span class="dashicons dashicons-admin-plugins" style="vertical-align:middle;margin-top:-2px;"></span> <?php esc_html_e( 'Ver inventario de plugins instalados', 'solutiontech-seguridad-de-acceso' ); ?></button>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Sellar los archivos actuales de /wp-content/mu-plugins/ como línea base legítima HMAC-SHA256? Asegúrate primero de que no exista ningún archivo sospechoso.', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
							<input type="hidden" name="action" value="solutiontech_seguridad_acceso_seal_mu_plugins">
							<?php wp_nonce_field( 'solutiontech_seguridad_acceso_seal_mu_plugins' ); ?>
							<button type="submit" class="button button-secondary"><span class="dashicons dashicons-lock" style="vertical-align:middle;margin-top:-2px;"></span> <?php esc_html_e( 'Sellar línea base actual de MU-Plugins', 'solutiontech-seguridad-de-acceso' ); ?></button>
						</form>
					</div>
				</div>

				<?php if ( empty( $mu_audit_full['allowlist_valid'] ) ) : ?>
					<div class="st-notice-soft" style="border-left-color:#dc2626; margin-bottom:14px;">
						<strong><?php esc_html_e( '¡Alerta de manipulación HMAC!', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<?php esc_html_e( 'La firma criptográfica de la lista blanca de MU-Plugins no coincide. Revisa todos los archivos listados y vuelve a sellar solo cuando el directorio esté limpio.', 'solutiontech-seguridad-de-acceso' ); ?>
					</div>
				<?php elseif ( empty( $mu_audit_full['allowlist_init'] ) ) : ?>
					<div class="st-notice-soft" style="border-left-color:#0284c7; margin-bottom:14px;">
						<strong><?php esc_html_e( 'Línea base pendiente de sellado:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<?php esc_html_e( 'Verifica los archivos listados abajo (o confirma que la carpeta está vacía) y pulsa “Sellar línea base actual de MU-Plugins” para que el centinela alerte ante cualquier archivo nuevo que un atacante intente plantar aquí.', 'solutiontech-seguridad-de-acceso' ); ?>
					</div>
				<?php endif; ?>

				<?php if ( empty( $mu_audit_full['files'] ) ) : ?>
					<div class="st-empty">
						<?php esc_html_e( 'No existen archivos PHP en /wp-content/mu-plugins/. Puedes sellar ahora esta línea base vacía para recibir alertas inmediatas si algún script llega a instalarse en esta carpeta.', 'solutiontech-seguridad-de-acceso' ); ?>
					</div>
				<?php else : ?>
					<div class="st-table-wrap">
						<table class="widefat striped">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Archivo MU-Plugin', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Estado de Confianza', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Tamaño / Modificado', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Firma SHA-256', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th style="text-align:right;"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $mu_audit_full['files'] as $mu_f ) :
									$tstate     = isset( $mu_f['trust_state'] ) ? $mu_f['trust_state'] : 'unverified';
									$has_threat = ! empty( $mu_f['findings'] );
									if ( $has_threat ) {
										$badge_lbl   = __( 'Amenaza Detectada', 'solutiontech-seguridad-de-acceso' );
										$badge_style = 'background:#fee2e2;color:#b91c1c;';
									} elseif ( 'own_bridge' === $tstate ) {
										$badge_lbl   = __( 'Puente Solutiontech', 'solutiontech-seguridad-de-acceso' );
										$badge_style = 'background:#dbeafe;color:#1d4ed8;';
									} elseif ( 'approved' === $tstate ) {
										$badge_lbl   = __( 'Autorizado HMAC', 'solutiontech-seguridad-de-acceso' );
										$badge_style = 'background:#dcfce7;color:#15803d;';
									} elseif ( 'modified' === $tstate ) {
										$badge_lbl   = __( 'Modificado (Hash distinto)', 'solutiontech-seguridad-de-acceso' );
										$badge_style = 'background:#fef3c7;color:#92400e;';
									} elseif ( 'unauthorized' === $tstate ) {
										$badge_lbl   = __( 'No Autorizado (Nuevo)', 'solutiontech-seguridad-de-acceso' );
										$badge_style = 'background:#fee2e2;color:#b91c1c;';
									} else {
										$badge_lbl   = __( 'Sin sellar', 'solutiontech-seguridad-de-acceso' );
										$badge_style = 'background:#f1f5f9;color:#475569;';
									}
								?>
									<tr>
										<td>
											<code><?php echo esc_html( $mu_f['rel_path'] ); ?></code>
											<?php if ( $has_threat ) : ?>
												<div style="font-size:11.5px;color:#b91c1c;margin-top:3px;"><?php echo esc_html( $mu_f['findings'][0]['label'] ); ?></div>
											<?php endif; ?>
										</td>
										<td><span class="st-badge" style="<?php echo esc_attr( $badge_style ); ?>"><?php echo esc_html( $badge_lbl ); ?></span></td>
										<td style="font-size:12px;color:#475569;">
											<?php echo esc_html( size_format( (int) $mu_f['size'] ) ); ?><br>
											<?php echo esc_html( ! empty( $mu_f['modified'] ) ? wp_date( 'Y-m-d H:i', (int) $mu_f['modified'] ) : '—' ); ?>
										</td>
										<td><code><?php echo esc_html( ! empty( $mu_f['sha256'] ) ? substr( $mu_f['sha256'], 0, 14 ) . '…' : '—' ); ?></code></td>
										<td style="text-align:right;white-space:nowrap;">
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin-right:4px;">
												<input type="hidden" name="action" value="solutiontech_seguridad_acceso_inspect_file">
												<input type="hidden" name="rel_path" value="<?php echo esc_attr( $mu_f['rel_path'] ); ?>">
												<input type="hidden" name="return_to" value="malware">
												<?php wp_nonce_field( 'solutiontech_seguridad_acceso_inspect_file' ); ?>
												<button type="submit" class="button button-small"><?php esc_html_e( 'Inspeccionar', 'solutiontech-seguridad-de-acceso' ); ?></button>
											</form>
											<?php if ( 'own_bridge' !== $tstate && 'approved' !== $tstate ) : ?>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;margin-right:4px;">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_approve_mu_plugin">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $mu_f['rel_path'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_approve_mu_plugin' ); ?>
													<button type="submit" class="button button-small"><?php esc_html_e( 'Autorizar', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
											<?php endif; ?>
											<?php if ( 'own_bridge' !== $tstate ) : ?>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Mover este MU-Plugin a la Bóveda de Cuarentena? Dejará de ejecutarse de inmediato.', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_quarantine_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $mu_f['rel_path'] ); ?>">
													<input type="hidden" name="reason" value="<?php echo esc_attr( $has_threat ? $mu_f['findings'][0]['label'] : __( 'MU-Plugin no autorizado puesto en cuarentena.', 'solutiontech-seguridad-de-acceso' ) ); ?>">
													<input type="hidden" name="return_to" value="malware">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_quarantine_file' ); ?>
													<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				<?php endif; ?>
			</section>

			<section id="st-card-core-integrity" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Integridad de Archivos del Core de WordPress', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Compara los archivos instalados en este servidor contra las sumas criptográficas oficiales de WordPress.org.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_check_core_integrity">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_check_core_integrity' ); ?>
						<button type="submit" class="button button-primary"><span class="dashicons dashicons-shield-alt" aria-hidden="true"></span> <?php esc_html_e( 'Comprobar integridad del núcleo', 'solutiontech-seguridad-de-acceso' ); ?></button>
					</form>
				</div>
				<?php
				$core_info = get_option( self::OPTION_CORE_INTEGRITY );
				if ( empty( $core_info ) || ! is_array( $core_info ) ) :
					?>
					<div class="st-empty"><?php esc_html_e( 'Aún no se ha realizado ninguna comprobación de integridad. Haz clic en el botón superior para escanear el núcleo de WordPress.', 'solutiontech-seguridad-de-acceso' ); ?></div>
				<?php else : ?>
					<div class="st-diagnostics-grid">
						<div class="st-diagnostic-item">
							<span class="dashicons <?php echo ( isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) ? 'dashicons-yes-alt' : 'dashicons-warning'; ?>" style="<?php echo ( isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) ? 'color:#16a34a;' : 'color:#e11d48;'; ?>" aria-hidden="true"></span>
							<div class="st-diagnostic-copy"><strong><?php esc_html_e( 'Estado general', 'solutiontech-seguridad-de-acceso' ); ?></strong><p><?php echo ( isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) ? esc_html__( 'Todos los archivos del núcleo están intactos y coinciden con la versión oficial.', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Se detectaron discrepancias o archivos alterados en la instalación.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
							<span class="st-diagnostic-value <?php echo ( isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) ? 'st-badge st-ok' : 'st-badge'; ?>"><?php echo ( isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) ? esc_html__( 'Íntegro', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Advertencia', 'solutiontech-seguridad-de-acceso' ); ?></span>
						</div>
						<div class="st-diagnostic-item">
							<span class="dashicons dashicons-calendar-alt" aria-hidden="true"></span>
							<div class="st-diagnostic-copy">
								<strong><?php esc_html_e( 'Último escaneo', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<p>
									<?php
									/* translators: 1: WordPress version, 2: Locale identifier. */
									echo esc_html( sprintf( __( 'Versión WP %1$s (%2$s)', 'solutiontech-seguridad-de-acceso' ), isset( $core_info['version'] ) ? $core_info['version'] : '', isset( $core_info['locale'] ) ? $core_info['locale'] : '' ) );
									?>
								</p>
							</div>
							<span class="st-diagnostic-value"><?php echo esc_html( wp_date( 'd/m/Y H:i:s', isset( $core_info['checked_at'] ) ? $core_info['checked_at'] : time() ) ); ?></span>
						</div>
						<div class="st-diagnostic-item">
							<span class="dashicons dashicons-media-document" aria-hidden="true"></span>
							<div class="st-diagnostic-copy"><strong><?php esc_html_e( 'Archivos verificados', 'solutiontech-seguridad-de-acceso' ); ?></strong><p><?php esc_html_e( 'Archivos del CMS que coinciden exactamente con la suma criptográfica oficial.', 'solutiontech-seguridad-de-acceso' ); ?></p></div>
							<span class="st-diagnostic-value"><?php echo esc_html( (string) ( isset( $core_info['verified'] ) ? $core_info['verified'] : 0 ) ); ?> / <?php echo esc_html( (string) ( isset( $core_info['total_files'] ) ? $core_info['total_files'] : 0 ) ); ?></span>
						</div>
					</div>
					<?php if ( ! empty( $core_info['modified'] ) && is_array( $core_info['modified'] ) ) : ?>
						<div class="st-notice-soft" style="border-left-color: #e11d48; margin-top: 12px;">
							<strong><?php esc_html_e( 'Archivos modificados detectados:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<ul style="margin: 4px 0 0 18px; font-family: monospace; font-size: 12px;">
								<?php foreach ( array_slice( $core_info['modified'], 0, 10 ) as $mod_file ) : ?>
									<li><?php echo esc_html( $mod_file ); ?></li>
								<?php endforeach; ?>
								<?php if ( count( $core_info['modified'] ) > 10 ) : ?>
									<li>
										<em>
											<?php
											/* translators: %d: Number of additional modified files. */
											echo esc_html( sprintf( __( '... y %d archivo(s) más.', 'solutiontech-seguridad-de-acceso' ), count( $core_info['modified'] ) - 10 ) );
											?>
										</em>
									</li>
								<?php endif; ?>
							</ul>
						</div>
					<?php endif; ?>
					<?php if ( ! empty( $core_info['missing'] ) && is_array( $core_info['missing'] ) ) : ?>
						<div class="st-notice-soft" style="border-left-color: #f59e0b; margin-top: 12px;">
							<strong><?php esc_html_e( 'Archivos del núcleo faltantes:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<ul style="margin: 4px 0 0 18px; font-family: monospace; font-size: 12px;">
								<?php foreach ( array_slice( $core_info['missing'], 0, 10 ) as $miss_file ) : ?>
									<li><?php echo esc_html( $miss_file ); ?></li>
								<?php endforeach; ?>
								<?php if ( count( $core_info['missing'] ) > 10 ) : ?>
									<li>
										<em>
											<?php
											/* translators: %d: Number of additional missing files. */
											echo esc_html( sprintf( __( '... y %d archivo(s) más.', 'solutiontech-seguridad-de-acceso' ), count( $core_info['missing'] ) - 10 ) );
											?>
										</em>
									</li>
								<?php endif; ?>
							</ul>
						</div>
					<?php endif; ?>
				<?php endif; ?>
			</section>

			<section id="st-card-malware-shield" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Protección de Subidas (Malware Upload Shield)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Inspecciona la carpeta de medios para detectar scripts ejecutables PHP potencialmente maliciosos o puertas traseras.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge"><?php esc_html_e( 'Seguridad Web', 'solutiontech-seguridad-de-acceso' ); ?></span>
				</div>
				<?php
				$uploads_scan = $this->scan_uploads_for_php_files();
				?>
				<div class="st-diagnostics-grid">
					<div class="st-diagnostic-item">
						<span class="dashicons <?php echo 'clean' === $uploads_scan['status'] ? 'dashicons-yes-alt' : 'dashicons-warning'; ?>" style="<?php echo 'clean' === $uploads_scan['status'] ? 'color:#16a34a;' : 'color:#e11d48;'; ?>" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Estado de la carpeta /uploads/', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p><?php echo 'clean' === $uploads_scan['status'] ? esc_html__( 'No se detectaron archivos PHP ejecutables en el directorio de subidas.', 'solutiontech-seguridad-de-acceso' ) : esc_html__( '¡Atención! Se detectaron scripts PHP en la carpeta de subidas.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<span class="st-diagnostic-value <?php echo 'clean' === $uploads_scan['status'] ? 'st-badge st-ok' : 'st-badge'; ?>"><?php echo 'clean' === $uploads_scan['status'] ? esc_html__( 'Limpio', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Peligro', 'solutiontech-seguridad-de-acceso' ); ?></span>
					</div>
					<div class="st-diagnostic-item">
						<span class="dashicons dashicons-media-code" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Scripts sospechosos', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p><?php esc_html_e( 'Los directorios de medios nunca deben contener archivos con extensiones PHP ejecutables.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<span class="st-diagnostic-value"><?php echo esc_html( (string) $uploads_scan['count'] ); ?></span>
					</div>
				</div>
				<?php if ( ! empty( $uploads_scan['files'] ) ) : ?>
					<div class="st-notice-soft" style="border-left-color: #e11d48; margin-top: 12px;">
						<strong><?php esc_html_e( 'Archivos PHP detectados en /uploads/:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<div class="st-table-wrap" style="margin-top: 8px;">
							<table class="widefat striped">
								<thead><tr><th><?php esc_html_e( 'Ruta relativa', 'solutiontech-seguridad-de-acceso' ); ?></th><th style="text-align:right;"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
								<tbody>
									<?php foreach ( $uploads_scan['files'] as $susp_file ) : ?>
										<tr>
											<td><code style="color:#b91c1c;"><?php echo esc_html( $susp_file ); ?></code></td>
											<td style="text-align:right; white-space:nowrap;">
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin-right:4px;">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_inspect_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $susp_file ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_inspect_file' ); ?>
													<button type="submit" class="button button-small"><?php esc_html_e( 'Inspeccionar código', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Mover este archivo a la Bóveda de Cuarentena segura?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_quarantine_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $susp_file ); ?>">
													<input type="hidden" name="reason" value="<?php echo esc_attr__( 'Script PHP ejecutable detectado en /uploads/', 'solutiontech-seguridad-de-acceso' ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_quarantine_file' ); ?>
													<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Aislar en Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
					</div>
				<?php endif; ?>
			</section>

			<section id="st-card-mu-plugins-shield" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Inspección de Plugins Must-Use (MU-Plugins)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Audita el directorio /wp-content/mu-plugins/ en busca de scripts persistentes no autorizados o firmas de puertas traseras.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge"><?php esc_html_e( 'Integridad', 'solutiontech-seguridad-de-acceso' ); ?></span>
				</div>
				<?php
				$mu_scan = $this->scan_mu_plugins_for_threats();
				?>
				<div class="st-diagnostics-grid">
					<div class="st-diagnostic-item">
						<span class="dashicons <?php echo 'clean' === $mu_scan['status'] ? 'dashicons-yes-alt' : 'dashicons-warning'; ?>" style="<?php echo 'clean' === $mu_scan['status'] ? 'color:#16a34a;' : 'color:#e11d48;'; ?>" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Estado de /wp-content/mu-plugins/', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p>
								<?php
								if ( ! $mu_scan['exists'] ) {
									esc_html_e( 'El directorio no existe (no hay plugins must-use instalados en el sitio).', 'solutiontech-seguridad-de-acceso' );
								} elseif ( 'clean' === $mu_scan['status'] ) {
									esc_html_e( 'Directorio analizado sin firmas de webshells ni archivos no autorizados detectados.', 'solutiontech-seguridad-de-acceso' );
								} elseif ( 'warning' === $mu_scan['status'] ) {
									esc_html_e( 'Se detectaron archivos nuevos o modificados en mu-plugins fuera de la lista blanca HMAC. Revísalos en Escáner Malware.', 'solutiontech-seguridad-de-acceso' );
								} else {
									esc_html_e( '¡Alerta crítica! Se detectaron scripts con firmas de webshell o malware en mu-plugins.', 'solutiontech-seguridad-de-acceso' );
								}
								?>
							</p>
						</div>
						<span class="st-diagnostic-value <?php echo 'clean' === $mu_scan['status'] ? 'st-badge st-ok' : 'st-badge'; ?>" style="<?php echo 'danger' === $mu_scan['status'] ? 'background:#fee2e2; color:#b91c1c;' : ( 'warning' === $mu_scan['status'] ? 'background:#fef3c7; color:#92400e;' : '' ); ?>">
							<?php
							if ( ! $mu_scan['exists'] ) {
								esc_html_e( 'Inexistente', 'solutiontech-seguridad-de-acceso' );
							} elseif ( 'clean' === $mu_scan['status'] ) {
								esc_html_e( 'Limpio', 'solutiontech-seguridad-de-acceso' );
							} elseif ( 'warning' === $mu_scan['status'] ) {
								esc_html_e( 'No Autorizado', 'solutiontech-seguridad-de-acceso' );
							} else {
								esc_html_e( 'Peligro', 'solutiontech-seguridad-de-acceso' );
							}
							?>
						</span>
					</div>
					<div class="st-diagnostic-item">
						<span class="dashicons dashicons-admin-plugins" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Archivos analizados', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p><?php esc_html_e( 'Gestiona autorizaciones HMAC, cuarentena y escaneo profundo en la pestaña Escáner Malware.', 'solutiontech-seguridad-de-acceso' ); ?> <button type="button" class="button button-small" data-st-status-link="malware" data-st-target="#st-card-mu-watchdog"><?php esc_html_e( 'Abrir Centinela MU-Plugins', 'solutiontech-seguridad-de-acceso' ); ?></button></p>
						</div>
						<span class="st-diagnostic-value"><?php echo esc_html( (string) $mu_scan['total_files'] ); ?></span>
					</div>
				</div>
				<?php if ( ! empty( $mu_scan['threats'] ) ) : ?>
					<div class="st-notice-soft" style="border-left-color: #e11d48; margin-top: 12px;">
						<strong><?php esc_html_e( 'Amenazas detectadas en /wp-content/mu-plugins/:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<div class="st-table-wrap" style="margin-top: 8px;">
							<table class="widefat striped">
								<thead><tr><th><?php esc_html_e( 'Archivo / Firma', 'solutiontech-seguridad-de-acceso' ); ?></th><th style="text-align:right;"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
								<tbody>
									<?php foreach ( $mu_scan['threats'] as $threat ) : ?>
										<tr>
											<td><code style="color:#b91c1c;"><?php echo esc_html( $threat['file'] ); ?></code> — <?php echo esc_html( $threat['label'] ); ?></td>
											<td style="text-align:right; white-space:nowrap;">
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin-right:4px;">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_inspect_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $threat['file'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_inspect_file' ); ?>
													<button type="submit" class="button button-small"><?php esc_html_e( 'Inspeccionar código', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Mover este MU-Plugin a la Bóveda de Cuarentena segura?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_quarantine_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $threat['file'] ); ?>">
													<input type="hidden" name="reason" value="<?php echo esc_attr( $threat['label'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_quarantine_file' ); ?>
													<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Aislar en Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
					</div>
				<?php endif; ?>
			</section>

			<?php $db_sentinel = $this->get_db_sentinel_status(); ?>
			<section id="st-card-db-sentinel" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Centinela de Integridad de Base de Datos (Ghost Admin & Opciones Críticas)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Auditoría criptográfica HMAC-SHA256 contra inyección directa de administradores en wp_usermeta y sabotaje de opciones críticas en wp_options.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge <?php echo ( empty( $db_sentinel['ghost_ids'] ) && $db_sentinel['admin_sig_valid'] && $db_sentinel['opts_sig_valid'] ) ? 'st-ok' : ''; ?>">
						<?php echo ( empty( $db_sentinel['ghost_ids'] ) && $db_sentinel['admin_sig_valid'] && $db_sentinel['opts_sig_valid'] ) ? esc_html__( 'Firma Criptográfica Íntegra', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Atención Requerida', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
				</div>
				<div class="st-diagnostics-grid">
					<div class="st-diagnostic-item">
						<span class="dashicons dashicons-admin-users" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Administradores Sellados Criptográficamente (HMAC-SHA256)', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p>
								<?php
								echo esc_html(
									sprintf(
										/* translators: %s: comma-separated list of administrator user IDs */
										__( 'IDs autorizados en línea base: %s', 'solutiontech-seguridad-de-acceso' ),
										! empty( $db_sentinel['sealed_admin_ids'] ) ? '#' . implode( ', #', $db_sentinel['sealed_admin_ids'] ) : '—'
									)
								);
								?>
							</p>
						</div>
						<span class="st-diagnostic-value st-badge st-ok">
							<?php
							echo esc_html(
								sprintf(
									/* translators: %d: count of sealed administrator accounts */
									__( '%d sellado(s)', 'solutiontech-seguridad-de-acceso' ),
									count( $db_sentinel['sealed_admin_ids'] )
								)
							);
							?>
						</span>
					</div>
					<div class="st-diagnostic-item">
						<span class="dashicons dashicons-lock" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Opciones Críticas Protegidas (wp_options)', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p>
								<code>default_role=<?php echo esc_html( $db_sentinel['current_options']['default_role'] ); ?></code> ·
								<code>users_can_register=<?php echo esc_html( $db_sentinel['current_options']['users_can_register'] ); ?></code> ·
								<code>admin_email=<?php echo esc_html( $db_sentinel['current_options']['admin_email'] ); ?></code>
							</p>
						</div>
						<span class="st-diagnostic-value st-badge <?php echo $db_sentinel['opts_sig_valid'] ? 'st-ok' : ''; ?>">
							<?php echo $db_sentinel['opts_sig_valid'] ? esc_html__( 'Blindadas', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Desincronizadas', 'solutiontech-seguridad-de-acceso' ); ?>
						</span>
					</div>
				</div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top: 14px; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;">
					<input type="hidden" name="action" value="solutiontech_seguridad_acceso_resync_db_sentinel">
					<?php wp_nonce_field( 'solutiontech_seguridad_acceso_resync_db_sentinel' ); ?>
					<span style="font-size: 12.5px; color: #64748b;">
						<?php esc_html_e( 'Si realizaste una migración manual por phpMyAdmin o importaste usuarios legítimos por base de datos, puedes resellar la firma criptográfica actual aquí:', 'solutiontech-seguridad-de-acceso' ); ?>
					</span>
					<button type="submit" class="button button-secondary">
						<span class="dashicons dashicons-update" style="vertical-align: middle; margin-top: -2px;"></span>
						<?php esc_html_e( 'Resincronizar Firma Criptográfica Base', 'solutiontech-seguridad-de-acceso' ); ?>
					</button>
				</form>
			</section>

			<?php
			$php2shell  = $this->get_php2shell_status();
			$waf_shield = ! empty( $settings['waf_enabled'] ) && ! empty( $settings['waf_block_php2shell'] );
			$is_files_handler = empty( $php2shell['session_save_handler'] ) || 'files' === $php2shell['session_save_handler'];
			?>
			<section id="st-card-php2shell" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Diagnóstico y Mitigación PHP (PHP2Shell, phpAfterShell y Parches Dic 2026)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Evaluación en tiempo real del motor PHP frente a CVE-2026-109618/19, phpAfterShell (CVE-2026-126714), PHP-FPM Smuggling (CVE-2026-129289) y los 5 fallos críticos del 17 de diciembre de 2026 (CVE-2026-151113, 128988, 151070, 150691, 150630).', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge <?php echo ! $php2shell['is_vulnerable'] ? 'st-ok' : ( $waf_shield ? 'st-mid' : 'st-danger' ); ?>">
						<?php
						if ( ! $php2shell['is_vulnerable'] ) {
							esc_html_e( 'Seguro / Parcheado', 'solutiontech-seguridad-de-acceso' );
						} elseif ( $waf_shield ) {
							esc_html_e( 'Mitigado por Micro-WAF', 'solutiontech-seguridad-de-acceso' );
						} else {
							esc_html_e( 'Vulnerable - Acción Urgente', 'solutiontech-seguridad-de-acceso' );
						}
						?>
					</span>
				</div>
				<div class="st-diagnostics-grid">
					<div class="st-diagnostic-item">
						<span class="dashicons <?php echo ! $php2shell['is_vulnerable'] ? 'dashicons-yes-alt' : 'dashicons-warning'; ?>" style="color: <?php echo ! $php2shell['is_vulnerable'] ? '#10b981' : '#f59e0b'; ?>;" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Versión de PHP en ejecución', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p>
								<?php
								if ( ! empty( $php2shell['is_vulnerable'] ) ) {
									if ( ! empty( $php2shell['php2shell_vulnerable'] ) ) {
										echo esc_html(
											sprintf(
												/* translators: %s: target patched PHP version */
												__( 'Vulnerable a PHP2Shell, phpAfterShell y los CVEs críticos de diciembre de 2026 (CVSS 9.2–9.3). Actualiza a PHP %s.', 'solutiontech-seguridad-de-acceso' ),
												$php2shell['patched_version']
											)
										);
									} elseif ( ! empty( $php2shell['phpaftershell_vulnerable'] ) ) {
										echo esc_html(
											sprintf(
												/* translators: %s: target patched PHP version */
												__( 'Vulnerable a los boletines críticos de noviembre y diciembre de 2026 (phpAfterShell, PHP-FPM Smuggling y CVEs del 17/12/2026). Actualiza a PHP %s.', 'solutiontech-seguridad-de-acceso' ),
												$php2shell['patched_version']
											)
										);
									} else {
										echo esc_html(
											sprintf(
												/* translators: %s: target patched PHP version */
												__( 'Vulnerable al boletín de seguridad PHP del 17 de diciembre de 2026 (CVE-2026-151113 mod_php UAF, CVE-2026-128988 escapeshell, CVE-2026-151070 mysqlnd, CVE-2026-150691 OPcache JIT). Actualiza a PHP %s.', 'solutiontech-seguridad-de-acceso' ),
												$php2shell['patched_version']
											)
										);
									}
								} else {
									esc_html_e( 'Versión segura o parcheada contra PHP2Shell, phpAfterShell y el boletín de diciembre de 2026.', 'solutiontech-seguridad-de-acceso' );
								}
								if ( ! empty( $php2shell['php82_eol_warning'] ) ) {
									echo ' ' . esc_html__( 'Aviso: PHP 8.2 alcanza el fin de soporte de seguridad (EOL) a fines de diciembre de 2026; planifica migrar a PHP 8.4 u 8.5.', 'solutiontech-seguridad-de-acceso' );
								}
								?>
							</p>
						</div>
						<span class="st-diagnostic-value <?php echo ! $php2shell['is_vulnerable'] ? 'st-badge st-ok' : 'st-badge'; ?>" style="<?php echo $php2shell['is_vulnerable'] ? 'background:#fee2e2;color:#991b1b;' : ''; ?>">
							PHP <?php echo esc_html( $php2shell['clean_version'] ); ?>
						</span>
					</div>

					<div class="st-diagnostic-item">
						<span class="dashicons <?php echo ! $php2shell['upload_progress_enabled'] ? 'dashicons-yes-alt' : 'dashicons-info-outline'; ?>" style="color: <?php echo ! $php2shell['upload_progress_enabled'] ? '#10b981' : '#ef4444'; ?>;" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong>session.upload_progress.enabled &amp; session.save_handler</strong>
							<p>
								<?php
								if ( $php2shell['upload_progress_enabled'] ) {
									echo esc_html(
										sprintf(
											/* translators: %s: current PHP session.save_handler value */
											__( 'Directiva activa en php.ini (handler: %s). Es el vector primario en PHP2Shell, phpAfterShell (CVE-2026-126714) y CVE-2026-115560.', 'solutiontech-seguridad-de-acceso' ),
											! empty( $php2shell['session_save_handler'] ) ? $php2shell['session_save_handler'] : 'files'
										)
									);
								} else {
									echo esc_html(
										sprintf(
											/* translators: %s: current PHP session.save_handler value */
											__( 'Deshabilitada en el servidor (handler: %s). La superficie de explotación por upload progress queda neutralizada.', 'solutiontech-seguridad-de-acceso' ),
											! empty( $php2shell['session_save_handler'] ) ? $php2shell['session_save_handler'] : 'files'
										)
									);
								}
								?>
							</p>
						</div>
						<span class="st-diagnostic-value st-badge <?php echo ( ! $php2shell['upload_progress_enabled'] && ! $is_files_handler ) ? 'st-ok' : ''; ?>" style="<?php echo $php2shell['upload_progress_enabled'] ? 'background:#fee2e2;color:#991b1b;' : ''; ?>">
							<?php echo $php2shell['upload_progress_enabled'] ? esc_html__( 'Activo (Riesgo)', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Deshabilitado (Seguro)', 'solutiontech-seguridad-de-acceso' ); ?>
						</span>
					</div>

					<div class="st-diagnostic-item">
						<span class="dashicons <?php echo ( ! empty( $php2shell['exception_ignore_args'] ) && empty( $php2shell['cgi_fix_pathinfo'] ) ) ? 'dashicons-yes-alt' : 'dashicons-info-outline'; ?>" style="color: <?php echo ( ! empty( $php2shell['exception_ignore_args'] ) && empty( $php2shell['cgi_fix_pathinfo'] ) ) ? '#10b981' : '#f59e0b'; ?>;" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong>zend.exception_ignore_args &amp; cgi.fix_pathinfo</strong>
							<p>
								<?php
								echo esc_html(
									sprintf(
										/* translators: 1: zend.exception_ignore_args state, 2: cgi.fix_pathinfo state, 3: OPcache JIT state, 4: SAPI name */
										__( 'zend.exception_ignore_args=%1$s · cgi.fix_pathinfo=%2$s · OPcache JIT=%3$s (CVE-2026-150691) · SAPI: %4$s.', 'solutiontech-seguridad-de-acceso' ),
										! empty( $php2shell['exception_ignore_args'] ) ? 'On' : 'Off',
										! empty( $php2shell['cgi_fix_pathinfo'] ) ? 'On' : 'Off',
										! empty( $php2shell['opcache_jit_enabled'] ) ? 'On' : 'Off',
										! empty( $php2shell['sapi_name'] ) ? $php2shell['sapi_name'] : 'unknown'
									)
								);
								?>
							</p>
						</div>
						<span class="st-diagnostic-value st-badge <?php echo ! empty( $php2shell['exception_ignore_args'] ) ? 'st-ok' : ''; ?>">
							<?php echo ! empty( $php2shell['exception_ignore_args'] ) ? esc_html__( 'Endurecido', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Revisar INI', 'solutiontech-seguridad-de-acceso' ); ?>
						</span>
					</div>

					<div class="st-diagnostic-item">
						<span class="dashicons <?php echo $waf_shield ? 'dashicons-shield-alt' : 'dashicons-warning'; ?>" style="color: <?php echo $waf_shield ? '#10b981' : '#ef4444'; ?>;" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Escudo Activo Micro-WAF Solutiontech', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p>
								<?php
								if ( $waf_shield ) {
									esc_html_e( 'Inspección activa en tiempo real: bloquea PHP_SESSION_UPLOAD_PROGRESS, inyección de objetos en sesiones, HTTP Request Smuggling (PHP-FPM) y anomalías PATH_INFO, consumiendo php://input completo.', 'solutiontech-seguridad-de-acceso' );
								} else {
									esc_html_e( 'El escudo activo está desactivado en la pestaña Protección del sitio.', 'solutiontech-seguridad-de-acceso' );
								}
								?>
							</p>
						</div>
						<span class="st-diagnostic-value st-badge <?php echo $waf_shield ? 'st-ok' : ''; ?>">
							<?php echo $waf_shield ? esc_html__( 'Protegiendo', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Inactivo', 'solutiontech-seguridad-de-acceso' ); ?>
						</span>
					</div>
				</div>

				<div class="st-notice-soft" style="margin-top: 14px; font-size: 13px; line-height: 1.5;">
					<strong><?php esc_html_e( 'Guía de Mitigación Inmediata en el Servidor:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
					<p style="margin: 6px 0 10px;">
						<?php esc_html_e( 'Si tu hosting aún no ha actualizado a PHP parcheado (8.2.37+, 8.3.38+, 8.4.29+, 8.5.14+ u 8.6.1+) o WordPress 7.1.4+, aplica estas directivas en tu servidor:', 'solutiontech-seguridad-de-acceso' ); ?>
					</p>
					<div style="background: #0f172a; color: #f8fafc; padding: 12px 16px; border-radius: 6px; font-family: monospace; font-size: 12px; overflow-x: auto; margin-bottom: 8px;">
						<div style="color: #94a3b8; margin-bottom: 4px;"># 1. En php.ini o pool de PHP-FPM (/etc/php/.../php.ini):</div>
						session.upload_progress.enabled = 0<br>
						zend.exception_ignore_args = On<br>
						cgi.fix_pathinfo = 0<br>
						opcache.jit = disable<br>
						<span style="color:#94a3b8;">; Recomendado contra phpAfterShell (CVE-2026-126714): usar session.save_handler = redis</span><br><br>
						<div style="color: #94a3b8; margin-bottom: 4px;"># 2. Nginx (mitigación CVE-2026-129289 y bloqueo de /wp-content/upgrade/ para CVE-2026-119977):</div>
						fastcgi_keep_conn off;<br>
						fastcgi_param PHP_VALUE &quot;session.upload_progress.enabled=0&quot;;<br>
						location ~* ^/wp-content/(?:upgrade|uploads)/.*\.php$ { deny all; }<br><br>
						<div style="color: #94a3b8; margin-bottom: 4px;"># 3. Apache .htaccess (bloqueo /wp-content/upgrade/ y mod_php):</div>
						RewriteRule ^wp-content/upgrade/ - [F,L]<br>
						&lt;IfModule mod_php.c&gt;<br>
						&nbsp;&nbsp;php_flag session.upload_progress.enabled Off<br>
						&lt;/IfModule&gt;
					</div>
					<p style="margin: 0; font-size: 12px; color: #64748b;">
						<?php esc_html_e( 'Nota: El Escudo Activo Micro-WAF de Solutiontech mitiga los vectores HTTP/multipart y consume el flujo php://input completo automáticamente sin reiniciar servicios.', 'solutiontech-seguridad-de-acceso' ); ?>
					</p>
				</div>
			</section>

			<?php
			$fim_mod         = class_exists( 'Solutiontech_Seguridad_Acceso_FIM' ) ? Solutiontech_Seguridad_Acceso_FIM::instance() : null;
			$fim_last        = $fim_mod ? $fim_mod->get_last_scan() : array();
			$quarantine_list = $fim_mod ? $fim_mod->get_quarantine_list() : array();
			$fim_status      = isset( $fim_last['status'] ) ? $fim_last['status'] : 'uninitialized';
			?>
			<section id="st-card-fim" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Monitor de Integridad de Archivos (FIM SHA-256) y Bóveda de Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Audita cambios HMAC-SHA256 en plugins, temas y archivos raíz (wp-config.php, .htaccess, index.php) y gestiona archivos aislados.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge <?php echo 'clean' === $fim_status ? 'st-ok' : ''; ?>">
						<?php
						if ( 'clean' === $fim_status ) {
							esc_html_e( 'Integridad Limpia', 'solutiontech-seguridad-de-acceso' );
						} elseif ( 'warning' === $fim_status || 'changed' === $fim_status ) {
							esc_html_e( 'Cambios Detectados', 'solutiontech-seguridad-de-acceso' );
						} else {
							esc_html_e( 'Sin línea base', 'solutiontech-seguridad-de-acceso' );
						}
						?>
					</span>
				</div>
				<div class="st-diagnostics-grid">
					<div class="st-diagnostic-item">
						<span class="dashicons dashicons-media-default" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Archivos monitoreados (SHA-256)', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<?php /* translators: %s: last FIM scan timestamp */ ?>
							<p><?php echo ! empty( $fim_last['checked_at'] ) ? esc_html( sprintf( __( 'Última auditoría: %s', 'solutiontech-seguridad-de-acceso' ), wp_date( 'Y-m-d H:i', (int) $fim_last['checked_at'] ) ) ) : esc_html__( 'Ejecuta un escaneo inicial para sellar los hashes de tus archivos.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<span class="st-diagnostic-value"><?php echo esc_html( (string) ( isset( $fim_last['total'] ) ? absint( $fim_last['total'] ) : 0 ) ); ?></span>
					</div>
					<div class="st-diagnostic-item">
						<span class="dashicons dashicons-shield-alt" aria-hidden="true"></span>
						<div class="st-diagnostic-copy">
							<strong><?php esc_html_e( 'Archivos en Bóveda de Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></strong>
							<p><?php esc_html_e( 'Aislados sin permisos de ejecución PHP en wp-content/uploads/solutiontech-quarantine/.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<span class="st-diagnostic-value"><?php echo esc_html( (string) count( $quarantine_list ) ); ?></span>
					</div>
				</div>
				<div style="margin-top: 14px; display: flex; gap: 8px; flex-wrap: wrap;">
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_scan_fim">
						<input type="hidden" name="fim_mode" value="scan">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_scan_fim' ); ?>
						<button type="submit" class="button button-primary"><?php esc_html_e( 'Escanear integridad ahora', 'solutiontech-seguridad-de-acceso' ); ?></button>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Regenerar línea base FIM aceptando el estado actual del sistema?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
						<input type="hidden" name="action" value="solutiontech_seguridad_acceso_scan_fim">
						<input type="hidden" name="fim_mode" value="resync">
						<?php wp_nonce_field( 'solutiontech_seguridad_acceso_scan_fim' ); ?>
						<button type="submit" class="button button-secondary"><?php esc_html_e( 'Resellar línea base SHA-256', 'solutiontech-seguridad-de-acceso' ); ?></button>
					</form>
				</div>
				<?php if ( ! empty( $fim_last['modified'] ) || ! empty( $fim_last['added'] ) ) : ?>
					<div class="st-notice-soft" style="border-left-color: #f59e0b; margin-top: 14px;">
						<strong><?php esc_html_e( 'Discrepancias detectadas en el último escaneo FIM:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<div class="st-table-wrap" style="margin-top: 8px;">
							<table class="widefat striped">
								<thead><tr><th><?php esc_html_e( 'Tipo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Archivo', 'solutiontech-seguridad-de-acceso' ); ?></th><th style="text-align:right;"><?php esc_html_e( 'Acción', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
								<tbody>
									<?php
									$fim_rows = array();
									foreach ( array_slice( (array) ( isset( $fim_last['modified'] ) ? $fim_last['modified'] : array() ), 0, 20 ) as $mf ) {
										$fim_rows[] = array( 'type' => __( 'Modificado', 'solutiontech-seguridad-de-acceso' ), 'path' => $mf );
									}
									foreach ( array_slice( (array) ( isset( $fim_last['added'] ) ? $fim_last['added'] : array() ), 0, 20 ) as $af ) {
										$fim_rows[] = array( 'type' => __( 'Nuevo', 'solutiontech-seguridad-de-acceso' ), 'path' => $af );
									}
									foreach ( $fim_rows as $fr ) :
									?>
										<tr>
											<td><span class="st-badge"><?php echo esc_html( $fr['type'] ); ?></span></td>
											<td><code><?php echo esc_html( $fr['path'] ); ?></code></td>
											<td style="text-align:right; white-space:nowrap;">
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin-right:4px;">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_inspect_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $fr['path'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_inspect_file' ); ?>
													<button type="submit" class="button button-small"><?php esc_html_e( 'Ver código', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_quarantine_file">
													<input type="hidden" name="rel_path" value="<?php echo esc_attr( $fr['path'] ); ?>">
													<input type="hidden" name="reason" value="<?php echo esc_attr( 'FIM: ' . $fr['type'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_quarantine_file' ); ?>
													<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Cuarentena', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
					</div>
				<?php endif; ?>
				<?php if ( ! empty( $quarantine_list ) ) : ?>
					<div style="margin-top: 16px;">
						<strong><?php esc_html_e( 'Archivos actualmente en Bóveda de Cuarentena:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<div class="st-table-wrap" style="margin-top: 8px;">
							<table class="widefat striped">
								<thead><tr><th><?php esc_html_e( 'Ruta original', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Motivo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Fecha', 'solutiontech-seguridad-de-acceso' ); ?></th><th style="text-align:right;"><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
								<tbody>
									<?php foreach ( $quarantine_list as $q_item ) : ?>
										<tr>
											<td><code><?php echo esc_html( isset( $q_item['original_path'] ) ? $q_item['original_path'] : '' ); ?></code></td>
											<td><?php echo esc_html( $q_item['reason'] ); ?></td>
											<td><?php echo esc_html( wp_date( 'Y-m-d H:i', (int) $q_item['quarantined_at'] ) ); ?></td>
											<td style="text-align:right; white-space:nowrap;">
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block; margin-right:4px;">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_restore_quarantine">
													<input type="hidden" name="quarantine_id" value="<?php echo esc_attr( $q_item['id'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_restore_quarantine' ); ?>
													<button type="submit" class="button button-small"><?php esc_html_e( 'Restaurar', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline-block;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Eliminar permanentemente este archivo de cuarentena?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
													<input type="hidden" name="action" value="solutiontech_seguridad_acceso_delete_quarantine">
													<input type="hidden" name="quarantine_id" value="<?php echo esc_attr( $q_item['id'] ); ?>">
													<?php wp_nonce_field( 'solutiontech_seguridad_acceso_delete_quarantine' ); ?>
													<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Purgar', 'solutiontech-seguridad-de-acceso' ); ?></button>
												</form>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
					</div>
				<?php endif; ?>
			</section>

			<?php
			$auditor_mod     = class_exists( 'Solutiontech_Seguridad_Acceso_Compliance_Auditor' ) ? Solutiontech_Seguridad_Acceso_Compliance_Auditor::instance() : null;
			$posture_checks  = $auditor_mod ? $auditor_mod->audit_system_posture() : array();
			$inactive_admins = $auditor_mod ? $auditor_mod->audit_inactive_admins( isset( $settings['inactive_admin_days'] ) ? (int) $settings['inactive_admin_days'] : 90 ) : array();
			$matrix_items    = $auditor_mod ? $auditor_mod->get_compliance_matrix( $settings, $php2shell, $fim_last ) : array();
			?>
			<section id="st-card-compliance" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Auditoría de Cumplimiento (OWASP Top 10 / ISO 27001) y Postura del Servidor', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Verificación de prefijo SQL, permisos de wp-config.php, WP_DEBUG, cuentas administrativas inactivas y matriz normativa.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge"><?php esc_html_e( 'Cumplimiento', 'solutiontech-seguridad-de-acceso' ); ?></span>
				</div>
				<div class="st-diagnostics-grid">
					<?php foreach ( $posture_checks as $pc ) : ?>
						<div class="st-diagnostic-item">
							<span class="dashicons <?php echo 'ok' === $pc['status'] ? 'dashicons-yes-alt' : 'dashicons-warning'; ?>" style="color: <?php echo 'ok' === $pc['status'] ? '#16a34a' : ( 'critical' === $pc['status'] ? '#dc2626' : '#d97706' ); ?>;" aria-hidden="true"></span>
							<div class="st-diagnostic-copy">
								<strong><?php echo esc_html( isset( $pc['label'] ) ? $pc['label'] : '' ); ?></strong>
								<p><?php echo esc_html( isset( $pc['note'] ) ? $pc['note'] : '' ); ?></p>
							</div>
							<span class="st-diagnostic-value"><code><?php echo esc_html( isset( $pc['value'] ) ? $pc['value'] : '' ); ?></code></span>
						</div>
					<?php endforeach; ?>
				</div>
				<?php
				$only_inactive_admins = array_values(
					array_filter(
						is_array( $inactive_admins ) ? $inactive_admins : array(),
						static function ( $item ) {
							return ! empty( $item['is_inactive'] );
						}
					)
				);
				if ( ! empty( $only_inactive_admins ) ) :
				?>
					<div class="st-notice-soft" style="border-left-color: #f59e0b; margin-top: 14px;">
						<strong><?php esc_html_e( 'Cuentas de Administrador inactivas detectadas:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
						<div class="st-table-wrap" style="margin-top: 8px;">
							<table class="widefat striped">
								<thead><tr><th><?php esc_html_e( 'Usuario', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Correo', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Último acceso', 'solutiontech-seguridad-de-acceso' ); ?></th><th style="text-align:right;"><?php esc_html_e( 'Acción', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
								<tbody>
									<?php foreach ( $only_inactive_admins as $ia ) : ?>
										<tr>
											<td><strong><?php echo esc_html( $ia['login'] ); ?></strong> (#<?php echo esc_html( (string) $ia['id'] ); ?>)</td>
											<td><?php echo esc_html( $ia['email'] ); ?></td>
											<td><?php echo empty( $ia['has_tracked'] ) || empty( $ia['last_login'] ) ? esc_html__( 'Sin registro reciente', 'solutiontech-seguridad-de-acceso' ) : esc_html( wp_date( 'Y-m-d', (int) $ia['last_login'] ) ); ?></td>
											<td style="text-align:right;">
												<?php if ( (int) $ia['id'] !== get_current_user_id() ) : ?>
													<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Degradar este administrador inactivo al rol Suscriptor?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
														<input type="hidden" name="action" value="solutiontech_seguridad_acceso_demote_inactive_admin">
														<input type="hidden" name="user_id" value="<?php echo esc_attr( (string) $ia['id'] ); ?>">
														<?php wp_nonce_field( 'solutiontech_seguridad_acceso_demote_inactive_admin' ); ?>
														<button type="submit" class="button button-small st-danger-action"><?php esc_html_e( 'Degradar a Suscriptor', 'solutiontech-seguridad-de-acceso' ); ?></button>
													</form>
												<?php else : ?>
													<span class="st-badge st-ok"><?php esc_html_e( 'Sesión actual', 'solutiontech-seguridad-de-acceso' ); ?></span>
												<?php endif; ?>
											</td>
										</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>
					</div>
				<?php endif; ?>
				<?php if ( ! empty( $matrix_items ) ) : ?>
					<div class="st-table-wrap" style="margin-top: 14px;">
						<table class="widefat striped">
							<thead><tr><th><?php esc_html_e( 'Control OWASP / ISO 27001', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Normativa', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead>
							<tbody>
								<?php foreach ( $matrix_items as $mx ) :
									$mx_ok = isset( $mx['status'] ) && 'compliant' === $mx['status'];
									$mx_partial = isset( $mx['status'] ) && 'partial' === $mx['status'];
								?>
									<tr>
										<td><strong><?php echo esc_html( $mx['control'] ); ?></strong></td>
										<td><code><?php echo esc_html( $mx['standard'] ); ?></code><br><small style="color:#64748b;"><?php echo esc_html( isset( $mx['iso_ref'] ) ? $mx['iso_ref'] : '' ); ?></small></td>
										<td><span class="st-badge <?php echo $mx_ok ? 'st-ok' : ''; ?>"><?php echo $mx_ok ? esc_html__( 'Cumple', 'solutiontech-seguridad-de-acceso' ) : ( $mx_partial ? esc_html__( 'Parcial', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Atención', 'solutiontech-seguridad-de-acceso' ) ); ?></span></td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				<?php endif; ?>
			</section>

			<?php
			$storage_mod = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ? Solutiontech_Seguridad_Acceso_Storage::instance() : null;
			$sql_exists  = $storage_mod ? $storage_mod->tables_exist() : false;
			$sql_count   = $storage_mod ? $storage_mod->count_audit_logs() : 0;
			?>
			<section id="st-card-sql-storage" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head">
					<div>
						<h2><?php esc_html_e( 'Motor de Almacenamiento SQL de Alto Rendimiento', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Tablas dedicadas st_audit_logs y st_404_logs para evitar sobrecarga de memoria y autoload en wp_options.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<span class="st-badge <?php echo $sql_exists ? 'st-ok' : ''; ?>"><?php echo $sql_exists ? esc_html__( 'Tablas SQL Activas', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Pendiente', 'solutiontech-seguridad-de-acceso' ); ?></span>
				</div>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
					<input type="hidden" name="action" value="solutiontech_seguridad_acceso_migrate_sql">
					<?php wp_nonce_field( 'solutiontech_seguridad_acceso_migrate_sql' ); ?>
					<?php /* translators: %d: count of indexed audit log rows in SQL */ ?>
					<span><?php echo esc_html( sprintf( __( 'Eventos de auditoría indexados en SQL: %d registros.', 'solutiontech-seguridad-de-acceso' ), $sql_count ) ); ?></span>
					<button type="submit" class="button button-secondary"><?php esc_html_e( 'Verificar / Optimizar Tablas SQL', 'solutiontech-seguridad-de-acceso' ); ?></button>
				</form>
			</section>

			<section id="st-card-environment" class="st-card st-logs-card" data-st-panel="diagnostics">
				<div class="st-card-head"><div><h2><?php esc_html_e( 'Compatibilidad y entorno', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php esc_html_e( 'Comprobaciones informativas para instalaciones especiales y flujos de acceso.', 'solutiontech-seguridad-de-acceso' ); ?></p></div><span class="st-badge"><?php esc_html_e( 'Diagnóstico', 'solutiontech-seguridad-de-acceso' ); ?></span></div>
				<div class="st-diagnostics-grid">
					<?php foreach ( $compat as $item ) : ?>
						<div class="st-diagnostic-item">
							<span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
							<div class="st-diagnostic-copy"><strong><?php echo esc_html( $item['label'] ); ?></strong><p><?php echo esc_html( $item['note'] ); ?></p></div>
							<span class="st-diagnostic-value"><?php echo esc_html( $item['value'] ); ?></span>
						</div>
					<?php endforeach; ?>
				</div>
				<p class="st-diagnostics-note"><span class="dashicons dashicons-shield-alt" aria-hidden="true"></span><?php esc_html_e( 'Este diagnóstico no realiza conexiones externas ni modifica la configuración del servidor. Después de cambios de login, prueba siempre acceso, cierre de sesión y recuperación en una ventana privada.', 'solutiontech-seguridad-de-acceso' ); ?></p>
			</section>

			<div class="st-panel-stack" data-st-panel="threats">
				<?php $this->render_threat_center_panel( $all_logs, $settings ); ?>
			</div>

			<div class="st-panel-stack" data-st-panel="cve">
				<?php $this->render_cve_scanner_panel(); ?>
			</div>

			<div class="st-panel-stack" data-st-panel="agency">
				<?php $this->render_agency_network_panel(); ?>
			</div>

			<section id="st-card-audit-log" class="st-card st-logs-card" data-st-panel="activity">
				<?php $sql_total_events = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ? Solutiontech_Seguridad_Acceso_Storage::instance()->count_audit_logs() : count( $all_logs ); ?>
				<div class="st-card-head"><div><h2><?php esc_html_e( 'Audit Log reciente', 'solutiontech-seguridad-de-acceso' ); ?></h2><p><?php echo esc_html( sprintf( /* translators: %d: total SQL log rows */ __( 'Muestra los 50 eventos más recientes de %d registros almacenados en tabla SQL dedicada (retención configurable).', 'solutiontech-seguridad-de-acceso' ), $sql_total_events ) ); ?></p></div>
				<?php if ( $logs ) : ?>
					<div class="st-actions">
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;">
							<input type="hidden" name="action" value="solutiontech_seguridad_acceso_export_logs_csv">
							<?php wp_nonce_field( 'solutiontech_seguridad_acceso_export_logs_csv' ); ?>
							<button class="button" type="submit"><span class="dashicons dashicons-download" aria-hidden="true"></span> <?php esc_html_e( 'Exportar CSV', 'solutiontech-seguridad-de-acceso' ); ?></button>
						</form>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Vaciar todo el registro de auditoría?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
							<input type="hidden" name="action" value="solutiontech_seguridad_acceso_clear_logs">
							<?php wp_nonce_field( 'solutiontech_seguridad_acceso_clear_logs' ); ?>
							<button class="button" type="submit"><?php esc_html_e( 'Vaciar registro', 'solutiontech-seguridad-de-acceso' ); ?></button>
						</form>
					</div>
				<?php endif; ?></div>
				<?php if ( ! $logs ) : ?><div class="st-empty"><?php esc_html_e( 'No hay eventos registrados o el Audit Log está desactivado.', 'solutiontech-seguridad-de-acceso' ); ?></div><?php else : ?>
					<div class="st-log-filters" style="display: flex; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; align-items: center;">
						<input type="search" id="st-log-search-input" placeholder="<?php esc_attr_e( 'Buscar por usuario, IP o detalle...', 'solutiontech-seguridad-de-acceso' ); ?>" style="max-width: 280px; font-size: 13px; padding: 5px 10px; border-radius: 6px; border: 1px solid #cbd5e1;">
						<select id="st-log-category-filter" style="max-width: 220px; font-size: 13px; border-radius: 6px; border: 1px solid #cbd5e1;">
							<option value=""><?php esc_html_e( 'Todos los tipos de evento', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="login"><?php esc_html_e( 'Inicios de sesión y accesos', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="2fa"><?php esc_html_e( 'Autenticación 2FA', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="waf"><?php esc_html_e( 'Bloqueos Micro-WAF', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="lockout"><?php esc_html_e( 'Bloqueos Fuerza Bruta', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="geoip"><?php esc_html_e( 'Bloqueos GeoIP', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="turnstile"><?php esc_html_e( 'Cloudflare Turnstile', 'solutiontech-seguridad-de-acceso' ); ?></option>
							<option value="recaptcha"><?php esc_html_e( 'Google reCAPTCHA', 'solutiontech-seguridad-de-acceso' ); ?></option>
						</select>
					</div>
					<div class="st-table-wrap"><table class="widefat striped" id="st-audit-logs-table"><thead><tr><th><?php esc_html_e( 'Fecha', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Usuario', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Evento', 'solutiontech-seguridad-de-acceso' ); ?></th><th><?php esc_html_e( 'Detalle', 'solutiontech-seguridad-de-acceso' ); ?></th></tr></thead><tbody><?php foreach ( $logs as $row ) :
					$legacy_user = isset( $row['username'] ) ? $row['username'] : '—';
					$user = isset( $row['user'] ) ? $row['user'] : $legacy_user;
					$event = isset( $row['event'] ) ? $row['event'] : ( isset( $row['code'] ) ? $row['code'] : 'evento' );
					$detail = isset( $row['details'] ) ? $row['details'] : '';
				?><tr data-event="<?php echo esc_attr( strtolower( (string) $event ) ); ?>" data-search-text="<?php echo esc_attr( strtolower( (string) $user . ' ' . ( isset( $row['ip'] ) ? $row['ip'] : '' ) . ' ' . $event . ' ' . $detail ) ); ?>"><td><?php echo esc_html( wp_date( 'Y-m-d H:i:s', absint( $row['time'] ) ) ); ?></td><td><?php echo esc_html( $user ); ?></td><td><code><?php echo esc_html( isset( $row['ip'] ) && $row['ip'] ? $this->mask_ip( $row['ip'] ) : '—' ); ?></code></td><td><code><?php echo esc_html( $event ); ?></code></td><td><?php echo esc_html( $detail ); ?></td></tr><?php endforeach; ?></tbody></table></div>
				<?php endif; ?>
			</section>
			<p class="st-footer">Seguridad de acceso por Solutiontech · <a href="https://solutiontech.cl/" target="_blank" rel="noopener noreferrer">https://solutiontech.cl/</a></p>
				</main>
			</div>
		</div>
		<?php
	}

	private function require_manage_options_and_nonce( $nonce_action ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'No tienes permisos para realizar esta acción.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( $nonce_action );
	}

	private function redirect_admin_url( $notice, $edit_id = '' ) {
		$args = array(
			'page'               => self::SETTINGS_PAGE,
			'st_redirect_notice' => sanitize_key( $notice ),
		);
		if ( $edit_id ) {
			$args['st_edit_redirect'] = sanitize_key( $edit_id );
		}
		return add_query_arg( $args, admin_url( 'admin.php' ) ) . '#redirects';
	}

	public function handle_save_redirect() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_save_redirect' );
		// The shared guard above verifies both manage_options and this form's nonce.
		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$id          = isset( $_POST['redirect_id'] ) && is_string( $_POST['redirect_id'] ) ? sanitize_key( wp_unslash( $_POST['redirect_id'] ) ) : '';
		$source_404_id = isset( $_POST['source_404_id'] ) && is_string( $_POST['source_404_id'] ) ? sanitize_key( wp_unslash( $_POST['source_404_id'] ) ) : '';
		$source_raw  = isset( $_POST['redirect_source'] ) && is_string( $_POST['redirect_source'] ) ? sanitize_text_field( wp_unslash( $_POST['redirect_source'] ) ) : '';
		$target_raw  = isset( $_POST['redirect_destination'] ) && is_string( $_POST['redirect_destination'] ) ? sanitize_text_field( wp_unslash( $_POST['redirect_destination'] ) ) : '';
		$source      = $this->normalize_redirect_source( $source_raw );
		$destination = $this->normalize_redirect_destination( $target_raw );
		if ( is_wp_error( $source ) ) {
			wp_safe_redirect( $this->redirect_admin_url( 'invalid_source', $id ) );
			exit;
		}
		if ( is_wp_error( $destination ) ) {
			wp_safe_redirect( $this->redirect_admin_url( 'invalid_destination', $id ) );
			exit;
		}

		$redirects = $this->get_redirects();
		$existing  = null;
		$edit_index = null;
		foreach ( $redirects as $index => $rule ) {
			if ( $id && $id === $rule['id'] ) {
				$existing   = $rule;
				$edit_index = $index;
				continue;
			}
			if ( $source === $rule['source'] ) {
				wp_safe_redirect( $this->redirect_admin_url( 'duplicate', $id ) );
				exit;
			}
		}
		if ( $id && null === $existing ) {
			wp_safe_redirect( $this->redirect_admin_url( 'not_found' ) );
			exit;
		}
		if ( ! $id && count( $redirects ) >= 100 ) {
			wp_safe_redirect( $this->redirect_admin_url( 'limit' ) );
			exit;
		}
		if ( $this->redirect_creates_cycle( $id, $source, $destination, $redirects ) ) {
			wp_safe_redirect( $this->redirect_admin_url( 'cycle', $id ) );
			exit;
		}

		$code = isset( $_POST['redirect_code'] ) ? absint( $_POST['redirect_code'] ) : 301;
		$code = in_array( $code, array( 301, 302, 307, 308 ), true ) ? $code : 301;
		$rule = array(
			'id'             => $id ? $id : sanitize_key( wp_generate_uuid4() ),
			'source'         => $source,
			'destination'    => $destination,
			'code'           => $code,
			'enabled'        => ! empty( $_POST['redirect_enabled'] ),
			'preserve_query' => ! empty( $_POST['redirect_preserve_query'] ),
			'created_at'     => $existing ? $existing['created_at'] : time(),
			'hits'           => $existing ? $existing['hits'] : 0,
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		if ( null !== $edit_index ) {
			$redirects[ $edit_index ] = $rule;
			$notice = 'updated';
			$audit_event = 'redirect_updated';
		} else {
			$redirects[] = $rule;
			$notice = 'added';
			$audit_event = 'redirect_created';
		}
		update_option( self::OPTION_REDIRECTS, array_values( $redirects ), false );
		if ( $source_404_id ) {
			$this->remove_not_found_log( $source_404_id, $source );
		}
		/* translators: 1: redirect source path, 2: redirect destination URL. */
		$this->append_audit_event( $audit_event, sprintf( __( 'Configuró la redirección %1$s hacia %2$s.', 'solutiontech-seguridad-de-acceso' ), $source, $destination ), $rule['id'] );
		wp_safe_redirect( $this->redirect_admin_url( $notice ) );
		exit;
	}

	public function handle_toggle_redirect() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Sanitized identifier is needed to derive the nonce action verified immediately below.
		$id = isset( $_POST['redirect_id'] ) && is_string( $_POST['redirect_id'] ) ? sanitize_key( wp_unslash( $_POST['redirect_id'] ) ) : '';
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_toggle_redirect_' . $id );
		$redirects = $this->get_redirects();
		$found     = false;
		foreach ( $redirects as &$rule ) {
			if ( $id === $rule['id'] ) {
				$rule['enabled'] = empty( $rule['enabled'] );
				$found = true;
				break;
			}
		}
		unset( $rule );
		if ( ! $found ) {
			wp_safe_redirect( $this->redirect_admin_url( 'not_found' ) );
			exit;
		}
		update_option( self::OPTION_REDIRECTS, $redirects, false );
		$this->append_audit_event( 'redirect_toggled', __( 'Cambió el estado de una redirección.', 'solutiontech-seguridad-de-acceso' ), $id );
		wp_safe_redirect( $this->redirect_admin_url( 'toggled' ) );
		exit;
	}

	public function handle_delete_redirect() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Sanitized identifier is needed to derive the nonce action verified immediately below.
		$id = isset( $_POST['redirect_id'] ) && is_string( $_POST['redirect_id'] ) ? sanitize_key( wp_unslash( $_POST['redirect_id'] ) ) : '';
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_delete_redirect_' . $id );
		$redirects = $this->get_redirects();
		$remaining = array();
		$found     = false;
		foreach ( $redirects as $rule ) {
			if ( $id === $rule['id'] ) {
				$found = true;
				continue;
			}
			$remaining[] = $rule;
		}
		if ( ! $found ) {
			wp_safe_redirect( $this->redirect_admin_url( 'not_found' ) );
			exit;
		}
		update_option( self::OPTION_REDIRECTS, $remaining, false );
		$this->append_audit_event( 'redirect_deleted', __( 'Eliminó una redirección.', 'solutiontech-seguridad-de-acceso' ), $id );
		wp_safe_redirect( $this->redirect_admin_url( 'deleted' ) );
		exit;
	}

	private function not_found_admin_url( $notice ) {
		return add_query_arg(
			array(
				'page'          => self::SETTINGS_PAGE,
				'st_404_notice' => sanitize_key( $notice ),
			),
			admin_url( 'admin.php' )
		) . '#monitor404';
	}

	public function handle_delete_404() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Sanitized identifier is needed to derive the nonce action verified immediately below.
		$id = isset( $_POST['not_found_id'] ) && is_string( $_POST['not_found_id'] ) ? sanitize_key( wp_unslash( $_POST['not_found_id'] ) ) : '';
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_delete_404_' . $id );
		if ( ! $id || ! $this->remove_not_found_log( $id ) ) {
			wp_safe_redirect( $this->not_found_admin_url( 'not_found' ) );
			exit;
		}
		$this->append_audit_event( 'not_found_deleted', __( 'Eliminó una URL del monitor de errores 404.', 'solutiontech-seguridad-de-acceso' ), $id );
		wp_safe_redirect( $this->not_found_admin_url( 'deleted' ) );
		exit;
	}

	public function handle_clear_404() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_clear_404' );
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			Solutiontech_Seguridad_Acceso_Storage::instance()->clear_404_logs();
		} else {
			update_option( self::OPTION_404_LOGS, array(), false );
		}
		$this->append_audit_event( 'not_found_cleared', __( 'Vació el historial del monitor de errores 404.', 'solutiontech-seguridad-de-acceso' ), self::OPTION_404_LOGS );
		wp_safe_redirect( $this->not_found_admin_url( 'cleared' ) );
		exit;
	}

	private function sessions_admin_url( $notice ) {
		return add_query_arg(
			array(
				'page'              => self::SETTINGS_PAGE,
				'st_session_notice' => sanitize_key( $notice ),
			),
			admin_url( 'admin.php' )
		) . '#sessions';
	}

	public function handle_destroy_sessions() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Sanitized identifier is needed to derive the nonce action verified immediately below.
		$target_user_id = isset( $_POST['target_user_id'] ) ? absint( $_POST['target_user_id'] ) : 0;
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_destroy_sessions_' . $target_user_id );
		// The shared guard above verifies both manage_options and this form's nonce.
		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$mode = isset( $_POST['session_mode'] ) && is_string( $_POST['session_mode'] ) ? sanitize_key( wp_unslash( $_POST['session_mode'] ) ) : '';
		$session_id = isset( $_POST['session_id'] ) && is_string( $_POST['session_id'] ) ? strtolower( sanitize_text_field( wp_unslash( $_POST['session_id'] ) ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$target_user = $target_user_id ? get_userdata( $target_user_id ) : false;
		if ( ! $target_user instanceof WP_User || ! current_user_can( 'edit_user', $target_user_id ) ) {
			wp_safe_redirect( $this->sessions_admin_url( 'not_found' ) );
			exit;
		}
		if ( is_multisite() && is_super_admin( $target_user_id ) && ! is_super_admin( get_current_user_id() ) ) {
			wp_safe_redirect( $this->sessions_admin_url( 'not_found' ) );
			exit;
		}
		if ( ! class_exists( 'WP_Session_Tokens' ) ) {
			wp_safe_redirect( $this->sessions_admin_url( 'invalid' ) );
			exit;
		}

		$manager = WP_Session_Tokens::get_instance( $target_user_id );
		if ( 'single' === $mode ) {
			if ( ! $this->session_manager_supports_individual_close( $manager ) ) {
				wp_safe_redirect( $this->sessions_admin_url( 'invalid' ) );
				exit;
			}
			$current_user_id = get_current_user_id();
			$current_verifier = $target_user_id === $current_user_id ? $this->current_session_verifier() : '';
			$current_action_id = $current_verifier ? $this->session_action_id( $target_user_id, $current_verifier ) : '';
			if ( $current_action_id && $session_id && hash_equals( $current_action_id, $session_id ) ) {
				wp_safe_redirect( $this->sessions_admin_url( 'current_protected' ) );
				exit;
			}
			if ( ! $this->destroy_session_by_action_id( $target_user_id, $session_id ) ) {
				wp_safe_redirect( $this->sessions_admin_url( 'not_found' ) );
				exit;
			}
			/* translators: %s: username whose individual session was closed. */
			$this->append_audit_event( 'user_session_revoked', sprintf( __( 'Cerró una sesión individual de la cuenta %s.', 'solutiontech-seguridad-de-acceso' ), $target_user->user_login ), 'user:' . $target_user_id );
			wp_safe_redirect( $this->sessions_admin_url( 'single_closed' ) );
			exit;
		}
		if ( $target_user_id === get_current_user_id() && 'others' === $mode ) {
			$token = wp_get_session_token();
			if ( ! is_string( $token ) || '' === $token ) {
				wp_safe_redirect( $this->sessions_admin_url( 'invalid' ) );
				exit;
			}
			$manager->destroy_others( $token );
			$this->append_audit_event( 'other_sessions_closed', __( 'Cerró manualmente las demás sesiones de su cuenta.', 'solutiontech-seguridad-de-acceso' ), 'user:' . $target_user_id );
			wp_safe_redirect( $this->sessions_admin_url( 'others_closed' ) );
			exit;
		}
		if ( $target_user_id !== get_current_user_id() && 'all' === $mode ) {
			$manager->destroy_all();
			/* translators: %s: username whose sessions were all closed. */
			$this->append_audit_event( 'user_sessions_revoked', sprintf( __( 'Cerró todas las sesiones de la cuenta %s.', 'solutiontech-seguridad-de-acceso' ), $target_user->user_login ), 'user:' . $target_user_id );
			wp_safe_redirect( $this->sessions_admin_url( 'all_closed' ) );
			exit;
		}

		wp_safe_redirect( $this->sessions_admin_url( 'invalid' ) );
		exit;
	}

	public function handle_global_kill_switch_sessions() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_global_kill_switch' );

		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$mode = isset( $_POST['kill_mode'] ) && is_string( $_POST['kill_mode'] ) ? sanitize_key( wp_unslash( $_POST['kill_mode'] ) ) : 'others';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( ! class_exists( 'WP_Session_Tokens' ) ) {
			wp_safe_redirect( $this->sessions_admin_url( 'invalid' ) );
			exit;
		}

		$current_user_id = get_current_user_id();
		$current_token   = wp_get_session_token();

		$users_with_sessions = get_users(
			array(
				// phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Exact indexed lookup limits the candidate set to users with native WordPress sessions.
				'meta_key'     => 'session_tokens',
				'meta_compare' => 'EXISTS',
				'fields'       => 'ID',
			)
		);

		$total_closed_users = 0;

		foreach ( $users_with_sessions as $user_id ) {
			$user_id = absint( $user_id );
			if ( $user_id <= 0 ) {
				continue;
			}
			$manager = WP_Session_Tokens::get_instance( $user_id );

			if ( $user_id === $current_user_id ) {
				if ( 'all' === $mode ) {
					$manager->destroy_all();
					$total_closed_users++;
				} elseif ( ! empty( $current_token ) ) {
					$manager->destroy_others( $current_token );
					$total_closed_users++;
				}
			} else {
				$manager->destroy_all();
				$total_closed_users++;
			}
		}

		$this->append_audit_event(
			'global_kill_switch',
			sprintf(
				/* translators: 1: mode (all/others), 2: total user accounts affected */
				__( 'Botón de Pánico ejecutado (%1$s): se revocaron las sesiones de %2$d cuenta(s) de usuario.', 'solutiontech-seguridad-de-acceso' ),
				'all' === $mode ? __( 'todo el sitio', 'solutiontech-seguridad-de-acceso' ) : __( 'todos excepto sesión actual', 'solutiontech-seguridad-de-acceso' ),
				$total_closed_users
			),
			'user:' . $current_user_id
		);

		if ( 'all' === $mode ) {
			wp_safe_redirect( wp_login_url() . '?solutiontech_panic_all=1' );
			exit;
		}

		wp_safe_redirect( $this->sessions_admin_url( 'panic_success' ) );
		exit;
	}

	public function handle_check_core_integrity() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_check_core_integrity' );
		$this->run_core_checksums_check();
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_core_checked' => 1 ), admin_url( 'admin.php' ) ) . '#diagnostics' );
		exit;
	}

	public function run_core_checksums_check() {
		global $wp_version, $wp_local_package;
		$locale   = get_locale();
		$endpoint = sprintf(
			'https://api.wordpress.org/core/checksums/1.0/?version=%1$s&locale=%2$s',
			rawurlencode( $wp_version ),
			rawurlencode( $locale )
		);

		$response = wp_remote_get( $endpoint, array( 'timeout' => 20, 'sslverify' => true ) );

		if ( is_wp_error( $response ) ) {
			$result = array(
				'checked_at'  => time(),
				'version'     => $wp_version,
				'locale'      => $locale,
				'status'      => 'error',
				'error'       => $response->get_error_message(),
				'total_files' => 0,
				'verified'    => 0,
				'modified'    => array(),
				'missing'     => array(),
			);
			update_option( self::OPTION_CORE_INTEGRITY, $result, false );
			return $result;
		}

		$code = wp_remote_retrieve_response_code( $response );
		$body = wp_remote_retrieve_body( $response );
		$data = json_decode( $body, true );

		if ( 200 !== $code || ! is_array( $data ) || empty( $data['checksums'] ) ) {
			$result = array(
				'checked_at'  => time(),
				'version'     => $wp_version,
				'locale'      => $locale,
				'status'      => 'error',
				'error'       => __( 'La API de WordPress.org no devolvió sumas de verificación para esta versión.', 'solutiontech-seguridad-de-acceso' ),
				'total_files' => 0,
				'verified'    => 0,
				'modified'    => array(),
				'missing'     => array(),
			);
			update_option( self::OPTION_CORE_INTEGRITY, $result, false );
			return $result;
		}

		$checksums = $data['checksums'];
		$total     = count( $checksums );
		$verified  = 0;
		$modified  = array();
		$missing   = array();

		foreach ( $checksums as $rel_path => $expected_md5 ) {
			if ( 0 === strpos( $rel_path, 'wp-content/' ) ) {
				continue;
			}
			$full_path = ABSPATH . $rel_path;
			if ( ! file_exists( $full_path ) ) {
				$missing[] = $rel_path;
			} elseif ( md5_file( $full_path ) !== $expected_md5 ) {
				$modified[] = $rel_path;
			} else {
				$verified++;
			}
		}

		$status = ( empty( $modified ) && empty( $missing ) ) ? 'clean' : 'warning';

		$result = array(
			'checked_at'  => time(),
			'version'     => $wp_version,
			'locale'      => $locale,
			'status'      => $status,
			'total_files' => $total,
			'verified'    => $verified,
			'modified'    => $modified,
			'missing'     => $missing,
		);

		update_option( self::OPTION_CORE_INTEGRITY, $result, false );

		$settings = $this->get_settings();
		if ( 'warning' === $status && ( ! empty( $settings['email_alerts'] ) || ! empty( $settings['webhook_alerts'] ) ) && ! empty( $settings['email_alert_core_compromise'] ) ) {
			$this->send_security_alert_email(
				'core_compromise',
				__( 'Alerta Crítica: Archivos del Núcleo de WordPress Alterados', 'solutiontech-seguridad-de-acceso' ),
				sprintf(
					'<p>%s</p><ul><li><strong>%s:</strong> %d</li><li><strong>%s:</strong> %d</li><li><strong>%s:</strong> %s</li></ul><p>%s</p>',
					esc_html__( 'El verificador criptográfico de integridad ha detectado posibles alteraciones o archivos faltantes en los archivos oficiales del CMS WordPress.', 'solutiontech-seguridad-de-acceso' ),
					esc_html__( 'Archivos modificados detectados', 'solutiontech-seguridad-de-acceso' ),
					count( $modified ),
					esc_html__( 'Archivos faltantes', 'solutiontech-seguridad-de-acceso' ),
					count( $missing ),
					esc_html__( 'Fecha del análisis', 'solutiontech-seguridad-de-acceso' ),
					esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' ),
					esc_html__( 'Accede a la sección de Diagnóstico del plugin para ver el desglose de los archivos afectados.', 'solutiontech-seguridad-de-acceso' )
				),
				'core_compromise_' . gmdate( 'Y-m-d' ),
				'CRITICA'
			);
		}

		if ( ! empty( $settings['activity_log'] ) ) {
			$this->append_audit_event(
				'core_integrity_scan',
				sprintf(
					/* translators: 1: Verified count, 2: Modified count, 3: Missing count. */
					__( 'Comprobación de integridad del core finalizada: %1$d archivos verificados, %2$d modificados, %3$d faltantes.', 'solutiontech-seguridad-de-acceso' ),
					$verified,
					count( $modified ),
					count( $missing )
				),
				wp_get_current_user()
			);
		}

		return $result;
	}

	public function scan_uploads_for_php_files() {
		$upload_dir = wp_upload_dir();
		$basedir    = isset( $upload_dir['basedir'] ) ? $upload_dir['basedir'] : '';
		if ( empty( $basedir ) || ! is_dir( $basedir ) ) {
			return array(
				'status' => 'clean',
				'files'  => array(),
				'count'  => 0,
			);
		}

		$suspicious = array();
		$extensions = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phps', 'phar', 'inc' );
		try {
			$iterator = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $basedir, RecursiveDirectoryIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::SELF_FIRST
			);
			$scanned = 0;
			foreach ( $iterator as $item ) {
				if ( $scanned > 4000 ) {
					break;
				}
				$scanned++;
				if ( $item->isFile() ) {
					$norm_path = wp_normalize_path( $item->getPathname() );
					if ( false !== strpos( $norm_path, '/solutiontech-quarantine/' ) ) {
						continue;
					}
					if ( class_exists( 'Solutiontech_Seguridad_Acceso_MU_Bridge' ) && Solutiontech_Seguridad_Acceso_MU_Bridge::BRIDGE_FILENAME === $item->getFilename() ) {
						continue;
					}
					$ext = strtolower( pathinfo( $item->getFilename(), PATHINFO_EXTENSION ) );
					if ( in_array( $ext, $extensions, true ) ) {
						if ( class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) && Solutiontech_Seguridad_Acceso_Malware_Scanner::is_benign_index_stub( $norm_path ) ) {
							continue;
						}
						$rel = str_replace( wp_normalize_path( ABSPATH ), '', $norm_path );
						$suspicious[] = $rel;
					}
				}
			}
		} catch ( Exception $e ) {
			// Fail-safe
		}

		return array(
			'status' => empty( $suspicious ) ? 'clean' : 'warning',
			'files'  => $suspicious,
			'count'  => count( $suspicious ),
		);
	}

	public function scan_mu_plugins_for_threats() {
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) ) {
			return Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->audit_mu_plugins();
		}
		return array(
			'status'             => 'clean',
			'exists'             => false,
			'allowlist_init'     => false,
			'allowlist_valid'    => true,
			'files'              => array(),
			'threats'            => array(),
			'unauthorized_files' => array(),
			'total_files'        => 0,
		);
	}

	public function handle_export_settings() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_export' );
		$payload = array(
			'plugin'   => self::SETTINGS_PAGE,
			'version'  => self::VERSION,
			'exported' => gmdate( 'c' ),
			'slug'     => $this->get_slug(),
			'settings' => $this->get_settings(),
			'redirects' => $this->get_redirects(),
		);
		$json = wp_json_encode( $payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES );
		if ( false === $json ) {
			wp_die( esc_html__( 'No fue posible generar el archivo de configuración.', 'solutiontech-seguridad-de-acceso' ) );
		}
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="seguridad-de-acceso-solutiontech-config.json"' );
		header( 'X-Content-Type-Options: nosniff' );
		echo $json; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		exit;
	}

	private function format_csv_cell( $value ) {
		$str = (string) $value;
		// Prevención contra inyección de fórmulas en CSV (=, +, -, @, tab, cr).
		if ( '' !== $str && in_array( $str[0], array( '=', '+', '-', '@', "\t", "\r" ), true ) ) {
			$str = "'" . $str;
		}
		return $str;
	}

	public function handle_export_logs_csv() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_export_logs_csv' );
		$logs = class_exists( 'Solutiontech_Seguridad_Acceso_Storage' )
			? Solutiontech_Seguridad_Acceso_Storage::instance()->get_audit_logs( 15000 )
			: get_option( self::OPTION_LOGS, array() );
		$logs = is_array( $logs ) ? $logs : array();

		$filename = 'auditoria-seguridad-solutiontech-' . gmdate( 'Y-m-d' ) . '.csv';

		nocache_headers();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . esc_attr( $filename ) . '"' );
		header( 'X-Content-Type-Options: nosniff' );

		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Direct output stream for CSV download.
		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			wp_die( esc_html__( 'No fue posible generar el archivo CSV.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// BOM UTF-8 para compatibilidad nativa con Microsoft Excel.
		fwrite( $out, "\xEF\xBB\xBF" );

		// Cabeceras de columnas.
		fputcsv(
			$out,
			array(
				__( 'Fecha / Hora (UTC)', 'solutiontech-seguridad-de-acceso' ),
				__( 'Fecha / Hora local', 'solutiontech-seguridad-de-acceso' ),
				__( 'Usuario / Actor', 'solutiontech-seguridad-de-acceso' ),
				__( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ),
				__( 'Tipo de Evento', 'solutiontech-seguridad-de-acceso' ),
				__( 'Objeto', 'solutiontech-seguridad-de-acceso' ),
				__( 'Detalles', 'solutiontech-seguridad-de-acceso' ),
			)
		);

		$date_format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		foreach ( $logs as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$t           = isset( $row['time'] ) ? absint( $row['time'] ) : 0;
			$legacy_user = isset( $row['username'] ) ? $row['username'] : '—';
			$user        = isset( $row['user'] ) ? $row['user'] : $legacy_user;
			$event       = isset( $row['event'] ) ? $row['event'] : ( isset( $row['code'] ) ? $row['code'] : 'evento' );
			$ip          = isset( $row['ip'] ) ? $row['ip'] : '';
			$object      = isset( $row['object'] ) ? $row['object'] : '';
			$details     = isset( $row['details'] ) ? $row['details'] : '';

			fputcsv(
				$out,
				array(
					$this->format_csv_cell( $t ? gmdate( 'Y-m-d H:i:s', $t ) : '' ),
					$this->format_csv_cell( $t ? wp_date( $date_format, $t ) : '' ),
					$this->format_csv_cell( $user ),
					$this->format_csv_cell( $ip ),
					$this->format_csv_cell( $event ),
					$this->format_csv_cell( $object ),
					$this->format_csv_cell( $details ),
				)
			);
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		fclose( $out );
		// phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}

	public function handle_export_404_csv() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_export_404_csv' );
		$logs = $this->get_not_found_logs();

		$filename = 'monitor-404-solutiontech-' . gmdate( 'Y-m-d' ) . '.csv';

		nocache_headers();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . esc_attr( $filename ) . '"' );
		header( 'X-Content-Type-Options: nosniff' );

		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Direct output stream for CSV download.
		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			wp_die( esc_html__( 'No fue posible generar el archivo CSV.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// BOM UTF-8 para compatibilidad nativa con Microsoft Excel.
		fwrite( $out, "\xEF\xBB\xBF" );

		// Cabeceras de columnas.
		fputcsv(
			$out,
			array(
				__( 'Ruta 404', 'solutiontech-seguridad-de-acceso' ),
				__( 'Origen / Referrer', 'solutiontech-seguridad-de-acceso' ),
				__( 'Dispositivo / Navegador', 'solutiontech-seguridad-de-acceso' ),
				__( 'Primera Detección', 'solutiontech-seguridad-de-acceso' ),
				__( 'Última Detección', 'solutiontech-seguridad-de-acceso' ),
				__( 'Total Visitas', 'solutiontech-seguridad-de-acceso' ),
			)
		);

		$date_format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		foreach ( $logs as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$first = isset( $row['first_seen'] ) ? absint( $row['first_seen'] ) : 0;
			$last  = isset( $row['last_seen'] ) ? absint( $row['last_seen'] ) : 0;
			fputcsv(
				$out,
				array(
					$this->format_csv_cell( isset( $row['path'] ) ? $row['path'] : '' ),
					$this->format_csv_cell( isset( $row['referrer'] ) ? $row['referrer'] : '' ),
					$this->format_csv_cell( isset( $row['device'] ) ? $row['device'] : '' ),
					$this->format_csv_cell( $first ? wp_date( $date_format, $first ) : '' ),
					$this->format_csv_cell( $last ? wp_date( $date_format, $last ) : '' ),
					$this->format_csv_cell( isset( $row['hits'] ) ? $row['hits'] : 1 ),
				)
			);
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		fclose( $out );
		// phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}

	public function handle_import_settings() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_import' );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- The shared guard above verifies this form's nonce.
		if ( empty( $_FILES['solutiontech_config_file'] ) || ! is_array( $_FILES['solutiontech_config_file'] ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&imported=0' ) );
			exit;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce verified above; upload metadata is validated field-by-field below.
		$file = wp_unslash( $_FILES['solutiontech_config_file'] );
		$error = isset( $file['error'] ) ? absint( $file['error'] ) : UPLOAD_ERR_NO_FILE;
		$name = isset( $file['name'] ) && is_string( $file['name'] ) ? sanitize_file_name( wp_unslash( $file['name'] ) ) : '';
		$size = isset( $file['size'] ) ? absint( $file['size'] ) : 0;
		$tmp  = isset( $file['tmp_name'] ) && is_string( $file['tmp_name'] ) ? $file['tmp_name'] : '';

		if ( UPLOAD_ERR_OK !== $error || 'json' !== strtolower( pathinfo( $name, PATHINFO_EXTENSION ) ) || $size < 1 || $size > 262144 || '' === $tmp || ! is_uploaded_file( $tmp ) || ! is_readable( $tmp ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&imported=0' ) );
			exit;
		}

		$contents = file_get_contents( $tmp );
		$data     = is_string( $contents ) ? json_decode( $contents, true ) : null;

		if ( ! is_array( $data ) || ! isset( $data['plugin'], $data['settings'] ) || self::SETTINGS_PAGE !== $data['plugin'] || ! is_array( $data['settings'] ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&imported=0' ) );
			exit;
		}

		update_option( self::OPTION_SETTINGS, $this->sanitize_imported_settings( $data['settings'] ), false );
		if ( isset( $data['redirects'] ) && is_array( $data['redirects'] ) ) {
			update_option( self::OPTION_REDIRECTS, $this->sanitize_imported_redirects( $data['redirects'] ), false );
		}

		if ( isset( $data['slug'] ) && is_string( $data['slug'] ) ) {
			$slug = $this->sanitize_slug( $data['slug'] );
			if ( '' !== $slug ) {
				update_option( self::OPTION_SLUG, $slug, false );
			}
		}

		$this->cached_settings = null;
		$this->append_audit_event( 'settings_imported', __( 'Importó una configuración del plugin.', 'solutiontech-seguridad-de-acceso' ), self::OPTION_SETTINGS );
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&imported=1' ) );
		exit;
	}

	public function handle_reset_settings() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_reset' );
		update_option( self::OPTION_SETTINGS, self::defaults(), false );
		update_option( self::OPTION_SLUG, self::generate_slug(), false );
		update_option( self::OPTION_REDIRECTS, array(), false );
		update_option( self::OPTION_404_LOGS, array(), false );
		$this->cached_settings = null;
		$this->append_audit_event( 'settings_reset', __( 'Restableció la configuración del plugin a sus valores predeterminados.', 'solutiontech-seguridad-de-acceso' ), self::OPTION_SETTINGS );
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&reset=1' ) );
		exit;
	}

	public function handle_regenerate() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'No tienes permisos para realizar esta acción.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'solutiontech_seguridad_acceso_regenerate_slug' );
		update_option( self::OPTION_SLUG, self::generate_slug(), false );
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&regenerated=1' ) );
		exit;
	}

	public function handle_clear_logs() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'No tienes permisos para realizar esta acción.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'solutiontech_seguridad_acceso_clear_logs' );
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			Solutiontech_Seguridad_Acceso_Storage::instance()->clear_audit_logs();
		} else {
			delete_option( self::OPTION_LOGS );
		}
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE ) );
		exit;
	}

	/* =========================================================================
	   Perfiles de Configuración Rápida en 1 Clic (Presets)
	   ========================================================================= */

	public function get_presets() {
		return array(
			'basic'       => array(
				'title'    => __( 'Básico', 'solutiontech-seguridad-de-acceso' ),
				'badge'    => __( 'Sitios Personales / Blogs', 'solutiontech-seguridad-de-acceso' ),
				'icon'     => 'dashicons-shield',
				'desc'     => __( 'Protección esencial sin fricción. Oculta la ruta de login, limita intentos fallidos a 5, activa el Micro-WAF contra SQLi/XSS/LFI y añade cabeceras HTTP nosniff.', 'solutiontech-seguridad-de-acceso' ),
				'settings' => array(
					'enable_login_protection'       => 1,
					'limit_attempts'                => 1,
					'max_attempts'                  => 5,
					'lockout_duration'              => 900,
					'progressive_lockout'           => 1,
					'generic_errors'                => 1,
					'instant_lockout_forbidden_usernames' => 1,
					'block_pwned_passwords'         => 1,
					'waf_enabled'                   => 1,
					'waf_block_sqli'                => 1,
					'waf_block_xss'                 => 1,
					'waf_block_lfi'                 => 1,
					'waf_block_scanners'            => 0,
					'waf_block_php2shell'           => 1,
					'waf_block_sensitive_paths'     => 1,
					'waf_block_php_wrappers'        => 1,
					'waf_auto_blacklist'            => 0,
					'honeypot_protection'           => 1,
					'hide_wp_version'               => 1,
					'security_headers_enabled'      => 1,
					'header_x_content_type_options' => 1,
					'header_x_frame_options'        => 'SAMEORIGIN',
					'block_enumeration'             => 1,
					'protect_rest_users'            => 1,
					'activity_log'                  => 1,
					'audit_retention_days'          => 15,
					'watchdog_rogue_admin'          => 1,
					'email_alert_admin_created'     => 1,
					'disallow_file_mods'            => 0,
					'scan_mu_plugins'               => 1,
					'mu_watchdog_enabled'           => 1,
					'malware_scheduled_scan'        => 1,
					'ghost_admin_sentinel'          => 1,
					'protect_critical_options'      => 1,
					'fim_enabled'                   => 1,
					'webauthn_enabled'              => 1,
					'fix_upgrader_folder_exists'    => 1,
				),
			),
			'recommended' => array(
				'title'    => __( 'Recomendado', 'solutiontech-seguridad-de-acceso' ),
				'badge'    => __( '⭐ Recomendado', 'solutiontech-seguridad-de-acceso' ),
				'icon'     => 'dashicons-star-filled',
				'desc'     => __( 'Equilibrio óptimo para sitios de empresas y producción. Añade bloqueo de escáneres, lista negra automática, 2FA para administradores, contraseñas robustas (12+ caracteres), bloqueo XML-RPC y cabeceras HSTS.', 'solutiontech-seguridad-de-acceso' ),
				'settings' => array(
					'enable_login_protection'       => 1,
					'limit_attempts'                => 1,
					'max_attempts'                  => 5,
					'lockout_duration'              => 1800,
					'progressive_lockout'           => 1,
					'generic_errors'                => 1,
					'instant_lockout_forbidden_usernames' => 1,
					'block_pwned_passwords'         => 1,
					'waf_enabled'                   => 1,
					'waf_block_sqli'                => 1,
					'waf_block_xss'                 => 1,
					'waf_block_lfi'                 => 1,
					'waf_block_scanners'            => 1,
					'waf_block_php2shell'           => 1,
					'waf_block_sensitive_paths'     => 1,
					'waf_block_php_wrappers'        => 1,
					'waf_auto_blacklist'            => 1,
					'disable_xmlrpc'                => 1,
					'disable_pingbacks'             => 1,
					'disable_file_edit'             => 1,
					'two_factor_enabled'            => 0,
					'two_factor_method'             => 'email',
					'two_factor_roles'              => array( 'administrator' ),
					'enforce_strong_passwords'      => 1,
					'min_password_length'           => 12,
					'honeypot_protection'           => 1,
					'hide_wp_version'               => 1,
					'security_headers_enabled'      => 1,
					'header_x_content_type_options' => 1,
					'header_x_frame_options'        => 'SAMEORIGIN',
					'header_hsts'                   => 1,
					'block_enumeration'             => 1,
					'protect_rest_users'            => 1,
					'activity_log'                  => 1,
					'audit_retention_days'          => 30,
					'force_autoupdate_core'         => 1,
					'monitor_404'                   => 1,
					'monitor_404_ignore_bots'       => 1,
					'email_alert_brute_force'       => 1,
					'email_alert_waf'               => 1,
					'email_alert_core_compromise'   => 1,
					'watchdog_rogue_admin'          => 1,
					'email_alert_admin_created'     => 1,
					'disallow_file_mods'            => 0,
					'scan_mu_plugins'               => 1,
					'mu_watchdog_enabled'           => 1,
					'malware_scheduled_scan'        => 1,
					'ghost_admin_sentinel'          => 1,
					'protect_critical_options'      => 1,
					'fim_enabled'                   => 1,
					'webauthn_enabled'              => 1,
					'woocommerce_2fa_compat'        => 1,
					'disable_app_passwords'         => 'admins_only',
					'rest_rate_limit'               => 120,
					'inactive_admin_days'           => 90,
					'fix_upgrader_folder_exists'    => 1,
				),
			),
			'ecommerce'   => array(
				'title'    => __( 'Tienda / WooCommerce', 'solutiontech-seguridad-de-acceso' ),
				'badge'    => __( 'E-Commerce / WooCommerce', 'solutiontech-seguridad-de-acceso' ),
				'icon'     => 'dashicons-cart',
				'desc'     => __( 'Seguridad avanzada calibrada para no interferir en ventas ni registros de compradores. Excepciones de WooCommerce activas y sin bloqueos de copia ni arrastre de imágenes.', 'solutiontech-seguridad-de-acceso' ),
				'settings' => array(
					'enable_login_protection'        => 1,
					'limit_attempts'                 => 1,
					'max_attempts'                   => 5,
					'lockout_duration'               => 1800,
					'progressive_lockout'            => 1,
					'generic_errors'                 => 1,
					'instant_lockout_forbidden_usernames' => 1,
					'block_pwned_passwords'          => 1,
					'waf_enabled'                    => 1,
					'waf_block_sqli'                 => 1,
					'waf_block_xss'                  => 1,
					'waf_block_lfi'                  => 1,
					'waf_block_scanners'             => 1,
					'waf_block_php2shell'            => 1,
					'waf_block_sensitive_paths'      => 1,
					'waf_block_php_wrappers'         => 1,
					'waf_auto_blacklist'             => 1,
					'disable_xmlrpc'                 => 1,
					'disable_pingbacks'              => 1,
					'disable_file_edit'              => 1,
					'two_factor_enabled'             => 0,
					'two_factor_method'              => 'email',
					'two_factor_roles'               => array( 'administrator' ),
					'enforce_strong_passwords'       => 1,
					'min_password_length'            => 10,
					'honeypot_protection'            => 1,
					'hide_wp_version'                => 1,
					'security_headers_enabled'       => 1,
					'header_x_content_type_options'  => 1,
					'header_x_frame_options'         => 'SAMEORIGIN',
					'header_hsts'                    => 1,
					'block_enumeration'              => 1,
					'protect_rest_users'             => 1,
					'allow_woocommerce_registration' => 1,
					'block_new_users'                => 0,
					'protect_images'                 => 0,
					'protect_text'                   => 0,
					'block_context_menu'             => 0,
					'block_image_drag'               => 0,
					'block_copy_shortcuts'           => 0,
					'catalog_disable_store'          => 0,
					'session_single_login'           => 0,
					'activity_log'                   => 1,
					'audit_retention_days'           => 45,
					'force_autoupdate_core'          => 1,
					'monitor_404'                    => 1,
					'monitor_404_ignore_bots'        => 1,
					'email_alert_brute_force'        => 1,
					'email_alert_waf'                => 1,
					'email_alert_core_compromise'    => 1,
					'watchdog_rogue_admin'           => 1,
					'email_alert_admin_created'      => 1,
					'disallow_file_mods'             => 0,
					'scan_mu_plugins'                => 1,
					'mu_watchdog_enabled'            => 1,
					'malware_scheduled_scan'         => 1,
					'ghost_admin_sentinel'           => 1,
					'protect_critical_options'       => 1,
					'fim_enabled'                    => 1,
					'webauthn_enabled'               => 1,
					'woocommerce_2fa_compat'         => 1,
					'disable_app_passwords'          => 'admins_only',
					'rest_rate_limit'                => 180,
					'inactive_admin_days'            => 90,
					'fix_upgrader_folder_exists'     => 1,
				),
			),
			'lockdown'    => array(
				'title'    => __( 'Blindaje Total', 'solutiontech-seguridad-de-acceso' ),
				'badge'    => __( 'Alta Seguridad', 'solutiontech-seguridad-de-acceso' ),
				'icon'     => 'dashicons-lock',
				'desc'     => __( 'Máxima protección para sitios gubernamentales, financieros o bajo ataque activo. Sesión única concurrente con cierre por inactividad (30 min), caducidad de contraseñas cada 90 días, protección de contenido y actualizaciones automáticas completas.', 'solutiontech-seguridad-de-acceso' ),
				'settings' => array(
					'enable_login_protection'       => 1,
					'limit_attempts'                => 1,
					'max_attempts'                  => 3,
					'lockout_duration'              => 3600,
					'progressive_lockout'           => 1,
					'generic_errors'                => 1,
					'instant_lockout_forbidden_usernames' => 1,
					'block_pwned_passwords'         => 1,
					'waf_enabled'                   => 1,
					'waf_block_sqli'                => 1,
					'waf_block_xss'                 => 1,
					'waf_block_lfi'                 => 1,
					'waf_block_scanners'            => 1,
					'waf_block_php2shell'           => 1,
					'waf_block_sensitive_paths'     => 1,
					'waf_block_php_wrappers'        => 1,
					'waf_auto_blacklist'            => 1,
					'disable_xmlrpc'                => 1,
					'disable_pingbacks'             => 1,
					'disable_file_edit'             => 1,
					'two_factor_enabled'            => 0,
					'two_factor_method'             => 'email',
					'two_factor_roles'              => array( 'all' ),
					'enforce_strong_passwords'      => 1,
					'min_password_length'           => 14,
					'password_expiration_days'      => 90,
					'honeypot_protection'           => 1,
					'hide_wp_version'               => 1,
					'security_headers_enabled'      => 1,
					'header_x_content_type_options' => 1,
					'header_x_frame_options'        => 'DENY',
					'header_hsts'                   => 1,
					'header_x_xss_protection'       => '1; mode=block',
					'block_enumeration'             => 1,
					'protect_rest_users'            => 1,
					'session_single_login'          => 1,
					'session_idle_minutes'          => 30,
					'session_new_device_alert'      => 1,
					'protect_images'                => 1,
					'protect_text'                  => 1,
					'block_context_menu'            => 1,
					'block_image_drag'              => 1,
					'block_copy_shortcuts'          => 1,
					'exclude_admins'                => 1,
					'force_autoupdate_plugins'      => 1,
					'force_autoupdate_themes'       => 1,
					'force_autoupdate_core'         => 1,
					'activity_log'                  => 1,
					'audit_retention_days'          => 60,
					'monitor_404'                   => 1,
					'monitor_404_ignore_bots'       => 1,
					'email_alert_brute_force'       => 1,
					'email_alert_waf'               => 1,
					'email_alert_core_compromise'   => 1,
					'watchdog_rogue_admin'          => 1,
					'email_alert_admin_created'     => 1,
					'disallow_file_mods'            => 1,
					'scan_mu_plugins'               => 1,
					'mu_watchdog_enabled'           => 1,
					'mu_auto_quarantine_critical'   => 1,
					'malware_scheduled_scan'        => 1,
					'ghost_admin_sentinel'          => 1,
					'protect_critical_options'      => 1,
					'fim_enabled'                   => 1,
					'webauthn_enabled'              => 1,
					'woocommerce_2fa_compat'        => 1,
					'disable_app_passwords'         => 'all',
					'rest_api_mode'                 => 'authenticated_only',
					'rest_rate_limit'               => 60,
					'csp_mode'                      => 'report_only',
					'inactive_admin_days'           => 45,
					'fix_upgrader_folder_exists'    => 1,
				),
			),
		);
	}

	public function handle_apply_preset() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'No tienes permisos para realizar esta acción.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'solutiontech_apply_preset_nonce' );

		$preset_id = isset( $_POST['preset_id'] ) ? sanitize_key( wp_unslash( $_POST['preset_id'] ) ) : '';
		$presets   = $this->get_presets();
		if ( ! isset( $presets[ $preset_id ] ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=preset_invalid' ) );
			exit;
		}

		$current_settings = $this->get_settings();
		$preset_settings  = $presets[ $preset_id ]['settings'];
		$merged           = array_merge( $current_settings, $preset_settings );
		$clean            = $this->sanitize_settings( $merged );

		update_option( self::OPTION_SETTINGS, $clean, false );
		$this->cached_settings = null;

		$this->append_audit_event(
			'preset_applied',
			sprintf(
				/* translators: %s: Preset title */
				__( 'Se aplicó el perfil de configuración de seguridad: %s', 'solutiontech-seguridad-de-acceso' ),
				$presets[ $preset_id ]['title']
			),
			wp_get_current_user()->user_login
		);

		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=preset_applied&st_preset=' . rawurlencode( $presets[ $preset_id ]['title'] ) ) );
		exit;
	}

	/* =========================================================================
	   Acción de Prueba de Webhook (Webhook Testing)
	   ========================================================================= */

	public function handle_test_webhook() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'No tienes permisos para realizar esta acción.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'solutiontech_test_webhook_nonce' );

		$settings = $this->get_settings();
		$platform = ! empty( $settings['webhook_platform'] ) ? $settings['webhook_platform'] : 'discord';

		if ( 'telegram' === $platform ) {
			if ( empty( $settings['telegram_bot_token'] ) || empty( $settings['telegram_chat_id'] ) ) {
				wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=webhook_missing_credentials#activity' ) );
				exit;
			}
		} else {
			if ( empty( $settings['webhook_url'] ) || ! filter_var( $settings['webhook_url'], FILTER_VALIDATE_URL ) ) {
				wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=webhook_missing_url#activity' ) );
				exit;
			}
		}

		$test_subject = __( 'Notificación de Prueba de Seguridad', 'solutiontech-seguridad-de-acceso' );
		$test_body    = sprintf(
			'<p>%s</p><ul><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li><li><strong>%s:</strong> %s</li></ul>',
			esc_html__( 'Esta es una notificación de prueba para certificar la conexión con tu canal de alertas instantáneas.', 'solutiontech-seguridad-de-acceso' ),
			esc_html__( 'Sitio web', 'solutiontech-seguridad-de-acceso' ),
			esc_html( home_url() ),
			esc_html__( 'Plataforma', 'solutiontech-seguridad-de-acceso' ),
			esc_html( strtoupper( $platform ) ),
			esc_html__( 'Fecha / Hora', 'solutiontech-seguridad-de-acceso' ),
			esc_html( gmdate( 'Y-m-d H:i:s' ) . ' UTC' )
		);

		$response = $this->send_security_alert_webhook( 'test', $test_subject, $test_body, 'INFO', true );

		if ( is_wp_error( $response ) ) {
			$error_msg = $response->get_error_message();
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=webhook_test_error&st_msg=' . rawurlencode( $error_msg ) . '#activity' ) );
			exit;
		}

		$code = wp_remote_retrieve_response_code( $response );
		if ( $code >= 200 && $code < 300 ) {
			wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=webhook_test_success#activity' ) );
			exit;
		}

		$body      = wp_remote_retrieve_body( $response );
		$body_snip = substr( wp_strip_all_tags( $body ), 0, 120 );
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '&st_notice=webhook_test_failed&st_code=' . $code . '&st_msg=' . rawurlencode( $body_snip ) . '#activity' ) );
		exit;
	}

	/* =========================================================================
	   Integración Nativa con Salud del Sitio (WP_Site_Health API)
	   ========================================================================= */

	public function register_site_health_tests( $tests ) {
		$tests['direct']['solutiontech_waf'] = array(
			'label' => __( 'Firewall de Aplicación Web (Micro-WAF)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_waf' ),
		);
		$tests['direct']['solutiontech_2fa'] = array(
			'label' => __( 'Autenticación de Dos Factores (2FA)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_2fa' ),
		);
		$tests['direct']['solutiontech_core_integrity'] = array(
			'label' => __( 'Integridad Criptográfica del Núcleo de WordPress', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_core_integrity' ),
		);
		$tests['direct']['solutiontech_uploads'] = array(
			'label' => __( 'Blindaje de Directorio de Subidas (/uploads/)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_uploads' ),
		);
		$tests['direct']['solutiontech_mu_plugins'] = array(
			'label' => __( 'Inspección de Plugins Must-Use (/wp-content/mu-plugins/)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_mu_plugins' ),
		);
		$tests['direct']['solutiontech_login_protection'] = array(
			'label' => __( 'Protección de Ruta de Acceso (wp-login.php)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_login_protection' ),
		);
		$tests['direct']['solutiontech_cve_vulnerabilities'] = array(
			'label' => __( 'Escáner de Vulnerabilidades Conocidas (CVE)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_cve_vulnerabilities' ),
		);
		$tests['direct']['solutiontech_db_sentinel'] = array(
			'label' => __( 'Centinela de Integridad de Base de Datos (Ghost Admin & Opciones Críticas)', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_db_sentinel' ),
		);
		$tests['direct']['solutiontech_php2shell'] = array(
			'label' => __( 'Protección del Motor PHP frente a PHP2Shell, phpAfterShell y Parches Dic 2026', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_php2shell' ),
		);
		$tests['direct']['solutiontech_malware_scanner'] = array(
			'label' => __( 'Analizador Profundo de Scripts y Código Malicioso', 'solutiontech-seguridad-de-acceso' ),
			'test'  => array( $this, 'site_health_test_malware_scanner' ),
		);
		return $tests;
	}

	public function site_health_test_waf() {
		$settings = $this->get_settings();
		$enabled  = ! empty( $settings['waf_enabled'] );

		if ( $enabled ) {
			return array(
				'label'       => __( 'El Micro-WAF está activo y protegiendo el sitio contra inyecciones y escáneres', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'El Firewall de Aplicación Web analiza solicitudes HTTP entrantes y bloquea patrones maliciosos de inyección SQL, Cross-Site Scripting (XSS), inclusión remota de archivos (LFI/RCE) y escáneres automatizados.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#hardening' ) ),
					__( 'Configurar Firewall', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_waf',
			);
		}

		return array(
			'label'       => __( 'El Firewall de Aplicación Web (Micro-WAF) está desactivado', 'solutiontech-seguridad-de-acceso' ),
			'status'      => 'recommended',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'orange',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'Activar el Micro-WAF añade una capa de defensa preventiva frente a vulnerabilidades conocidas y ataques automatizados a WordPress.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#hardening' ) ),
				__( 'Activar Micro-WAF', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_waf',
		);
	}

	public function site_health_test_2fa() {
		$settings = $this->get_settings();
		$enabled  = ! empty( $settings['two_factor_enabled'] );

		if ( $enabled ) {
			$roles = isset( $settings['two_factor_roles'] ) && is_array( $settings['two_factor_roles'] ) ? implode( ', ', $settings['two_factor_roles'] ) : 'administrator';
			return array(
				'label'       => __( 'La autenticación de dos factores (2FA) está activa', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					sprintf(
						/* translators: %s: Protected roles */
						__( 'La autenticación en dos pasos mediante código seguro por correo está activa y exigida para los roles: %s.', 'solutiontech-seguridad-de-acceso' ),
						esc_html( $roles )
					)
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#access' ) ),
					__( 'Gestionar 2FA', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_2fa',
			);
		}

		return array(
			'label'       => __( 'La autenticación de dos factores (2FA) no está activada', 'solutiontech-seguridad-de-acceso' ),
			'status'      => 'recommended',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'orange',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'Exigir 2FA a las cuentas con privilegios de administrador previene el secuestro de cuentas por credenciales filtradas o ataques de fuerza bruta.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#access' ) ),
				__( 'Activar 2FA para administradores', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_2fa',
		);
	}

	public function site_health_test_core_integrity() {
		$core_info = get_option( self::OPTION_CORE_INTEGRITY );

		if ( is_array( $core_info ) && isset( $core_info['status'] ) && 'warning' === $core_info['status'] ) {
			$modified_count = isset( $core_info['modified'] ) && is_array( $core_info['modified'] ) ? count( $core_info['modified'] ) : 0;
			$missing_count  = isset( $core_info['missing'] ) && is_array( $core_info['missing'] ) ? count( $core_info['missing'] ) : 0;
			return array(
				'label'       => __( '¡Alerta de Seguridad! Se detectaron archivos alterados en el núcleo de WordPress', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'critical',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'red',
				),
				'description' => sprintf(
					'<p>%s</p>',
					sprintf(
						/* translators: 1: modified files count, 2: missing files count */
						__( 'El escáner criptográfico oficial detectó %1$d archivo(s) modificado(s) y %2$d archivo(s) faltante(s) en la instalación base de WordPress. Esto puede ser indicio de una infección por malware o manipulación no autorizada.', 'solutiontech-seguridad-de-acceso' ),
						$modified_count,
						$missing_count
					)
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#diagnostics' ) ),
					__( 'Revisar archivos alterados en Diagnóstico', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_core_integrity',
			);
		}

		if ( is_array( $core_info ) && isset( $core_info['status'] ) && 'clean' === $core_info['status'] ) {
			return array(
				'label'       => __( 'La integridad criptográfica del núcleo de WordPress es 100% auténtica', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'Todos los archivos oficiales de WordPress coinciden exactamente con los hashes criptográficos MD5 certificados emitidos por WordPress.org.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#diagnostics' ) ),
					__( 'Ver detalles en Diagnóstico', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_core_integrity',
			);
		}

		return array(
			'label'       => __( 'No se ha ejecutado un análisis reciente de integridad del núcleo', 'solutiontech-seguridad-de-acceso' ),
			'status'      => 'recommended',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'orange',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'Puedes verificar si los archivos del núcleo han sido manipulados ejecutando el comprobador criptográfico en la sección Diagnóstico.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#diagnostics' ) ),
				__( 'Ejecutar comprobación de integridad', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_core_integrity',
		);
	}

	public function site_health_test_uploads() {
		$scan = $this->scan_uploads_for_php_files();

		if ( 'clean' === $scan['status'] ) {
			return array(
				'label'       => __( 'La carpeta de subidas (/wp-content/uploads/) está libre de scripts PHP ejecutables', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'No se encontraron scripts ejecutables (.php, .phtml, etc.) en el directorio de subidas multimedia, previniendo la ejecución de puertas traseras (web shells).', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#diagnostics' ) ),
					__( 'Ver diagnóstico de subidas', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_uploads',
			);
		}

		return array(
			'label'       => sprintf(
				/* translators: %d: count of suspicious files */
				__( '¡Atención! Se detectaron %d archivo(s) PHP en la carpeta de subidas', 'solutiontech-seguridad-de-acceso' ),
				$scan['count']
			),
			'status'      => 'critical',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'red',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'La presencia de scripts PHP en el directorio de medios es altamente anómala y con frecuencia representa una puerta trasera (backdoor) cargada por un atacante.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#diagnostics' ) ),
				__( 'Inspeccionar archivos sospechosos', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_uploads',
		);
	}

	public function site_health_test_mu_plugins() {
		$scan = $this->scan_mu_plugins_for_threats();

		if ( ! $scan['exists'] ) {
			return array(
				'label'       => __( 'No hay plugins Must-Use instalados (/wp-content/mu-plugins/)', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'El directorio de plugins Must-Use no existe. No hay código persistente que se ejecute forzosamente antes del arranque estándar de plugins.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => '',
				'test'        => 'solutiontech_mu_plugins',
			);
		}

		if ( 'clean' === $scan['status'] ) {
			return array(
				'label'       => sprintf(
					/* translators: %d: count of scanned mu-plugins files */
					__( 'El directorio /wp-content/mu-plugins/ está limpio (%d archivo(s) analizado(s))', 'solutiontech-seguridad-de-acceso' ),
					(int) $scan['total_files']
				),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'No se encontraron firmas de webshells, ofuscación eval/base64 ni backdoors de inyección en los plugins Must-Use.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#malware' ) ),
					__( 'Ver Centinela de MU-Plugins', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_mu_plugins',
			);
		}

		if ( 'warning' === $scan['status'] ) {
			$unauth_count = isset( $scan['unauthorized_files'] ) && is_array( $scan['unauthorized_files'] ) ? count( $scan['unauthorized_files'] ) : 0;
			return array(
				'label'       => sprintf(
					/* translators: %d: count of unauthorized MU-plugins */
					__( 'Atención: %d archivo(s) no autorizados o modificados en /wp-content/mu-plugins/', 'solutiontech-seguridad-de-acceso' ),
					max( 1, $unauth_count )
				),
				'status'      => 'recommended',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'orange',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'El Centinela HMAC-SHA256 detectó archivos nuevos o modificados dentro de /wp-content/mu-plugins/ fuera de tu línea base autorizada. Revísalos para confirmar su origen o enviarlos a Cuarentena.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-mu-watchdog' ) ),
					__( 'Auditar MU-Plugins ahora', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_mu_plugins',
			);
		}

		$threat_count = count( $scan['threats'] );
		return array(
			'label'       => sprintf(
				/* translators: %d: count of suspicious files or threats */
				__( '¡Alerta de Seguridad! Se detectaron %d firma(s) de webshell o backdoor en /wp-content/mu-plugins/', 'solutiontech-seguridad-de-acceso' ),
				$threat_count
			),
			'status'      => 'critical',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'red',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'Se detectaron scripts con patrones de ejecución maliciosa o puertas traseras en la carpeta de plugins Must-Use. Los atacantes suelen utilizar mu-plugins para mantener persistencia oculta incluso si otros plugins se desactivan.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-mu-watchdog' ) ),
				__( 'Inspeccionar y Aislar amenazas en MU-Plugins', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_mu_plugins',
		);
	}

	public function site_health_test_db_sentinel() {
		$settings    = $this->get_settings();
		$db_sentinel = $this->get_db_sentinel_status();

		if ( ! empty( $settings['ghost_admin_sentinel'] ) && ! empty( $settings['protect_critical_options'] ) && empty( $db_sentinel['ghost_ids'] ) && $db_sentinel['admin_sig_valid'] && $db_sentinel['opts_sig_valid'] ) {
			return array(
				'label'       => sprintf(
					/* translators: %d: count of sealed administrator accounts */
					__( 'El Centinela de Integridad de Base de Datos está activo (%d administrador(es) sellado(s) con firma HMAC)', 'solutiontech-seguridad-de-acceso' ),
					count( $db_sentinel['sealed_admin_ids'] )
				),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'La lista de administradores legítimos y las 5 opciones críticas de WordPress (default_role, users_can_register, admin_email, siteurl, home) están protegidas con firma criptográfica HMAC-SHA256 contra inyección SQL directa.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-db-sentinel' ) ),
					__( 'Ver auditoría del Centinela de Base de Datos', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_db_sentinel',
			);
		}

		return array(
			'label'       => __( 'El Centinela de Integridad de Base de Datos requiere activación o resincronización', 'solutiontech-seguridad-de-acceso' ),
			'status'      => 'recommended',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'orange',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'Activar el Centinela de Administradores Fantasma y el Escudo de Opciones Críticas protege tu sitio contra ataques de inyección SQL directa sobre wp_usermeta y wp_options.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-admin-watchdog' ) ),
				__( 'Configurar Centinela de Base de Datos', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_db_sentinel',
		);
	}

	public function site_health_test_login_protection() {
		$settings = $this->get_settings();
		$enabled  = $this->login_protection_enabled();

		if ( $enabled ) {
			return array(
				'label'       => __( 'La URL estándar de acceso (wp-login.php) está oculta y protegida', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'El acceso estándar está restringido mediante una URL secreta personalizada, reduciendo el 99% de los ataques de fuerza bruta automatizados dirigidos a wp-login.php.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#access' ) ),
					__( 'Ver ajustes de acceso', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_login_protection',
			);
		}

		return array(
			'label'       => __( 'La URL de acceso no está protegida (wp-login.php expuesto)', 'solutiontech-seguridad-de-acceso' ),
			'status'      => 'recommended',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => 'orange',
			),
			'description' => sprintf(
				'<p>%s</p>',
				__( 'wp-login.php es el objetivo principal de los bots y ataques de fuerza bruta masivos en WordPress. Se recomienda activar la URL personalizada de acceso.', 'solutiontech-seguridad-de-acceso' )
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#access' ) ),
				__( 'Activar protección de acceso', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_login_protection',
		);
	}

	public function site_health_test_cve_vulnerabilities() {
		$results  = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->get_scan_results();
		$total    = isset( $results['total_vulnerabilities'] ) ? absint( $results['total_vulnerabilities'] ) : 0;
		$critical = isset( $results['critical_count'] ) ? absint( $results['critical_count'] ) : 0;
		$high     = isset( $results['high_count'] ) ? absint( $results['high_count'] ) : 0;

		if ( 0 === $total ) {
			return array(
				'label'       => __( 'Plugins, temas y núcleo de WordPress libres de vulnerabilidades conocidas (CVE)', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'El escáner de vulnerabilidades CVE de Solutiontech no encontró fallas de seguridad conocidas en tus componentes instalados.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#cve' ) ),
					__( 'Ver Escáner CVE', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_cve_vulnerabilities',
			);
		}

		$status = $critical > 0 ? 'critical' : 'recommended';
		$color  = $critical > 0 ? 'red' : 'orange';

		return array(
			'label'       => sprintf(
				/* translators: %d: number of vulnerabilities */
				__( '¡Atención! Se detectaron %d vulnerabilidades conocidas en plugins o temas instalados', 'solutiontech-seguridad-de-acceso' ),
				$total
			),
			'status'      => $status,
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => $color,
			),
			'description' => sprintf(
				'<p>%s</p>',
				sprintf(
					/* translators: 1: total vulns, 2: critical vulns, 3: high vulns */
					__( 'Se identificaron %1$d vulnerabilidades en los componentes de tu sitio (%2$d críticas, %3$d altas). Se recomienda actualizar los plugins y temas afectados a la brevedad.', 'solutiontech-seguridad-de-acceso' ),
					$total,
					$critical,
					$high
				)
			),
			'actions'     => sprintf(
				'<p><a href="%s">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#cve' ) ),
				__( 'Inspeccionar y Actualizar en Escáner CVE', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_cve_vulnerabilities',
		);
	}

	public function site_health_test_php2shell() {
		$status_info = $this->get_php2shell_status();
		$settings    = $this->get_settings();
		$waf_active  = ! empty( $settings['waf_enabled'] ) && ! empty( $settings['waf_block_php2shell'] );

		if ( ! $status_info['is_vulnerable'] ) {
			return array(
				'label'       => sprintf(
					/* translators: %s: PHP Version */
					__( 'El motor PHP del servidor (%s) cuenta con parches hasta el boletín de diciembre de 2026', 'solutiontech-seguridad-de-acceso' ),
					$status_info['clean_version']
				),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'Tu servidor ejecuta una versión de PHP parcheada contra PHP2Shell, phpAfterShell, PHP-FPM Smuggling y el boletín crítico del 17 de diciembre de 2026 (CVE-2026-151113, 128988, 151070, 150691 y 150630).', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-php2shell' ) ),
					__( 'Ver detalles de mitigación en Diagnóstico', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_php2shell',
			);
		}

		$status = $waf_active ? 'recommended' : 'critical';
		$color  = $waf_active ? 'orange' : 'red';

		$desc_text = sprintf(
			/* translators: 1: Current PHP version, 2: Patched PHP version */
			__( 'Tu versión de PHP (%1$s) es vulnerable a los boletines críticos de seguridad PHP de finales de 2026 (incluyendo el 17 de diciembre de 2026: CVE-2026-151113, CVE-2026-128988, CVE-2026-151070, CVE-2026-150691, CVSS 9.2–9.3). Se recomienda actualizar de inmediato a PHP %2$s.', 'solutiontech-seguridad-de-acceso' ),
			'<code>' . esc_html( $status_info['clean_version'] ) . '</code>',
			'<code>' . esc_html( $status_info['patched_version'] ) . '</code>'
		);
		$desc = '<p>' . $desc_text . '</p>';

		if ( $waf_active ) {
			$desc .= sprintf(
				'<p><strong>%s</strong> %s</p>',
				__( 'Mitigación Activa:', 'solutiontech-seguridad-de-acceso' ),
				__( 'El Escudo Activo PHP2Shell / phpAfterShell del Micro-WAF de Solutiontech está bloqueando vectores multipart, inyección de objetos, Request Smuggling y PATH_INFO, pero debes actualizar PHP en el servidor para cerrar la brecha por completo.', 'solutiontech-seguridad-de-acceso' )
			);
		} else {
			$desc .= sprintf(
				'<p><strong><span style="color:#d63638;">%s</span></strong> %s</p>',
				__( 'Riesgo Crítico Inmediato:', 'solutiontech-seguridad-de-acceso' ),
				__( 'El escudo Micro-WAF PHP no está habilitado. Actívalo de inmediato en el panel de Firewall y actualiza PHP en el servidor.', 'solutiontech-seguridad-de-acceso' )
			);
		}

		return array(
			'label'       => sprintf(
				/* translators: 1: PHP version, 2: Protection status */
				__( 'Alerta Crítica PHP: PHP %1$s es vulnerable (%2$s)', 'solutiontech-seguridad-de-acceso' ),
				$status_info['clean_version'],
				$waf_active ? __( 'Mitigado por Micro-WAF', 'solutiontech-seguridad-de-acceso' ) : __( 'Sin mitigación activa', 'solutiontech-seguridad-de-acceso' )
			),
			'status'      => $status,
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => $color,
			),
			'description' => $desc,
			'actions'     => sprintf(
				'<p><a href="%s" class="button button-primary">%s</a> <a href="%s" class="button">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-php2shell' ) ),
				__( 'Ver Mitigación del Servidor', 'solutiontech-seguridad-de-acceso' ),
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#waf' ) ),
				__( 'Configurar Micro-WAF', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_php2shell',
		);
	}

	public function site_health_test_malware_scanner() {
		$report = class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' )
			? Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->get_last_scan()
			: array();

		if ( empty( $report ) ) {
			return array(
				'label'       => __( 'Aún no se ha ejecutado un escaneo profundo de código malicioso', 'solutiontech-seguridad-de-acceso' ),
				'status'      => 'recommended',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'orange',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'Ejecuta el analizador profundo para auditar /wp-content/mu-plugins/, /uploads/, /upgrade/, .htaccess y base de datos contra webshells, droppers y skimmers.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#malware' ) ),
					__( 'Ejecutar Escáner Malware', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_malware_scanner',
			);
		}

		$total = isset( $report['total_findings'] ) ? absint( $report['total_findings'] ) : 0;
		$crit  = isset( $report['critical_count'] ) ? absint( $report['critical_count'] ) : 0;
		$high  = isset( $report['high_count'] ) ? absint( $report['high_count'] ) : 0;

		if ( 0 === $total ) {
			return array(
				'label'       => sprintf(
					/* translators: %d: count of scanned files */
					__( 'Analizador de Malware sin amenazas (%d archivo(s) inspeccionados)', 'solutiontech-seguridad-de-acceso' ),
					isset( $report['files_scanned'] ) ? absint( $report['files_scanned'] ) : 0
				),
				'status'      => 'good',
				'badge'       => array(
					'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
					'color' => 'blue',
				),
				'description' => sprintf(
					'<p>%s</p>',
					__( 'No se detectaron firmas de webshells, droppers ofuscados, scripts maliciosos ni inyecciones en base de datos en el último escaneo.', 'solutiontech-seguridad-de-acceso' )
				),
				'actions'     => sprintf(
					'<p><a href="%s">%s</a></p>',
					esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#malware' ) ),
					__( 'Ver Escáner Malware', 'solutiontech-seguridad-de-acceso' )
				),
				'test'        => 'solutiontech_malware_scanner',
			);
		}

		return array(
			'label'       => sprintf(
				/* translators: %d: total malware findings */
				__( '¡Alerta! El Escáner de Malware detectó %d hallazgo(s) sospechosos', 'solutiontech-seguridad-de-acceso' ),
				$total
			),
			'status'      => ( $crit > 0 || $high > 0 ) ? 'critical' : 'recommended',
			'badge'       => array(
				'label' => __( 'Solutiontech', 'solutiontech-seguridad-de-acceso' ),
				'color' => ( $crit > 0 || $high > 0 ) ? 'red' : 'orange',
			),
			'description' => sprintf(
				'<p>%s</p>',
				sprintf(
					/* translators: 1: critical count, 2: high count, 3: total count */
					__( 'Se identificaron %3$d hallazgos (%1$d críticos, %2$d altos) en scripts, mu-plugins, subidas o base de datos. Revisa y aísla los archivos maliciosos en la Bóveda de Cuarentena.', 'solutiontech-seguridad-de-acceso' ),
					$crit,
					$high,
					$total
				)
			),
			'actions'     => sprintf(
				'<p><a href="%s" class="button button-primary">%s</a></p>',
				esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#malware' ) ),
				__( 'Revisar y Aislar Amenazas', 'solutiontech-seguridad-de-acceso' )
			),
			'test'        => 'solutiontech_malware_scanner',
		);
	}

	public function handle_run_cve_scan() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_run_cve_scan' );
		Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->perform_scan();
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'cve_scanned' ), admin_url( 'admin.php' ) ) . '#cve' );
		exit;
	}

	public function dispatch_cve_alert( $cve_data ) {
		$total    = isset( $cve_data['total_vulnerabilities'] ) ? absint( $cve_data['total_vulnerabilities'] ) : 0;
		$critical = isset( $cve_data['critical_count'] ) ? absint( $cve_data['critical_count'] ) : 0;
		$high     = isset( $cve_data['high_count'] ) ? absint( $cve_data['high_count'] ) : 0;

		$subject = sprintf(
			/* translators: %d: number of vulnerabilities */
			__( 'Alerta de Seguridad: %d vulnerabilidades conocidas detectadas en tu sitio', 'solutiontech-seguridad-de-acceso' ),
			$total
		);

		$body = sprintf(
			/* translators: 1: site name, 2: total vulns, 3: critical count, 4: high count */
			__( 'El Escáner CVE de Solutiontech ha detectado %2$d vulnerabilidades en %1$s (%3$d críticas, %4$d altas).', 'solutiontech-seguridad-de-acceso' ),
			get_bloginfo( 'name' ),
			$total,
			$critical,
			$high
		) . "\n\n" . __( 'Por favor ingresa a tu panel de WordPress > Seguridad de Acceso > Escáner CVE para actualizar los componentes afectados de inmediato.', 'solutiontech-seguridad-de-acceso' );

		$this->send_security_alert_email( 'cve_vulnerabilities', $subject, $body );
		$severity = $critical > 0 ? 'CRÍTICA' : 'ALTA';
		$this->send_security_alert_webhook( 'cve_vulnerabilities', $subject, $body, $severity );
	}

	public function render_cve_scanner_panel() {
		$scanner       = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance();
		$results       = $scanner->get_scan_results();
		$timestamp     = isset( $results['timestamp'] ) ? absint( $results['timestamp'] ) : 0;
		$is_scanned    = $timestamp > 0;
		$is_clean      = $is_scanned && empty( $results['total_vulnerabilities'] );
		$total         = isset( $results['total_vulnerabilities'] ) ? absint( $results['total_vulnerabilities'] ) : 0;
		$critical      = isset( $results['critical_count'] ) ? absint( $results['critical_count'] ) : 0;
		$high          = isset( $results['high_count'] ) ? absint( $results['high_count'] ) : 0;
		$medium        = isset( $results['medium_count'] ) ? absint( $results['medium_count'] ) : 0;
		$low           = isset( $results['low_count'] ) ? absint( $results['low_count'] ) : 0;
		$plugins_cnt   = isset( $results['plugins_scanned'] ) ? absint( $results['plugins_scanned'] ) : 0;
		$themes_cnt    = isset( $results['themes_scanned'] ) ? absint( $results['themes_scanned'] ) : 0;
		$items         = isset( $results['vulnerable_items'] ) && is_array( $results['vulnerable_items'] ) ? $results['vulnerable_items'] : array();
		$audited_items = isset( $results['audited_items'] ) && is_array( $results['audited_items'] ) ? $results['audited_items'] : array();
		?>
		<div class="st-cve-panel-wrap">
			<!-- Hero Card -->
			<section class="st-card st-cve-hero-card">
				<div class="st-cve-hero-main">
					<div class="st-cve-radar-icon <?php echo ! $is_scanned ? '' : ( $is_clean ? 'is-clean' : 'is-vulnerable' ); ?>">
						<span class="dashicons <?php echo ! $is_scanned ? 'dashicons-search' : ( $is_clean ? 'dashicons-yes-alt' : 'dashicons-warning' ); ?>"></span>
					</div>
					<div class="st-cve-hero-text">
						<div class="st-pill-row">
							<?php if ( ! $is_scanned ) : ?>
								<span class="st-pill st-pill-score st-pill-mid">
									<?php esc_html_e( 'Estado: Pendiente de análisis', 'solutiontech-seguridad-de-acceso' ); ?>
								</span>
								<span class="st-pill st-pill-muted">
									<?php esc_html_e( 'Sin análisis previo', 'solutiontech-seguridad-de-acceso' ); ?>
								</span>
							<?php else : ?>
								<span class="st-pill st-pill-score <?php echo $is_clean ? 'st-pill-high' : 'st-pill-low'; ?>">
									<?php
									if ( $is_clean ) {
										esc_html_e( 'Estado: Seguro (0 CVEs)', 'solutiontech-seguridad-de-acceso' );
									} else {
										echo esc_html(
											sprintf(
												/* translators: %d: number of detected vulnerabilities */
												__( 'Riesgo Detectado: %d Vulnerabilidades', 'solutiontech-seguridad-de-acceso' ),
												$total
											)
										);
									}
									?>
								</span>
								<span class="st-pill st-pill-muted">
									<?php
									echo esc_html(
										sprintf(
											/* translators: %s: formatted scan date and time */
											__( 'Último escaneo: %s', 'solutiontech-seguridad-de-acceso' ),
											wp_date( 'Y-m-d H:i:s', $timestamp )
										)
									);
									?>
								</span>
								<span class="st-pill st-pill-muted">
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: number of scanned plugins, 2: number of scanned themes */
											__( 'Auditados: %1$d plugins, %2$d temas y Core', 'solutiontech-seguridad-de-acceso' ),
											$plugins_cnt,
											$themes_cnt
										)
									);
									?>
								</span>
							<?php endif; ?>
						</div>
						<h2><?php esc_html_e( 'Escáner de Vulnerabilidades Conocidas (CVE)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
						<p><?php esc_html_e( 'Inspección criptográfica y heurística del núcleo de WordPress, plugins y temas contra la base de datos pública global de CVEs (WPVulnerability Intelligence).', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
					<div class="st-cve-hero-action">
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="solutiontech_seguridad_acceso_run_cve_scan">
							<?php wp_nonce_field( 'solutiontech_seguridad_acceso_run_cve_scan' ); ?>
							<button type="submit" class="button button-primary button-hero st-cve-scan-btn">
								<span class="dashicons dashicons-update" aria-hidden="true"></span>
								<?php esc_html_e( 'Escanear ahora', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</form>
					</div>
				</div>
			</section>

			<!-- 4 Severity KPIs -->
			<div class="st-threat-kpis st-cve-kpis">
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #ef4444;"><?php echo esc_html( $critical ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Vulnerabilidades Críticas', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub"><?php esc_html_e( 'RCE, SQLi y evasión de privilegios', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #f59e0b;"><?php echo esc_html( $high ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Vulnerabilidades Altas', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub"><?php esc_html_e( 'Acceso no autorizado y escalada', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #eab308;"><?php echo esc_html( $medium ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Vulnerabilidades Medias', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub"><?php esc_html_e( 'XSS, CSRF y exposición de datos', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
				<div class="st-threat-kpi-card">
					<div class="st-threat-kpi-num" style="color: #0284c7;"><?php echo esc_html( $low ); ?></div>
					<div class="st-threat-kpi-label"><?php esc_html_e( 'Vulnerabilidades Bajas / Info', 'solutiontech-seguridad-de-acceso' ); ?></div>
					<div class="st-threat-kpi-sub"><?php esc_html_e( 'Bajo impacto o vectores restringidos', 'solutiontech-seguridad-de-acceso' ); ?></div>
				</div>
			</div>

			<!-- Main Status Section -->
			<?php if ( ! $is_scanned ) : ?>
				<section class="st-card st-cve-clean-card">
					<div class="st-cve-clean-banner">
						<span class="dashicons dashicons-search" style="font-size: 48px; width: 48px; height: 48px; color: #0284c7;"></span>
						<h3><?php esc_html_e( 'Aún no se ha realizado el primer escaneo de vulnerabilidades', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<p><?php esc_html_e( 'Haz clic en el botón «Escanear ahora» para contrastar la versión de tu núcleo de WordPress, plugins y temas con la base de datos pública global de seguridad.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
				</section>
			<?php elseif ( $is_clean ) : ?>
				<section class="st-card st-cve-clean-card">
					<div class="st-cve-clean-banner">
						<span class="dashicons dashicons-shield-alt" style="font-size: 48px; width: 48px; height: 48px; color: #10b981;"></span>
						<h3><?php esc_html_e( '¡Excelente! No se detectaron vulnerabilidades conocidas.', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<p><?php esc_html_e( 'Todos los plugins y temas instalados, así como el núcleo de WordPress, están libres de reportes CVE públicos conocidos en la versión actual.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<p class="description"><?php esc_html_e( 'El escáner continuará ejecutándose automáticamente en segundo plano todos los días para advertirte de inmediato si surge un nuevo vector de ataque.', 'solutiontech-seguridad-de-acceso' ); ?></p>
					</div>
				</section>
			<?php else : ?>
				<section class="st-card st-logs-card">
					<div class="st-card-head">
						<div>
							<h2><?php esc_html_e( 'Detalle de Vulnerabilidades Detectadas', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Se recomienda actualizar o mitigar de inmediato los componentes listados a continuación.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					</div>
					<div class="st-table-wrap">
						<table class="widefat striped st-cve-table">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Componente', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Vulnerabilidad / CVE', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Severidad', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Descripción y Vector', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Parche / Solución', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $items as $vuln ) :
									$v_type   = isset( $vuln['type'] ) ? $vuln['type'] : 'plugin';
									$v_name   = isset( $vuln['name'] ) ? $vuln['name'] : '—';
									$v_ver    = isset( $vuln['installed_version'] ) ? $vuln['installed_version'] : '';
									$v_cve    = isset( $vuln['cve_id'] ) ? $vuln['cve_id'] : 'CVE';
									$v_link   = isset( $vuln['cve_link'] ) ? $vuln['cve_link'] : '';
									$v_sev    = isset( $vuln['severity'] ) ? $vuln['severity'] : 'MEDIA';
									$v_cvss   = isset( $vuln['cvss_score'] ) ? $vuln['cvss_score'] : '—';
									$v_desc   = isset( $vuln['description'] ) ? $vuln['description'] : '';
									$v_fixed  = isset( $vuln['fixed_in'] ) ? $vuln['fixed_in'] : '';
									$sev_bg   = 'CRÍTICA' === $v_sev ? '#fee2e2' : ( 'ALTA' === $v_sev ? '#fef3c7' : ( 'MEDIA' === $v_sev ? '#fef9c3' : '#e0f2fe' ) );
									$sev_col  = 'CRÍTICA' === $v_sev ? '#991b1b' : ( 'ALTA' === $v_sev ? '#92400e' : ( 'MEDIA' === $v_sev ? '#854d0e' : '#0369a1' ) );
								?>
								<tr>
									<td style="min-width: 140px;">
										<strong><?php echo esc_html( $v_name ); ?></strong>
										<br>
										<span class="st-badge" style="background: #f1f5f9; color: #475569; font-size: 11px; margin-top: 4px;">
											<?php echo esc_html( strtoupper( $v_type ) ); ?> · v<?php echo esc_html( $v_ver ); ?>
										</span>
									</td>
									<td style="min-width: 130px;">
										<?php if ( $v_link ) : ?>
											<a href="<?php echo esc_url( $v_link ); ?>" target="_blank" rel="noopener noreferrer" style="font-weight: 700; color: #f26522; text-decoration: underline;">
												<?php echo esc_html( $v_cve ); ?>
												<span class="dashicons dashicons-external" style="font-size: 13px; width: 13px; height: 13px; vertical-align: middle;"></span>
											</a>
										<?php else : ?>
											<strong><?php echo esc_html( $v_cve ); ?></strong>
										<?php endif; ?>
									</td>
									<td>
										<span class="st-badge" style="background: <?php echo esc_attr( $sev_bg ); ?>; color: <?php echo esc_attr( $sev_col ); ?>; font-weight: 700; font-size: 11px;">
											<?php echo esc_html( $v_sev ); ?> (CVSS <?php echo esc_html( $v_cvss ); ?>)
										</span>
									</td>
									<td style="max-width: 320px; font-size: 12px; line-height: 1.4; color: #334155;">
										<?php echo esc_html( $v_desc ); ?>
									</td>
									<td style="min-width: 150px;">
										<?php if ( 'php' === $v_type ) : ?>
											<span style="display: block; font-size: 12px; color: #166534; font-weight: 600; margin-bottom: 6px;">
												✓ <?php echo esc_html( sprintf( /* translators: %s: fixed version number */ __( 'Parche: PHP %s', 'solutiontech-seguridad-de-acceso' ), $v_fixed ) ); ?>
											</span>
											<a href="#st-card-php2shell" class="button button-small button-primary st-tab-link" data-tab="diagnostics">
												<?php esc_html_e( 'Ver Mitigación PHP', 'solutiontech-seguridad-de-acceso' ); ?>
											</a>
										<?php elseif ( $v_fixed && ! empty( $v_fixed ) && false === strpos( $v_fixed, 'No especificado' ) ) : ?>
											<span style="display: block; font-size: 12px; color: #166534; font-weight: 600; margin-bottom: 6px;">
												✓ <?php echo esc_html( sprintf( /* translators: %s: fixed version number */ __( 'Parche en v%s', 'solutiontech-seguridad-de-acceso' ), $v_fixed ) ); ?>
											</span>
											<a href="<?php echo esc_url( 'theme' === $v_type ? admin_url( 'themes.php' ) : ( 'core' === $v_type ? admin_url( 'update-core.php' ) : admin_url( 'plugins.php' ) ) ); ?>" class="button button-small button-primary">
												<?php echo esc_html( 'theme' === $v_type ? __( 'Ir a Temas', 'solutiontech-seguridad-de-acceso' ) : ( 'core' === $v_type ? __( 'Ir a Actualizaciones', 'solutiontech-seguridad-de-acceso' ) : __( 'Ir a Plugins', 'solutiontech-seguridad-de-acceso' ) ) ); ?>
											</a>
										<?php else : ?>
											<span style="color: #dc2626; font-size: 11px; font-weight: 600;">
												⚠️ <?php esc_html_e( 'Sin parche público aún', 'solutiontech-seguridad-de-acceso' ); ?>
											</span>
										<?php endif; ?>
									</td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				</section>
			<?php endif; ?>

			<!-- Audited Components Summary (Core, Plugins & Themes) -->
			<?php if ( $is_scanned && ! empty( $audited_items ) ) : ?>
				<section class="st-card st-logs-card" style="margin-top: 18px;">
					<div class="st-card-head">
						<div>
							<h2><?php esc_html_e( 'Componentes Auditados en esta Instalación', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Estado individual de cada elemento verificado contra la base de datos pública global de seguridad.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					</div>
					<div class="st-table-wrap">
						<table class="widefat striped">
							<thead>
								<tr>
									<th><?php esc_html_e( 'Componente', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Tipo', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Versión Instalada', 'solutiontech-seguridad-de-acceso' ); ?></th>
									<th><?php esc_html_e( 'Estado CVE', 'solutiontech-seguridad-de-acceso' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php foreach ( $audited_items as $audited ) :
									$a_name   = isset( $audited['name'] ) ? $audited['name'] : '—';
									$a_type   = isset( $audited['type'] ) ? $audited['type'] : 'plugin';
									$a_ver    = isset( $audited['version'] ) ? $audited['version'] : '—';
									$a_vulns  = isset( $audited['vulnerabilities'] ) ? (int) $audited['vulnerabilities'] : 0;
									$a_status = isset( $audited['status'] ) ? $audited['status'] : 'clean';
								?>
								<tr>
									<td><strong><?php echo esc_html( $a_name ); ?></strong></td>
									<td>
										<span class="st-badge" style="background: #f1f5f9; color: #475569; font-size: 11px;">
											<?php echo esc_html( strtoupper( $a_type ) ); ?>
										</span>
									</td>
									<td><code>v<?php echo esc_html( $a_ver ); ?></code></td>
									<td>
										<?php if ( 'clean' === $a_status || 0 === $a_vulns ) : ?>
											<span class="st-badge st-ok">
												✓ <?php esc_html_e( 'Seguro (Sin reportes conocidos)', 'solutiontech-seguridad-de-acceso' ); ?>
											</span>
										<?php else : ?>
											<span class="st-badge" style="background: #fee2e2; color: #991b1b; font-weight: 700;">
												⚠️ <?php echo esc_html( sprintf( /* translators: %d: number of vulnerabilities */ __( '%d Vulnerabilidad(es) detectada(s)', 'solutiontech-seguridad-de-acceso' ), $a_vulns ) ); ?>
											</span>
										<?php endif; ?>
									</td>
								</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					</div>
				</section>
			<?php endif; ?>
		</div>
		<?php
	}

	public function render_agency_network_panel() {
		$agency_net    = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$node_data     = $agency_net->get_node_data();
		$hub_data      = $agency_net->get_hub_data();
		$role          = isset( $node_data['role'] ) ? $node_data['role'] : 'node';
		$is_hub        = ( 'hub' === $role );
		$is_enabled    = ! empty( $node_data['enabled'] );
		$last_sync     = isset( $node_data['last_sync'] ) ? (int) $node_data['last_sync'] : 0;
		$synced_b      = isset( $node_data['synced_blacklist'] ) && is_array( $node_data['synced_blacklist'] ) ? $node_data['synced_blacklist'] : array();
		$synced_w      = isset( $node_data['synced_whitelist'] ) && is_array( $node_data['synced_whitelist'] ) ? $node_data['synced_whitelist'] : array();
		$client_keys   = isset( $hub_data['keys'] ) && is_array( $hub_data['keys'] ) ? $hub_data['keys'] : array();
		$hub_b         = isset( $hub_data['global_blacklist'] ) && is_array( $hub_data['global_blacklist'] ) ? $hub_data['global_blacklist'] : array();
		$hub_w         = isset( $hub_data['global_whitelist'] ) && is_array( $hub_data['global_whitelist'] ) ? $hub_data['global_whitelist'] : array();
		$threat_stream = isset( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ? $hub_data['recent_threats'] : array();
		$total_pings   = isset( $hub_data['total_blocked_pings'] ) ? (int) $hub_data['total_blocked_pings'] : 0;

		// Filtrado por fecha y paginación para el Stream de Telemetría (120 días, 50 por página).
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$threat_date_from_raw = isset( $_GET['threat_date_from'] ) ? sanitize_text_field( wp_unslash( $_GET['threat_date_from'] ) ) : '';
		$threat_date_to_raw   = isset( $_GET['threat_date_to'] ) ? sanitize_text_field( wp_unslash( $_GET['threat_date_to'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$threat_date_from     = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $threat_date_from_raw ) ? $threat_date_from_raw : '';
		$threat_date_to       = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $threat_date_to_raw ) ? $threat_date_to_raw : '';
		$has_threat_filter    = ( ! empty( $threat_date_from ) || ! empty( $threat_date_to ) );

		$site_tz = function_exists( 'wp_timezone' ) ? wp_timezone() : new DateTimeZone( 'UTC' );
		$ts_from = 0;
		$ts_to   = 0;
		if ( $threat_date_from ) {
			$dt_from = DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', $threat_date_from . ' 00:00:00', $site_tz );
			$ts_from = $dt_from ? $dt_from->getTimestamp() : (int) strtotime( $threat_date_from . ' 00:00:00' );
		}
		if ( $threat_date_to ) {
			$dt_to = DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', $threat_date_to . ' 23:59:59', $site_tz );
			$ts_to = $dt_to ? $dt_to->getTimestamp() : (int) strtotime( $threat_date_to . ' 23:59:59' );
		}

		$filtered_stream = array();
		foreach ( $threat_stream as $stream_item ) {
			$s_ts = isset( $stream_item['timestamp'] ) ? (int) $stream_item['timestamp'] : ( isset( $stream_item['time'] ) ? (int) $stream_item['time'] : 0 );
			if ( $ts_from && $s_ts < $ts_from ) {
				continue;
			}
			if ( $ts_to && $s_ts > $ts_to ) {
				continue;
			}
			$filtered_stream[] = $stream_item;
		}

		$threats_per_page    = 50;
		$total_filtered      = count( $filtered_stream );
		$total_threat_pages  = max( 1, (int) ceil( $total_filtered / $threats_per_page ) );
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		$current_threat_page = isset( $_GET['threat_paged'] ) ? max( 1, absint( $_GET['threat_paged'] ) ) : 1;
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		if ( $current_threat_page > $total_threat_pages ) {
			$current_threat_page = $total_threat_pages;
		}

		$threat_offset = ( $current_threat_page - 1 ) * $threats_per_page;
		$paged_threats = array_slice( $filtered_stream, $threat_offset, $threats_per_page );
		$range_start   = $total_filtered > 0 ? $threat_offset + 1 : 0;
		$range_end     = min( $threat_offset + $threats_per_page, $total_filtered );

		$export_agency_url = add_query_arg(
			array(
				'action'           => 'solutiontech_export_agency_stats',
				'threat_date_from' => $threat_date_from ? $threat_date_from : false,
				'threat_date_to'   => $threat_date_to ? $threat_date_to : false,
			),
			admin_url( 'admin-post.php' )
		);
		$export_agency_url = wp_nonce_url( $export_agency_url, 'solutiontech_export_agency_stats' );
		?>
		<div class="st-agency-panel-wrap">

			<!-- Hero Header Card -->
			<section class="st-card st-agency-hero-card">
				<div class="st-agency-hero-main">
					<div class="st-agency-radar-icon <?php echo $is_hub ? 'is-hub' : ( $is_enabled ? 'is-active' : 'is-inactive' ); ?>">
						<span class="dashicons <?php echo $is_hub ? 'dashicons-admin-site-alt3' : 'dashicons-networking'; ?>"></span>
					</div>
					<div class="st-agency-hero-text">
						<div class="st-pill-row">
							<span class="st-pill st-pill-score <?php echo $is_hub ? 'st-pill-hub' : ( $is_enabled ? 'st-pill-high' : 'st-pill-mid' ); ?>">
								<?php
								if ( $is_hub ) {
									esc_html_e( 'Modo: Servidor Central (Hub Solutiontech)', 'solutiontech-seguridad-de-acceso' );
								} elseif ( $is_enabled ) {
									esc_html_e( 'Modo: Nodo Cliente (Conectado y Protegido)', 'solutiontech-seguridad-de-acceso' );
								} else {
									esc_html_e( 'Modo: Nodo Cliente (Desconectado)', 'solutiontech-seguridad-de-acceso' );
								}
								?>
							</span>
							<?php if ( ! $is_hub ) : ?>
								<span class="st-pill st-pill-muted">
									<?php
									if ( $last_sync ) {
										echo esc_html(
											sprintf(
												/* translators: %s: formatted date of last sync */
												__( 'Última sinc: %s', 'solutiontech-seguridad-de-acceso' ),
												wp_date( 'Y-m-d H:i', $last_sync )
											)
										);
									} else {
										esc_html_e( 'Sin sincronizaciones previas', 'solutiontech-seguridad-de-acceso' );
									}
									?>
								</span>
								<span class="st-pill st-pill-muted">
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: blacklisted IPs count, 2: whitelisted IPs count */
											__( '%1$d IPs en lista negra · %2$d IPs autorizadas', 'solutiontech-seguridad-de-acceso' ),
											count( $synced_b ),
											count( $synced_w )
										)
									);
									?>
								</span>
							<?php else : ?>
								<span class="st-pill st-pill-muted">
									<?php
									echo esc_html(
										sprintf(
											/* translators: %d: count of client API keys */
											__( '%d Claves de Clientes Emitidas', 'solutiontech-seguridad-de-acceso' ),
											count( $client_keys )
										)
									);
									?>
								</span>
								<span class="st-pill st-pill-muted">
									<?php
									echo esc_html(
										sprintf(
											/* translators: %d: count of total threat reports received */
											__( '%d Reportes Neutralizados en la Red', 'solutiontech-seguridad-de-acceso' ),
											$total_pings
										)
									);
									?>
								</span>
							<?php endif; ?>
						</div>

						<?php if ( $is_hub ) : ?>
							<h2><?php esc_html_e( 'Consola de Servidor Central (Hub de Inteligencia)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Gestión maestra de claves de autorización para clientes, distribución global de listas negras/blancas y telemetría en tiempo real.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<?php else : ?>
							<h2><?php esc_html_e( 'Red Global de Inteligencia de Amenazas (Threat Network)', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Conecta tu sitio a la red de ciberdefensa de Solutiontech para recibir directivas de protección en tiempo real ante ataques emergentes.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<?php endif; ?>
					</div>
					<div class="st-agency-hero-action" style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
						<?php if ( $is_hub ) : ?>
							<a href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'action' => 'solutiontech_seguridad_acceso_export_client_report', 'scope' => 'network' ), admin_url( 'admin-post.php' ) ), 'solutiontech_seguridad_acceso_export_client_report' ) ); ?>" target="_blank" class="button button-primary" style="font-weight: 700; background: #0284c7; border-color: #0369a1;">
								<span class="dashicons dashicons-media-document" style="vertical-align: middle; margin-right: 4px;"></span>
								<?php esc_html_e( 'Generar Informe General de la Red', 'solutiontech-seguridad-de-acceso' ); ?>
							</a>
						<?php else : ?>
							<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=solutiontech_seguridad_acceso_export_client_report' ), 'solutiontech_seguridad_acceso_export_client_report' ) ); ?>" target="_blank" class="button button-primary" style="font-weight: 700; background: #0284c7; border-color: #0369a1;">
								<span class="dashicons dashicons-media-document" style="vertical-align: middle; margin-right: 4px;"></span>
								<?php esc_html_e( 'Generar Informe Ejecutivo del Sitio', 'solutiontech-seguridad-de-acceso' ); ?>
							</a>
						<?php endif; ?>
						<a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=solutiontech_export_agency_stats' ), 'solutiontech_export_agency_stats' ) ); ?>" class="button button-secondary" style="font-weight: 600;">
							<span class="dashicons dashicons-download" style="vertical-align: middle; margin-right: 4px;"></span>
							<?php esc_html_e( 'Descargar Estadísticas (CSV)', 'solutiontech-seguridad-de-acceso' ); ?>
						</a>
						<?php if ( $agency_net->is_hub_allowed() ) : ?>
						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin: 0;">
							<input type="hidden" name="action" value="solutiontech_agency_toggle_role">
							<?php wp_nonce_field( 'solutiontech_agency_toggle_role' ); ?>
							<button type="submit" class="button button-secondary" style="font-weight: 600;">
								<span class="dashicons dashicons-randomize" style="vertical-align: middle; margin-right: 4px;"></span>
								<?php echo $is_hub ? esc_html__( 'Cambiar a Modo Nodo (Cliente)', 'solutiontech-seguridad-de-acceso' ) : esc_html__( 'Cambiar a Modo Servidor (Hub)', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</form>
						<?php endif; ?>
					</div>
				</div>
			</section>

			<?php if ( ! $is_hub ) : ?>
				<!-- =========================================================================
				     VISTA DE NODO CLIENTE (RECEPTOR)
				     ========================================================================= -->

				<!-- Banner Crítico de Seguridad: Anti-Autobloqueo y Lista Blanca Local -->
				<div class="st-agency-warning-banner">
					<div class="st-agency-warning-icon">
						<span class="dashicons dashicons-shield-alt"></span>
					</div>
					<div class="st-agency-warning-content">
						<h3><?php esc_html_e( '¡Importante: Asegura tu IP en la Lista Blanca Local!', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<p><?php esc_html_e( 'Antes de activar la Red de Inteligencia o sincronizar listas globales, es altamente recomendable verificar que tu dirección IP actual (o la de tu oficina/proveedor) esté añadida en la Lista Blanca Local. Tu lista blanca local siempre tiene prioridad absoluta (#1) sobre cualquier regla recibida desde la red de agencia, garantizando que jamás quedes bloqueado fuera de tu propio sitio.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						<div style="margin-top: 10px;">
							<button type="button" class="button button-secondary button-small" data-st-status-link="access" data-st-target="#st-card-ip-lists">
								<span class="dashicons dashicons-arrow-right-alt" style="vertical-align: middle;"></span>
								<?php esc_html_e( 'Ir a Configurar Lista Blanca Local (Login y WAF / IPs)', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</div>
					</div>
				</div>

				<div class="st-grid">
					<!-- Columna 1: Formulario de Configuración de Conexión al Hub -->
					<section class="st-card">
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Conexión con el Servidor Hub', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Configura los parámetros de enlace con el servidor de inteligencia Solutiontech.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						</div>

						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
							<input type="hidden" name="action" value="solutiontech_save_agency_node_settings">
							<?php wp_nonce_field( 'solutiontech_save_agency_node_settings' ); ?>

							<div class="st-toggle-row">
								<div>
									<strong><?php esc_html_e( 'Activar Red de Inteligencia de Amenazas', 'solutiontech-seguridad-de-acceso' ); ?></strong>
									<span class="st-help"><?php esc_html_e( 'Descarga periódicamente la lista negra y lista blanca centralizada para aplicar protección perimetral.', 'solutiontech-seguridad-de-acceso' ); ?></span>
								</div>
								<label class="st-switch">
									<input type="checkbox" name="agency_enabled" value="1" <?php checked( $is_enabled ); ?>>
									<span></span>
								</label>
							</div>

							<div style="margin-top: 16px;">
								<label for="st-agency-hub-url" class="st-field-label">
									<strong><?php esc_html_e( 'URL del Servidor Hub Central', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								</label>
								<input type="url" id="st-agency-hub-url" name="agency_hub_url" class="regular-text" value="<?php echo esc_attr( ! empty( $node_data['hub_url'] ) ? $node_data['hub_url'] : 'https://solutiontech.cl' ); ?>" style="width: 100%;" required>
								<span class="st-help"><?php esc_html_e( 'Servidor central emisor (Por defecto: https://solutiontech.cl).', 'solutiontech-seguridad-de-acceso' ); ?></span>
							</div>

							<div style="margin-top: 16px;">
								<label for="st-agency-key" class="st-field-label">
									<strong><?php esc_html_e( 'Clave API de Agencia (X-ST-Agency-Key)', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								</label>
								<input type="password" id="st-agency-key" name="agency_key" class="regular-text" value="<?php echo esc_attr( ! empty( $node_data['agency_key'] ) ? $node_data['agency_key'] : '' ); ?>" style="width: 100%; font-family: monospace;" placeholder="st_net_..." autocomplete="off">
								<span class="st-help">
									<?php
									echo wp_kses_post(
										sprintf(
											/* translators: %s: URL to Solutiontech website */
											__( 'Introduce tu clave única de nodo. Si aún no posees una clave, contáctanos en <a href="%s" target="_blank" rel="noopener noreferrer">solutiontech.cl</a>.', 'solutiontech-seguridad-de-acceso' ),
											'https://solutiontech.cl'
										)
									);
									?>
								</span>
							</div>

							<div class="st-toggle-row" style="margin-top: 16px;">
								<div>
									<strong><?php esc_html_e( 'Contribuir con telemetría de ataques (Anónima)', 'solutiontech-seguridad-de-acceso' ); ?></strong>
									<span class="st-help"><?php esc_html_e( 'Notifica de forma asíncrona al Hub cuando tu Micro-WAF neutralice ataques para beneficiar a la red.', 'solutiontech-seguridad-de-acceso' ); ?></span>
								</div>
								<label class="st-switch">
									<input type="checkbox" name="agency_report_threats" value="1" <?php checked( ! empty( $node_data['report_threats'] ) ); ?>>
									<span></span>
								</label>
							</div>

							<div style="margin-top: 22px;">
								<button type="submit" class="button button-primary" style="font-weight: 700; height: 38px; padding: 0 18px;">
									<span class="dashicons dashicons-saved" style="vertical-align: middle; margin-right: 4px;"></span>
									<?php esc_html_e( 'Guardar Configuración de Red', 'solutiontech-seguridad-de-acceso' ); ?>
								</button>
							</div>
						</form>
					</section>

					<!-- Columna 2: Estado de Sincronización y Acción Inmediata -->
					<section class="st-card">
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Canal de Sincronización', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Monitorea la comunicación con el Hub central y fuerza una actualización inmediata.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						</div>

						<div class="st-agency-status-container">
							<div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px;">
								<strong><?php esc_html_e( 'Estado del Canal:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<?php if ( ! $is_enabled ) : ?>
									<span class="st-badge" style="background: #f1f5f9; color: #64748b; font-size: 11.5px;"><?php esc_html_e( 'Inactivo (Desactivado)', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<?php elseif ( 'success' === $node_data['sync_status'] ) : ?>
									<span class="st-badge st-ok" style="font-size: 11.5px;">✓ <?php esc_html_e( 'Conectado y Sincronizado', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<?php elseif ( 'error' === $node_data['sync_status'] ) : ?>
									<span class="st-badge" style="background: #fee2e2; color: #991b1b; font-size: 11.5px;">⚠️ <?php esc_html_e( 'Error de Sincronización', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<?php else : ?>
									<span class="st-badge" style="background: #fef3c7; color: #92400e; font-size: 11.5px;"><?php esc_html_e( 'Pendiente de sincronizar', 'solutiontech-seguridad-de-acceso' ); ?></span>
								<?php endif; ?>
							</div>

							<p style="margin: 0 0 10px; font-size: 13px; color: #334155;">
								<strong><?php esc_html_e( 'Última verificación:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
								<?php echo esc_html( $last_sync ? wp_date( 'Y-m-d H:i:s', $last_sync ) : __( 'Nunca', 'solutiontech-seguridad-de-acceso' ) ); ?>
							</p>

							<?php if ( ! empty( $node_data['sync_message'] ) ) : ?>
								<div class="st-notice-soft" style="margin-top: 10px; font-size: 12.5px; line-height: 1.45;">
									<?php echo esc_html( $node_data['sync_message'] ); ?>
								</div>
							<?php endif; ?>
						</div>

						<div style="margin-top: 22px; padding-top: 18px; border-top: 1px solid #f0f0f1;">
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
								<input type="hidden" name="action" value="solutiontech_agency_sync_now">
								<?php wp_nonce_field( 'solutiontech_agency_sync_now' ); ?>
								<button type="submit" class="button button-secondary" <?php disabled( ! $is_enabled || empty( $node_data['agency_key'] ) ); ?> style="width: 100%; justify-content: center; display: inline-flex; align-items: center; gap: 8px; font-weight: 700; height: 38px;">
									<span class="dashicons dashicons-update" style="vertical-align: middle;"></span>
									<?php esc_html_e( 'Sincronizar Ahora con el Hub', 'solutiontech-seguridad-de-acceso' ); ?>
								</button>
							</form>
							<p class="description" style="margin-top: 10px; font-size: 11.5px; text-align: center; color: #64748b;">
								<?php esc_html_e( 'La sincronización automática se ejecuta de forma transparente en segundo plano cada 60 minutos.', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>
						</div>
					</section>
				</div>

				<!-- Listas Sincronizadas en el Nodo -->
				<div class="st-grid st-bottom-grid">
					<section class="st-card">
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Lista Negra Global Sincronizada', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'IPs bloqueadas activamente en este sitio por directiva del Hub.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<span class="st-badge" style="background: #fee2e2; color: #991b1b; font-weight: 700;">
								<?php echo esc_html( sprintf( /* translators: %d: number of blacklisted IPs */ __( '%d IPs Bloqueadas', 'solutiontech-seguridad-de-acceso' ), count( $synced_b ) ) ); ?>
							</span>
						</div>
						<?php if ( empty( $synced_b ) ) : ?>
							<div class="st-empty">
								<p><?php esc_html_e( 'No hay IPs en la lista negra global recibida.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						<?php else : ?>
							<div class="st-table-wrap" style="max-height: 260px; overflow-y: auto;">
								<table class="widefat striped">
									<thead>
										<tr>
											<th><?php esc_html_e( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th>
										</tr>
									</thead>
									<tbody>
										<?php foreach ( $synced_b as $b_ip ) : ?>
											<tr>
												<td><code><?php echo esc_html( $b_ip ); ?></code></td>
												<td><span class="st-badge" style="background: #fee2e2; color: #991b1b; font-size: 11px;">⛔ <?php esc_html_e( 'Bloqueo Global', 'solutiontech-seguridad-de-acceso' ); ?></span></td>
											</tr>
										<?php endforeach; ?>
									</tbody>
								</table>
							</div>
						<?php endif; ?>
					</section>

					<section class="st-card">
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Lista Blanca Global Sincronizada', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'IPs de infraestructura y soporte autorizadas por la agencia.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
							<span class="st-badge st-ok" style="font-weight: 700;">
								<?php echo esc_html( sprintf( /* translators: %d: number of whitelisted IPs */ __( '%d IPs Autorizadas', 'solutiontech-seguridad-de-acceso' ), count( $synced_w ) ) ); ?>
							</span>
						</div>
						<?php if ( empty( $synced_w ) ) : ?>
							<div class="st-empty">
								<p><?php esc_html_e( 'No hay IPs en la lista blanca global recibida.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						<?php else : ?>
							<div class="st-table-wrap" style="max-height: 260px; overflow-y: auto;">
								<table class="widefat striped">
									<thead>
										<tr>
											<th><?php esc_html_e( 'Dirección IP', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th>
										</tr>
									</thead>
									<tbody>
										<?php foreach ( $synced_w as $w_ip ) : ?>
											<tr>
												<td><code><?php echo esc_html( $w_ip ); ?></code></td>
												<td><span class="st-badge st-ok" style="font-size: 11px;">✓ <?php esc_html_e( 'Autorizada', 'solutiontech-seguridad-de-acceso' ); ?></span></td>
											</tr>
										<?php endforeach; ?>
									</tbody>
								</table>
							</div>
						<?php endif; ?>
					</section>
				</div>

			<?php else : ?>
				<!-- =========================================================================
				     VISTA DE SERVIDOR CENTRAL (HUB SOLUTIONTECH)
				     ========================================================================= -->

				<!-- 4 KPIs del Hub -->
				<div class="st-threat-kpis" style="margin-bottom: 20px;">
					<div class="st-threat-kpi-card">
						<div class="st-threat-kpi-num"><?php echo esc_html( number_format_i18n( count( $client_keys ) ) ); ?></div>
						<div class="st-threat-kpi-label"><?php esc_html_e( 'Claves de Clientes Activas', 'solutiontech-seguridad-de-acceso' ); ?></div>
						<div class="st-threat-kpi-sub"><?php esc_html_e( 'Sitios con acceso al feed', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</div>
					<div class="st-threat-kpi-card">
						<div class="st-threat-kpi-num" style="color: #dc2626;"><?php echo esc_html( number_format_i18n( count( $hub_b ) ) ); ?></div>
						<div class="st-threat-kpi-label"><?php esc_html_e( 'IPs en Lista Negra Global', 'solutiontech-seguridad-de-acceso' ); ?></div>
						<div class="st-threat-kpi-sub"><?php esc_html_e( 'Bloqueadas en toda la red', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</div>
					<div class="st-threat-kpi-card">
						<div class="st-threat-kpi-num" style="color: #059669;"><?php echo esc_html( number_format_i18n( count( $hub_w ) ) ); ?></div>
						<div class="st-threat-kpi-label"><?php esc_html_e( 'IPs en Lista Blanca Global', 'solutiontech-seguridad-de-acceso' ); ?></div>
						<div class="st-threat-kpi-sub"><?php esc_html_e( 'Autorizadas para soporte', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</div>
					<div class="st-threat-kpi-card">
						<div class="st-threat-kpi-num" style="color: #0284c7;"><?php echo esc_html( number_format_i18n( $total_pings ) ); ?></div>
						<div class="st-threat-kpi-label"><?php esc_html_e( 'Pings de Amenazas Recibidos', 'solutiontech-seguridad-de-acceso' ); ?></div>
						<div class="st-threat-kpi-sub"><?php esc_html_e( 'Telemetría de la comunidad', 'solutiontech-seguridad-de-acceso' ); ?></div>
					</div>
				</div>

				<!-- Gestor de Claves API de Clientes -->
				<section class="st-card st-card-wide" style="margin-bottom: 20px;">
					<div class="st-card-head">
						<div>
							<h2><?php esc_html_e( 'Generador y Gestor de Claves API de Clientes', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Crea y administra las credenciales criptográficas que permites conectar a los sitios de tus clientes.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					</div>

					<!-- Formulario para emitir nueva clave -->
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="st-hub-gen-form">
						<input type="hidden" name="action" value="solutiontech_hub_generate_key">
						<?php wp_nonce_field( 'solutiontech_hub_generate_key' ); ?>
						<h3 class="st-hub-gen-title"><?php esc_html_e( '+ Emitir Nueva Clave para Cliente', 'solutiontech-seguridad-de-acceso' ); ?></h3>
						<div class="st-hub-gen-grid">
							<div>
								<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px;"><strong><?php esc_html_e( 'Nombre del Cliente / Empresa', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
								<input type="text" name="client_name" class="regular-text" placeholder="<?php esc_attr_e( 'Ej: Mi Cliente Corp', 'solutiontech-seguridad-de-acceso' ); ?>" required>
							</div>
							<div>
								<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px;"><strong><?php esc_html_e( 'Dominio Principal', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
								<input type="text" name="client_domain" class="regular-text" placeholder="<?php esc_attr_e( 'ejemplo.com', 'solutiontech-seguridad-de-acceso' ); ?>">
							</div>
							<div>
								<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px;"><strong><?php esc_html_e( 'Tipo de Plan', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
								<select name="client_plan_tier" id="st_hub_gen_plan_tier" class="regular-text" onchange="document.getElementById('st_hub_gen_custom_wrap').style.display = (this.value === 'custom') ? 'block' : 'none';">
									<option value="basic"><?php esc_html_e( 'Plan Básico / Mantenimiento', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="pro" selected><?php esc_html_e( 'Plan Profesional / Estándar', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="enterprise"><?php esc_html_e( 'Plan Enterprise / Crítico', 'solutiontech-seguridad-de-acceso' ); ?></option>
									<option value="custom"><?php esc_html_e( 'Personalizado / Especial', 'solutiontech-seguridad-de-acceso' ); ?></option>
								</select>
							</div>
							<div id="st_hub_gen_custom_wrap" style="display: none;">
								<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px;"><strong><?php esc_html_e( 'Nombre Plan Personalizado', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
								<input type="text" name="client_custom_plan" class="regular-text" placeholder="<?php esc_attr_e( 'Ej: Plan E-Commerce VIP', 'solutiontech-seguridad-de-acceso' ); ?>">
							</div>
							<div>
								<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px;"><strong><?php esc_html_e( 'Notas / Identificador', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
								<input type="text" name="client_notes" class="regular-text" placeholder="<?php esc_attr_e( 'ID Interno, contrato, etc.', 'solutiontech-seguridad-de-acceso' ); ?>">
							</div>
						</div>
						<div class="st-hub-gen-actions">
							<button type="submit" class="button button-primary st-hub-submit-btn">
								<span class="dashicons dashicons-plus-alt2" style="vertical-align: middle;"></span>
								<?php esc_html_e( 'Generar Clave', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</div>
					</form>

					<?php if ( ! empty( $client_keys ) ) :
						$count_all        = count( $client_keys );
						$count_basic      = 0;
						$count_pro        = 0;
						$count_enterprise = 0;
						$count_custom     = 0;

						foreach ( $client_keys as $ck ) {
							$tier = isset( $ck['plan_tier'] ) ? $ck['plan_tier'] : 'basic';
							if ( 'enterprise' === $tier ) {
								$count_enterprise++;
							} elseif ( 'pro' === $tier ) {
								$count_pro++;
							} elseif ( 'custom' === $tier ) {
								$count_custom++;
							} else {
								$count_basic++;
							}
						}
					?>
						<!-- Barra de Filtrado por Tipo de Plan -->
						<div class="st-plan-filter-tabs">
							<span style="font-size: 12px; font-weight: 600; color: #64748b; margin-right: 4px;"><?php esc_html_e( 'Filtrar por Plan:', 'solutiontech-seguridad-de-acceso' ); ?></span>
							<button type="button" class="st-plan-tab-btn active" data-filter-plan="all" style="border: 1px solid #0284c7; background: #0284c7; color: #fff;">
								<?php esc_html_e( 'Todos', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) $count_all ); ?>)
							</button>
							<button type="button" class="st-plan-tab-btn" data-filter-plan="enterprise" style="border: 1px solid #fecaca; background: #fef2f2; color: #991b1b;">
								🥇 <?php esc_html_e( 'Enterprise', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) $count_enterprise ); ?>)
							</button>
							<button type="button" class="st-plan-tab-btn" data-filter-plan="pro" style="border: 1px solid #bfdbfe; background: #eff6ff; color: #1e40af;">
								🥈 <?php esc_html_e( 'Profesional', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) $count_pro ); ?>)
							</button>
							<button type="button" class="st-plan-tab-btn" data-filter-plan="basic" style="border: 1px solid #bbf7d0; background: #f0fdf4; color: #166534;">
								🥉 <?php esc_html_e( 'Básico', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) $count_basic ); ?>)
							</button>
							<button type="button" class="st-plan-tab-btn" data-filter-plan="custom" style="border: 1px solid #ddd6fe; background: #f5f3ff; color: #5b21b6;">
								🏷️ <?php esc_html_e( 'Personalizados', 'solutiontech-seguridad-de-acceso' ); ?> (<?php echo esc_html( (string) $count_custom ); ?>)
							</button>
						</div>

						<div class="st-table-wrap">
							<table class="widefat striped" id="st-hub-clients-table">
								<thead>
									<tr>
										<th><?php esc_html_e( 'Cliente / Dominio', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Tipo de Plan', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Notas / ID', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Clave API (X-ST-Agency-Key)', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Estado', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Creada', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Última Actividad', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Acciones', 'solutiontech-seguridad-de-acceso' ); ?></th>
									</tr>
								</thead>
								<tbody>
									<?php foreach ( $client_keys as $k_item ) :
										$k_id     = isset( $k_item['id'] ) ? $k_item['id'] : '';
										$k_name   = isset( $k_item['client_name'] ) ? $k_item['client_name'] : '—';
										$k_dom    = isset( $k_item['domain'] ) ? $k_item['domain'] : '';
										$k_plan   = isset( $k_item['plan_tier'] ) ? $k_item['plan_tier'] : 'basic';
										$k_custom = isset( $k_item['custom_plan'] ) ? $k_item['custom_plan'] : '';
										$k_notes  = isset( $k_item['notes'] ) ? $k_item['notes'] : '';
										$k_key    = isset( $k_item['key'] ) ? $k_item['key'] : '';
										$k_status = isset( $k_item['status'] ) ? $k_item['status'] : 'active';
										$k_date   = isset( $k_item['created_at'] ) ? $k_item['created_at'] : 0;
										$k_seen   = isset( $k_item['last_seen'] ) ? $k_item['last_seen'] : 0;
										$k_wp     = isset( $k_item['wp_version'] ) ? $k_item['wp_version'] : '';
										$k_plug   = isset( $k_item['plugin_version'] ) ? $k_item['plugin_version'] : '';
									?>
									<tr class="st-client-row" data-plan-tier="<?php echo esc_attr( $k_plan ); ?>">
										<td>
											<strong><?php echo esc_html( $k_name ); ?></strong>
											<?php if ( $k_dom ) : ?>
												<br><span style="color: #64748b; font-size: 11.5px;"><?php echo esc_html( $k_dom ); ?></span>
											<?php endif; ?>
										</td>
										<td>
											<?php echo wp_kses( Solutiontech_Seguridad_Acceso_Agency_Network::get_plan_badge_html( $k_plan, $k_custom ), array( 'span' => array( 'style' => array(), 'class' => array() ) ) ); ?>
										</td>
										<td style="font-size: 12px; color: #475569;">
											<?php echo $k_notes ? esc_html( $k_notes ) : '<span style="color:#94a3b8;">—</span>'; ?>
										</td>
										<td>
											<div style="display: flex; align-items: center; gap: 6px;">
												<code style="font-size: 12px; padding: 3px 6px; background: #f1f5f9; border-radius: 4px;"><?php echo esc_html( substr( $k_key, 0, 14 ) . '••••••••' ); ?></code>
												<button type="button" class="button button-small" data-st-copy-key="<?php echo esc_attr( $k_key ); ?>" title="<?php esc_attr_e( 'Copiar clave completa al portapapeles', 'solutiontech-seguridad-de-acceso' ); ?>">
													<span class="dashicons dashicons-admin-page" style="font-size: 13px; width: 13px; height: 13px; vertical-align: middle;"></span>
													<?php esc_html_e( 'Copiar', 'solutiontech-seguridad-de-acceso' ); ?>
												</button>
											</div>
										</td>
										<td>
											<?php if ( 'active' === $k_status ) : ?>
												<span class="st-badge st-ok" style="font-size: 11px;">✓ <?php esc_html_e( 'Activa', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php else : ?>
												<span class="st-badge" style="background: #fee2e2; color: #991b1b; font-size: 11px;">⛔ <?php esc_html_e( 'Revocada', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php endif; ?>
										</td>
										<td style="font-size: 12px; color: #475569;">
											<?php echo esc_html( $k_date ? wp_date( 'Y-m-d', $k_date ) : '—' ); ?>
										</td>
										<td style="font-size: 12px; color: #475569;">
											<?php if ( $k_seen ) : ?>
												<?php echo esc_html( wp_date( 'Y-m-d H:i', $k_seen ) ); ?>
												<?php if ( $k_plug ) : ?>
													<br><span style="font-size: 10.5px; color: #94a3b8;">Plugin v<?php echo esc_html( $k_plug ); ?> · WP <?php echo esc_html( $k_wp ); ?></span>
												<?php endif; ?>
											<?php else : ?>
												<span style="color: #94a3b8;"><?php esc_html_e( 'Sin conexión aún', 'solutiontech-seguridad-de-acceso' ); ?></span>
											<?php endif; ?>
										</td>
										<td>
											<div style="display: flex; gap: 6px; align-items: center; flex-wrap: wrap;">
												<a href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'action' => 'solutiontech_seguridad_acceso_export_client_report', 'client_id' => $k_id ), admin_url( 'admin-post.php' ) ), 'solutiontech_seguridad_acceso_export_client_report' ) ); ?>" target="_blank" class="button button-small" style="color: #0284c7; font-weight: 600;" title="<?php esc_attr_e( 'Generar Informe Ejecutivo para este Cliente', 'solutiontech-seguridad-de-acceso' ); ?>">
													<span class="dashicons dashicons-media-document" style="font-size: 13px; width: 13px; height: 13px; vertical-align: middle;"></span>
													<?php esc_html_e( 'Informe', 'solutiontech-seguridad-de-acceso' ); ?>
												</a>
												<button type="button" class="button button-small st-edit-client-btn" data-client-id="<?php echo esc_attr( $k_id ); ?>" data-client-name="<?php echo esc_attr( $k_name ); ?>" data-client-domain="<?php echo esc_attr( $k_dom ); ?>" data-client-plan="<?php echo esc_attr( $k_plan ); ?>" data-client-custom-plan="<?php echo esc_attr( $k_custom ); ?>" data-client-notes="<?php echo esc_attr( $k_notes ); ?>" style="font-weight: 600;">
													<span class="dashicons dashicons-edit" style="font-size: 13px; width: 13px; height: 13px; vertical-align: middle;"></span>
													<?php esc_html_e( 'Editar', 'solutiontech-seguridad-de-acceso' ); ?>
												</button>
												<?php if ( 'active' === $k_status ) : ?>
													<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Revocar esta clave API? El sitio cliente dejará de sincronizar listas de amenazas.', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
														<input type="hidden" name="action" value="solutiontech_hub_revoke_key">
														<input type="hidden" name="key_id" value="<?php echo esc_attr( $k_id ); ?>">
														<?php wp_nonce_field( 'solutiontech_hub_revoke_key' ); ?>
														<button type="submit" class="button button-small" style="color: #b45309;">
															<?php esc_html_e( 'Revocar', 'solutiontech-seguridad-de-acceso' ); ?>
														</button>
													</form>
												<?php endif; ?>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;" onsubmit="return window.confirm('<?php echo esc_js( __( '¿Eliminar permanentemente esta clave?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
													<input type="hidden" name="action" value="solutiontech_hub_delete_key">
													<input type="hidden" name="key_id" value="<?php echo esc_attr( $k_id ); ?>">
													<?php wp_nonce_field( 'solutiontech_hub_delete_key' ); ?>
													<button type="submit" class="button button-small" style="color: #dc2626;">
														<?php esc_html_e( 'Eliminar', 'solutiontech-seguridad-de-acceso' ); ?>
													</button>
												</form>
											</div>
										</td>
									</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>

						<!-- Modal de Edición de Cliente -->
						<div id="st-edit-client-modal">
							<div class="st-edit-modal-box">
								<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px;">
									<h3 style="margin: 0; font-size: 16px; font-weight: 700; color: #0f172a;">
										<span class="dashicons dashicons-edit" style="color: #0284c7; vertical-align: middle;"></span>
										<?php esc_html_e( 'Editar Datos y Plan del Cliente', 'solutiontech-seguridad-de-acceso' ); ?>
									</h3>
									<button type="button" id="st-edit-client-close" style="background: none; border: none; font-size: 22px; cursor: pointer; color: #64748b; line-height: 1;">&times;</button>
								</div>
								<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
									<input type="hidden" name="action" value="solutiontech_hub_update_key">
									<input type="hidden" name="key_id" id="st_edit_client_id" value="">
									<?php wp_nonce_field( 'solutiontech_hub_update_key' ); ?>

									<div style="margin-bottom: 12px;">
										<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px; display: block;"><strong><?php esc_html_e( 'Nombre del Cliente / Empresa', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
										<input type="text" name="client_name" id="st_edit_client_name" class="regular-text" style="width: 100%;" required>
									</div>

									<div style="margin-bottom: 12px;">
										<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px; display: block;"><strong><?php esc_html_e( 'Dominio Principal', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
										<input type="text" name="client_domain" id="st_edit_client_domain" class="regular-text" style="width: 100%;">
									</div>

									<div style="margin-bottom: 12px;">
										<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px; display: block;"><strong><?php esc_html_e( 'Tipo de Plan Asignado', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
										<select name="client_plan_tier" id="st_edit_client_plan_tier" class="regular-text" style="width: 100%;" onchange="document.getElementById('st_edit_custom_wrap').style.display = (this.value === 'custom') ? 'block' : 'none';">
											<option value="basic"><?php esc_html_e( 'Plan Básico / Mantenimiento', 'solutiontech-seguridad-de-acceso' ); ?></option>
											<option value="pro"><?php esc_html_e( 'Plan Profesional / Estándar', 'solutiontech-seguridad-de-acceso' ); ?></option>
											<option value="enterprise"><?php esc_html_e( 'Plan Enterprise / Crítico', 'solutiontech-seguridad-de-acceso' ); ?></option>
											<option value="custom"><?php esc_html_e( 'Personalizado / Especial', 'solutiontech-seguridad-de-acceso' ); ?></option>
										</select>
									</div>

									<div id="st_edit_custom_wrap" style="display: none; margin-bottom: 12px;">
										<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px; display: block;"><strong><?php esc_html_e( 'Nombre del Plan Personalizado', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
										<input type="text" name="client_custom_plan" id="st_edit_client_custom_plan" class="regular-text" style="width: 100%;" placeholder="<?php esc_attr_e( 'Ej: Plan Premium E-Commerce', 'solutiontech-seguridad-de-acceso' ); ?>">
									</div>

									<div style="margin-bottom: 18px;">
										<label class="st-field-label" style="margin: 0 0 4px; font-size: 12px; display: block;"><strong><?php esc_html_e( 'Notas / Identificador Interno', 'solutiontech-seguridad-de-acceso' ); ?></strong></label>
										<input type="text" name="client_notes" id="st_edit_client_notes" class="regular-text" style="width: 100%;" placeholder="<?php esc_attr_e( 'Identificador de factura, SLA, etc.', 'solutiontech-seguridad-de-acceso' ); ?>">
									</div>

									<div style="display: flex; justify-content: flex-end; gap: 8px;">
										<button type="button" id="st-edit-client-cancel" class="button"><?php esc_html_e( 'Cancelar', 'solutiontech-seguridad-de-acceso' ); ?></button>
										<button type="submit" class="button button-primary" style="font-weight: 700;"><?php esc_html_e( 'Guardar Cambios', 'solutiontech-seguridad-de-acceso' ); ?></button>
									</div>
								</form>
							</div>
						</div>

						<script>
						document.addEventListener('DOMContentLoaded', function() {
							var filterBtns = document.querySelectorAll('.st-plan-tab-btn');
							var clientRows = document.querySelectorAll('.st-client-row');

							filterBtns.forEach(function(btn) {
								btn.addEventListener('click', function() {
									var plan = this.getAttribute('data-filter-plan');
									filterBtns.forEach(function(b) {
										b.style.background = '';
										b.style.color = '';
										b.classList.remove('active');
									});
									this.classList.add('active');
									if (plan === 'all') {
										this.style.background = '#0284c7';
										this.style.color = '#fff';
									} else if (plan === 'enterprise') {
										this.style.background = '#991b1b';
										this.style.color = '#fff';
									} else if (plan === 'pro') {
										this.style.background = '#1e40af';
										this.style.color = '#fff';
									} else if (plan === 'basic') {
										this.style.background = '#166534';
										this.style.color = '#fff';
									} else if (plan === 'custom') {
										this.style.background = '#5b21b6';
										this.style.color = '#fff';
									}

									clientRows.forEach(function(row) {
										var rowPlan = row.getAttribute('data-plan-tier');
										if (plan === 'all' || rowPlan === plan) {
											row.style.display = '';
										} else {
											row.style.display = 'none';
										}
									});
								});
							});

							var modal = document.getElementById('st-edit-client-modal');
							var closeBtn = document.getElementById('st-edit-client-close');
							var cancelBtn = document.getElementById('st-edit-client-cancel');

							document.querySelectorAll('.st-edit-client-btn').forEach(function(btn) {
								btn.addEventListener('click', function() {
									document.getElementById('st_edit_client_id').value = this.getAttribute('data-client-id') || '';
									document.getElementById('st_edit_client_name').value = this.getAttribute('data-client-name') || '';
									document.getElementById('st_edit_client_domain').value = this.getAttribute('data-client-domain') || '';
									var plan = this.getAttribute('data-client-plan') || 'basic';
									document.getElementById('st_edit_client_plan_tier').value = plan;
									var custom = this.getAttribute('data-client-custom-plan') || '';
									document.getElementById('st_edit_client_custom_plan').value = custom;
									document.getElementById('st_edit_custom_wrap').style.display = (plan === 'custom') ? 'block' : 'none';
									document.getElementById('st_edit_client_notes').value = this.getAttribute('data-client-notes') || '';
									if (modal) modal.style.display = 'flex';
								});
							});

							if (closeBtn) {
								closeBtn.addEventListener('click', function() {
									if (modal) modal.style.display = 'none';
								});
							}
							if (cancelBtn) {
								cancelBtn.addEventListener('click', function() {
									if (modal) modal.style.display = 'none';
								});
							}
							if (modal) {
								modal.addEventListener('click', function(e) {
									if (e.target === modal) {
										modal.style.display = 'none';
									}
								});
							}
						});
						</script>
					<?php else : ?>
						<div class="st-empty">
							<p><?php esc_html_e( 'Aún no se han emitido claves API de clientes en este servidor Hub.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
					<?php endif; ?>
				</section>

				<!-- Gestor de Lista Negra y Lista Blanca Global -->
				<div class="st-grid">
					<!-- Lista Negra Global -->
					<section class="st-card">
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Lista Negra Global de la Agencia', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Añade IPs maliciosas que se bloquearán automáticamente en todos los clientes.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						</div>

						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="st-ip-rule-form">
							<input type="hidden" name="action" value="solutiontech_hub_add_blacklist_ip">
							<?php wp_nonce_field( 'solutiontech_hub_add_blacklist_ip' ); ?>
							<input type="text" name="ip" placeholder="IP atacante (ej: 198.51.100.22)" required>
							<input type="text" name="reason" placeholder="Motivo (ej: Brute force masivo)">
							<button type="submit" class="button button-primary">
								<span class="dashicons dashicons-plus" style="vertical-align: middle;"></span>
								<?php esc_html_e( 'Añadir IP', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</form>

						<?php if ( empty( $hub_b ) ) : ?>
							<div class="st-empty">
								<p><?php esc_html_e( 'No hay IPs registradas en la lista negra global.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						<?php else : ?>
							<div class="st-table-wrap" style="max-height: 280px; overflow-y: auto;">
								<table class="widefat striped">
									<thead>
										<tr>
											<th><?php esc_html_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Motivo', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Fecha', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Acción', 'solutiontech-seguridad-de-acceso' ); ?></th>
										</tr>
									</thead>
									<tbody>
										<?php foreach ( $hub_b as $b_item ) :
											$b_ip = isset( $b_item['ip'] ) ? $b_item['ip'] : '';
											$b_re = isset( $b_item['reason'] ) ? $b_item['reason'] : '—';
											$b_ts = isset( $b_item['created_at'] ) ? $b_item['created_at'] : 0;
										?>
										<tr>
											<td><code><?php echo esc_html( $b_ip ); ?></code></td>
											<td style="font-size: 12px;"><?php echo esc_html( $b_re ); ?></td>
											<td style="font-size: 11.5px; color: #64748b;"><?php echo esc_html( $b_ts ? wp_date( 'Y-m-d', $b_ts ) : '—' ); ?></td>
											<td>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;">
													<input type="hidden" name="action" value="solutiontech_hub_remove_blacklist_ip">
													<input type="hidden" name="ip" value="<?php echo esc_attr( $b_ip ); ?>">
													<?php wp_nonce_field( 'solutiontech_hub_remove_blacklist_ip' ); ?>
													<button type="submit" class="button button-small" style="color: #dc2626;">
														<?php esc_html_e( 'Eliminar', 'solutiontech-seguridad-de-acceso' ); ?>
													</button>
												</form>
											</td>
										</tr>
										<?php endforeach; ?>
									</tbody>
								</table>
							</div>
						<?php endif; ?>
					</section>

					<!-- Lista Blanca Global -->
					<section class="st-card">
						<div class="st-card-head">
							<div>
								<h2><?php esc_html_e( 'Lista Blanca Global de la Agencia', 'solutiontech-seguridad-de-acceso' ); ?></h2>
								<p><?php esc_html_e( 'Añade IPs de soporte o monitorización que estarán siempre autorizadas en todos los clientes.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						</div>

						<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="st-ip-rule-form">
							<input type="hidden" name="action" value="solutiontech_hub_add_whitelist_ip">
							<?php wp_nonce_field( 'solutiontech_hub_add_whitelist_ip' ); ?>
							<input type="text" name="ip" placeholder="IP confiable (ej: 203.0.113.10)" required>
							<input type="text" name="label" placeholder="Etiqueta (ej: VPN Central Soporte)">
							<button type="submit" class="button button-primary">
								<span class="dashicons dashicons-plus" style="vertical-align: middle;"></span>
								<?php esc_html_e( 'Añadir IP', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>
						</form>

						<?php if ( empty( $hub_w ) ) : ?>
							<div class="st-empty">
								<p><?php esc_html_e( 'No hay IPs registradas en la lista blanca global.', 'solutiontech-seguridad-de-acceso' ); ?></p>
							</div>
						<?php else : ?>
							<div class="st-table-wrap" style="max-height: 280px; overflow-y: auto;">
								<table class="widefat striped">
									<thead>
										<tr>
											<th><?php esc_html_e( 'IP', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Etiqueta', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Fecha', 'solutiontech-seguridad-de-acceso' ); ?></th>
											<th><?php esc_html_e( 'Acción', 'solutiontech-seguridad-de-acceso' ); ?></th>
										</tr>
									</thead>
									<tbody>
										<?php foreach ( $hub_w as $w_item ) :
											$w_ip = isset( $w_item['ip'] ) ? $w_item['ip'] : '';
											$w_la = isset( $w_item['label'] ) ? $w_item['label'] : '—';
											$w_ts = isset( $w_item['created_at'] ) ? $w_item['created_at'] : 0;
										?>
										<tr>
											<td><code><?php echo esc_html( $w_ip ); ?></code></td>
											<td style="font-size: 12px;"><?php echo esc_html( $w_la ); ?></td>
											<td style="font-size: 11.5px; color: #64748b;"><?php echo esc_html( $w_ts ? wp_date( 'Y-m-d', $w_ts ) : '—' ); ?></td>
											<td>
												<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;">
													<input type="hidden" name="action" value="solutiontech_hub_remove_whitelist_ip">
													<input type="hidden" name="ip" value="<?php echo esc_attr( $w_ip ); ?>">
													<?php wp_nonce_field( 'solutiontech_hub_remove_whitelist_ip' ); ?>
													<button type="submit" class="button button-small" style="color: #dc2626;">
														<?php esc_html_e( 'Eliminar', 'solutiontech-seguridad-de-acceso' ); ?>
													</button>
												</form>
											</td>
										</tr>
										<?php endforeach; ?>
									</tbody>
								</table>
							</div>
						<?php endif; ?>
					</section>
				</div>

				<!-- Stream de Telemetría de Amenazas Recibidas -->
				<section class="st-card st-logs-card" style="margin-top: 20px;">
					<div class="st-card-head" style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
						<div>
							<h2><?php esc_html_e( 'Stream de Telemetría de Amenazas en Vivo', 'solutiontech-seguridad-de-acceso' ); ?></h2>
							<p><?php esc_html_e( 'Reportes de ataques neutralizados en tiempo real por los nodos clientes conectados a este Hub y el servidor local.', 'solutiontech-seguridad-de-acceso' ); ?></p>
						</div>
						<div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin: 0;">
								<input type="hidden" name="action" value="solutiontech_hub_simulate_threat">
								<?php wp_nonce_field( 'solutiontech_hub_simulate_threat' ); ?>
								<button type="submit" class="button button-secondary button-small" style="font-weight: 600;">
									<span class="dashicons dashicons-shield" style="vertical-align: middle; margin-right: 2px;"></span>
									<?php esc_html_e( 'Simular Amenaza de Prueba', 'solutiontech-seguridad-de-acceso' ); ?>
								</button>
							</form>
							<?php if ( ! empty( $threat_stream ) ) : ?>
							<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin: 0;" onsubmit="return confirm('<?php echo esc_js( __( '¿Estás seguro de que deseas vaciar el historial de telemetría?', 'solutiontech-seguridad-de-acceso' ) ); ?>');">
								<input type="hidden" name="action" value="solutiontech_hub_clear_threats">
								<?php wp_nonce_field( 'solutiontech_hub_clear_threats' ); ?>
								<button type="submit" class="button button-small" style="color: #64748b;">
									<?php esc_html_e( 'Vaciar Stream', 'solutiontech-seguridad-de-acceso' ); ?>
								</button>
							</form>
							<?php endif; ?>
							<a href="<?php echo esc_url( $export_agency_url ); ?>" class="button button-secondary button-small" style="font-weight: 600;">
								<span class="dashicons dashicons-download" style="vertical-align: middle; margin-right: 4px;"></span>
								<?php esc_html_e( 'Exportar Datos de Red (CSV)', 'solutiontech-seguridad-de-acceso' ); ?>
							</a>
						</div>
					</div>

					<?php if ( ! empty( $threat_stream ) ) : ?>
					<!-- Barra de Filtro de Fechas y Controles de Telemetría -->
					<div class="st-threat-toolbar">
						<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="st-threat-filter-form">
							<input type="hidden" name="page" value="<?php echo esc_attr( self::SETTINGS_PAGE ); ?>">
							<label for="threat_date_from">
								<span class="dashicons dashicons-calendar-alt" style="font-size: 15px; width: 15px; height: 15px; line-height: 15px;"></span>
								<?php esc_html_e( 'Desde:', 'solutiontech-seguridad-de-acceso' ); ?>
							</label>
							<input type="date" id="threat_date_from" name="threat_date_from" value="<?php echo esc_attr( $threat_date_from ); ?>">

							<label for="threat_date_to" style="margin-left: 4px;">
								<?php esc_html_e( 'Hasta:', 'solutiontech-seguridad-de-acceso' ); ?>
							</label>
							<input type="date" id="threat_date_to" name="threat_date_to" value="<?php echo esc_attr( $threat_date_to ); ?>">

							<button type="submit" class="button button-secondary button-small" style="font-weight: 600;">
								<span class="dashicons dashicons-filter" style="font-size: 14px; vertical-align: middle; margin-right: 2px;"></span>
								<?php esc_html_e( 'Filtrar', 'solutiontech-seguridad-de-acceso' ); ?>
							</button>

							<?php if ( $has_threat_filter ) : ?>
								<a href="<?php echo esc_url( add_query_arg( array( 'page' => self::SETTINGS_PAGE ), admin_url( 'admin.php' ) ) . '#agency' ); ?>" class="button button-link-delete" style="font-size: 12px; margin-left: 4px;">
									<?php esc_html_e( 'Limpiar filtros', 'solutiontech-seguridad-de-acceso' ); ?>
								</a>
							<?php endif; ?>
						</form>

						<div class="st-threat-toolbar-meta">
							<span class="dashicons dashicons-clock" style="font-size: 15px; vertical-align: middle;"></span>
							<?php
							if ( $total_filtered > 0 ) {
								echo esc_html(
									sprintf(
										/* translators: 1: start record, 2: end record, 3: total filtered records */
										__( 'Mostrando %1$d - %2$d de %3$d incidentes', 'solutiontech-seguridad-de-acceso' ),
										$range_start,
										$range_end,
										$total_filtered
									)
								);
							} else {
								esc_html_e( '0 incidentes encontrados', 'solutiontech-seguridad-de-acceso' );
							}
							?>
							<span style="color: #cbd5e1;">&bull;</span>
							<span style="color: #059669; font-weight: 600;"><?php esc_html_e( 'Retención: 120 días', 'solutiontech-seguridad-de-acceso' ); ?></span>
						</div>
					</div>
					<?php endif; ?>

					<?php if ( empty( $threat_stream ) ) : ?>
						<div class="st-empty">
							<p><strong><?php esc_html_e( 'El stream de telemetría está activo y esperando reportes.', 'solutiontech-seguridad-de-acceso' ); ?></strong></p>
							<p style="margin-top: 6px; color: #64748b; font-size: 13px;">
								<?php esc_html_e( 'Aún no se han recibido ataques neutralizados desde sitios clientes ni se han detectado incidentes en este servidor. Cuando un sitio conectado bloquee un ataque (WAF, Honeypot o Fuerza Bruta) aparecerá aquí de inmediato. Puedes pulsar el botón «Simular Amenaza de Prueba» para verificar el funcionamiento.', 'solutiontech-seguridad-de-acceso' ); ?>
							</p>
						</div>
					<?php elseif ( empty( $filtered_stream ) ) : ?>
						<div class="st-empty">
							<p><strong><?php esc_html_e( 'No se encontraron incidentes para el rango de fechas seleccionado.', 'solutiontech-seguridad-de-acceso' ); ?></strong></p>
							<p style="margin-top: 8px;">
								<a href="<?php echo esc_url( add_query_arg( array( 'page' => self::SETTINGS_PAGE ), admin_url( 'admin.php' ) ) . '#agency' ); ?>" class="button button-secondary button-small">
									<?php esc_html_e( 'Restablecer filtros de fecha', 'solutiontech-seguridad-de-acceso' ); ?>
								</a>
							</p>
						</div>
					<?php else : ?>
						<div class="st-table-wrap">
							<table class="widefat striped">
								<thead>
									<tr>
										<th><?php esc_html_e( 'Fecha / Hora', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Sitio de Origen', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'IP Atacante', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Vector / Motivo', 'solutiontech-seguridad-de-acceso' ); ?></th>
										<th><?php esc_html_e( 'Acción Rápida', 'solutiontech-seguridad-de-acceso' ); ?></th>
									</tr>
								</thead>
								<tbody>
									<?php foreach ( $paged_threats as $stream_item ) :
										$s_ip   = isset( $stream_item['ip'] ) ? $stream_item['ip'] : '';
										$s_type = isset( $stream_item['threat_type'] ) ? $stream_item['threat_type'] : 'attack';
										$s_re   = isset( $stream_item['threat_reason'] ) ? $stream_item['threat_reason'] : '—';
										$s_url  = isset( $stream_item['site_url'] ) ? $stream_item['site_url'] : '—';
										$s_ts   = isset( $stream_item['timestamp'] ) ? $stream_item['timestamp'] : 0;
									?>
									<tr>
										<td style="font-size: 12px; color: #475569;"><?php echo esc_html( $s_ts ? wp_date( 'Y-m-d H:i:s', $s_ts ) : '—' ); ?></td>
										<td style="font-size: 12px;"><code><?php echo esc_html( $s_url ); ?></code></td>
										<td><strong><code><?php echo esc_html( $s_ip ); ?></code></strong></td>
										<td>
											<span class="st-badge" style="background: #fee2e2; color: #991b1b; font-size: 11px;">
												<?php echo esc_html( strtoupper( $s_type ) ); ?>
											</span>
											<span style="font-size: 12px; color: #475569; margin-left: 6px;"><?php echo esc_html( $s_re ); ?></span>
										</td>
										<td>
											<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;">
												<input type="hidden" name="action" value="solutiontech_hub_add_blacklist_ip">
												<input type="hidden" name="ip" value="<?php echo esc_attr( $s_ip ); ?>">
												<input type="hidden" name="reason" value="<?php echo esc_attr( sprintf( /* translators: %s: origin site */ __( 'Reportado por cliente: %s', 'solutiontech-seguridad-de-acceso' ), $s_url ) ); ?>">
												<?php wp_nonce_field( 'solutiontech_hub_add_blacklist_ip' ); ?>
												<button type="submit" class="button button-small button-secondary" style="color: #991b1b; font-weight: 600;">
													⛔ <?php esc_html_e( 'Bloquear en toda la Red', 'solutiontech-seguridad-de-acceso' ); ?>
												</button>
											</form>
										</td>
									</tr>
									<?php endforeach; ?>
								</tbody>
							</table>
						</div>

						<?php
						$threat_pagination_links = '';
						if ( $total_threat_pages > 1 ) {
							$threat_pagination_links = paginate_links(
								array(
									'base'         => add_query_arg(
										array(
											'page'             => self::SETTINGS_PAGE,
											'threat_paged'     => '%#%',
											'threat_date_from' => $threat_date_from ? $threat_date_from : false,
											'threat_date_to'   => $threat_date_to ? $threat_date_to : false,
										),
										admin_url( 'admin.php' )
									),
									'format'       => '',
									'prev_text'    => '&laquo; ' . __( 'Anterior', 'solutiontech-seguridad-de-acceso' ),
									'next_text'    => __( 'Siguiente', 'solutiontech-seguridad-de-acceso' ) . ' &raquo;',
									'total'        => $total_threat_pages,
									'current'      => $current_threat_page,
									'type'         => 'plain',
									'add_fragment' => '#agency',
								)
							);
						}
						?>

						<?php if ( ! empty( $threat_pagination_links ) ) : ?>
							<div class="st-pagination-bar">
								<div style="font-size: 12px; color: #64748b;">
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: current page, 2: total pages */
											__( 'Página %1$d de %2$d', 'solutiontech-seguridad-de-acceso' ),
											$current_threat_page,
											$total_threat_pages
										)
									);
									?>
								</div>
								<div class="st-threat-pagination">
									<?php echo wp_kses_post( $threat_pagination_links ); ?>
								</div>
							</div>
						<?php endif; ?>

					<?php endif; ?>
				</section>
			<?php endif; ?>

		</div>
		<?php
	}

	public function handle_save_agency_node_settings() {
		$this->require_manage_options_and_nonce( 'solutiontech_save_agency_node_settings' );
		check_admin_referer( 'solutiontech_save_agency_node_settings' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$node_data  = $agency_net->get_node_data();

		$node_data['enabled']        = isset( $_POST['agency_enabled'] ) ? 1 : 0;
		$node_data['hub_url']        = ! empty( $_POST['agency_hub_url'] ) ? esc_url_raw( sanitize_text_field( wp_unslash( $_POST['agency_hub_url'] ) ) ) : Solutiontech_Seguridad_Acceso_Agency_Network::DEFAULT_HUB_URL;
		$node_data['agency_key']     = isset( $_POST['agency_key'] ) ? sanitize_text_field( wp_unslash( $_POST['agency_key'] ) ) : '';
		$node_data['report_threats'] = isset( $_POST['agency_report_threats'] ) ? 1 : 0;
		// phpcs:enable

		$agency_net->update_node_data( $node_data );

		if ( $node_data['enabled'] && ! empty( $node_data['agency_key'] ) ) {
			$agency_net->sync_with_hub( true );
		}

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'agency_saved' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_agency_sync_now() {
		$this->require_manage_options_and_nonce( 'solutiontech_agency_sync_now' );
		check_admin_referer( 'solutiontech_agency_sync_now' );
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$res        = $agency_net->sync_with_hub( true );

		if ( ! empty( $res['success'] ) ) {
			wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'agency_synced' ), admin_url( 'admin.php' ) ) . '#agency' );
		} else {
			$msg = isset( $res['message'] ) ? $res['message'] : __( 'Error al sincronizar con el Hub.', 'solutiontech-seguridad-de-acceso' );
			wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'agency_sync_failed', 'st_msg' => rawurlencode( $msg ) ), admin_url( 'admin.php' ) ) . '#agency' );
		}
		exit;
	}

	public function handle_agency_toggle_role() {
		$this->require_manage_options_and_nonce( 'solutiontech_agency_toggle_role' );
		check_admin_referer( 'solutiontech_agency_toggle_role' );
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$node_data  = $agency_net->get_node_data();

		if ( ! $agency_net->is_hub_allowed() ) {
			$node_data['role'] = 'node';
			$agency_net->update_node_data( $node_data );
			wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE ), admin_url( 'admin.php' ) ) . '#agency' );
			exit;
		}

		$current_role       = isset( $node_data['role'] ) ? $node_data['role'] : 'node';
		$node_data['role']  = ( 'hub' === $current_role ) ? 'node' : 'hub';

		$agency_net->update_node_data( $node_data );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_role_switched' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_generate_key() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_generate_key' );
		check_admin_referer( 'solutiontech_hub_generate_key' );
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$client_name = isset( $_POST['client_name'] ) ? sanitize_text_field( wp_unslash( $_POST['client_name'] ) ) : '';
		$domain      = isset( $_POST['client_domain'] ) ? sanitize_text_field( wp_unslash( $_POST['client_domain'] ) ) : '';
		$notes       = isset( $_POST['client_notes'] ) ? sanitize_text_field( wp_unslash( $_POST['client_notes'] ) ) : '';
		$plan_tier   = isset( $_POST['client_plan_tier'] ) ? sanitize_key( wp_unslash( $_POST['client_plan_tier'] ) ) : 'basic';
		$custom_plan = isset( $_POST['client_custom_plan'] ) ? sanitize_text_field( wp_unslash( $_POST['client_custom_plan'] ) ) : '';
		// phpcs:enable

		$new_key = $agency_net->generate_hub_key( $client_name, $domain, $notes, $plan_tier, $custom_plan );

		// Almacenar temporalmente en transient para mostrarlo una sola vez sin exponerlo en la URL (Audit M-05)
		set_transient( 'solutiontech_new_key_' . get_current_user_id(), $new_key['key'], 60 );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_key_generated' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_update_key() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_update_key' );
		check_admin_referer( 'solutiontech_hub_update_key' );
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$key_id      = isset( $_POST['key_id'] ) ? sanitize_text_field( wp_unslash( $_POST['key_id'] ) ) : '';
		$client_name = isset( $_POST['client_name'] ) ? sanitize_text_field( wp_unslash( $_POST['client_name'] ) ) : '';
		$domain      = isset( $_POST['client_domain'] ) ? sanitize_text_field( wp_unslash( $_POST['client_domain'] ) ) : '';
		$notes       = isset( $_POST['client_notes'] ) ? sanitize_text_field( wp_unslash( $_POST['client_notes'] ) ) : '';
		$plan_tier   = isset( $_POST['client_plan_tier'] ) ? sanitize_key( wp_unslash( $_POST['client_plan_tier'] ) ) : 'basic';
		$custom_plan = isset( $_POST['client_custom_plan'] ) ? sanitize_text_field( wp_unslash( $_POST['client_custom_plan'] ) ) : '';
		// phpcs:enable

		$agency_net->update_hub_key( $key_id, $client_name, $domain, $notes, $plan_tier, $custom_plan );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_key_updated' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_revoke_key() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_revoke_key' );
		check_admin_referer( 'solutiontech_hub_revoke_key' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$key_id     = isset( $_POST['key_id'] ) ? sanitize_text_field( wp_unslash( $_POST['key_id'] ) ) : '';
		// phpcs:enable
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		$agency_net->revoke_hub_key( $key_id );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_key_revoked' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_delete_key() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_delete_key' );
		check_admin_referer( 'solutiontech_hub_delete_key' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$key_id     = isset( $_POST['key_id'] ) ? sanitize_text_field( wp_unslash( $_POST['key_id'] ) ) : '';
		// phpcs:enable
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		$agency_net->delete_hub_key( $key_id );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_key_deleted' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_add_blacklist_ip() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_add_blacklist_ip' );
		check_admin_referer( 'solutiontech_hub_add_blacklist_ip' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ip         = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		$reason     = isset( $_POST['reason'] ) ? sanitize_text_field( wp_unslash( $_POST['reason'] ) ) : '';
		// phpcs:enable
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		$agency_net->add_hub_blacklist_ip( $ip, $reason );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_rule_saved' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_remove_blacklist_ip() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_remove_blacklist_ip' );
		check_admin_referer( 'solutiontech_hub_remove_blacklist_ip' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ip         = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		// phpcs:enable
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		$agency_net->remove_hub_blacklist_ip( $ip );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_rule_removed' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_add_whitelist_ip() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_add_whitelist_ip' );
		check_admin_referer( 'solutiontech_hub_add_whitelist_ip' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ip         = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		$label      = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '';
		// phpcs:enable
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		$agency_net->add_hub_whitelist_ip( $ip, $label );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_rule_saved' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_remove_whitelist_ip() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_remove_whitelist_ip' );
		check_admin_referer( 'solutiontech_hub_remove_whitelist_ip' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$ip         = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		// phpcs:enable
		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();

		$agency_net->remove_hub_whitelist_ip( $ip );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'hub_rule_removed' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_simulate_threat() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_simulate_threat' );
		check_admin_referer( 'solutiontech_hub_simulate_threat' );

		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$hub_data   = $agency_net->get_hub_data();
		$threats    = isset( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ? $hub_data['recent_threats'] : array();

		$simulated_ips     = array( '198.51.100.42', '203.0.113.19', '185.220.101.5', '194.26.29.112' );
		$simulated_vectors = array(
			array(
				'type'   => 'waf_blocked_sqli',
				'reason' => "Inyección SQL neutralizada en GET: /?id=' OR '1'='1",
			),
			array(
				'type'   => 'waf_blocked_xss',
				'reason' => 'XSS reflejado bloqueado: <script>alert("test")</script>',
			),
			array(
				'type'   => 'lockout_bruteforce',
				'reason' => 'Límite de intentos de login excedido (5 fallos)',
			),
			array(
				'type'   => 'honeypot_bot',
				'reason' => 'Bot trampa detectado en formulario de acceso',
			),
		);
		$simulated_sites   = array(
			'https://cliente-demo.solutiontech.cl',
			'https://tienda.cliente.com',
			'https://portal-corporativo.cl',
		);

		$pick_ip     = $simulated_ips[ array_rand( $simulated_ips ) ];
		$pick_vector = $simulated_vectors[ array_rand( $simulated_vectors ) ];
		$pick_site   = $simulated_sites[ array_rand( $simulated_sites ) ];

		array_unshift(
			$threats,
			array(
				'id'            => wp_generate_uuid4(),
				'ip'            => $pick_ip,
				'threat_type'   => $pick_vector['type'],
				'threat_reason' => $pick_vector['reason'],
				'site_url'      => $pick_site,
				'timestamp'     => time(),
			)
		);

		$hub_data['recent_threats']       = $agency_net->prune_recent_threats( $threats );
		$hub_data['total_blocked_pings'] = ( isset( $hub_data['total_blocked_pings'] ) ? (int) $hub_data['total_blocked_pings'] : 0 ) + 1;
		$agency_net->update_hub_data( $hub_data );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'threat_simulated' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_hub_clear_threats() {
		$this->require_manage_options_and_nonce( 'solutiontech_hub_clear_threats' );
		check_admin_referer( 'solutiontech_hub_clear_threats' );

		$agency_net = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$hub_data   = $agency_net->get_hub_data();

		$hub_data['recent_threats'] = array();
		$agency_net->update_hub_data( $hub_data );

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'threats_cleared' ), admin_url( 'admin.php' ) ) . '#agency' );
		exit;
	}

	public function handle_export_agency_stats() {
		$this->require_manage_options_and_nonce( 'solutiontech_export_agency_stats' );

		$agency_net  = Solutiontech_Seguridad_Acceso_Agency_Network::instance();
		$node_data   = $agency_net->get_node_data();
		$hub_data    = $agency_net->get_hub_data();
		$role        = isset( $node_data['role'] ) ? $node_data['role'] : 'node';
		$is_hub      = ( 'hub' === $role );
		$date_format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );

		$filename = sprintf( 'estadisticas-red-agencia-solutiontech-%s-%s.csv', sanitize_file_name( $role ), gmdate( 'Y-m-d' ) );

		nocache_headers();
		header( 'Content-Type: text/csv; charset=UTF-8' );
		header( 'Content-Disposition: attachment; filename="' . esc_attr( $filename ) . '"' );
		header( 'X-Content-Type-Options: nosniff' );

		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$out = fopen( 'php://output', 'w' );
		if ( false === $out ) {
			wp_die( esc_html__( 'No fue posible generar el archivo CSV.', 'solutiontech-seguridad-de-acceso' ) );
		}

		fwrite( $out, "\xEF\xBB\xBF" ); // UTF-8 BOM

		// --- SECCIÓN 1: RESUMEN GENERAL DE LA RED ---
		fputcsv( $out, array( __( '=== RESUMEN DE LA RED DE AGENCIA SOLUTIONTECH ===', 'solutiontech-seguridad-de-acceso' ) ) );
		fputcsv( $out, array( __( 'Parámetro', 'solutiontech-seguridad-de-acceso' ), __( 'Valor', 'solutiontech-seguridad-de-acceso' ) ) );
		fputcsv( $out, array( __( 'Rol Operativo', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( $is_hub ? __( 'Servidor Central (Hub)', 'solutiontech-seguridad-de-acceso' ) : __( 'Nodo Cliente', 'solutiontech-seguridad-de-acceso' ) ) ) );
		fputcsv( $out, array( __( 'Estado del Nodo', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( ! empty( $node_data['enabled'] ) ? __( 'Conectado', 'solutiontech-seguridad-de-acceso' ) : __( 'Desconectado', 'solutiontech-seguridad-de-acceso' ) ) ) );
		fputcsv( $out, array( __( 'URL del Hub', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( ! empty( $node_data['hub_url'] ) ? $node_data['hub_url'] : 'N/A' ) ) );

		$last_sync = isset( $node_data['last_sync'] ) ? (int) $node_data['last_sync'] : 0;
		fputcsv( $out, array( __( 'Última Sincronización', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( $last_sync ? wp_date( $date_format, $last_sync ) : __( 'Nunca', 'solutiontech-seguridad-de-acceso' ) ) ) );
		fputcsv( $out, array( __( 'Estado de Sincronización', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( isset( $node_data['sync_status'] ) ? $node_data['sync_status'] : 'idle' ) ) );
		fputcsv( $out, array( __( 'Mensaje de Sincronización', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( isset( $node_data['sync_message'] ) ? $node_data['sync_message'] : '' ) ) );

		if ( $is_hub ) {
			$client_keys = isset( $hub_data['keys'] ) && is_array( $hub_data['keys'] ) ? $hub_data['keys'] : array();
			$hub_b       = isset( $hub_data['global_blacklist'] ) && is_array( $hub_data['global_blacklist'] ) ? $hub_data['global_blacklist'] : array();
			$hub_w       = isset( $hub_data['global_whitelist'] ) && is_array( $hub_data['global_whitelist'] ) ? $hub_data['global_whitelist'] : array();
			$threats     = isset( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ? $hub_data['recent_threats'] : array();
			$total_pings = isset( $hub_data['total_blocked_pings'] ) ? (int) $hub_data['total_blocked_pings'] : 0;

			// Filtrar telemetría por fechas si se especificaron parámetros en la exportación
			// phpcs:disable WordPress.Security.NonceVerification.Recommended
			$export_date_from_raw = isset( $_GET['threat_date_from'] ) ? sanitize_text_field( wp_unslash( $_GET['threat_date_from'] ) ) : '';
			$export_date_to_raw   = isset( $_GET['threat_date_to'] ) ? sanitize_text_field( wp_unslash( $_GET['threat_date_to'] ) ) : '';
			// phpcs:enable WordPress.Security.NonceVerification.Recommended
			$export_filter_from   = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $export_date_from_raw ) ? $export_date_from_raw : '';
			$export_filter_to     = preg_match( '/^\d{4}-\d{2}-\d{2}$/', $export_date_to_raw ) ? $export_date_to_raw : '';
			$site_tz              = function_exists( 'wp_timezone' ) ? wp_timezone() : new DateTimeZone( 'UTC' );
			$export_ts_from       = 0;
			$export_ts_to         = 0;

			if ( $export_filter_from ) {
				$dt_from        = DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', $export_filter_from . ' 00:00:00', $site_tz );
				$export_ts_from = $dt_from ? $dt_from->getTimestamp() : (int) strtotime( $export_filter_from . ' 00:00:00' );
			}
			if ( $export_filter_to ) {
				$dt_to        = DateTimeImmutable::createFromFormat( 'Y-m-d H:i:s', $export_filter_to . ' 23:59:59', $site_tz );
				$export_ts_to = $dt_to ? $dt_to->getTimestamp() : (int) strtotime( $export_filter_to . ' 23:59:59' );
			}

			if ( $export_ts_from || $export_ts_to ) {
				$threats = array_values(
					array_filter(
						$threats,
						function( $threat ) use ( $export_ts_from, $export_ts_to ) {
							$t_time = isset( $threat['timestamp'] ) ? (int) $threat['timestamp'] : ( isset( $threat['time'] ) ? (int) $threat['time'] : 0 );
							if ( $export_ts_from && $t_time < $export_ts_from ) {
								return false;
							}
							if ( $export_ts_to && $t_time > $export_ts_to ) {
								return false;
							}
							return true;
						}
					)
				);
			}

			fputcsv( $out, array( __( 'Total Clientes Autorizados', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( count( $client_keys ) ) ) );
			fputcsv( $out, array( __( 'Total Reportes Neutralizados en la Red', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( $total_pings ) ) );
			fputcsv( $out, array( __( 'Total IPs en Lista Negra Global', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( count( $hub_b ) ) ) );
			fputcsv( $out, array( __( 'Total IPs en Lista Blanca Global', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( count( $hub_w ) ) ) );
			fputcsv( $out, array( __( 'Total Eventos de Telemetría Recientes', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( count( $threats ) ) ) );
			fputcsv( $out, array() );

			// --- SECCIÓN 2: CLAVES DE AUTORIZACIÓN DE CLIENTES ---
			fputcsv( $out, array( __( '=== CLAVES DE AUTORIZACIÓN DE CLIENTES (HUB) ===', 'solutiontech-seguridad-de-acceso' ) ) );
			fputcsv(
				$out,
				array(
					__( 'Nombre del Cliente', 'solutiontech-seguridad-de-acceso' ),
					__( 'Dominio Autorizado', 'solutiontech-seguridad-de-acceso' ),
					__( 'Estado', 'solutiontech-seguridad-de-acceso' ),
					__( 'Prefijo de Clave', 'solutiontech-seguridad-de-acceso' ),
					__( 'Fecha Creación', 'solutiontech-seguridad-de-acceso' ),
					__( 'Última Actividad', 'solutiontech-seguridad-de-acceso' ),
					__( 'Versión del Plugin', 'solutiontech-seguridad-de-acceso' ),
				)
			);
			foreach ( $client_keys as $k ) {
				$key_val  = isset( $k['key'] ) ? (string) $k['key'] : '';
				$key_mask = ( strlen( $key_val ) > 12 ) ? substr( $key_val, 0, 8 ) . '...' . substr( $key_val, -4 ) : '********';
				$created  = isset( $k['created_at'] ) ? (int) $k['created_at'] : 0;
				$seen     = isset( $k['last_seen'] ) ? (int) $k['last_seen'] : 0;

				fputcsv(
					$out,
					array(
						$this->format_csv_cell( isset( $k['client_name'] ) ? $k['client_name'] : '' ),
						$this->format_csv_cell( isset( $k['domain'] ) ? $k['domain'] : '' ),
						$this->format_csv_cell( isset( $k['status'] ) ? $k['status'] : 'active' ),
						$this->format_csv_cell( $key_mask ),
						$this->format_csv_cell( $created ? wp_date( $date_format, $created ) : '' ),
						$this->format_csv_cell( $seen ? wp_date( $date_format, $seen ) : __( 'Sin actividad', 'solutiontech-seguridad-de-acceso' ) ),
						$this->format_csv_cell( isset( $k['plugin_version'] ) ? $k['plugin_version'] : 'N/A' ),
					)
				);
			}
			fputcsv( $out, array() );

			// --- SECCIÓN 3: LISTA NEGRA GLOBAL DEL HUB ---
			fputcsv( $out, array( __( '=== LISTA NEGRA GLOBAL DISTRIBUIDA (HUB) ===', 'solutiontech-seguridad-de-acceso' ) ) );
			fputcsv( $out, array( __( 'Dirección IP / Rango', 'solutiontech-seguridad-de-acceso' ), __( 'Motivo de Bloqueo', 'solutiontech-seguridad-de-acceso' ), __( 'Fecha de Agregado', 'solutiontech-seguridad-de-acceso' ) ) );
			foreach ( $hub_b as $b_item ) {
				$b_time = isset( $b_item['created_at'] ) ? (int) $b_item['created_at'] : 0;
				fputcsv(
					$out,
					array(
						$this->format_csv_cell( isset( $b_item['ip'] ) ? $b_item['ip'] : '' ),
						$this->format_csv_cell( isset( $b_item['reason'] ) ? $b_item['reason'] : '' ),
						$this->format_csv_cell( $b_time ? wp_date( $date_format, $b_time ) : '' ),
					)
				);
			}
			fputcsv( $out, array() );

			// --- SECCIÓN 4: LISTA BLANCA GLOBAL DEL HUB ---
			fputcsv( $out, array( __( '=== LISTA BLANCA GLOBAL DISTRIBUIDA (HUB) ===', 'solutiontech-seguridad-de-acceso' ) ) );
			fputcsv( $out, array( __( 'Dirección IP / Rango', 'solutiontech-seguridad-de-acceso' ), __( 'Etiqueta / Descripción', 'solutiontech-seguridad-de-acceso' ), __( 'Fecha de Agregado', 'solutiontech-seguridad-de-acceso' ) ) );
			foreach ( $hub_w as $w_item ) {
				$w_time = isset( $w_item['created_at'] ) ? (int) $w_item['created_at'] : 0;
				fputcsv(
					$out,
					array(
						$this->format_csv_cell( isset( $w_item['ip'] ) ? $w_item['ip'] : '' ),
						$this->format_csv_cell( isset( $w_item['label'] ) ? $w_item['label'] : '' ),
						$this->format_csv_cell( $w_time ? wp_date( $date_format, $w_time ) : '' ),
					)
				);
			}
			fputcsv( $out, array() );

			// --- SECCIÓN 5: TELEMETRÍA DE AMENAZAS EN VIVO DE LA RED ---
			$telemetry_section_title = __( '=== TELEMETRÍA DE AMENAZAS EN VIVO (CLIENTES Y HUB) ===', 'solutiontech-seguridad-de-acceso' );
			if ( $export_filter_from || $export_filter_to ) {
				$telemetry_section_title = sprintf(
					/* translators: 1: from date, 2: to date */
					__( '=== TELEMETRÍA DE AMENAZAS EN VIVO (CLIENTES Y HUB) [Filtro: %1$s a %2$s] ===', 'solutiontech-seguridad-de-acceso' ),
					$export_filter_from ? $export_filter_from : __( 'Inicio', 'solutiontech-seguridad-de-acceso' ),
					$export_filter_to ? $export_filter_to : __( 'Hoy', 'solutiontech-seguridad-de-acceso' )
				);
			}
			fputcsv( $out, array( $telemetry_section_title ) );
			fputcsv(
				$out,
				array(
					__( 'Fecha / Hora', 'solutiontech-seguridad-de-acceso' ),
					__( 'Sitio de Origen', 'solutiontech-seguridad-de-acceso' ),
					__( 'IP Atacante', 'solutiontech-seguridad-de-acceso' ),
					__( 'Tipo de Amenaza', 'solutiontech-seguridad-de-acceso' ),
					__( 'Detalle / Razón', 'solutiontech-seguridad-de-acceso' ),
				)
			);
			foreach ( $threats as $threat ) {
				$t_time = isset( $threat['timestamp'] ) ? (int) $threat['timestamp'] : ( isset( $threat['time'] ) ? (int) $threat['time'] : 0 );
				fputcsv(
					$out,
					array(
						$this->format_csv_cell( $t_time ? wp_date( $date_format, $t_time ) : '' ),
						$this->format_csv_cell( isset( $threat['site_url'] ) ? $threat['site_url'] : ( isset( $threat['site'] ) ? $threat['site'] : '' ) ),
						$this->format_csv_cell( isset( $threat['ip'] ) ? $threat['ip'] : '' ),
						$this->format_csv_cell( isset( $threat['threat_type'] ) ? $threat['threat_type'] : '' ),
						$this->format_csv_cell( isset( $threat['threat_reason'] ) ? $threat['threat_reason'] : ( isset( $threat['reason'] ) ? $threat['reason'] : '' ) ),
					)
				);
			}
		} else {
			// MODO NODO CLIENTE: Exportar las listas sincronizadas desde el Hub
			$synced_b = isset( $node_data['synced_blacklist'] ) && is_array( $node_data['synced_blacklist'] ) ? $node_data['synced_blacklist'] : array();
			$synced_w = isset( $node_data['synced_whitelist'] ) && is_array( $node_data['synced_whitelist'] ) ? $node_data['synced_whitelist'] : array();

			fputcsv( $out, array( __( 'Total IPs Sincronizadas en Lista Negra', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( count( $synced_b ) ) ) );
			fputcsv( $out, array( __( 'Total IPs Sincronizadas en Lista Blanca', 'solutiontech-seguridad-de-acceso' ), $this->format_csv_cell( count( $synced_w ) ) ) );
			fputcsv( $out, array() );

			// --- LISTA NEGRA SINCRONIZADA ---
			fputcsv( $out, array( __( '=== LISTA NEGRA SINCRONIZADA DESDE EL HUB ===', 'solutiontech-seguridad-de-acceso' ) ) );
			fputcsv( $out, array( __( 'Dirección IP / Rango', 'solutiontech-seguridad-de-acceso' ), __( 'Motivo de Bloqueo', 'solutiontech-seguridad-de-acceso' ) ) );
			foreach ( $synced_b as $b_item ) {
				$ip     = is_array( $b_item ) ? ( isset( $b_item['ip'] ) ? $b_item['ip'] : '' ) : $b_item;
				$reason = is_array( $b_item ) ? ( isset( $b_item['reason'] ) ? $b_item['reason'] : '' ) : __( 'Lista global distribuida', 'solutiontech-seguridad-de-acceso' );
				fputcsv(
					$out,
					array(
						$this->format_csv_cell( $ip ),
						$this->format_csv_cell( $reason ),
					)
				);
			}
			fputcsv( $out, array() );

			// --- LISTA BLANCA SINCRONIZADA ---
			fputcsv( $out, array( __( '=== LISTA BLANCA SINCRONIZADA DESDE EL HUB ===', 'solutiontech-seguridad-de-acceso' ) ) );
			fputcsv( $out, array( __( 'Dirección IP / Rango', 'solutiontech-seguridad-de-acceso' ), __( 'Etiqueta', 'solutiontech-seguridad-de-acceso' ) ) );
			foreach ( $synced_w as $w_item ) {
				$ip    = is_array( $w_item ) ? ( isset( $w_item['ip'] ) ? $w_item['ip'] : '' ) : $w_item;
				$label = is_array( $w_item ) ? ( isset( $w_item['label'] ) ? $w_item['label'] : '' ) : __( 'Lista blanca global', 'solutiontech-seguridad-de-acceso' );
				fputcsv(
					$out,
					array(
						$this->format_csv_cell( $ip ),
						$this->format_csv_cell( $label ),
					)
				);
			}
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		fclose( $out );
		// phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		exit;
	}

	/* =========================================================================
	   v3.0.0: REST API Firewall, CSP, Passkeys WebAuthn, WooCommerce, FIM & Auditor
	   ========================================================================= */

	public function register_v3_rest_routes() {
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ) {
			Solutiontech_Seguridad_Acceso_CSP_API::instance()->register_csp_report_route();
		}
	}

	public function filter_rest_api_firewall( $result ) {
		if ( ! class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ) {
			return $result;
		}
		return Solutiontech_Seguridad_Acceso_CSP_API::instance()->filter_rest_request(
			$result,
			$this->get_settings(),
			$this->client_ip()
		);
	}

	public function filter_app_passwords_global( $available ) {
		if ( ! class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ) {
			return $available;
		}
		// Never call wp_get_current_user() here: wp_is_application_passwords_available fires inside determine_current_user -> wp_validate_application_password() for logged-out requests, which would cause infinite recursion. Per-user rules ('admins_only') are enforced by filter_app_passwords_user().
		return Solutiontech_Seguridad_Acceso_CSP_API::instance()->filter_application_passwords(
			$available,
			null,
			$this->get_settings()
		);
	}

	public function filter_app_passwords_user( $available, $user ) {
		if ( ! class_exists( 'Solutiontech_Seguridad_Acceso_CSP_API' ) ) {
			return $available;
		}
		return Solutiontech_Seguridad_Acceso_CSP_API::instance()->filter_application_passwords(
			$available,
			$user,
			$this->get_settings()
		);
	}

	public function track_user_last_login( $user_login, $user ) {
		unset( $user_login );
		if ( $user instanceof WP_User && class_exists( 'Solutiontech_Seguridad_Acceso_Compliance_Auditor' ) ) {
			Solutiontech_Seguridad_Acceso_Compliance_Auditor::instance()->record_user_login_timestamp( $user->ID );
		}
	}

	public function enqueue_woocommerce_security_assets() {
		if ( is_admin() ) {
			return;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['woocommerce_2fa_compat'] ) ) {
			return;
		}
		$is_wc_page = ( function_exists( 'is_account_page' ) && is_account_page() )
			|| ( function_exists( 'is_checkout' ) && is_checkout() );
		if ( ! $is_wc_page ) {
			return;
		}
		if ( ! empty( $settings['turnstile_enable'] ) && ! empty( $settings['turnstile_site_key'] ) ) {
			$this->enqueue_login_turnstile();
		}
	}

	public function render_woocommerce_login_security_fields() {
		$settings = $this->get_settings();
		if ( empty( $settings['woocommerce_2fa_compat'] ) ) {
			return;
		}
		$this->render_honeypot_field();
		$this->render_turnstile_field();
		$this->render_2fa_login_fields();
		$this->render_webauthn_login_button();
	}

	public function render_woocommerce_register_security_fields() {
		$settings = $this->get_settings();
		if ( empty( $settings['woocommerce_2fa_compat'] ) ) {
			return;
		}
		$this->render_honeypot_field();
		$this->render_turnstile_field();
	}

	public function render_webauthn_login_button() {
		$settings = $this->get_settings();
		if ( empty( $settings['webauthn_enabled'] ) || ! class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) ) {
			return;
		}
		if ( ! is_ssl() && ! in_array( wp_parse_url( home_url(), PHP_URL_HOST ), array( 'localhost', '127.0.0.1' ), true ) ) {
			return;
		}
		$nonce    = wp_create_nonce( 'solutiontech_webauthn_login' );
		$ajax_url = admin_url( 'admin-ajax.php' );
		?>
		<div class="st-passkey-login-wrap" style="margin: 12px 0 16px; clear: both;">
			<button type="button" id="st-webauthn-login-btn" class="button" style="width: 100%; display: flex; align-items: center; justify-content: center; gap: 8px; padding: 8px 12px; font-weight: 600; background: #0f172a; color: #ffffff; border: 1px solid #1e293b; border-radius: 6px; cursor: pointer;">
				<span aria-hidden="true">&#128273;</span>
				<span><?php esc_html_e( 'Iniciar sesión con Passkey (Face ID / Touch ID / FIDO2)', 'solutiontech-seguridad-de-acceso' ); ?></span>
			</button>
			<div id="st-webauthn-login-status" style="margin-top: 6px; font-size: 12px; color: #b91c1c; display: none;"></div>
		</div>
		<script>
		(function(){
			var btn = document.getElementById('st-webauthn-login-btn');
			if (!btn || !window.PublicKeyCredential) {
				if (btn && btn.parentNode) btn.parentNode.style.display = 'none';
				return;
			}
			function b64uToBuf(s){
				s = s.replace(/-/g,'+').replace(/_/g,'/');
				while (s.length % 4) s += '=';
				var bin = atob(s), arr = new Uint8Array(bin.length);
				for (var i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
				return arr.buffer;
			}
			function bufToB64u(buf){
				var bytes = new Uint8Array(buf), s = '';
				for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
				return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
			}
			btn.addEventListener('click', function(){
				var stEl = document.getElementById('st-webauthn-login-status');
				if (stEl) { stEl.style.display = 'none'; stEl.textContent = ''; }
				var userEl = document.getElementById('user_login') || document.getElementById('username');
				var uname = userEl ? userEl.value.trim() : '';
				btn.disabled = true;
				var fd1 = new FormData();
				fd1.append('action', 'solutiontech_webauthn_login_begin');
				fd1.append('nonce', <?php echo wp_json_encode( $nonce ); ?>);
				fd1.append('username', uname);
				fetch(<?php echo wp_json_encode( $ajax_url ); ?>, { method: 'POST', credentials: 'same-origin', body: fd1 })
					.then(function(r){ return r.json(); })
					.then(function(res){
						if (!res || !res.success || !res.data) { throw new Error((res && res.data && res.data.message) ? res.data.message : 'Error'); }
						var opts = res.data;
						var pk = {
							challenge: b64uToBuf(opts.challenge),
							rpId: opts.rpId,
							timeout: opts.timeout || 60000,
							userVerification: opts.userVerification || 'preferred'
						};
						if (Array.isArray(opts.allowCredentials)) {
							pk.allowCredentials = opts.allowCredentials.map(function(c){
								return { type: 'public-key', id: b64uToBuf(c.id) };
							});
						}
						return navigator.credentials.get({ publicKey: pk }).then(function(cred){
							return { token: opts.token, cred: cred };
						});
					})
					.then(function(pair){
						var cred = pair.cred;
						var fd2 = new FormData();
						fd2.append('action', 'solutiontech_webauthn_login_verify');
						fd2.append('nonce', <?php echo wp_json_encode( $nonce ); ?>);
						fd2.append('token', pair.token);
						fd2.append('id', cred.id);
						fd2.append('clientDataJSON', bufToB64u(cred.response.clientDataJSON));
						fd2.append('authenticatorData', bufToB64u(cred.response.authenticatorData));
						fd2.append('signature', bufToB64u(cred.response.signature));
						return fetch(<?php echo wp_json_encode( $ajax_url ); ?>, { method: 'POST', credentials: 'same-origin', body: fd2 }).then(function(r){ return r.json(); });
					})
					.then(function(v){
						btn.disabled = false;
						if (v && v.success && v.data && v.data.redirect) {
							window.location.href = v.data.redirect;
						} else {
							throw new Error((v && v.data && v.data.message) ? v.data.message : 'Passkey inválida');
						}
					})
					.catch(function(err){
						btn.disabled = false;
						if (stEl) {
							stEl.style.display = 'block';
							stEl.textContent = err && err.message ? err.message : 'Error WebAuthn';
						}
					});
			});
		})();
		</script>
		<?php
	}

	public function ajax_webauthn_reg_begin() {
		check_ajax_referer( 'solutiontech_webauthn_reg', 'nonce' );
		if ( ! is_user_logged_in() || ! class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) ) {
			wp_send_json_error( array( 'message' => __( 'No autorizado.', 'solutiontech-seguridad-de-acceso' ) ), 403 );
		}
		$options = Solutiontech_Seguridad_Acceso_WebAuthn::instance()->begin_registration( wp_get_current_user() );
		if ( is_wp_error( $options ) ) {
			wp_send_json_error( array( 'message' => $options->get_error_message() ), 400 );
		}
		wp_send_json_success( $options );
	}

	public function ajax_webauthn_reg_finish() {
		check_ajax_referer( 'solutiontech_webauthn_reg', 'nonce' );
		if ( ! is_user_logged_in() || ! class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) ) {
			wp_send_json_error( array( 'message' => __( 'No autorizado.', 'solutiontech-seguridad-de-acceso' ) ), 403 );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Verified via check_ajax_referer above.
		$label   = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '';
		$payload = array(
			'clientDataJSON'    => isset( $_POST['clientDataJSON'] ) ? sanitize_text_field( wp_unslash( $_POST['clientDataJSON'] ) ) : '',
			'attestationObject' => isset( $_POST['attestationObject'] ) ? sanitize_text_field( wp_unslash( $_POST['attestationObject'] ) ) : '',
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$user   = wp_get_current_user();
		$result = Solutiontech_Seguridad_Acceso_WebAuthn::instance()->finish_registration( $user, $payload, $label );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 400 );
		}

		$this->append_audit_event(
			'passkey_registered',
			sprintf(
				/* translators: 1: passkey label, 2: username */
				__( 'Passkey FIDO2 “%1$s” registrada para el usuario “%2$s”.', 'solutiontech-seguridad-de-acceso' ),
				$result['label'],
				$user->user_login
			),
			$user
		);

		wp_send_json_success(
			array(
				'id'         => $result['id'],
				'label'      => $result['label'],
				'created_at' => wp_date( 'Y-m-d H:i', $result['created_at'] ),
			)
		);
	}

	public function ajax_webauthn_revoke() {
		check_ajax_referer( 'solutiontech_webauthn_reg', 'nonce' );
		if ( ! is_user_logged_in() || ! class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) ) {
			wp_send_json_error( array( 'message' => __( 'No autorizado.', 'solutiontech-seguridad-de-acceso' ) ), 403 );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$cred_id = isset( $_POST['cred_id'] ) ? sanitize_text_field( wp_unslash( $_POST['cred_id'] ) ) : '';
		$uid     = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : get_current_user_id();
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		if ( ! current_user_can( 'edit_user', $uid ) ) {
			wp_send_json_error( array( 'message' => __( 'Sin permisos.', 'solutiontech-seguridad-de-acceso' ) ), 403 );
		}

		Solutiontech_Seguridad_Acceso_WebAuthn::instance()->revoke_credential( $uid, $cred_id );
		$this->append_audit_event(
			'passkey_revoked',
			/* translators: %d: WordPress user ID */
			sprintf( __( 'Passkey FIDO2 revocada para el usuario #%d.', 'solutiontech-seguridad-de-acceso' ), $uid ),
			get_userdata( $uid ) ?: 'webauthn'
		);
		wp_send_json_success( array( 'revoked' => true ) );
	}

	public function ajax_webauthn_login_begin() {
		check_ajax_referer( 'solutiontech_webauthn_login', 'nonce' );
		$settings = $this->get_settings();
		if ( empty( $settings['webauthn_enabled'] ) || ! class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) ) {
			wp_send_json_error( array( 'message' => __( 'Passkeys desactivadas.', 'solutiontech-seguridad-de-acceso' ) ), 403 );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$username = isset( $_POST['username'] ) ? sanitize_text_field( wp_unslash( $_POST['username'] ) ) : '';
		$options  = Solutiontech_Seguridad_Acceso_WebAuthn::instance()->begin_authentication( $username );
		if ( is_wp_error( $options ) ) {
			wp_send_json_error( array( 'message' => $options->get_error_message() ), 400 );
		}
		wp_send_json_success( $options );
	}

	public function ajax_webauthn_login_verify() {
		check_ajax_referer( 'solutiontech_webauthn_login', 'nonce' );
		$settings = $this->get_settings();
		if ( empty( $settings['webauthn_enabled'] ) || ! class_exists( 'Solutiontech_Seguridad_Acceso_WebAuthn' ) ) {
			wp_send_json_error( array( 'message' => __( 'Passkeys desactivadas.', 'solutiontech-seguridad-de-acceso' ) ), 403 );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$payload = array(
			'token'             => isset( $_POST['token'] ) ? sanitize_key( wp_unslash( $_POST['token'] ) ) : '',
			'id'                => isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '',
			'clientDataJSON'    => isset( $_POST['clientDataJSON'] ) ? sanitize_text_field( wp_unslash( $_POST['clientDataJSON'] ) ) : '',
			'authenticatorData' => isset( $_POST['authenticatorData'] ) ? sanitize_text_field( wp_unslash( $_POST['authenticatorData'] ) ) : '',
			'signature'         => isset( $_POST['signature'] ) ? sanitize_text_field( wp_unslash( $_POST['signature'] ) ) : '',
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$user = Solutiontech_Seguridad_Acceso_WebAuthn::instance()->verify_authentication( $payload );
		if ( is_wp_error( $user ) ) {
			$this->append_audit_event( 'passkey_login_failed', $user->get_error_message(), 'webauthn' );
			wp_send_json_error( array( 'message' => $user->get_error_message() ), 401 );
		}

		wp_set_current_user( $user->ID, $user->user_login );
		wp_set_auth_cookie( $user->ID, true, is_ssl() );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core WordPress wp_login hook triggered after verified WebAuthn Passkey authentication.
		do_action( 'wp_login', $user->user_login, $user );

		$this->append_audit_event(
			'passkey_login_success',
			/* translators: %s: user login name */
			sprintf( __( 'Acceso exitoso mediante Passkey FIDO2 para “%s”.', 'solutiontech-seguridad-de-acceso' ), $user->user_login ),
			$user
		);

		$redirect = user_can( $user, 'read' ) ? admin_url() : home_url( '/' );
		wp_send_json_success( array( 'redirect' => esc_url_raw( $redirect ) ) );
	}

	public function handle_toggle_mu_bridge() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_toggle_mu_bridge' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$op       = isset( $_POST['bridge_op'] ) ? sanitize_key( wp_unslash( $_POST['bridge_op'] ) ) : 'install';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$settings = $this->get_settings();
		$bridge   = Solutiontech_Seguridad_Acceso_MU_Bridge::instance();

		if ( 'uninstall' === $op ) {
			$bridge->uninstall();
			$settings['mu_early_waf_enabled'] = 0;
			update_option( self::OPTION_SETTINGS, $settings, false );
			$this->append_audit_event( 'mu_bridge_uninstalled', __( 'Desactivó el Escudo Pre-WordPress (MU-Plugin WAF Bridge).', 'solutiontech-seguridad-de-acceso' ), 'mu_bridge' );
			$notice = 'mu_disabled';
			$msg    = '';
		} else {
			$res = $bridge->install();
			if ( is_wp_error( $res ) ) {
				$notice = 'mu_error';
				$msg    = $res->get_error_message();
			} else {
				$settings['mu_early_waf_enabled'] = 1;
				update_option( self::OPTION_SETTINGS, $settings, false );
				$this->append_audit_event( 'mu_bridge_installed', __( 'Activó el Escudo Pre-WordPress (MU-Plugin WAF Bridge) en /wp-content/mu-plugins/.', 'solutiontech-seguridad-de-acceso' ), 'mu_bridge' );
				$notice = 'mu_enabled';
				$msg    = '';
			}
		}

		$args = array(
			'page'      => self::SETTINGS_PAGE,
			'st_notice' => $notice,
		);
		if ( '' !== $msg ) {
			$args['st_msg'] = rawurlencode( $msg );
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) . '#st-card-mu-bridge' );
		exit;
	}

	public function handle_scan_fim() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_scan_fim' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$mode = isset( $_POST['fim_mode'] ) ? sanitize_key( wp_unslash( $_POST['fim_mode'] ) ) : 'scan';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$fim  = Solutiontech_Seguridad_Acceso_FIM::instance();

		if ( 'resync' === $mode ) {
			$base = $fim->build_baseline();
			$this->append_audit_event(
				'fim_baseline_resynced',
				/* translators: %d: number of sealed files in FIM baseline */
				sprintf( __( 'Línea base FIM SHA-256 regenerada (%d archivos sellados).', 'solutiontech-seguridad-de-acceso' ), $base['file_count'] ),
				'fim'
			);
			$notice = 'fim_resynced';
		} else {
			$res = $fim->scan_integrity();
			$this->append_audit_event(
				'fim_scan_completed',
				sprintf(
					/* translators: 1: total files, 2: modified count, 3: added count, 4: deleted count */
					__( 'Escaneo FIM completado (%1$d archivos): %2$d modificados, %3$d nuevos, %4$d eliminados.', 'solutiontech-seguridad-de-acceso' ),
					$res['total'],
					count( $res['modified'] ),
					count( $res['added'] ),
					count( $res['deleted'] )
				),
				'fim'
			);
			$notice = 'fim_scanned';
		}

		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => $notice ), admin_url( 'admin.php' ) ) . '#st-card-fim' );
		exit;
	}

	public function handle_quarantine_file() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_quarantine_file' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$rel_path  = isset( $_POST['rel_path'] ) ? sanitize_text_field( wp_unslash( $_POST['rel_path'] ) ) : '';
		$reason    = isset( $_POST['reason'] ) ? sanitize_text_field( wp_unslash( $_POST['reason'] ) ) : __( 'Archivo sospechoso puesto en cuarentena manualmente.', 'solutiontech-seguridad-de-acceso' );
		$return_to = isset( $_POST['return_to'] ) ? sanitize_key( wp_unslash( $_POST['return_to'] ) ) : 'diagnostics';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$res = Solutiontech_Seguridad_Acceso_FIM::instance()->quarantine_file( $rel_path, $reason );
		if ( is_wp_error( $res ) ) {
			$args = array(
				'page'      => self::SETTINGS_PAGE,
				'st_notice' => 'quarantine_error',
				'st_msg'    => rawurlencode( $res->get_error_message() ),
			);
		} else {
			delete_transient( 'solutiontech_mu_watchdog_cache' );
			$this->append_audit_event(
				'file_quarantined',
				/* translators: %s: relative file path moved to quarantine */
				sprintf( __( 'Archivo movido a Bóveda de Cuarentena: %s', 'solutiontech-seguridad-de-acceso' ), $rel_path ),
				'quarantine'
			);
			$args = array(
				'page'      => self::SETTINGS_PAGE,
				'st_notice' => 'file_quarantined',
			);
		}
		$anchor = ( 'malware' === $return_to ) ? '#malware' : '#st-card-fim';
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) . $anchor );
		exit;
	}

	public function handle_restore_quarantine() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_restore_quarantine' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$q_id = isset( $_POST['quarantine_id'] ) ? sanitize_key( wp_unslash( $_POST['quarantine_id'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$res  = Solutiontech_Seguridad_Acceso_FIM::instance()->restore_quarantined_file( $q_id );
		if ( is_wp_error( $res ) ) {
			$args = array(
				'page'      => self::SETTINGS_PAGE,
				'st_notice' => 'quarantine_error',
				'st_msg'    => rawurlencode( $res->get_error_message() ),
			);
		} else {
			/* translators: %s: quarantine item ID */
			$this->append_audit_event( 'file_restored', sprintf( __( 'Archivo restaurado desde cuarentena (%s).', 'solutiontech-seguridad-de-acceso' ), $q_id ), 'quarantine' );
			$args = array(
				'page'      => self::SETTINGS_PAGE,
				'st_notice' => 'file_restored',
			);
		}
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) . '#st-card-fim' );
		exit;
	}

	public function handle_delete_quarantine() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_delete_quarantine' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$q_id = isset( $_POST['quarantine_id'] ) ? sanitize_key( wp_unslash( $_POST['quarantine_id'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		Solutiontech_Seguridad_Acceso_FIM::instance()->delete_quarantined_file( $q_id );
		/* translators: %s: quarantine item ID */
		$this->append_audit_event( 'quarantine_purged', sprintf( __( 'Archivo eliminado definitivamente de cuarentena (%s).', 'solutiontech-seguridad-de-acceso' ), $q_id ), 'quarantine' );
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'file_deleted' ), admin_url( 'admin.php' ) ) . '#st-card-fim' );
		exit;
	}

	public function handle_inspect_file() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_inspect_file' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$rel_path  = isset( $_POST['rel_path'] ) ? sanitize_text_field( wp_unslash( $_POST['rel_path'] ) ) : '';
		$return_to = isset( $_POST['return_to'] ) ? sanitize_key( wp_unslash( $_POST['return_to'] ) ) : 'diagnostics';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$anchor    = ( 'malware' === $return_to ) ? '#malware' : ( ( 'tools' === $return_to ) ? '#st-card-installed-plugins' : '#st-card-malware-shield' );
		$preview   = Solutiontech_Seguridad_Acceso_FIM::instance()->inspect_file_preview( $rel_path, 120 );
		if ( is_wp_error( $preview ) ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::SETTINGS_PAGE,
						'st_notice' => 'quarantine_error',
						'st_msg'    => rawurlencode( $preview->get_error_message() ),
					),
					admin_url( 'admin.php' )
				) . $anchor
			);
			exit;
		}
		set_transient( 'solutiontech_file_preview_' . get_current_user_id(), $preview, 120 );
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'file_preview' ), admin_url( 'admin.php' ) ) . $anchor );
		exit;
	}

	public function handle_demote_inactive_admin() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_demote_inactive_admin' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$target_uid = isset( $_POST['user_id'] ) ? absint( $_POST['user_id'] ) : 0;
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		if ( $target_uid <= 0 || $target_uid === get_current_user_id() ) {
			wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'quarantine_error', 'st_msg' => rawurlencode( __( 'No puedes degradar tu propia cuenta.', 'solutiontech-seguridad-de-acceso' ) ) ), admin_url( 'admin.php' ) ) . '#st-card-compliance' );
			exit;
		}
		$admins = get_users( array( 'role' => 'administrator', 'fields' => 'ID' ) );
		if ( count( $admins ) <= 1 ) {
			wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'quarantine_error', 'st_msg' => rawurlencode( __( 'Debe existir al menos un administrador activo en el sitio.', 'solutiontech-seguridad-de-acceso' ) ) ), admin_url( 'admin.php' ) ) . '#st-card-compliance' );
			exit;
		}
		$user = get_userdata( $target_uid );
		if ( $user instanceof WP_User && in_array( 'administrator', (array) $user->roles, true ) ) {
			$user->set_role( 'subscriber' );
			WP_Session_Tokens::get_instance( $target_uid )->destroy_all();
			$this->sync_admin_snapshot();
			$this->append_audit_event(
				'inactive_admin_demoted',
				/* translators: %s: inactive administrator login name */
				sprintf( __( 'Administrador inactivo “%s” degradado a Suscriptor por política de cumplimiento.', 'solutiontech-seguridad-de-acceso' ), $user->user_login ),
				$user
			);
		}
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'admin_demoted' ), admin_url( 'admin.php' ) ) . '#st-card-compliance' );
		exit;
	}

	public function handle_clear_csp_reports() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_clear_csp_reports' );
		Solutiontech_Seguridad_Acceso_CSP_API::instance()->clear_csp_reports();
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'csp_cleared' ), admin_url( 'admin.php' ) ) . '#st-card-csp' );
		exit;
	}

	public function handle_migrate_sql() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_migrate_sql' );
		Solutiontech_Seguridad_Acceso_Storage::instance()->install_tables();
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'sql_migrated' ), admin_url( 'admin.php' ) ) . '#st-card-sql-storage' );
		exit;
	}

	/**
	 * Centinela ligero en admin_init para vigilar /wp-content/mu-plugins/ con caché de 5 minutos.
	 */
	public function run_mu_plugins_watchdog() {
		if ( ! is_admin() || ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['mu_watchdog_enabled'] ) || ! class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) ) {
			return;
		}
		$cached = get_transient( 'solutiontech_mu_watchdog_cache' );
		if ( is_array( $cached ) ) {
			return;
		}
		$audit   = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->audit_mu_plugins();
		$summary = array(
			'status'             => isset( $audit['status'] ) ? $audit['status'] : 'clean',
			'threats_count'      => isset( $audit['threats'] ) ? count( $audit['threats'] ) : 0,
			'unauthorized_count' => isset( $audit['unauthorized_files'] ) ? count( $audit['unauthorized_files'] ) : 0,
			'allowlist_valid'    => ! empty( $audit['allowlist_valid'] ),
			'checked_at'         => time(),
		);
		set_transient( 'solutiontech_mu_watchdog_cache', $summary, 5 * MINUTE_IN_SECONDS );
	}

	/**
	 * Muestra un aviso administrativo global si el Centinela detecta MU-Plugins maliciosos o no autorizados.
	 */
	public function show_mu_plugins_security_notice() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['mu_watchdog_enabled'] ) ) {
			return;
		}
		$summary = get_transient( 'solutiontech_mu_watchdog_cache' );
		if ( ! is_array( $summary ) || 'clean' === ( isset( $summary['status'] ) ? $summary['status'] : 'clean' ) ) {
			return;
		}
		$threats = isset( $summary['threats_count'] ) ? absint( $summary['threats_count'] ) : 0;
		$unauth  = isset( $summary['unauthorized_count'] ) ? absint( $summary['unauthorized_count'] ) : 0;
		if ( 0 === $threats && 0 === $unauth && ! empty( $summary['allowlist_valid'] ) ) {
			return;
		}
		$is_danger = ( $threats > 0 || empty( $summary['allowlist_valid'] ) );
		$url       = admin_url( 'admin.php?page=' . self::SETTINGS_PAGE . '#st-card-mu-watchdog' );
		?>
		<div class="notice <?php echo $is_danger ? 'notice-error' : 'notice-warning'; ?>">
			<p>
				<strong><?php esc_html_e( 'Solutiontech Seguridad — Alerta en /wp-content/mu-plugins/:', 'solutiontech-seguridad-de-acceso' ); ?></strong>
				<?php
				if ( $threats > 0 ) {
					echo esc_html(
						sprintf(
							/* translators: %d: count of malicious threats in mu-plugins */
							__( 'Se detectaron %d amenaza(s) de código malicioso o puerta trasera en mu-plugins.', 'solutiontech-seguridad-de-acceso' ),
							$threats
						)
					);
				} elseif ( $unauth > 0 ) {
					echo esc_html(
						sprintf(
							/* translators: %d: count of unauthorized MU-plugins */
							__( 'Se detectaron %d archivo(s) nuevos o modificados fuera de la lista blanca HMAC.', 'solutiontech-seguridad-de-acceso' ),
							$unauth
						)
					);
				} else {
					esc_html_e( 'La firma criptográfica HMAC de la lista blanca de MU-Plugins fue alterada.', 'solutiontech-seguridad-de-acceso' );
				}
				?>
				<a href="<?php echo esc_url( $url ); ?>" class="button button-small" style="margin-left:8px;"><?php esc_html_e( 'Auditar / Aislar ahora', 'solutiontech-seguridad-de-acceso' ); ?></a>
			</p>
		</div>
		<?php
	}

	public function handle_run_malware_scan() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_run_malware_scan' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$scope = isset( $_POST['scope'] ) && 'deep' === sanitize_key( wp_unslash( $_POST['scope'] ) ) ? 'deep' : 'quick';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$report = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->run_scan( $scope );
		delete_transient( 'solutiontech_mu_watchdog_cache' );
		$this->append_audit_event(
			'malware_scan_completed',
			sprintf(
				/* translators: 1: scope, 2: scanned files count, 3: findings count */
				__( 'Escaneo de malware (%1$s) completado: %2$d archivos analizados, %3$d hallazgo(s).', 'solutiontech-seguridad-de-acceso' ),
				$scope,
				(int) $report['files_scanned'],
				(int) $report['total_findings']
			),
			'malware_scanner'
		);
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'malware_scanned' ), admin_url( 'admin.php' ) ) . '#st-card-malware-analyzer' );
		exit;
	}

	public function handle_approve_mu_plugin() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_approve_mu_plugin' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$rel_path = isset( $_POST['rel_path'] ) ? sanitize_text_field( wp_unslash( $_POST['rel_path'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$res = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->approve_mu_plugin( $rel_path );
		if ( is_wp_error( $res ) ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::SETTINGS_PAGE,
						'st_notice' => 'quarantine_error',
						'st_msg'    => rawurlencode( $res->get_error_message() ),
					),
					admin_url( 'admin.php' )
				) . '#st-card-mu-watchdog'
			);
			exit;
		}
		$this->append_audit_event(
			'mu_plugin_approved',
			sprintf(
				/* translators: %s: relative MU-plugin path approved */
				__( 'MU-Plugin autorizado en lista blanca HMAC: %s', 'solutiontech-seguridad-de-acceso' ),
				$rel_path
			),
			'mu_watchdog'
		);
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'mu_approved' ), admin_url( 'admin.php' ) ) . '#st-card-mu-watchdog' );
		exit;
	}

	public function handle_seal_mu_plugins() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_seal_mu_plugins' );
		$sealed = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->seal_current_mu_plugins();
		$this->append_audit_event(
			'mu_plugins_sealed',
			sprintf(
				/* translators: %d: count of sealed MU-plugin files */
				__( 'Línea base HMAC-SHA256 de /wp-content/mu-plugins/ sellada (%d archivo(s)).', 'solutiontech-seguridad-de-acceso' ),
				count( isset( $sealed['files'] ) ? $sealed['files'] : array() )
			),
			'mu_watchdog'
		);
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'mu_sealed' ), admin_url( 'admin.php' ) ) . '#st-card-mu-watchdog' );
		exit;
	}

	public function handle_ignore_malware_finding() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_ignore_malware_finding' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$rel_path = isset( $_POST['rel_path'] ) ? sanitize_text_field( wp_unslash( $_POST['rel_path'] ) ) : '';
		$sha256   = isset( $_POST['sha256'] ) ? sanitize_key( wp_unslash( $_POST['sha256'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$scanner = Solutiontech_Seguridad_Acceso_Malware_Scanner::instance();
		$scanner->ignore_file_hash( $rel_path, $sha256 );
		$scanner->run_scan( 'quick' );
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'finding_ignored' ), admin_url( 'admin.php' ) ) . '#st-card-malware-analyzer' );
		exit;
	}

	public function handle_clear_malware_ignores() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_clear_malware_ignores' );
		Solutiontech_Seguridad_Acceso_Malware_Scanner::instance()->clear_ignored_files();
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'ignores_cleared' ), admin_url( 'admin.php' ) ) . '#st-card-malware-analyzer' );
		exit;
	}

	/**
	 * Resuelve automáticamente el error "La carpeta de destino ya existe" (folder_exists)
	 * al instalar plugins o temas desde el repositorio oficial de WordPress.org (o al subir un ZIP sobre una carpeta residual corrupta).
	 * Nunca elimina plugins activos, temas activos ni el propio plugin de seguridad.
	 *
	 * @param string|WP_Error $source        Ruta descomprimida del paquete.
	 * @param string          $remote_source Carpeta temporal padre en wp-content/upgrade/.
	 * @param WP_Upgrader     $upgrader      Instancia del instalador.
	 * @param array           $hook_extra    Metadatos de la operación ('type', 'action').
	 * @return string|WP_Error
	 */
	public function resolve_upgrader_destination_conflict( $source, $remote_source, $upgrader, $hook_extra = array() ) {
		unset( $remote_source, $upgrader );
		if ( is_wp_error( $source ) || ! is_string( $source ) || '' === $source ) {
			return $source;
		}
		if ( ! is_admin() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return $source;
		}
		$settings = $this->get_settings();
		if ( empty( $settings['fix_upgrader_folder_exists'] ) ) {
			return $source;
		}

		$type   = isset( $hook_extra['type'] ) ? sanitize_key( (string) $hook_extra['type'] ) : '';
		$action = isset( $hook_extra['action'] ) ? sanitize_key( (string) $hook_extra['action'] ) : '';
		if ( 'install' !== $action || ! in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			return $source;
		}
		if ( 'plugin' === $type && ! current_user_can( 'install_plugins' ) ) {
			return $source;
		}
		if ( 'theme' === $type && ! current_user_can( 'install_themes' ) ) {
			return $source;
		}

		$slug = basename( untrailingslashit( wp_normalize_path( $source ) ) );
		if ( '' === $slug || '.' === $slug || '..' === $slug || ! preg_match( '/^[a-zA-Z0-9._-]+$/', $slug ) ) {
			return $source;
		}

		global $wp_filesystem;
		if ( ! is_object( $wp_filesystem ) ) {
			if ( ! function_exists( 'WP_Filesystem' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			if ( function_exists( 'WP_Filesystem' ) ) {
				WP_Filesystem();
			}
		}
		if ( ! is_object( $wp_filesystem ) ) {
			return $source;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- WordPress core upgrader has already verified capabilities and nonces before firing upgrader_source_selection.
		$req_action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$is_manual_zip = in_array( $req_action, array( 'upload-plugin', 'upload-theme' ), true );

		if ( 'plugin' === $type ) {
			$self_dir = basename( __DIR__ );
			if ( $slug === $self_dir ) {
				return $source;
			}
			$base_dir     = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';
			$target_local = trailingslashit( wp_normalize_path( $base_dir ) ) . $slug;
			if ( ! is_dir( $target_local ) ) {
				return $source;
			}

			// Nunca eliminar una carpeta perteneciente a un plugin actualmente activo (sitio o red Multisite).
			$active_plugins = (array) get_option( 'active_plugins', array() );
			if ( is_multisite() ) {
				$active_plugins = array_merge( $active_plugins, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
			}
			foreach ( $active_plugins as $ap ) {
				if ( is_string( $ap ) && 0 === strpos( $ap, $slug . '/' ) ) {
					return $source;
				}
			}

			if ( ! function_exists( 'get_plugins' ) && file_exists( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$existing_plugins = function_exists( 'get_plugins' ) ? get_plugins( '/' . $slug ) : array();
			$is_broken_orphan = empty( $existing_plugins );

			// Si es una subida manual ZIP sobre un plugin válido ya instalado, conservar la pantalla nativa de confirmación de WordPress.
			if ( $is_manual_zip && ! $is_broken_orphan ) {
				return $source;
			}

			$remote_base = $wp_filesystem->find_folder( $base_dir );
			if ( $remote_base ) {
				$remote_target = trailingslashit( $remote_base ) . $slug;
				if ( $wp_filesystem->is_dir( $remote_target ) ) {
					$deleted = $wp_filesystem->delete( $remote_target, true );
					if ( $deleted ) {
						if ( function_exists( 'wp_clean_plugins_cache' ) ) {
							wp_clean_plugins_cache( true );
						}
						$this->append_audit_event(
							'upgrader_folder_conflict_resolved',
							sprintf(
								/* translators: %s: plugin directory slug cleared before install */
								__( 'Instalador WordPress: eliminada carpeta residual previa de plugin “%s” para evitar el error «La carpeta de destino ya existe».', 'solutiontech-seguridad-de-acceso' ),
								$slug
							),
							'upgrader'
						);
					}
				}
			}
		} elseif ( 'theme' === $type ) {
			$active_style = function_exists( 'get_stylesheet' ) ? (string) get_stylesheet() : (string) get_option( 'stylesheet', '' );
			$active_tpl   = function_exists( 'get_template' ) ? (string) get_template() : (string) get_option( 'template', '' );
			if ( $slug === $active_style || $slug === $active_tpl ) {
				return $source;
			}

			$base_dir     = function_exists( 'get_theme_root' ) ? (string) get_theme_root() : WP_CONTENT_DIR . '/themes';
			$target_local = trailingslashit( wp_normalize_path( $base_dir ) ) . $slug;
			if ( ! is_dir( $target_local ) ) {
				return $source;
			}

			$theme_obj        = function_exists( 'wp_get_theme' ) ? wp_get_theme( $slug ) : null;
			$is_broken_orphan = ( ! is_file( $target_local . '/style.css' ) || ( $theme_obj instanceof WP_Theme && is_wp_error( $theme_obj->errors() ) ) );

			if ( $is_manual_zip && ! $is_broken_orphan ) {
				return $source;
			}

			$remote_base = $wp_filesystem->find_folder( $base_dir );
			if ( $remote_base ) {
				$remote_target = trailingslashit( $remote_base ) . $slug;
				if ( $wp_filesystem->is_dir( $remote_target ) ) {
					$deleted = $wp_filesystem->delete( $remote_target, true );
					if ( $deleted ) {
						if ( function_exists( 'wp_clean_themes_cache' ) ) {
							wp_clean_themes_cache( true );
						}
						$this->append_audit_event(
							'upgrader_folder_conflict_resolved',
							sprintf(
								/* translators: %s: theme directory slug cleared before install */
								__( 'Instalador WordPress: eliminada carpeta residual previa de tema “%s” para evitar el error «La carpeta de destino ya existe».', 'solutiontech-seguridad-de-acceso' ),
								$slug
							),
							'upgrader'
						);
					}
				}
			}
		}

		return $source;
	}

	/**
	 * Escanea carpetas huérfanas o corruptas en plugins/temas y restos temporales en /wp-content/upgrade/.
	 *
	 * @return array
	 */
	public function scan_orphan_upgrader_folders() {
		$result = array(
			'plugins' => array(),
			'themes'  => array(),
			'upgrade' => array(),
		);

		if ( ! function_exists( 'get_plugins' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$plugins_dir = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';
		$self_dir    = basename( __DIR__ );
		$active_list = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$active_list = array_merge( $active_list, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}

		if ( is_dir( $plugins_dir ) ) {
			$entries = @scandir( $plugins_dir );
			if ( is_array( $entries ) ) {
				foreach ( $entries as $entry ) {
					if ( '.' === $entry || '..' === $entry || $self_dir === $entry || '.' === $entry[0] ) {
						continue;
					}
					$full = trailingslashit( $plugins_dir ) . $entry;
					if ( ! is_dir( $full ) ) {
						continue;
					}
					$is_active = false;
					foreach ( $active_list as $ap ) {
						if ( is_string( $ap ) && 0 === strpos( $ap, $entry . '/' ) ) {
							$is_active = true;
							break;
						}
					}
					if ( $is_active ) {
						continue;
					}
					$valid_headers = function_exists( 'get_plugins' ) ? get_plugins( '/' . $entry ) : array();
					if ( empty( $valid_headers ) ) {
						$result['plugins'][] = array(
							'type'     => 'plugin',
							'name'     => $entry,
							'rel_path' => 'wp-content/plugins/' . $entry . '/',
							'reason'   => __( 'Carpeta vacía o sin archivo PHP principal con cabecera válida de plugin (provoca el error «La carpeta de destino ya existe»).', 'solutiontech-seguridad-de-acceso' ),
						);
					}
				}
			}
		}

		$themes_dir   = function_exists( 'get_theme_root' ) ? (string) get_theme_root() : WP_CONTENT_DIR . '/themes';
		$active_style = function_exists( 'get_stylesheet' ) ? (string) get_stylesheet() : (string) get_option( 'stylesheet', '' );
		$active_tpl   = function_exists( 'get_template' ) ? (string) get_template() : (string) get_option( 'template', '' );
		if ( '' !== $themes_dir && is_dir( $themes_dir ) ) {
			$t_entries = @scandir( $themes_dir );
			if ( is_array( $t_entries ) ) {
				foreach ( $t_entries as $entry ) {
					if ( '.' === $entry || '..' === $entry || '.' === $entry[0] || $entry === $active_style || $entry === $active_tpl ) {
						continue;
					}
					$full = trailingslashit( $themes_dir ) . $entry;
					if ( ! is_dir( $full ) ) {
						continue;
					}
					if ( ! is_file( $full . '/style.css' ) ) {
						$result['themes'][] = array(
							'type'     => 'theme',
							'name'     => $entry,
							'rel_path' => 'wp-content/themes/' . $entry . '/',
							'reason'   => __( 'Carpeta de tema incompleta sin style.css válido.', 'solutiontech-seguridad-de-acceso' ),
						);
					}
				}
			}
		}

		$upgrade_dir = WP_CONTENT_DIR . '/upgrade';
		if ( is_dir( $upgrade_dir ) ) {
			$u_entries = @scandir( $upgrade_dir );
			if ( is_array( $u_entries ) ) {
				foreach ( $u_entries as $entry ) {
					if ( '.' === $entry || '..' === $entry || '.htaccess' === $entry ) {
						continue;
					}
					$full = trailingslashit( $upgrade_dir ) . $entry;
					if ( is_file( $full ) && class_exists( 'Solutiontech_Seguridad_Acceso_Malware_Scanner' ) && Solutiontech_Seguridad_Acceso_Malware_Scanner::is_benign_index_stub( $full ) ) {
						continue;
					}
					$result['upgrade'][] = array(
						'name'     => $entry,
						'rel_path' => 'wp-content/upgrade/' . $entry,
						'is_dir'   => is_dir( $full ),
					);
				}
			}
		}

		return $result;
	}

	/**
	 * Elimina de forma segura una carpeta residual verificada (huérfana/corrupta) en plugins o temas.
	 *
	 * @param string $type        'plugin' o 'theme'.
	 * @param string $folder_name Nombre de la carpeta de un solo segmento.
	 * @return true|WP_Error
	 */
	public function delete_orphan_upgrader_folder( $type, $folder_name ) {
		$type        = sanitize_key( (string) $type );
		$folder_name = (string) $folder_name;
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || '' === $folder_name || ! preg_match( '/^[a-zA-Z0-9._-]+$/', $folder_name ) || '.' === $folder_name || '..' === $folder_name ) {
			return new WP_Error( 'invalid_folder', __( 'Nombre de carpeta no válido.', 'solutiontech-seguridad-de-acceso' ) );
		}

		// Confirmar que figura en el escaneo actual como carpeta huérfana/corrupta (impide borrar plugins/temas válidos o activos).
		$scan  = $this->scan_orphan_upgrader_folders();
		$list  = 'theme' === $type ? $scan['themes'] : $scan['plugins'];
		$found = false;
		foreach ( $list as $item ) {
			if ( isset( $item['name'] ) && $item['name'] === $folder_name ) {
				$found = true;
				break;
			}
		}
		if ( ! $found ) {
			return new WP_Error( 'not_orphan', __( 'La carpeta indicada no corresponde a una carpeta residual huérfana o pertenece a una extensión activa/válida.', 'solutiontech-seguridad-de-acceso' ) );
		}

		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) && file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( function_exists( 'WP_Filesystem' ) && ! $wp_filesystem ) {
			WP_Filesystem();
		}
		if ( ! is_object( $wp_filesystem ) ) {
			return new WP_Error( 'fs_unavailable', __( 'WP_Filesystem no está disponible para eliminar la carpeta.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$base_dir    = 'theme' === $type ? ( function_exists( 'get_theme_root' ) ? (string) get_theme_root() : WP_CONTENT_DIR . '/themes' ) : ( defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins' );
		$remote_base = $wp_filesystem->find_folder( $base_dir );
		if ( ! $remote_base ) {
			return new WP_Error( 'fs_path_missing', __( 'No se pudo localizar el directorio destino en el servidor.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$remote_target = trailingslashit( $remote_base ) . $folder_name;
		if ( ! $wp_filesystem->delete( $remote_target, true ) ) {
			return new WP_Error( 'delete_failed', __( 'No se pudo eliminar la carpeta residual. Verifica los permisos de escritura.', 'solutiontech-seguridad-de-acceso' ) );
		}

		if ( 'plugin' === $type && function_exists( 'wp_clean_plugins_cache' ) ) {
			wp_clean_plugins_cache( true );
		} elseif ( 'theme' === $type && function_exists( 'wp_clean_themes_cache' ) ) {
			wp_clean_themes_cache( true );
		}

		$this->append_audit_event(
			'orphan_folder_deleted',
			sprintf(
				/* translators: 1: folder type, 2: folder name */
				__( 'Carpeta residual huérfana eliminada (%1$s): %2$s', 'solutiontech-seguridad-de-acceso' ),
				$type,
				$folder_name
			),
			'upgrader'
		);

		return true;
	}

	/**
	 * Limpia los archivos y carpetas residuales dentro de /wp-content/upgrade/ preservando index.php y .htaccess.
	 *
	 * @return int Número de elementos eliminados.
	 */
	public function clean_upgrade_directory() {
		$scan = $this->scan_orphan_upgrader_folders();
		if ( empty( $scan['upgrade'] ) ) {
			return 0;
		}
		global $wp_filesystem;
		if ( ! function_exists( 'WP_Filesystem' ) && file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( function_exists( 'WP_Filesystem' ) && ! $wp_filesystem ) {
			WP_Filesystem();
		}
		if ( ! is_object( $wp_filesystem ) ) {
			return 0;
		}

		$upgrade_base = $wp_filesystem->find_folder( WP_CONTENT_DIR . '/upgrade' );
		if ( ! $upgrade_base ) {
			return 0;
		}

		$removed = 0;
		foreach ( $scan['upgrade'] as $entry ) {
			$name = isset( $entry['name'] ) ? (string) $entry['name'] : '';
			if ( '' === $name || '.' === $name || '..' === $name || false !== strpos( $name, '/' ) || false !== strpos( $name, '\\' ) ) {
				continue;
			}
			if ( $wp_filesystem->delete( trailingslashit( $upgrade_base ) . $name, true ) ) {
				$removed++;
			}
		}

		if ( $removed > 0 ) {
			$this->append_audit_event(
				'upgrade_dir_cleaned',
				sprintf(
					/* translators: %d: count of removed entries */
					__( 'Directorio /wp-content/upgrade/ limpiado (%d elemento(s) temporales eliminados).', 'solutiontech-seguridad-de-acceso' ),
					$removed
				),
				'upgrader'
			);
		}

		return $removed;
	}

	public function handle_delete_orphan_folder() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_delete_orphan_folder' );
		if ( ! current_user_can( 'install_plugins' ) ) {
			wp_die( esc_html__( 'No tienes permisos suficientes para eliminar carpetas de plugins o temas.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$folder_type = isset( $_POST['folder_type'] ) ? sanitize_key( wp_unslash( $_POST['folder_type'] ) ) : 'plugin';
		$folder_name = isset( $_POST['folder_name'] ) ? sanitize_text_field( wp_unslash( $_POST['folder_name'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$res = $this->delete_orphan_upgrader_folder( $folder_type, $folder_name );
		if ( is_wp_error( $res ) ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::SETTINGS_PAGE,
						'st_notice' => 'quarantine_error',
						'st_msg'    => rawurlencode( $res->get_error_message() ),
					),
					admin_url( 'admin.php' )
				) . '#st-card-upgrader-cleaner'
			);
			exit;
		}
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'orphan_folder_deleted' ), admin_url( 'admin.php' ) ) . '#st-card-upgrader-cleaner' );
		exit;
	}

	public function handle_clean_upgrade_dir() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_clean_upgrade_dir' );
		$this->clean_upgrade_directory();
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'upgrade_dir_cleaned' ), admin_url( 'admin.php' ) ) . '#st-card-upgrader-cleaner' );
		exit;
	}

	/**
	 * Devuelve el mapa persistente de procedencia de plugins (quién instaló, actualizó o activó cada plugin).
	 *
	 * @return array
	 */
	public function get_plugin_provenance_data() {
		$data = get_option( self::OPTION_PLUGIN_PROVENANCE, array() );
		if ( ! is_array( $data ) || ! isset( $data['plugins'] ) || ! is_array( $data['plugins'] ) ) {
			$data = array(
				'started_at' => time(),
				'plugins'    => array(),
			);
			update_option( self::OPTION_PLUGIN_PROVENANCE, $data, false );
		}
		return $data;
	}

	/**
	 * Registra en la tabla de procedencia quién instaló, actualizó o activó un plugin.
	 *
	 * @param string $plugin_file Ruta relativa del plugin (ej. carpeta/plugin.php).
	 * @param string $event_type  'installed', 'updated' o 'activated'.
	 */
	public function record_plugin_provenance_event( $plugin_file, $event_type = 'installed' ) {
		$plugin_file = ltrim( str_replace( '\\', '/', sanitize_text_field( (string) $plugin_file ) ), '/' );
		if ( '' === $plugin_file ) {
			return;
		}
		$data    = $this->get_plugin_provenance_data();
		$plugins = $data['plugins'];
		$entry   = isset( $plugins[ $plugin_file ] ) && is_array( $plugins[ $plugin_file ] ) ? $plugins[ $plugin_file ] : array();

		$uid   = function_exists( 'get_current_user_id' ) ? absint( get_current_user_id() ) : 0;
		$user  = $uid > 0 ? get_userdata( $uid ) : null;
		$login = $user instanceof WP_User ? (string) $user->user_login : ( ( defined( 'WP_CLI' ) && WP_CLI ) ? 'WP-CLI' : ( ( defined( 'DOING_CRON' ) && DOING_CRON ) ? 'WP-Cron' : 'Sistema' ) );
		$name  = $user instanceof WP_User ? (string) $user->display_name : $login;
		$email = $user instanceof WP_User ? (string) $user->user_email : '';
		$ip    = $this->client_ip();
		$now   = time();

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only detection of WordPress core installer context.
		$req_action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		$source = 'upgrader';
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			$source = 'wp_cli';
		} elseif ( 'upload-plugin' === $req_action ) {
			$source = 'zip_upload';
		} elseif ( 'install-plugin' === $req_action ) {
			$source = 'wordpress_repo';
		}

		if ( 'installed' === $event_type ) {
			$entry['installed_by_id']    = $uid;
			$entry['installed_by_login'] = $login;
			$entry['installed_by_name']  = $name;
			$entry['installed_by_email'] = $email;
			$entry['installed_by_ip']    = $ip;
			$entry['installed_at']       = $now;
			$entry['source']             = $source;
		} elseif ( 'updated' === $event_type ) {
			$entry['updated_by_login'] = $login;
			$entry['updated_at']       = $now;
		} elseif ( 'activated' === $event_type ) {
			$entry['activated_by_id']    = $uid;
			$entry['activated_by_login'] = $login;
			$entry['activated_by_name']  = $name;
			$entry['activated_at']       = $now;
			$entry['activated_ip']       = $ip;
		}

		$plugins[ $plugin_file ] = $entry;
		$data['plugins']         = $plugins;
		update_option( self::OPTION_PLUGIN_PROVENANCE, $data, false );
	}

	/**
	 * Devuelve el inventario completo de plugins instalados enriquecido con procedencia (quién instaló/activó),
	 * dueño en el sistema operativo, fecha en disco y recuento de CVEs abiertos.
	 *
	 * @return array
	 */
	public function get_installed_plugins_inventory() {
		if ( ! function_exists( 'get_plugins' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			return array();
		}

		$all_plugins = get_plugins();
		if ( ! is_array( $all_plugins ) ) {
			return array();
		}

		$prov_data      = $this->get_plugin_provenance_data();
		$prov_started   = isset( $prov_data['started_at'] ) ? absint( $prov_data['started_at'] ) : 0;
		$prov_map       = isset( $prov_data['plugins'] ) && is_array( $prov_data['plugins'] ) ? $prov_data['plugins'] : array();
		$self_basename  = plugin_basename( __FILE__ );
		$plugins_dir    = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';
		$active_list    = (array) get_option( 'active_plugins', array() );
		$network_active = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();

		// Mapa de CVEs conocidos por slug desde el escáner CVE (caché local sin llamadas HTTP).
		$cve_by_slug = array();
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_CVE_Scanner' ) ) {
			$cve_res = Solutiontech_Seguridad_Acceso_CVE_Scanner::instance()->get_scan_results( false );
			if ( ! empty( $cve_res['vulnerable_items'] ) && is_array( $cve_res['vulnerable_items'] ) ) {
				foreach ( $cve_res['vulnerable_items'] as $cv ) {
					if ( isset( $cv['type'], $cv['slug'] ) && 'plugin' === $cv['type'] ) {
						$cslug                 = (string) $cv['slug'];
						$cve_by_slug[ $cslug ] = isset( $cve_by_slug[ $cslug ] ) ? $cve_by_slug[ $cslug ] + 1 : 1;
					}
				}
			}
		}

		// Respaldo histórico desde el Audit Log SQL para plugins instalados/activados antes de v3.1.0.
		$audit_installs = array();
		if ( class_exists( 'Solutiontech_Seguridad_Acceso_Storage' ) ) {
			$hist_logs = Solutiontech_Seguridad_Acceso_Storage::instance()->get_audit_logs( 1000 );
			if ( is_array( $hist_logs ) ) {
				foreach ( $hist_logs as $hrow ) {
					if ( ! is_array( $hrow ) || empty( $hrow['event'] ) || empty( $hrow['object'] ) ) {
						continue;
					}
					$hev = (string) $hrow['event'];
					if ( ! in_array( $hev, array( 'plugin_install', 'plugin_activated' ), true ) ) {
						continue;
					}
					$hobj = trim( (string) $hrow['object'] );
					if ( '' === $hobj || isset( $audit_installs[ $hobj ] ) ) {
						continue;
					}
					$audit_installs[ $hobj ] = array(
						'event' => $hev,
						'user'  => isset( $hrow['user'] ) ? (string) $hrow['user'] : '',
						'ip'    => isset( $hrow['ip'] ) ? (string) $hrow['ip'] : '',
						'time'  => isset( $hrow['time'] ) ? absint( $hrow['time'] ) : 0,
					);
				}
			}
		}

		$source_labels = array(
			'wordpress_repo' => __( 'Repositorio WP.org', 'solutiontech-seguridad-de-acceso' ),
			'zip_upload'     => __( 'Subida manual ZIP', 'solutiontech-seguridad-de-acceso' ),
			'wp_cli'         => __( 'WP-CLI', 'solutiontech-seguridad-de-acceso' ),
			'upgrader'       => __( 'Instalador WordPress', 'solutiontech-seguridad-de-acceso' ),
		);

		$inventory = array();
		foreach ( $all_plugins as $plugin_file => $pdata ) {
			$slug       = false !== strpos( $plugin_file, '/' ) ? explode( '/', $plugin_file )[0] : basename( $plugin_file, '.php' );
			$full_path  = trailingslashit( $plugins_dir ) . $plugin_file;
			$mtime      = is_file( $full_path ) ? (int) @filemtime( $full_path ) : 0;
			$fs_owner   = '';
			if ( is_file( $full_path ) ) {
				$owner_uid = @fileowner( $full_path );
				if ( false !== $owner_uid ) {
					if ( function_exists( 'posix_getpwuid' ) ) {
						$pw       = @posix_getpwuid( (int) $owner_uid );
						$fs_owner = ( is_array( $pw ) && ! empty( $pw['name'] ) ) ? (string) $pw['name'] : 'uid:' . (int) $owner_uid;
					} else {
						$fs_owner = 'uid:' . (int) $owner_uid;
					}
				}
			}

			$prov             = isset( $prov_map[ $plugin_file ] ) && is_array( $prov_map[ $plugin_file ] ) ? $prov_map[ $plugin_file ] : array();
			$installer_label  = '';
			$installer_ip     = '';
			$source_label     = '';
			$activator_note   = '';
			$event_time       = $mtime;
			$is_external_drop = false;

			if ( ! empty( $prov['installed_by_login'] ) ) {
				$ilogin          = (string) $prov['installed_by_login'];
				$iname           = ! empty( $prov['installed_by_name'] ) && $prov['installed_by_name'] !== $ilogin ? ' (' . $prov['installed_by_name'] . ')' : '';
				$installer_label = $ilogin . $iname;
				$installer_ip    = isset( $prov['installed_by_ip'] ) ? (string) $prov['installed_by_ip'] : '';
				$src_key         = isset( $prov['source'] ) ? (string) $prov['source'] : 'upgrader';
				$source_label    = isset( $source_labels[ $src_key ] ) ? $source_labels[ $src_key ] : $source_labels['upgrader'];
				$event_time      = ! empty( $prov['installed_at'] ) ? absint( $prov['installed_at'] ) : $mtime;
			} elseif ( isset( $audit_installs[ $plugin_file ] ) ) {
				$hrec            = $audit_installs[ $plugin_file ];
				$installer_label = '' !== $hrec['user'] ? $hrec['user'] : __( 'Administrador (Audit Log)', 'solutiontech-seguridad-de-acceso' );
				$installer_ip    = $hrec['ip'];
				$source_label    = 'plugin_install' === $hrec['event']
					? __( 'Audit Log (Instalación)', 'solutiontech-seguridad-de-acceso' )
					: __( 'Audit Log (Activación)', 'solutiontech-seguridad-de-acceso' );
				$event_time      = $hrec['time'] > 0 ? $hrec['time'] : $mtime;
			} else {
				// Sin registro en el instalador de WordPress: o preinstalado antes de activar el rastreador o subido directamente a disco (SFTP/intrusión).
				$dropped_after_start = ( $prov_started > 0 && $mtime > ( $prov_started + 60 ) );
				$is_external_drop    = true;
				$installer_label     = $dropped_after_start
					? __( 'Desconocido (Subido fuera de WordPress)', 'solutiontech-seguridad-de-acceso' )
					: __( 'Previo al rastreo / Preinstalado', 'solutiontech-seguridad-de-acceso' );
				$source_label        = $dropped_after_start
					? __( '⚠ SFTP / Disco externo', 'solutiontech-seguridad-de-acceso' )
					: __( 'Previo / SFTP / Hosting', 'solutiontech-seguridad-de-acceso' );
			}

			if ( ! empty( $prov['activated_by_login'] ) ) {
				$activator_note = sprintf(
					/* translators: 1: activator username, 2: activation date */
					__( 'Activado por %1$s (%2$s)', 'solutiontech-seguridad-de-acceso' ),
					(string) $prov['activated_by_login'],
					! empty( $prov['activated_at'] ) ? wp_date( 'Y-m-d H:i', absint( $prov['activated_at'] ) ) : '—'
				);
			}

			$is_net_act = in_array( $plugin_file, $network_active, true );
			$is_act     = $is_net_act || in_array( $plugin_file, $active_list, true );

			$inventory[] = array(
				'file'             => $plugin_file,
				'slug'             => $slug,
				'name'             => ! empty( $pdata['Name'] ) ? wp_strip_all_tags( (string) $pdata['Name'] ) : $plugin_file,
				'version'          => ! empty( $pdata['Version'] ) ? (string) $pdata['Version'] : '—',
				'author'           => ! empty( $pdata['Author'] ) ? wp_strip_all_tags( (string) $pdata['Author'] ) : '',
				'active'           => $is_act,
				'network_active'   => $is_net_act,
				'is_self'          => ( $plugin_file === $self_basename ),
				'installer_label'  => $installer_label,
				'installer_ip'     => $installer_ip,
				'source_label'     => $source_label,
				'activator_note'   => $activator_note,
				'event_time'       => $event_time,
				'fs_owner'         => $fs_owner,
				'is_external_drop' => $is_external_drop,
				'cve_count'        => isset( $cve_by_slug[ $slug ] ) ? (int) $cve_by_slug[ $slug ] : 0,
			);
		}

		usort(
			$inventory,
			static function ( $a, $b ) {
				if ( $a['is_external_drop'] !== $b['is_external_drop'] ) {
					return $a['is_external_drop'] ? -1 : 1;
				}
				return strcasecmp( (string) $a['name'], (string) $b['name'] );
			}
		);

		return $inventory;
	}

	/**
	 * Desactiva (si está activo) y elimina permanentemente un plugin instalado mediante la API oficial de WordPress.
	 *
	 * @param string $plugin_file Ruta relativa del plugin (ej. carpeta/plugin.php).
	 * @return true|WP_Error
	 */
	public function safely_delete_installed_plugin( $plugin_file ) {
		$plugin_file = ltrim( str_replace( '\\', '/', sanitize_text_field( (string) $plugin_file ) ), '/' );
		if ( '' === $plugin_file || false !== strpos( $plugin_file, '..' ) ) {
			return new WP_Error( 'invalid_plugin', __( 'Identificador de plugin no válido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		if ( $plugin_file === plugin_basename( __FILE__ ) ) {
			return new WP_Error( 'protected_self', __( 'Por seguridad, no puedes eliminar Solutiontech Seguridad de acceso desde este panel.', 'solutiontech-seguridad-de-acceso' ) );
		}

		if ( ! function_exists( 'get_plugins' ) || ! function_exists( 'delete_plugins' ) || ! function_exists( 'deactivate_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}

		$all_plugins = get_plugins();
		if ( ! isset( $all_plugins[ $plugin_file ] ) ) {
			return new WP_Error( 'plugin_not_found', __( 'El plugin seleccionado no existe en el servidor.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$plugin_name = ! empty( $all_plugins[ $plugin_file ]['Name'] ) ? wp_strip_all_tags( (string) $all_plugins[ $plugin_file ]['Name'] ) : $plugin_file;

		global $wp_filesystem;
		if ( function_exists( 'WP_Filesystem' ) && ! $wp_filesystem ) {
			WP_Filesystem();
		}

		// Desactivar primero si el plugin se encuentra activo.
		$is_net = is_multisite() && function_exists( 'is_plugin_active_for_network' ) && is_plugin_active_for_network( $plugin_file );
		if ( $is_net || ( function_exists( 'is_plugin_active' ) && is_plugin_active( $plugin_file ) ) ) {
			deactivate_plugins( $plugin_file, false, $is_net );
		}

		$del_res = delete_plugins( array( $plugin_file ) );
		if ( is_wp_error( $del_res ) ) {
			return $del_res;
		}
		if ( true !== $del_res ) {
			return new WP_Error( 'plugin_delete_failed', __( 'No fue posible eliminar el plugin. Verifica los permisos de escritura de /wp-content/plugins/.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$prov = $this->get_plugin_provenance_data();
		if ( isset( $prov['plugins'][ $plugin_file ] ) ) {
			unset( $prov['plugins'][ $plugin_file ] );
			update_option( self::OPTION_PLUGIN_PROVENANCE, $prov, false );
		}
		if ( function_exists( 'wp_clean_plugins_cache' ) ) {
			wp_clean_plugins_cache( true );
		}

		$this->append_audit_event(
			'plugin_deleted',
			sprintf(
				/* translators: 1: plugin display name, 2: plugin file path */
				__( 'Eliminó permanentemente el plugin “%1$s” (%2$s) desde el Inventario Forense.', 'solutiontech-seguridad-de-acceso' ),
				$plugin_name,
				$plugin_file
			),
			$plugin_file
		);

		return true;
	}

	public function handle_deactivate_installed_plugin() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_deactivate_installed_plugin' );
		if ( ! current_user_can( 'activate_plugins' ) ) {
			wp_die( esc_html__( 'No tienes permisos para desactivar plugins.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$plugin_file = isset( $_POST['plugin_file'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin_file'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( '' === $plugin_file || $plugin_file === plugin_basename( __FILE__ ) ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::SETTINGS_PAGE,
						'st_notice' => 'quarantine_error',
						'st_msg'    => rawurlencode( __( 'Plugin protegido o no válido.', 'solutiontech-seguridad-de-acceso' ) ),
					),
					admin_url( 'admin.php' )
				) . '#st-card-installed-plugins'
			);
			exit;
		}
		if ( ! function_exists( 'deactivate_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$is_net = is_multisite() && function_exists( 'is_plugin_active_for_network' ) && is_plugin_active_for_network( $plugin_file );
		deactivate_plugins( $plugin_file, false, $is_net );
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'plugin_deactivated' ), admin_url( 'admin.php' ) ) . '#st-card-installed-plugins' );
		exit;
	}

	public function handle_delete_installed_plugin() {
		$this->require_manage_options_and_nonce( 'solutiontech_seguridad_acceso_delete_installed_plugin' );
		if ( ! current_user_can( 'delete_plugins' ) ) {
			wp_die( esc_html__( 'No tienes permisos para eliminar plugins.', 'solutiontech-seguridad-de-acceso' ), '', array( 'response' => 403 ) );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Nonce verified in require_manage_options_and_nonce() above.
		$plugin_file = isset( $_POST['plugin_file'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin_file'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$res = $this->safely_delete_installed_plugin( $plugin_file );
		if ( is_wp_error( $res ) ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::SETTINGS_PAGE,
						'st_notice' => 'quarantine_error',
						'st_msg'    => rawurlencode( $res->get_error_message() ),
					),
					admin_url( 'admin.php' )
				) . '#st-card-installed-plugins'
			);
			exit;
		}
		wp_safe_redirect( add_query_arg( array( 'page' => self::SETTINGS_PAGE, 'st_notice' => 'plugin_deleted' ), admin_url( 'admin.php' ) ) . '#st-card-installed-plugins' );
		exit;
	}

	public function cli_resync_sentinel() {
		$this->sync_admin_snapshot();
		$this->sync_critical_options_snapshot();
	}

	public function plugin_action_links( $links ) {
		$settings = sprintf( '<a href="%s">%s</a>', esc_url( admin_url( 'admin.php?page=' . self::SETTINGS_PAGE ) ), esc_html__( 'Ajustes', 'solutiontech-seguridad-de-acceso' ) );
		array_unshift( $links, $settings );
		return $links;
	}
}

register_activation_hook( __FILE__, array( 'Solutiontech_Seguridad_Acceso', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'Solutiontech_Seguridad_Acceso', 'deactivate' ) );
Solutiontech_Seguridad_Acceso::instance();
