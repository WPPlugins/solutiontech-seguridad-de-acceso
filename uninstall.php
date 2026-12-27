<?php
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$solutiontech_seguridad_acceso_delete_site_data = static function () {
	$settings = get_option( 'solutiontech_seguridad_acceso_settings', array() );
	$delete   = ! is_array( $settings ) || ! array_key_exists( 'delete_data_on_uninstall', $settings )
		? true
		: ! empty( $settings['delete_data_on_uninstall'] );

	if ( ! $delete ) {
		return;
	}

	delete_option( 'solutiontech_seguridad_acceso_slug' );
	delete_option( 'solutiontech_seguridad_acceso_settings' );
	delete_option( 'solutiontech_seguridad_acceso_logs' );
	delete_option( 'solutiontech_seguridad_acceso_redirects' );
	delete_option( 'solutiontech_seguridad_acceso_404_logs' );
	delete_option( 'solutiontech_seguridad_acceso_core_integrity' );
	delete_option( 'solutiontech_seguridad_acceso_agency_data' );
	delete_option( 'solutiontech_seguridad_acceso_agency_hub_data' );
	delete_option( 'solutiontech_seguridad_acceso_cve_data' );
	delete_option( 'solutiontech_seguridad_acceso_admin_snapshot' );
	delete_option( 'solutiontech_seguridad_acceso_critical_opts' );
	delete_option( 'solutiontech_seguridad_acceso_db_version' );
	delete_option( 'solutiontech_seguridad_acceso_fim_baseline' );
	delete_option( 'solutiontech_seguridad_acceso_fim_last_scan' );
	delete_option( 'solutiontech_seguridad_acceso_quarantine' );
	delete_option( 'solutiontech_seguridad_acceso_csp_reports' );
	delete_option( 'solutiontech_seguridad_acceso_malware_scan' );
	delete_option( 'solutiontech_seguridad_acceso_mu_allowlist' );
	delete_option( 'solutiontech_seguridad_acceso_malware_ignore' );
	delete_option( 'solutiontech_seguridad_acceso_plugin_provenance' );
	delete_option( 'solutiontech_seguridad_acceso_egress_log' );
	delete_option( 'solutiontech_seguridad_acceso_tamper_pin' );
	delete_option( 'solutiontech_seguridad_acceso_plugin_allowlist' );
	delete_option( 'solutiontech_seguridad_acceso_os_dir_lock' );
	delete_transient( 'solutiontech_seguridad_acceso_cve_results' );
	delete_transient( 'solutiontech_mu_watchdog_cache' );
	delete_transient( 'solutiontech_write_lock_unlocked_until' );
	delete_transient( 'solutiontech_waf_global_cooldown' );
	delete_transient( 'solutiontech_waf_suppressed_count' );
	delete_transient( 'solutiontech_plugin_watchdog_cache' );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_totp_secret', '', true );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_totp_enabled', '', true );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_backup_codes', '', true );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_last_pwd_change', '', true );
	delete_metadata( 'user', 0, 'solutiontech_passkeys', '', true );
	delete_metadata( 'user', 0, 'solutiontech_last_login_at', '', true );
	delete_metadata( 'user', 0, 'st_2fa_totp_secret', '', true );
	delete_metadata( 'user', 0, 'st_2fa_totp_enabled', '', true );
	delete_metadata( 'user', 0, 'st_2fa_backup_codes', '', true );
	delete_metadata( 'user', 0, 'st_last_pwd_change', '', true );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_daily_cleanup' );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_agency_sync' );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_daily_cve_scan' );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_scheduled_report' );

	global $wpdb;
	$audit_table     = $wpdb->prefix . 'st_audit_logs';
	$not_found_table = $wpdb->prefix . 'st_404_logs';
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $audit_table ) );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $not_found_table ) );

	$mu_dir    = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
	$mu_bridge = trailingslashit( $mu_dir ) . 'solutiontech-waf-bridge.php';
	if ( file_exists( $mu_bridge ) ) {
		if ( function_exists( 'wp_delete_file' ) ) {
			wp_delete_file( $mu_bridge );
		} elseif ( wp_is_writable( $mu_bridge ) ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink
			@unlink( $mu_bridge );
		}
	}
};

if ( is_multisite() && function_exists( 'get_sites' ) ) {
	$solutiontech_seguridad_acceso_site_ids = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
	foreach ( $solutiontech_seguridad_acceso_site_ids as $solutiontech_seguridad_acceso_site_id ) {
		switch_to_blog( absint( $solutiontech_seguridad_acceso_site_id ) );
		$solutiontech_seguridad_acceso_delete_site_data();
		restore_current_blog();
	}
} else {
	$solutiontech_seguridad_acceso_delete_site_data();
}
