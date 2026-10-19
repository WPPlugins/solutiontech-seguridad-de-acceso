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
	delete_transient( 'solutiontech_seguridad_acceso_cve_results' );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_totp_secret', '', true );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_totp_enabled', '', true );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_backup_codes', '', true );
	delete_metadata( 'user', 0, 'solutiontech_seguridad_acceso_last_pwd_change', '', true );
	delete_metadata( 'user', 0, 'st_2fa_totp_secret', '', true );
	delete_metadata( 'user', 0, 'st_2fa_totp_enabled', '', true );
	delete_metadata( 'user', 0, 'st_2fa_backup_codes', '', true );
	delete_metadata( 'user', 0, 'st_last_pwd_change', '', true );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_daily_cleanup' );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_agency_sync' );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_daily_cve_scan' );
	wp_clear_scheduled_hook( 'solutiontech_seguridad_acceso_scheduled_report' );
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
