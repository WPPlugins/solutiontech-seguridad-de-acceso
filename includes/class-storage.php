<?php
/**
 * Módulo de Almacenamiento SQL Escalable para Registros de Auditoría y Errores 404.
 *
 * Reemplaza el límite rígido en wp_options mediante tablas personalizadas indexadas
 * manteniendo compatibilidad retroactiva y migración automática sin pérdida de datos.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Storage {

	const DB_VERSION        = '3.0.0';
	const OPTION_DB_VERSION = 'solutiontech_seguridad_acceso_db_version';
	const MAX_SQL_AUDIT_ROWS = 50000;
	const MAX_SQL_404_ROWS   = 10000;

	private static $instance = null;

	/**
	 * Guarda anti-reentrancia durante la creación/migración inicial de tablas SQL.
	 *
	 * @var bool
	 */
	private $is_installing = false;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Devuelve el nombre completo de la tabla de logs de auditoría.
	 *
	 * @return string
	 */
	public function audit_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'st_audit_logs';
	}

	/**
	 * Devuelve el nombre completo de la tabla de errores 404.
	 *
	 * @return string
	 */
	public function not_found_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'st_404_logs';
	}

	/**
	 * Verifica si las tablas SQL personalizadas existen y las crea/migra si es necesario.
	 *
	 * @return bool
	 */
	public function maybe_install_and_migrate() {
		$installed_ver = get_option( self::OPTION_DB_VERSION, '' );
		if ( self::DB_VERSION === $installed_ver && $this->tables_exist() ) {
			return true;
		}
		return $this->install_tables();
	}

	/**
	 * Comprueba la existencia física de ambas tablas en la base de datos.
	 *
	 * @return bool
	 */
	public function tables_exist() {
		global $wpdb;
		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return false;
		}
		$audit_tbl = $this->audit_table_name();
		$nf_tbl    = $this->not_found_table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$r1 = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $audit_tbl ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$r2 = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $nf_tbl ) );
		return ( $r1 === $audit_tbl && $r2 === $nf_tbl );
	}

	/**
	 * Crea las tablas mediante dbDelta() y migra registros heredados de wp_options.
	 *
	 * @return bool
	 */
	public function install_tables() {
		global $wpdb;
		if ( $this->is_installing || ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return false;
		}
		$this->is_installing = true;

		if ( ! function_exists( 'dbDelta' ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/upgrade.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}

		if ( ! function_exists( 'dbDelta' ) ) {
			$this->is_installing = false;
			return false;
		}

		$charset_collate = $wpdb->get_charset_collate();
		$audit_tbl       = $this->audit_table_name();
		$nf_tbl          = $this->not_found_table_name();

		$sql_audit = "CREATE TABLE {$audit_tbl} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			event_time bigint(20) unsigned NOT NULL DEFAULT 0,
			event varchar(64) NOT NULL DEFAULT '',
			username varchar(191) NOT NULL DEFAULT '',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			ip varchar(64) NOT NULL DEFAULT '',
			country varchar(8) NOT NULL DEFAULT '',
			object_ref varchar(191) NOT NULL DEFAULT '',
			details text NOT NULL,
			PRIMARY KEY  (id),
			KEY event_time (event_time),
			KEY event (event),
			KEY ip (ip)
		) {$charset_collate};";

		$sql_404 = "CREATE TABLE {$nf_tbl} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			path_hash char(32) NOT NULL DEFAULT '',
			path varchar(255) NOT NULL DEFAULT '',
			referer varchar(255) NOT NULL DEFAULT '',
			device varchar(64) NOT NULL DEFAULT '',
			hits bigint(20) unsigned NOT NULL DEFAULT 1,
			first_seen bigint(20) unsigned NOT NULL DEFAULT 0,
			last_seen bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			UNIQUE KEY path_hash (path_hash),
			KEY last_seen (last_seen)
		) {$charset_collate};";

		dbDelta( $sql_audit );
		dbDelta( $sql_404 );

		if ( ! $this->tables_exist() ) {
			$this->is_installing = false;
			return false;
		}

		update_option( self::OPTION_DB_VERSION, self::DB_VERSION, false );
		$this->migrate_legacy_options();
		$this->is_installing = false;
		return true;
	}

	/**
	 * Migra una única vez los registros heredados en wp_options hacia las tablas SQL.
	 */
	private function migrate_legacy_options() {
		global $wpdb;
		$audit_tbl = $this->audit_table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$existing_audit = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$audit_tbl}" );
		if ( 0 === $existing_audit ) {
			$legacy_logs = get_option( 'solutiontech_seguridad_acceso_logs', array() );
			if ( is_array( $legacy_logs ) && ! empty( $legacy_logs ) ) {
				foreach ( array_reverse( $legacy_logs ) as $row ) {
					if ( ! is_array( $row ) ) {
						continue;
					}
					$this->insert_audit_event( $row, true );
				}
			}
		}

		$nf_tbl = $this->not_found_table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$existing_nf = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$nf_tbl}" );
		if ( 0 === $existing_nf ) {
			$legacy_404 = get_option( 'solutiontech_seguridad_acceso_404_logs', array() );
			if ( is_array( $legacy_404 ) && ! empty( $legacy_404 ) ) {
				foreach ( $legacy_404 as $entry ) {
					if ( ! is_array( $entry ) || empty( $entry['path'] ) ) {
						continue;
					}
					$this->upsert_404_entry(
						$entry['path'],
						isset( $entry['referer'] ) ? $entry['referer'] : '',
						isset( $entry['device'] ) ? $entry['device'] : '',
						isset( $entry['hits'] ) ? absint( $entry['hits'] ) : 1,
						isset( $entry['first_seen'] ) ? absint( $entry['first_seen'] ) : time(),
						isset( $entry['last_seen'] ) ? absint( $entry['last_seen'] ) : time(),
						true
					);
				}
			}
		}
	}

	/**
	 * Inserta un evento en la tabla SQL de auditoría.
	 *
	 * @param array $entry              Datos del evento.
	 * @param bool  $skip_install_check Evita recursión durante migración inicial.
	 * @return bool
	 */
	public function insert_audit_event( $entry, $skip_install_check = false ) {
		global $wpdb;
		if ( ! is_array( $entry ) || ( ! $skip_install_check && ! $this->maybe_install_and_migrate() ) ) {
			return false;
		}
		$event_val = isset( $entry['event'] ) ? $entry['event'] : ( isset( $entry['code'] ) ? $entry['code'] : 'event' );
		$user_val  = isset( $entry['user'] ) ? $entry['user'] : ( isset( $entry['username'] ) ? $entry['username'] : 'anonymous' );
		$table     = $this->audit_table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$inserted = $wpdb->insert(
			$table,
			array(
				'event_time' => isset( $entry['time'] ) ? absint( $entry['time'] ) : time(),
				'event'      => substr( sanitize_key( (string) $event_val ), 0, 64 ),
				'username'   => substr( sanitize_text_field( (string) $user_val ), 0, 191 ),
				'user_id'    => isset( $entry['user_id'] ) ? absint( $entry['user_id'] ) : 0,
				'ip'         => substr( sanitize_text_field( isset( $entry['ip'] ) ? $entry['ip'] : '' ), 0, 64 ),
				'country'    => substr( sanitize_text_field( isset( $entry['country'] ) ? $entry['country'] : '' ), 0, 8 ),
				'object_ref' => substr( sanitize_text_field( isset( $entry['object'] ) ? $entry['object'] : '' ), 0, 191 ),
				'details'    => sanitize_text_field( isset( $entry['details'] ) ? $entry['details'] : '' ),
			),
			array( '%d', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
		);
		return false !== $inserted;
	}

	/**
	 * Recupera eventos de auditoría ordenados del más reciente al más antiguo.
	 *
	 * @param int      $limit      Límite de filas a devolver.
	 * @param int      $since_time Timestamp mínimo opcional.
	 * @param int|null $until_time Timestamp máximo opcional.
	 * @return array
	 */
	public function get_audit_logs( $limit = 500, $since_time = 0, $until_time = null ) {
		global $wpdb;
		if ( ! $this->tables_exist() ) {
			$fallback = get_option( 'solutiontech_seguridad_acceso_logs', array() );
			return is_array( $fallback ) ? array_slice( $fallback, 0, max( 1, absint( $limit ) ) ) : array();
		}

		$table      = $this->audit_table_name();
		$limit      = max( 1, min( self::MAX_SQL_AUDIT_ROWS, absint( $limit ) ) );
		$since_time = absint( $since_time );

		if ( null !== $until_time && $until_time > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, event_time AS `time`, event, username AS `user`, user_id, ip, country, object_ref AS `object`, details FROM {$table} WHERE event_time >= %d AND event_time <= %d ORDER BY event_time DESC, id DESC LIMIT %d",
					$since_time,
					absint( $until_time ),
					$limit
				),
				ARRAY_A
			);
		} elseif ( $since_time > 0 ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, event_time AS `time`, event, username AS `user`, user_id, ip, country, object_ref AS `object`, details FROM {$table} WHERE event_time >= %d ORDER BY event_time DESC, id DESC LIMIT %d",
					$since_time,
					$limit
				),
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, event_time AS `time`, event, username AS `user`, user_id, ip, country, object_ref AS `object`, details FROM {$table} ORDER BY event_time DESC, id DESC LIMIT %d",
					$limit
				),
				ARRAY_A
			);
		}

		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Cuenta el total de eventos almacenados en la tabla SQL de auditoría.
	 *
	 * @return int
	 */
	public function count_audit_logs() {
		global $wpdb;
		if ( ! $this->tables_exist() ) {
			$fallback = get_option( 'solutiontech_seguridad_acceso_logs', array() );
			return is_array( $fallback ) ? count( $fallback ) : 0;
		}
		$table = $this->audit_table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
	}

	/**
	 * Poda registros antiguos según retención en días y tope máximo SQL.
	 *
	 * @param int $retention_days Días de retención.
	 */
	public function prune_audit_logs( $retention_days = 30 ) {
		global $wpdb;
		if ( ! $this->tables_exist() ) {
			return;
		}
		$table  = $this->audit_table_name();
		$days   = max( 1, absint( $retention_days ) );
		$cutoff = time() - ( $days * DAY_IN_SECONDS );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE event_time < %d", $cutoff ) );

		$count = $this->count_audit_logs();
		if ( $count > self::MAX_SQL_AUDIT_ROWS ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$threshold_id = (int) $wpdb->get_var(
				$wpdb->prepare(
					"SELECT id FROM {$table} ORDER BY event_time DESC, id DESC LIMIT 1 OFFSET %d",
					self::MAX_SQL_AUDIT_ROWS - 1
				)
			);
			if ( $threshold_id > 0 ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id < %d", $threshold_id ) );
			}
		}
	}

	/**
	 * Vacía la tabla SQL de auditoría.
	 */
	public function clear_audit_logs() {
		global $wpdb;
		if ( $this->tables_exist() ) {
			$table = $this->audit_table_name();
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( "TRUNCATE TABLE {$table}" );
		}
		delete_option( 'solutiontech_seguridad_acceso_logs' );
	}

	/**
	 * Inserta o incrementa una ruta 404 en la tabla SQL.
	 *
	 * @param string $path
	 * @param string $referer
	 * @param string $device
	 * @param int    $hits
	 * @param int    $first_seen
	 * @param int    $last_seen
	 */
	public function upsert_404_entry( $path, $referer = '', $device = '', $hits = 1, $first_seen = 0, $last_seen = 0, $skip_install_check = false ) {
		global $wpdb;
		if ( ! $skip_install_check && ! $this->maybe_install_and_migrate() ) {
			return;
		}
		$table      = $this->not_found_table_name();
		$path       = substr( sanitize_text_field( (string) $path ), 0, 255 );
		$path_hash  = md5( $path );
		$referer    = substr( sanitize_text_field( (string) $referer ), 0, 255 );
		$device     = substr( sanitize_text_field( (string) $device ), 0, 64 );
		$hits       = max( 1, absint( $hits ) );
		$now        = time();
		$first_seen = $first_seen > 0 ? absint( $first_seen ) : $now;
		$last_seen  = $last_seen > 0 ? absint( $last_seen ) : $now;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$existing_id = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE path_hash = %s", $path_hash ) );
		if ( $existing_id ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query(
				$wpdb->prepare(
					"UPDATE {$table} SET hits = hits + %d, last_seen = %d, referer = IF(%s <> '', %s, referer), device = IF(%s <> '', %s, device) WHERE id = %d",
					$hits,
					$last_seen,
					$referer,
					$referer,
					$device,
					$device,
					(int) $existing_id
				)
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->insert(
				$table,
				array(
					'path_hash'  => $path_hash,
					'path'       => $path,
					'referer'    => $referer,
					'device'     => $device,
					'hits'       => $hits,
					'first_seen' => $first_seen,
					'last_seen'  => $last_seen,
				),
				array( '%s', '%s', '%s', '%s', '%d', '%d', '%d' )
			);
		}
	}

	/**
	 * Devuelve los errores 404 almacenados con formato compatible con la UI existente.
	 *
	 * @param int $limit
	 * @return array
	 */
	public function get_404_logs( $limit = 500 ) {
		global $wpdb;
		if ( ! $this->tables_exist() ) {
			$fallback = get_option( 'solutiontech_seguridad_acceso_404_logs', array() );
			return is_array( $fallback ) ? $fallback : array();
		}
		$table = $this->not_found_table_name();
		$limit = max( 1, min( self::MAX_SQL_404_ROWS, absint( $limit ) ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT path_hash AS id, path, referer, device, hits, first_seen, last_seen FROM {$table} ORDER BY last_seen DESC LIMIT %d",
				$limit
			),
			ARRAY_A
		);
		$result = array();
		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				$row['hits']       = (int) $row['hits'];
				$row['first_seen'] = (int) $row['first_seen'];
				$row['last_seen']  = (int) $row['last_seen'];
				$result[ $row['id'] ] = $row;
			}
		}
		return $result;
	}

	/**
	 * Elimina una entrada 404 concreta por hash/ID.
	 *
	 * @param string $id_hash
	 */
	public function delete_404_entry( $id_hash ) {
		global $wpdb;
		if ( ! $this->tables_exist() ) {
			return;
		}
		$table = $this->not_found_table_name();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$wpdb->delete( $table, array( 'path_hash' => sanitize_key( $id_hash ) ), array( '%s' ) );
	}

	/**
	 * Poda registros 404 según retención y máximo configurado.
	 *
	 * @param int $retention_days
	 * @param int $max_entries
	 */
	public function prune_404_logs( $retention_days = 30, $max_entries = 250 ) {
		global $wpdb;
		if ( ! $this->tables_exist() ) {
			return;
		}
		$table  = $this->not_found_table_name();
		$cutoff = time() - ( max( 1, absint( $retention_days ) ) * DAY_IN_SECONDS );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE last_seen < %d", $cutoff ) );

		$max_entries = max( 50, absint( $max_entries ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
		if ( $total > $max_entries ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$keep_ids = $wpdb->get_col(
				$wpdb->prepare(
					"SELECT id FROM {$table} ORDER BY last_seen DESC LIMIT %d",
					$max_entries
				)
			);
			if ( ! empty( $keep_ids ) ) {
				$keep_ids = array_map( 'absint', $keep_ids );
				$in_list  = implode( ',', $keep_ids );
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$wpdb->query( "DELETE FROM {$table} WHERE id NOT IN ({$in_list})" );
			}
		}
	}

	/**
	 * Limpia todos los errores 404.
	 */
	public function clear_404_logs() {
		global $wpdb;
		if ( $this->tables_exist() ) {
			$table = $this->not_found_table_name();
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( "TRUNCATE TABLE {$table}" );
		}
		update_option( 'solutiontech_seguridad_acceso_404_logs', array(), false );
	}
}
