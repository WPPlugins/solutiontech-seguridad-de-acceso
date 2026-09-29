<?php
/**
 * Módulo de Red de Inteligencia de Amenazas y Modo Agencia (Threat Network).
 *
 * Permite la gestión y sincronización centralizada de listas negras y listas blancas
 * de IPs entre el servidor central de la agencia y los sitios de clientes conectados.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Agency_Network {

	private static $instance = null;

	const REST_NAMESPACE        = 'solutiontech-seguridad/v1';
	const OPTION_NODE_DATA      = 'solutiontech_seguridad_acceso_agency_data';
	const OPTION_HUB_DATA       = 'solutiontech_seguridad_acceso_agency_hub_data';
	const CRON_HOOK_SYNC        = 'solutiontech_seguridad_acceso_agency_sync';
	const DEFAULT_HUB_URL       = 'https://solutiontech.cl';
	const THREAT_RETENTION_DAYS = 120;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		add_action( 'rest_api_init', array( $this, 'register_rest_routes' ) );
		add_action( self::CRON_HOOK_SYNC, array( $this, 'scheduled_sync' ) );
	}

	/**
	 * Configuración por defecto para el modo Nodo (Cliente).
	 *
	 * @return array
	 */
	public function get_node_defaults() {
		return array(
			'enabled'            => 0,
			'role'               => 'node', // 'node' (cliente) o 'hub' (central solutiontech)
			'hub_url'            => self::DEFAULT_HUB_URL,
			'agency_key'         => '',
			'report_threats'     => 1,
			'last_sync'          => 0,
			'sync_status'        => 'idle', // 'idle', 'success', 'error'
			'sync_message'       => '',
			'synced_blacklist'   => array(),
			'synced_whitelist'   => array(),
		);
	}

	/**
	 * Configuración por defecto para el modo Hub (Servidor Central Solutiontech).
	 *
	 * @return array
	 */
	public function get_hub_defaults() {
		return array(
			'global_blacklist'   => array(), // array de array( 'ip' => ..., 'reason' => ..., 'created_at' => ... )
			'global_whitelist'   => array(), // array de array( 'ip' => ..., 'label' => ..., 'created_at' => ... )
			'keys'               => array(), // array de array( 'id' => ..., 'key' => ..., 'client_name' => ..., 'domain' => ..., 'status' => 'active', 'created_at' => ..., 'last_seen' => ... )
			'recent_threats'     => array(), // stream de reportes recibidos desde clientes
			'total_blocked_pings'=> 0,
		);
	}

	/**
	 * Determina si el sitio actual está autorizado para operar como Servidor Central (Hub).
	 *
	 * Solo está permitido para el dominio solutiontech.cl (y sus subdominios) o entornos con SOLUTIONTECH_AGENCY_HUB.
	 *
	 * @return bool
	 */
	public function is_hub_allowed() {
		if ( defined( 'SOLUTIONTECH_AGENCY_HUB' ) && true === SOLUTIONTECH_AGENCY_HUB ) {
			return true;
		}

		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		if ( empty( $host ) && ! empty( $_SERVER['HTTP_HOST'] ) ) {
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$host = sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) );
		}

		$host = strtolower( trim( (string) $host ) );
		return ( 'solutiontech.cl' === $host || 'www.solutiontech.cl' === $host || ( strlen( $host ) > 16 && substr( $host, -16 ) === '.solutiontech.cl' ) );
	}

	/**
	 * Obtiene los datos del nodo local.
	 *
	 * @return array
	 */
	public function get_node_data() {
		$data = get_option( self::OPTION_NODE_DATA, array() );
		$node = wp_parse_args( is_array( $data ) ? $data : array(), $this->get_node_defaults() );
		if ( ! $this->is_hub_allowed() && 'hub' === $node['role'] ) {
			$node['role'] = 'node';
		}
		return $node;
	}

	/**
	 * Guarda los datos del nodo local.
	 *
	 * @param array $data
	 * @return bool
	 */
	public function update_node_data( $data ) {
		return update_option( self::OPTION_NODE_DATA, $data, false );
	}

	/**
	 * Obtiene los datos del hub central.
	 *
	 * @return array
	 */
	public function get_hub_data() {
		$data = get_option( self::OPTION_HUB_DATA, array() );
		return wp_parse_args( is_array( $data ) ? $data : array(), $this->get_hub_defaults() );
	}

	/**
	 * Guarda los datos del hub central.
	 *
	 * @param array $data
	 * @return bool
	 */
	public function update_hub_data( $data ) {
		return update_option( self::OPTION_HUB_DATA, $data, false );
	}

	/**
	 * Registra los endpoints REST API para el Hub y el Nodo.
	 */
	public function register_rest_routes() {
		// 1. Endpoint Hub: Entrega del feed de inteligencia de amenazas a nodos autorizados.
		register_rest_route(
			self::REST_NAMESPACE,
			'/hub/threat-feed',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'rest_handle_hub_feed' ),
				'permission_callback' => array( $this, 'rest_verify_hub_api_key' ),
			)
		);

		// 2. Endpoint Hub: Recepción de reportes de amenazas desde nodos clientes.
		register_rest_route(
			self::REST_NAMESPACE,
			'/hub/report-threat',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'rest_handle_hub_report_threat' ),
				'permission_callback' => array( $this, 'rest_verify_hub_api_key' ),
			)
		);

		// 3. Endpoint Nodo: Recepción de directivas push inmediatas desde el Hub.
		register_rest_route(
			self::REST_NAMESPACE,
			'/agency/push-rule',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'rest_handle_node_push_rule' ),
				'permission_callback' => array( $this, 'rest_verify_node_agency_key' ),
			)
		);
	}

	/**
	 * Obtiene la dirección IP del cliente para controles de tasa y rate-limiting en la API REST.
	 *
	 * @return string
	 */
	private function get_client_ip() {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Direct read of REMOTE_ADDR without proxy spoofing.
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	/**
	 * Comprueba si una dirección IP ha superado el umbral de intentos fallidos de autenticación REST.
	 *
	 * @param string $ip Dirección IP.
	 * @return bool
	 */
	private function is_rate_limited( $ip ) {
		$key = 'st_agency_probe_' . md5( $ip );
		return (int) get_transient( $key ) >= 10;
	}

	/**
	 * Registra un intento fallido de autenticación REST para la IP cliente.
	 *
	 * @param string $ip Dirección IP.
	 */
	private function record_failed_attempt( $ip ) {
		$key   = 'st_agency_probe_' . md5( $ip );
		$fails = (int) get_transient( $key );
		set_transient( $key, $fails + 1, 15 * MINUTE_IN_SECONDS );
	}

	/**
	 * Restablece el contador de intentos fallidos tras una autenticación exitosa.
	 *
	 * @param string $ip Dirección IP.
	 */
	private function clear_failed_attempts( $ip ) {
		$key = 'st_agency_probe_' . md5( $ip );
		delete_transient( $key );
	}

	/**
	 * Valida que la petición REST al Hub contenga una API Key válida y activa.
	 *
	 * @param WP_REST_Request $request
	 * @return bool|WP_Error
	 */
	public function rest_verify_hub_api_key( $request ) {
		$ip = $this->get_client_ip();
		if ( $this->is_rate_limited( $ip ) ) {
			return new WP_Error(
				'st_agency_rate_limited',
				__( 'Demasiados intentos fallidos de autenticación en la red de agencia. Tu dirección IP ha sido suspendida temporalmente por 15 minutos.', 'solutiontech-seguridad-de-acceso' ),
				array( 'status' => 429 )
			);
		}

		$provided_key = $request->get_header( 'X-ST-Agency-Key' );
		if ( empty( $provided_key ) ) {
			$provided_key = $request->get_param( 'agency_key' );
		}

		$provided_key = sanitize_text_field( trim( (string) $provided_key ) );
		if ( '' === $provided_key ) {
			$this->record_failed_attempt( $ip );
			return new WP_Error(
				'st_agency_unauthorized',
				__( 'Se requiere una clave de agencia válida (X-ST-Agency-Key) para acceder a este servicio.', 'solutiontech-seguridad-de-acceso' ),
				array( 'status' => 401 )
			);
		}

		$hub_data = $this->get_hub_data();
		$keys     = isset( $hub_data['keys'] ) && is_array( $hub_data['keys'] ) ? $hub_data['keys'] : array();

		foreach ( $keys as $k_item ) {
			if ( isset( $k_item['key'] ) && is_string( $k_item['key'] ) && hash_equals( $k_item['key'], $provided_key ) && isset( $k_item['status'] ) && 'active' === $k_item['status'] ) {
				$this->clear_failed_attempts( $ip );
				return true;
			}
		}

		$this->record_failed_attempt( $ip );
		return new WP_Error(
			'st_agency_forbidden',
			__( 'La clave de agencia proporcionada es inválida o ha sido revocada.', 'solutiontech-seguridad-de-acceso' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Valida que la petición push al Nodo coincida con la clave configurada en el cliente.
	 *
	 * @param WP_REST_Request $request
	 * @return bool|WP_Error
	 */
	public function rest_verify_node_agency_key( $request ) {
		$ip = $this->get_client_ip();
		if ( $this->is_rate_limited( $ip ) ) {
			return new WP_Error(
				'st_agency_rate_limited',
				__( 'Demasiados intentos fallidos de autenticación en la red de agencia. Tu dirección IP ha sido suspendida temporalmente por 15 minutos.', 'solutiontech-seguridad-de-acceso' ),
				array( 'status' => 429 )
			);
		}

		$node_data = $this->get_node_data();
		if ( empty( $node_data['enabled'] ) || empty( $node_data['agency_key'] ) ) {
			return new WP_Error(
				'st_node_disabled',
				__( 'La red de agencia está desactivada en este sitio.', 'solutiontech-seguridad-de-acceso' ),
				array( 'status' => 403 )
			);
		}

		$provided_key = $request->get_header( 'X-ST-Agency-Key' );
		if ( empty( $provided_key ) ) {
			$provided_key = $request->get_param( 'agency_key' );
		}

		$provided_key = sanitize_text_field( trim( (string) $provided_key ) );
		$stored_key   = is_string( $node_data['agency_key'] ) ? trim( $node_data['agency_key'] ) : '';
		if ( '' === $provided_key || '' === $stored_key || ! hash_equals( $stored_key, $provided_key ) ) {
			$this->record_failed_attempt( $ip );
			return new WP_Error(
				'st_node_forbidden',
				__( 'Clave de agencia incorrecta.', 'solutiontech-seguridad-de-acceso' ),
				array( 'status' => 403 )
			);
		}

		$this->clear_failed_attempts( $ip );
		return true;
	}

	/**
	 * Endpoint Hub: Devuelve el feed consolidado de IPs y actualiza la última conexión del nodo.
	 *
	 * @param WP_REST_Request $request
	 * @return WP_REST_Response
	 */
	public function rest_handle_hub_feed( $request ) {
		$hub_data     = $this->get_hub_data();
		$provided_key = sanitize_text_field( (string) $request->get_header( 'X-ST-Agency-Key' ) );
		if ( empty( $provided_key ) ) {
			$provided_key = sanitize_text_field( (string) $request->get_param( 'agency_key' ) );
		}

		// Actualizar telemetría del nodo en la base de datos del Hub.
		$site_domain = sanitize_text_field( (string) $request->get_param( 'site_url' ) );
		$wp_ver      = sanitize_text_field( (string) $request->get_param( 'wp_version' ) );
		$plugin_ver  = sanitize_text_field( (string) $request->get_param( 'plugin_version' ) );

		if ( ! empty( $hub_data['keys'] ) && is_array( $hub_data['keys'] ) ) {
			foreach ( $hub_data['keys'] as &$k ) {
				if ( hash_equals( $k['key'], $provided_key ) ) {
					$k['last_seen'] = time();
					if ( $site_domain ) {
						$k['last_domain'] = $site_domain;
					}
					if ( $wp_ver ) {
						$k['wp_version'] = $wp_ver;
					}
					if ( $plugin_ver ) {
						$k['plugin_version'] = $plugin_ver;
					}
					break;
				}
			}
			$this->update_hub_data( $hub_data );
		}

		// Extraer lista limpia de IPs
		$blacklist_ips = array();
		if ( ! empty( $hub_data['global_blacklist'] ) && is_array( $hub_data['global_blacklist'] ) ) {
			foreach ( $hub_data['global_blacklist'] as $b_item ) {
				if ( ! empty( $b_item['ip'] ) ) {
					$blacklist_ips[] = $b_item['ip'];
				}
			}
		}

		$whitelist_ips = array();
		if ( ! empty( $hub_data['global_whitelist'] ) && is_array( $hub_data['global_whitelist'] ) ) {
			foreach ( $hub_data['global_whitelist'] as $w_item ) {
				if ( ! empty( $w_item['ip'] ) ) {
					$whitelist_ips[] = $w_item['ip'];
				}
			}
		}

		return new WP_REST_Response(
			array(
				'success'   => true,
				'agency'    => 'Solutiontech Threat Intelligence Network',
				'timestamp' => time(),
				'blacklist' => array_values( array_unique( $blacklist_ips ) ),
				'whitelist' => array_values( array_unique( $whitelist_ips ) ),
			),
			200
		);
	}

	/**
	 * Endpoint Hub: Procesa reportes de amenazas enviados por los nodos.
	 *
	 * @param WP_REST_Request $request
	 * @return WP_REST_Response
	 */
	public function rest_handle_hub_report_threat( $request ) {
		$params = $request->get_json_params();
		if ( empty( $params ) || ! is_array( $params ) ) {
			$params = $request->get_params();
		}

		$ip            = isset( $params['ip'] ) ? trim( sanitize_text_field( $params['ip'] ) ) : '';
		$threat_type   = isset( $params['threat_type'] ) ? sanitize_key( $params['threat_type'] ) : 'attack';
		$threat_reason = isset( $params['threat_reason'] ) ? sanitize_text_field( $params['threat_reason'] ) : '';
		$site_url      = isset( $params['site_url'] ) ? esc_url_raw( $params['site_url'] ) : '';

		if ( empty( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return new WP_REST_Response( array( 'success' => false, 'message' => 'Valid IP address required' ), 400 );
		}

		$hub_data = $this->get_hub_data();
		$threats  = isset( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ? $hub_data['recent_threats'] : array();

		// Añadir al inicio del historial de amenazas.
		array_unshift(
			$threats,
			array(
				'id'            => wp_generate_uuid4(),
				'ip'            => $ip,
				'threat_type'   => $threat_type,
				'threat_reason' => $threat_reason,
				'site_url'      => $site_url,
				'timestamp'     => time(),
			)
		);

		// Mantener eventos según la política de retención de al menos 120 días.
		$hub_data['recent_threats']       = $this->prune_recent_threats( $threats );
		$hub_data['total_blocked_pings'] = ( isset( $hub_data['total_blocked_pings'] ) ? (int) $hub_data['total_blocked_pings'] : 0 ) + 1;
		$this->update_hub_data( $hub_data );

		return new WP_REST_Response(
			array(
				'success' => true,
				'message' => 'Threat recorded successfully in Solutiontech Hub',
			),
			200
		);
	}

	/**
	 * Endpoint Nodo: Procesa una directiva push enviada desde el Hub.
	 *
	 * @param WP_REST_Request $request
	 * @return WP_REST_Response
	 */
	public function rest_handle_node_push_rule( $request ) {
		$params = $request->get_json_params();
		if ( empty( $params ) || ! is_array( $params ) ) {
			$params = $request->get_params();
		}

		$action = isset( $params['action'] ) ? sanitize_key( $params['action'] ) : '';
		$ip     = isset( $params['ip'] ) ? sanitize_text_field( $params['ip'] ) : '';

		if ( empty( $action ) || empty( $ip ) ) {
			return new WP_REST_Response( array( 'success' => false, 'message' => 'Invalid parameters' ), 400 );
		}

		$node_data = $this->get_node_data();
		$b_list    = isset( $node_data['synced_blacklist'] ) && is_array( $node_data['synced_blacklist'] ) ? $node_data['synced_blacklist'] : array();
		$w_list    = isset( $node_data['synced_whitelist'] ) && is_array( $node_data['synced_whitelist'] ) ? $node_data['synced_whitelist'] : array();

		switch ( $action ) {
			case 'blacklist_add':
				$b_list[] = $ip;
				break;
			case 'blacklist_remove':
				$b_list = array_diff( $b_list, array( $ip ) );
				break;
			case 'whitelist_add':
				$w_list[] = $ip;
				break;
			case 'whitelist_remove':
				$w_list = array_diff( $w_list, array( $ip ) );
				break;
		}

		$node_data['synced_blacklist'] = array_values( array_unique( array_filter( $b_list ) ) );
		$node_data['synced_whitelist'] = array_values( array_unique( array_filter( $w_list ) ) );
		$node_data['last_sync']        = time();
		$this->update_node_data( $node_data );

		return new WP_REST_Response(
			array(
				'success' => true,
				'message' => 'Rule applied to node',
			),
			200
		);
	}

	/**
	 * Sincroniza el nodo cliente con el Hub central de Solutiontech.
	 *
	 * @param bool $manual Indica si la sincronización fue solicitada manualmente por el usuario.
	 * @return array Resultado de la operación.
	 */
	public function sync_with_hub( $manual = false ) {
		$node_data = $this->get_node_data();

		if ( empty( $node_data['enabled'] ) ) {
			return array(
				'success' => false,
				'message' => __( 'La red de agencia está desactivada.', 'solutiontech-seguridad-de-acceso' ),
			);
		}

		$hub_url = ! empty( $node_data['hub_url'] ) ? untrailingslashit( trim( $node_data['hub_url'] ) ) : self::DEFAULT_HUB_URL;
		if ( 0 !== strpos( $hub_url, 'https://' ) ) {
			$hub_url = preg_replace( '#^http://#i', 'https://', $hub_url );
		}
		$agency_key = ! empty( $node_data['agency_key'] ) ? trim( $node_data['agency_key'] ) : '';

		if ( empty( $agency_key ) ) {
			$node_data['sync_status']  = 'error';
			$node_data['sync_message'] = __( 'Falta configurar la clave de agencia (API Key).', 'solutiontech-seguridad-de-acceso' );
			$this->update_node_data( $node_data );
			return array(
				'success' => false,
				'message' => $node_data['sync_message'],
			);
		}

		$endpoint = $hub_url . '/wp-json/' . self::REST_NAMESPACE . '/hub/threat-feed';
		$url      = add_query_arg(
			array(
				'site_url'       => rawurlencode( home_url() ),
				'wp_version'     => get_bloginfo( 'version' ),
				'plugin_version' => Solutiontech_Seguridad_Acceso::VERSION,
			),
			$endpoint
		);

		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'    => 12,
				'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) . '; Solutiontech-Security-Node',
				'headers'    => array(
					'Accept'          => 'application/json',
					'X-ST-Agency-Key' => $agency_key,
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			$node_data['sync_status']  = 'error';
			$node_data['sync_message'] = sprintf(
				/* translators: %s: error message. */
				__( 'Error de conexión con el servidor Hub: %s', 'solutiontech-seguridad-de-acceso' ),
				$response->get_error_message()
			);
			$this->update_node_data( $node_data );
			return array(
				'success' => false,
				'message' => $node_data['sync_message'],
			);
		}

		$code = wp_remote_retrieve_response_code( $response );
		$body = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( 200 !== $code || empty( $body['success'] ) ) {
			if ( isset( $body['message'] ) && is_string( $body['message'] ) ) {
				$err_msg = sanitize_text_field( $body['message'] );
			} else {
				/* translators: %d: HTTP status code */
				$err_msg = sprintf( __( 'El Hub respondió con código HTTP %d', 'solutiontech-seguridad-de-acceso' ), $code );
			}
			$node_data['sync_status']  = 'error';
			$node_data['sync_message'] = $err_msg;
			$this->update_node_data( $node_data );
			return array(
				'success' => false,
				'message' => $err_msg,
			);
		}

		// Actualizar listas recibidas
		$node_data['synced_blacklist'] = isset( $body['blacklist'] ) && is_array( $body['blacklist'] ) ? array_values( array_unique( $body['blacklist'] ) ) : array();
		$node_data['synced_whitelist'] = isset( $body['whitelist'] ) && is_array( $body['whitelist'] ) ? array_values( array_unique( $body['whitelist'] ) ) : array();
		$node_data['last_sync']        = time();
		$node_data['sync_status']      = 'success';
		$node_data['sync_message']     = sprintf(
			/* translators: 1: count of blacklisted IPs, 2: count of whitelisted IPs */
			__( 'Sincronización exitosa: %1$d IPs en lista negra global y %2$d IPs autorizadas.', 'solutiontech-seguridad-de-acceso' ),
			count( $node_data['synced_blacklist'] ),
			count( $node_data['synced_whitelist'] )
		);

		$this->update_node_data( $node_data );

		return array(
			'success' => true,
			'message' => $node_data['sync_message'],
		);
	}

	/**
	 * Tarea programada (WP-Cron) para sincronizar listas en segundo plano.
	 */
	public function scheduled_sync() {
		$node_data = $this->get_node_data();
		if ( ! empty( $node_data['enabled'] ) && 'node' === $node_data['role'] ) {
			$this->sync_with_hub( false );
		}
	}

	/**
	 * Verifica si una dirección IP está en la lista blanca de la agencia.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public function is_agency_whitelisted( $ip ) {
		$node_data = $this->get_node_data();
		if ( empty( $node_data['enabled'] ) || empty( $node_data['synced_whitelist'] ) ) {
			return false;
		}
		return in_array( $ip, $node_data['synced_whitelist'], true );
	}

	/**
	 * Verifica si una dirección IP está en la lista negra de la agencia.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public function is_agency_blacklisted( $ip ) {
		$node_data = $this->get_node_data();
		if ( empty( $node_data['enabled'] ) || empty( $node_data['synced_blacklist'] ) ) {
			return false;
		}
		return in_array( $ip, $node_data['synced_blacklist'], true );
	}

	/**
	 * Notifica al Hub sobre una amenaza neutralizada en el sitio cliente.
	 *
	 * @param string $ip
	 * @param string $threat_type
	 * @param string $threat_reason
	 */
	public function report_threat_to_hub( $ip, $threat_type = 'attack', $threat_reason = '' ) {
		$ip = trim( (string) $ip );
		if ( empty( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return;
		}

		$node_data = $this->get_node_data();

		// Si este sitio es el Hub Central, registrar directamente la telemetría local
		if ( 'hub' === $node_data['role'] && $this->is_hub_allowed() ) {
			$hub_data = $this->get_hub_data();
			$threats  = isset( $hub_data['recent_threats'] ) && is_array( $hub_data['recent_threats'] ) ? $hub_data['recent_threats'] : array();

			array_unshift(
				$threats,
				array(
					'id'            => wp_generate_uuid4(),
					'ip'            => sanitize_text_field( $ip ),
					'threat_type'   => sanitize_key( $threat_type ),
					'threat_reason' => sanitize_text_field( $threat_reason ),
					'site_url'      => home_url(),
					'timestamp'     => time(),
				)
			);

			// Mantener eventos según la política de retención de al menos 120 días.
			$hub_data['recent_threats']       = $this->prune_recent_threats( $threats );
			$hub_data['total_blocked_pings'] = ( isset( $hub_data['total_blocked_pings'] ) ? (int) $hub_data['total_blocked_pings'] : 0 ) + 1;
			$this->update_hub_data( $hub_data );
			return;
		}

		// Si es nodo cliente, verificar que la red y el reporte estén habilitados
		if ( empty( $node_data['enabled'] ) || empty( $node_data['report_threats'] ) || empty( $node_data['agency_key'] ) ) {
			return;
		}

		$hub_url = ! empty( $node_data['hub_url'] ) ? untrailingslashit( trim( $node_data['hub_url'] ) ) : self::DEFAULT_HUB_URL;
		if ( 0 !== strpos( $hub_url, 'https://' ) ) {
			$hub_url = preg_replace( '#^http://#i', 'https://', $hub_url );
		}
		$endpoint = $hub_url . '/wp-json/' . self::REST_NAMESPACE . '/hub/report-threat';

		wp_safe_remote_post(
			$endpoint,
			array(
				'timeout'    => 5,
				'blocking'   => false, // Asíncrono no bloqueante
				'user-agent' => 'WordPress/' . get_bloginfo( 'version' ) . '; Solutiontech-Security-Node',
				'headers'    => array(
					'Content-Type'    => 'application/json',
					'X-ST-Agency-Key' => trim( (string) $node_data['agency_key'] ),
				),
				'body'       => wp_json_encode(
					array(
						'agency_key'    => trim( (string) $node_data['agency_key'] ),
						'ip'            => sanitize_text_field( $ip ),
						'threat_type'   => sanitize_key( $threat_type ),
						'threat_reason' => sanitize_text_field( $threat_reason ),
						'site_url'      => home_url(),
					)
				),
			)
		);
	}

	/* =========================================================================
	 * MÉTODOS DEL SERVIDOR CENTRAL (HUB)
	 * ========================================================================= */

	/**
	 * Retorna la lista de niveles o tipos de planes disponibles para clasificar a los clientes.
	 *
	 * @return array
	 */
	public static function get_plan_tiers() {
		return array(
			'all'        => __( 'Todos los Planes', 'solutiontech-seguridad-de-acceso' ),
			'basic'      => __( 'Plan Básico / Mantenimiento', 'solutiontech-seguridad-de-acceso' ),
			'pro'        => __( 'Plan Profesional / Estándar', 'solutiontech-seguridad-de-acceso' ),
			'enterprise' => __( 'Plan Enterprise / Crítico', 'solutiontech-seguridad-de-acceso' ),
			'custom'     => __( 'Personalizado / Especial', 'solutiontech-seguridad-de-acceso' ),
		);
	}

	/**
	 * Genera un Badge HTML representativo para el Plan del Cliente.
	 *
	 * @param string $plan_tier
	 * @param string $custom_name
	 * @return string
	 */
	public static function get_plan_badge_html( $plan_tier = 'basic', $custom_name = '' ) {
		$plan_tier = strtolower( trim( (string) $plan_tier ) );
		if ( empty( $plan_tier ) ) {
			$plan_tier = 'basic';
		}

		switch ( $plan_tier ) {
			case 'enterprise':
				$label  = __( 'Enterprise', 'solutiontech-seguridad-de-acceso' );
				$bg     = '#fef2f2';
				$color  = '#991b1b';
				$border = '#fecaca';
				$icon   = '🥇';
				break;
			case 'pro':
				$label  = __( 'Profesional', 'solutiontech-seguridad-de-acceso' );
				$bg     = '#eff6ff';
				$color  = '#1e40af';
				$border = '#bfdbfe';
				$icon   = '🥈';
				break;
			case 'custom':
				$label  = ! empty( $custom_name ) ? esc_html( $custom_name ) : __( 'Personalizado', 'solutiontech-seguridad-de-acceso' );
				$bg     = '#f5f3ff';
				$color  = '#5b21b6';
				$border = '#ddd6fe';
				$icon   = '🏷️';
				break;
			case 'basic':
			default:
				$label  = __( 'Básico', 'solutiontech-seguridad-de-acceso' );
				$bg     = '#f0fdf4';
				$color  = '#166534';
				$border = '#bbf7d0';
				$icon   = '🥉';
				break;
		}

		return '<span style="display:inline-flex;align-items:center;gap:4px;background:' . esc_attr( $bg ) . ';color:' . esc_attr( $color ) . ';border:1px solid ' . esc_attr( $border ) . ';font-size:11px;font-weight:700;padding:2px 8px;border-radius:6px;white-space:nowrap;">' . $icon . ' ' . esc_html( $label ) . '</span>';
	}

	/**
	 * Genera una nueva clave API de cliente en el Hub.
	 *
	 * @param string $client_name
	 * @param string $domain
	 * @param string $notes
	 * @param string $plan_tier
	 * @param string $custom_plan
	 * @return array
	 */
	public function generate_hub_key( $client_name = '', $domain = '', $notes = '', $plan_tier = 'basic', $custom_plan = '' ) {
		$hub_data = $this->get_hub_data();
		$keys     = isset( $hub_data['keys'] ) && is_array( $hub_data['keys'] ) ? $hub_data['keys'] : array();

		$key_id     = wp_generate_uuid4();
		$secret_key = 'st_net_' . bin2hex( random_bytes( 16 ) );
		$valid_tier = in_array( $plan_tier, array( 'basic', 'pro', 'enterprise', 'custom' ), true ) ? $plan_tier : 'basic';

		$new_key = array(
			'id'             => $key_id,
			'key'            => $secret_key,
			'client_name'    => sanitize_text_field( $client_name ? $client_name : __( 'Cliente sin nombre', 'solutiontech-seguridad-de-acceso' ) ),
			'domain'         => sanitize_text_field( $domain ),
			'notes'          => sanitize_text_field( $notes ),
			'plan_tier'      => $valid_tier,
			'custom_plan'    => sanitize_text_field( $custom_plan ),
			'status'         => 'active',
			'created_at'     => time(),
			'last_seen'      => 0,
			'last_domain'    => '',
			'wp_version'     => '',
			'plugin_version' => '',
		);

		array_unshift( $keys, $new_key );
		$hub_data['keys'] = $keys;
		$this->update_hub_data( $hub_data );

		return $new_key;
	}

	/**
	 * Actualiza los datos de un cliente existente (Nombre, Dominio, Plan, Notas).
	 *
	 * @param string $key_id
	 * @param string $client_name
	 * @param string $domain
	 * @param string $notes
	 * @param string $plan_tier
	 * @param string $custom_plan
	 * @return bool
	 */
	public function update_hub_key( $key_id, $client_name = '', $domain = '', $notes = '', $plan_tier = 'basic', $custom_plan = '' ) {
		$hub_data = $this->get_hub_data();
		if ( empty( $hub_data['keys'] ) || ! is_array( $hub_data['keys'] ) ) {
			return false;
		}

		$valid_tier = in_array( $plan_tier, array( 'basic', 'pro', 'enterprise', 'custom' ), true ) ? $plan_tier : 'basic';

		foreach ( $hub_data['keys'] as $idx => $k ) {
			if ( $k['id'] === $key_id ) {
				if ( '' !== $client_name ) {
					$hub_data['keys'][ $idx ]['client_name'] = sanitize_text_field( $client_name );
				}
				$hub_data['keys'][ $idx ]['domain']      = sanitize_text_field( $domain );
				$hub_data['keys'][ $idx ]['notes']       = sanitize_text_field( $notes );
				$hub_data['keys'][ $idx ]['plan_tier']   = $valid_tier;
				$hub_data['keys'][ $idx ]['custom_plan'] = sanitize_text_field( $custom_plan );

				$this->update_hub_data( $hub_data );
				return true;
			}
		}

		return false;
	}

	/**
	 * Revoca o elimina una clave de cliente existente.
	 *
	 * @param string $key_id
	 * @return bool
	 */
	public function revoke_hub_key( $key_id ) {
		$hub_data = $this->get_hub_data();
		if ( empty( $hub_data['keys'] ) || ! is_array( $hub_data['keys'] ) ) {
			return false;
		}

		foreach ( $hub_data['keys'] as $idx => $k ) {
			if ( $k['id'] === $key_id ) {
				$hub_data['keys'][ $idx ]['status'] = 'revoked';
				$this->update_hub_data( $hub_data );
				return true;
			}
		}

		return false;
	}

	/**
	 * Elimina permanentemente una clave del Hub.
	 *
	 * @param string $key_id
	 * @return bool
	 */
	public function delete_hub_key( $key_id ) {
		$hub_data = $this->get_hub_data();
		if ( empty( $hub_data['keys'] ) || ! is_array( $hub_data['keys'] ) ) {
			return false;
		}

		$hub_data['keys'] = array_values(
			array_filter(
				$hub_data['keys'],
				function ( $k ) use ( $key_id ) {
					return $k['id'] !== $key_id;
				}
			)
		);

		return $this->update_hub_data( $hub_data );
	}

	/**
	 * Añade una IP a la Lista Negra Global del Hub.
	 *
	 * @param string $ip
	 * @param string $reason
	 * @return bool
	 */
	public function add_hub_blacklist_ip( $ip, $reason = '' ) {
		$ip = trim( (string) $ip );
		if ( '' === $ip ) {
			return false;
		}

		$hub_data = $this->get_hub_data();
		$list     = isset( $hub_data['global_blacklist'] ) && is_array( $hub_data['global_blacklist'] ) ? $hub_data['global_blacklist'] : array();

		foreach ( $list as $item ) {
			if ( $item['ip'] === $ip ) {
				return false; // Ya existe
			}
		}

		array_unshift(
			$list,
			array(
				'ip'         => $ip,
				'reason'     => sanitize_text_field( $reason ? $reason : __( 'Bloqueado por Solutiontech Central', 'solutiontech-seguridad-de-acceso' ) ),
				'created_at' => time(),
			)
		);

		$hub_data['global_blacklist'] = $list;
		return $this->update_hub_data( $hub_data );
	}

	/**
	 * Remueve una IP de la Lista Negra Global del Hub.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public function remove_hub_blacklist_ip( $ip ) {
		$hub_data = $this->get_hub_data();
		if ( empty( $hub_data['global_blacklist'] ) || ! is_array( $hub_data['global_blacklist'] ) ) {
			return false;
		}

		$hub_data['global_blacklist'] = array_values(
			array_filter(
				$hub_data['global_blacklist'],
				function ( $item ) use ( $ip ) {
					return $item['ip'] !== $ip;
				}
			)
		);

		return $this->update_hub_data( $hub_data );
	}

	/**
	 * Añade una IP a la Lista Blanca Global del Hub.
	 *
	 * @param string $ip
	 * @param string $label
	 * @return bool
	 */
	public function add_hub_whitelist_ip( $ip, $label = '' ) {
		$ip = trim( (string) $ip );
		if ( '' === $ip ) {
			return false;
		}

		$hub_data = $this->get_hub_data();
		$list     = isset( $hub_data['global_whitelist'] ) && is_array( $hub_data['global_whitelist'] ) ? $hub_data['global_whitelist'] : array();

		foreach ( $list as $item ) {
			if ( $item['ip'] === $ip ) {
				return false; // Ya existe
			}
		}

		array_unshift(
			$list,
			array(
				'ip'         => $ip,
				'label'      => sanitize_text_field( $label ? $label : __( 'Soporte Solutiontech', 'solutiontech-seguridad-de-acceso' ) ),
				'created_at' => time(),
			)
		);

		$hub_data['global_whitelist'] = $list;
		return $this->update_hub_data( $hub_data );
	}

	/**
	 * Remueve una IP de la Lista Blanca Global del Hub.
	 *
	 * @param string $ip
	 * @return bool
	 */
	public function remove_hub_whitelist_ip( $ip ) {
		$hub_data = $this->get_hub_data();
		if ( empty( $hub_data['global_whitelist'] ) || ! is_array( $hub_data['global_whitelist'] ) ) {
			return false;
		}

		$hub_data['global_whitelist'] = array_values(
			array_filter(
				$hub_data['global_whitelist'],
				function ( $item ) use ( $ip ) {
					return $item['ip'] !== $ip;
				}
			)
		);

		return $this->update_hub_data( $hub_data );
	}

	/**
	 * Depura la telemetría de amenazas conservando todos los eventos dentro del período de retención (120 días).
	 *
	 * @param array $threats Lista de eventos de amenazas.
	 * @return array Lista depurada.
	 */
	public function prune_recent_threats( $threats ) {
		if ( ! is_array( $threats ) || empty( $threats ) ) {
			return array();
		}

		$cutoff = time() - ( self::THREAT_RETENTION_DAYS * DAY_IN_SECONDS );
		$pruned = array();

		foreach ( $threats as $threat ) {
			if ( ! is_array( $threat ) ) {
				continue;
			}
			$ts = isset( $threat['timestamp'] ) ? (int) $threat['timestamp'] : ( isset( $threat['time'] ) ? (int) $threat['time'] : 0 );
			// Si no tiene timestamp o se produjo dentro de los últimos 120 días, conservarlo.
			if ( ! $ts || $ts >= $cutoff ) {
				$pruned[] = $threat;
			}
		}

		return $pruned;
	}
}
