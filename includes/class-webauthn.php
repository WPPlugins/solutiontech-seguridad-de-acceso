<?php
/**
 * Módulo de Autenticación Passkeys / WebAuthn (FIDO2) en PHP Puro.
 *
 * Implementa registro y autenticación biométrica o por llave de seguridad (Face ID,
 * Touch ID, Windows Hello, YubiKey) utilizando OpenSSL nativo y decodificador CBOR/COSE
 * sin dependencias externas.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_WebAuthn {

	const USER_META_KEYS     = 'solutiontech_passkeys';
	const TRANSIENT_REG_PREF = 'st_wa_reg_';
	const TRANSIENT_AUTH_PRE = 'st_wa_auth_';

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Devuelve el Relying Party ID (dominio actual sin puerto).
	 *
	 * @return string
	 */
	public function get_rp_id() {
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		return is_string( $host ) && '' !== $host ? strtolower( $host ) : 'localhost';
	}

	/**
	 * Devuelve los orígenes permitidos para el sitio actual.
	 *
	 * @return array
	 */
	public function get_expected_origins() {
		$parsed = wp_parse_url( home_url() );
		$scheme = isset( $parsed['scheme'] ) ? strtolower( $parsed['scheme'] ) : 'https';
		$host   = isset( $parsed['host'] ) ? strtolower( $parsed['host'] ) : 'localhost';
		$port   = isset( $parsed['port'] ) ? ':' . (int) $parsed['port'] : '';

		$origins = array( $scheme . '://' . $host . $port );
		if ( is_ssl() && 'https' !== $scheme ) {
			$origins[] = 'https://' . $host . $port;
		}
		return array_values( array_unique( $origins ) );
	}

	/**
	 * Codifica en Base64URL sin padding.
	 *
	 * @param string $bin
	 * @return string
	 */
	public static function b64u_encode( $bin ) {
		return rtrim( strtr( base64_encode( (string) $bin ), '+/', '-_' ), '=' );
	}

	/**
	 * Decodifica Base64URL.
	 *
	 * @param string $str
	 * @return string|false
	 */
	public static function b64u_decode( $str ) {
		$str = strtr( (string) $str, '-_', '+/' );
		$pad = strlen( $str ) % 4;
		if ( $pad > 0 ) {
			$str .= str_repeat( '=', 4 - $pad );
		}
		return base64_decode( $str, true );
	}

	/**
	 * Obtiene las passkeys registradas de un usuario.
	 *
	 * @param int $user_id
	 * @return array
	 */
	public function get_user_credentials( $user_id ) {
		$creds = get_user_meta( absint( $user_id ), self::USER_META_KEYS, true );
		return is_array( $creds ) ? $creds : array();
	}

	/**
	 * Genera opciones de creación (navigator.credentials.create) para un usuario autenticado.
	 *
	 * @param WP_User $user
	 * @return array|WP_Error
	 */
	public function begin_registration( $user ) {
		if ( ! $user instanceof WP_User ) {
			return new WP_Error( 'invalid_user', __( 'Usuario no válido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		try {
			$challenge = random_bytes( 32 );
		} catch ( Exception $e ) {
			return new WP_Error( 'rng_error', __( 'No se pudo generar entropía criptográfica.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$b64_challenge = self::b64u_encode( $challenge );
		set_transient( self::TRANSIENT_REG_PREF . $user->ID, $b64_challenge, 300 );

		$existing = $this->get_user_credentials( $user->ID );
		$exclude  = array();
		foreach ( $existing as $cred ) {
			if ( ! empty( $cred['id'] ) ) {
				$exclude[] = array(
					'type' => 'public-key',
					'id'   => $cred['id'],
				);
			}
		}

		return array(
			'rp'                     => array(
				'name' => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ?: 'WordPress',
				'id'   => $this->get_rp_id(),
			),
			'user'                   => array(
				'id'          => self::b64u_encode( hash( 'sha256', 'wp_user_' . $user->ID . '_' . $user->user_login, true ) ),
				'name'        => $user->user_login,
				'displayName' => $user->display_name ? $user->display_name : $user->user_login,
			),
			'challenge'              => $b64_challenge,
			'pubKeyCredParams'       => array(
				array( 'type' => 'public-key', 'alg' => -7 ),
				array( 'type' => 'public-key', 'alg' => -257 ),
			),
			'timeout'                => 60000,
			'attestation'            => 'none',
			'excludeCredentials'     => $exclude,
			'authenticatorSelection' => array(
				'residentKey'      => 'preferred',
				'userVerification' => 'preferred',
			),
		);
	}

	/**
	 * Verifica y almacena una nueva credencial WebAuthn de usuario.
	 *
	 * @param WP_User $user
	 * @param array   $payload
	 * @param string  $label
	 * @return array|WP_Error
	 */
	public function finish_registration( $user, $payload, $label = '' ) {
		if ( ! $user instanceof WP_User ) {
			return new WP_Error( 'invalid_user', __( 'Usuario no válido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$expected_challenge = get_transient( self::TRANSIENT_REG_PREF . $user->ID );
		delete_transient( self::TRANSIENT_REG_PREF . $user->ID );
		if ( ! is_string( $expected_challenge ) || '' === $expected_challenge ) {
			return new WP_Error( 'challenge_expired', __( 'El desafío Passkey expiró. Intenta nuevamente.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$client_data_b64 = isset( $payload['clientDataJSON'] ) ? (string) $payload['clientDataJSON'] : '';
		$att_obj_b64     = isset( $payload['attestationObject'] ) ? (string) $payload['attestationObject'] : '';
		$client_json     = self::b64u_decode( $client_data_b64 );
		$att_bin         = self::b64u_decode( $att_obj_b64 );

		if ( false === $client_json || false === $att_bin ) {
			return new WP_Error( 'invalid_encoding', __( 'Datos WebAuthn mal codificados.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$client_check = $this->validate_client_data( $client_json, 'webauthn.create', $expected_challenge );
		if ( is_wp_error( $client_check ) ) {
			return $client_check;
		}

		$parsed_att = $this->parse_attestation_object( $att_bin );
		if ( is_wp_error( $parsed_att ) ) {
			return $parsed_att;
		}

		$creds = $this->get_user_credentials( $user->ID );
		$id    = $parsed_att['credential_id_b64'];

		$entry = array(
			'id'             => $id,
			'label'          => '' !== trim( (string) $label ) ? sanitize_text_field( $label ) : sprintf( 'Passkey %d', count( $creds ) + 1 ),
			'public_key_pem' => $parsed_att['public_key_pem'],
			'alg'            => (int) $parsed_att['alg'],
			'sign_count'     => (int) $parsed_att['sign_count'],
			'created_at'     => time(),
			'last_used_at'   => 0,
		);

		$creds[ $id ] = $entry;
		update_user_meta( $user->ID, self::USER_META_KEYS, $creds );

		return $entry;
	}

	/**
	 * Elimina una Passkey registrada de un usuario.
	 *
	 * @param int    $user_id
	 * @param string $cred_id
	 * @return bool
	 */
	public function revoke_credential( $user_id, $cred_id ) {
		$creds   = $this->get_user_credentials( $user_id );
		$cred_id = (string) $cred_id;
		if ( ! isset( $creds[ $cred_id ] ) ) {
			return false;
		}
		unset( $creds[ $cred_id ] );
		update_user_meta( absint( $user_id ), self::USER_META_KEYS, $creds );
		return true;
	}

	/**
	 * Inicia un desafío de autenticación WebAuthn para el inicio de sesión.
	 *
	 * @param string $username Nombre de usuario o email opcional (permite discoverable/resident keys si está vacío).
	 * @return array|WP_Error
	 */
	public function begin_authentication( $username = '' ) {
		try {
			$challenge = random_bytes( 32 );
			$token     = bin2hex( random_bytes( 16 ) );
		} catch ( Exception $e ) {
			return new WP_Error( 'rng_error', __( 'No se pudo generar desafío criptográfico.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$b64_challenge = self::b64u_encode( $challenge );
		$allow_creds   = array();
		$target_uid    = 0;

		if ( '' !== trim( (string) $username ) ) {
			$u = is_email( $username ) ? get_user_by( 'email', $username ) : get_user_by( 'login', $username );
			if ( $u instanceof WP_User ) {
				$target_uid = (int) $u->ID;
				foreach ( $this->get_user_credentials( $u->ID ) as $cred ) {
					if ( ! empty( $cred['id'] ) ) {
						$allow_creds[] = array(
							'type' => 'public-key',
							'id'   => $cred['id'],
						);
					}
				}
			}
		}

		set_transient(
			self::TRANSIENT_AUTH_PRE . $token,
			array(
				'challenge' => $b64_challenge,
				'user_id'   => $target_uid,
			),
			180
		);

		$options = array(
			'token'            => $token,
			'challenge'        => $b64_challenge,
			'rpId'             => $this->get_rp_id(),
			'timeout'          => 60000,
			'userVerification' => 'preferred',
		);
		if ( ! empty( $allow_creds ) ) {
			$options['allowCredentials'] = $allow_creds;
		}
		return $options;
	}

	/**
	 * Verifica una aserción WebAuthn y devuelve el WP_User autenticado si es válida.
	 *
	 * @param array $payload
	 * @return WP_User|WP_Error
	 */
	public function verify_authentication( $payload ) {
		$token = isset( $payload['token'] ) ? sanitize_key( (string) $payload['token'] ) : '';
		$state = '' !== $token ? get_transient( self::TRANSIENT_AUTH_PRE . $token ) : false;
		if ( '' !== $token ) {
			delete_transient( self::TRANSIENT_AUTH_PRE . $token );
		}
		if ( ! is_array( $state ) || empty( $state['challenge'] ) ) {
			return new WP_Error( 'challenge_expired', __( 'El desafío Passkey expiró o no es válido.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$cred_id_b64     = isset( $payload['id'] ) ? (string) $payload['id'] : '';
		$client_data_b64 = isset( $payload['clientDataJSON'] ) ? (string) $payload['clientDataJSON'] : '';
		$auth_data_b64   = isset( $payload['authenticatorData'] ) ? (string) $payload['authenticatorData'] : '';
		$sig_b64         = isset( $payload['signature'] ) ? (string) $payload['signature'] : '';

		$client_json = self::b64u_decode( $client_data_b64 );
		$auth_data   = self::b64u_decode( $auth_data_b64 );
		$signature   = self::b64u_decode( $sig_b64 );

		if ( '' === $cred_id_b64 || false === $client_json || false === $auth_data || false === $signature ) {
			return new WP_Error( 'invalid_assertion', __( 'Aserción WebAuthn incompleta o mal formada.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$client_check = $this->validate_client_data( $client_json, 'webauthn.get', $state['challenge'] );
		if ( is_wp_error( $client_check ) ) {
			return $client_check;
		}

		// Localizar usuario dueño del credential_id.
		$matched_user = null;
		$matched_cred = null;
		if ( ! empty( $state['user_id'] ) ) {
			$u     = get_userdata( (int) $state['user_id'] );
			$creds = $u ? $this->get_user_credentials( $u->ID ) : array();
			if ( $u instanceof WP_User && isset( $creds[ $cred_id_b64 ] ) ) {
				$matched_user = $u;
				$matched_cred = $creds[ $cred_id_b64 ];
			}
		} else {
			$users = get_users(
				array(
					'meta_key' => self::USER_META_KEYS, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
					'number'   => 100,
				)
			);
			foreach ( $users as $u ) {
				$creds = $this->get_user_credentials( $u->ID );
				if ( isset( $creds[ $cred_id_b64 ] ) ) {
					$matched_user = $u;
					$matched_cred = $creds[ $cred_id_b64 ];
					break;
				}
			}
		}

		if ( ! $matched_user instanceof WP_User || empty( $matched_cred['public_key_pem'] ) ) {
			return new WP_Error( 'unknown_credential', __( 'La Passkey presentada no está registrada en este sitio.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$verified = $this->verify_auth_data_and_signature(
			$auth_data,
			$client_json,
			$signature,
			$matched_cred['public_key_pem'],
			isset( $matched_cred['alg'] ) ? (int) $matched_cred['alg'] : -7,
			isset( $matched_cred['sign_count'] ) ? (int) $matched_cred['sign_count'] : 0
		);

		if ( is_wp_error( $verified ) ) {
			return $verified;
		}

		// Actualizar contador anti-clonación y fecha de último uso.
		$creds = $this->get_user_credentials( $matched_user->ID );
		if ( isset( $creds[ $cred_id_b64 ] ) ) {
			$creds[ $cred_id_b64 ]['sign_count']   = (int) $verified;
			$creds[ $cred_id_b64 ]['last_used_at'] = time();
			update_user_meta( $matched_user->ID, self::USER_META_KEYS, $creds );
		}

		return $matched_user;
	}

	/**
	 * Valida clientDataJSON (tipo, challenge y origen).
	 *
	 * @param string $client_json
	 * @param string $expected_type
	 * @param string $expected_challenge
	 * @return true|WP_Error
	 */
	public function validate_client_data( $client_json, $expected_type, $expected_challenge ) {
		$data = json_decode( $client_json, true );
		if ( ! is_array( $data ) ) {
			return new WP_Error( 'invalid_client_data', __( 'clientDataJSON inválido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		if ( ! isset( $data['type'] ) || $data['type'] !== $expected_type ) {
			return new WP_Error( 'invalid_type', __( 'Tipo de operación WebAuthn incorrecto.', 'solutiontech-seguridad-de-acceso' ) );
		}
		if ( ! isset( $data['challenge'] ) || ! hash_equals( (string) $expected_challenge, (string) $data['challenge'] ) ) {
			return new WP_Error( 'invalid_challenge', __( 'El desafío WebAuthn no coincide.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$origin  = isset( $data['origin'] ) ? strtolower( rtrim( (string) $data['origin'], '/' ) ) : '';
		$allowed = $this->get_expected_origins();
		if ( '' === $origin || ! in_array( $origin, $allowed, true ) ) {
			return new WP_Error( 'invalid_origin', __( 'Origen WebAuthn no autorizado para este dominio.', 'solutiontech-seguridad-de-acceso' ) );
		}
		return true;
	}

	/**
	 * Verifica authenticatorData, contador de firmas y firma criptográfica OpenSSL.
	 *
	 * @param string $auth_data
	 * @param string $client_json
	 * @param string $signature
	 * @param string $pem
	 * @param int    $alg
	 * @param int    $stored_sign_count
	 * @return int|WP_Error Nuevo signCount si es válido.
	 */
	public function verify_auth_data_and_signature( $auth_data, $client_json, $signature, $pem, $alg = -7, $stored_sign_count = 0 ) {
		if ( strlen( $auth_data ) < 37 ) {
			return new WP_Error( 'short_auth_data', __( 'authenticatorData demasiado corto.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$rp_hash      = substr( $auth_data, 0, 32 );
		$expected_rp  = hash( 'sha256', $this->get_rp_id(), true );
		if ( ! hash_equals( $expected_rp, $rp_hash ) ) {
			return new WP_Error( 'rp_id_mismatch', __( 'El identificador RP ID no coincide con este dominio.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$flags = ord( $auth_data[32] );
		if ( 0 === ( $flags & 0x01 ) ) {
			return new WP_Error( 'user_not_present', __( 'El autenticador no confirmó presencia del usuario.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$unpacked   = unpack( 'Ncnt', substr( $auth_data, 33, 4 ) );
		$sign_count = isset( $unpacked['cnt'] ) ? (int) $unpacked['cnt'] : 0;

		if ( $stored_sign_count > 0 && $sign_count > 0 && $sign_count <= $stored_sign_count ) {
			return new WP_Error( 'cloned_authenticator', __( 'Alerta de seguridad: contador de firma regresivo (posible llave clonada).', 'solutiontech-seguridad-de-acceso' ) );
		}

		$signed_payload = $auth_data . hash( 'sha256', $client_json, true );
		$sig_to_verify  = ( -7 === (int) $alg && 64 === strlen( $signature ) && "\x30" !== $signature[0] )
			? self::ecdsa_p1363_to_der( $signature )
			: $signature;

		$pubkey = openssl_pkey_get_public( $pem );
		if ( false === $pubkey ) {
			return new WP_Error( 'invalid_pubkey', __( 'No se pudo cargar la clave pública almacenada.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$ok = openssl_verify( $signed_payload, $sig_to_verify, $pubkey, OPENSSL_ALGO_SHA256 );
		if ( 1 !== $ok ) {
			return new WP_Error( 'invalid_signature', __( 'La firma criptográfica de la Passkey es inválida.', 'solutiontech-seguridad-de-acceso' ) );
		}

		return $sign_count;
	}

	/**
	 * Parsea un attestationObject CBOR para extraer credentialId y clave pública PEM.
	 *
	 * @param string $att_bin
	 * @return array|WP_Error
	 */
	public function parse_attestation_object( $att_bin ) {
		$offset = 0;
		$att    = self::cbor_decode( $att_bin, $offset );
		if ( ! is_array( $att ) || empty( $att['authData'] ) || ! is_string( $att['authData'] ) ) {
			return new WP_Error( 'invalid_attestation', __( 'Objeto de atestación CBOR inválido.', 'solutiontech-seguridad-de-acceso' ) );
		}
		$auth_data = $att['authData'];
		if ( strlen( $auth_data ) < 55 ) {
			return new WP_Error( 'short_auth_data', __( 'Datos del autenticador incompletos.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$rp_hash     = substr( $auth_data, 0, 32 );
		$expected_rp = hash( 'sha256', $this->get_rp_id(), true );
		if ( ! hash_equals( $expected_rp, $rp_hash ) ) {
			return new WP_Error( 'rp_id_mismatch', __( 'El RP ID de registro no coincide con este sitio.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$flags = ord( $auth_data[32] );
		if ( 0 === ( $flags & 0x01 ) || 0 === ( $flags & 0x40 ) ) {
			return new WP_Error( 'no_attested_cred', __( 'La respuesta WebAuthn no incluye credencial atestiguada.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$unpacked   = unpack( 'Ncnt', substr( $auth_data, 33, 4 ) );
		$sign_count = isset( $unpacked['cnt'] ) ? (int) $unpacked['cnt'] : 0;

		// Saltar AAGUID (16 bytes en pos 37..52), leer credIdLen (2 bytes en 53..54).
		$len_arr = unpack( 'nlen', substr( $auth_data, 53, 2 ) );
		$id_len  = isset( $len_arr['len'] ) ? (int) $len_arr['len'] : 0;
		if ( $id_len <= 0 || strlen( $auth_data ) < 55 + $id_len ) {
			return new WP_Error( 'invalid_cred_id', __( 'Longitud de identificador de credencial inválida.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$cred_id    = substr( $auth_data, 55, $id_len );
		$cose_bytes = substr( $auth_data, 55 + $id_len );
		$cose_off   = 0;
		$cose_key   = self::cbor_decode( $cose_bytes, $cose_off );

		if ( ! is_array( $cose_key ) || ! isset( $cose_key[1] ) ) {
			return new WP_Error( 'invalid_cose', __( 'Clave pública COSE no reconocida.', 'solutiontech-seguridad-de-acceso' ) );
		}

		$kty = (int) $cose_key[1];
		$alg = isset( $cose_key[3] ) ? (int) $cose_key[3] : -7;
		$pem = null;

		if ( 2 === $kty && isset( $cose_key[-2], $cose_key[-3] ) ) {
			// EC2 P-256 (ES256).
			$x   = str_pad( (string) $cose_key[-2], 32, "\x00", STR_PAD_LEFT );
			$y   = str_pad( (string) $cose_key[-3], 32, "\x00", STR_PAD_LEFT );
			$der = hex2bin( '3059301306072a8648ce3d020106082a8648ce3d030107034200' ) . "\x04" . $x . $y;
			$pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $der ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
		} elseif ( 3 === $kty && isset( $cose_key[-1], $cose_key[-2] ) ) {
			// RSA (RS256).
			$pem = self::rsa_cose_to_pem( (string) $cose_key[-1], (string) $cose_key[-2] );
		} else {
			return new WP_Error( 'unsupported_alg', __( 'Algoritmo criptográfico WebAuthn no soportado (use ES256 o RS256).', 'solutiontech-seguridad-de-acceso' ) );
		}

		if ( false === openssl_pkey_get_public( $pem ) ) {
			return new WP_Error( 'invalid_pem', __( 'No se pudo convertir la clave pública COSE a formato PEM.', 'solutiontech-seguridad-de-acceso' ) );
		}

		return array(
			'credential_id_b64' => self::b64u_encode( $cred_id ),
			'public_key_pem'    => $pem,
			'alg'               => $alg,
			'sign_count'        => $sign_count,
		);
	}

	/**
	 * Convierte firma ECDSA cruda (r || s de 64 bytes) a formato ASN.1 DER para OpenSSL.
	 *
	 * @param string $sig
	 * @return string
	 */
	public static function ecdsa_p1363_to_der( $sig ) {
		$r = substr( $sig, 0, 32 );
		$s = substr( $sig, 32, 32 );

		$encode_int = static function ( $bin ) {
			$bin = ltrim( $bin, "\x00" );
			if ( '' === $bin ) {
				$bin = "\x00";
			}
			if ( ord( $bin[0] ) >= 0x80 ) {
				$bin = "\x00" . $bin;
			}
			return "\x02" . chr( strlen( $bin ) ) . $bin;
		};

		$body = $encode_int( $r ) . $encode_int( $s );
		return "\x30" . chr( strlen( $body ) ) . $body;
	}

	/**
	 * Convierte módulo y exponente RSA COSE a PEM SubjectPublicKeyInfo.
	 *
	 * @param string $n
	 * @param string $e
	 * @return string
	 */
	private static function rsa_cose_to_pem( $n, $e ) {
		$asn1_len = static function ( $len ) {
			if ( $len < 128 ) {
				return chr( $len );
			}
			$bytes = ltrim( pack( 'N', $len ), "\x00" );
			return chr( 0x80 | strlen( $bytes ) ) . $bytes;
		};
		$asn1_int = static function ( $bin ) use ( $asn1_len ) {
			$bin = ltrim( $bin, "\x00" );
			if ( '' === $bin || ord( $bin[0] ) >= 0x80 ) {
				$bin = "\x00" . $bin;
			}
			return "\x02" . $asn1_len( strlen( $bin ) ) . $bin;
		};

		$rsa_pub  = $asn1_int( $n ) . $asn1_int( $e );
		$rsa_seq  = "\x30" . $asn1_len( strlen( $rsa_pub ) ) . $rsa_pub;
		$bit_str  = "\x03" . $asn1_len( strlen( $rsa_seq ) + 1 ) . "\x00" . $rsa_seq;
		$alg_id   = hex2bin( '300d06092a864886f70d0101010500' );
		$spki_seq = "\x30" . $asn1_len( strlen( $alg_id . $bit_str ) ) . $alg_id . $bit_str;

		return "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $spki_seq ), 64, "\n" ) . "-----END PUBLIC KEY-----\n";
	}

	/**
	 * Decodificador CBOR minimalista conforme a RFC 8949 para estructuras WebAuthn/COSE.
	 *
	 * @param string $data
	 * @param int    $offset
	 * @param int    $depth
	 * @return mixed
	 */
	public static function cbor_decode( $data, &$offset = 0, $depth = 0 ) {
		if ( $depth > 16 || $offset >= strlen( $data ) ) {
			return null;
		}
		$initial    = ord( $data[ $offset++ ] );
		$major_type = $initial >> 5;
		$add_info   = $initial & 0x1f;

		$read_uint = static function ( $info ) use ( $data, &$offset ) {
			if ( $info < 24 ) {
				return $info;
			}
			if ( 24 === $info && $offset < strlen( $data ) ) {
				return ord( $data[ $offset++ ] );
			}
			if ( 25 === $info && $offset + 2 <= strlen( $data ) ) {
				$v = unpack( 'n', substr( $data, $offset, 2 ) );
				$offset += 2;
				return $v[1];
			}
			if ( 26 === $info && $offset + 4 <= strlen( $data ) ) {
				$v = unpack( 'N', substr( $data, $offset, 4 ) );
				$offset += 4;
				return $v[1];
			}
			if ( 27 === $info && $offset + 8 <= strlen( $data ) ) {
				$v = unpack( 'J', substr( $data, $offset, 8 ) );
				$offset += 8;
				return $v[1];
			}
			return 0;
		};

		switch ( $major_type ) {
			case 0: // Unsigned integer.
				return $read_uint( $add_info );
			case 1: // Negative integer.
				return -1 - $read_uint( $add_info );
			case 2: // Byte string.
			case 3: // Text string.
				$len = $read_uint( $add_info );
				$out = substr( $data, $offset, $len );
				$offset += $len;
				return $out;
			case 4: // Array.
				$len = $read_uint( $add_info );
				$arr = array();
				for ( $i = 0; $i < $len; $i++ ) {
					$arr[] = self::cbor_decode( $data, $offset, $depth + 1 );
				}
				return $arr;
			case 5: // Map.
				$len = $read_uint( $add_info );
				$map = array();
				for ( $i = 0; $i < $len; $i++ ) {
					$k = self::cbor_decode( $data, $offset, $depth + 1 );
					$v = self::cbor_decode( $data, $offset, $depth + 1 );
					if ( is_int( $k ) || is_string( $k ) ) {
						$map[ $k ] = $v;
					}
				}
				return $map;
			case 7: // Simple / Boolean / Null.
				if ( 20 === $add_info ) {
					return false;
				}
				if ( 21 === $add_info ) {
					return true;
				}
				return null;
			default:
				return null;
		}
	}
}
