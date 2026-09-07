<?php
/**
 * Módulo de Autenticación de Dos Factores (2FA), TOTP y Códigos de Respaldo.
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_Two_Factor {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}

	/**
	 * Genera una clave secreta Base32 segura para TOTP.
	 *
	 * @param int $length Longitud de la clave secreta.
	 * @return string
	 */
	public function generate_totp_secret( $length = 16 ) {
		$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$secret   = '';
		for ( $i = 0; $i < $length; $i++ ) {
			try {
				$idx = random_int( 0, 31 );
			} catch ( Exception $e ) {
				$idx = wp_rand( 0, 31 );
			}
			$secret .= $alphabet[ $idx ];
		}
		return $secret;
	}

	/**
	 * Decodifica una cadena Base32 a binario.
	 *
	 * @param string $secret Cadena en base 32.
	 * @return string
	 */
	public function base32_decode( $secret ) {
		$alphabet  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$secret    = strtoupper( trim( (string) $secret ) );
		$buffer    = 0;
		$bits_left = 0;
		$result    = '';
		$len       = strlen( $secret );

		for ( $i = 0; $i < $len; $i++ ) {
			$val = strpos( $alphabet, $secret[ $i ] );
			if ( false === $val ) {
				continue;
			}
			$buffer    = ( $buffer << 5 ) | $val;
			$bits_left += 5;
			if ( $bits_left >= 8 ) {
				$bits_left -= 8;
				$result    .= chr( ( $buffer >> $bits_left ) & 0xFF );
			}
		}
		return $result;
	}

	/**
	 * Calcula el código TOTP numérico de 6 dígitos para una clave y ventana temporal (RFC 6238).
	 *
	 * @param string   $secret     Clave secreta Base32.
	 * @param int|null $time_slice Ventana de tiempo de 30 segundos.
	 * @return string
	 */
	public function get_totp_code( $secret, $time_slice = null ) {
		if ( null === $time_slice ) {
			$time_slice = floor( time() / 30 );
		}
		$secret_bin = $this->base32_decode( $secret );
		if ( '' === $secret_bin ) {
			return '';
		}
		$time_bin = pack( 'N*', 0 ) . pack( 'N*', $time_slice );
		$hash     = hash_hmac( 'sha1', $time_bin, $secret_bin, true );
		$offset   = ord( $hash[19] ) & 0x0F;
		$binary   = ( ( ord( $hash[ $offset ] ) & 0x7F ) << 24 ) |
					( ( ord( $hash[ $offset + 1 ] ) & 0xFF ) << 16 ) |
					( ( ord( $hash[ $offset + 2 ] ) & 0xFF ) << 8 ) |
					( ord( $hash[ $offset + 3 ] ) & 0xFF );
		$otp      = $binary % 1000000;
		return str_pad( (string) $otp, 6, '0', STR_PAD_LEFT );
	}

	/**
	 * Valida un código TOTP considerando tolerancia de deriva de reloj y protección anti-replay.
	 *
	 * @param string $secret      Clave secreta Base32.
	 * @param string $code        Código de 6 dígitos introducido.
	 * @param int    $discrepancy Ventana de discrepancia.
	 * @param int    $user_id     ID de usuario opcional para validar anti-replay.
	 * @return bool
	 */
	public function verify_totp_code( $secret, $code, $discrepancy = 1, $user_id = 0 ) {
		$code = trim( (string) $code );
		if ( 6 !== strlen( $code ) || '' === $secret ) {
			return false;
		}
		$current_slice = (int) floor( time() / 30 );
		$last_slice    = 0;
		if ( $user_id > 0 ) {
			$last_slice = (int) get_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_last_slice', true );
			if ( ! $last_slice ) {
				$last_slice = (int) get_user_meta( $user_id, 'st_totp_last_slice', true );
			}
		}

		for ( $i = -$discrepancy; $i <= $discrepancy; $i++ ) {
			$slice = $current_slice + $i;
			if ( $user_id > 0 && $slice <= $last_slice ) {
				continue; // Prevenir reutilización del mismo token o ventana anterior (Anti-replay RFC 6238)
			}
			$calculated = $this->get_totp_code( $secret, $slice );
			if ( hash_equals( $calculated, $code ) ) {
				if ( $user_id > 0 ) {
					update_user_meta( $user_id, 'solutiontech_seguridad_acceso_totp_last_slice', $slice );
				}
				return true;
			}
		}
		return false;
	}

	/**
	 * Genera un conjunto de códigos de recuperación de respaldo alfanuméricos de alta entropía.
	 *
	 * @param int $count Cantidad de códigos a generar.
	 * @return array
	 */
	public function generate_backup_codes( $count = 8 ) {
		$codes = array();
		for ( $i = 0; $i < $count; $i++ ) {
			try {
				$hex = bin2hex( random_bytes( 5 ) );
			} catch ( Exception $e ) {
				$hex = strtolower( wp_generate_password( 10, false, false ) );
			}
			$part1   = strtoupper( substr( $hex, 0, 5 ) );
			$part2   = strtoupper( substr( $hex, 5, 5 ) );
			$codes[] = $part1 . '-' . $part2;
		}
		return $codes;
	}
}
