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
			$secret .= $alphabet[ wp_rand( 0, 31 ) ];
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
	 * Valida un código TOTP considerando tolerancia de deriva de reloj.
	 *
	 * @param string $secret      Clave secreta Base32.
	 * @param string $code        Código de 6 dígitos introducido.
	 * @param int    $discrepancy Ventana de discrepancia.
	 * @return bool
	 */
	public function verify_totp_code( $secret, $code, $discrepancy = 1 ) {
		$code = trim( (string) $code );
		if ( 6 !== strlen( $code ) || '' === $secret ) {
			return false;
		}
		$current_slice = floor( time() / 30 );
		for ( $i = -$discrepancy; $i <= $discrepancy; $i++ ) {
			$calculated = $this->get_totp_code( $secret, $current_slice + $i );
			if ( hash_equals( $calculated, $code ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Genera un conjunto de códigos de recuperación de respaldo alfanuméricos.
	 *
	 * @param int $count Cantidad de códigos a generar.
	 * @return array
	 */
	public function generate_backup_codes( $count = 8 ) {
		$codes = array();
		for ( $i = 0; $i < $count; $i++ ) {
			$part1 = wp_rand( 1000, 9999 );
			$part2 = wp_rand( 1000, 9999 );
			$codes[] = $part1 . '-' . $part2;
		}
		return $codes;
	}
}
