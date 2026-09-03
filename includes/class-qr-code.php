<?php
/**
 * Generador local y seguro de códigos QR en formato SVG (Pure PHP, Offline, No Telemetry).
 *
 * @package Solutiontech_Seguridad_Acceso
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Solutiontech_Seguridad_Acceso_QR {

	private static function get_reed_solomon_tables() {
		static $tables = null;
		if ( null !== $tables ) {
			return $tables;
		}
		$exp = array_fill( 0, 512, 0 );
		$log = array_fill( 0, 256, 0 );
		$x   = 1;
		for ( $i = 0; $i < 255; $i++ ) {
			$exp[ $i ]       = $x;
			$exp[ $i + 255 ] = $x;
			$log[ $x ]       = $i;
			$x             <<= 1;
			if ( $x & 0x100 ) {
				$x ^= 0x11D;
			}
		}
		$tables = array(
			'exp' => $exp,
			'log' => $log,
		);
		return $tables;
	}

	private static function gf_mul( $x, $y ) {
		if ( 0 === $x || 0 === $y ) {
			return 0;
		}
		$t = self::get_reed_solomon_tables();
		return $t['exp'][ $t['log'][ $x ] + $t['log'][ $y ] ];
	}

	private static function rs_generator_poly( $ec_count ) {
		$poly = array( 1 );
		$t    = self::get_reed_solomon_tables();
		for ( $i = 0; $i < $ec_count; $i++ ) {
			$root = $t['exp'][ $i ];
			$next = array_fill( 0, count( $poly ) + 1, 0 );
			for ( $j = 0; $j < count( $poly ); $j++ ) {
				$next[ $j ]     ^= self::gf_mul( $poly[ $j ], $root );
				$next[ $j + 1 ] ^= $poly[ $j ];
			}
			$poly = $next;
		}
		return $poly;
	}

	private static function rs_encode( $data, $ec_count ) {
		$gen = self::rs_generator_poly( $ec_count );
		$msg = array_merge( $data, array_fill( 0, $ec_count, 0 ) );
		for ( $i = 0; $i < count( $data ); $i++ ) {
			$coef = $msg[ $i ];
			if ( 0 !== $coef ) {
				for ( $j = 0; $j < count( $gen ); $j++ ) {
					$msg[ $i + $j ] ^= self::gf_mul( $gen[ $j ], $coef );
				}
			}
		}
		return array_slice( $msg, count( $data ) );
	}

	/**
	 * Genera markup SVG local de código QR para una URL o cadena sin dependencias externas.
	 *
	 * @param string $text Texto a codificar.
	 * @param int    $size Tamaño en píxeles.
	 * @return string Código SVG renderizable en HTML.
	 */
	public static function get_svg( $text, $size = 180 ) {
		$len     = strlen( $text );
		$version = 6;
		if ( $len > 130 ) {
			$version = 8;
		} elseif ( $len < 70 ) {
			$version = 4;
		}

		$modules_count = 17 + 4 * $version;
		$matrix        = array_fill( 0, $modules_count, array_fill( 0, $modules_count, null ) );
		$reserved      = array_fill( 0, $modules_count, array_fill( 0, $modules_count, false ) );

		// Finder patterns
		$finders = array( array( 0, 0 ), array( $modules_count - 7, 0 ), array( 0, $modules_count - 7 ) );
		foreach ( $finders as $f ) {
			$r0 = $f[0];
			$c0 = $f[1];
			for ( $r = -1; $r <= 7; $r++ ) {
				for ( $c = -1; $c <= 7; $c++ ) {
					$rr = $r0 + $r;
					$cc = $c0 + $c;
					if ( $rr >= 0 && $rr < $modules_count && $cc >= 0 && $cc < $modules_count ) {
						$reserved[ $rr ][ $cc ] = true;
						if ( $r >= 0 && $r <= 6 && $c >= 0 && $c <= 6 ) {
							$is_black               = ( 0 === $r || 6 === $r || 0 === $c || 6 === $c || ( $r >= 2 && $r <= 4 && $c >= 2 && $c <= 4 ) );
							$matrix[ $rr ][ $cc ] = $is_black ? 1 : 0;
						} else {
							$matrix[ $rr ][ $cc ] = 0;
						}
					}
				}
			}
		}

		// Timing patterns
		for ( $i = 8; $i < $modules_count - 8; $i++ ) {
			if ( null === $matrix[ 6 ][ $i ] ) {
				$matrix[ 6 ][ $i ]   = ( 0 === $i % 2 ) ? 1 : 0;
				$reserved[ 6 ][ $i ] = true;
			}
			if ( null === $matrix[ $i ][ 6 ] ) {
				$matrix[ $i ][ 6 ]   = ( 0 === $i % 2 ) ? 1 : 0;
				$reserved[ $i ][ 6 ] = true;
			}
		}

		// Alignment patterns
		$align_positions = array(
			4 => array( 6, 26 ),
			6 => array( 6, 34 ),
			8 => array( 6, 24, 42 ),
		);
		$aligns          = isset( $align_positions[ $version ] ) ? $align_positions[ $version ] : array( 6, $modules_count - 7 );
		foreach ( $aligns as $ar ) {
			foreach ( $aligns as $ac ) {
				if ( ( 6 === $ar && 6 === $ac ) || ( 6 === $ar && $ac === $modules_count - 7 ) || ( $ar === $modules_count - 7 && 6 === $ac ) ) {
					continue;
				}
				for ( $r = -2; $r <= 2; $r++ ) {
					for ( $c = -2; $c <= 2; $c++ ) {
						$rr                     = $ar + $r;
						$cc                     = $ac + $c;
						$reserved[ $rr ][ $cc ] = true;
						$matrix[ $rr ][ $cc ]   = ( abs( $r ) === 2 || abs( $c ) === 2 || ( 0 === $r && 0 === $c ) ) ? 1 : 0;
					}
				}
			}
		}

		// Dark module & format reserve
		$matrix[ 4 * $version + 9 ][ 8 ]   = 1;
		$reserved[ 4 * $version + 9 ][ 8 ] = true;

		for ( $i = 0; $i < 9; $i++ ) {
			$reserved[ 8 ][ $i ]                     = true;
			$reserved[ $i ][ 8 ]                     = true;
			$reserved[ $modules_count - 1 - $i ][ 8 ] = true;
			$reserved[ 8 ][ $modules_count - 1 - $i ] = true;
		}

		// Data encoding (Byte mode: 0100 + char count + bytes)
		$bit_stream  = '0100';
		$bit_stream .= str_pad( decbin( $len ), 8, '0', STR_PAD_LEFT );
		for ( $i = 0; $i < $len; $i++ ) {
			$bit_stream .= str_pad( decbin( ord( $text[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}

		// Capacity in codewords (Version 6-M: 136 data codewords, 48 EC codewords = 184 total)
		$capacities = array(
			4 => array(
				'data'  => 64,
				'ec'    => 36,
				'total' => 100,
			),
			6 => array(
				'data'  => 136,
				'ec'    => 48,
				'total' => 184,
			),
			8 => array(
				'data'  => 192,
				'ec'    => 68,
				'total' => 260,
			),
		);
		$cap        = isset( $capacities[ $version ] ) ? $capacities[ $version ] : $capacities[ 6 ];
		$total_bits = $cap['data'] * 8;

		// Terminator & padding
		$bit_stream .= '0000';
		if ( strlen( $bit_stream ) > $total_bits ) {
			$bit_stream = substr( $bit_stream, 0, $total_bits );
		}
		while ( 0 !== strlen( $bit_stream ) % 8 ) {
			$bit_stream .= '0';
		}
		$pad_bytes = array( '11101100', '00010001' );
		$p         = 0;
		while ( strlen( $bit_stream ) < $total_bits ) {
			$bit_stream .= $pad_bytes[ $p % 2 ];
			$p++;
		}

		$data_codewords = array();
		for ( $i = 0; $i < strlen( $bit_stream ); $i += 8 ) {
			$data_codewords[] = bindec( substr( $bit_stream, $i, 8 ) );
		}

		// RS Error Correction
		$ec_codewords  = self::rs_encode( $data_codewords, $cap['ec'] );
		$all_codewords = array_merge( $data_codewords, $ec_codewords );

		// Place data in matrix
		$all_bits = '';
		foreach ( $all_codewords as $cw ) {
			$all_bits .= str_pad( decbin( $cw ), 8, '0', STR_PAD_LEFT );
		}

		$bit_idx = 0;
		$bit_len = strlen( $all_bits );
		$row     = $modules_count - 1;
		$col     = $modules_count - 1;
		$dir     = -1;

		while ( $col > 0 ) {
			if ( 6 === $col ) {
				$col--;
			}
			for ( $r = 0; $r < $modules_count; $r++ ) {
				$curr_row = ( -1 === $dir ) ? ( $modules_count - 1 - $r ) : $r;
				for ( $c = 0; $c < 2; $c++ ) {
					$curr_col = $col - $c;
					if ( ! $reserved[ $curr_row ][ $curr_col ] ) {
						$bit = ( $bit_idx < $bit_len ) ? (int) $all_bits[ $bit_idx ] : 0;
						$bit_idx++;
						// Apply standard mask (pattern 0: (row + col) % 2 == 0)
						$mask                              = ( 0 === ( $curr_row + $curr_col ) % 2 ) ? 1 : 0;
						$matrix[ $curr_row ][ $curr_col ] = $bit ^ $mask;
					}
				}
			}
			$col -= 2;
			$dir  = -$dir;
		}

		// Format info (Mask 0, Level M => 000 00 -> with BCH & XOR 0x5412 = 101010000010010)
		$fmt_bits    = '101010000010010';
		$fmt_coords1 = array( array( 8, 0 ), array( 8, 1 ), array( 8, 2 ), array( 8, 3 ), array( 8, 4 ), array( 8, 5 ), array( 8, 7 ), array( 8, 8 ), array( 7, 8 ), array( 5, 8 ), array( 4, 8 ), array( 3, 8 ), array( 2, 8 ), array( 1, 8 ), array( 0, 8 ) );
		for ( $i = 0; $i < 15; $i++ ) {
			$matrix[ $fmt_coords1[ $i ][0] ][ $fmt_coords1[ $i ][1] ] = (int) $fmt_bits[ $i ];
		}
		for ( $i = 0; $i < 7; $i++ ) {
			$matrix[ $modules_count - 1 - $i ][ 8 ] = (int) $fmt_bits[ $i ];
		}
		for ( $i = 7; $i < 15; $i++ ) {
			$matrix[ 8 ][ $modules_count - 15 + $i ] = (int) $fmt_bits[ $i ];
		}

		// Build SVG markup
		$scale  = max( 1, (int) floor( $size / ( $modules_count + 4 ) ) );
		$offset = 2 * $scale;
		$dim    = ( $modules_count + 4 ) * $scale;

		$rects = '';
		for ( $r = 0; $r < $modules_count; $r++ ) {
			for ( $c = 0; $c < $modules_count; $c++ ) {
				if ( 1 === $matrix[ $r ][ $c ] ) {
					$x      = $offset + $c * $scale;
					$y      = $offset + $r * $scale;
					$rects .= '<rect x="' . $x . '" y="' . $y . '" width="' . $scale . '" height="' . $scale . '" fill="#0f172a"/>';
				}
			}
		}

		return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $dim . ' ' . $dim . '" width="' . $size . '" height="' . $size . '" style="border-radius:8px;background:#ffffff;padding:6px;border:1px solid #e2e8f0;display:inline-block;"><rect width="' . $dim . '" height="' . $dim . '" fill="#ffffff"/>' . $rects . '</svg>';
	}
}
