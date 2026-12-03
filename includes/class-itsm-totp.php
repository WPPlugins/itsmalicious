<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** RFC 6238 TOTP implementation (no external dependency). */
class ITSM_TOTP {

	const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	public static function generate_secret( $length = 32 ) {
		$s = '';
		for ( $i = 0; $i < $length; $i++ ) {
			$s .= self::ALPHABET[ random_int( 0, 31 ) ];
		}
		return $s;
	}

	public static function base32_decode( $b32 ) {
		$b32   = strtoupper( preg_replace( '/[^A-Z2-7]/i', '', $b32 ) );
		$bits  = '';
		$out   = '';
		for ( $i = 0, $l = strlen( $b32 ); $i < $l; $i++ ) {
			$bits .= str_pad( decbin( strpos( self::ALPHABET, $b32[ $i ] ) ), 5, '0', STR_PAD_LEFT );
		}
		for ( $i = 0, $l = strlen( $bits ) - 7; $i < $l; $i += 8 ) {
			$out .= chr( bindec( substr( $bits, $i, 8 ) ) );
		}
		return $out;
	}

	public static function code( $secret, $timeslice = null, $digits = 6 ) {
		if ( null === $timeslice ) {
			$timeslice = (int) floor( time() / 30 );
		}
		$key  = self::base32_decode( $secret );
		$time = pack( 'N*', 0 ) . pack( 'N*', $timeslice );
		$hash = hash_hmac( 'sha1', $time, $key, true );
		$off  = ord( substr( $hash, -1 ) ) & 0x0F;
		$part = substr( $hash, $off, 4 );
		$val  = unpack( 'N', $part )[1] & 0x7FFFFFFF;
		return str_pad( (string) ( $val % pow( 10, $digits ) ), $digits, '0', STR_PAD_LEFT );
	}

	public static function verify( $secret, $code, $window = 1 ) {
		$code = preg_replace( '/\s+/', '', (string) $code );
		if ( strlen( $code ) !== 6 ) {
			return false;
		}
		$slice = (int) floor( time() / 30 );
		for ( $i = -$window; $i <= $window; $i++ ) {
			if ( hash_equals( self::code( $secret, $slice + $i ), $code ) ) {
				return $slice + $i;
			}
		}
		return false;
	}

	public static function otpauth_uri( $secret, $label, $issuer ) {
		return 'otpauth://totp/' . rawurlencode( $issuer . ':' . $label ) . '?secret=' . $secret . '&issuer=' . rawurlencode( $issuer ) . '&algorithm=SHA1&digits=6&period=30';
	}

	public static function recovery_codes( $n = 5 ) {
		$codes = array();
		for ( $i = 0; $i < $n; $i++ ) {
			$codes[] = strtolower( substr( bin2hex( random_bytes( 8 ) ), 0, 16 ) );
		}
		return $codes;
	}
}
