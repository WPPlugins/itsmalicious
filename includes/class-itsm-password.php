<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Password strength and breach checks (Have I Been Pwned k-anonymity API; only the first 5
 * characters of the SHA-1 hash ever leave the server).
 */
class ITSM_Password {

	public static function is_strong( $password ) {
		if ( strlen( $password ) < 12 ) {
			return false;
		}
		$classes = 0;
		$classes += preg_match( '/[a-z]/', $password ) ? 1 : 0;
		$classes += preg_match( '/[A-Z]/', $password ) ? 1 : 0;
		$classes += preg_match( '/[0-9]/', $password ) ? 1 : 0;
		$classes += preg_match( '/[^a-zA-Z0-9]/', $password ) ? 1 : 0;
		return $classes >= 3 && ! self::is_common( $password );
	}

	public static function is_common( $password ) {
		$common = array( 'password', 'password1', 'password123', '123456', '12345678', '123456789', 'qwerty', 'abc123', 'letmein', 'welcome', 'admin', 'admin123', 'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'master', 'sunshine', 'princess', 'login', 'passw0rd', 'wordpress', 'changeme', 'trustno1', '1234567890' );
		return in_array( strtolower( $password ), $common, true );
	}

	public static function is_breached( $password ) {
		$sha    = strtoupper( sha1( $password ) );
		$prefix = substr( $sha, 0, 5 );
		$suffix = substr( $sha, 5 );
		$cache  = get_transient( 'itsm_hibp_' . $prefix );
		if ( false === $cache ) {
			$res = wp_remote_get( 'https://api.pwnedpasswords.com/range/' . $prefix, array( 'timeout' => 5, 'headers' => array( 'Add-Padding' => 'true', 'User-Agent' => 'itsMalicious-WordPress/' . ITSM_VERSION ) ) );
			if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) || '' === trim( (string) wp_remote_retrieve_body( $res ) ) ) {
				return null; // the service gave no answer: unknown, which is neither "breached" nor "not breached"
			}
			$cache = wp_remote_retrieve_body( $res );
			set_transient( 'itsm_hibp_' . $prefix, $cache, DAY_IN_SECONDS );
		}
		foreach ( explode( "\n", $cache ) as $line ) {
			$parts = explode( ':', trim( $line ) );
			if ( count( $parts ) === 2 && $parts[0] === $suffix && (int) $parts[1] > 0 ) {
				return true;
			}
		}
		return false;
	}

	public static function score( $password ) {
		$s = 0;
		$s += min( 40, strlen( $password ) * 3 );
		$s += preg_match( '/[a-z]/', $password ) ? 10 : 0;
		$s += preg_match( '/[A-Z]/', $password ) ? 15 : 0;
		$s += preg_match( '/[0-9]/', $password ) ? 15 : 0;
		$s += preg_match( '/[^a-zA-Z0-9]/', $password ) ? 20 : 0;
		if ( self::is_common( $password ) ) {
			$s = 5;
		}
		return min( 100, $s );
	}
}
