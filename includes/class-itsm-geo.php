<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * IP -> country lookups with a local database cache. Only used when country blocking
 * or Live Traffic geolocation is enabled by the administrator (see readme "External Services").
 */
class ITSM_Geo {

	public static function country( $ip ) {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || ITSM_Utils::is_private_ip( $ip ) ) {
			return '';
		}
		// Cloudflare provides this header for free, but only a request that really came through a
		// Cloudflare edge (or a configured trusted proxy) may set it; anyone else could spoof it.
		if ( ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) && ITSM_Utils::get_ip() === $ip ) {
			$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
			$via_cf = ITSM_Utils::is_cloudflare_edge( $remote ) || ITSM_Utils::ip_in_list( $remote, ITSM_Options::lines( 'trusted_proxies' ) );
			if ( $via_cf ) {
				$cc = strtoupper( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) );
				if ( preg_match( '/^[A-Z]{2}$/', $cc ) ) {
					return $cc;
				}
			}
		}

		global $wpdb;
		$table = $wpdb->prefix . 'itsm_geo_cache';
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT country, cached_at FROM {$wpdb->prefix}itsm_geo_cache WHERE ip = %s", $ip ) ); // phpcs:ignore
		if ( $row ) {
			// Known countries are kept for 30 days; a failed lookup only for 10 minutes so an outage or
			// rate limit never exempts an address from an allow-only rule for a month.
			$ttl = '' === (string) $row->country ? 10 * MINUTE_IN_SECONDS : 30 * DAY_IN_SECONDS;
			if ( strtotime( $row->cached_at . ' UTC' ) > time() - $ttl ) {
				return (string) $row->country;
			}
		}

		$cc = self::remote_lookup( $ip );
		$wpdb->replace( $table, array( 'ip' => $ip, 'country' => $cc, 'cached_at' => ITSM_Utils::now() ) );
		return $cc;
	}

	private static function remote_lookup( $ip ) {
		$provider = ITSM_Options::get( 'cb_geo_provider', 'ipapi.co' );
		$key      = ITSM_Options::get( 'cb_geo_api_key', '' );
		switch ( $provider ) {
			case 'ipinfo':
				$url = 'https://ipinfo.io/' . rawurlencode( $ip ) . '/country' . ( $key ? '?token=' . rawurlencode( $key ) : '' );
				break;
			case 'ipapi.co':
				$url = 'https://ipapi.co/' . rawurlencode( $ip ) . '/country/' . ( $key ? '?key=' . rawurlencode( $key ) : '' );
				break;
			case 'cloudflare':
				return ''; // header only
			default: // also a stored 'ip-api' choice of an earlier release: only HTTPS services are used
				$url = 'https://ipapi.co/' . rawurlencode( $ip ) . '/country/' . ( $key ? '?key=' . rawurlencode( $key ) : '' );
				break;
		}
		$res = wp_remote_get( $url, array( 'timeout' => 4, 'user-agent' => 'itsMalicious/' . ITSM_VERSION ) );
		if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) ) {
			return '';
		}
		$body = strtoupper( trim( wp_remote_retrieve_body( $res ) ) );
		return preg_match( '/^[A-Z]{2}$/', $body ) ? $body : '';
	}

	public static function flag( $cc ) {
		$cc = strtoupper( (string) $cc );
		if ( ! preg_match( '/^[A-Z]{2}$/', $cc ) || ! function_exists( 'mb_chr' ) ) {
			return '';
		}
		$a = mb_chr( 0x1F1E6 + ord( $cc[0] ) - 65 );
		$b = mb_chr( 0x1F1E6 + ord( $cc[1] ) - 65 );
		return $a . $b;
	}
}
