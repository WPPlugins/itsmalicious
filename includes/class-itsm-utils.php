<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

class ITSM_Utils {

	public static function now() {
		return current_time( 'mysql', true );
	}

	/** Determine the visitor's IP using the configured method. */
	public static function get_ip() {
		static $ip = null;
		if ( null !== $ip ) {
			return $ip;
		}
		$method = ITSM_Options::get( 'how_get_ips', 'auto' );
		if ( ! in_array( $method, array( 'auto', 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ), true ) ) {
			$method = 'auto';
		}
		$candidates = array();

		if ( 'auto' === $method ) {
			$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
			// Forwarded headers are only believed when a proxy is really in front of PHP: the connecting
			// address is a Cloudflare edge, a configured trusted proxy, or a private/loopback address
			// (local reverse proxy). Otherwise one spoofed header could impersonate an allowlisted IP.
			if ( self::is_cloudflare_edge( $remote ) && ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) {
				$candidates[] = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
			} elseif ( self::is_trusted_proxy( $remote ) ) {
				foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ) as $h ) {
					if ( ! empty( $_SERVER[ $h ] ) ) {
						$candidates[] = sanitize_text_field( wp_unslash( $_SERVER[ $h ] ) );
					}
				}
			}
			$candidates[] = $remote;
		} elseif ( ! empty( $_SERVER[ $method ] ) ) {
			$candidates[] = sanitize_text_field( wp_unslash( $_SERVER[ $method ] ) );
			$candidates[] = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		} else {
			$candidates[] = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		}

		foreach ( $candidates as $raw ) {
			foreach ( array_map( 'trim', explode( ',', $raw ) ) as $part ) {
				$part = preg_replace( '/:\d+$/', '', $part ); // strip port on IPv4
				if ( filter_var( $part, FILTER_VALIDATE_IP ) && ! self::is_private_ip( $part ) ) {
					$ip = $part;
					return $ip;
				}
			}
		}
		foreach ( $candidates as $raw ) {
			$part = trim( explode( ',', $raw )[0] );
			if ( filter_var( $part, FILTER_VALIDATE_IP ) ) {
				$ip = $part;
				return $ip;
			}
		}
		$ip = '0.0.0.0';
		return $ip;
	}

	/** Connecting address is a Cloudflare edge (published ranges), so CF-* headers can be trusted. */
	public static function is_cloudflare_edge( $remote ) {
		return '' !== (string) $remote && self::ip_in_list( $remote, self::service_ranges( 'cloudflare' ) );
	}

	/** Connecting address is a proxy whose forwarded headers may be believed. */
	public static function is_trusted_proxy( $remote ) {
		if ( '' === (string) $remote ) {
			return false;
		}
		$trusted = ITSM_Options::lines( 'trusted_proxies' );
		if ( $trusted && self::ip_in_list( $remote, $trusted ) ) {
			return true;
		}
		return self::is_private_ip( $remote ) || self::is_cloudflare_edge( $remote );
	}

	/**
	 * Explains the current IP detection for the settings / compatibility screens: which header is
	 * honoured, and whether a forwarded header is present but ignored because the proxy is unknown.
	 */
	public static function proxy_status() {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$fwd    = '';
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ) as $h ) {
			if ( ! empty( $_SERVER[ $h ] ) ) {
				$fwd = str_replace( array( 'HTTP_', '_' ), array( '', '-' ), $h );
				break;
			}
		}
		return array(
			'remote'     => $remote,
			'forwarded'  => $fwd,
			'cloudflare' => self::is_cloudflare_edge( $remote ),
			'trusted'    => self::is_trusted_proxy( $remote ),
			'detected'   => self::get_ip(),
		);
	}

	/**
	 * unserialize() without instantiating classes, so a gadget chain an attacker stored in the
	 * database can never run. Plain stdClass objects (which WordPress stores) are kept; any other
	 * class comes back as __PHP_Incomplete_Class and is treated as read-only by the cleaners.
	 */
	public static function safe_unserialize( $value ) {
		if ( ! is_string( $value ) || ! is_serialized( $value ) ) {
			return $value;
		}
		$u = @unserialize( trim( $value ), array( 'allowed_classes' => array( 'stdClass' ) ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- allowed_classes restricted, malformed input must not warn
		if ( false === $u && 'b:0;' !== trim( $value ) ) {
			return $value;
		}
		return $u;
	}

	/** True when a decoded structure contains objects of classes that were not instantiated (unknown or unsafe). */
	public static function has_incomplete_objects( $value, $depth = 0 ) {
		if ( $depth > 30 ) {
			return false;
		}
		if ( is_object( $value ) ) {
			if ( $value instanceof __PHP_Incomplete_Class ) {
				return true;
			}
			$value = get_object_vars( $value );
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $v ) {
				if ( self::has_incomplete_objects( $v, $depth + 1 ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/** Is this the web server's own address (loopback requests from cron, the scanner, page builders…)? */
	public static function is_own_server_ip( $ip ) {
		if ( in_array( $ip, array( '127.0.0.1', '::1' ), true ) ) {
			return true;
		}
		if ( ! empty( $_SERVER['SERVER_ADDR'] ) && $ip === sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) ) {
			return true;
		}
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		$own  = get_transient( 'itsm_own_ip' );
		if ( false === $own ) {
			$own = $host ? gethostbyname( $host ) : '';
			set_transient( 'itsm_own_ip', (string) $own, DAY_IN_SECONDS );
		}
		return $own && $ip === $own;
	}

	/** Does the request carry a valid login cookie for an administrator? Safe to call before init. */
	public static function is_admin_request() {
		static $cached = null;
		if ( null !== $cached ) {
			return $cached;
		}
		$cached = false;
		if ( function_exists( 'wp_validate_auth_cookie' ) ) {
			$uid = wp_validate_auth_cookie( '', 'logged_in' );
			if ( $uid && user_can( $uid, 'manage_options' ) ) {
				$cached = true;
			}
		}
		return $cached;
	}

	public static function is_private_ip( $ip ) {
		return ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * Match an IP against a list of entries: single IP, CIDR, wildcard (1.2.3.*), or range (1.2.3.4-1.2.3.50).
	 */
	public static function ip_in_list( $ip, array $list ) {
		foreach ( $list as $entry ) {
			if ( self::ip_matches( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	public static function ip_matches( $ip, $entry ) {
		$entry = trim( $entry );
		if ( '' === $entry || '' === $ip ) {
			return false;
		}
		if ( $ip === $entry ) {
			return true;
		}
		if ( false !== strpos( $entry, '/' ) ) {
			return self::cidr_match( $ip, $entry );
		}
		if ( false !== strpos( $entry, '*' ) ) {
			$regex = '/^' . str_replace( '\*', '[0-9a-fA-F]+', preg_quote( $entry, '/' ) ) . '$/';
			return (bool) preg_match( $regex, $ip );
		}
		if ( false !== strpos( $entry, '-' ) ) {
			list( $start, $end ) = array_map( 'trim', explode( '-', $entry, 2 ) );
			// Support 1.2.3.4-50 shorthand.
			if ( false === strpos( $end, '.' ) && false === strpos( $end, ':' ) ) {
				$end = substr( $start, 0, strrpos( $start, '.' ) + 1 ) . $end;
			}
			$a = inet_pton( $ip );
			$s = inet_pton( $start );
			$e = inet_pton( $end );
			if ( false === $a || false === $s || false === $e || strlen( $a ) !== strlen( $s ) ) {
				return false;
			}
			return strcmp( $a, $s ) >= 0 && strcmp( $a, $e ) <= 0;
		}
		return false;
	}

	public static function cidr_match( $ip, $cidr ) {
		list( $subnet, $bits ) = explode( '/', $cidr, 2 );
		$bits = (int) $bits;
		$ipb  = inet_pton( $ip );
		$sub  = inet_pton( $subnet );
		if ( false === $ipb || false === $sub || strlen( $ipb ) !== strlen( $sub ) ) {
			return false;
		}
		$len   = strlen( $ipb );
		$bytes = intdiv( $bits, 8 );
		$rem   = $bits % 8;
		if ( $bytes > 0 && substr( $ipb, 0, $bytes ) !== substr( $sub, 0, $bytes ) ) {
			return false;
		}
		if ( $rem > 0 && $bytes < $len ) {
			$mask = ( 0xFF << ( 8 - $rem ) ) & 0xFF;
			if ( ( ord( $ipb[ $bytes ] ) & $mask ) !== ( ord( $sub[ $bytes ] ) & $mask ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Sanitizer for request headers the firewall inspects. The attack signatures look for exactly the
	 * characters sanitize_text_field() would strip (tags, encoded payloads), so this validates instead of
	 * stripping: UTF-8 is enforced (invalid sequences removed), NUL and control characters are removed and
	 * the length is capped. Every consumer still escapes the value before storing or printing it.
	 */
	public static function clean_header( $value, $max = 8192 ) {
		$value = (string) $value; // callers pass the value already unslashed
		$value = (string) wp_check_invalid_utf8( $value, true );
		$value = preg_replace( '/[\x00-\x08\x0A-\x1F\x7F]/', '', $value ); // keeps tab only
		return substr( (string) $value, 0, $max );
	}

	/** Request URI, sanitized as a URL (percent-encoding is kept, so the firewall can still decode and inspect it). */
	public static function request_uri() {
		return isset( $_SERVER['REQUEST_URI'] ) ? self::clean_header( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) ) : '/';
	}

	public static function user_agent() {
		return isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 255 ) : '';
	}

	/** Referer, sanitized as a URL; inspected by the firewall and blocking patterns and escaped when printed. */
	public static function referer() {
		return isset( $_SERVER['HTTP_REFERER'] ) ? self::clean_header( esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ), 2048 ) : '';
	}

	public static function is_crawler( $ua = null ) {
		$ua = null === $ua ? self::user_agent() : $ua;
		return (bool) preg_match( '/bot|crawl|spider|slurp|mediapartners|facebookexternalhit|bingpreview|yandex|duckduck|baidu|semrush|ahrefs|mj12|dotbot|petalbot|curl|wget|python-requests|go-http-client|java\/|libwww/i', $ua );
	}

	/**
	 * Verifies a Googlebot/Bingbot claim via reverse+forward DNS. Cached.
	 * Returns true (verified), false (proven impostor) or null (DNS unavailable; do not act on it).
	 */
	public static function is_verified_crawler( $ip ) {
		$key = 'itsm_vcr_' . md5( $ip );
		$c   = get_transient( $key );
		if ( false !== $c ) {
			return 'null' === $c ? null : (bool) $c;
		}
		$host = @gethostbyaddr( $ip ); // phpcs:ignore
		if ( ! $host || $host === $ip ) {
			set_transient( $key, 'null', HOUR_IN_SECONDS );
			return null;
		}
		$ok = false;
		if ( preg_match( '/\.(googlebot\.com|google\.com|googleusercontent\.com|search\.msn\.com|crawl\.yahoo\.net|yandex\.(ru|net|com)|baidu\.com|duckduckgo\.com|applebot\.apple\.com)$/i', $host ) ) {
			// The name belongs to a search engine: it is only an impostor when the forward lookup succeeded
			// and none of its addresses (IPv4 and IPv6) is the visitor's.
			$addrs = self::forward_addresses( $host );
			$want  = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unparsable address is handled as 'cannot tell'
			if ( ! $addrs || false === $want ) {
				set_transient( $key, 'null', HOUR_IN_SECONDS );
				return null; // forward lookup failed or timed out: inconclusive, never 'fake'
			}
			foreach ( $addrs as $a ) {
				$bin = @inet_pton( $a ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- skipped when not an address
				if ( false !== $bin && $bin === $want ) {
					$ok = true;
					break;
				}
			}
		}
		set_transient( $key, $ok ? 1 : 0, DAY_IN_SECONDS );
		return $ok;
	}

	/** Every address (A and AAAA) a host name resolves to; an empty list when the lookup gave no answer. */
	private static function forward_addresses( $host ) {
		$out = array();
		if ( function_exists( 'dns_get_record' ) ) {
			$recs = @dns_get_record( rtrim( $host, '.' ) . '.', DNS_A | DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS failures are expected and handled
			foreach ( is_array( $recs ) ? $recs : array() as $r ) {
				if ( ! empty( $r['ip'] ) ) {
					$out[] = $r['ip'];
				} elseif ( ! empty( $r['ipv6'] ) ) {
					$out[] = $r['ipv6'];
				}
			}
		}
		if ( ! $out && function_exists( 'gethostbynamel' ) ) {
			$v4 = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- false on failure, handled
			if ( is_array( $v4 ) ) {
				$out = $v4;
			}
		}
		return array_values( array_filter( $out, function ( $a ) {
			return (bool) filter_var( $a, FILTER_VALIDATE_IP );
		} ) );
	}

	/** IP ranges of well known services that may be allowlisted. */
	public static function service_ranges( $service ) {
		$map = array(
			'cloudflare'  => array( '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32' ),
			'sucuri'      => array( '192.88.134.0/23', '185.93.228.0/22', '66.248.200.0/22', '208.109.0.0/22', '2a02:fe80::/29' ),
			'facebook'    => array( '31.13.24.0/21', '31.13.64.0/18', '66.220.144.0/20', '69.63.176.0/20', '69.171.224.0/19', '74.119.76.0/22', '173.252.64.0/18', '204.15.20.0/22', '2a03:2880::/32' ),
			'uptimerobot' => array( '216.144.248.16/28', '69.162.124.224/28', '63.143.42.240/28', '208.115.199.16/28', '216.245.221.80/28', '46.137.190.132', '122.248.234.23', '167.99.209.234', '178.62.52.237', '54.79.28.129', '54.94.142.218', '104.131.107.63', '5.161.75.7', '5.161.61.238', '139.59.173.249', '159.89.8.111' ),
			'statuscake'  => array( '91.208.99.0/24', '45.33.0.0/16', '5.153.9.0/24' ),
			'managewp'    => array( '34.200.80.60', '34.236.100.142', '35.153.137.226', '52.70.22.248', '52.72.16.240', '54.164.218.76', '54.174.108.44', '54.84.99.18' ),
			'seznam'      => array( '77.75.72.0/21', '2a02:598::/32' ),
			'pingdom'     => array( '5.172.196.188', '13.232.220.164', '23.22.2.46', '23.83.129.219', '23.92.127.2', '23.106.37.99', '23.111.152.74', '23.111.159.174', '37.252.231.50', '43.225.198.122', '43.229.84.12', '46.20.45.18', '46.246.122.10', '50.2.185.66', '50.16.153.186', '52.0.204.16', '52.24.42.103', '52.48.244.35', '52.52.34.158', '52.52.95.213', '52.52.118.8', '52.57.132.90', '52.59.46.112', '52.59.147.246', '52.62.12.49', '52.63.142.2', '52.63.164.147', '52.63.167.55', '52.67.148.55', '52.73.209.122', '52.89.43.70', '52.194.115.181', '52.197.31.124', '52.197.224.235', '52.198.25.184', '52.201.3.199', '52.209.34.226', '52.209.186.226', '52.210.232.124', '54.68.48.199', '54.70.202.58', '54.94.206.111', '64.237.49.203', '64.237.55.3', '66.165.229.130', '66.165.233.234', '72.46.130.18', '72.46.131.10', '76.72.167.90', '76.72.172.208', '76.164.234.106', '76.164.234.130', '82.103.136.16', '82.103.139.165', '82.103.145.126', '85.195.116.134', '89.163.146.247', '89.163.242.206', '94.75.211.73', '94.75.211.74', '94.247.174.83', '96.47.225.18', '103.10.197.10', '103.47.211.210', '104.129.24.154', '104.129.30.18', '107.182.234.77', '108.181.70.3', '148.72.170.233', '148.72.171.17', '151.106.52.134', '159.122.168.9', '162.218.67.34', '162.253.128.178', '168.1.203.46', '169.51.2.18', '169.54.70.214', '169.56.174.151', '172.241.112.86', '173.248.147.18', '173.254.206.242', '174.34.156.130', '175.45.132.20', '178.162.206.244', '178.255.152.2', '178.255.153.2', '178.255.155.2', '179.50.12.212', '184.75.208.210', '184.75.209.18', '184.75.210.90', '184.75.210.226', '184.75.214.66', '184.75.214.98', '185.39.146.214', '185.39.146.215', '185.70.76.23', '185.93.3.92', '185.136.156.82', '185.152.65.167', '185.180.12.65', '185.246.208.82', '188.172.252.34', '190.120.230.7', '196.240.207.18', '196.244.191.18', '196.245.151.42', '199.87.228.66', '200.58.101.248', '201.33.21.5', '207.244.80.239', '209.58.139.193', '209.58.139.194', '209.95.50.14', '212.78.83.12', '212.78.83.16' ),
		);
		return isset( $map[ $service ] ) ? $map[ $service ] : array();
	}

	public static function human_bytes( $bytes ) {
		return size_format( $bytes, 2 );
	}

	public static function random_id( $len = 16 ) {
		return substr( bin2hex( random_bytes( $len ) ), 0, $len );
	}

	/**
	 * Random key of this site for the names of private files in the plugin's uploads folder, created once with
	 * random_bytes() and kept in an option (not derived from WordPress keys or salts). Together with the deny
	 * rules of that folder it keeps file names impossible to guess.
	 */
	public static function file_key() {
		$key = get_option( 'itsm_file_key' );
		if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{32}$/', $key ) ) {
			$key = self::random_id( 32 );
			update_option( 'itsm_file_key', $key, false );
		}
		return $key;
	}

	/**
	 * HMAC-SHA256 with the plugin's own random secret (created once with random_bytes(), kept in an option).
	 * Used for the plugin's own tokens so that WordPress's authentication keys and salts are never touched.
	 */
	public static function sign( $data ) {
		$key = get_option( 'itsm_sign_key' );
		if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/', $key ) ) {
			$key = self::random_id( 64 );
			update_option( 'itsm_sign_key', $key, false );
		}
		return hash_hmac( 'sha256', (string) $data, $key );
	}

	/** Stable, unguessable name for a private working file: "<label>-<32 hex characters>". */
	public static function private_name( $label ) {
		return $label . '-' . substr( hash( 'sha256', self::file_key() . '|' . $label ), 0, 32 );
	}

	/** Unguessable name for a new private file: "<label>-<UTC time>-<20 random hex characters><ext>". */
	public static function unique_name( $label, $ext ) {
		return $label . '-' . gmdate( 'Ymd-His' ) . '-' . self::random_id( 20 ) . $ext;
	}

	/* ----------------------------- Locations ----------------------------- */

	/**
	 * WordPress reports where it keeps its own files through the WP_Filesystem API (the same answer the
	 * updater relies on), so every folder this plugin inspects is read from there at runtime: nothing
	 * assumes a "wp-content/plugins"-style layout.
	 */
	public static function fs() {
		static $fs = null;
		if ( null === $fs ) {
			$fs = false;
			if ( ! class_exists( 'WP_Filesystem_Direct', false ) && defined( 'ABSPATH' ) && file_exists( ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php' ) ) {
				require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
				require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
			}
			if ( class_exists( 'WP_Filesystem_Direct', false ) ) {
				$fs = new WP_Filesystem_Direct( null );
			}
		}
		return $fs;
	}

	/** Version string for one of the plugin's own scripts or styles: the plugin version plus the file's change time, so browsers fetch a changed file. */
	public static function asset_ver( $rel ) {
		$time = file_exists( ITSM_DIR . $rel ) ? (int) filemtime( ITSM_DIR . $rel ) : 0;
		return ITSM_VERSION . ( $time ? '.' . $time : '' );
	}

	/** Is this path inside the plugin's own folder in uploads (ITSM_DATA_DIR)? */
	public static function in_data_dir( $path ) {
		return 0 === strpos( wp_normalize_path( (string) $path ), wp_normalize_path( ITSM_DATA_DIR ) . '/' );
	}

	/**
	 * The one place that writes the plugin's own files: only inside ITSM_DATA_DIR (wp_upload_dir()/itsmalicious),
	 * which denies web access, never code. A new file goes through WordPress's filesystem API; appending (the
	 * running scan's work lists) needs PHP's append mode.
	 */
	public static function write_private( $file, $content, $append = false ) {
		if ( ! self::in_data_dir( $file ) || preg_match( '/\.(php\d?|phtml|phar|inc|cgi|pl|py|sh)$/i', $file ) ) {
			return false;
		}
		if ( $append ) {
			return false !== file_put_contents( $file, $content, FILE_APPEND | LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- appends to a private work file in the plugin's uploads folder (WP_Filesystem has no append mode)
		}
		$fs = self::fs();
		return $fs ? (bool) $fs->put_contents( $file, $content, defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644 ) : false;
	}

	/** Deletes a folder tree, only inside the plugin's uploads folder, through WordPress's filesystem API. */
	public static function delete_private_tree( $dir ) {
		$fs = self::fs();
		if ( ! $fs || ! self::in_data_dir( $dir ) || ! is_dir( $dir ) ) {
			return false;
		}
		return $fs->delete( $dir, true );
	}

	/**
	 * Rewrites an existing file through WordPress's filesystem API (used only by the administrator's "Finish the
	 * upgrade" button and on uninstall, to take an old block of this plugin out of the PHP user ini file).
	 * Returns false when the file cannot be written directly.
	 */
	public static function rewrite_file( $file, $content ) {
		$fs = self::fs();
		if ( ! $fs || ! $fs->is_writable( $file ) || ( function_exists( 'get_filesystem_method' ) && 'direct' !== get_filesystem_method( array(), dirname( $file ) ) ) ) {
			return false;
		}
		return $fs->put_contents( $file, $content, defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644 );
	}

	/** The WordPress installation folder (where wp-load.php lives), normalised, with a trailing slash. */
	public static function root_dir() {
		static $d = null;
		if ( null === $d ) {
			$fs = self::fs();
			$d  = $fs ? trailingslashit( wp_normalize_path( $fs->abspath() ) ) : '/';
		}
		return $d;
	}

	/** The content folder (plugins, themes, uploads, drop-ins), normalised, no trailing slash. */
	public static function content_dir() {
		static $d = null;
		if ( null === $d ) {
			$fs = self::fs();
			$d  = $fs ? untrailingslashit( wp_normalize_path( $fs->wp_content_dir() ) ) : '';
		}
		return $d;
	}

	/** The folder every plugin is installed in, normalised, no trailing slash. */
	public static function plugins_dir() {
		static $d = null;
		if ( null === $d ) {
			$fs = self::fs();
			$d  = $fs ? untrailingslashit( wp_normalize_path( $fs->wp_plugins_dir() ) ) : '';
		}
		return $d;
	}

	/** The must-use plugins folder: taken from the files WordPress itself loads from it, otherwise the content folder default. */
	public static function mu_plugins_dir() {
		static $d = null;
		if ( null === $d ) {
			$files = function_exists( 'wp_get_mu_plugins' ) ? wp_get_mu_plugins() : array();
			$d     = $files ? dirname( wp_normalize_path( $files[0] ) ) : self::content_dir() . '/mu-plugins';
		}
		return $d;
	}

	/** Relative path from the WordPress folder. */
	public static function rel( $path ) {
		$abs  = self::root_dir();
		$path = wp_normalize_path( $path );
		return 0 === strpos( $path, $abs ) ? substr( $path, strlen( $abs ) ) : $path;
	}

	/**
	 * Detail-level audit events (logins, lost-password requests, admin page views). They are written
	 * unless `itsm_audit_log_enabled` is filtered to false; the essentials (lockouts, blocks, scan results,
	 * repairs, quarantine, database fixes, settings changes) are always recorded.
	 */
	public static function detail_events() {
		return array( 'login_success', 'login_failed', 'lost_password_request', 'admin_page_view', 'recaptcha_test', 'traffic_detail', 'option_viewed' );
	}

	public static function is_detail_event( $event ) {
		return in_array( (string) $event, self::detail_events(), true ) || 0 === strpos( (string) $event, 'detail_' );
	}

	public static function log( $event, $message = '', $user_id = null ) {
		global $wpdb;
		if ( self::is_detail_event( $event ) && ! apply_filters( 'itsm_audit_log_enabled', true ) ) {
			return;
		}
		$wpdb->insert(
			$wpdb->prefix . 'itsm_audit_log',
			array(
				'event'      => substr( $event, 0, 60 ),
				'user_id'    => null === $user_id ? get_current_user_id() : $user_id,
				'ip'         => self::get_ip(),
				'message'    => $message,
				'created_at' => self::now(),
			)
		);
	}

	/**
	 * Daily retention prune of the audit log: 6 months by default, adjustable through
	 * `itsm_audit_retention_days`. Returns the number of rows removed.
	 */
	public static function prune_audit_log() {
		global $wpdb;
		$days = (int) apply_filters( 'itsm_audit_retention_days', 180 );
		$days = max( 1, min( 3650, $days ) );
		$n    = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_audit_log WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore
		return false === $n ? 0 : (int) $n;
	}

	public static function country_list() {
		return array( 'AF' => 'Afghanistan', 'AX' => 'Åland Islands', 'AL' => 'Albania', 'DZ' => 'Algeria', 'AS' => 'American Samoa', 'AD' => 'Andorra', 'AO' => 'Angola', 'AI' => 'Anguilla', 'AQ' => 'Antarctica', 'AG' => 'Antigua and Barbuda', 'AR' => 'Argentina', 'AM' => 'Armenia', 'AW' => 'Aruba', 'AU' => 'Australia', 'AT' => 'Austria', 'AZ' => 'Azerbaijan', 'BS' => 'Bahamas', 'BH' => 'Bahrain', 'BD' => 'Bangladesh', 'BB' => 'Barbados', 'BY' => 'Belarus', 'BE' => 'Belgium', 'BZ' => 'Belize', 'BJ' => 'Benin', 'BM' => 'Bermuda', 'BT' => 'Bhutan', 'BO' => 'Bolivia', 'BA' => 'Bosnia and Herzegovina', 'BW' => 'Botswana', 'BR' => 'Brazil', 'IO' => 'British Indian Ocean Territory', 'BN' => 'Brunei', 'BG' => 'Bulgaria', 'BF' => 'Burkina Faso', 'BI' => 'Burundi', 'KH' => 'Cambodia', 'CM' => 'Cameroon', 'CA' => 'Canada', 'CV' => 'Cape Verde', 'KY' => 'Cayman Islands', 'CF' => 'Central African Republic', 'TD' => 'Chad', 'CL' => 'Chile', 'CN' => 'China', 'CO' => 'Colombia', 'KM' => 'Comoros', 'CG' => 'Congo', 'CD' => 'Congo (DRC)', 'CK' => 'Cook Islands', 'CR' => 'Costa Rica', 'CI' => "Côte d'Ivoire", 'HR' => 'Croatia', 'CU' => 'Cuba', 'CW' => 'Curaçao', 'CY' => 'Cyprus', 'CZ' => 'Czechia', 'DK' => 'Denmark', 'DJ' => 'Djibouti', 'DM' => 'Dominica', 'DO' => 'Dominican Republic', 'EC' => 'Ecuador', 'EG' => 'Egypt', 'SV' => 'El Salvador', 'GQ' => 'Equatorial Guinea', 'ER' => 'Eritrea', 'EE' => 'Estonia', 'SZ' => 'Eswatini', 'ET' => 'Ethiopia', 'FK' => 'Falkland Islands', 'FO' => 'Faroe Islands', 'FJ' => 'Fiji', 'FI' => 'Finland', 'FR' => 'France', 'GF' => 'French Guiana', 'PF' => 'French Polynesia', 'GA' => 'Gabon', 'GM' => 'Gambia', 'GE' => 'Georgia', 'DE' => 'Germany', 'GH' => 'Ghana', 'GI' => 'Gibraltar', 'GR' => 'Greece', 'GL' => 'Greenland', 'GD' => 'Grenada', 'GP' => 'Guadeloupe', 'GU' => 'Guam', 'GT' => 'Guatemala', 'GG' => 'Guernsey', 'GN' => 'Guinea', 'GW' => 'Guinea-Bissau', 'GY' => 'Guyana', 'HT' => 'Haiti', 'HN' => 'Honduras', 'HK' => 'Hong Kong', 'HU' => 'Hungary', 'IS' => 'Iceland', 'IN' => 'India', 'ID' => 'Indonesia', 'IR' => 'Iran', 'IQ' => 'Iraq', 'IE' => 'Ireland', 'IM' => 'Isle of Man', 'IL' => 'Israel', 'IT' => 'Italy', 'JM' => 'Jamaica', 'JP' => 'Japan', 'JE' => 'Jersey', 'JO' => 'Jordan', 'KZ' => 'Kazakhstan', 'KE' => 'Kenya', 'KI' => 'Kiribati', 'KP' => 'North Korea', 'KR' => 'South Korea', 'KW' => 'Kuwait', 'KG' => 'Kyrgyzstan', 'LA' => 'Laos', 'LV' => 'Latvia', 'LB' => 'Lebanon', 'LS' => 'Lesotho', 'LR' => 'Liberia', 'LY' => 'Libya', 'LI' => 'Liechtenstein', 'LT' => 'Lithuania', 'LU' => 'Luxembourg', 'MO' => 'Macao', 'MG' => 'Madagascar', 'MW' => 'Malawi', 'MY' => 'Malaysia', 'MV' => 'Maldives', 'ML' => 'Mali', 'MT' => 'Malta', 'MH' => 'Marshall Islands', 'MQ' => 'Martinique', 'MR' => 'Mauritania', 'MU' => 'Mauritius', 'YT' => 'Mayotte', 'MX' => 'Mexico', 'FM' => 'Micronesia', 'MD' => 'Moldova', 'MC' => 'Monaco', 'MN' => 'Mongolia', 'ME' => 'Montenegro', 'MS' => 'Montserrat', 'MA' => 'Morocco', 'MZ' => 'Mozambique', 'MM' => 'Myanmar', 'NA' => 'Namibia', 'NR' => 'Nauru', 'NP' => 'Nepal', 'NL' => 'Netherlands', 'NC' => 'New Caledonia', 'NZ' => 'New Zealand', 'NI' => 'Nicaragua', 'NE' => 'Niger', 'NG' => 'Nigeria', 'NU' => 'Niue', 'NF' => 'Norfolk Island', 'MK' => 'North Macedonia', 'MP' => 'Northern Mariana Islands', 'NO' => 'Norway', 'OM' => 'Oman', 'PK' => 'Pakistan', 'PW' => 'Palau', 'PS' => 'Palestine', 'PA' => 'Panama', 'PG' => 'Papua New Guinea', 'PY' => 'Paraguay', 'PE' => 'Peru', 'PH' => 'Philippines', 'PN' => 'Pitcairn', 'PL' => 'Poland', 'PT' => 'Portugal', 'PR' => 'Puerto Rico', 'QA' => 'Qatar', 'RE' => 'Réunion', 'RO' => 'Romania', 'RU' => 'Russia', 'RW' => 'Rwanda', 'BL' => 'Saint Barthélemy', 'SH' => 'Saint Helena', 'KN' => 'Saint Kitts and Nevis', 'LC' => 'Saint Lucia', 'MF' => 'Saint Martin', 'PM' => 'Saint Pierre and Miquelon', 'VC' => 'Saint Vincent and the Grenadines', 'WS' => 'Samoa', 'SM' => 'San Marino', 'ST' => 'São Tomé and Príncipe', 'SA' => 'Saudi Arabia', 'SN' => 'Senegal', 'RS' => 'Serbia', 'SC' => 'Seychelles', 'SL' => 'Sierra Leone', 'SG' => 'Singapore', 'SX' => 'Sint Maarten', 'SK' => 'Slovakia', 'SI' => 'Slovenia', 'SB' => 'Solomon Islands', 'SO' => 'Somalia', 'ZA' => 'South Africa', 'SS' => 'South Sudan', 'ES' => 'Spain', 'LK' => 'Sri Lanka', 'SD' => 'Sudan', 'SR' => 'Suriname', 'SJ' => 'Svalbard and Jan Mayen', 'SE' => 'Sweden', 'CH' => 'Switzerland', 'SY' => 'Syria', 'TW' => 'Taiwan', 'TJ' => 'Tajikistan', 'TZ' => 'Tanzania', 'TH' => 'Thailand', 'TL' => 'Timor-Leste', 'TG' => 'Togo', 'TK' => 'Tokelau', 'TO' => 'Tonga', 'TT' => 'Trinidad and Tobago', 'TN' => 'Tunisia', 'TR' => 'Turkey', 'TM' => 'Turkmenistan', 'TC' => 'Turks and Caicos Islands', 'TV' => 'Tuvalu', 'UG' => 'Uganda', 'UA' => 'Ukraine', 'AE' => 'United Arab Emirates', 'GB' => 'United Kingdom', 'US' => 'United States', 'UM' => 'U.S. Outlying Islands', 'UY' => 'Uruguay', 'UZ' => 'Uzbekistan', 'VU' => 'Vanuatu', 'VA' => 'Vatican City', 'VE' => 'Venezuela', 'VN' => 'Vietnam', 'VG' => 'British Virgin Islands', 'VI' => 'U.S. Virgin Islands', 'WF' => 'Wallis and Futuna', 'EH' => 'Western Sahara', 'YE' => 'Yemen', 'ZM' => 'Zambia', 'ZW' => 'Zimbabwe' );
	}
}
