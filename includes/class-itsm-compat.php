<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Compatibility pre-flight: tells the administrator what could go wrong on this server before
 * anything is enabled, and refuses to run only when the plugin cannot work safely at all.
 */
class ITSM_Compat {

	const MIN_PHP = '7.4';

	const SAFE_MODE_TTL = 72 * HOUR_IN_SECONDS;

	/**
	 * Safe mode: every runtime hook is disabled, wp-admin stays available for undo and settings.
	 * The file switch expires after 72 hours (an attacker who can write to wp-content must not get a
	 * permanent, silent off switch) and its first appearance is logged and e-mailed to the administrator.
	 */
	public static function safe_mode() {
		if ( defined( 'ITSM_SAFE_MODE' ) && ITSM_SAFE_MODE ) {
			return true;
		}
		$file = ITSM_DATA_DIR . '/SAFE_MODE';
		if ( ! file_exists( $file ) ) {
			return false;
		}
		$mtime = (int) filemtime( $file );
		if ( $mtime < time() - self::SAFE_MODE_TTL ) {
			return false;
		}
		if ( (int) get_option( 'itsm_safe_mode_seen' ) !== $mtime ) {
			update_option( 'itsm_safe_mode_seen', $mtime, false );
			add_action( 'init', function () use ( $file ) {
				ITSM_Utils::log( 'safe_mode', 'SAFE_MODE file detected: ' . $file );
				ITSM_Notify::critical( __( 'Safe Mode switched on', 'itsmalicious' ), sprintf( /* translators: %s: file path */ __( "The file %s was created, which switches off the firewall, login protection, Content Guard and hardening for up to 72 hours. If you did not create it over FTP yourself, your site may be compromised: delete the file and run a scan.", 'itsmalicious' ), $file ) );
			} );
		}
		return true;
	}

	/** A SAFE_MODE file exists but is past its 72-hour lifetime (ignored). */
	public static function safe_mode_expired() {
		$file = ITSM_DATA_DIR . '/SAFE_MODE';
		return file_exists( $file ) && (int) filemtime( $file ) < time() - self::SAFE_MODE_TTL;
	}

	/**
	 * Hard requirements. Returns '' when fine or a message when the plugin must not run.
	 */
	public static function fatal_reason() {
		if ( version_compare( PHP_VERSION, self::MIN_PHP, '<' ) ) {
			/* translators: %1$s: installed PHP version, %2$s: minimum PHP version */
			return sprintf( __( 'itsMalicious needs PHP %2$s or newer; this server runs PHP %1$s.', 'itsmalicious' ), PHP_VERSION, self::MIN_PHP );
		}
		foreach ( array( 'json' => 'json_encode', 'pcre' => 'preg_match' ) as $ext => $fn ) {
			if ( ! function_exists( $fn ) ) {
				/* translators: %s: PHP extension name */
				return sprintf( __( 'itsMalicious needs the PHP "%s" extension, which is not available on this server.', 'itsmalicious' ), $ext );
			}
		}
		return '';
	}

	/**
	 * Full report: list of checks with status ok | warn | fail, label, detail and, when useful, what the plugin does about it.
	 */
	public static function report() {
		global $wpdb;
		$c = array();
		$add = function ( $id, $status, $label, $detail = '', $action = '' ) use ( &$c ) {
			$c[] = array( 'id' => $id, 'status' => $status, 'label' => $label, 'detail' => $detail, 'action' => $action );
		};

		// PHP
		$add( 'php', version_compare( PHP_VERSION, '8.0', '>=' ) ? 'ok' : ( version_compare( PHP_VERSION, self::MIN_PHP, '>=' ) ? 'warn' : 'fail' ), 'PHP ' . PHP_VERSION, version_compare( PHP_VERSION, '8.0', '>=' ) ? __( 'Supported.', 'itsmalicious' ) : __( 'Works, but PHP 7.4 no longer receives security fixes. Ask your host for PHP 8.1 or newer.', 'itsmalicious' ) );
		foreach ( array( 'mbstring' => array( 'mb_strlen', __( 'Needed for multilingual gambling keyword matching; without it Content Guard falls back to ASCII-only matching.', 'itsmalicious' ) ), 'curl' => array( 'curl_init', __( 'Needed for checksum, vulnerability and reference downloads; WordPress falls back to PHP streams if missing.', 'itsmalicious' ) ), 'zip' => array( 'zip_open', __( 'Needed to extract reference packages; without ZipArchive the WordPress unzip helper is used.', 'itsmalicious' ) ), 'tokenizer' => array( 'token_get_all', __( 'Needed to syntax-check a cleaned copy before it is offered for download; without it cleaned copies are not prepared (reinstalling packages still works).', 'itsmalicious' ) ), 'openssl' => array( 'openssl_encrypt', __( 'Needed for HTTPS requests to WordPress.org.', 'itsmalicious' ) ) ) as $ext => $info ) {
			$have = function_exists( $info[0] ) || class_exists( 'ZipArchive' ) && 'zip' === $ext;
			$add( 'ext_' . $ext, $have ? 'ok' : 'warn', sprintf( '%s extension', $ext ), $have ? __( 'Available.', 'itsmalicious' ) : $info[1] );
		}
		$disabled = array_filter( array_map( 'trim', explode( ',', (string) ini_get( 'disable_functions' ) ) ) );
		$needed   = array_intersect( array( 'gethostbyaddr', 'gethostbyname', 'stream_socket_client' ), $disabled );
		/* translators: %s: comma-separated list of disabled PHP functions. */
		$add( 'disable_functions', $needed ? 'warn' : 'ok', __( 'Disabled PHP functions', 'itsmalicious' ), $needed ? sprintf( __( 'Disabled: %s. The scanner adapts (shorter steps, no reverse DNS, no WHOIS) but these features are limited.', 'itsmalicious' ), implode( ', ', $needed ) ) : __( 'None of the functions the plugin uses are disabled.', 'itsmalicious' ) );
		$mem = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		/* translators: %s: the PHP memory_limit value, e.g. 256M. */
		$add( 'memory', ( $mem <= 0 || $mem >= 128 * 1024 * 1024 ) ? 'ok' : 'warn', sprintf( __( 'Memory limit %s', 'itsmalicious' ), (string) ini_get( 'memory_limit' ) ), ( $mem <= 0 || $mem >= 128 * 1024 * 1024 ) ? __( 'Enough for scanning.', 'itsmalicious' ) : __( 'Below 128 MB. The scanner limits file size and batch size automatically; raise memory_limit in php.ini or wp-config.php if scans abort.', 'itsmalicious' ) );
		$met = (int) ini_get( 'max_execution_time' );
		/* translators: %d: PHP max_execution_time in seconds. */
		$add( 'exec_time', ( 0 === $met || $met >= 30 ) ? 'ok' : 'warn', sprintf( __( 'Max execution time %ds', 'itsmalicious' ), $met ), ( 0 === $met || $met >= 30 ) ? __( 'Scan steps fit comfortably.', 'itsmalicious' ) : __( 'Very low. Scan steps are automatically kept shorter than this value.', 'itsmalicious' ) );

		// WordPress environment
		$add( 'multisite', is_multisite() ? 'warn' : 'ok', __( 'Multisite', 'itsmalicious' ), is_multisite() ? __( 'Multisite detected. Scanning and the firewall work per site; network-wide settings are not supported yet, and country/IP blocks apply to this site only.', 'itsmalicious' ) : __( 'Single site.', 'itsmalicious' ) );
		$cron_off = defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON;
		$add( 'cron', $cron_off ? 'warn' : 'ok', __( 'WP-Cron', 'itsmalicious' ), $cron_off ? __( 'DISABLE_WP_CRON is set. Scheduled scans and the hourly Content Guard sweep only run if a system cron calls wp-cron.php; manual scans are unaffected.', 'itsmalicious' ) : __( 'Enabled; scheduled scans will run.', 'itsmalicious' ) );
		$loop = wp_remote_get( home_url( '/' ), array( 'timeout' => 8, 'sslverify' => false, 'redirection' => 2 ) );
		$loop_code = is_wp_error( $loop ) ? 0 : (int) wp_remote_retrieve_response_code( $loop );
		if ( $loop_code >= 200 && $loop_code < 300 ) {
			$add( 'loopback', 'ok', __( 'Loopback request', 'itsmalicious' ), __( 'The server can request its own site; automatic rollback can verify every change.', 'itsmalicious' ) );
		} elseif ( $loop_code >= 500 ) {
			/* translators: %d: HTTP status code. */
			$add( 'loopback', 'warn', __( 'Loopback request', 'itsmalicious' ), sprintf( __( 'The site itself is currently answering its home page with an error (HTTP %d). While it does, the "revert if the site breaks" check cannot tell whether a change broke the site: changes are kept, reported as not verified, and can be undone manually from Tools › Undo & restore.', 'itsmalicious' ), $loop_code ) );
		} elseif ( $loop_code > 0 ) {
			/* translators: %d: HTTP status code. */
			$add( 'loopback', 'warn', __( 'Loopback request', 'itsmalicious' ), sprintf( __( 'The loopback request was answered with HTTP %d (a redirect, a login or password wall, a firewall or a rate limit), so the automatic "revert if the site breaks" check cannot tell whether a change broke the site. Changes are still backed up and can be undone manually from Tools › Undo & restore.', 'itsmalicious' ), $loop_code ) );
		} else {
			$add( 'loopback', 'warn', __( 'Loopback request', 'itsmalicious' ), __( 'The server cannot reach its own homepage, so the "revert if the site breaks" check cannot run. Changes are still backed up and can be undone manually from Tools › Undo & restore.', 'itsmalicious' ) . ( is_wp_error( $loop ) ? ' (' . $loop->get_error_message() . ')' : '' ) );
		}
		$ht = ITSM_Utils::root_dir() . '.htaccess';
		$add( 'htaccess', ( ! file_exists( $ht ) || wp_is_writable( $ht ) ) ? 'ok' : 'warn', __( '.htaccess', 'itsmalicious' ), file_exists( $ht ) ? ( wp_is_writable( $ht ) ? __( 'Writable; hardening rules can be applied (opt-in).', 'itsmalicious' ) : __( 'Not writable; the opt-in hardening options will report an error instead of changing anything.', 'itsmalicious' ) ) : __( 'No .htaccess (NGINX or IIS); hardening rules are shown for manual use.', 'itsmalicious' ) );
		/* translators: %s: path of the plugin data directory. */
		$add( 'data_dir', wp_is_writable( ITSM_DATA_DIR ) ? 'ok' : 'fail', __( 'Data directory', 'itsmalicious' ), wp_is_writable( ITSM_DATA_DIR ) ? __( 'Quarantine and backups can be written.', 'itsmalicious' ) : sprintf( __( '%s is not writable. Without it the plugin cannot keep its working data (checksums, database backups) until this is fixed.', 'itsmalicious' ), ITSM_DATA_DIR ) );
		$server = ITSM_Firewall_Installer::server_type();
		// Is the data directory (quarantine, backups) reachable from the web? Apache honours the .htaccess; NGINX and IIS do not.
		$probe = self::data_dir_exposed();
		if ( null !== $probe ) {
			/* translators: 1: full path of the plugin data directory, 2: its URL path. */
			$add( 'data_dir_web', $probe ? 'fail' : 'ok', __( 'Data directory privacy', 'itsmalicious' ), $probe ? sprintf( __( 'Files in %1$s can be downloaded from the web. Quarantined files and backups must stay private: add a server rule that denies access to this folder (NGINX: location ^~ %2$s { deny all; }) and run this check again. Until then, quarantined files are still kept but could be read by anyone who knows their name.', 'itsmalicious' ), ITSM_DATA_DIR, self::data_dir_uri() ) : __( 'The data directory is not readable from the web.', 'itsmalicious' ) );
		} elseif ( wp_is_writable( ITSM_DATA_DIR ) ) {
			/* translators: %s: URL path of the plugin data directory. */
			$add( 'data_dir_web', 'warn', __( 'Data directory privacy', 'itsmalicious' ), sprintf( __( 'It could not be confirmed that %s is closed to the web: the test request got no clear refusal (the site may be unreachable from the server, or it answered with a redirect, an error or another page). Open a file address inside that folder in a browser; it must answer 403 or 404. File names in the folder are random, and on NGINX a "deny all" rule for this path is needed.', 'itsmalicious' ), self::data_dir_uri() ) );
		}
		// IP detection: is a forwarded header present that the plugin does not trust?
		$px = ITSM_Utils::proxy_status();
		if ( $px['forwarded'] && ! $px['trusted'] ) {
			/* translators: 1: name of the forwarded-IP header, 2: the connecting IP address. */
			$add( 'proxy', 'warn', __( 'Proxy / IP detection', 'itsmalicious' ), sprintf( __( 'Requests carry a %1$s header but arrive from %2$s, which is not a known proxy, so the header is ignored and %2$s is treated as the visitor. If your site really sits behind a load balancer or proxy, add its address to Firewall › Allowlist › Trusted proxy IPs; otherwise everything is fine (ignoring unknown proxies keeps the allowlist safe from spoofing).', 'itsmalicious' ), $px['forwarded'], $px['remote'] ) );
		} else {
			/* translators: %s: name of the forwarded-IP header. */
			$add( 'proxy', 'ok', __( 'Proxy / IP detection', 'itsmalicious' ), $px['cloudflare'] ? __( 'Requests arrive through Cloudflare; the visitor IP is read from CF-Connecting-IP.', 'itsmalicious' ) : ( $px['forwarded'] ? sprintf( __( 'Trusted proxy in front; the visitor IP is read from %s.', 'itsmalicious' ), $px['forwarded'] ) : __( 'No proxy; the connecting address is the visitor.', 'itsmalicious' ) ) );
		}
		/* translators: %s: detected web server type, e.g. apache, nginx. */
		$add( 'server', 'ok', sprintf( __( 'Web server: %s', 'itsmalicious' ), $server ), in_array( $server, array( 'apache', 'litespeed' ), true ) ? __( 'The opt-in hardening rules can be written to .htaccess.', 'itsmalicious' ) : __( 'The .htaccess hardening options do not apply; the firewall and every other feature work regardless.', 'itsmalicious' ) );

		// Other plugins
		$active   = (array) get_option( 'active_plugins', array() );
		$security = array( 'wordfence/wordfence.php' => 'Wordfence', 'better-wp-security/better-wp-security.php' => 'Solid Security (iThemes)', 'all-in-one-wp-security-and-firewall/wp-security.php' => 'All In One WP Security', 'sucuri-scanner/sucuri.php' => 'Sucuri Scanner', 'wp-cerber/wp-cerber.php' => 'WP Cerber', 'malcare-security/malcare.php' => 'MalCare', 'jetpack-protect/jetpack-protect.php' => 'Jetpack Protect', 'limit-login-attempts-reloaded/limit-login-attempts-reloaded.php' => 'Limit Login Attempts Reloaded', 'wp-simple-firewall/icwp-wpsf.php' => 'Shield Security', 'really-simple-ssl/rlrsssl-really-simple-ssl.php' => 'Really Simple Security', 'wp-2fa/wp-2fa.php' => 'WP 2FA', 'two-factor/two-factor.php' => 'Two Factor' );
		$found = array();
		foreach ( $security as $file => $name ) {
			if ( in_array( $file, $active, true ) ) {
				$found[] = $name;
			}
		}
		/* translators: %s: comma-separated list of active security plugin names. */
		$add( 'security_plugins', $found ? 'warn' : 'ok', __( 'Other security plugins', 'itsmalicious' ), $found ? sprintf( __( 'Active: %s. Two firewalls or two login limiters can lock you out twice and slow every request. Keep one brute-force limiter and one firewall active; the itsMalicious scanner and Content Guard work alongside any of them.', 'itsmalicious' ), implode( ', ', $found ) ) : __( 'None detected.', 'itsmalicious' ) );
		$caches = array( 'litespeed-cache/litespeed-cache.php' => 'LiteSpeed Cache', 'wp-rocket/wp-rocket.php' => 'WP Rocket', 'w3-total-cache/w3-total-cache.php' => 'W3 Total Cache', 'wp-super-cache/wp-cache.php' => 'WP Super Cache', 'wp-fastest-cache/wpFastestCache.php' => 'WP Fastest Cache', 'cache-enabler/cache-enabler.php' => 'Cache Enabler', 'sg-cachepress/sg-cachepress.php' => 'SiteGround Optimizer', 'breeze/breeze.php' => 'Breeze', 'hummingbird-performance/wp-hummingbird.php' => 'Hummingbird' );
		$cf = array();
		foreach ( $caches as $file => $name ) {
			if ( in_array( $file, $active, true ) ) {
				$cf[] = $name;
			}
		}
		/* translators: %s: comma-separated list of active caching plugin names. */
		$add( 'cache_plugins', $cf ? 'warn' : 'ok', __( 'Page caching', 'itsmalicious' ), $cf ? sprintf( __( 'Active: %s. Cached pages are served before WordPress runs, so the live homepage keyword filter and the WordPress-level firewall do not see those requests. Clear the cache after cleaning content.', 'itsmalicious' ), implode( ', ', $cf ) ) : __( 'No page cache plugin detected (server-level caches such as Cloudflare or Varnish may still exist).', 'itsmalicious' ) );
		$ob = ini_get( 'output_buffering' );
		/* translators: %s: database server version number. */
		$add( 'mysql', version_compare( $wpdb->db_version(), '5.6', '>=' ) ? 'ok' : 'warn', sprintf( __( 'Database server %s', 'itsmalicious' ), $wpdb->db_version() ), __( 'Tables are created with dbDelta and utf8mb4 when available.', 'itsmalicious' ) );
		/* translators: %s: full path of the SAFE_MODE file. */
		$add( 'safe_mode', self::safe_mode() ? 'warn' : 'ok', __( 'Safe mode', 'itsmalicious' ), self::safe_mode() ? __( 'SAFE MODE IS ON: firewall, login protection, Content Guard and hardening hooks are disabled. Remove the SAFE_MODE file from the data directory (or the ITSM_SAFE_MODE constant) to re-enable them.', 'itsmalicious' ) : sprintf( __( 'Off. Emergency switch: create an empty file at %s over FTP or define ITSM_SAFE_MODE in wp-config.php to disable every runtime hook while keeping wp-admin and Undo available.', 'itsmalicious' ), ITSM_DATA_DIR . '/SAFE_MODE' ) );
		return $c;
	}

	/**
	 * Writes a random probe file into the data directory and tries to fetch it over HTTP.
	 * Returns true (exposed: the file's content came back), false (protected: the server refused with 401, 403,
	 * 404 or 410) or null (not proven either way: no answer, a redirect that leads nowhere, a 5xx error, or a
	 * 200 page that is not the file). Only a clear refusal counts as protected.
	 */
	public static function data_dir_exposed() {
		if ( ! wp_is_writable( ITSM_DATA_DIR ) ) {
			return null;
		}
		$token = ITSM_Utils::random_id( 24 );
		$name  = 'probe-' . ITSM_Utils::random_id( 8 ) . '.txt';
		if ( ! ITSM_Utils::write_private( ITSM_DATA_DIR . '/' . $name, $token ) ) {
			return null;
		}
		$up  = wp_upload_dir( null, false );
		if ( ! empty( $up['error'] ) || empty( $up['baseurl'] ) ) {
			wp_delete_file( ITSM_DATA_DIR . '/' . $name );
			return null;
		}
		$url = trailingslashit( $up['baseurl'] ) . 'itsmalicious/' . $name;
		$res = wp_remote_get( $url, array( 'timeout' => 6, 'sslverify' => false, 'redirection' => 3 ) ); // redirects (http to https, www) are followed to the final answer
		wp_delete_file( ITSM_DATA_DIR . '/' . $name );
		if ( is_wp_error( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( false !== strpos( (string) wp_remote_retrieve_body( $res ), $token ) ) {
			return true; // the file's content was served
		}
		return in_array( $code, array( 401, 403, 404, 410 ), true ) ? false : null;
	}

	/** URL path of the data directory (for server rules), derived from wp_upload_dir()['baseurl']. */
	public static function data_dir_uri() {
		$up   = wp_upload_dir( null, false );
		$path = empty( $up['baseurl'] ) ? '' : (string) wp_parse_url( trailingslashit( $up['baseurl'] ) . 'itsmalicious/', PHP_URL_PATH );
		return $path;
	}

	public static function summary() {
		$r = self::report();
		$n = array( 'ok' => 0, 'warn' => 0, 'fail' => 0 );
		foreach ( $r as $c ) {
			$n[ $c['status'] ]++;
		}
		return $n;
	}
}
