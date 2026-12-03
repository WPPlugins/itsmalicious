<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class ITSM_Tools {

	/** WHOIS lookup over port 43 (falls back to a message if sockets are blocked). */
	public static function whois( $query ) {
		$query = trim( $query );
		if ( filter_var( $query, FILTER_VALIDATE_IP ) ) {
			$server = 'whois.arin.net';
			$q      = 'n + ' . $query;
		} else {
			$host = preg_replace( '#^https?://#', '', $query );
			$host = strtok( $host, '/' );
			if ( ! preg_match( '/^[a-z0-9.-]+\.[a-z]{2,}$/i', $host ) ) {
				return new WP_Error( 'itsm_whois', __( 'Enter a valid IP address or domain name.', 'itsmalicious' ) );
			}
			$tld    = substr( strrchr( $host, '.' ), 1 );
			$server = $tld . '.whois-servers.net';
			$q      = $host;
			$query  = $host;
		}
		$out = self::whois_query( $server, $q );
		if ( is_wp_error( $out ) ) {
			return $out;
		}
		// Follow referral.
		if ( preg_match( '/(?:ReferralServer|refer|Registrar WHOIS Server):\s*(?:whois:\/\/)?([a-z0-9.\-]+)/i', $out, $m ) && strtolower( $m[1] ) !== strtolower( $server ) ) {
			$more = self::whois_query( $m[1], filter_var( $query, FILTER_VALIDATE_IP ) ? $query : $q );
			if ( ! is_wp_error( $more ) && strlen( $more ) > 50 ) {
				$out .= "\n\n# ---- " . $m[1] . " ----\n" . $more;
			}
		}
		return $out;
	}

	private static function whois_query( $server, $q ) {
		$fp = @stream_socket_client( 'tcp://' . $server . ':43', $errno, $errstr, 8 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreachable WHOIS hosts are expected
		if ( ! $fp ) {
			/* translators: %1$s: WHOIS server host name, %2$s: connection error message */
			return new WP_Error( 'itsm_whois', sprintf( __( 'Could not connect to %1$s (%2$s). Your host may block outbound port 43.', 'itsmalicious' ), $server, $errstr ) );
		}
		stream_set_timeout( $fp, 8 );
		stream_socket_sendto( $fp, $q . "
" );
		$out = stream_get_contents( $fp );
		stream_socket_shutdown( $fp, STREAM_SHUT_RDWR );
		return (string) $out;
	}

	public static function diagnostics() {
		global $wpdb, $wp_version;
		$uploads = wp_upload_dir();
		$cfg     = file_exists( ITSM_Utils::root_dir() . 'wp-config.php' ) ? ITSM_Utils::root_dir() . 'wp-config.php' : dirname( untrailingslashit( ITSM_Utils::root_dir() ) ) . '/wp-config.php';
		$ext     = get_loaded_extensions();
		$test    = wp_remote_get( 'https://api.wordpress.org/core/version-check/1.7/', array( 'timeout' => 8 ) );
		$db      = array();
		$db['issues'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_issues" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['blocks'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_blocks" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['lockouts'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_lockouts" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['login_attempts'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_login_attempts" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['traffic'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['hits'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_hits" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['file_hashes'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_file_hashes" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['quarantine'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_quarantine" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['audit_log'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_audit_log" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['geo_cache'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_geo_cache" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		$db['scan_log'] = $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_scan_log" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- row counts of the plugin's own tables for the Diagnostics screen
		return array(
			__( 'WordPress', 'itsmalicious' ) => array(
				'Version'            => $wp_version,
				'Multisite'          => is_multisite() ? 'Yes' : 'No',
				'Home URL'           => home_url(),
				'Site URL'           => site_url(),
				'WordPress folder'   => ITSM_Utils::root_dir(),
				'Content folder'     => ITSM_Utils::content_dir(),
				'Uploads'            => $uploads['basedir'],
				'WP_DEBUG'           => defined( 'WP_DEBUG' ) && WP_DEBUG ? 'On' : 'Off',
				'Code editor'        => ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) ? 'Disabled (DISALLOW_FILE_EDIT)' : ( ITSM_Options::get( 'harden_disable_file_editor' ) ? 'Disabled (itsMalicious hardening)' : 'Enabled' ),
				'Active theme'       => wp_get_theme()->get( 'Name' ) . ' ' . wp_get_theme()->get( 'Version' ),
				'Active plugins'     => count( (array) get_option( 'active_plugins' ) ),
				'Cron'               => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON ? 'WP-Cron disabled (system cron expected)' : 'WP-Cron enabled',
				'Next scheduled scan'=> wp_next_scheduled( 'itsm_scheduled_scan' ) ? get_date_from_gmt( gmdate( 'Y-m-d H:i:s', wp_next_scheduled( 'itsm_scheduled_scan' ) ) ) : 'none',
			),
			__( 'Server', 'itsmalicious' ) => array(
				'Software'             => sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ?? '' ) ),
				'Detected type'        => ITSM_Firewall_Installer::server_type(),
				'PHP'                  => PHP_VERSION . ' (' . PHP_SAPI . ')',
				'OS'                   => php_uname( 's' ) . ' ' . php_uname( 'r' ),
				'memory_limit'         => ini_get( 'memory_limit' ),
				'max_execution_time'   => ini_get( 'max_execution_time' ),
				'upload_max_filesize'  => ini_get( 'upload_max_filesize' ),
				'disable_functions'    => ini_get( 'disable_functions' ) ? ini_get( 'disable_functions' ) : 'none',
				'open_basedir'         => ini_get( 'open_basedir' ) ? ini_get( 'open_basedir' ) : 'none',
				'Extensions'           => implode( ', ', array_intersect( $ext, array( 'curl', 'openssl', 'mbstring', 'json', 'sockets', 'zlib', 'gd', 'imagick', 'intl', 'xml', 'dom' ) ) ),
				'Visitor IP (detected)'=> ITSM_Utils::get_ip(),
				'REMOTE_ADDR'          => sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ) ),
				'X-Forwarded-For'      => sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '-' ) ),
				'CF-Connecting-IP'     => sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ?? '-' ) ),
				'Disk free'            => @disk_free_space( ITSM_Utils::root_dir() ) ? size_format( disk_free_space( ITSM_Utils::root_dir() ) ) : 'unknown', // phpcs:ignore
			),
			__( 'Filesystem', 'itsmalicious' ) => array(
				'wp-config.php writable' => wp_is_writable( $cfg ) ? 'Yes' : 'No',
				'.htaccess writable'     => file_exists( ITSM_Utils::root_dir() . '.htaccess' ) ? ( wp_is_writable( ITSM_Utils::root_dir() . '.htaccess' ) ? 'Yes' : 'No' ) : 'absent',
				'Data dir'               => ITSM_DATA_DIR . ' (' . ( wp_is_writable( ITSM_DATA_DIR ) ? 'writable' : 'NOT writable' ) . ')',
				'Uploads writable'       => wp_is_writable( $uploads['basedir'] ) ? 'Yes' : 'No',
			),
			__( 'Connectivity', 'itsmalicious' ) => array(
				'wordpress.org API' => is_wp_error( $test ) ? 'FAILED: ' . $test->get_error_message() : 'OK (' . wp_remote_retrieve_response_code( $test ) . ')',
				'Loopback (self)'   => self::loopback_status(),
				'DNS'               => gethostbyname( 'wordpress.org' ) !== 'wordpress.org' ? 'OK' : 'FAILED',
			),
			__( 'Database', 'itsmalicious' ) => array_merge( array( 'MySQL' => $wpdb->db_version(), 'Prefix' => $wpdb->prefix ), $db ),
		);
	}

	private static function loopback_status() {
		// Any answer from the site's own admin-ajax.php (even "0" for a request without an action) proves that
		// the server can reach itself; no action, cookie or data is sent.
		$r = wp_remote_get( admin_url( 'admin-ajax.php' ), array( 'timeout' => 8, 'sslverify' => false ) );
		if ( is_wp_error( $r ) ) {
			return 'FAILED: ' . $r->get_error_message();
		}
		return 'OK (' . wp_remote_retrieve_response_code( $r ) . ')';
	}

	public static function export_options() {
		return wp_json_encode( self::export_data(), JSON_PRETTY_PRINT );
	}

	/** Everything an export file holds, as data (encoded at the point of output). */
	public static function export_data() {
		$all = array_intersect_key( ITSM_Options::all(), array_flip( ITSM_Options::portable_keys() ) ); // no API secrets, no runtime state
		return array( 'itsmalicious' => ITSM_VERSION, 'exported' => gmdate( 'c' ), 'options' => $all, 'blocks' => ITSM_Blocking::all() );
	}

	public static function import_options( $json ) {
		$data = json_decode( $json, true );
		if ( empty( $data['options'] ) || ! is_array( $data['options'] ) ) {
			return new WP_Error( 'itsm_import', __( 'Invalid export file.', 'itsmalicious' ) );
		}
		$clean = ITSM_Admin::sanitize_options( array_intersect_key( $data['options'], array_flip( ITSM_Options::portable_keys() ) ) );
		ITSM_Options::set_many( $clean );
		if ( ! empty( $data['blocks'] ) && is_array( $data['blocks'] ) ) {
			foreach ( $data['blocks'] as $b ) {
				$b = (array) $b;
				if ( empty( $b['block_type'] ) || ! in_array( $b['block_type'], array( 'ip', 'range', 'pattern' ), true ) ) {
					continue;
				}
				foreach ( array( 'value', 'pattern_ua', 'pattern_referer', 'pattern_hostname', 'reason' ) as $field ) {
					$b[ $field ] = isset( $b[ $field ] ) && is_scalar( $b[ $field ] ) ? sanitize_text_field( (string) $b[ $field ] ) : '';
				}
				ITSM_Blocking::add( $b['block_type'], array( 'value' => $b['value'] ?? '', 'pattern_ua' => $b['pattern_ua'] ?? '', 'pattern_referer' => $b['pattern_referer'] ?? '', 'pattern_hostname' => $b['pattern_hostname'] ?? '', 'reason' => $b['reason'] ?? 'imported' ) );
			}
		}
		return true;
	}

	public static function audit_log( $limit = 200 ) {
		global $wpdb;
		return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_audit_log ORDER BY id DESC LIMIT %d", $limit ) ); // phpcs:ignore
	}
}
