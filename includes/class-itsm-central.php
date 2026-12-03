<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * itsMalicious Central: optional, one-way reporting to the dashboard on itsmalicious.com.
 *
 * The site only ever SENDS: a signed summary and the open scan findings after each scan, when the
 * firewall status changes and once a day. There is no inbound API: the plugin registers no REST routes,
 * accepts no commands and runs nothing on behalf of itsmalicious.com. Every fix, scan or setting is
 * started by an administrator on this site's own dashboard. Outgoing requests are signed with the per-site
 * secret (HMAC-SHA256 over timestamp, nonce, method, path and body hash) so Central can tell they come
 * from this site.
 *
 * Option `itsm_central` = {connected, site_id, site_secret, central_token, connected_at, last_report_at, last_error}.
 */
class ITSM_Central {

	const OPTION   = 'itsm_central';
	const REPORT_HOOK = 'itsm_central_report';

	public static function boot() {
		add_action( 'itsm_scan_complete', array( __CLASS__, 'on_scan_complete' ) );
		add_action( 'itsm_daily', array( __CLASS__, 'daily_report' ) );
		add_action( self::REPORT_HOOK, array( __CLASS__, 'cron_report' ) );
		add_action( 'update_option_' . ITSM_Options::KEY, array( __CLASS__, 'on_options_updated' ), 10, 2 );
	}

	/* ------------------------------------------------------------------ Storage */

	public static function defaults() {
		return array(
			'connected'      => false,
			'site_id'        => 0,
			'site_secret'    => '',
			'central_token'  => '',
			'connected_at'   => 0,
			'connected_by'   => 0,
			'last_report_at' => 0,
			'last_error'     => '',
			'pending_since'  => 0,
			'email_masked'   => '',
		);
	}

	public static function data() {
		$saved = get_option( self::OPTION, array() );
		return array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
	}

	public static function save( array $data ) {
		update_option( self::OPTION, array_intersect_key( array_merge( self::data(), $data ), self::defaults() ), false );
	}

	public static function clear() {
		delete_option( self::OPTION );
	}

	public static function is_connected() {
		$d = self::data();
		return ! empty( $d['connected'] ) && '' !== $d['site_secret'] && '' !== $d['central_token'];
	}


	/* ------------------------------------------------------------------ Connect keys */

	/**
	 * Cleans a connect key pasted or passed in `?itsm_connect=`. Letters, digits, dash and underscore,
	 * 16 to 128 characters; anything else is rejected and '' is returned.
	 */
	public static function parse_connect_key( $raw ) {
		$key = trim( (string) $raw );
		$key = preg_replace( '/\s+/', '', $key );
		return preg_match( '/^[A-Za-z0-9_-]{16,128}$/', $key ) ? $key : '';
	}

	/* ------------------------------------------------------------------ Signatures */

	/** 32 hex random nonce. */
	public static function make_nonce() {
		return bin2hex( random_bytes( 16 ) );
	}

	/** The string both sides sign. */
	public static function canonical( $timestamp, $nonce, $method, $path, $body ) {
		return (int) $timestamp . "\n" . $nonce . "\n" . strtoupper( (string) $method ) . "\n" . (string) $path . "\n" . hash( 'sha256', (string) $body );
	}

	public static function sign( $secret, $timestamp, $nonce, $method, $path, $body ) {
		return hash_hmac( 'sha256', self::canonical( $timestamp, $nonce, $method, $path, $body ), (string) $secret );
	}

	/** Headers for a request we send to Central. */
	public static function signed_headers( $secret, $method, $path, $body, $now = null ) {
		$ts    = null === $now ? time() : (int) $now;
		$nonce = self::make_nonce();
		return array(
			'X-ITSM-Timestamp' => (string) $ts,
			'X-ITSM-Nonce'     => $nonce,
			'X-ITSM-Signature' => self::sign( $secret, $ts, $nonce, $method, $path, $body ),
		);
	}















	/* ------------------------------------------------------------------ Data builders */

	/** The `summary` object of the shared contract. */
	public static function summary() {
		global $wpdb, $wp_version;
		$counts = ITSM_Issues::counts();
		$last   = ITSM_Options::get( 'last_scan_summary' );
		$last   = is_array( $last ) ? $last : array();
		$upd    = array( 'core' => false, 'plugins' => 0, 'themes' => 0 );
		foreach ( ITSM_Updates::available() as $u ) {
			if ( 'core' === $u['kind'] ) {
				$upd['core'] = true;
			} elseif ( 'plugin' === $u['kind'] ) {
				$upd['plugins']++;
			} elseif ( 'theme' === $u['kind'] ) {
				$upd['themes']++;
			}
		}
		$day   = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$cg    = ITSM_Content_Guard::instance();
		$roles = (array) ITSM_Options::get( 'tfa_required_roles', array() );
		return array(
			'plugin_version'      => ITSM_VERSION,
			'inbound'             => false, // report-only: this plugin accepts no commands from Central
			'wp_version'          => (string) $wp_version,
			'php_version'         => PHP_VERSION,
			'firewall_status'     => ITSM_Compat::safe_mode() ? 'disabled' : (string) ITSM_Options::get( 'waf_status', 'enabled' ),
			'scan'                => array(
				'last_started'       => ! empty( $last['time'] ) ? (int) $last['time'] - (int) ( isset( $last['duration'] ) ? $last['duration'] : 0 ) : 0,
				'last_finished'      => ! empty( $last['time'] ) ? (int) $last['time'] : 0,
				'type'               => (string) ITSM_Options::get( 'scan_type', 'standard' ),
				'files'              => isset( $last['counts']['files'] ) ? (int) $last['counts']['files'] : 0,
				'issues_new'         => (int) $counts['new'],
				'issues_by_severity' => array(
					'critical' => (int) $counts['critical'],
					'high'     => (int) $counts['high'],
					'medium'   => (int) $counts['medium'],
					'low'      => (int) $counts['low'],
				),
			),
			'updates'             => $upd,
			'vulnerabilities'     => count( ITSM_Issues::open_of_types( array( 'vulnerability' ) ) ),
			'blocked_24h'         => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s", $day ) ), // phpcs:ignore
			'two_factor_enforced' => (bool) ITSM_Options::get( 'tfa_enabled' ) && ! empty( $roles ),
			'content_guard'       => array(
				'keywords' => count( $cg->keywords() ),
				'hits_24h' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_audit_log WHERE event IN ('content_guard','cg_comment_blocked') AND created_at > %s", $day ) ), // phpcs:ignore
			),
		);
	}

	/** ITSM_Scanner::state() reduced to what the dashboard shows. */
	public static function scan_status() {
		$s       = ITSM_Scanner::state();
		$running = ITSM_Scanner::is_running();
		$stage_i = isset( $s['stage'] ) ? (int) $s['stage'] : 0;
		$n       = isset( $s['stages'] ) && is_array( $s['stages'] ) ? count( $s['stages'] ) : 1;
		$pct     = $running ? min( 99, (int) floor( ( $stage_i + ( isset( $s['stage_pct'] ) ? $s['stage_pct'] / 100 : 0 ) ) / max( 1, $n ) * 100 ) ) : ( isset( $s['scan_id'] ) ? 100 : 0 );
		$stage   = isset( $s['stage'], $s['stages'][ $s['stage'] ] ) ? $s['stages'][ $s['stage'] ] : '';
		return array(
			'running'  => $running,
			'scan_id'  => isset( $s['scan_id'] ) ? $s['scan_id'] : '',
			'stage'    => $running ? $stage : ( ! empty( $s['aborted'] ) ? 'aborted' : ( ! empty( $s['stopped'] ) ? 'stopped' : ( isset( $s['scan_id'] ) ? 'finished' : '' ) ) ),
			'message'  => isset( $s['message'] ) ? (string) $s['message'] : '',
			'progress' => $pct,
			'counts'   => isset( $s['counts'] ) && is_array( $s['counts'] ) ? $s['counts'] : array(),
			'stages'   => isset( $s['stage_status'] ) ? $s['stage_status'] : array(),
			'issues'   => ITSM_Issues::counts(),
		);
	}



	/** One issue in contract shape. */
	public static function format_issue( $issue ) {
		$d       = (array) $issue->data;
		$subject = '';
		if ( ! empty( $d['path'] ) ) {
			$subject = ITSM_Utils::rel( $d['path'] );
		} elseif ( ! empty( $d['owner'] ) ) {
			$subject = (string) $d['owner'];
		} elseif ( ! empty( $d['plugin'] ) ) {
			$subject = (string) $d['plugin'];
		} elseif ( ! empty( $d['theme'] ) ) {
			$subject = (string) $d['theme'];
		} elseif ( ! empty( $d['slug'] ) ) {
			$subject = (string) $d['slug'];
		} elseif ( ! empty( $d['user_id'] ) ) {
			$subject = 'user #' . (int) $d['user_id']; // no user names or e-mail addresses leave the site
		} elseif ( ! empty( $d['post_id'] ) ) {
			$subject = 'post #' . (int) $d['post_id'];
		} elseif ( ! empty( $d['option'] ) ) {
			$subject = (string) $d['option'];
		}
		return array(
			'id'              => (int) $issue->id,
			'type'            => (string) $issue->issue_type,
			'severity'        => in_array( $issue->severity, array( 'critical', 'high', 'medium', 'low', 'info' ), true ) ? $issue->severity : 'info',
			'title'           => ! empty( $d['user_id'] ) ? ucfirst( str_replace( '_', ' ', (string) $issue->issue_type ) ) : (string) $issue->title,
			'path_or_subject' => $subject,
			'detected_at'     => gmdate( 'c', (int) strtotime( $issue->found_at . ' UTC' ) ),
			'status'          => (string) $issue->status,
		);
	}

	public static function issues( $status = 'new', $limit = 200, $offset = 0 ) {
		$rows = ITSM_Issues::page( $status, $limit, $offset );
		$out  = array();
		foreach ( $rows as $r ) {
			$out[] = self::format_issue( $r );
		}
		return array( 'total' => ITSM_Issues::count_status( $status ), 'issues' => $out );
	}


	/* ------------------------------------------------------------------ Client: connect / report / disconnect */

	/** Path part (incl. query) of an API endpoint URL, for signing: "/api/v1/central/report". */
	private static function api_path( $endpoint ) {
		$url   = ITSM_Api::base() . ltrim( $endpoint, '/' );
		$path  = (string) wp_parse_url( $url, PHP_URL_PATH );
		$query = (string) wp_parse_url( $url, PHP_URL_QUERY );
		return $path . ( '' !== $query ? '?' . $query : '' );
	}

	/** Signed POST to central/<endpoint>. */
	private static function post_signed( $endpoint, array $body, $secret ) {
		$json    = (string) wp_json_encode( $body );
		$headers = self::signed_headers( $secret, 'POST', self::api_path( $endpoint ), $json );
		return ITSM_Api::request_raw( $endpoint, $json, $headers, 'POST' );
	}

	/**
	 * Steps: (1) create a secret, (2) register with Central, (3) Central answers; the caller then sends the
	 * first report. Central never contacts this site: `inbound` tells it that this plugin exposes no API.
	 *
	 * @return array|WP_Error {site_id, email_masked}
	 */
	public static function connect( $raw_key, $user_id = 0 ) {
		global $wp_version;
		$key = self::parse_connect_key( $raw_key );
		if ( '' === $key ) {
			return new WP_Error( 'invalid_connect_key', __( 'That connect key does not look right. Copy it from the Plugin tab of your site on itsmalicious.com.', 'itsmalicious' ) );
		}
		if ( self::is_connected() ) {
			return new WP_Error( 'already_connected', __( 'This site is already connected. Disconnect it first to connect it to another account.', 'itsmalicious' ) );
		}
		// Step 1: the secret that signs every report.
		$secret = bin2hex( random_bytes( 32 ) );
		self::save( array( 'connected' => false, 'site_secret' => $secret, 'central_token' => '', 'site_id' => 0, 'pending_since' => time(), 'last_error' => '' ) );
		// Step 2.
		$body = array(
			'connect_key'    => $key,
			'site_url'       => home_url(),
			'rest_url'       => '',
			'inbound'        => false,
			'site_secret'    => $secret,
			'plugin_version' => ITSM_VERSION,
			'wp_version'     => (string) $wp_version,
			'site_name'      => get_bloginfo( 'name' ),
		);
		$r = self::post_signed( 'central/connect', $body, $secret );
		if ( is_wp_error( $r ) ) {
			$msg  = self::friendly_connect_error( $r );
			self::save( array( 'site_secret' => '', 'pending_since' => 0, 'last_error' => $msg ) );
			return new WP_Error( $r->get_error_code(), $msg, $r->get_error_data() );
		}
		if ( empty( $r['site_id'] ) || empty( $r['central_token'] ) ) {
			self::save( array( 'site_secret' => '', 'pending_since' => 0, 'last_error' => __( 'Central answered without a site id.', 'itsmalicious' ) ) );
			return new WP_Error( 'bad_response', __( 'Central answered without a site id. Please try again.', 'itsmalicious' ) );
		}
		self::save( array(
			'connected'     => true,
			'site_id'       => (int) $r['site_id'],
			'central_token' => sanitize_text_field( (string) $r['central_token'] ),
			'connected_at'  => time(),
			'connected_by'  => (int) $user_id,
			'pending_since' => 0,
			'last_error'    => '',
			'email_masked'  => isset( $r['account_email_masked'] ) ? sanitize_text_field( (string) $r['account_email_masked'] ) : '',
		) );
		ITSM_Utils::log( 'central_connected', 'site ' . (int) $r['site_id'] );
		return array( 'site_id' => (int) $r['site_id'], 'email_masked' => isset( $r['account_email_masked'] ) ? sanitize_text_field( (string) $r['account_email_masked'] ) : '' );
	}

	private static function friendly_connect_error( WP_Error $e ) {
		$data = (array) $e->get_error_data();
		switch ( $e->get_error_code() ) {
			case 'invalid_connect_key':
				return __( 'Central does not know this connect key. Open your site on itsmalicious.com and copy the key from the Plugin tab.', 'itsmalicious' );
			case 'host_mismatch':
				return __( 'This connect key belongs to a different site address. Add this site on itsmalicious.com, or use the key created for it.', 'itsmalicious' );
			case 'limit_reached':
				return __( 'Your itsmalicious.com account has reached the number of sites it can connect. Remove a site there or contact itsmalicious.com.', 'itsmalicious' );
		}
		return ITSM_Api::friendly_error( $e );
	}

	/**
	 * Sends the summary and the top 200 open issues to Central.
	 *
	 * @return true|WP_Error
	 */
	public static function report() {
		if ( ! self::is_connected() ) {
			return new WP_Error( 'not_connected', __( 'This site is not connected to Central.', 'itsmalicious' ) );
		}
		$d    = self::data();
		$body = array(
			'site_id'       => (int) $d['site_id'],
			'central_token' => $d['central_token'],
			'summary'       => self::summary(),
			'issues'        => self::issues( 'new', 200, 0 )['issues'],
		);
		$r = self::post_signed( 'central/report', $body, $d['site_secret'] );
		if ( is_wp_error( $r ) ) {
			self::save( array( 'last_error' => ITSM_Api::friendly_error( $r ) ) );
			return new WP_Error( $r->get_error_code(), ITSM_Api::friendly_error( $r ) );
		}
		self::save( array( 'last_report_at' => time(), 'last_error' => '' ) );
		return true;
	}

	/** Marks the site disconnected on Central (best effort) and forgets the connection locally. */
	public static function disconnect() {
		$d = self::data();
		if ( self::is_connected() ) {
			self::post_signed( 'central/disconnect', array( 'site_id' => (int) $d['site_id'], 'central_token' => $d['central_token'] ), $d['site_secret'] );
		}
		self::clear();
		wp_clear_scheduled_hook( self::REPORT_HOOK );
		ITSM_Utils::log( 'central_disconnected', 'site ' . (int) $d['site_id'] );
		return true;
	}

	/* ------------------------------------------------------------------ Hooks */

	public static function on_scan_complete( $summary ) {
		if ( self::is_connected() ) {
			self::report();
		}
	}

	public static function daily_report() {
		if ( self::is_connected() ) {
			self::report();
		}
	}

	public static function cron_report() {
		if ( self::is_connected() ) {
			self::report();
		}
	}

	/** Firewall status changed: report shortly after (deferred so saving settings stays fast). */
	public static function on_options_updated( $old, $new ) {
		if ( ! self::is_connected() || ! is_array( $old ) || ! is_array( $new ) ) {
			return;
		}
		$o = isset( $old['waf_status'] ) ? $old['waf_status'] : '';
		$n = isset( $new['waf_status'] ) ? $new['waf_status'] : '';
		if ( $o !== $n ) {
			self::schedule_report();
		}
	}

	public static function schedule_report( $delay = 20 ) {
		if ( ! wp_next_scheduled( self::REPORT_HOOK ) ) {
			wp_schedule_single_event( time() + max( 1, (int) $delay ), self::REPORT_HOOK );
		}
	}

	/** Everything the Central card needs. */
	public static function describe() {
		$d = self::data();
		return array(
			'connected'      => self::is_connected(),
			'site_id'        => (int) $d['site_id'],
			'email_masked'   => (string) $d['email_masked'],
			'connected_at'   => (int) $d['connected_at'],
			'connected_text' => (int) $d['connected_at'] > 0 ? date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $d['connected_at'] ) : '',
			'last_report_at' => (int) $d['last_report_at'],
			/* translators: %s: human time difference */
			'last_report'    => (int) $d['last_report_at'] > 0 ? sprintf( __( '%s ago', 'itsmalicious' ), human_time_diff( (int) $d['last_report_at'] ) ) : __( 'never', 'itsmalicious' ),
			'last_error'     => (string) $d['last_error'],
		);
	}
}
