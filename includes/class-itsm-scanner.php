<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * Resumable, staged security scanner. Each call to run_step() does a bounded amount of work and
 * persists state, so it works via AJAX polling (manual scans) or chained cron events (scheduled).
 */
class ITSM_Scanner {

	const STATE = 'itsm_scan_state';

	public static function stages() {
		return array(
			'server_state'   => __( 'Server State', 'itsmalicious' ),
			'blocklist'      => __( 'Blocklist Check', 'itsmalicious' ),
			'core'           => __( 'Core Files', 'itsmalicious' ),
			'plugins'        => __( 'Plugins', 'itsmalicious' ),
			'themes'         => __( 'Themes', 'itsmalicious' ),
			'enumerate'      => __( 'Indexing Files', 'itsmalicious' ),
			'malware'        => __( 'Malware Scan', 'itsmalicious' ),
			'content'        => __( 'Content Safety', 'itsmalicious' ),
			'gambling'       => __( 'Gambling Spam', 'itsmalicious' ),
			'options'        => __( 'Option Audit', 'itsmalicious' ),
			'database'       => __( 'Database Injection', 'itsmalicious' ),
			'users'          => __( 'Users & Passwords', 'itsmalicious' ),
			'vulnerabilities'=> __( 'Vulnerability Scan', 'itsmalicious' ),
			'public_files'   => __( 'Public Files', 'itsmalicious' ),
			'output'         => __( 'Site Output', 'itsmalicious' ),
			'finish'         => __( 'Finishing', 'itsmalicious' ),
		);
	}

	/** Which scan stage produces each issue type (for the stage chips: a stage stays amber while it has open findings). */
	public static function stage_of_type( $type ) {
		static $map = null;
		if ( null === $map ) {
			$map = array();
			foreach ( array(
				'server_state'    => array( 'debug_mode', 'disk_space', 'file_perms', 'php_version', 'server_error' ),
				'blocklist'       => array( 'blocklist' ),
				'core'            => array( 'core_build', 'core_missing', 'core_modified', 'core_unknown', 'root_unknown', 'wp_outdated' ),
				'plugins'         => array( 'plugin_abandoned', 'plugin_missing', 'plugin_modified', 'plugin_outdated', 'plugin_removed', 'plugin_unknown' ),
				'themes'          => array( 'theme_modified', 'theme_outdated', 'theme_suspicious', 'theme_unknown' ),
				'malware'         => array( 'malware', 'file_changes' ),
				'content'         => array( 'comment_malicious', 'post_malicious' ),
				'gambling'        => array( 'gambling_home', 'gambling_post' ),
				'options'         => array( 'option', 'option_malicious' ),
				'database'        => array( 'db_caps', 'db_cron', 'db_option', 'db_postmeta', 'db_term' ),
				'users'           => array( 'admin_suspicious', 'breached_password', 'weak_password' ),
				'vulnerabilities' => array( 'vulnerability' ),
				'public_files'    => array( 'public_file' ),
				'output'          => array( 'output_injection' ),
			) as $stage => $types ) {
				foreach ( $types as $t ) {
					$map[ $t ] = $stage;
				}
			}
		}
		return isset( $map[ $type ] ) ? $map[ $type ] : '';
	}

	/** Open (status "new") findings per stage: stage => count. */
	public static function stage_warnings() {
		global $wpdb;
		$out = array();
		foreach ( $wpdb->get_results( "SELECT issue_type, COUNT(*) c FROM {$wpdb->prefix}itsm_issues WHERE status = 'new' GROUP BY issue_type" ) as $r ) { // phpcs:ignore
			$stage = self::stage_of_type( $r->issue_type );
			if ( '' !== $stage ) {
				$out[ $stage ] = ( isset( $out[ $stage ] ) ? $out[ $stage ] : 0 ) + (int) $r->c;
			}
		}
		return $out;
	}

	public static function state() {
		$s = get_option( self::STATE, array() );
		return is_array( $s ) ? $s : array();
	}

	private static function save( array $s ) {
		update_option( self::STATE, $s, false );
	}

	public static function is_running() {
		$s = self::state();
		return ! empty( $s['running'] ) && ( time() - (int) $s['last_step'] ) < 15 * MINUTE_IN_SECONDS;
	}

	public static function start( $mode = 'manual' ) {
		if ( self::is_running() ) {
			return false;
		}
		self::apply_scan_type_preset();
		$stages = array_keys( self::stages() );
		$s      = array(
			'scan_id'    => 'scan_' . gmdate( 'YmdHis' ) . '_' . ITSM_Utils::random_id( 6 ),
			'mode'       => $mode,
			'running'    => true,
			'started'    => time(),
			'last_step'  => time(),
			'stage'      => 0,
			'stages'     => $stages,
			'stage_status' => array_fill_keys( $stages, 'pending' ),
			'cursor'     => 0,
			'extra'      => array(),
			'counts'     => array( 'files' => 0, 'posts' => 0, 'comments' => 0, 'users' => 0, 'urls' => 0, 'plugins' => 0, 'issues' => 0 ),
			'steps'      => 0,
		);
		self::clear_work_files(); // fresh lists for this scan
		self::save( $s );
		self::log( $s['scan_id'], 'info', sprintf( /* translators: %1$s: Scan started text */ __( 'Scan started (%s)', 'itsmalicious' ), $mode ) );
		if ( 'manual' !== $mode ) {
			self::kick();
		}
		return $s['scan_id'];
	}

	public static function stop() {
		$s = self::state();
		if ( ! empty( $s['scan_id'] ) ) {
			self::log( $s['scan_id'], 'warn', __( 'Scan stopped by user', 'itsmalicious' ) );
		}
		$s['running'] = false;
		$s['stopped'] = true;
		self::save( $s );
		wp_clear_scheduled_hook( 'itsm_scan_step' );
		self::clear_work_files();
	}

	private static function kick() {
		wp_schedule_single_event( time(), 'itsm_scan_step' );
		spawn_cron();
	}

	/**
	 * Re-arms a running scan that is driven by cron (scheduled or started from Central) when it has
	 * not advanced for 90 s and no step event is waiting: the loopback request behind spawn_cron()
	 * can be slow or disabled on some hosts, so each status poll from Central gives it another push.
	 */
	public static function nudge() {
		$s = self::state();
		if ( empty( $s['running'] ) || 'manual' === ( isset( $s['mode'] ) ? $s['mode'] : 'manual' ) ) {
			return false;
		}
		if ( time() - (int) $s['last_step'] < 90 ) {
			return false;
		}
		if ( time() - (int) $s['last_step'] >= 15 * MINUTE_IN_SECONDS ) {
			return false; // considered dead by is_running(); a new scan can be started
		}
		$next = wp_next_scheduled( 'itsm_scan_step' );
		if ( $next && $next > time() + 60 ) {
			return false;
		}
		if ( ! $next ) {
			wp_schedule_single_event( time(), 'itsm_scan_step' );
		}
		spawn_cron();
		return true;
	}

	/**
	 * Option values each scan profile applies when a scan starts (Custom leaves them alone).
	 * Public so the scan settings screen can tell which profile the current options match.
	 */
	/** Presets set the scan coverage only; the checks that contact an outside service (vulnerability lookups, reputation DNS blocklists) are separate opt-in toggles and are never switched on by a preset. */
	public static function presets() {
		return array(
			'quick'    => array( 'scan_core' => 1, 'scan_plugins' => 0, 'scan_themes' => 0, 'scan_malware_signatures' => 1, 'scan_wpcontent_unknown' => 0, 'scan_backdoors' => 1, 'scan_malicious_urls' => 0, 'scan_posts' => 0, 'scan_comments' => 0, 'scan_options' => 1, 'scan_outdated' => 1, 'scan_passwords' => 0, 'scan_public_files' => 0, 'scan_output' => 1, 'scan_high_sensitivity' => 0, 'scan_images_as_code' => 0, 'scan_outside_wp' => 0 ),
			'limited'  => array( 'scan_core' => 1, 'scan_plugins' => 1, 'scan_themes' => 1, 'scan_malware_signatures' => 1, 'scan_wpcontent_unknown' => 0, 'scan_backdoors' => 1, 'scan_malicious_urls' => 1, 'scan_posts' => 1, 'scan_comments' => 0, 'scan_options' => 1, 'scan_outdated' => 1, 'scan_passwords' => 1, 'scan_public_files' => 1, 'scan_output' => 1, 'scan_high_sensitivity' => 0, 'scan_images_as_code' => 0, 'scan_outside_wp' => 0 ),
			'standard' => array( 'scan_core' => 1, 'scan_plugins' => 1, 'scan_themes' => 1, 'scan_malware_signatures' => 1, 'scan_wpcontent_unknown' => 1, 'scan_backdoors' => 1, 'scan_malicious_urls' => 1, 'scan_posts' => 1, 'scan_comments' => 1, 'scan_options' => 1, 'scan_outdated' => 1, 'scan_passwords' => 1, 'scan_public_files' => 1, 'scan_output' => 1, 'scan_high_sensitivity' => 0, 'scan_images_as_code' => 0, 'scan_outside_wp' => 0 ),
			'high'     => array( 'scan_core' => 1, 'scan_plugins' => 1, 'scan_themes' => 1, 'scan_malware_signatures' => 1, 'scan_wpcontent_unknown' => 1, 'scan_backdoors' => 1, 'scan_malicious_urls' => 1, 'scan_posts' => 1, 'scan_comments' => 1, 'scan_options' => 1, 'scan_outdated' => 1, 'scan_passwords' => 1, 'scan_public_files' => 1, 'scan_output' => 1, 'scan_high_sensitivity' => 1, 'scan_images_as_code' => 1, 'scan_outside_wp' => 1 ),
		);
	}


	private static function apply_scan_type_preset() {
		$type = ITSM_Options::get( 'scan_type', 'standard' );
		if ( 'custom' === $type ) {
			return;
		}
		$presets = self::presets();
		if ( isset( $presets[ $type ] ) ) {
			$all = ITSM_Options::all();
			foreach ( $presets[ $type ] as $k => $v ) {
				$all[ $k ] = $v;
			}
			update_option( ITSM_Options::KEY, $all, false );
			ITSM_Options::install_defaults();
		}
	}

	public static function log( $scan_id, $level, $message ) {
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'itsm_scan_log', array( 'scan_id' => $scan_id, 'level' => $level, 'message' => $message, 'created_at' => ITSM_Utils::now() ) );
	}

	public static function recent_log( $scan_id, $limit = 200 ) {
		global $wpdb;
		return $wpdb->get_results( $wpdb->prepare( "SELECT level, message, created_at FROM {$wpdb->prefix}itsm_scan_log WHERE scan_id = %s ORDER BY id DESC LIMIT %d", $scan_id, $limit ) ); // phpcs:ignore
	}

	/* --------------------------------------------------------------------- */

	/**
	 * Run one bounded step. Returns the state array.
	 */
	public static function run_step( $from_cron = false ) {
		$s = self::state();
		if ( empty( $s['running'] ) ) {
			return $s;
		}
		// Tolerate state written by an older version (missing counters/feed keys).
		$s['counts']   = array_merge( array( 'files' => 0, 'bytes' => 0, 'posts' => 0, 'comments' => 0, 'users' => 0, 'plugins' => 0, 'urls' => 0, 'issues' => 0, 'fixed' => 0 ), isset( $s['counts'] ) && is_array( $s['counts'] ) ? $s['counts'] : array() );
		$s['feed']     = isset( $s['feed'] ) && is_array( $s['feed'] ) ? $s['feed'] : array();
		$s['feed_seq'] = isset( $s['feed_seq'] ) ? (int) $s['feed_seq'] : 0;
		$s['extra']    = isset( $s['extra'] ) && is_array( $s['extra'] ) ? $s['extra'] : array();
		if ( ! wp_doing_cron() && ! wp_doing_ajax() ) {
			return $s;
		}
		if ( ! self::acquire_lock() ) {
			return $s;
		}
		// Each step is time-boxed and resumable, so PHP's own time limit is left alone; memory is raised the WordPress way.
		wp_raise_memory_limit( 'itsm_scan' );
		if ( ITSM_Options::get( 'scan_low_resource' ) ) {
			usleep( 250000 );
		}

		$budget     = (int) ITSM_Options::get( 'scan_max_execution', 20 );
		if ( wp_doing_ajax() ) {
			$budget = min( $budget, 3 );
		}
		$budget_end = microtime( true ) + $budget;
		$time_limit = (int) ITSM_Options::get( 'scan_time_limit', 3 ) * HOUR_IN_SECONDS;
		if ( time() - $s['started'] > $time_limit ) {
			self::log( $s['scan_id'], 'error', __( 'Scan exceeded time limit and was aborted.', 'itsmalicious' ) );
			$s['running'] = false;
			$s['aborted'] = true;
			self::save( $s );
			self::release_lock();
			return $s;
		}

		while ( microtime( true ) < $budget_end && ! empty( $s['running'] ) ) {
			$stage = $s['stages'][ $s['stage'] ];
			if ( 'pending' === $s['stage_status'][ $stage ] ) {
				$s['stage_status'][ $stage ] = 'running';
				$s['cursor']                 = 0;
				$s['extra']                  = array();
				$s['stage_pct']              = 0;
				$s['message']                = sprintf( /* translators: %1$s: Starting text */ __( 'Starting %s…', 'itsmalicious' ), self::stages()[ $stage ] );
				self::log( $s['scan_id'], 'info', sprintf( /* translators: %1$s: Starting stage text */ __( 'Starting stage: %s', 'itsmalicious' ), self::stages()[ $stage ] ) );
			}
			$method = 'stage_' . $stage;
			$done   = true;
			try {
				$done = self::$method( $s, $budget_end );
			} catch ( Throwable $e ) {
				self::log( $s['scan_id'], 'error', $stage . ': ' . $e->getMessage() );
				$s['stage_status'][ $stage ] = 'error';
				$done = true;
			}
			if ( $done ) {
				if ( 'running' === $s['stage_status'][ $stage ] ) {
					$s['stage_status'][ $stage ] = 'done';
				}
				$s['stage']++;
				if ( $s['stage'] >= count( $s['stages'] ) ) {
					$s['running'] = false;
				}
			}
			$s['steps']++;
			$s['last_step'] = time();
			self::save( $s );
		}
		self::release_lock();
		if ( ! empty( $s['running'] ) && $from_cron ) {
			self::kick();
		}
		return $s;
	}

	private static function acquire_lock() {
		if ( get_transient( 'itsm_scan_lock' ) ) {
			return false;
		}
		set_transient( 'itsm_scan_lock', 1, 2 * MINUTE_IN_SECONDS );
		return true;
	}

	private static function release_lock() {
		delete_transient( 'itsm_scan_lock' );
	}

	/** Push an entry to the live "checked files" feed shown under the progress bar. */
	public static function feed( array &$s, $label, $status = 'clean', $detail = '' ) {
		$s['feed_seq']++;
		$s['feed'][] = array( 'i' => $s['feed_seq'], 't' => gmdate( 'H:i:s' ), 'f' => $label, 's' => $status, 'd' => $detail );
		if ( count( $s['feed'] ) > 60 ) {
			$s['feed'] = array_slice( $s['feed'], -60 );
		}
	}

	private static function progress( array &$s, $done, $total, $message = '' ) {
		$s['stage_pct'] = $total > 0 ? min( 100, (int) floor( $done / $total * 100 ) ) : 100;
		if ( $message ) {
			$s['message'] = $message;
		}
	}

	/**
	 * A scan never replaces WordPress, plugin or theme files: modified files are reported with a Reinstall
	 * button, and the reinstall itself is done by WordPress's own upgrader when the administrator clicks it.
	 */
	private static function auto_repair( array &$s, $path, $suspicious ) {
		return false;
	}

	private static function pace() {
		$ms = (int) ITSM_Options::get( 'scan_pacing', 3 );
		if ( $ms > 0 ) {
			usleep( $ms * 1000 );
		}
	}

	private static function issue( array &$s, $type, $sev, $title, $details = '', array $data = array(), $seed = '' ) {
		// A file finding whose content could not be inspected (unreadable, or too large for the quick content
		// check) says so, and an unreadable script is never rated below 'medium' for lack of a content match.
		if ( 'unreadable_file' !== $type && ! empty( $data['path'] ) && is_string( $data['path'] ) && is_file( $data['path'] ) && preg_match( '/_(modified|unknown|suspicious)$/', $type ) ) {
			$unread = ! is_readable( $data['path'] );
			if ( $unread || filesize( $data['path'] ) > 5 * 1024 * 1024 ) {
				$details = trim( $details . ' ' . __( 'The content of this file could not be inspected (unreadable or too large), so the absence of a malware match means nothing here.', 'itsmalicious' ) );
				if ( $unread && 'low' === $sev && preg_match( '/\.(php|phtml|php\d|phar|pht)$/i', $data['path'] ) ) {
					$sev = 'medium';
				}
			}
		}
		$id = ITSM_Issues::add( $s['scan_id'], $type, $sev, $title, $details, $data, $seed );
		if ( $id ) {
			$s['counts']['issues']++;
			self::log( $s['scan_id'], 'critical' === $sev ? 'error' : 'warn', '[' . $sev . '] ' . $title );
		}
		return $id;
	}

	/* ============================ STAGES ============================ */

	private static function stage_server_state( array &$s, $end ) {
		if ( ITSM_Options::get( 'scan_disk_space' ) ) {
			$free  = @disk_free_space( ITSM_Utils::root_dir() ); // phpcs:ignore
			$total = @disk_total_space( ITSM_Utils::root_dir() ); // phpcs:ignore
			if ( $free && $total ) {
				$pct = $free / $total * 100;
				if ( $free < 500 * 1024 * 1024 || $pct < 5 ) {
					self::issue( $s, 'disk_space', 'high', sprintf( /* translators: %1$s: disk space text, %2$f: s free decimal */ __( 'Low disk space: %1$s free (%2$.1f%%)', 'itsmalicious' ), size_format( $free ), $pct ), __( 'When the disk fills up, WordPress can no longer write sessions, caches or uploads and the database may be corrupted. Free up space or upgrade the hosting plan.', 'itsmalicious' ), array(), 'disk' );
				}
			}
		}
		if ( ITSM_Options::get( 'scan_debug_mode' ) && defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) ) {
			self::issue( $s, 'debug_mode', 'medium', __( 'WP_DEBUG is enabled and errors may be displayed to visitors', 'itsmalicious' ), __( 'Displaying errors leaks file paths and database details. Set WP_DEBUG to false (or WP_DEBUG_DISPLAY to false) in wp-config.php on production sites.', 'itsmalicious' ), array(), 'debug' );
		}
		if ( version_compare( PHP_VERSION, '7.4', '<' ) ) {
			self::issue( $s, 'php_version', 'high', sprintf( /* translators: %1$s: PHP text */ __( 'PHP %s is end-of-life and no longer receives security fixes', 'itsmalicious' ), PHP_VERSION ), __( 'Ask your host to upgrade to a supported PHP version.', 'itsmalicious' ), array(), 'php' );
		}
		// wp-config permissions.
		$cfg = file_exists( ITSM_Utils::root_dir() . 'wp-config.php' ) ? ITSM_Utils::root_dir() . 'wp-config.php' : dirname( untrailingslashit( ITSM_Utils::root_dir() ) ) . '/wp-config.php';
		if ( file_exists( $cfg ) ) {
			$perm = substr( sprintf( '%o', fileperms( $cfg ) ), -3 );
			if ( (int) $perm[2] >= 4 ) {
				self::issue( $s, 'file_perms', 'medium', sprintf( /* translators: %1$s: readable permissions text */ __( 'wp-config.php is world-readable (permissions %s)', 'itsmalicious' ), $perm ), __( 'On shared hosting other users may be able to read your database credentials. Recommended permissions: 640 or 600.', 'itsmalicious' ), array( 'path' => $cfg ), 'cfgperm' );
			}
		}
		if ( ITSM_Options::get( 'scan_server_errors' ) ) {
			foreach ( array( ITSM_Utils::root_dir() . 'error_log', ITSM_Utils::content_dir() . '/debug.log', ITSM_Utils::root_dir() . 'wp-admin/error_log' ) as $log ) {
				if ( file_exists( $log ) && filesize( $log ) > 0 ) {
					$tail = self::recent_log_lines( self::tail( $log, 50 ), (int) filemtime( $log ), 14 * DAY_IN_SECONDS );
					if ( '' !== $tail && preg_match( '/(fatal error|allowed memory|max_execution|mysql.*(gone away|too many connections)|segfault)/i', $tail, $m ) ) {
						self::issue( $s, 'server_error', 'low', sprintf( /* translators: %1$s: errors found text */ __( 'Recent server errors found in %s', 'itsmalicious' ), ITSM_Utils::rel( $log ) ), $tail, array( 'path' => $log ), 'errlog' . md5( $log ) );
					}
					if ( self::is_publicly_reachable( ITSM_Utils::rel( $log ) ) ) {
						self::issue( $s, 'public_file', 'high', sprintf( /* translators: %1$s: publicly accessible text */ __( 'Log file is publicly accessible: %s', 'itsmalicious' ), ITSM_Utils::rel( $log ) ), __( 'Logs can leak paths, emails and other sensitive data. Delete it or block access.', 'itsmalicious' ), array( 'path' => $log, 'deletable' => true ), 'publog' . md5( $log ) );
					}
				}
			}
		}
		// File editor / registration defaults.
		if ( get_option( 'users_can_register' ) && 'administrator' === get_option( 'default_role' ) ) {
			self::issue( $s, 'option', 'critical', __( 'Anyone can register and new users become Administrators', 'itsmalicious' ), __( 'Settings › General has "Anyone can register" on with the default role set to Administrator. This is a frequent sign of a compromise.', 'itsmalicious' ), array( 'settings_url' => admin_url( 'options-general.php' ) ), 'defrole' );
		}
		return true;
	}

	/**
	 * Reputation checks (domain blocklists, "spamvertised" domain, server IP sending spam).
	 *
	 * The three checks are off by default (they send DNS queries with the site's domain / server IP to public
	 * blocklists). ITSM_Reputation is registered through `apply_filters( 'itsm_reputation_provider', null )`. The provider is a callable
	 * `function ( string $scan_id, array $ctx )` where $ctx = {host, ip, domain_blocklist (bool),
	 * spamvertised (bool), ip_spam (bool)}. It creates issues with ITSM_Issues::add( $scan_id,
	 * 'blocklist', <severity>, ... ) and may return the number of issues (int) or their ids (array);
	 * the stage recounts afterwards anyway. With no provider the stage is skipped.
	 */
	private static function stage_blocklist( array &$s, $end ) {
		global $wpdb;
		$opts = array(
			'domain_blocklist' => (bool) ITSM_Options::get( 'scan_blocklist' ),
			'spamvertised'     => (bool) ITSM_Options::get( 'scan_spamvertised' ),
			'ip_spam'          => (bool) ITSM_Options::get( 'scan_ip_spam' ),
		);
		if ( ! $opts['domain_blocklist'] && ! $opts['spamvertised'] && ! $opts['ip_spam'] ) {
			$s['stage_status']['blocklist'] = 'skipped';
			self::feed( $s, __( 'Reputation checks', 'itsmalicious' ), 'info', __( 'Off (Scan Options › Reputation)', 'itsmalicious' ) );
			self::log( $s['scan_id'], 'info', __( 'Reputation checks are switched off. They send DNS queries containing your domain to public blocklists, so they stay off until you enable them under Scan Options › Reputation.', 'itsmalicious' ) );
			return true;
		}
		$provider = apply_filters( 'itsm_reputation_provider', null );
		if ( null === $provider || ! is_callable( $provider ) ) {
			$s['stage_status']['blocklist'] = 'skipped';
			self::log( $s['scan_id'], 'info', __( 'Reputation checks skipped: no lookup provider is registered.', 'itsmalicious' ) );
			return true;
		}
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$ip   = $host ? gethostbyname( $host ) : '';
		$ctx  = array_merge( array( 'host' => $host, 'ip' => filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '' ), $opts );
		$before = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_issues WHERE scan_id = %s AND issue_type = 'blocklist'", $s['scan_id'] ) ); // phpcs:ignore
		self::progress( $s, 0, 1, sprintf( /* translators: %s: host name */ __( 'Checking the reputation of %s…', 'itsmalicious' ), $host ) );
		call_user_func( $provider, $s['scan_id'], $ctx );
		$after = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_issues WHERE scan_id = %s AND issue_type = 'blocklist' AND status = 'new'", $s['scan_id'] ) ); // phpcs:ignore
		$found = max( 0, $after - $before );
		$s['counts']['issues'] += $found;
		// 'Not on any blocklist' needs an answer from every list that was asked; refused or failed queries are 'not checked'.
		$stats  = apply_filters( 'itsm_reputation_stats', array( 'ITSM_Reputation', 'run' ) === $provider ? ITSM_Reputation::last_stats() : null );
		$failed = is_array( $stats ) && isset( $stats['failed'], $stats['lists'] ) ? (int) $stats['failed'] : 0;
		$note   = '';
		if ( $failed > 0 ) {
			/* translators: 1: number of blocklists that gave no answer, 2: number of blocklists asked */
			$note = sprintf( __( '%1$d of %2$d blocklists could not be queried from this server; not checked', 'itsmalicious' ), $failed, (int) $stats['lists'] );
			self::log( $s['scan_id'], 'warn', $note . ( ! empty( $stats['zones'] ) && is_array( $stats['zones'] ) ? ' (' . implode( ', ', array_map( 'sanitize_text_field', $stats['zones'] ) ) . ')' : '' ) . '. ' . __( 'These lists refuse or do not answer DNS queries from this server (common with public DNS resolvers), so the scan cannot say whether the site is listed there.', 'itsmalicious' ) );
		}
		if ( $found ) {
			self::feed( $s, $host, 'issue', sprintf( /* translators: %d: number of listings */ _n( '%d reputation listing', '%d reputation listings', $found, 'itsmalicious' ), $found ) . ( $note ? ' — ' . $note : '' ) );
		} elseif ( $failed > 0 ) {
			self::feed( $s, $host, 'info', $note );
		} else {
			self::feed( $s, $host, 'clean', __( 'Not on any blocklist', 'itsmalicious' ) );
		}
		return true;
	}

	private static function stage_core( array &$s, $end ) {
		global $wp_version;
		if ( ! ITSM_Options::get( 'scan_core' ) ) {
			$s['stage_status']['core'] = 'skipped';
			return true;
		}
		if ( ITSM_Options::get( 'scan_outdated' ) ) {
			wp_version_check();
			$upd = get_site_transient( 'update_core' );
			if ( $upd && ! empty( $upd->updates[0] ) && 'upgrade' === $upd->updates[0]->response && version_compare( ITSM_Updates::core_version(), $upd->updates[0]->version, '<' ) ) {
				self::issue( $s, 'wp_outdated', 'high', sprintf( /* translators: %1$s: out date text, %2$s: 1 s text */ __( 'WordPress is out of date (%1$s → %2$s)', 'itsmalicious' ), $wp_version, $upd->updates[0]->version ), __( 'Update WordPress from Dashboard › Updates.', 'itsmalicious' ), array( 'update' => 'core', 'version' => $wp_version, 'new_version' => $upd->updates[0]->version ), 'wpver' );
			}
		}
		if ( empty( $s['extra']['checksums'] ) ) {
			$locale = get_locale();
			$res    = wp_remote_get( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $wp_version ) . '&locale=' . rawurlencode( $locale ), array( 'timeout' => 20 ) );
			$json   = is_wp_error( $res ) ? null : json_decode( wp_remote_retrieve_body( $res ), true );
			if ( empty( $json['checksums'] ) && 'en_US' !== $locale ) {
				$res  = wp_remote_get( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $wp_version ) . '&locale=en_US', array( 'timeout' => 20 ) );
				$json = is_wp_error( $res ) ? null : json_decode( wp_remote_retrieve_body( $res ), true );
			}
			if ( empty( $json['checksums'] ) || ! is_array( $json['checksums'] ) ) {
				self::log( $s['scan_id'], 'warn', __( 'Could not fetch core checksums from wordpress.org; skipping core comparison.', 'itsmalicious' ) );
				return true;
			}
			set_transient( 'itsm_core_checksums', $json['checksums'], HOUR_IN_SECONDS );
			$s['extra']['checksums'] = 1;
		}
		$checksums = get_transient( 'itsm_core_checksums' );
		if ( ! is_array( $checksums ) ) {
			self::log( $s['scan_id'], 'warn', __( 'Core checksum cache expired; skipping core comparison.', 'itsmalicious' ) );
			return true;
		}
		$keys     = array_keys( $checksums );
		$n        = count( $keys );
		$verified = array();
		// Sanity check before judging single files: when most sampled core files differ from the official release,
		// the install is a trimmed or customised build (WordPress Playground and some hosts strip comments from
		// core), not an infection. One informational issue replaces hundreds of "modified" rows, and nothing
		// offers to "repair" the whole core, which could break such an environment.
		if ( empty( $s['extra']['core_precheck'] ) ) {
			$s['extra']['core_precheck'] = 1;
			$php = array();
			foreach ( $keys as $rel ) {
				if ( 0 !== strpos( $rel, 'wp-content/' ) && preg_match( '/\.php$/', $rel ) && file_exists( ITSM_Utils::root_dir() . $rel ) ) {
					$php[] = $rel;
				}
			}
			// 60 files spread evenly over the whole core tree (wp-admin, wp-includes and the root), not the first ones alphabetically.
			$sample = array();
			$step   = max( 1, (int) floor( count( $php ) / 60 ) );
			for ( $k = 0; $k < count( $php ) && count( $sample ) < 60; $k += $step ) {
				$sample[] = $php[ $k ];
			}
			$diff = array();
			foreach ( $sample as $rel ) {
				if ( md5_file( ITSM_Utils::root_dir() . $rel ) !== $checksums[ $rel ] ) {
					$diff[] = $rel;
				}
			}
			if ( count( $sample ) >= 10 && count( $diff ) / count( $sample ) >= 0.5 ) {
				$stripped = false;
				$orig     = ITSM_Reference::original_file( 'core', 'wordpress', $wp_version, $diff[0] );
				if ( is_string( $orig ) && '' !== $orig ) {
					$stripped = self::php_noise_free( $orig ) === self::php_noise_free( (string) file_get_contents( ITSM_Utils::root_dir() . $diff[0] ) );
				}
				self::log( $s['scan_id'], 'warn', sprintf( /* translators: 1: number of differing files, 2: number of sampled files, 3: WordPress version */ __( '%1$d of %2$d sampled core files differ from the official WordPress %3$s release: this looks like a trimmed or customised build, so single core files are not reported.', 'itsmalicious' ), count( $diff ), count( $sample ), $wp_version ) );
				self::feed( $s, 'wp-includes/', 'info', $stripped ? __( 'Core build without comments', 'itsmalicious' ) : __( 'Customised core build', 'itsmalicious' ) );
				self::issue( $s, 'core_build', $stripped ? 'low' : 'medium', sprintf( /* translators: %s: WordPress version */ __( 'WordPress core files differ from the official %s release', 'itsmalicious' ), $wp_version ), ( $stripped ? __( 'The files only differ in comments and whitespace: this WordPress was installed from a build that strips comments (WordPress Playground and some hosts do this). It is not an infection.', 'itsmalicious' ) : sprintf( /* translators: 1: number of differing files, 2: number of sampled files */ __( '%1$d of %2$d sampled core files do not match the WordPress.org checksums, which points to a customised or trimmed WordPress build rather than an infection (an infection changes a handful of files, not most of them).', 'itsmalicious' ), count( $diff ), count( $sample ) ) ) . ' ' . __( 'Individual core files are therefore not listed and no core reinstall is offered here; the malware signatures still scan every file. If you did not expect a modified core, reinstall WordPress from Dashboard › Updates.', 'itsmalicious' ), array( 'core_build' => $stripped ? 'stripped' : 'custom' ), 'corebuild' );
				$s['extra']['core_env'] = 1; // the loop below still finds missing files and unknown files in core folders
			}
		}
		while ( $s['cursor'] < $n && microtime( true ) < $end ) {
			$rel  = $keys[ $s['cursor'] ];
			$s['cursor']++;
			if ( 0 === strpos( $rel, 'wp-content/' ) ) {
				continue; // default themes/plugins handled elsewhere
			}
			$s['counts']['files']++;
			$path = ITSM_Utils::root_dir() . $rel;
			self::progress( $s, $s['cursor'], $n, sprintf( /* translators: %1$d: Comparing number, %2$d: org checksums number, %3$d: 2 d number */ __( 'Comparing %1$d core files against WordPress.org checksums (%2$d of %3$d)', 'itsmalicious' ), $n, $s['cursor'], $n ) );
			self::pace();
			if ( ! file_exists( $path ) ) {
				self::feed( $s, $rel, 'missing', __( 'Core file missing', 'itsmalicious' ) );
				if ( ! in_array( $rel, array( 'wp-config-sample.php', 'readme.html', 'license.txt', 'xmlrpc.php' ), true ) ) {
					self::issue( $s, 'core_missing', 'medium', sprintf( /* translators: %1$s: file missing text */ __( 'Core file missing: %s', 'itsmalicious' ), $rel ), __( 'A WordPress core file is missing. Reinstalling WordPress restores it.', 'itsmalicious' ), array( 'path' => $path, 'rel' => $rel, 'repairable' => true, 'source' => 'core' ), 'core:' . $rel );
				}
				continue;
			}
			$s['counts']['bytes'] += filesize( $path );
			if ( md5_file( $path ) !== $checksums[ $rel ] ) {
				$diff_hint = self::quick_scan_hint( $path );
				if ( ! empty( $s['extra']['core_env'] ) ) {
					// Trimmed/customised build (reported once above): files are not repaired or listed one by one, but a
					// file that carries a malware signature is still reported by the malware stage.
					self::feed( $s, $rel, $diff_hint ? 'issue' : 'info', $diff_hint ? __( 'Suspicious core file', 'itsmalicious' ) : __( 'Differs from release (trimmed build)', 'itsmalicious' ) );
					continue;
				}
				if ( self::auto_repair( $s, $path, (bool) $diff_hint ) ) {
					continue;
				}
				// Up to 25 originals are fetched to tell "only comments/whitespace differ" from a real change.
				$noise_only = false;
				if ( ! $diff_hint && preg_match( '/\.php$/', $rel ) && ( isset( $s['extra']['core_orig_fetches'] ) ? $s['extra']['core_orig_fetches'] : 0 ) < 25 ) {
					$s['extra']['core_orig_fetches'] = ( isset( $s['extra']['core_orig_fetches'] ) ? $s['extra']['core_orig_fetches'] : 0 ) + 1;
					$orig = ITSM_Reference::original_file( 'core', 'wordpress', $wp_version, $rel );
					if ( is_string( $orig ) && '' !== $orig ) {
						$noise_only = self::php_noise_free( $orig ) === self::php_noise_free( (string) file_get_contents( $path ) );
					}
				}
				if ( $noise_only ) {
					self::feed( $s, $rel, 'info', __( 'Comments/whitespace differ only', 'itsmalicious' ) );
					self::issue( $s, 'core_modified', 'low', sprintf( /* translators: %1$s: file modified text */ __( 'Core file differs in comments or whitespace only: %s', 'itsmalicious' ), $rel ), __( 'The PHP code is identical to the official file; only comments or whitespace were removed (builds that strip comments do this). Reinstalling WordPress restores the official file if you prefer.', 'itsmalicious' ), array( 'path' => $path, 'rel' => $rel, 'repairable' => true, 'source' => 'core' ), 'coremod:' . $rel );
					continue;
				}
				self::feed( $s, $rel, 'issue', __( 'Modified core file', 'itsmalicious' ) );
				self::issue( $s, 'core_modified', $diff_hint ? 'critical' : 'high', sprintf( /* translators: %1$s: file modified text */ __( 'Core file modified: %s', 'itsmalicious' ), $rel ), ( $diff_hint ? __( 'The file also contains suspicious code: ', 'itsmalicious' ) . $diff_hint : __( 'This WordPress core file differs from the original. Unless you changed it on purpose, reinstall WordPress to restore it.', 'itsmalicious' ) ), array( 'path' => $path, 'rel' => $rel, 'repairable' => true, 'source' => 'core' ), 'core:' . $rel );
			} else {
				self::feed( $s, $rel, 'clean' );
				$verified[] = md5( wp_normalize_path( $path ) ); // the malware stage skips files that match WordPress.org
			}
		}
		if ( $verified ) {
			self::add_verified( $verified );
		}
		if ( $s['cursor'] < $n ) {
			return false;
		}
		// Unknown files in core dirs.
		$known = array_flip( $keys );
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( ITSM_Utils::root_dir() . $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $it as $f ) {
				$rel = ITSM_Utils::rel( $f->getPathname() );
				if ( ! isset( $known[ $rel ] ) && ! preg_match( '/\.(mo|po|json|txt|md)$/', $rel ) && ! preg_match( '#^wp-includes/(languages|ID3/.*\.php)|wp-admin/(includes/|css/colors/)#', $rel ) ) {
					if ( preg_match( '/(^|\/)(error_log|php_errorlog|debug\.log|.*\.log)$/i', $rel ) ) {
						self::issue( $s, 'core_unknown', 'low', sprintf( /* translators: %1$s: WordPress directory text */ __( 'Server log file inside a WordPress directory: %s', 'itsmalicious' ), $rel ), __( 'PHP writes error logs next to the script that failed. The file is harmless but can leak paths if it is web-readable; it is safe to delete.', 'itsmalicious' ), array( 'path' => $f->getPathname(), 'rel' => $rel, 'deletable' => true ), 'coreunk:' . $rel );
						continue;
					}
					$hint = preg_match( '/\.(php|phtml|php\d|phar)$/i', $rel ) ? self::quick_scan_hint( $f->getPathname() ) : '';
					$sev  = $hint ? 'critical' : ( preg_match( '/\.(php|phtml|php\d|phar|js)$/i', $rel ) ? 'high' : 'medium' );
					self::issue( $s, 'core_unknown', $sev, sprintf( /* translators: %1$s: core directory text */ __( 'Unknown file in WordPress core directory: %s', 'itsmalicious' ), $rel ), ( $hint ? __( 'The file contains suspicious code: ', 'itsmalicious' ) . $hint : __( 'This file is not part of the WordPress distribution. Nothing in WordPress needs it, so it can be removed; a copy is kept in Quarantine.', 'itsmalicious' ) ), array( 'path' => $f->getPathname(), 'rel' => $rel, 'deletable' => true, 'cleanable_file' => (bool) $hint ), 'coreunk:' . $rel );
				}
			}
		}
		// Root files.
		$root_allowed = array_merge( array_filter( $keys, function ( $k ) { return false === strpos( $k, '/' ); } ), array( 'wp-config.php', '.htaccess', '.user.ini', 'php.ini', 'robots.txt', 'favicon.ico', 'sitemap.xml', 'ads.txt', 'app-ads.txt', 'humans.txt', 'browserconfig.xml', 'site.webmanifest', 'manifest.json', 'BingSiteAuth.xml', '.well-known', 'cgi-bin', 'wp-content', 'error_log', '.htpasswd', 'web.config', 'wp-cli.yml', 'composer.json', 'composer.lock', 'package.json', '.env' ) );
		foreach ( scandir( ITSM_Utils::root_dir() ) as $f ) {
			if ( '.' === $f || '..' === $f || is_dir( ITSM_Utils::root_dir() . $f ) ) {
				continue;
			}
			if ( ! in_array( $f, $root_allowed, true ) && ! preg_match( '/^google[0-9a-f]+\.html$|^yandex_[0-9a-f]+\.html$|^pinterest-[0-9a-f]+\.html$|^BingSiteAuth\.xml$|^wp-config\.php\.|^\.(user\.ini|htaccess|htpasswd)/', $f ) ) {
				$sev = preg_match( '/\.(php|phtml|php\d|phar|cgi|pl|sh)$/i', $f ) ? 'critical' : 'low';
				self::issue( $s, 'root_unknown', $sev, sprintf( /* translators: %1$s: site root text */ __( 'Unknown file in site root: %s', 'itsmalicious' ), $f ), __( 'This file is not part of WordPress. Review it; if you did not put it there, delete it.', 'itsmalicious' ), array( 'path' => ITSM_Utils::root_dir() . $f, 'rel' => $f, 'deletable' => true ), 'rootunk:' . $f );
			}
		}
		return true; // core checksums stay cached for the theme stage; removed when the scan finishes
	}

	private static function stage_plugins( array &$s, $end ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = get_plugins();
		if ( empty( $s['extra']['list'] ) ) {
			wp_update_plugins();
			$s['extra']['list']    = array_keys( $plugins );
			$s['extra']['updates'] = get_site_transient( 'update_plugins' );
			$s['extra']['plugin_updates_pending'] = array();
		}
		$list     = $s['extra']['list'];
		$updates  = $s['extra']['updates'];
		$verified = array();
		while ( $s['cursor'] < count( $list ) && microtime( true ) < $end ) {
			$file = $list[ $s['cursor'] ];
			$s['cursor']++;
			$s['counts']['plugins']++;
			$data = $plugins[ $file ];
			self::progress( $s, $s['cursor'], count( $list ), sprintf( /* translators: %1$s: Checking plugin text, %2$d: 1 s number, %3$d: 2 d number */ __( 'Checking plugin "%1$s" (%2$d of %3$d)', 'itsmalicious' ), $data['Name'], $s['cursor'], count( $list ) ) );
			self::feed( $s, sprintf( /* translators: %1$s: Plugin text, %2$s: 1 s text */ __( 'Plugin: %1$s %2$s', 'itsmalicious' ), $data['Name'], $data['Version'] ), 'info' );
			self::pace();
			$slug = dirname( $file );
			if ( '.' === $slug ) {
				$slug = basename( $file, '.php' );
			}
			// Outdated.
			// (An offer for a version that is already installed is a leftover of an update made outside WordPress.)
			if ( ITSM_Options::get( 'scan_outdated' ) && isset( $updates->response[ $file ] ) && version_compare( $data['Version'], $updates->response[ $file ]->new_version, '<' ) ) {
				$new = $updates->response[ $file ]->new_version;
				self::issue( $s, 'plugin_outdated', 'medium', sprintf( /* translators: %1$s: plugin text, %2$s: needs upgrade text, %3$s: 2 s text */ __( 'The plugin "%1$s" needs an upgrade (%2$s → %3$s)', 'itsmalicious' ), $data['Name'], $data['Version'], $new ), __( 'Outdated plugins are the most common way WordPress sites get hacked. Update it with the button on the right, or from Plugins.', 'itsmalicious' ), array( 'plugin' => $file, 'update' => 'plugin', 'version' => $data['Version'], 'new_version' => $new ), 'plugupd:' . $file );
				$s['extra']['plugin_updates_pending'][] = $data['Name'] . ' ' . $data['Version'] . ' → ' . $new;
			}
			// Abandoned / removed from repository.
			// Single-file plugins (hello.php) have no reliable directory slug, so the repository lookup is skipped for them.
			if ( ITSM_Options::get( 'scan_abandoned_plugins' ) && '.' !== dirname( $file ) && ( isset( $updates->no_update[ $file ] ) || isset( $updates->response[ $file ] ) ) ) {
				$info = self::plugin_info( $slug );
				if ( $info && ! empty( $info['last_updated'] ) ) {
					$age = time() - strtotime( $info['last_updated'] );
					if ( $age > 2 * YEAR_IN_SECONDS ) {
						self::issue( $s, 'plugin_abandoned', 'medium', sprintf( /* translators: %1$s: plugin text, %2$s: last updated text */ __( 'The plugin "%1$s" appears to be abandoned (last updated %2$s)', 'itsmalicious' ), $data['Name'], gmdate( 'Y-m-d', strtotime( $info['last_updated'] ) ) ), __( 'Plugins that have not been updated in over two years may contain unfixed vulnerabilities. Consider replacing it.', 'itsmalicious' ), array( 'plugin' => $file ), 'plugaband:' . $file );
					}
				} elseif ( null === $info && ITSM_Options::get( 'scan_abandoned_plugins' ) && isset( $updates->no_update[ $file ] ) ) {
					self::issue( $s, 'plugin_removed', 'medium', sprintf( /* translators: %1$s: plugin text */ __( 'The plugin "%s" is no longer available in the WordPress.org repository', 'itsmalicious' ), $data['Name'] ), __( 'Plugins are usually removed from the directory because of security problems or guideline violations. Find out why before continuing to use it.', 'itsmalicious' ), array( 'plugin' => $file ), 'plugrem:' . $file );
				}
			}
			// Verify files against a pristine reference (checksum API, vendor upload or package zip).
			if ( ITSM_Options::get( 'scan_plugins' ) && '.' !== dirname( $file ) ) {
				$base = ITSM_Utils::plugins_dir() . '/' . $slug;
				$v    = ITSM_Reference::verify( 'plugin', $slug, $data['Version'], $base );
				if ( $v ) {
					// Only files whose checksum actually matched the reference skip the malware stage.
					foreach ( isset( $v['matched'] ) ? $v['matched'] : array() as $rel ) {
						$verified[] = md5( wp_normalize_path( $base . '/' . $rel ) );
						$s['counts']['files']++;
					}
					$owner = array( 'owner' => $data['Name'], 'owner_slug' => $slug, 'owner_type' => 'plugin', 'reinstall' => true, 'fixable' => true );
					foreach ( $v['modified'] as $rel ) {
						$p    = $base . '/' . $rel;
						$s['counts']['files']++;
						$hint = self::quick_scan_hint( $p );
						if ( self::auto_repair( $s, $p, (bool) $hint ) ) {
							continue;
						}
						$is_code = (bool) preg_match( '/\.(php|phtml|php\d|phar|js|htaccess|html?)$/i', $rel );
						self::feed( $s, $slug . '/' . $rel, 'issue', __( 'Modified plugin file', 'itsmalicious' ) );
						self::issue( $s, 'plugin_modified', $hint ? 'critical' : ( $is_code ? 'high' : 'low' ), sprintf( /* translators: %1$s: plugin file text, %2$s: 1 s text */ __( 'Modified plugin file: %1$s/%2$s', 'itsmalicious' ), $slug, $rel ), $hint ? __( 'The file also contains suspicious code: ', 'itsmalicious' ) . $hint : sprintf( /* translators: %1$s: original text */ __( 'This file differs from the original (%s). WordPress can reinstall the plugin to restore it; your settings stay.', 'itsmalicious' ), $v['source'] ), array_merge( array( 'path' => $p, 'rel' => $rel, 'slug' => $slug, 'version' => $data['Version'], 'repairable' => true, 'source' => 'plugin' ), $owner ), 'plugmod:' . $slug . '/' . $rel );
					}
					foreach ( $v['missing'] as $rel ) {
						if ( preg_match( '/\.(php|js|css)$/i', $rel ) ) {
							self::issue( $s, 'plugin_missing', 'medium', sprintf( /* translators: %1$s: plugin file text, %2$s: 1 s text */ __( 'Missing plugin file: %1$s/%2$s', 'itsmalicious' ), $slug, $rel ), __( 'A file that ships with this plugin is missing. Reinstalling the plugin restores it.', 'itsmalicious' ), array_merge( array( 'path' => $base . '/' . $rel, 'rel' => $rel, 'slug' => $slug, 'version' => $data['Version'], 'repairable' => true, 'source' => 'plugin' ), $owner ), 'plugmiss:' . $slug . '/' . $rel );
						}
					}
					foreach ( $v['unknown'] as $rel ) {
						if ( preg_match( '/\.(php|phtml|php\d|phar|js|htaccess)$/i', $rel ) ) {
							$p = $base . '/' . $rel;
							if ( self::is_harmless_extra( $p, $rel ) ) {
								continue; // placeholder index.php / deny-only .htaccess created at runtime (storage, cache, log folders)
							}
							$hint = preg_match( '/\.php$/i', $rel ) ? self::quick_scan_hint( $p ) : '';
							self::issue( $s, 'plugin_unknown', $hint ? 'critical' : 'medium', sprintf( /* translators: %1$s: file plugin text, %2$s: 1 s text */ __( 'Unknown file in plugin "%1$s": %2$s', 'itsmalicious' ), $data['Name'], $rel ), ( $hint ? __( 'The file contains suspicious code: ', 'itsmalicious' ) . $hint : sprintf( /* translators: %1$s: plugin distributed text */ __( 'This file is not part of the plugin as distributed (%s). It may be a leftover or an injected file. "Reinstall plugin" lets WordPress replace the package, which also drops files that do not belong to it; settings are untouched.', 'itsmalicious' ), $v['source'] ) ), array_merge( array( 'path' => $p, 'rel' => $rel, 'deletable' => true ), $owner ), 'plugunk:' . $slug . '/' . $rel );
						}
					}
				}
			}
		}
		if ( $verified ) {
			self::add_verified( $verified );
		}
		if ( $s['cursor'] < count( $list ) ) {
			return false;
		}
		if ( ! empty( $s['extra']['plugin_updates_pending'] ) ) {
			ITSM_Notify::update_available( $s['extra']['plugin_updates_pending'] );
		}
		return true;
	}

	private static function stage_themes( array &$s, $end ) {
		if ( ! ITSM_Options::get( 'scan_themes' ) && ! ITSM_Options::get( 'scan_outdated' ) ) {
			$s['stage_status']['themes'] = 'skipped';
			return true;
		}
		if ( empty( $s['extra']['themes'] ) ) {
			wp_update_themes();
			$s['extra']['themes'] = array_keys( wp_get_themes() );
		}
		$updates = get_site_transient( 'update_themes' );
		$list    = $s['extra']['themes'];
		$verified = array();
		while ( $s['cursor'] < count( $list ) && microtime( true ) < $end ) {
			$slug  = $list[ $s['cursor'] ];
			$s['cursor']++;
			$theme = wp_get_theme( $slug );
			if ( ! $theme->exists() ) {
				continue;
			}
			$s['counts']['plugins']++;
			self::progress( $s, $s['cursor'], count( $list ), sprintf( /* translators: %1$s: Checking theme text, %2$d: 1 s number, %3$d: 2 d number */ __( 'Checking theme "%1$s" (%2$d of %3$d)', 'itsmalicious' ), $theme->get( 'Name' ), $s['cursor'], count( $list ) ) );
			self::feed( $s, sprintf( /* translators: %1$s: Theme text, %2$s: 1 s text */ __( 'Theme: %1$s %2$s', 'itsmalicious' ), $theme->get( 'Name' ), $theme->get( 'Version' ) ), 'info' );
			self::pace();
			if ( ITSM_Options::get( 'scan_outdated' ) && isset( $updates->response[ $slug ] ) && version_compare( (string) $theme->get( 'Version' ), $updates->response[ $slug ]['new_version'], '<' ) ) {
				self::issue( $s, 'theme_outdated', 'medium', sprintf( /* translators: %1$s: theme text, %2$s: needs upgrade text, %3$s: 2 s text */ __( 'The theme "%1$s" needs an upgrade (%2$s → %3$s)', 'itsmalicious' ), $theme->get( 'Name' ), $theme->get( 'Version' ), $updates->response[ $slug ]['new_version'] ), __( 'Update it with the button on the right, or from Appearance › Themes.', 'itsmalicious' ), array( 'theme' => $slug, 'update' => 'theme', 'version' => (string) $theme->get( 'Version' ), 'new_version' => $updates->response[ $slug ]['new_version'] ), 'themeupd:' . $slug );
			}
			if ( ! ITSM_Options::get( 'scan_themes' ) ) {
				continue;
			}
			$base  = $theme->get_stylesheet_directory();
			$owner = array( 'owner' => $theme->get( 'Name' ), 'owner_slug' => $slug, 'owner_type' => 'theme', 'fixable' => true );
			$v     = $theme->get( 'Version' ) ? ITSM_Reference::verify( 'theme', $slug, $theme->get( 'Version' ), $base ) : null;
			if ( ! $v && $theme->get( 'Version' ) ) {
				self::log( $s['scan_id'], 'info', sprintf( /* translators: %1$s: copy theme text */ __( 'No reference checksums for theme "%s" (custom, child or commercial theme); heuristics only.', 'itsmalicious' ), $theme->get( 'Name' ) ) );
			}
			if ( $v ) {
				// Only files whose checksum actually matched the reference skip the malware stage.
				foreach ( isset( $v['matched'] ) ? $v['matched'] : array() as $rel ) {
					$verified[] = md5( wp_normalize_path( $base . '/' . $rel ) );
				}
				foreach ( $v['modified'] as $rel ) {
					$p    = $base . '/' . $rel;
					$hint = self::quick_scan_hint( $p );
					if ( self::auto_repair( $s, $p, (bool) $hint ) ) {
						continue;
					}
					$is_code = (bool) preg_match( '/\.(php|phtml|php\d|phar|js|htaccess|html?)$/i', $rel );
					self::feed( $s, $slug . '/' . $rel, 'issue', __( 'Modified theme file', 'itsmalicious' ) );
					self::issue( $s, 'theme_modified', $hint ? 'critical' : ( $is_code ? 'high' : 'low' ), sprintf( /* translators: %1$s: theme file text, %2$s: 1 s text */ __( 'Modified theme file: %1$s/%2$s', 'itsmalicious' ), $slug, $rel ), $hint ? __( 'The file also contains suspicious code: ', 'itsmalicious' ) . $hint : sprintf( /* translators: %1$s: original text */ __( 'This file differs from the original (%s). If you customised the theme on purpose, use a child theme and ignore this; otherwise reinstall the theme.', 'itsmalicious' ), $v['source'] ), array_merge( array( 'path' => $p, 'rel' => $rel, 'slug' => $slug, 'version' => $theme->get( 'Version' ), 'repairable' => true, 'source' => 'theme' ), $owner ), 'thememod:' . $slug . '/' . $rel );
				}
				foreach ( $v['unknown'] as $rel ) {
					if ( preg_match( '/\.(php|phtml|php\d|phar|htaccess)$/i', $rel ) ) {
						$p = $base . '/' . $rel;
						if ( self::is_harmless_extra( $p, $rel ) ) {
							continue;
						}
						$hint = self::quick_scan_hint( $p );
						self::issue( $s, 'theme_unknown', $hint ? 'critical' : 'medium', sprintf( /* translators: %1$s: file theme text, %2$s: 1 s text */ __( 'Unknown file in theme "%1$s": %2$s', 'itsmalicious' ), $theme->get( 'Name' ), $rel ), ( $hint ? __( 'The file contains suspicious code: ', 'itsmalicious' ) . $hint : __( 'This file is not part of the theme as distributed. "Reinstall theme" lets WordPress replace the package, which also drops files that do not belong to it.', 'itsmalicious' ) ), array_merge( array( 'path' => $p, 'rel' => $rel, 'deletable' => true ), $owner ), 'themeunk:' . $slug . '/' . $rel );
					}
				}
			} else {
				// Custom / child / commercial theme: look for the hooks malware adds to functions.php.
				$fn = $base . '/functions.php';
				if ( file_exists( $fn ) && filesize( $fn ) > 0 ) {
					$c = file_get_contents( $fn );
					if ( preg_match( '/add_action\s*\(\s*["\'](?:init|wp_head|wp_loaded)["\']\s*,\s*["\']?[a-z_0-9]*(?:add_user|create_admin|install|wp_vcd|_check_)/i', $c ) ) {
						self::issue( $s, 'theme_suspicious', 'high', sprintf( /* translators: %1$s: hook theme text */ __( 'Suspicious hook in theme "%s" functions.php', 'itsmalicious' ), $theme->get( 'Name' ) ), __( 'The theme registers a hook commonly used by malware to create admin users or load remote code. "Clean file" removes only the injected code.', 'itsmalicious' ), array( 'path' => $fn, 'cleanable_file' => true ), 'themefn:' . $slug );
					}
				}
			}
		}
		if ( $verified ) {
			self::add_verified( $verified );
		}
		return $s['cursor'] >= count( $list );
	}

	/** Files of other security plugins carry malware signatures and firewall rules of their own; never match ours against them. */
	public static function is_security_plugin_file( $path ) {
		static $dirs = null;
		if ( null === $dirs ) {
			$dirs = array();
			foreach ( array( 'wordfence', 'sucuri-scanner', 'better-wp-security', 'ithemes-security-pro', 'all-in-one-wp-security-and-firewall', 'wp-cerber', 'malcare-security', 'ninjafirewall', 'wp-security-audit-log', 'patchstack', 'anti-malware-security-and-brute-force-firewall', 'security-malware-firewall', 'wp-simple-firewall', 'defender-security', 'shield-security', 'wp-hide-security-enhancer', 'bulletproof-security', 'jetpack-protect', 'solid-security' ) as $slug ) {
				$dirs[] = ITSM_Utils::plugins_dir() . '/' . $slug . '/';
			}
		}
		$p = wp_normalize_path( $path );
		foreach ( $dirs as $d ) {
			if ( 0 === strpos( $p, $d ) ) {
				return true;
			}
		}
		return false;
	}

	private static function stage_enumerate( array &$s, $end ) {
		$list = self::list_file();
		if ( 0 === $s['cursor'] ) {
			if ( file_exists( $list ) ) {
				wp_delete_file( $list );
			}
			$roots = array( ITSM_Utils::content_dir() );
			if ( ITSM_Options::get( 'scan_outside_wp' ) ) {
				// "Outside WordPress" means the rest of this site's document root (loose files next to the install),
				// never the account's home directory: sibling sites, backups and old plugin copies are not this site.
				$roots  = array( ITSM_Utils::root_dir() );
				$abs    = untrailingslashit( ITSM_Utils::root_dir() );
				$docroot = '';
				if ( isset( $_SERVER['DOCUMENT_ROOT'] ) ) {
					$real    = realpath( sanitize_text_field( wp_unslash( $_SERVER['DOCUMENT_ROOT'] ) ) );
					$docroot = $real ? rtrim( wp_normalize_path( $real ), '/' ) : '';
				}
				if ( '' !== $docroot && $docroot !== $abs && 0 === strpos( $abs . '/', $docroot . '/' ) && is_readable( $docroot ) ) {
					$roots[] = $docroot; // the install lives in a sub-folder of the web root
				}
			}
			$s['extra']['roots'] = array_values( array_unique( $roots ) );
			$s['extra']['count'] = 0;
		}
		$roots = $s['extra']['roots'];
		if ( $s['cursor'] >= count( $roots ) ) {
			return true;
		}
		$root  = $roots[ $s['cursor'] ];
		$buf   = '';
		$excl  = ITSM_Options::lines( 'scan_exclude_patterns' );
		$maxsz = (int) ITSM_Options::get( 'scan_max_file_size', 10 ) * 1024 * 1024;
		$skipd = array( wp_normalize_path( ITSM_DATA_DIR ), wp_normalize_path( ITSM_Installer::legacy_data_dir() ), ITSM_Utils::content_dir() . '/cache', ITSM_Utils::content_dir() . '/upgrade', ITSM_Utils::content_dir() . '/backups', ITSM_Utils::content_dir() . '/ai1wm-backups', ITSM_Utils::content_dir() . '/updraft', ITSM_Utils::content_dir() . '/wflogs' );
		$it = new RecursiveIteratorIterator(
			new RecursiveCallbackFilterIterator(
				new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS | FilesystemIterator::FOLLOW_SYMLINKS ),
				function ( $cur ) use ( $skipd, $excl, $root ) {
					$p = wp_normalize_path( $cur->getPathname() );
					if ( $cur->isDir() ) {
						if ( preg_match( '#/uploads(?:/sites/\d+)?/itsmalicious$#', $p ) ) {
							return false; // this plugin's data directory on any site of the network
						}
						foreach ( $skipd as $sd ) {
							if ( 0 === strpos( $p . '/', $sd . '/' ) ) {
								return false;
							}
						}
						// Another WordPress install (staging copy, add-on domain) or a copy of this plugin: scan those from their own site.
						if ( $p . '/' !== ITSM_Utils::root_dir() && ( file_exists( $p . '/wp-settings.php' ) || file_exists( $p . '/wp-config.php' ) && file_exists( $p . '/wp-includes' ) ) ) {
							return false;
						}
						if ( file_exists( $p . '/itsmalicious.php' ) && file_exists( $p . '/includes/class-itsm-signatures.php' ) && 0 !== strpos( wp_normalize_path( ITSM_DIR ), $p . '/' ) ) {
							return false;
						}
						// The itsmalicious.com website scanner (remote scanner + Central app) hosted in this account: its
						// signature lists and spam vocabularies would match themselves. It is our own product, not malware.
						if ( file_exists( $p . '/api/lib/Signatures.php' ) && file_exists( $p . '/api/lib/Analyzer.php' ) && file_exists( $p . '/api/scan.php' ) ) {
							return false;
						}
						// When scanning the parent directory don't descend into other WP installs' huge dirs more than once.
						if ( '.git' === $cur->getFilename() || 'node_modules' === $cur->getFilename() ) {
							return false;
						}
					}
					foreach ( $excl as $e ) {
						if ( ITSM_Blocking::wild( $e, $p ) || ITSM_Blocking::wild( $e, ITSM_Utils::rel( $p ) ) || ITSM_Blocking::wild( $e, $cur->getFilename() ) ) {
							return false;
						}
					}
					return true;
				}
			),
			RecursiveIteratorIterator::LEAVES_ONLY,
			RecursiveIteratorIterator::CATCH_GET_CHILD
		);
		$n   = 0;
		$big = 0;
		foreach ( $it as $f ) {
			if ( ! $f->isFile() ) {
				continue;
			}
			$size = $f->getSize();
			if ( $size > $maxsz ) {
				$big++; // over the size limit: not scanned, and said so in the log below
				continue;
			}
			$buf .= wp_normalize_path( $f->getPathname() ) . "\n";
			$n++;
			if ( 0 === $n % 500 ) {
				ITSM_Utils::write_private( $list, $buf, true );
				$buf = '';
			}
			if ( 0 === $n % 2000 && microtime( true ) > $end + 10 ) {
				break; // allow some overrun; directory iteration cannot resume mid-way, so keep going generously
			}
		}
		if ( '' !== $buf ) {
			ITSM_Utils::write_private( $list, $buf, true );
		}
		$s['extra']['count'] += $n;
		$s['cursor']++;
		if ( $big ) {
			$s['counts']['oversize'] = ( isset( $s['counts']['oversize'] ) ? (int) $s['counts']['oversize'] : 0 ) + $big;
			/* translators: 1: number of files, 2: folder, 3: size limit such as "10 MB" */
			self::log( $s['scan_id'], 'warn', sprintf( __( '%1$d files under %2$s are larger than the scan size limit (%3$s) and were not scanned.', 'itsmalicious' ), $big, $root, size_format( $maxsz ) ) );
		}
		self::log( $s['scan_id'], 'info', sprintf( /* translators: %1$d: Indexed number, %2$s: files under text */ __( 'Indexed %1$d files under %2$s', 'itsmalicious' ), $n, $root ) );
		self::progress( $s, $s['cursor'] + 1, count( $roots ), sprintf( /* translators: %1$d: Indexed number */ __( 'Indexed %d files to scan', 'itsmalicious' ), $s['extra']['count'] ) );
		return $s['cursor'] >= count( $roots );
	}

	private static function stage_malware( array &$s, $end ) {
		global $wpdb;
		if ( ! ITSM_Options::get( 'scan_malware_signatures' ) && ! ITSM_Options::get( 'scan_backdoors' ) && ! ITSM_Options::get( 'scan_file_changes' ) ) {
			$s['stage_status']['malware'] = 'skipped';
			return true;
		}
		$list = self::list_file();
		if ( ! file_exists( $list ) ) {
			return true;
		}
		$fh        = new SplFileObject( $list, 'r' );
		$list_size = filesize( $list );
		if ( $s['cursor'] > 0 ) {
			$fh->fseek( $s['cursor'] );
		}
		if ( empty( $s['extra']['mw_files'] ) ) {
			$s['extra']['mw_files'] = 0;
		}
		$sigs     = ITSM_Signatures::file_signatures();
		$high     = ITSM_Options::get( 'scan_high_sensitivity' );
		$img_code = ITSM_Options::get( 'scan_images_as_code' );
		$uploads  = wp_normalize_path( wp_upload_dir()['basedir'] );
		$track    = ITSM_Options::get( 'scan_file_changes' );
		$hash_tbl = $wpdb->prefix . 'itsm_file_hashes';
		$batch_hashes = array();
		$code_ext = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'inc', 'js', 'html', 'htm', 'htaccess', 'ini', 'txt', 'svg', 'xml', 'json', 'css', 'suspected', 'cgi', 'pl', 'py', 'sh' );
		$img_ext  = array( 'jpg', 'jpeg', 'png', 'gif', 'ico', 'webp', 'bmp', 'tif', 'tiff', 'pdf', 'zip', 'gz', 'mp3', 'mp4', 'woff', 'woff2', 'ttf', 'eot' );
		$self_dir = wp_normalize_path( ITSM_DIR );
		$verified = self::load_verified();

		while ( ! $fh->eof() ) {
			$line = $fh->fgets();
			if ( false === $line || '' === $line ) {
				$s['cursor'] = $fh->ftell();
				continue;
			}
			$path = rtrim( $line, "\r\n" );
			$s['cursor'] = $fh->ftell();
			if ( '' === $path || ! file_exists( $path ) ) {
				continue; // removed since the file list was built
			}
			if ( ! is_readable( $path ) ) {
				self::unreadable( $s, $path );
				continue;
			}
			$s['counts']['files']++;
			$s['extra']['mw_files']++;
			$fsize = filesize( $path );
			$s['counts']['bytes'] += $fsize;
			$relp  = ITSM_Utils::rel( $path );
			self::progress( $s, $s['cursor'], $list_size, sprintf( /* translators: %1$s: Analyzed text, %2$s: files containing text */ __( 'Analyzed %1$s files containing %2$s of data so far', 'itsmalicious' ), number_format_i18n( $s['extra']['mw_files'] ), size_format( $s['counts']['bytes'], 2 ) ) );
			if ( 0 === $s['extra']['mw_files'] % 250 ) {
				self::log( $s['scan_id'], 'info', $s['message'] );
			}
			self::pace();
			$ext   = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
			$name  = basename( $path );
			$in_up = 0 === strpos( $path, $uploads );
			$is_code = in_array( $ext, $code_ext, true ) || '' === $ext || '.htaccess' === $name;
			$is_img  = in_array( $ext, $img_ext, true );
			$own     = 0 === strpos( $path, $self_dir ) || self::is_security_plugin_file( $path );

			// File change tracking.
			if ( $track ) {
				$md5   = md5_file( $path );
				$mtime = filemtime( $path );
				$batch_hashes[] = array( substr( $path, 0, 500 ), md5( $path ), $md5, (int) filesize( $path ), (int) $mtime, ITSM_Utils::now() );
				if ( count( $batch_hashes ) >= 200 ) {
					self::flush_hashes( $batch_hashes );
				}
			}

			// Executable files in uploads: placeholders and plugin-managed folders are scanned like normal code;
			// anything else is reported, and treated as critical when a signature also matches.
			if ( $in_up && preg_match( '/\.(php|phtml|php\d|phar|pht|shtml|cgi|pl|py|sh|suspected)$/i', $name ) ) {
				$up_rel  = ltrim( substr( $path, strlen( $uploads ) ), '/' );
				$content = file_get_contents( $path );
				$sig_hit = self::first_signature( $content, $name );
				if ( ! $sig_hit && self::is_placeholder_php( $content ) ) {
					self::feed( $s, $relp, 'skip', __( 'Placeholder file', 'itsmalicious' ) );
					continue;
				}
				// What does the file do? A PHP file that only declares classes, functions or data cannot do anything
				// when it is requested (Redux, page builders and caches keep such helper files here); a file that
				// runs request input, hides its code or accepts uploads is what a backdoor looks like.
				$is_php_file = (bool) preg_match( '/\.(php|phtml|php\d|phar|pht|suspected)$/i', $name );
				$verdict     = $is_php_file ? ITSM_Code_Risk::verdict_for_uploads( (string) $content ) : array( 'high', array( __( 'a script file (not PHP) in the uploads folder', 'itsmalicious' ) ) );
				if ( ! $sig_hit && 'none' === $verdict[0] ) {
					self::feed( $s, $relp, 'clean', __( 'Only declares classes, functions or data; nothing runs when it is requested', 'itsmalicious' ) );
					continue;
				}
				if ( ! $sig_hit && 'critical' !== $verdict[0] && self::uploads_dir_is_plugin_managed( $up_rel ) ) {
					self::feed( $s, $relp, 'clean', __( 'Plugin-managed uploads folder', 'itsmalicious' ) );
					continue;
				}
				$sev    = $sig_hit ? 'critical' : $verdict[0];
				$why    = implode( '; ', $verdict[1] );
				$titles = array(
					/* translators: %s: file path */
					'critical' => __( 'Backdoor behaviour in a PHP file in the uploads directory: %s', 'itsmalicious' ),
					/* translators: %s: file path */
					'high'     => __( 'Suspicious executable file in uploads directory: %s', 'itsmalicious' ),
					/* translators: %s: file path */
					'medium'   => __( 'PHP file in uploads directory runs code when requested: %s', 'itsmalicious' ),
					/* translators: %s: file path */
					'low'      => __( 'PHP helper file in uploads directory: %s', 'itsmalicious' ),
				);
				$notes  = array(
					'critical' => __( 'This is what a backdoor does, and PHP has no reason to be in wp-content/uploads. Delete the file (a copy is kept in Quarantine) and run a new scan.', 'itsmalicious' ),
					'high'     => __( 'No known malware signature matched, but the code can do what a backdoor needs. Review it; delete it if you do not recognise it (a copy is kept in Quarantine).', 'itsmalicious' ),
					'medium'   => __( 'No malware signature matched and nothing dangerous was found in the code. Some plugins and themes keep generated files here; if you do not recognise it, review it.', 'itsmalicious' ),
					'low'      => __( 'Nothing runs when this file is requested. It is listed only because code in the uploads folder is unusual; ignore it if a plugin or theme of yours created it.', 'itsmalicious' ),
				);
				self::feed( $s, $relp, 'issue', $sig_hit ? $sig_hit['desc'] : $why );
				$id = self::issue(
					$s,
					'malware',
					$sev,
					sprintf( $titles[ $sev ], ITSM_Utils::rel( $path ) ),
					$sig_hit
						/* translators: 1: signature id, 2: signature description */
						? sprintf( __( 'Matches signature %1$s (%2$s). PHP in wp-content/uploads is almost always a backdoor.', 'itsmalicious' ), $sig_hit['id'], $sig_hit['desc'] ) . ( $why ? "\n" . $why : '' )
						/* translators: %s: what the code analysis found */
						: sprintf( __( 'What the code does: %s.', 'itsmalicious' ), $why ) . "\n" . $notes[ $sev ],
					array( 'path' => $path, 'deletable' => true, 'quarantine' => true, 'cleanable_file' => (bool) $sig_hit, 'sig' => $sig_hit ? $sig_hit['id'] : 'behaviour.uploads_' . $sev ),
					'mw:' . $path
				);
				continue;
			}
			if ( $own ) {
				self::feed( $s, $relp, 'skip', __( 'itsMalicious file', 'itsmalicious' ) );
				continue; // never flag our own signature definitions
			}
			if ( isset( $verified[ md5( $path ) ] ) ) {
				self::feed( $s, $relp, 'clean', __( 'Verified against WordPress.org', 'itsmalicious' ) );
				continue;
			}
			if ( ! $is_code && ! ( $img_code && $is_img ) ) {
				self::feed( $s, $relp, 'skip', __( 'Not executable', 'itsmalicious' ) );
				continue;
			}
			$content = file_get_contents( $path );
			if ( false === $content ) {
				self::unreadable( $s, $path );
				continue;
			}
			if ( '' === $content ) {
				self::feed( $s, $relp, 'clean' );
				continue;
			}
			// Binary files: only a real PHP opening tag followed by code counts; random bytes in fonts, images and
			// archives regularly contain "<?" or "eval(" and must not be reported.
			if ( $is_img ) {
				if ( preg_match( '/<\?php\s+(?:eval|system|exec|passthru|shell_exec|base64_decode|assert|include|require|file_put_contents|move_uploaded_file|\$[a-z_]\w*\s*(?:=|\())/i', $content ) || preg_match( '/<\?=\s*(?:eval|base64_decode|\$_(?:GET|POST|REQUEST|COOKIE))/i', $content ) ) {
					self::feed( $s, $relp, 'issue', __( 'PHP code in binary file', 'itsmalicious' ) );
					self::issue( $s, 'malware', 'critical', sprintf( /* translators: %1$s: binary file text */ __( 'PHP code hidden in binary file: %s', 'itsmalicious' ), ITSM_Utils::rel( $path ) ), __( 'Images and archives must not contain PHP code. Attackers hide payloads here and include them from another file.', 'itsmalicious' ), array( 'path' => $path, 'deletable' => true, 'quarantine' => true, 'sig' => 'bd.php_in_image' ), 'mw:' . $path );
				} else {
					self::feed( $s, $relp, 'clean' );
				}
				continue;
			}
			$matched  = null;
			$is_php   = (bool) preg_match( '/\.(php|phtml|php\d|phar|inc)$/i', $name );
			$minified = ! $is_php && ( preg_match( '/\.min\.(js|css)$/i', $name ) || ( strlen( $content ) > 20000 && substr_count( $content, "\n" ) < strlen( $content ) / 2000 ) );
			foreach ( $sigs as $sig ) {
				if ( ! empty( $sig['binary'] ) || ! empty( $sig['uploads_only'] ) ) {
					continue;
				}
				if ( ! empty( $sig['php_only'] ) && ! $is_php ) {
					continue;
				}
				if ( $minified && 'critical' !== $sig['sev'] && ! $high ) {
					continue; // minified libraries trip heuristics; only definitive signatures apply
				}
				if ( ! empty( $sig['high_sensitivity'] ) && ! $high ) {
					continue;
				}
				if ( ! empty( $sig['htaccess'] ) && '.htaccess' !== $name ) {
					continue;
				}
				if ( preg_match( $sig['rx'], $content, $m, PREG_OFFSET_CAPTURE ) ) {
					// Spam vocabularies inside detector code (regular expressions listing the very terms we look for,
					// like a security scanner's own word lists) are not injected spam.
					if ( 0 === strpos( $sig['id'], 'spam.' ) && self::looks_like_detector( $content, $m[0][1] ) ) {
						continue;
					}
					$matched = $sig;
					$offset  = $m[0][1];
					break;
				}
			}
			if ( ! $matched && ITSM_Options::get( 'scan_malicious_urls' ) ) {
				foreach ( ITSM_Signatures::malicious_url_patterns() as $rx ) {
					if ( preg_match( $rx, $content, $m, PREG_OFFSET_CAPTURE ) ) {
						$matched = array( 'id' => 'url.malicious', 'sev' => 'high', 'desc' => __( 'Known malicious URL', 'itsmalicious' ) );
						$offset  = $m[0][1];
						break;
					}
				}
			}
			// No signature matched: look at what the code does. Only the strictest finding is used here (request
			// input written directly inside eval(), a command function or include), which legitimate code does not do.
			if ( ! $matched && $is_php ) {
				$risk = ITSM_Code_Risk::analyze( $content );
				if ( $risk['direct'] ) {
					$matched = array( 'id' => 'behaviour.request_exec', 'sev' => 'high', 'heur' => true, 'desc' => sprintf( /* translators: %s: what the code does */ __( 'Backdoor behaviour: %s', 'itsmalicious' ), $risk['direct'][0] ) );
					$offset  = preg_match( '/\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php:\/\/input/', $content, $m, PREG_OFFSET_CAPTURE ) ? $m[0][1] : 0;
				}
			}
			if ( $matched ) {
				self::feed( $s, $relp, 'issue', $matched['desc'] );
				$snippet = self::snippet( $content, $offset );
				$line_no = substr_count( substr( $content, 0, $offset ), "\n" ) + 1;
				$owner   = self::owner_of( $path );
				$has_orig = ITSM_Repair::has_original( $path );
				$data    = array_merge( array( 'path' => $path, 'deletable' => ! $has_orig, 'quarantine' => ! $has_orig, 'repairable' => $has_orig, 'cleanable_file' => ! $has_orig, 'sig' => $matched['id'], 'line' => $line_no, 'snippet' => $snippet ), $owner );
				if ( ! empty( $matched['heur'] ) ) {
					$data['cleanable_file'] = false; // found by behaviour, not by a signature: there is no known block to cut out
				}
				if ( $has_orig && 'critical' === $matched['sev'] && self::auto_repair( $s, $path, true ) ) {
					continue;
				}
				// Can we repair instead of delete? Core/plugin files are handled by their stages; anything else: quarantine.
				$id = self::issue( $s, 'malware', $matched['sev'], sprintf( /* translators: %1$s: text, %2$s: 1 s text, %3$d: s line number */ __( '%1$s in %2$s (line %3$d)', 'itsmalicious' ), $matched['desc'], ITSM_Utils::rel( $path ), $line_no ), sprintf( __( "Signature: %1\$s\n\n%2\$s", 'itsmalicious' ), $matched['id'], $snippet ), $data, 'mw:' . $path );
				// A scan only reports: every file is removed or replaced by the administrator's click.
			} else {
				self::feed( $s, $relp, 'clean' );
			}
			if ( microtime( true ) > $end ) {
				$fh = null;
				self::flush_hashes( $batch_hashes );
				return false;
			}
		}
		$fh = null;
		self::flush_hashes( $batch_hashes );
		if ( ! empty( $s['counts']['unreadable'] ) ) {
			/* translators: %d: number of files */
			self::log( $s['scan_id'], 'warn', sprintf( _n( '%d file could not be read (file permissions or owner) and was not scanned.', '%d files could not be read (file permissions or owner) and were not scanned.', (int) $s['counts']['unreadable'], 'itsmalicious' ), (int) $s['counts']['unreadable'] ) );
		}
		if ( $track ) {
			self::detect_file_changes( $s );
		}
		return true;
	}

	/**
	 * A file the scanner is not allowed to read: counted, shown as skipped with the reason, and reported as a
	 * finding when it is an executable type (hiding a script behind permissions is a common trick).
	 */
	private static function unreadable( array &$s, $path ) {
		$s['counts']['unreadable'] = ( isset( $s['counts']['unreadable'] ) ? (int) $s['counts']['unreadable'] : 0 ) + 1;
		$rel                       = ITSM_Utils::rel( $path );
		self::feed( $s, $rel, 'skip', __( 'Could not be read — not scanned', 'itsmalicious' ) );
		if ( preg_match( '/\.(php|phtml|php\d|phar|pht)$/i', $path ) || '.htaccess' === basename( $path ) ) {
			/* translators: %s: file path */
			self::issue( $s, 'unreadable_file', 'low', sprintf( __( 'File could not be read and was not scanned: %s', 'itsmalicious' ), $rel ), __( 'The scanner is not allowed to read this file (file permissions or a different owner), so it was not checked for malware. Look at it with your hosting file manager; if you do not recognise it, ask your host.', 'itsmalicious' ), array( 'path' => $path ), 'unreadable:' . $path );
		}
	}

	private static function flush_hashes( array &$rows ) {
		global $wpdb;
		if ( ! $rows ) {
			return;
		}
		$wpdb->query( 'START TRANSACTION' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- one commit for the batch of file fingerprints
		foreach ( $rows as $r ) {
			$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->prefix}itsm_file_hashes (path,path_hash,md5,size,mtime,seen_at) VALUES (%s,%s,%s,%d,%d,%s) ON DUPLICATE KEY UPDATE md5=VALUES(md5), size=VALUES(size), mtime=VALUES(mtime), seen_at=VALUES(seen_at)", $r[0], $r[1], $r[2], $r[3], $r[4], $r[5] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- plugin's own fingerprint table
		}
		$wpdb->query( 'COMMIT' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- see above
		$rows = array();
	}

	private static function detect_file_changes( array &$s ) {
		global $wpdb;
		$baseline = (int) get_option( 'itsm_baseline_time', 0 );
		if ( ! $baseline ) {
			update_option( 'itsm_baseline_time', time(), false );
			self::log( $s['scan_id'], 'info', __( 'File change baseline recorded. Future scans will report new and modified files.', 'itsmalicious' ) );
			return;
		}
		$last = (int) ITSM_Options::get( 'last_scan_time', 0 );
		if ( ! $last ) {
			return;
		}
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT path, mtime FROM {$wpdb->prefix}itsm_file_hashes WHERE mtime > %d AND (path LIKE %s) AND path NOT LIKE %s ORDER BY mtime DESC LIMIT 300", $last, $wpdb->esc_like( ITSM_Utils::content_dir() ) . '%', $wpdb->esc_like( wp_normalize_path( wp_upload_dir()['basedir'] ) ) . '%' ) ); // phpcs:ignore
		$changed = array();
		foreach ( $rows as $r ) {
			if ( preg_match( '/\.(php|phtml|js|htaccess|html)$/i', $r->path ) && 0 !== strpos( $r->path, wp_normalize_path( ITSM_DIR ) ) ) {
				$changed[] = ITSM_Utils::rel( $r->path ) . ' (' . gmdate( 'Y-m-d H:i', $r->mtime ) . ')';
			}
		}
		if ( $changed ) {
			self::issue( $s, 'file_changes', 'low', sprintf( /* translators: %1$d: number */ __( '%d code file(s) were added or modified since the last scan', 'itsmalicious' ), count( $changed ) ), implode( "\n", array_slice( $changed, 0, 100 ) ), array( 'files' => $changed ), 'fchg:' . $s['scan_id'] );
		}
		// Removed files (missing now).
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_file_hashes WHERE seen_at < %s", gmdate( 'Y-m-d H:i:s', $s['started'] - 60 ) ) ); // phpcs:ignore
	}

	private static function stage_content( array &$s, $end ) {
		global $wpdb;
		if ( ! ITSM_Options::get( 'scan_posts' ) && ! ITSM_Options::get( 'scan_comments' ) ) {
			$s['stage_status']['content'] = 'skipped';
			return true;
		}
		$urls = ITSM_Signatures::malicious_url_patterns();
		$js   = '/<script[^>]*>[^<]*(?:eval\s*\(|String\.fromCharCode|document\.write\s*\(\s*unescape|atob\s*\()/i';
		if ( empty( $s['extra']['phase'] ) ) {
			$s['extra']['phase'] = 'posts';
			$s['extra']['last']  = 0;
		}
		if ( 'posts' === $s['extra']['phase'] && ITSM_Options::get( 'scan_posts' ) ) {
			while ( microtime( true ) < $end ) {
				$rows = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_title, post_content, post_type FROM {$wpdb->posts} WHERE ID > %d AND post_status IN ('publish','draft','pending','future','private') AND post_type NOT IN ('revision','attachment','nav_menu_item') ORDER BY ID ASC LIMIT 100", $s['extra']['last'] ) ); // phpcs:ignore
				if ( ! $rows ) {
					$s['extra']['phase'] = 'comments';
					$s['extra']['last']  = 0;
					break;
				}
				foreach ( $rows as $p ) {
					$s['extra']['last'] = $p->ID;
					$s['counts']['posts']++;
					self::progress( $s, 0, 0, sprintf( /* translators: %1$d: Checked number */ __( 'Checked %d posts and pages so far', 'itsmalicious' ), $s['counts']['posts'] ) );
					self::pace();
					$hit = null;
					foreach ( $urls as $rx ) {
						if ( preg_match( $rx, $p->post_content, $m ) ) {
							$hit = $m[0];
							break;
						}
					}
					if ( ! $hit && preg_match( $js, $p->post_content, $m ) ) {
						$hit = __( 'obfuscated script tag', 'itsmalicious' );
					}
					if ( ! $hit && preg_match( '/<(?:iframe|div)[^>]+(?:display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\d{4})[^>]*>.*?<a\s/is', $p->post_content ) ) {
						$hit = __( 'hidden link block', 'itsmalicious' );
					}
					self::feed( $s, sprintf( '%s #%d: %s', $p->post_type, $p->ID, wp_trim_words( $p->post_title, 6 ) ), $hit ? 'issue' : 'clean', $hit ? wp_trim_words( $hit, 8 ) : '' );
					if ( $hit ) {
						self::issue( $s, 'post_malicious', 'high', sprintf( /* translators: %1$s: Post text, %2$s: 1 s text, %3$d: 2 s number, %4$s: suspicious content text */ __( 'Post "%1$s" (%2$s #%3$d) contains suspicious content: %4$s', 'itsmalicious' ), wp_trim_words( $p->post_title, 8 ), $p->post_type, $p->ID, wp_trim_words( $hit, 12 ) ), __( 'Edit the post and remove the injected code, or clean it automatically.', 'itsmalicious' ), array( 'post_id' => $p->ID, 'cleanable' => true ), 'post:' . $p->ID );
					}
				}
			}
			if ( 'posts' === $s['extra']['phase'] ) {
				return false;
			}
		} elseif ( 'posts' === $s['extra']['phase'] ) {
			$s['extra']['phase'] = 'comments';
			$s['extra']['last']  = 0;
		}
		if ( ITSM_Options::get( 'scan_comments' ) ) {
			while ( microtime( true ) < $end ) {
				$rows = $wpdb->get_results( $wpdb->prepare( "SELECT comment_ID, comment_content, comment_author_url, comment_post_ID FROM {$wpdb->comments} WHERE comment_ID > %d AND comment_approved IN ('1','0') ORDER BY comment_ID ASC LIMIT 200", $s['extra']['last'] ) ); // phpcs:ignore
				if ( ! $rows ) {
					return true;
				}
				foreach ( $rows as $c ) {
					$s['extra']['last'] = $c->comment_ID;
					$s['counts']['comments']++;
					self::progress( $s, 0, 0, sprintf( /* translators: %1$d: Checked number */ __( 'Checked %d comments so far', 'itsmalicious' ), $s['counts']['comments'] ) );
					if ( 0 === $s['counts']['comments'] % 25 ) {
						self::feed( $s, sprintf( /* translators: %1$d: Comments number, %2$d: 1 d number */ __( 'Comments #%1$d–#%2$d', 'itsmalicious' ), max( 1, $c->comment_ID - 24 ), $c->comment_ID ), 'clean' );
					}
					$text = $c->comment_content . ' ' . $c->comment_author_url;
					foreach ( $urls as $rx ) {
						if ( preg_match( $rx, $text, $m ) ) {
							self::issue( $s, 'comment_malicious', 'medium', sprintf( /* translators: %1$d: Comment number, %2$s: malicious URL text */ __( 'Comment #%1$d contains a known malicious URL: %2$s', 'itsmalicious' ), $c->comment_ID, wp_trim_words( $m[0], 10 ) ), '', array( 'comment_id' => $c->comment_ID, 'deletable_comment' => true ), 'cmt:' . $c->comment_ID );
							break;
						}
					}
				}
			}
			return false;
		}
		return true;
	}

	private static function stage_gambling( array &$s, $end ) {
		$cg = ITSM_Content_Guard::instance();
		if ( ! $cg->enabled() ) {
			$s['stage_status']['gambling'] = 'skipped';
			return true;
		}
		if ( empty( $s['extra']['last'] ) ) {
			$s['extra']['last'] = 0;
			// Homepage + site identity first.
			$home_hits = $cg->scan_homepage_sources();
			foreach ( $home_hits as $h ) {
				self::issue( $s, 'gambling_home', 'critical', sprintf( /* translators: %1$s: homepage source text, %2$s: 1 s text */ __( 'Gambling keywords found on homepage source "%1$s": %2$s', 'itsmalicious' ), $h['label'], implode( ', ', array_slice( $h['keywords'], 0, 6 ) ) ), __( 'Spam keywords were injected into content that is rendered on your homepage. Clean them to remove only the keywords and keep everything else intact.', 'itsmalicious' ), array( 'cg_source' => $h['source'], 'cg_id' => $h['id'], 'cleanable_gambling' => true ), 'cgh:' . $h['source'] . ':' . $h['id'] );
			}
		}
		$r = $cg->scan_posts_batch( $s['extra']['last'], 60 );
		self::progress( $s, 0, 0, sprintf( /* translators: %1$d: gambling spam number */ __( 'Checking content for gambling spam (%d items checked)', 'itsmalicious' ), $s['counts']['posts'] + $r['scanned'] ) );
		foreach ( $r['hits'] as $h ) {
			self::feed( $s, sprintf( '%s #%d: %s', $h['post_type'], $h['id'], wp_trim_words( $h['title'], 6 ) ), 'issue', __( 'Gambling keywords', 'itsmalicious' ) );
			$sev = $h['count'] >= 5 ? 'critical' : 'high';
			self::issue( $s, 'gambling_post', $sev, sprintf( /* translators: %1$s: text, %2$s: 1 s text, %3$d: 2 s number, %5$s: contains gambling text, %4$s: 5 s text */ __( '%1$s "%2$s" (#%3$d) contains gambling %5$s: %4$s', 'itsmalicious' ), ucfirst( $h['post_type'] ), wp_trim_words( $h['title'], 8 ), $h['id'], implode( ', ', array_slice( $h['keywords'], 0, 6 ) ), 'context' === ( $h['mode'] ?? 'keyword' ) ? __( 'sentences', 'itsmalicious' ) : __( 'keywords', 'itsmalicious' ) ), sprintf( /* translators: %1$d: number */ _n( '%d gambling keyword occurrence found. You can remove the keywords from the content, trash the post, or delete it permanently.', '%d gambling keyword occurrences found. You can remove the keywords from the content, trash the post, or delete it permanently.', $h['count'], 'itsmalicious' ), $h['count'] ), array( 'post_id' => $h['id'], 'cleanable_gambling' => true, 'deletable_post' => true, 'is_front' => $h['is_front'] ), 'cgp:' . $h['id'] );
		}
		$s['extra']['last'] = $r['last'];
		$s['counts']['posts'] += $r['scanned'];
		return $r['done'];
	}

	private static function stage_options( array &$s, $end ) {
		if ( ! ITSM_Options::get( 'scan_options' ) ) {
			$s['stage_status']['options'] = 'skipped';
			return true;
		}
		$home    = get_option( 'home' );
		$siteurl = get_option( 'siteurl' );
		$host    = wp_parse_url( $home, PHP_URL_HOST );
		if ( ! $host || preg_match( '/\.(tk|ml|ga|cf|gq)$/i', $host ) || wp_parse_url( $siteurl, PHP_URL_HOST ) !== $host ) {
			self::issue( $s, 'option', 'critical', sprintf( /* translators: %1$s: look suspicious text, %2$s: 1 s text */ __( 'Site URL / Home URL look suspicious (%1$s / %2$s)', 'itsmalicious' ), $siteurl, $home ), __( 'Malware often changes these to redirect visitors. Verify them under Settings › General.', 'itsmalicious' ), array(), 'urls' );
		}
		// Scan option values that end up in HTML for scripts / malicious URLs.
		$check = array( 'blogname', 'blogdescription', 'widget_text', 'widget_custom_html', 'widget_block', 'theme_mods_' . get_option( 'stylesheet' ), 'sidebars_widgets' );
		$rx    = array_merge( ITSM_Signatures::malicious_url_patterns(), array( '/<script[^>]*>[^<]*(?:eval|fromCharCode|atob)\s*\(/i', '/<script[^>]+src\s*=\s*["\']https?:\/\/[^"\']+\.(?:tk|ml|ga|cf|gq|xyz|top|icu)\//i' ) );
		foreach ( $check as $opt ) {
			$v = get_option( $opt );
			$str = is_scalar( $v ) ? (string) $v : wp_json_encode( $v );
			foreach ( $rx as $r ) {
				if ( preg_match( $r, $str, $m ) ) {
					self::issue( $s, 'option_malicious', 'high', sprintf( /* translators: %1$s: Option text, %2$s: code URL text */ __( 'Option "%1$s" contains suspicious code/URL: %2$s', 'itsmalicious' ), $opt, wp_trim_words( $m[0], 10 ) ), __( 'Widgets and theme settings are a popular injection point. Review this option in Appearance › Widgets / Customize.', 'itsmalicious' ), array( 'option' => $opt ), 'opt:' . $opt );
					break;
				}
			}
		}
		// Active plugins that do not exist on disk / unknown entries.
		foreach ( (array) get_option( 'active_plugins', array() ) as $pl ) {
			if ( ! file_exists( ITSM_Utils::plugins_dir() . '/' . $pl ) ) {
				self::issue( $s, 'option', 'medium', sprintf( /* translators: %1$s: missing disk text */ __( 'Active plugin missing from disk: %s', 'itsmalicious' ), $pl ), __( 'The plugin is listed as active but its file does not exist. Deactivate it to clean the option.', 'itsmalicious' ), array( 'plugin' => $pl ), 'actmissing:' . $pl );
			}
		}
		// Must-use plugins & drop-ins.
		if ( function_exists( 'wp_get_mu_plugins' ) ) {
			foreach ( wp_get_mu_plugins() as $mu ) {
				$hint = self::quick_scan_hint( $mu );
				if ( $hint ) {
					self::issue( $s, 'malware', 'critical', sprintf( /* translators: %1$s: use plugin text */ __( 'Suspicious must-use plugin: %s', 'itsmalicious' ), basename( $mu ) ), $hint, array( 'path' => $mu, 'deletable' => true, 'quarantine' => true, 'cleanable_file' => true ), 'mw:' . $mu );
				}
			}
		}
		foreach ( array( 'advanced-cache.php', 'db.php', 'object-cache.php', 'db-error.php', 'maintenance.php', 'sunrise.php', 'fatal-error-handler.php', 'php-error.php' ) as $drop ) {
			$p = ITSM_Utils::content_dir() . '/' . $drop;
			if ( file_exists( $p ) ) {
				$hint = self::quick_scan_hint( $p );
				if ( $hint ) {
					self::issue( $s, 'malware', 'critical', sprintf( /* translators: %1$s: drop file text */ __( 'Suspicious drop-in file: %s', 'itsmalicious' ), $drop ), $hint, array( 'path' => $p, 'deletable' => true, 'quarantine' => true, 'cleanable_file' => true ), 'mw:' . $p );
				}
			}
		}
		return true;
	}

	/** Injected scripts, iframes and code in options, cron, post meta, terms and user capabilities. */
	private static function stage_database( array &$s, $end ) {
		if ( ! ITSM_Options::get( 'scan_database', 1 ) ) {
			$s['stage_status']['database'] = 'skipped';
			return true;
		}
		$phase = isset( $s['extra']['phase'] ) ? $s['extra']['phase'] : 'options';
		if ( 'options' === $phase ) {
			self::progress( $s, 1, 5, __( 'Checking wp_options for injected code', 'itsmalicious' ) );
			foreach ( ITSM_DB::suspicious_options() as $o ) {
				self::feed( $s, 'option: ' . $o['name'], 'issue', __( 'Injected code', 'itsmalicious' ) );
				/* translators: 1: option name. In the second string, %s: snippet of the injected code. */
				self::issue( $s, 'db_option', 'high', sprintf( __( 'Injected code in option "%s"', 'itsmalicious' ), $o['name'] ), sprintf( __( "Options are loaded on every page, so this is a favourite place to hide a script or redirect.\n\n%s", 'itsmalicious' ), $o['snippet'] ), array( 'option_id' => $o['id'], 'option' => $o['name'], 'db_clean' => 'option' ), 'dbopt:' . $o['name'] );
			}
			$s['extra']['phase'] = 'cron';
			return false;
		}
		if ( 'cron' === $phase ) {
			self::progress( $s, 2, 5, __( 'Checking scheduled tasks (cron)', 'itsmalicious' ) );
			foreach ( ITSM_DB::suspicious_cron() as $c ) {
				self::feed( $s, 'cron: ' . $c['hook'], 'critical' === $c['severity'] ? 'issue' : 'info', $c['why'] );
				/* translators: %s: cron hook name. In the second string, 1: reason, 2: next run time, 3: hook arguments. */
				self::issue( $s, 'db_cron', $c['severity'], sprintf( __( 'Suspicious scheduled task: %s', 'itsmalicious' ), $c['hook'] ), sprintf( __( "Reason: %1\$s.\nNext run: %2\$s\nArguments: %3\$s\n\nMalware schedules its own cron hook to re-infect the site after a clean-up. Hooks that no plugin registers are usually leftovers from a removed plugin and are harmless to remove.", 'itsmalicious' ), $c['why'], gmdate( 'Y-m-d H:i', $c['time'] ), $c['args'] ), array( 'cron_hook' => $c['hook'], 'db_clean' => 'cron' ), 'dbcron:' . $c['hook'] );
			}
			$s['extra']['phase'] = 'postmeta';
			return false;
		}
		if ( 'postmeta' === $phase ) {
			self::progress( $s, 3, 5, __( 'Checking post meta and page-builder data for injected code', 'itsmalicious' ) );
			foreach ( ITSM_DB::suspicious_postmeta() as $m ) {
				self::feed( $s, 'postmeta #' . $m['post_id'] . ' ' . $m['key'], 'issue', __( 'Injected code', 'itsmalicious' ) );
				/* translators: 1: meta key, 2: post ID. In the second string, %s: snippet of the injected code. */
				self::issue( $s, 'db_postmeta', 'high', sprintf( __( 'Injected code in post meta "%1$s" of post #%2$d', 'itsmalicious' ), $m['key'], $m['post_id'] ), sprintf( __( "Page builders and custom fields store HTML here; injected scripts in this data render on the page.\n\n%s", 'itsmalicious' ), $m['snippet'] ), array( 'meta_id' => $m['id'], 'post_id' => $m['post_id'], 'meta_key' => $m['key'], 'db_clean' => 'postmeta' ), 'dbmeta:' . $m['id'] ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- issue payload key, not a query argument.
			}
			$s['extra']['phase'] = 'terms';
			return false;
		}
		if ( 'terms' === $phase ) {
			self::progress( $s, 4, 5, __( 'Checking categories and tags for spam', 'itsmalicious' ) );
			foreach ( ITSM_DB::spam_terms() as $t ) {
				self::feed( $s, $t['taxonomy'] . ': ' . $t['name'], 'issue', __( 'Spam term', 'itsmalicious' ) );
				/* translators: 1: "category" or "tag", 2: term name. In the second string, %d: number of posts using the term. */
				self::issue( $s, 'db_term', 'medium', sprintf( __( 'Spam %1$s: "%2$s"', 'itsmalicious' ), 'category' === $t['taxonomy'] ? __( 'category', 'itsmalicious' ) : __( 'tag', 'itsmalicious' ), $t['name'] ), sprintf( _n( 'Used by %d post. Spam terms are created in bulk by SEO-spam injections and show up in archives and sitemaps.', 'Used by %d posts. Spam terms are created in bulk by SEO-spam injections and show up in archives and sitemaps.', $t['count'], 'itsmalicious' ), $t['count'] ), array( 'term_id' => $t['id'], 'taxonomy' => $t['taxonomy'], 'db_clean' => 'term' ), 'dbterm:' . $t['id'] );
			}
			$s['extra']['phase'] = 'users';
			return false;
		}
		self::progress( $s, 5, 5, __( 'Checking user capabilities', 'itsmalicious' ) );
		foreach ( ITSM_DB::suspicious_users() as $u ) {
			self::feed( $s, 'user: ' . $u['login'], 'issue', __( 'Hidden admin capabilities', 'itsmalicious' ) );
			/* translators: 1: user login, 2: list of capabilities. In the second string, %s: the user's roles. */
			self::issue( $s, 'db_caps', 'critical', sprintf( __( 'User "%1$s" has hidden administrator capabilities (%2$s)', 'itsmalicious' ), $u['login'], implode( ', ', $u['caps'] ) ), sprintf( __( 'Roles shown in WordPress: %s. The capabilities were granted directly in the database, which hides them from the Users screen. This is how attackers keep admin access after their visible admin account is deleted. Review the account under Users (or with a role-manager plugin) and remove what you did not grant; if you granted the capabilities on purpose, mark this issue as resolved. itsMalicious never changes user accounts itself.', 'itsmalicious' ), $u['roles'] ? implode( ', ', $u['roles'] ) : __( 'none', 'itsmalicious' ) ), array( 'user_id' => $u['id'] ), 'dbcaps:' . $u['id'] );
		}
		return true;
	}

	private static function stage_users( array &$s, $end ) {
		if ( ! ITSM_Options::get( 'scan_admin_users' ) && ! ITSM_Options::get( 'scan_passwords' ) ) {
			$s['stage_status']['users'] = 'skipped';
			return true;
		}
		if ( empty( $s['extra']['ids'] ) ) {
			$s['extra']['ids'] = get_users( array( 'role__in' => array( 'administrator', 'editor', 'author' ), 'fields' => 'ID', 'number' => 500 ) );
			if ( ITSM_Options::get( 'scan_passwords' ) && 'all' === ITSM_Options::get( 'bf_strong_passwords' ) ) {
				$s['extra']['ids'] = array_unique( array_merge( $s['extra']['ids'], get_users( array( 'fields' => 'ID', 'number' => 500 ) ) ) );
			}
			$s['extra']['ids'] = array_values( $s['extra']['ids'] );
		}
		$ids = $s['extra']['ids'];
		$common = array( 'password', 'Password1', 'password1', 'password123', 'Password123', 'Password@123', '123456', '12345678', '123456789', '1234567890', 'qwerty', 'qwerty123', 'abc123', 'letmein', 'welcome', 'Welcome1', 'admin', 'admin123', 'Admin123', 'Admin@123', 'wordpress', 'WordPress', 'changeme', 'passw0rd', 'P@ssw0rd', 'p@ssw0rd', 'iloveyou', 'monkey', 'dragon', 'master', 'sunshine', 'princess', 'football', 'baseball', 'trustno1', 'secret', 'test', 'test123', 'root', 'toor', '111111', '000000', '654321', '1q2w3e4r', 'zaq12wsx', 'qazwsx', 'pass', 'pass123' );
		while ( $s['cursor'] < count( $ids ) && microtime( true ) < $end ) {
			$u = get_userdata( $ids[ $s['cursor'] ] );
			$s['cursor']++;
			if ( ! $u ) {
				continue;
			}
			$s['counts']['users']++;
			self::progress( $s, $s['cursor'], count( $ids ), sprintf( /* translators: %1$d: user accounts number, %2$d: 1 d number */ __( 'Checking user accounts (%1$d of %2$d)', 'itsmalicious' ), $s['cursor'], count( $ids ) ) );
			self::feed( $s, sprintf( /* translators: %1$s: User text */ __( 'User: %s', 'itsmalicious' ), $u->user_login ), 'info' );
			self::pace();
			$is_admin = in_array( 'administrator', (array) $u->roles, true );
			if ( ITSM_Options::get( 'scan_admin_users' ) && $is_admin ) {
				// Admins with suspicious names / emails / no display name.
				if ( preg_match( '/^(wp[-_]?(admin|user|support|service)|admin\d{2,}|support|backup|updater|[a-z]{10,}\d{4,})$/i', $u->user_login ) || preg_match( '/@(mail\.ru|yandex\.ru|protonmail|tutanota|guerrillamail|temp-mail|mailinator|10minutemail|yopmail)\./i', $u->user_email ) ) {
					self::issue( $s, 'admin_suspicious', 'high', sprintf( /* translators: %1$s: administrator account text, %2$s: 1 s text */ __( 'Suspicious administrator account: %1$s (%2$s)', 'itsmalicious' ), $u->user_login, $u->user_email ), sprintf( /* translators: %1$s: Registered text */ __( 'Registered: %1$s. Hackers create extra admin accounts with generic names and throwaway emails. If you do not recognise this account, delete it.', 'itsmalicious' ), $u->user_registered ), array( 'user_id' => $u->ID ), 'adm:' . $u->ID );
				}
				if ( empty( $u->user_registered ) || '0000-00-00 00:00:00' === $u->user_registered ) {
					self::issue( $s, 'admin_suspicious', 'high', sprintf( /* translators: %1$s: Administrator text */ __( 'Administrator "%s" has no registration date (created outside WordPress)', 'itsmalicious' ), $u->user_login ), __( 'Accounts inserted directly into the database lack a registration timestamp.', 'itsmalicious' ), array( 'user_id' => $u->ID ), 'admnoreg:' . $u->ID );
				}
			}
			if ( ITSM_Options::get( 'scan_passwords' ) ) {
				$cands = array_merge( $common, array( $u->user_login, $u->user_login . '123', $u->user_login . '2024', $u->user_login . '2025', $u->user_login . '2026', ucfirst( $u->user_login ) . '123', $u->user_nicename, wp_parse_url( home_url(), PHP_URL_HOST ) ) );
				foreach ( array_unique( array_filter( $cands ) ) as $c ) {
					if ( wp_check_password( $c, $u->user_pass, $u->ID ) ) {
						self::issue( $s, 'weak_password', $is_admin ? 'critical' : 'high', sprintf( /* translators: %1$s: User text */ __( 'User "%s" has a very weak / guessable password', 'itsmalicious' ), $u->user_login ), __( 'The password matched a list of the most common passwords or the username. Change it immediately.', 'itsmalicious' ), array( 'user_id' => $u->ID, 'reset_password' => true ), 'weakpw:' . $u->ID );
						break;
					}
				}
				if ( get_user_meta( $u->ID, 'itsm_breached_password', true ) ) {
					self::issue( $s, 'breached_password', 'high', sprintf( /* translators: %1$s: User text */ __( 'User "%s" has a password found in a data breach', 'itsmalicious' ), $u->user_login ), __( 'The last login attempt matched the Have I Been Pwned database. The user must reset their password.', 'itsmalicious' ), array( 'user_id' => $u->ID, 'reset_password' => true ), 'breach:' . $u->ID );
				}
			}
		}
		return $s['cursor'] >= count( $ids );
	}

	private static function stage_vulnerabilities( array &$s, $end ) {
		global $wp_version;
		if ( ! ITSM_Options::get( 'scan_vulnerabilities' ) ) {
			$s['stage_status']['vulnerabilities'] = 'skipped';
			self::feed( $s, __( 'Vulnerability lookup', 'itsmalicious' ), 'info', __( 'Off (Scan Options › Site health)', 'itsmalicious' ) );
			self::log( $s['scan_id'], 'info', __( 'The vulnerability lookup is switched off. It sends your plugin and theme slugs to the WPVulnerability database, so it stays off until you enable "Known vulnerabilities" under Scan Options › Site health.', 'itsmalicious' ) );
			return true;
		}
		if ( empty( $s['extra']['items'] ) ) {
			$items = array( array( 'core', 'wordpress', $wp_version, 'WordPress' ) );
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( get_plugins() as $file => $d ) {
				$slug = '.' === dirname( $file ) ? basename( $file, '.php' ) : dirname( $file );
				$items[] = array( 'plugin', $slug, $d['Version'], $d['Name'], $file );
			}
			foreach ( wp_get_themes() as $slug => $t ) {
				$items[] = array( 'theme', $slug, $t->get( 'Version' ), $t->get( 'Name' ) );
			}
			$s['extra']['items'] = $items;
		}
		$items = $s['extra']['items'];
		while ( $s['cursor'] < count( $items ) && microtime( true ) < $end ) {
			list( $kind, $slug, $ver, $name ) = $items[ $s['cursor'] ];
			$s['cursor']++;
			self::progress( $s, $s['cursor'], count( $items ), sprintf( /* translators: %1$s: vulnerability database text, %2$s: 1 s text, %3$d: 2 s number, %4$d: 3 d number */ __( 'Checking vulnerability database for %1$s %2$s (%3$d of %4$d)', 'itsmalicious' ), $name, $ver, $s['cursor'], count( $items ) ) );
			$vulns = ITSM_Vulnerabilities::lookup( $kind, $slug, $ver );
			if ( null === $vulns ) {
				// The database gave no usable answer (timeout, rate limit, outage): not checked, never 'clean'.
				$s['extra']['vuln_failed'] = ( isset( $s['extra']['vuln_failed'] ) ? (int) $s['extra']['vuln_failed'] : 0 ) + 1;
				self::feed( $s, sprintf( '%s: %s %s', ucfirst( $kind ), $name, $ver ), 'info', __( 'Lookup failed, not checked', 'itsmalicious' ) );
				continue;
			}
			self::feed( $s, sprintf( '%s: %s %s', ucfirst( $kind ), $name, $ver ), $vulns ? 'issue' : 'clean', $vulns ? sprintf( /* translators: %1$d: number */ _n( '%d known vulnerability', '%d known vulnerabilities', count( $vulns ), 'itsmalicious' ), count( $vulns ) ) : '' );
			if ( $vulns ) {
				// One finding per plugin/theme, so the list shows a single "update to X" instead of one row per CVE.
				$g = ITSM_Vulnerabilities::summarise( $vulns );
				$t = ITSM_Vulnerabilities::describe_group( $kind, $name, $ver, $g );
				self::issue( $s, 'vulnerability', $g['severity'], $t['title'], $t['details'], array( 'kind' => $kind, 'slug' => $slug, 'name' => $name, 'update' => $kind, 'plugin' => isset( $items[ $s['cursor'] - 1 ][4] ) ? $items[ $s['cursor'] - 1 ][4] : '', 'version' => (string) $ver, 'new_version' => $g['fixed_in'], 'count' => $g['count'], 'grouped' => 1 ), 'vuln:' . $kind . ':' . $slug );
			}
		}
		if ( $s['cursor'] >= count( $items ) && ! empty( $s['extra']['vuln_failed'] ) ) {
			/* translators: 1: number of items that could not be checked, 2: number of items */
			self::log( $s['scan_id'], 'warn', sprintf( __( 'The vulnerability database gave no usable answer for %1$d of %2$d items (timeout, rate limit or outage). Those items were not checked; the next scan tries again.', 'itsmalicious' ), (int) $s['extra']['vuln_failed'], count( $items ) ) );
		}
		return $s['cursor'] >= count( $items );
	}

	private static function stage_public_files( array &$s, $end ) {
		if ( ! ITSM_Options::get( 'scan_public_files' ) ) {
			$s['stage_status']['public_files'] = 'skipped';
			return true;
		}
		$targets = array(
			'wp-config.php.bak', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.php~', 'wp-config.bak', 'wp-config.txt', 'wp-config.php.orig', '.env', '.git/config', '.svn/entries', '.DS_Store', 'debug.log', 'wp-content/debug.log', 'error_log', 'php.ini', '.user.ini', 'phpinfo.php', 'info.php', 'test.php', 'backup.zip', 'backup.sql', 'database.sql', 'dump.sql', 'site.zip', 'wp-content/backup.zip', 'wp-content/uploads/', 'wp-content/plugins/', 'wp-content/themes/', 'wp-includes/', 'readme.html', 'license.txt', 'composer.json', 'package.json', 'wp-content/uploads/wp-config.php', '.htpasswd', 'adminer.php', 'wp-content/adminer.php', 'phpmyadmin/', 'xmlrpc.php',
		);
		if ( 0 === $s['cursor'] ) {
			// A server that answers every address with 200 (catch-all front controllers, WordPress Playground) would
			// make every probe below look like an exposed file; one request for a name that cannot exist tells.
			$canary = self::probe( 'itsm-canary-' . ITSM_Utils::random_id( 12 ) . '.txt' );
			if ( $canary && 200 === $canary[0] ) {
				self::log( $s['scan_id'], 'info', __( 'Public-file checks skipped: this server answers every address with 200, so reachability cannot be tested from here.', 'itsmalicious' ) );
				$s['stage_status']['public_files'] = 'skipped';
				return true;
			}
			// The canary is also the reachability test: only a plain 'not found' shows that this server can ask
			// itself for a file. A redirect, a login wall, a firewall refusal or no answer would make every
			// target below look absent.
			if ( ! $canary || ! in_array( $canary[0], array( 404, 410 ), true ) ) {
				/* translators: %s: HTTP status such as "HTTP 301", or "no response" */
				$why = sprintf( __( 'Public-file checks could not run: the server answered %s to a test request for a file that does not exist (expected: 404). Exposed backup, log and configuration files were not checked.', 'itsmalicious' ), $canary ? 'HTTP ' . $canary[0] : __( 'no response', 'itsmalicious' ) );
				self::log( $s['scan_id'], 'warn', $why );
				self::feed( $s, __( 'Public files', 'itsmalicious' ), 'info', $canary ? 'HTTP ' . $canary[0] . ' — ' . __( 'not checked', 'itsmalicious' ) : __( 'no response — not checked', 'itsmalicious' ) );
				$s['stage_status']['public_files'] = 'skipped';
				return true;
			}
		}
		while ( $s['cursor'] < count( $targets ) && microtime( true ) < $end ) {
			$t = $targets[ $s['cursor'] ];
			$s['cursor']++;
			$s['counts']['urls']++;
			self::progress( $s, $s['cursor'], count( $targets ), sprintf( /* translators: %1$d: public URLs number, %2$d: 1 d number, %3$s: 2 d text */ __( 'Checking public URLs (%1$d of %2$d): /%3$s', 'itsmalicious' ), $s['cursor'], count( $targets ), $t ) );
			$r = self::probe( $t );
			if ( $r && in_array( $r[0], array( 403, 404, 410 ), true ) ) {
				self::feed( $s, '/' . $t, 'clean', 'HTTP ' . $r[0] );
			} elseif ( $r && ( 200 === $r[0] || 405 === $r[0] ) ) {
				self::feed( $s, '/' . $t, 'info', 'HTTP ' . $r[0] ); // the address exists (405: it only accepts another request method, as xmlrpc.php does)
			} else {
				// No answer, a redirect, 401, 429, 5xx: says nothing about the file; not reported as clean.
				self::feed( $s, '/' . $t, 'info', $r ? 'HTTP ' . $r[0] . ' — ' . __( 'not checked', 'itsmalicious' ) : __( 'no response — not checked', 'itsmalicious' ) );
			}
			if ( ! $r ) {
				continue;
			}
			list( $code, $body ) = $r;
			$is_dir_listing = ( '/' === substr( $t, -1 ) ) && preg_match( '/<title>Index of|Parent Directory|\[To Parent Directory\]/i', $body );
			if ( 'xmlrpc.php' === $t ) {
				if ( in_array( $code, array( 200, 405 ), true ) && false !== stripos( $body, 'XML-RPC server accepts POST' ) && ! ITSM_Options::get( 'xmlrpc_disabled' ) ) { // WordPress answers a GET to xmlrpc.php with 405 and this sentence
					self::issue( $s, 'public_file', 'low', __( 'XML-RPC is enabled and publicly reachable', 'itsmalicious' ), __( 'XML-RPC is abused for brute force (system.multicall) and DDoS pingbacks. If you do not use the mobile app or Jetpack, disable it under Login Security.', 'itsmalicious' ), array( 'fix' => 'xmlrpc' ), 'pub:xmlrpc' );
				}
				continue;
			}
			if ( '/' === substr( $t, -1 ) ) {
				if ( $is_dir_listing ) {
					self::issue( $s, 'public_file', 'medium', sprintf( /* translators: %1$s: listing enabled text */ __( 'Directory listing is enabled: /%s', 'itsmalicious' ), $t ), __( 'Attackers can browse your files. Enable "Disable directory listing" under Hardening or add "Options -Indexes" to .htaccess.', 'itsmalicious' ), array( 'fix' => 'dirlisting' ), 'pub:' . $t );
				}
				continue;
			}
			if ( 200 === $code && strlen( $body ) > 0 && ! preg_match( '/<html|<!doctype/i', substr( $body, 0, 200 ) ) || ( 200 === $code && in_array( $t, array( 'readme.html', 'phpinfo.php', 'info.php', 'adminer.php', 'wp-content/adminer.php' ), true ) ) ) {
				if ( 'readme.html' === $t || 'license.txt' === $t ) {
					$sev = 'low';
					$why = 'readme.html' === $t ? __( 'readme.html reveals your WordPress version. Delete it.', 'itsmalicious' ) : __( 'license.txt ships with WordPress and is harmless; deleting it only hides the WordPress fingerprint.', 'itsmalicious' );
				} elseif ( preg_match( '/phpinfo|adminer/', $t ) ) {
					if ( ! preg_match( '/PHP Version|phpinfo\(\)/', $body ) && ! preg_match( '/<title>[^<]*Adminer/i', $body ) ) {
						continue;
					}
					if ( ! file_exists( ITSM_Utils::root_dir() . $t ) ) {
						// Answered by the hosting environment, not by a file in this WordPress folder (WordPress Playground serves one, for example).
						$sev = 'medium';
						$why = __( 'This address answers with diagnostic output, but no such file exists in the WordPress folder: it is served by the hosting environment. Ask your host to remove it if this is a public site.', 'itsmalicious' );
					} else {
						$sev = 'critical';
						$why = __( 'Diagnostic / database management script is publicly accessible. Delete it immediately.', 'itsmalicious' );
					}
				} elseif ( preg_match( '/(DB_PASSWORD|DB_NAME|define\s*\(|\[core\]|APP_KEY|DB_PASS)/', $body ) ) {
					$sev = 'critical';
					$why = __( 'This file exposes credentials or repository data to the public.', 'itsmalicious' );
				} else {
					$sev = 'medium';
					$why = __( 'Backup, log or configuration files should not be reachable from the web.', 'itsmalicious' );
				}
				$path = ITSM_Utils::root_dir() . $t;
				self::issue( $s, 'public_file', $sev, sprintf( /* translators: %1$s: accessible file text */ __( 'Publicly accessible file: /%s', 'itsmalicious' ), $t ), $why, array( 'path' => file_exists( $path ) ? $path : '', 'deletable' => file_exists( $path ) && ! in_array( $t, array( 'composer.json', 'package.json', '.user.ini', 'php.ini' ), true ), 'url' => home_url( '/' . $t ) ), 'pub:' . $t );
			}
		}
		return $s['cursor'] >= count( $targets );
	}

	/* ----------------------------- Site output ----------------------------- */

	/**
	 * Fetches the pages a visitor gets (home page and the newest post) and inspects every inline script,
	 * script address and iframe in them. An injection is often assembled at run time from an option, a page
	 * builder field, a theme file or a plugin, so looking at the rendered HTML finds it wherever it lives; the
	 * source is then located so the finding carries a clean-up action.
	 */
	private static function stage_output( array &$s, $end ) {
		if ( ! ITSM_Options::get( 'scan_output', 1 ) ) {
			$s['stage_status']['output'] = 'skipped';
			return true;
		}
		if ( 0 === $s['cursor'] ) {
			$urls  = array( home_url( '/' ) );
			$posts = get_posts( array( 'numberposts' => 1, 'post_status' => 'publish', 'fields' => 'ids' ) );
			if ( $posts ) {
				$link = get_permalink( (int) $posts[0] );
				if ( $link ) {
					$urls[] = $link;
				}
			}
			$s['extra']['urls'] = array_values( array_unique( $urls ) );
			$s['extra']['seen'] = array();
		}
		$urls = $s['extra']['urls'];
		while ( $s['cursor'] < count( $urls ) && microtime( true ) < $end ) {
			$url = $urls[ $s['cursor'] ];
			$s['cursor']++;
			self::progress( $s, $s['cursor'], count( $urls ), sprintf( /* translators: %s: page address */ __( 'Checking the page output of %s', 'itsmalicious' ), $url ) );
			$html = self::fetch_page( $url );
			if ( null === $html ) {
				self::log( $s['scan_id'], 'info', sprintf( /* translators: %s: page address */ __( 'Could not fetch %s to inspect its output.', 'itsmalicious' ), $url ) );
				continue;
			}
			$hits = self::inspect_html( $html );
			self::feed( $s, $url, $hits ? 'issue' : 'clean', $hits ? sprintf( /* translators: %d: number */ _n( '%d suspicious script', '%d suspicious scripts', count( $hits ), 'itsmalicious' ), count( $hits ) ) : __( 'Page output looks clean', 'itsmalicious' ) );
			foreach ( $hits as $hit ) {
				$key = $hit['id'] . '|' . md5( $hit['needle'] );
				if ( isset( $s['extra']['seen'][ $key ] ) ) {
					continue;
				}
				$s['extra']['seen'][ $key ] = 1;
				$src  = self::locate_source( $hit['needle'] );
				$data = array( 'url' => $url, 'signature' => $hit['id'], 'snippet' => $hit['snippet'] );
				if ( $src ) {
					$data  = array_merge( $data, $src['data'] );
					$where = $src['label'];
				} else {
					$where = __( 'The source could not be located automatically. Look for the snippet in the theme (header.php, footer.php, functions.php), in "custom code" / "header and footer scripts" settings of plugins and page builders, and in the database (wp_options, wp_postmeta).', 'itsmalicious' );
				}
				/* translators: 1: page address, 2: where the code was found, 3: the matched code */
				$details = sprintf( __( "Seen on: %1\$s\nSource: %2\$s\n\n%3\$s", 'itsmalicious' ), $url, $where, $hit['snippet'] );
				self::issue( $s, 'output_injection', $hit['sev'], sprintf( /* translators: %s: what was found */ __( 'Injected script in the page output: %s', 'itsmalicious' ), $hit['desc'] ), $details, $data, 'out:' . $hit['id'] . ':' . md5( $hit['needle'] ) );
			}
		}
		return $s['cursor'] >= count( $urls );
	}

	/** The HTML of one of this site's pages as a visitor receives it, or null. Never logged in Live Traffic (own user agent, own IP). */
	private static function fetch_page( $url ) {
		$res = wp_remote_get( $url, array( 'timeout' => 20, 'redirection' => 2, 'sslverify' => false, 'user-agent' => 'itsMalicious-Scanner/' . ITSM_VERSION, 'limit_response_size' => 4 * MB_IN_BYTES, 'headers' => array( 'Accept' => 'text/html,application/xhtml+xml' ) ) );
		if ( is_wp_error( $res ) || wp_remote_retrieve_response_code( $res ) >= 400 ) {
			return null;
		}
		$body = (string) wp_remote_retrieve_body( $res );
		return '' === $body ? null : $body;
	}

	/**
	 * Findings in a page: array of { id, sev, desc, needle, snippet }. The needle is a short exact slice of the
	 * suspicious code that locate_source() searches for in files and database rows.
	 */
	public static function inspect_html( $html ) {
		$hits = array();
		$html = (string) $html;
		if ( '' === $html ) {
			return $hits;
		}
		$own_host = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$add      = function ( $id, $sev, $desc, $code, $at ) use ( &$hits ) {
			$hits[] = array( 'id' => $id, 'sev' => $sev, 'desc' => $desc, 'needle' => self::needle_from( $code, $at ), 'snippet' => self::snippet( $code, $at, 260 ) );
		};
		if ( preg_match_all( '#<script\b([^>]*)>(.*?)</script>#is', $html, $mm, PREG_SET_ORDER ) ) {
			foreach ( $mm as $m ) {
				$attrs = $m[1];
				$code  = $m[2];
				if ( preg_match( '/\bid\s*=\s*["\']itsmalicious-/i', $attrs ) ) {
					continue; // this plugin's own Live Traffic beacon
				}
				if ( preg_match( '/\btype\s*=\s*["\'](?:application\/(?:ld\+)?json|importmap|speculationrules|text\/(?:x-)?template|text\/html)["\']/i', $attrs ) ) {
					continue;
				}
				if ( preg_match( '/\bsrc\s*=/i', $attrs ) ) {
					foreach ( ITSM_Signatures::malicious_url_patterns() as $rx ) {
						if ( preg_match( $rx, '<script' . $attrs . '>' ) ) {
							$add( 'out.bad_src', 'critical', __( 'Script loaded from a known malicious address', 'itsmalicious' ), $attrs, 0 );
							break;
						}
					}
					continue;
				}
				if ( '' === trim( $code ) ) {
					continue;
				}
				$hit = self::inspect_script( $code );
				if ( $hit ) {
					$add( $hit['id'], $hit['sev'], $hit['desc'], $code, $hit['at'] );
				}
			}
		}
		if ( preg_match_all( '/<iframe\b[^>]*>/i', $html, $im, PREG_SET_ORDER ) ) {
			foreach ( $im as $m ) {
				$tag = $m[0];
				if ( preg_match( '/\bsrc\s*=\s*["\']https?:\/\/([^"\'\/]+)/i', $tag, $sm ) && strtolower( $sm[1] ) !== $own_host && ! ITSM_Signatures::is_trusted_embed( $tag ) && preg_match( '/(?:\bwidth\s*=\s*["\']?0\b|\bheight\s*=\s*["\']?0\b|display\s*:\s*none|visibility\s*:\s*hidden)/i', $tag ) ) {
					$add( 'out.hidden_iframe', 'high', __( 'Hidden iframe loading an outside address', 'itsmalicious' ), $tag, 0 );
				}
			}
		}
		return $hits;
	}

	/**
	 * One inline script: the first JavaScript signature it matches plus two checks that only make sense for
	 * code printed into a page (a bundled library never sits inline, so a licence header there is a disguise).
	 * Returns { id, sev, desc, at } or null.
	 */
	public static function inspect_script( $code ) {
		$code = (string) $code;
		$high = (bool) ITSM_Options::get( 'scan_high_sensitivity' );
		foreach ( ITSM_Signatures::file_signatures() as $sig ) {
			if ( 0 !== strpos( $sig['id'], 'js.' ) || ! empty( $sig['php_only'] ) || ( ! empty( $sig['high_sensitivity'] ) && ! $high ) ) {
				continue;
			}
			if ( preg_match( $sig['rx'], $code, $m, PREG_OFFSET_CAPTURE ) ) {
				return array( 'id' => $sig['id'], 'sev' => $sig['sev'], 'desc' => $sig['desc'], 'at' => (int) $m[0][1] );
			}
		}
		if ( preg_match( '/\A\s*\/\*!?(?:(?!\*\/)[\s\S]){0,500}?(?:copyright|licen[cs]e)(?:(?!\*\/)[\s\S]){0,500}?\*\/[\s\S]{0,6000}?(?:charCodeAt\s*\([^)]{0,30}\)\s*\^|createElement\s*\(\s*["\']script|\batob\s*\(|new\s+Function\s*\()/i', $code, $m, PREG_OFFSET_CAPTURE ) ) {
			return array( 'id' => 'out.disguised_header', 'sev' => 'high', 'desc' => __( 'Inline script disguised with a library licence header that decodes or loads another script', 'itsmalicious' ), 'at' => 0 );
		}
		if ( preg_match( '/\.src\s*=\s*[A-Za-z_$][\w$]*\s*\(\s*["\'][^"\']{16,}["\']/i', $code, $m, PREG_OFFSET_CAPTURE ) ) {
			return array( 'id' => 'out.decoded_src', 'sev' => 'medium', 'desc' => __( 'Script address built by a decoder function (review it)', 'itsmalicious' ), 'at' => (int) $m[0][1] );
		}
		return null;
	}

	/** A short exact slice of the code around the match, usable as a search string in files and database rows. */
	private static function needle_from( $code, $at ) {
		$code  = (string) $code;
		$chunk = ltrim( substr( $code, max( 0, (int) $at ), 160 ) );
		$line  = strtok( $chunk, "\r\n" );
		$line  = false === $line ? '' : trim( $line );
		if ( strlen( $line ) < 16 ) {
			$line = trim( preg_replace( '/\s+/', ' ', substr( $code, 0, 200 ) ) );
		}
		return substr( $line, 0, 60 );
	}

	/**
	 * Where a slice of injected code comes from: a file of the active theme, a must-use plugin or a plugin, or a
	 * database row (option, post meta, post). Returns { label, data } with the clean-up fields the Scan screen
	 * understands, or null.
	 */
	private static function locate_source( $needle ) {
		global $wpdb;
		$needle = (string) $needle;
		if ( strlen( $needle ) < 12 ) {
			return null;
		}
		$dirs = array_unique( array( get_stylesheet_directory(), get_template_directory(), ITSM_Utils::mu_plugins_dir(), ITSM_Utils::plugins_dir() ) );
		$self = wp_normalize_path( ITSM_DIR );
		foreach ( $dirs as $dir ) {
			if ( ! is_dir( $dir ) ) {
				continue;
			}
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
			foreach ( $it as $f ) {
				if ( ! $f->isFile() || $f->getSize() > 2 * MB_IN_BYTES || ! preg_match( '/\.(?:php|phtml|js|html?|inc)$/i', $f->getFilename() ) ) {
					continue;
				}
				$p = wp_normalize_path( $f->getPathname() );
				if ( 0 === strpos( $p, $self ) ) {
					continue;
				}
				$c = file_get_contents( $p );
				if ( false !== $c && false !== strpos( $c, $needle ) ) {
					/* translators: %s: file path */
					return array( 'label' => sprintf( __( 'file %s', 'itsmalicious' ), ITSM_Utils::rel( $p ) ), 'data' => array( 'path' => $p, 'cleanable_file' => true, 'repairable' => ITSM_Repair::has_original( $p ) ) );
				}
			}
		}
		// Database rows: serialized and JSON-encoded values may carry the slice with escaped slashes.
		foreach ( array_unique( array( $needle, str_replace( '/', '\\/', $needle ) ) ) as $n ) {
			$like = '%' . $wpdb->esc_like( $n ) . '%';
			$row  = $wpdb->get_row( $wpdb->prepare( "SELECT option_id, option_name FROM {$wpdb->options} WHERE option_name NOT LIKE %s AND option_name NOT LIKE %s AND option_value LIKE %s LIMIT 1", $wpdb->esc_like( 'itsm_' ) . '%', $wpdb->esc_like( '_transient_itsm_' ) . '%', $like ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $row ) {
				/* translators: %s: option name */
				return array( 'label' => sprintf( __( 'option "%s" in the database', 'itsmalicious' ), $row->option_name ), 'data' => array( 'option_id' => (int) $row->option_id, 'option' => $row->option_name, 'db_clean' => 'option' ) );
			}
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT meta_id, post_id, meta_key FROM {$wpdb->postmeta} WHERE meta_value LIKE %s LIMIT 1", $like ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $row ) {
				/* translators: 1: meta key, 2: post id */
				return array( 'label' => sprintf( __( 'post meta "%1$s" of post #%2$d', 'itsmalicious' ), $row->meta_key, $row->post_id ), 'data' => array( 'meta_id' => (int) $row->meta_id, 'post_id' => (int) $row->post_id, 'meta_key' => $row->meta_key, 'db_clean' => 'postmeta' ) ); // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- issue payload key, not a query argument.
			}
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT ID, post_title FROM {$wpdb->posts} WHERE post_status <> 'trash' AND post_content LIKE %s LIMIT 1", $like ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			if ( $row ) {
				/* translators: 1: post title, 2: post id */
				return array( 'label' => sprintf( __( 'content of "%1$s" (#%2$d)', 'itsmalicious' ), $row->post_title, $row->ID ), 'data' => array( 'post_id' => (int) $row->ID, 'cleanable' => true ) );
			}
		}
		return null;
	}

	private static function stage_finish( array &$s, $end ) {
		ITSM_Issues::resolve_stale( $s['scan_id'] );
		$counts  = ITSM_Issues::counts();
		$summary = array(
			'scan_id'  => $s['scan_id'],
			'time'     => time(),
			'duration' => time() - $s['started'],
			'total'    => $counts['new'],
			'critical' => $counts['critical'],
			'high'     => $counts['high'],
			'medium'   => $counts['medium'],
			'low'      => $counts['low'],
			'counts'   => $s['counts'],
			'stages'   => $s['stage_status'],
		);
		ITSM_Options::set( 'last_scan_summary', $summary );
		ITSM_Options::set( 'last_scan_time', time() );
		$s['message'] = sprintf( /* translators: 1: number of files, 2: total size, 3: number of issues */ __( 'Scan complete. Analyzed %1$s files (%2$s). %3$d issue(s) found.', 'itsmalicious' ), number_format_i18n( $s['counts']['files'] ), size_format( $s['counts']['bytes'], 2 ), $counts['new'] );
		$s['stage_pct'] = 100;
		self::log( $s['scan_id'], 'info', sprintf( /* translators: %1$s: Scan complete text, %2$d: 1 s number */ __( 'Scan complete in %1$s. %2$d issue(s) found.', 'itsmalicious' ), human_time_diff( $s['started'] ), $counts['new'] ) );
		ITSM_Notify::scan_complete( $summary );
		/**
		 * Fires when a scan has finished and the summary is stored.
		 *
		 * @param array $summary scan_id, time, duration, total, critical, high, medium, low, counts, stages.
		 */
		do_action( 'itsm_scan_complete', $summary );
		self::clear_work_files();
		delete_transient( 'itsm_core_checksums' );
		ITSM_Utils::log( 'scan_complete', $s['scan_id'] . ': ' . $counts['new'] . ' issues' );
		return true;
	}

	/* ============================ helpers ============================ */

	/** "Silence is golden" style placeholder: nothing but an open tag, whitespace and comments. */
	public static function is_placeholder_php( $content ) {
		if ( strlen( $content ) > 20000 ) {
			return false;
		}
		if ( false === strpos( $content, '<?' ) ) {
			return true; // no PHP open tag at all: the file is served as plain text and can never run
		}
		// Comments (including long licence headers) carry no code: strip them before judging the size.
		$t = preg_replace( '#/\*.*?\*/#s', ' ', $content );
		$t = preg_replace( '/<\?(?:php)?|\?>/i', ' ', $t );
		$t = preg_replace( '#(?://|\#)[^\n]*#', ' ', $t );
		if ( strlen( trim( $t ) ) > 600 ) {
			return false;
		}
		// "Silence is golden" files and bare ABSPATH guards that plugins drop into their upload folders.
		$t = preg_replace( '/\b(?:if\s*\(\s*!\s*defined\s*\(\s*[\'"]ABSPATH[\'"]\s*\)\s*\)\s*(?:\{\s*)?)?(?:exit|die)\s*(?:\(\s*\))?\s*;?\s*\}?/i', ' ', $t );
		$t = preg_replace( '/\bheader\s*\(\s*(?:\$_SERVER\s*\[\s*[\'"]SERVER_PROTOCOL[\'"]\s*\]\s*\.\s*)?[\'"]\s*(?:HTTP\/1\.[01]\s*)?(?:Status:\s*)?40[34][^\'"]*[\'"]\s*\)\s*;?/i', ' ', $t );
		$t = preg_replace( '/\bhttp_response_code\s*\(\s*40[34]\s*\)\s*;?/i', ' ', $t );
		return '' === trim( $t );
	}

	/** Extra file inside a package that cannot do anything: an empty/placeholder PHP file or a deny-only .htaccess. */
	public static function is_harmless_extra( $path, $rel ) {
		if ( ! is_file( $path ) || filesize( $path ) > 4000 ) {
			return false;
		}
		$c = (string) file_get_contents( $path );
		if ( preg_match( '/(?:^|\/)\.htaccess$/', $rel ) ) {
			return self::is_benign_htaccess( $c );
		}
		if ( preg_match( '/\.php$/i', $rel ) ) {
			return self::is_placeholder_php( $c );
		}
		return '' === trim( $c );
	}

	/** An .htaccess that only denies/limits access (no handlers, rewrites, prepends or PHP flags) is harmless wherever it sits. */
	public static function is_benign_htaccess( $content ) {
		if ( strlen( $content ) > 4000 ) {
			return false;
		}
		foreach ( preg_split( '/\r?\n/', $content ) as $line ) {
			$line = trim( $line );
			if ( '' === $line || '#' === $line[0] ) {
				continue;
			}
			// Directives that only restrict, label or describe; nothing that maps a file type to PHP, prepends code or redirects elsewhere.
			if ( preg_match( '/^(?:<\/?(?:IfModule|Files|FilesMatch|Limit|LimitExcept|Directory)\b[^>]*>|(?:Order|Deny|Allow|Require|Options|Satisfy|DirectoryIndex|IndexIgnore|ErrorDocument|DirectorySlash|ServerSignature|Header|AddType|AddDefaultCharset|RemoveHandler|RemoveType|FileETag|ExpiresActive|ExpiresByType|ExpiresDefault|RewriteEngine|RewriteBase|RewriteCond)\b)/i', $line ) ) {
				continue;
			}
			if ( preg_match( '/^php_(?:admin_)?(?:flag|value)\s+engine\s+(?:off|0)\b/i', $line ) ) {
				continue; // disables PHP in this folder
			}
			if ( preg_match( '/^RewriteRule\s+\S+\s+-\s+\[[^\]]*\]\s*$/i', $line ) ) {
				continue; // "RewriteRule pattern - [F]" only denies, it never substitutes
			}
			return false;
		}
		return true;
	}

	/** Uploads sub-folders that installed plugins legitimately keep code in. */
	public static function uploads_dir_is_plugin_managed( $up_rel ) {
		$top = strtok( str_replace( '\\', '/', $up_rel ), '/' );
		if ( ! $top ) {
			return false;
		}
		$map = array(
			'redux'                       => array( 'redux-framework' ),
			'wp-rocket-config'            => array( 'wp-rocket' ),
			'wpforms'                     => array( 'wpforms-lite', 'wpforms' ),
			'gravity_forms'               => array( 'gravityforms' ),
			'woocommerce_uploads'         => array( 'woocommerce' ),
			'wc-logs'                     => array( 'woocommerce' ),
			'wpcf7_uploads'               => array( 'contact-form-7' ),
			'elementor'                   => array( 'elementor' ),
			'bb-plugin'                   => array( 'bb-plugin', 'beaver-builder-lite-version' ),
			'uag-plugin'                  => array( 'ultimate-addons-for-gutenberg' ),
			'siteground-optimizer-assets' => array( 'sg-cachepress' ),
			'wp-migrate-db'               => array( 'wp-migrate-db', 'wp-migrate-db-pro' ),
			'ithemes-security'            => array( 'better-wp-security', 'ithemes-security-pro' ),
			'wpallimport'                 => array( 'wp-all-import', 'wp-all-import-pro' ),
			'wpallexport'                 => array( 'wp-all-export', 'wp-all-export-pro' ),
			'backupbuddy_backups'         => array( 'backupbuddy' ),
			'ai1wm-backups'               => array( 'all-in-one-wp-migration' ),
			'updraft'                     => array( 'updraftplus' ),
			'wpo-plugins-tables-list.json'=> array( 'wp-optimize' ),
			'cache'                       => array( '*' ),
			'fonts'                       => array( 'elementor', 'elementor-pro', 'fonts-plugin', 'olympus-google-fonts' ),
		);
		if ( ! isset( $map[ $top ] ) ) {
			return false;
		}
		if ( in_array( '*', $map[ $top ], true ) ) {
			return true;
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $file => $d ) {
			if ( in_array( dirname( $file ), $map[ $top ], true ) ) {
				return true;
			}
		}
		return false;
	}

	/** First critical/high signature matching content, or null. */
	/** True when the text around $offset is a pattern list (regex alternation or array of words), i.e. code that detects spam rather than spam. */
	public static function looks_like_detector( $content, $offset ) {
		$win = substr( $content, max( 0, $offset - 400 ), 800 );
		$alternations = substr_count( $win, '|' );
		return ( $alternations >= 4 && ( false !== strpos( $win, '(?:' ) || false !== strpos( $win, 'preg_' ) ) )
			|| (bool) preg_match( '/(?:preg_match|preg_replace|new\s+RegExp|\$(?:words|terms|keywords|patterns|vocab\w*|spam\w*)\s*=)/i', $win );
	}

	public static function first_signature( $content, $name = '' ) {
		$is_php = '' === $name || (bool) preg_match( '/\.(php|phtml|php\d|phar|inc)$/i', $name );
		foreach ( ITSM_Signatures::file_signatures() as $sig ) {
			if ( ! empty( $sig['high_sensitivity'] ) || ! empty( $sig['uploads_only'] ) || ! empty( $sig['binary'] ) ) {
				continue;
			}
			if ( ! empty( $sig['htaccess'] ) && '.htaccess' !== $name ) {
				continue;
			}
			if ( ! empty( $sig['php_only'] ) && ! $is_php ) {
				continue;
			}
			if ( in_array( $sig['sev'], array( 'critical', 'high' ), true ) && preg_match( $sig['rx'], $content ) ) {
				return $sig;
			}
		}
		return null;
	}

	/** PHP source with comments and whitespace removed, for "same code, different formatting" comparisons. */
	public static function php_noise_free( $code ) {
		if ( ! function_exists( 'token_get_all' ) ) {
			return preg_replace( '/\s+/', '', (string) $code );
		}
		$out = '';
		foreach ( @token_get_all( (string) $code ) as $t ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- malformed input must not warn
			if ( is_array( $t ) ) {
				if ( in_array( $t[0], array( T_COMMENT, T_DOC_COMMENT, T_WHITESPACE ), true ) ) {
					continue;
				}
				$out .= $t[1];
			} else {
				$out .= $t;
			}
		}
		return $out;
	}

	private static function list_file() {
		return ITSM_DATA_DIR . '/' . ITSM_Utils::private_name( 'scan-files' ) . '.txt';
	}

	/**
	 * Working list of the files a stage has already proven identical to their WordPress.org original, so the
	 * malware stage does not read them again. Kept as raw 16-byte digests (binary, not a text list of hashes,
	 * which other security scanners rightly treat as suspicious) and deleted as soon as the scan ends.
	 */
	private static function verified_file() {
		return ITSM_DATA_DIR . '/' . ITSM_Utils::private_name( 'scan-verified' ) . '.bin';
	}

	private static function add_verified( array $hex ) {
		$bin = '';
		foreach ( $hex as $h ) {
			if ( preg_match( '/^[a-f0-9]{32}$/', (string) $h ) ) {
				$bin .= pack( 'H*', $h );
			}
		}
		if ( '' !== $bin ) {
			ITSM_Utils::write_private( self::verified_file(), $bin, true );
		}
	}

	/** Digest (hex) => true for every verified file of the running scan. */
	private static function load_verified() {
		$f = self::verified_file();
		if ( ! file_exists( $f ) ) {
			return array();
		}
		$out = array();
		foreach ( str_split( (string) file_get_contents( $f ), 16 ) as $b ) {
			if ( 16 === strlen( $b ) ) {
				$out[ bin2hex( $b ) ] = true;
			}
		}
		return $out;
	}

	/** Removes the working files of a scan (and the text list older releases kept between scans). */
	public static function clear_work_files() {
		foreach ( array( self::verified_file(), self::list_file(), ITSM_DATA_DIR . '/verified-files.txt', ITSM_DATA_DIR . '/scan-files.txt', ITSM_DATA_DIR . '/scan-verified.bin' ) as $f ) {
			if ( file_exists( $f ) ) {
				wp_delete_file( $f );
			}
		}
	}

	/** Which plugin or theme owns a path (for safer actions in the UI). */
	public static function owner_of( $path ) {
		$p = wp_normalize_path( $path );
		$plug_dir = ITSM_Utils::plugins_dir() . '/';
		if ( 0 === strpos( $p, $plug_dir ) ) {
			$slug = strtok( substr( $p, strlen( $plug_dir ) ), '/' );
			$name = $slug;
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( get_plugins() as $file => $d ) {
				if ( dirname( $file ) === $slug ) {
					$name = $d['Name'];
					break;
				}
			}
			return array( 'owner' => $name, 'owner_slug' => $slug, 'owner_type' => 'plugin', 'reinstall' => true, 'fixable' => true );
		}
		$theme_dir = trailingslashit( wp_normalize_path( get_theme_root() ) );
		if ( 0 === strpos( $p, $theme_dir ) ) {
			$slug  = strtok( substr( $p, strlen( $theme_dir ) ), '/' );
			$theme = wp_get_theme( $slug );
			return array( 'owner' => $theme->exists() ? $theme->get( 'Name' ) : $slug, 'owner_slug' => $slug, 'owner_type' => 'theme', 'fixable' => true );
		}
		return array();
	}

	/**
	 * Keeps only log lines written within $max_age seconds. Lines carry PHP's "[18-Oct-2026 11:34:41 UTC]" prefix;
	 * undated continuation lines are kept only while the file itself was modified recently.
	 */
	public static function recent_log_lines( $text, $mtime, $max_age ) {
		$cutoff = time() - $max_age;
		$keep   = array();
		$dated  = false;
		$recent = $mtime >= $cutoff; // for undated lines: follow the previous dated entry, else the file's age
		foreach ( explode( "\n", (string) $text ) as $line ) {
			if ( preg_match( '/^\[(\d{1,2}-[A-Za-z]{3}-\d{4} \d{2}:\d{2}:\d{2})(?: [^\]]*)?\]/', $line, $m ) ) {
				$dated  = true;
				$ts     = strtotime( $m[1] . ' UTC' );
				$recent = false !== $ts && $ts >= $cutoff;
			} elseif ( ! $dated && $mtime < $cutoff ) {
				$recent = false;
			}
			if ( $recent ) {
				$keep[] = $line;
			}
		}
		return trim( implode( "\n", $keep ) );
	}

	private static function tail( $file, $lines ) {
		$size = filesize( $file );
		$data = file_get_contents( $file, false, null, max( 0, $size - 64 * 1024 ) );
		$arr  = explode( "\n", (string) $data );
		return implode( "\n", array_slice( $arr, -$lines ) );
	}

	public static function snippet( $content, $offset, $len = 300 ) {
		if ( ITSM_Repair::holds_secrets( '', $content ) ) {
			/* translators: %d: line number */
			return sprintf( __( '(code not shown: this file holds database credentials or security keys; see line %d)', 'itsmalicious' ), substr_count( substr( $content, 0, max( 0, (int) $offset ) ), "\n" ) + 1 );
		}
		$start = max( 0, $offset - 80 );
		$snip  = substr( $content, $start, $len );
		return ( $start > 0 ? '…' : '' ) . $snip . ( strlen( $content ) > $start + $len ? '…' : '' );
	}

	/**
	 * Returns description of first matching critical/high signature in a file, or ''. An unreadable file or one
	 * over 5 MB also gives '' (not inspected, which is not 'nothing suspicious'): issue() adds that to the finding.
	 */
	public static function quick_scan_hint( $path ) {
		if ( ! is_readable( $path ) || filesize( $path ) > 5 * 1024 * 1024 ) {
			return '';
		}
		$c      = file_get_contents( $path );
		$is_php = (bool) preg_match( '/\.(php|phtml|php\d|phar|inc)$/i', $path );
		foreach ( ITSM_Signatures::file_signatures() as $sig ) {
			if ( ! empty( $sig['high_sensitivity'] ) || ! empty( $sig['uploads_only'] ) || ! empty( $sig['htaccess'] ) ) {
				continue;
			}
			if ( ! empty( $sig['php_only'] ) && ! $is_php ) {
				continue;
			}
			if ( in_array( $sig['sev'], array( 'critical', 'high' ), true ) && preg_match( $sig['rx'], $c, $m, PREG_OFFSET_CAPTURE ) ) {
				return $sig['desc'] . ' — ' . self::snippet( $c, $m[0][1], 160 );
			}
		}
		return '';
	}

	public static function is_protected_path( $path ) {
		$p = wp_normalize_path( $path );
		return in_array( basename( $p ), array( 'wp-config.php', 'index.php', 'wp-load.php', 'wp-settings.php', 'wp-blog-header.php', '.htaccess' ), true ) && 0 === strpos( $p, ITSM_Utils::root_dir() ) && dirname( $p ) === untrailingslashit( ITSM_Utils::root_dir() );
	}

	private static function probe( $rel ) {
		$res = wp_remote_get( home_url( '/' . $rel ), array( 'timeout' => 6, 'redirection' => 0, 'sslverify' => false, 'user-agent' => 'itsMalicious-Scanner/' . ITSM_VERSION, 'limit_response_size' => 64 * 1024 ) );
		if ( is_wp_error( $res ) ) {
			return null;
		}
		return array( (int) wp_remote_retrieve_response_code( $res ), (string) wp_remote_retrieve_body( $res ) );
	}

	private static function is_publicly_reachable( $rel ) {
		$r = self::probe( ltrim( $rel, '/' ) );
		return $r && 200 === $r[0] && strlen( $r[1] ) > 0 && ! preg_match( '/<html|<!doctype/i', substr( $r[1], 0, 200 ) );
	}

	private static function plugin_info( $slug ) {
		$key = 'itsm_pinfo_' . md5( $slug );
		$c   = get_transient( $key );
		if ( false !== $c ) {
			return 'none' === $c ? null : $c;
		}
		$res = wp_remote_get( 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=' . rawurlencode( $slug ) . '&request[fields][sections]=0', array( 'timeout' => 10 ) );
		if ( is_wp_error( $res ) ) {
			return false;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$json = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( 404 === $code && is_array( $json ) && isset( $json['error'] ) ) {
			set_transient( $key, 'none', DAY_IN_SECONDS );
			return null; // WordPress.org says the plugin does not exist (removed or never listed)
		}
		if ( 200 !== $code || ! is_array( $json ) || isset( $json['error'] ) ) {
			return false; // rate limit, outage, blocked network: unknown, never "removed"
		}
		$info = array( 'last_updated' => isset( $json['last_updated'] ) ? $json['last_updated'] : '', 'version' => isset( $json['version'] ) ? $json['version'] : '' );
		set_transient( $key, $info, DAY_IN_SECONDS );
		return $info;
	}

	public static function plugin_checksums( $slug, $version ) {
		$key = 'itsm_pcs_' . md5( $slug . $version );
		$c   = get_transient( $key );
		if ( false !== $c ) {
			return 'none' === $c ? null : $c;
		}
		$res = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', array( 'timeout' => 15 ) );
		if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) ) {
			set_transient( $key, 'none', 6 * HOUR_IN_SECONDS );
			return null;
		}
		$json = json_decode( wp_remote_retrieve_body( $res ), true );
		$sums = isset( $json['files'] ) ? $json['files'] : null;
		set_transient( $key, $sums ? $sums : 'none', DAY_IN_SECONDS );
		return $sums;
	}

	/** Pending updates as one line each (activity report, dashboard). */
	public static function pending_updates() {
		$out = array();
		foreach ( ITSM_Updates::available() as $u ) {
			if ( 'core' === $u['kind'] ) {
				$out[] = 'WordPress ' . $u['new_version'];
			} else {
				$out[] = sprintf( '%s %s → %s', 'plugin' === $u['kind'] ? 'Plugin' : 'Theme', $u['name'], $u['new_version'] );
			}
		}
		return $out;
	}
}
