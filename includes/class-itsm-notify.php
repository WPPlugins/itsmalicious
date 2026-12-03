<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Email alerts with hourly throttling. */
class ITSM_Notify {

	private static function recipients() {
		$raw = ITSM_Options::get( 'alert_email' );
		$out = array();
		foreach ( preg_split( '/[\s,;]+/', (string) $raw ) as $e ) {
			if ( is_email( $e ) ) {
				$out[] = $e;
			}
		}
		return $out ? $out : array( get_option( 'admin_email' ) );
	}

	private static function send( $subject, $body, $priority = 'normal' ) {
		$max   = (int) ITSM_Options::get( 'alert_max_per_hour', 10 );
		$count = (int) get_transient( 'itsm_alerts_hour' );
		if ( $max > 0 && $count >= $max && 'critical' !== $priority ) {
			return false;
		}
		set_transient( 'itsm_alerts_hour', $count + 1, HOUR_IN_SECONDS );
		$site  = wp_parse_url( home_url(), PHP_URL_HOST );
		$body .= "\n\n--\n" . sprintf( /* translators: %1$s: site URL */ __( 'This alert was sent by itsMalicious on %s.', 'itsmalicious' ), home_url() ) . "\n" . admin_url( 'admin.php?page=itsmalicious' );
		return wp_mail( self::recipients(), '[itsMalicious] ' . $site . ': ' . $subject, $body );
	}

	public static function critical( $subject, $body ) {
		ITSM_Utils::log( 'alert_critical', $subject );
		if ( ITSM_Options::get( 'alert_on_critical' ) ) {
			self::send( __( 'CRITICAL', 'itsmalicious' ) . ' - ' . $subject, $body, 'critical' );
		}
	}

	public static function warning( $subject, $body ) {
		if ( ITSM_Options::get( 'alert_on_warning' ) ) {
			self::send( $subject, $body );
		}
	}

	public static function blocked( $ip, $reason ) {
		if ( get_transient( 'itsm_blocknotice_' . md5( $ip ) ) ) {
			return;
		}
		set_transient( 'itsm_blocknotice_' . md5( $ip ), 1, HOUR_IN_SECONDS );
		self::send( __( 'IP address blocked', 'itsmalicious' ), sprintf( __( "The IP address %1\$s was blocked.\nReason: %2\$s\nURL: %3\$s\nUser agent: %4\$s", 'itsmalicious' ), $ip, $reason, ITSM_Traffic::redact_url( ITSM_Utils::request_uri() ), ITSM_Utils::user_agent() ) );
	}

	public static function lockout( $ip, $reason, $minutes ) {
		if ( ! ITSM_Options::get( 'alert_on_lockout' ) ) {
			return;
		}
		self::send( __( 'User locked out from signing in', 'itsmalicious' ), sprintf( __( "A user with IP address %1\$s has been locked out for %2\$d minutes.\nReason: %3\$s\nUser agent: %4\$s", 'itsmalicious' ), $ip, $minutes, $reason, ITSM_Utils::user_agent() ) );
	}

	public static function admin_login( $user, $ip ) {
		self::send( __( 'Administrator signed in', 'itsmalicious' ), sprintf( __( "User \"%1\$s\" (administrator) signed in.\nIP: %2\$s\nTime: %3\$s\nUser agent: %4\$s", 'itsmalicious' ), $user->user_login, $ip, current_time( 'mysql' ), ITSM_Utils::user_agent() ) );
	}

	public static function user_login( $user, $ip ) {
		self::send( __( 'User signed in', 'itsmalicious' ), sprintf( __( "User \"%1\$s\" signed in.\nIP: %2\$s\nTime: %3\$s", 'itsmalicious' ), $user->user_login, $ip, current_time( 'mysql' ) ) );
	}

	public static function lost_password( $user, $ip ) {
		self::send( __( 'Password reset requested for administrator', 'itsmalicious' ), sprintf( __( "A password reset was requested for administrator \"%1\$s\" from IP %2\$s.", 'itsmalicious' ), $user->user_login, $ip ) );
	}

	public static function breached_password( $user ) {
		if ( ITSM_Options::get( 'alert_on_breached_password' ) ) {
			self::send( __( 'Login blocked: breached password', 'itsmalicious' ), sprintf( /* translators: %1$s: user login name */ __( 'User "%s" tried to sign in with a password found in a public data breach. The login was refused and the user was asked to reset the password.', 'itsmalicious' ), $user->user_login ) );
		}
	}

	public static function scan_complete( $summary ) {
		$critical = isset( $summary['critical'] ) ? (int) $summary['critical'] : 0;
		$high     = isset( $summary['high'] ) ? (int) $summary['high'] : 0;
		$total    = isset( $summary['total'] ) ? (int) $summary['total'] : 0;
		if ( $critical > 0 && ITSM_Options::get( 'alert_on_critical' ) ) {
			$lines = array();
			foreach ( ITSM_Issues::all( array( 'status' => 'new', 'limit' => (int) ITSM_Options::get( 'scan_max_issues_email', 500 ) ) ) as $i ) {
				$lines[] = '[' . strtoupper( $i->severity ) . '] ' . $i->title;
			}
			self::send( sprintf( /* translators: %1$d: number of critical issues */ __( 'Scan found %d critical issue(s)', 'itsmalicious' ), $critical ), sprintf( __( "The scan finished with %1\$d issue(s), %2\$d critical and %3\$d high.\n\n%4\$s", 'itsmalicious' ), $total, $critical, $high, implode( "\n", $lines ) ), 'critical' );
			return;
		}
		if ( ( $total > 0 && ITSM_Options::get( 'alert_on_warning' ) ) || ITSM_Options::get( 'alert_on_scan_complete' ) ) {
			self::send( __( 'Scan complete', 'itsmalicious' ), sprintf( /* translators: %1$d: Issues found number */ __( 'The scan finished. Issues found: %d. Review them in the itsMalicious dashboard.', 'itsmalicious' ), $total ) );
		}
	}

	public static function activity_report() {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - ( 'daily' === ITSM_Options::get( 'activity_report_interval' ) ? DAY_IN_SECONDS : WEEK_IN_SECONDS ) );
		$p     = $wpdb->prefix . 'itsm_';
		$blocked  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s", $since ) ); // phpcs:ignore
		$lockouts = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_lockouts WHERE locked_at > %s", $since ) ); // phpcs:ignore
		$failed   = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_login_attempts WHERE success = 0 AND created_at > %s", $since ) ); // phpcs:ignore
		$top      = $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) c FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s GROUP BY ip ORDER BY c DESC LIMIT 10", $since ) ); // phpcs:ignore
		$issues   = ITSM_Issues::counts();
		$lines    = array(
			sprintf( /* translators: %1$d: Blocked requests number */ __( 'Blocked requests: %d', 'itsmalicious' ), $blocked ),
			sprintf( /* translators: %1$d: Login lockouts number */ __( 'Login lockouts: %d', 'itsmalicious' ), $lockouts ),
			sprintf( /* translators: %1$d: Failed logins number */ __( 'Failed logins: %d', 'itsmalicious' ), $failed ),
			sprintf( /* translators: %1$d: scan issues number, %2$d: d critical number */ __( 'Open scan issues: %1$d (critical %2$d)', 'itsmalicious' ), $issues['new'], $issues['critical'] ),
			'',
			__( 'Top blocked IPs:', 'itsmalicious' ),
		);
		foreach ( $top as $t ) {
			$lines[] = '  ' . $t->ip . ' (' . $t->c . ')';
		}
		$updates = ITSM_Scanner::pending_updates();
		if ( $updates ) {
			$lines[] = '';
			$lines[] = __( 'Updates available:', 'itsmalicious' );
			foreach ( $updates as $u ) {
				$lines[] = '  ' . $u;
			}
		}
		self::send( __( 'Activity report', 'itsmalicious' ), implode( "\n", $lines ) );
	}

	public static function update_available( $items ) {
		if ( ITSM_Options::get( 'alert_on_update' ) && $items ) {
			$key = md5( wp_json_encode( $items ) );
			if ( get_transient( 'itsm_upd_' . $key ) ) {
				return;
			}
			set_transient( 'itsm_upd_' . $key, 1, 3 * DAY_IN_SECONDS );
			self::send( __( 'Updates available', 'itsmalicious' ), __( 'The following updates are available:', 'itsmalicious' ) . "\n" . implode( "\n", $items ) );
		}
	}
}
