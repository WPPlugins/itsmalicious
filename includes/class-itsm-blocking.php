<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * Manages the block list (IP, range, country, custom patterns) and lockouts.
 */
class ITSM_Blocking {

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'itsm_blocks';
	}

	/**
	 * Add a block.
	 *
	 * @param string $type   ip | range | country | pattern
	 * @param array  $args   value, pattern_ua, pattern_referer, pattern_hostname, reason, duration (minutes, 0 = permanent)
	 */
	public static function add( $type, array $args ) {
		global $wpdb;
		$duration = isset( $args['duration'] ) ? (int) $args['duration'] : 0;
		$row      = array(
			'block_type'       => sanitize_key( $type ),
			'value'            => isset( $args['value'] ) ? sanitize_text_field( $args['value'] ) : '',
			'pattern_ua'       => isset( $args['pattern_ua'] ) ? sanitize_text_field( $args['pattern_ua'] ) : null,
			'pattern_referer'  => isset( $args['pattern_referer'] ) ? sanitize_text_field( $args['pattern_referer'] ) : null,
			'pattern_hostname' => isset( $args['pattern_hostname'] ) ? sanitize_text_field( $args['pattern_hostname'] ) : null,
			'reason'           => isset( $args['reason'] ) ? sanitize_text_field( $args['reason'] ) : '',
			'auto'             => empty( $args['auto'] ) ? 0 : 1,
			'permanent'        => $duration > 0 ? 0 : 1,
			'expires_at'       => $duration > 0 ? gmdate( 'Y-m-d H:i:s', time() + $duration * 60 ) : null,
			'created_at'       => ITSM_Utils::now(),
		);
		// Never auto-block the site's own server or an administrator's current address.
		if ( ! empty( $args['auto'] ) && 'ip' === $type && ( ITSM_Utils::is_own_server_ip( $row['value'] ) || ITSM_Utils::is_admin_request() || ITSM_Utils::ip_in_list( $row['value'], ITSM_Options::lines( 'allowlisted_ips' ) ) ) ) {
			ITSM_Utils::log( 'block_skipped', sprintf( '%s not auto-blocked (%s): own server or administrator', $row['value'], $row['reason'] ) );
			return 0;
		}
		// Avoid duplicates for IP blocks.
		if ( 'ip' === $type ) {
			$existing = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}itsm_blocks WHERE block_type = 'ip' AND value = %s", $row['value'] ) ); // phpcs:ignore
			if ( $existing ) {
				$wpdb->update( self::table(), array( 'expires_at' => $row['expires_at'], 'permanent' => $row['permanent'], 'reason' => $row['reason'] ), array( 'id' => $existing ) );
				self::invalidate();
				return (int) $existing;
			}
		}
		$wpdb->insert( self::table(), $row );
		self::invalidate();
		ITSM_Utils::log( 'block_added', sprintf( '%s block: %s (%s)', $type, $row['value'], $row['reason'] ) );
		return (int) $wpdb->insert_id;
	}

	public static function remove( $id ) {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'id' => (int) $id ) );
		self::invalidate();
	}

	public static function remove_ip( $ip ) {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'block_type' => 'ip', 'value' => $ip ) );
		$wpdb->delete( $wpdb->prefix . 'itsm_lockouts', array( 'ip' => $ip ) );
		self::invalidate();
	}

	public static function all( $type = null ) {
		global $wpdb;
		if ( $type ) {
			return $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_blocks WHERE (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) AND block_type = %s ORDER BY created_at DESC", $type ) );
		}
		return $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}itsm_blocks WHERE (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ORDER BY created_at DESC" );
	}

	public static function purge_expired() {
		global $wpdb;
		$wpdb->query( "DELETE FROM {$wpdb->prefix}itsm_blocks WHERE expires_at IS NOT NULL AND expires_at < UTC_TIMESTAMP()" ); // phpcs:ignore
		$wpdb->query( "DELETE FROM {$wpdb->prefix}itsm_lockouts WHERE expires_at < UTC_TIMESTAMP()" ); // phpcs:ignore
		self::invalidate();
	}

	public static function invalidate() {
		delete_transient( 'itsm_blocklist' );
	}

	/** Cached compiled list for the runtime check. */
	public static function compiled() {
		$c = get_transient( 'itsm_blocklist' );
		if ( is_array( $c ) ) {
			return $c;
		}
		$c = array( 'ip' => array(), 'pattern' => array() );
		foreach ( self::all() as $b ) {
			if ( 'ip' === $b->block_type || 'range' === $b->block_type ) {
				$c['ip'][] = array( 'id' => $b->id, 'v' => $b->value, 'reason' => $b->reason, 'auto' => ! empty( $b->auto ) ? 1 : 0 );
			} elseif ( 'pattern' === $b->block_type ) {
				$c['pattern'][] = array( 'id' => $b->id, 'ip' => $b->value, 'ua' => $b->pattern_ua, 'ref' => $b->pattern_referer, 'host' => $b->pattern_hostname, 'reason' => $b->reason );
			}
		}
		set_transient( 'itsm_blocklist', $c, HOUR_IN_SECONDS );
		return $c;
	}

	/**
	 * Returns a block reason string if the current request matches a block, else null.
	 */
	public static function match_request( $ip, $skip_auto = false ) {
		$c  = self::compiled();
		$ua = ITSM_Utils::user_agent();
		$rf = ITSM_Utils::referer();

		foreach ( $c['ip'] as $b ) {
			if ( $skip_auto && ! empty( $b['auto'] ) ) {
				continue;
			}
			if ( ITSM_Utils::ip_matches( $ip, $b['v'] ) ) {
				self::hit( $b['id'] );
				return $b['reason'] ? $b['reason'] : __( 'Blocked by site administrator', 'itsmalicious' );
			}
		}
		foreach ( $c['pattern'] as $b ) {
			$matched = false;
			$any     = false;
			if ( ! empty( $b['ip'] ) ) {
				$any = true;
				if ( ! ITSM_Utils::ip_matches( $ip, $b['ip'] ) ) {
					continue;
				}
				$matched = true;
			}
			if ( ! empty( $b['ua'] ) ) {
				$any = true;
				if ( ! self::wild( $b['ua'], $ua ) ) {
					continue;
				}
				$matched = true;
			}
			if ( ! empty( $b['ref'] ) ) {
				$any = true;
				if ( ! self::wild( $b['ref'], $rf ) ) {
					continue;
				}
				$matched = true;
			}
			if ( ! empty( $b['host'] ) ) {
				$any  = true;
				$host = gethostbyaddr( $ip );
				if ( ! $host || ! self::wild( $b['host'], $host ) ) {
					continue;
				}
				$matched = true;
			}
			if ( $any && $matched ) {
				self::hit( $b['id'] );
				return $b['reason'] ? $b['reason'] : __( 'Blocked by custom pattern', 'itsmalicious' );
			}
		}
		return null;
	}

	public static function wild( $pattern, $subject ) {
		$regex = '/^' . str_replace( '\*', '.*', preg_quote( $pattern, '/' ) ) . '$/i';
		return (bool) preg_match( $regex, $subject );
	}

	private static function hit( $id ) {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->prefix}itsm_blocks SET hit_count = hit_count + 1, last_hit = %s WHERE id = %d", ITSM_Utils::now(), $id ) ); // phpcs:ignore
	}

	/* ------------ Lockouts (brute force) ------------ */

	public static function lockout( $ip, $reason, $minutes ) {
		global $wpdb;
		$wpdb->insert(
			$wpdb->prefix . 'itsm_lockouts',
			array(
				'ip'         => $ip,
				'reason'     => $reason,
				'locked_at'  => ITSM_Utils::now(),
				'expires_at' => gmdate( 'Y-m-d H:i:s', time() + $minutes * 60 ),
			)
		);
		ITSM_Utils::log( 'lockout', "$ip: $reason" );
		ITSM_Notify::lockout( $ip, $reason, $minutes );
	}

	public static function is_locked_out( $ip ) {
		global $wpdb;
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}itsm_lockouts WHERE ip = %s AND expires_at > UTC_TIMESTAMP() LIMIT 1", $ip ) ); // phpcs:ignore
	}

	public static function lockouts() {
		global $wpdb;
		return $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}itsm_lockouts WHERE expires_at > UTC_TIMESTAMP() ORDER BY locked_at DESC" ); // phpcs:ignore
	}

	public static function unlock( $ip ) {
		global $wpdb;
		$wpdb->delete( $wpdb->prefix . 'itsm_lockouts', array( 'ip' => $ip ) );
	}

	/* ------------ Allowlist ------------ */

	public static function is_allowlisted( $ip ) {
		if ( ITSM_Utils::ip_in_list( $ip, ITSM_Options::lines( 'allowlisted_ips' ) ) ) {
			return true;
		}
		if ( ITSM_Utils::is_own_server_ip( $ip ) ) {
			return true; // loopback requests from cron, the scanner and page builders
		}
		foreach ( (array) ITSM_Options::get( 'allowlist_services', array() ) as $svc ) {
			if ( ITSM_Utils::ip_in_list( $ip, ITSM_Utils::service_ranges( $svc ) ) ) {
				return true;
			}
		}
		return false;
	}
}
