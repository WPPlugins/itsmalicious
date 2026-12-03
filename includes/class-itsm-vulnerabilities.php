<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Vulnerability lookups for installed plugins / themes / core via the free WPVulnerability API
 * (https://www.wpvulnerability.com). Only slugs and versions are sent. Results are cached 12h.
 */
class ITSM_Vulnerabilities {

	const API = 'https://www.wpvulnerability.net/';

	/**
	 * Vulnerabilities that affect $version: a list (empty = the database lists none), or null when that is
	 * not known (nothing cached and no network allowed, or the lookup failed). Null is never 'no vulnerabilities'.
	 */
	public static function lookup( $kind, $slug, $version, $fetch = true ) {
		$matches = array();
		$data    = self::feed( $kind, $slug, $fetch );
		if ( null === $data ) {
			return null; // not cached / lookup failed: the caller leaves things as they are
		}
		foreach ( (array) $data as $v ) {
			if ( self::version_affected( $version, isset( $v['operator'] ) ? $v['operator'] : array() ) ) {
				$matches[] = self::describe( $v );
			}
		}
		return $matches;
	}

	/**
	 * One summary for every vulnerability that affects an item: the worst severity, the lowest version that
	 * fixes all of them ('' when one of them has no fix yet) and one line per vulnerability for the details.
	 */
	public static function summarise( array $vulns ) {
		$rank  = array( 'critical' => 4, 'high' => 3, 'medium' => 2, 'low' => 1 );
		$worst = 'low';
		$fixed = '';
		$open  = false;
		$lines = array();
		foreach ( $vulns as $v ) {
			if ( ( isset( $rank[ $v['severity'] ] ) ? $rank[ $v['severity'] ] : 0 ) > $rank[ $worst ] ) {
				$worst = $v['severity'];
			}
			if ( '' === (string) $v['fixed_in'] ) {
				$open = true;
			} elseif ( '' === $fixed || version_compare( (string) $v['fixed_in'], $fixed, '>' ) ) {
				$fixed = (string) $v['fixed_in'];
			}
			$title = wp_strip_all_tags( html_entity_decode( (string) $v['title'], ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
			$line  = '• ' . $title . ' (' . strtoupper( (string) $v['severity'] ) . ( '' !== (string) $v['cve'] ? ', ' . $v['cve'] : '' ) . ')';
			/* translators: %s: version number */
			$line .= ' — ' . ( '' !== (string) $v['fixed_in'] ? sprintf( __( 'fixed in %s', 'itsmalicious' ), $v['fixed_in'] ) : __( 'no fixed version yet', 'itsmalicious' ) );
			if ( '' !== (string) $v['link'] ) {
				$line .= "\n  " . $v['link'];
			}
			$lines[] = $line;
		}
		return array( 'severity' => $worst, 'fixed_in' => $fixed, 'unfixed' => $open, 'count' => count( $vulns ), 'lines' => $lines );
	}

	/** Title and details of a grouped vulnerability finding. */
	public static function describe_group( $kind, $name, $installed, array $g ) {
		if ( '' !== $g['fixed_in'] && ! $g['unfixed'] ) {
			/* translators: 1: "plugin" or "theme", 2: its name, 3: number of vulnerabilities, 4: version that fixes them */
			$title = sprintf( _n( 'The %1$s "%2$s" has %3$d known vulnerability — update to version %4$s', 'The %1$s "%2$s" has %3$d known vulnerabilities — update to version %4$s', $g['count'], 'itsmalicious' ), $kind, $name, $g['count'], $g['fixed_in'] );
		} else {
			/* translators: 1: "plugin" or "theme", 2: its name, 3: number of vulnerabilities */
			$title = sprintf( _n( 'The %1$s "%2$s" has %3$d known vulnerability without a fixed release yet', 'The %1$s "%2$s" has %3$d known vulnerabilities, not all of them fixed yet', $g['count'], 'itsmalicious' ), $kind, $name, $g['count'] );
		}
		/* translators: %s: version number */
		$details = sprintf( __( 'Installed version: %s', 'itsmalicious' ), $installed ) . "\n\n" . implode( "\n", $g['lines'] );
		return array( 'title' => $title, 'details' => $details );
	}

	/**
	 * Whether the vulnerability behind an issue (matched by its signature) still affects $version.
	 * Returns the vulnerability when it does, false when it no longer does, and null when that cannot
	 * be told: nothing cached and $fetch is false, an empty list (which is also what a failed lookup
	 * leaves behind, so it must not clear a reported vulnerability), or the entry is no longer listed.
	 */
	public static function recheck( $kind, $slug, $version, $signature, $fetch = false ) {
		$data = self::feed( $kind, $slug, $fetch );
		if ( ! $data ) {
			return null;
		}
		foreach ( $data as $v ) {
			$name = isset( $v['name'] ) ? $v['name'] : __( 'Vulnerability', 'itsmalicious' );
			// Same signature ITSM_Issues::add() gives the issue the scanner files for this entry.
			if ( md5( 'vulnerability|vuln:' . $kind . ':' . $slug . ':' . md5( $name ) ) === $signature ) {
				return self::version_affected( $version, isset( $v['operator'] ) ? $v['operator'] : array() ) ? self::describe( $v ) : false;
			}
		}
		return null;
	}

	/**
	 * Raw vulnerability list for one item, cached 12 h. Null when it is not known: not cached and $fetch is
	 * false, or the lookup failed (timeout, WP_Error, 429, 5xx, unreadable body). A failure is remembered for
	 * ten minutes as the marker 'error', never as an empty list.
	 */
	private static function feed( $kind, $slug, $fetch ) {
		$key  = 'itsm_vuln_' . md5( $kind . $slug );
		$data = get_transient( $key );
		if ( false !== $data || ! $fetch ) {
			return is_array( $data ) ? $data : null;
		}
		$res = wp_remote_get( self::API . $kind . '/' . rawurlencode( $slug ), array( 'timeout' => 8, 'user-agent' => 'itsMalicious/' . ITSM_VERSION ) );
		if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) ) {
			set_transient( $key, 'error', 10 * MINUTE_IN_SECONDS );
			return null;
		}
		$json = json_decode( wp_remote_retrieve_body( $res ), true );
		// A well-formed answer carries a 'data' record (or reports error 0 with no data for an item it does not list).
		$answered = is_array( $json ) && ( ( isset( $json['data'] ) && is_array( $json['data'] ) ) || ( array_key_exists( 'data', $json ) && isset( $json['error'] ) && 0 === (int) $json['error'] ) );
		if ( ! $answered ) {
			set_transient( $key, 'error', 10 * MINUTE_IN_SECONDS );
			return null;
		}
		$data = isset( $json['data']['vulnerability'] ) && is_array( $json['data']['vulnerability'] ) ? $json['data']['vulnerability'] : array();
		set_transient( $key, $data, 12 * HOUR_IN_SECONDS );
		return $data;
	}

	private static function describe( array $v ) {
		$op = isset( $v['operator'] ) ? $v['operator'] : array();
		return array(
			'title'    => isset( $v['name'] ) ? $v['name'] : __( 'Vulnerability', 'itsmalicious' ),
			'severity' => self::severity_from( $v ),
			'cve'      => isset( $v['source'][0]['id'] ) ? $v['source'][0]['id'] : '',
			'link'     => isset( $v['source'][0]['link'] ) ? $v['source'][0]['link'] : '',
			'fixed_in' => isset( $op['max_version'] ) && empty( $op['max_operator'] ) ? '' : ( isset( $op['max_version'] ) ? $op['max_version'] : '' ),
		);
	}

	private static function version_affected( $version, $op ) {
		if ( empty( $op ) ) {
			return true;
		}
		$ok = true;
		if ( isset( $op['min_version'] ) && '' !== $op['min_version'] ) {
			$ok = $ok && version_compare( $version, $op['min_version'], isset( $op['min_operator'] ) ? $op['min_operator'] : '>=' );
		}
		if ( isset( $op['max_version'] ) && '' !== $op['max_version'] ) {
			$ok = $ok && version_compare( $version, $op['max_version'], isset( $op['max_operator'] ) ? $op['max_operator'] : '<=' );
		}
		if ( ! empty( $op['unfixed'] ) ) {
			return $ok;
		}
		return $ok;
	}

	private static function severity_from( $v ) {
		$score = 0;
		if ( isset( $v['impact']['cvss']['score'] ) ) {
			$score = (float) $v['impact']['cvss']['score'];
		}
		if ( $score >= 9 ) {
			return 'critical';
		}
		if ( $score >= 7 ) {
			return 'high';
		}
		if ( $score >= 4 ) {
			return 'medium';
		}
		return $score > 0 ? 'low' : 'high';
	}

	public static function refresh_cache() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_itsm_vuln_' ) . '%', $wpdb->esc_like( '_transient_timeout_itsm_vuln_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- clears this plugin's own vulnerability transients
	}
}
