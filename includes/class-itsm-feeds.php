<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Real-time threat feeds: malware signatures, IP blocklist and firewall rules from itsmalicious.com.
 *
 * Hourly cron `itsm_feeds` fetches the three feeds (signatures incrementally via `since`),
 * stores them in the options `itsm_feed_signatures`, `itsm_feed_ips` and `itsm_feed_waf_rules`, and
 * hands them to the plugin through `itsm_extra_signatures`, `itsm_extra_blocked_ips` and
 * `itsm_extra_waf_rules`. Everything coming from the feed is validated before it is stored, so a bad
 * regex or a malformed CIDR can never reach the scanner or the firewall.
 */
class ITSM_Feeds {

	const CRON    = 'itsm_feeds';
	const OPT_SIG = 'itsm_feed_signatures';
	const OPT_IPS = 'itsm_feed_ips';
	const OPT_WAF = 'itsm_feed_waf_rules';
	const STATUS  = 'itsm_feed_status';

	const STALE_AFTER       = 48 * HOUR_IN_SECONDS;
	const FULL_RESYNC_AFTER = 7 * DAY_IN_SECONDS;

	const MAX_SIGNATURES = 5000;
	const MAX_DOMAINS    = 20000;
	const MAX_IPS        = 20000;
	const MAX_RULES      = 2000;
	const MAX_REGEX_LEN  = 4000;
	const DOMAIN_CHUNK   = 150;

	private static $instance = null;
	private static $ips_cache = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/** Attached while the plugin file loads (the firewall reads the IP filter very early). */
	public function boot() {
		add_filter( 'itsm_extra_signatures', array( __CLASS__, 'extra_signatures' ) );
		add_filter( 'itsm_extra_blocked_ips', array( __CLASS__, 'extra_blocked_ips' ) );
		add_filter( 'itsm_extra_waf_rules', array( __CLASS__, 'extra_waf_rules' ) );
	}

	/** Attached on plugins_loaded, only while the site is registered and the feeds toggle is on. */
	public function boot_active() {
		add_action( self::CRON, array( $this, 'cron' ) );
		add_action( 'admin_init', array( __CLASS__, 'schedule_for_admin' ) );
		if ( wp_doing_cron() ) {
			self::schedule();
		}
	}

	/* ------------------------------- scheduling ------------------------------- */

	/** Makes sure the hourly feed event exists; checked on the dashboard of an administrator only. */
	public static function schedule_for_admin() {
		if ( ! wp_doing_ajax() && current_user_can( ITSM_Admin::CAP ) ) {
			self::schedule();
		}
	}

	public static function schedule( $fetch_soon = false ) {
		if ( ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::CRON );
			$fetch_soon = true;
		}
		$st = self::status_raw();
		if ( ( true === $fetch_soon || empty( $st['last_attempt'] ) ) && ! wp_next_scheduled( self::CRON, array( 'now' ) ) ) {
			wp_schedule_single_event( time() + 20, self::CRON, array( 'now' ) );
		}
	}

	public static function unschedule() {
		wp_clear_scheduled_hook( self::CRON );
		wp_clear_scheduled_hook( self::CRON, array( 'now' ) );
	}

	public function cron() {
		if ( ! ITSM_Services::feeds_active() ) {
			return;
		}
		$this->refresh();
	}

	/* --------------------------------- fetch --------------------------------- */

	/**
	 * Fetch the three feeds. Returns true when every feed answered.
	 */
	public function refresh( $force_full = false ) {
		$st                 = self::status_raw();
		$st['last_attempt'] = time();
		$errors             = array();

		$r = $this->refresh_signatures( $force_full );
		if ( is_wp_error( $r ) ) {
			$errors[] = $r;
		}
		$r = $this->refresh_ips();
		if ( is_wp_error( $r ) ) {
			$errors[] = $r;
		}
		$r = $this->refresh_waf_rules();
		if ( is_wp_error( $r ) ) {
			$errors[] = $r;
		}

		if ( $errors ) {
			$first              = $errors[0];
			$st['last_error']   = $first->get_error_message();
			$st['last_code']    = $first->get_error_code();
		} else {
			$st['last_success'] = time();
			$st['last_error']   = '';
			$st['last_code']    = '';
		}
		update_option( self::STATUS, $st, false );
		return empty( $errors );
	}

	private function refresh_signatures( $force_full = false ) {
		$store = self::signature_store();
		$since = (int) $store['updated_at'];
		if ( $force_full || ! $since || empty( $store['fetched_at'] ) || ( time() - (int) $store['fetched_at'] ) > self::FULL_RESYNC_AFTER ) {
			$since = 0; // periodic full resync keeps the local copy honest
		}
		$res = ITSM_Api::get( 'feed/signatures', $since ? array( 'since' => $since ) : array() );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$store               = self::merge_signatures( $store, $res, $since > 0 );
		$store['fetched_at'] = time();
		update_option( self::OPT_SIG, $store, false );
		return true;
	}

	private function refresh_ips() {
		$res = ITSM_Api::get( 'feed/ips' );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$store               = self::normalize_ips( $res );
		$store['fetched_at'] = time();
		update_option( self::OPT_IPS, $store ); // autoloaded: the firewall reads it on every request
		self::$ips_cache = null;
		return true;
	}

	private function refresh_waf_rules() {
		$res = ITSM_Api::get( 'feed/waf-rules' );
		if ( is_wp_error( $res ) ) {
			return $res;
		}
		$store               = self::normalize_waf_rules( $res );
		$store['fetched_at'] = time();
		update_option( self::OPT_WAF, $store ); // autoloaded: the WAF reads it on every request
		return true;
	}

	/* --------------------------- normalisation (pure) --------------------------- */

	public static function signature_store() {
		$s = get_option( self::OPT_SIG, array() );
		$s = is_array( $s ) ? $s : array();
		return array_merge( array( 'version' => '', 'updated_at' => 0, 'fetched_at' => 0, 'signatures' => array(), 'malicious_domains' => array() ), $s );
	}

	/**
	 * Merge a feed/signatures response into the stored set.
	 *
	 * Full response (no `since`): replaces signatures and domains. Incremental: upserts `signatures`
	 * by id, drops `removed_ids`, and adds `malicious_domains` to the known list.
	 */
	public static function merge_signatures( array $store, array $res, $incremental ) {
		$store = array_merge( array( 'version' => '', 'updated_at' => 0, 'fetched_at' => 0, 'signatures' => array(), 'malicious_domains' => array() ), $store );
		if ( ! $incremental ) {
			$store['signatures']        = array();
			$store['malicious_domains'] = array();
		}
		$sigs = is_array( $store['signatures'] ) ? $store['signatures'] : array();
		foreach ( isset( $res['signatures'] ) && is_array( $res['signatures'] ) ? $res['signatures'] : array() as $raw ) {
			$sig = self::normalize_signature( $raw );
			if ( $sig ) {
				$sigs[ $sig['id'] ] = $sig;
			}
		}
		foreach ( isset( $res['removed_ids'] ) && is_array( $res['removed_ids'] ) ? $res['removed_ids'] : array() as $rid ) {
			$rid = self::clean_id( $rid );
			if ( '' !== $rid ) {
				unset( $sigs[ $rid ] );
			}
		}
		if ( count( $sigs ) > self::MAX_SIGNATURES ) {
			$sigs = array_slice( $sigs, -self::MAX_SIGNATURES, null, true );
		}
		$domains = is_array( $store['malicious_domains'] ) ? $store['malicious_domains'] : array();
		foreach ( isset( $res['malicious_domains'] ) && is_array( $res['malicious_domains'] ) ? $res['malicious_domains'] : array() as $d ) {
			$d = self::clean_domain( $d );
			if ( '' !== $d ) {
				$domains[] = $d;
			}
		}
		$domains = array_values( array_unique( $domains ) );
		if ( count( $domains ) > self::MAX_DOMAINS ) {
			$domains = array_slice( $domains, -self::MAX_DOMAINS );
		}
		$store['signatures']        = $sigs;
		$store['malicious_domains'] = $domains;
		if ( isset( $res['version'] ) && is_scalar( $res['version'] ) ) {
			$store['version'] = substr( (string) $res['version'], 0, 40 );
		}
		if ( isset( $res['updated_at'] ) ) {
			$store['updated_at'] = self::to_timestamp( $res['updated_at'] );
		}
		return $store;
	}

	/** One feed signature → {id, sev, desc, rx, type} or null when it is unusable. */
	public static function normalize_signature( $raw ) {
		if ( ! is_array( $raw ) ) {
			return null;
		}
		$id = isset( $raw['id'] ) ? self::clean_id( $raw['id'] ) : '';
		$rx = isset( $raw['rx'] ) && is_string( $raw['rx'] ) ? $raw['rx'] : '';
		if ( '' === $id || ! self::valid_regex( $rx ) ) {
			return null;
		}
		$sev = isset( $raw['sev'] ) && is_string( $raw['sev'] ) ? strtolower( $raw['sev'] ) : 'medium';
		if ( ! in_array( $sev, array( 'critical', 'high', 'medium', 'low', 'info' ), true ) ) {
			$sev = 'medium';
		}
		$type = isset( $raw['type'] ) && is_string( $raw['type'] ) ? strtolower( $raw['type'] ) : 'file';
		if ( ! in_array( $type, array( 'file', 'content', 'js' ), true ) ) {
			$type = 'file';
		}
		$desc = isset( $raw['desc'] ) && is_scalar( $raw['desc'] ) ? trim( (string) $raw['desc'] ) : '';
		$desc = preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $desc );
		$desc = mb_substr( $desc ? $desc : __( 'Threat feed signature', 'itsmalicious' ), 0, 200 );
		return array( 'id' => $id, 'sev' => $sev, 'desc' => $desc, 'rx' => $rx, 'type' => $type, 'feed' => true );
	}

	public static function normalize_ips( array $res ) {
		$out = array( 'version' => '', 'updated_at' => 0, 'fetched_at' => 0, 'entries' => array() );
		$now = time();
		foreach ( isset( $res['entries'] ) && is_array( $res['entries'] ) ? $res['entries'] : array() as $e ) {
			if ( ! is_array( $e ) || empty( $e['cidr'] ) || ! is_string( $e['cidr'] ) ) {
				continue;
			}
			$cidr = self::clean_cidr( $e['cidr'] );
			if ( '' === $cidr ) {
				continue;
			}
			$until = isset( $e['until'] ) ? self::to_timestamp( $e['until'] ) : 0;
			if ( $until && $until <= $now ) {
				continue; // already expired
			}
			$reason = isset( $e['reason'] ) && is_scalar( $e['reason'] ) ? mb_substr( preg_replace( '/[\x00-\x1F\x7F]+/', ' ', trim( (string) $e['reason'] ) ), 0, 120 ) : '';
			$out['entries'][] = array( 'cidr' => $cidr, 'reason' => $reason, 'until' => $until );
			if ( count( $out['entries'] ) >= self::MAX_IPS ) {
				break;
			}
		}
		if ( isset( $res['version'] ) && is_scalar( $res['version'] ) ) {
			$out['version'] = substr( (string) $res['version'], 0, 40 );
		}
		if ( isset( $res['updated_at'] ) ) {
			$out['updated_at'] = self::to_timestamp( $res['updated_at'] );
		}
		return $out;
	}

	public static function normalize_waf_rules( array $res ) {
		$out = array( 'version' => '', 'updated_at' => 0, 'fetched_at' => 0, 'rules' => array() );
		foreach ( isset( $res['rules'] ) && is_array( $res['rules'] ) ? $res['rules'] : array() as $r ) {
			if ( ! is_array( $r ) ) {
				continue;
			}
			$id      = isset( $r['id'] ) ? self::clean_id( $r['id'] ) : '';
			$pattern = isset( $r['pattern'] ) && is_string( $r['pattern'] ) ? $r['pattern'] : '';
			if ( '' === $id || ! self::valid_regex( $pattern ) ) {
				continue;
			}
			$target = isset( $r['target'] ) && is_string( $r['target'] ) ? strtolower( $r['target'] ) : 'all';
			if ( ! in_array( $target, array( 'uri', 'query', 'post', 'headers', 'all' ), true ) ) {
				$target = 'all';
			}
			$action = isset( $r['action'] ) && is_string( $r['action'] ) ? strtolower( $r['action'] ) : 'block';
			if ( ! in_array( $action, array( 'block', 'log' ), true ) ) {
				$action = 'block';
			}
			$sev = isset( $r['sev'] ) && is_string( $r['sev'] ) ? strtolower( $r['sev'] ) : 'high';
			if ( ! in_array( $sev, array( 'critical', 'high', 'medium', 'low', 'info' ), true ) ) {
				$sev = 'high';
			}
			$desc = isset( $r['description'] ) && is_scalar( $r['description'] ) ? mb_substr( preg_replace( '/[\x00-\x1F\x7F]+/', ' ', trim( (string) $r['description'] ) ), 0, 200 ) : '';
			$out['rules'][] = array( 'id' => $id, 'sev' => $sev, 'target' => $target, 'pattern' => $pattern, 'action' => $action, 'description' => $desc );
			if ( count( $out['rules'] ) >= self::MAX_RULES ) {
				break;
			}
		}
		if ( isset( $res['version'] ) && is_scalar( $res['version'] ) ) {
			$out['version'] = substr( (string) $res['version'], 0, 40 );
		}
		if ( isset( $res['updated_at'] ) ) {
			$out['updated_at'] = self::to_timestamp( $res['updated_at'] );
		}
		return $out;
	}

	/** A regex is accepted only when PCRE compiles it and it runs cleanly against a sample. */
	public static function valid_regex( $rx ) {
		if ( ! is_string( $rx ) || '' === $rx || strlen( $rx ) > self::MAX_REGEX_LEN ) {
			return false;
		}
		if ( preg_match( '/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $rx ) ) {
			return false;
		}
		// The delimiter must be a non-alphanumeric, non-backslash character and the pattern must close.
		$pairs = array( '(' => ')', '{' => '}', '[' => ']', '<' => '>' );
		$open  = $rx[0];
		$close = isset( $pairs[ $open ] ) ? $pairs[ $open ] : $open;
		if ( ! preg_match( '/^' . preg_quote( $open, '/' ) . '.*' . preg_quote( $close, '/' ) . '[imsxuADSUXJ]*$/s', $rx ) || preg_match( '/^[a-zA-Z0-9\\\\\s]/', $open ) ) {
			return false;
		}
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- compile check of an untrusted pattern
		$ok = @preg_match( $rx, 'itsmalicious sample <?php echo "x"; ?> https://example.com/a.php?x=1' );
		if ( false === $ok || PREG_NO_ERROR !== preg_last_error() ) {
			return false;
		}
		return true;
	}

	public static function clean_id( $id ) {
		if ( ! is_scalar( $id ) ) {
			return '';
		}
		$id = preg_replace( '/[^a-zA-Z0-9._:-]/', '', (string) $id );
		return substr( $id, 0, 80 );
	}

	public static function clean_domain( $d ) {
		if ( ! is_string( $d ) ) {
			return '';
		}
		$d = strtolower( trim( $d, " \t\n\r\0\x0B./" ) );
		if ( '' === $d || strlen( $d ) > 253 || ! preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/', $d ) ) {
			return '';
		}
		return $d;
	}

	/** Accepts a single IP or a CIDR (v4/v6); returns the normalised string or ''. */
	public static function clean_cidr( $cidr ) {
		$cidr = trim( $cidr );
		if ( false === strpos( $cidr, '/' ) ) {
			return filter_var( $cidr, FILTER_VALIDATE_IP ) ? $cidr : '';
		}
		list( $ip, $bits ) = explode( '/', $cidr, 2 );
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || ! preg_match( '/^\d{1,3}$/', $bits ) ) {
			return '';
		}
		$max = filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? 128 : 32;
		if ( (int) $bits > $max ) {
			return '';
		}
		return $ip . '/' . (int) $bits;
	}

	private static function to_timestamp( $v ) {
		if ( is_int( $v ) || is_float( $v ) || ( is_string( $v ) && ctype_digit( $v ) ) ) {
			return (int) $v;
		}
		if ( is_string( $v ) && '' !== $v ) {
			$t = strtotime( $v );
			return $t ? (int) $t : 0;
		}
		return 0;
	}

	/* ------------------------------ filter providers ------------------------------ */

	/**
	 * itsm_extra_signatures: list of {id, sev, desc, rx, type, feed:true}. `type` is file | js | content.
	 * The plugin merges file/js entries into ITSM_Signatures::file_signatures() and the `rx` of
	 * content entries into ITSM_Signatures::malicious_url_patterns(). Feed malicious domains are turned
	 * into generated signatures (ids domains.file.N / domains.content.N) for both uses.
	 */
	public static function extra_signatures( $list ) {
		$list = is_array( $list ) ? $list : array();
		if ( ! ITSM_Services::feeds_active() ) {
			return $list;
		}
		return array_merge( $list, self::signatures() );
	}

	public static function signatures() {
		static $cache = null;
		if ( null !== $cache ) {
			return $cache;
		}
		$store = self::signature_store();
		$out   = array();
		foreach ( (array) $store['signatures'] as $sig ) {
			if ( is_array( $sig ) && isset( $sig['rx'], $sig['id'] ) && self::valid_regex( $sig['rx'] ) ) {
				$out[] = $sig;
			}
		}
		// Generated ids carry no "feed." prefix: the plugin adds it when it merges the list.
		foreach ( self::domain_regexes( (array) $store['malicious_domains'] ) as $i => $rx ) {
			$out[] = array( 'id' => 'domains.file.' . $i, 'sev' => 'critical', 'desc' => __( 'Known malware distribution domain (threat feed)', 'itsmalicious' ), 'rx' => $rx, 'type' => 'file', 'feed' => true );
			$out[] = array( 'id' => 'domains.content.' . $i, 'sev' => 'high', 'desc' => __( 'Link to a known malicious domain (threat feed)', 'itsmalicious' ), 'rx' => $rx, 'type' => 'content', 'feed' => true );
		}
		$cache = $out;
		return $out;
	}

	/** Chunks of domains → one case-insensitive alternation regex each, matching whole host labels. */
	public static function domain_regexes( array $domains ) {
		$out    = array();
		$clean  = array();
		foreach ( $domains as $d ) {
			$d = self::clean_domain( $d );
			if ( '' !== $d ) {
				$clean[] = $d;
			}
		}
		foreach ( array_chunk( array_unique( $clean ), self::DOMAIN_CHUNK ) as $chunk ) {
			$alts = array_map(
				function ( $d ) {
					return preg_quote( $d, '/' );
				},
				$chunk
			);
			// Whole host only: "cdn.evil.example" matches (subdomain of a bad domain), "notevil.example" and "evil.example.com" do not.
			$rx = '/(?<![a-z0-9-])(?:' . implode( '|', $alts ) . ')(?![a-z0-9-]|\.[a-z0-9])/i';
			if ( self::valid_regex( $rx ) ) {
				$out[] = $rx;
			}
		}
		return $out;
	}

	/** itsm_extra_blocked_ips: array of IP / CIDR strings still in force. Blocked requests are logged "Threat feed" by the plugin. */
	public static function extra_blocked_ips( $list ) {
		$list = is_array( $list ) ? $list : array();
		if ( ! ITSM_Services::feeds_active() ) {
			return $list;
		}
		return array_merge( $list, self::blocked_ips() );
	}

	public static function blocked_ips() {
		if ( null !== self::$ips_cache ) {
			return self::$ips_cache;
		}
		$store = get_option( self::OPT_IPS, array() );
		$now   = time();
		$out   = array();
		foreach ( is_array( $store ) && isset( $store['entries'] ) && is_array( $store['entries'] ) ? $store['entries'] : array() as $e ) {
			if ( ! is_array( $e ) || empty( $e['cidr'] ) ) {
				continue;
			}
			if ( ! empty( $e['until'] ) && (int) $e['until'] <= $now ) {
				continue;
			}
			$out[] = $e['cidr'];
		}
		self::$ips_cache = $out;
		return $out;
	}

	/** Reason text for a feed entry matching $ip (for the plugin's log line), '' when unknown. */
	public static function blocked_ip_reason( $ip ) {
		$store = get_option( self::OPT_IPS, array() );
		foreach ( is_array( $store ) && isset( $store['entries'] ) && is_array( $store['entries'] ) ? $store['entries'] : array() as $e ) {
			if ( is_array( $e ) && ! empty( $e['cidr'] ) && class_exists( 'ITSM_Utils' ) && ITSM_Utils::ip_matches( $ip, $e['cidr'] ) ) {
				return isset( $e['reason'] ) ? (string) $e['reason'] : '';
			}
		}
		return '';
	}

	/**
	 * itsm_extra_waf_rules: rule objects {id, sev, target, pattern, action, description} with
	 * target uri | query | post | headers | all and action block | log. The plugin's WAF applies
	 * each one with its target and action (a plain regex string would be treated like a custom rule).
	 */
	public static function extra_waf_rules( $list ) {
		$list = is_array( $list ) ? $list : array();
		if ( ! ITSM_Services::feeds_active() ) {
			return $list;
		}
		return array_merge( $list, self::waf_rules() );
	}

	/** Block-only patterns as plain regex strings, for consumers that only understand custom-rule lines. */
	public static function waf_block_patterns() {
		$out = array();
		foreach ( self::waf_rules() as $r ) {
			if ( 'block' === $r['action'] ) {
				$out[] = $r['pattern'];
			}
		}
		return $out;
	}

	/** Normalised rule objects {id, sev, target, pattern, action, description}. */
	public static function waf_rules() {
		static $cache = null;
		if ( null !== $cache ) {
			return $cache;
		}
		$store = get_option( self::OPT_WAF, array() );
		$out   = array();
		foreach ( is_array( $store ) && isset( $store['rules'] ) && is_array( $store['rules'] ) ? $store['rules'] : array() as $r ) {
			if ( is_array( $r ) && isset( $r['pattern'], $r['action'] ) && self::valid_regex( $r['pattern'] ) ) {
				$out[] = $r;
			}
		}
		$cache = $out;
		return $out;
	}

	/* --------------------------------- status --------------------------------- */

	private static function status_raw() {
		$st = get_option( self::STATUS, array() );
		$st = is_array( $st ) ? $st : array();
		return array_merge( array( 'last_attempt' => 0, 'last_success' => 0, 'last_error' => '', 'last_code' => '' ), $st );
	}

	/**
	 * Feed health for the admin notice and the plugin's status cards:
	 * {signatures:{version,updated_at,fetched_at,count}, ips:{...}, waf_rules:{...}, last_attempt, last_success, last_error, last_code, stale}
	 */
	public static function status() {
		$st   = self::status_raw();
		$sig  = self::signature_store();
		$ips  = get_option( self::OPT_IPS, array() );
		$waf  = get_option( self::OPT_WAF, array() );
		$ips  = is_array( $ips ) ? $ips : array();
		$waf  = is_array( $waf ) ? $waf : array();
		$meta = function ( array $s, $key ) {
			return array(
				'version'    => isset( $s['version'] ) ? (string) $s['version'] : '',
				'updated_at' => isset( $s['updated_at'] ) ? (int) $s['updated_at'] : 0,
				'fetched_at' => isset( $s['fetched_at'] ) ? (int) $s['fetched_at'] : 0,
				'count'      => isset( $s[ $key ] ) && is_array( $s[ $key ] ) ? count( $s[ $key ] ) : 0,
			);
		};
		$sd        = ITSM_Services::data();
		$since     = $st['last_success'] ? $st['last_success'] : (int) $sd['registered_at'];
		$st['stale'] = $since > 0 && ( time() - $since ) > self::STALE_AFTER;
		$st['signatures'] = $meta( $sig, 'signatures' );
		$st['signatures']['domains'] = is_array( $sig['malicious_domains'] ) ? count( $sig['malicious_domains'] ) : 0;
		$st['ips']        = $meta( $ips, 'entries' );
		$st['waf_rules']  = $meta( $waf, 'rules' );
		return $st;
	}
}
