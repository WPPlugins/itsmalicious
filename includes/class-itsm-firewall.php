<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * Runtime firewall: allowlist -> blocklist -> lockouts -> country -> rate limit -> WAF rules.
 */
class ITSM_Firewall {

	private static $instance = null;
	private $ip;
	private $is_404_checked = false;
	/** Search engine crawler claimed by this request's user agent, verified once per request (see crawler_info()). */
	private $crawler = null;

	/** User agents of the search engine crawlers whose identity can be confirmed by reverse DNS (ITSM_Utils::is_verified_crawler()). */
	const CRAWLER_UA = '/\b(Googlebot-Image|Googlebot|AdsBot-Google|Google-InspectionTool|bingbot|Slurp|YandexBot|Baiduspider|DuckDuckBot|Applebot)\b/';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}
		$this->ip = ITSM_Utils::get_ip();
		// Run as early as possible (plugins_loaded priority -100) to protect other plugins.
		add_action( 'plugins_loaded', array( $this, 'inspect' ), -100 );
		add_action( 'init', array( $this, 'inspect_late' ), -1000 );
		add_action( 'template_redirect', array( $this, 'count_404' ), 1 );
		add_filter( 'wp_handle_upload_prefilter', array( $this, 'upload_prefilter' ) );
		add_action( 'send_headers', array( $this, 'security_headers' ) );
		if ( ITSM_Options::get( 'show_signature_footer' ) ) {
			add_action( 'wp_footer', array( $this, 'footer_signature' ) );
			add_action( 'wp_enqueue_scripts', array( $this, 'footer_signature_style' ) );
		}
	}

	public function inspect() {
		if ( defined( 'ITSM_WAF_PREPENDED' ) && ITSM_WAF_PREPENDED ) {
			// The standalone WAF already ran the cheap checks; still run WP-aware ones.
		}
		if ( ITSM_Blocking::is_allowlisted( $this->ip ) ) {
			return;
		}
		if ( $this->is_allowlisted_url() ) {
			return;
		}
		// Administrators with a valid login cookie are never caught by automatic blocks or heuristics,
		// so the site owner cannot be locked out of their own site by a false positive.
		$admin = ITSM_Utils::is_admin_request();

		// 1. Blocks (IP, range, pattern). Manual blocks always apply; automatic ones not to administrators.
		$reason = ITSM_Blocking::match_request( $this->ip, $admin );
		if ( null !== $reason ) {
			$this->block_response( $reason, 'blocked' );
		}
		if ( $admin ) {
			return;
		}

		// 1b. Real-time IP blocklist from a threat feed (`itsm_extra_blocked_ips`, threat feeds): CIDR / IP strings.
		$feed = apply_filters( 'itsm_extra_blocked_ips', array() );
		if ( is_array( $feed ) && $feed && ITSM_Utils::ip_in_list( $this->ip, array_filter( array_map( 'strval', $feed ) ) ) ) {
			$this->block_response( __( 'Threat feed', 'itsmalicious' ), 'blocked' );
		}

		// 2. Brute force lockouts apply to login related endpoints only.
		if ( $this->is_login_request() && ITSM_Blocking::is_locked_out( $this->ip ) ) {
			$this->block_response( __( 'You have been locked out due to too many login attempts.', 'itsmalicious' ), 'lockout' );
		}

		// 3. Immediately block IPs that access specific URLs.
		$this->check_trap_urls();

		// 4. Blank UA + Referer POST.
		if ( ITSM_Options::get( 'waf_block_blank_ua_post' ) && 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) && '' === ITSM_Utils::user_agent() && '' === ITSM_Utils::referer() && ! $this->is_cron_or_api() ) {
			$this->block_response( __( 'POST received with blank user-agent and referer', 'itsmalicious' ), 'blocked' );
		}

		// 5. Fake Googlebot: only when the UA is a real crawler signature AND reverse DNS positively proves the impostor.
		if ( ITSM_Options::get( 'waf_block_fake_googlebot' ) ) {
			$crawler = $this->crawler_info();
			if ( preg_match( '/^(Googlebot-Image|Googlebot|bingbot|AdsBot-Google|Google-InspectionTool)$/', $crawler['name'] ) && false === $crawler['verified'] ) {
				ITSM_Blocking::add( 'ip', array( 'value' => $this->ip, 'reason' => __( 'Fake Google/Bing crawler', 'itsmalicious' ), 'duration' => (int) ITSM_Options::get( 'waf_block_duration', 60 ), 'auto' => 1 ) );
				$this->block_response( __( 'Fake Google crawler automatically blocked', 'itsmalicious' ), 'blocked' );
			}
		}

	}

	/** Checks that need the current user (run at init, after authentication is available). */
	public function inspect_late() {
		if ( ITSM_Blocking::is_allowlisted( $this->ip ) || $this->is_allowlisted_url() || ITSM_Utils::is_admin_request() ) {
			return;
		}
		// 6. Country blocking.
		$this->check_country();

		// 7. Rate limiting.
		$this->rate_limit();

		// 8. WAF rules.
		$this->waf();
	}

	/* ------------------------------------------------------------------ */

	/** A line with only a path exempts the whole URL from the firewall rules. */
	private function is_allowlisted_url() {
		$uri = ITSM_Utils::request_uri();
		foreach ( ITSM_Options::lines( 'waf_allowlisted_urls' ) as $line ) {
			$parts = preg_split( '/\s+/', trim( $line ) );
			if ( isset( $parts[1] ) ) {
				continue; // "path parameter": only that parameter is skipped, see allowlisted_params()
			}
			if ( ITSM_Blocking::wild( $parts[0], strtok( $uri, '?' ) ) || ITSM_Blocking::wild( $parts[0], $uri ) ) {
				return true;
			}
		}
		return false;
	}

	/** Parameters exempted for this URL by "path parameter" lines (learning mode writes those). name => true */
	private function allowlisted_params() {
		$uri  = ITSM_Utils::request_uri();
		$skip = array();
		foreach ( ITSM_Options::lines( 'waf_allowlisted_urls' ) as $line ) {
			$parts = preg_split( '/\s+/', trim( $line ) );
			if ( isset( $parts[1] ) && ( ITSM_Blocking::wild( $parts[0], strtok( $uri, '?' ) ) || ITSM_Blocking::wild( $parts[0], $uri ) ) ) {
				$skip[ $parts[1] ] = true;
			}
		}
		return $skip;
	}

	public function is_login_request() {
		$uri = ITSM_Utils::request_uri();
		return (bool) preg_match( '#/(wp-login\.php|xmlrpc\.php|wp-json/jwt-auth|wp-json/wp/v2/users)#', $uri ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST );
	}

	private function is_cron_or_api() {
		return ( defined( 'DOING_CRON' ) && DOING_CRON ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || false !== strpos( ITSM_Utils::request_uri(), '/wp-json/' ) || false !== strpos( ITSM_Utils::request_uri(), 'wp-cron.php' );
	}

	private function check_trap_urls() {
		$uri = strtok( ITSM_Utils::request_uri(), '?' );
		foreach ( ITSM_Options::lines( 'waf_block_urls' ) as $pattern ) {
			if ( ITSM_Blocking::wild( $pattern, $uri ) ) {
				if ( $this->trusted_crawler() ) {
					return; // a verified search engine following a stale link is not an attacker
				}
				ITSM_Blocking::add( 'ip', array( 'value' => $this->ip, 'reason' => sprintf( /* translators: %1$s: banned URL text */ __( 'Accessed a banned URL: %s', 'itsmalicious' ), $uri ), 'duration' => (int) ITSM_Options::get( 'waf_block_duration', 60 ), 'auto' => 1 ) );
				$this->block_response( __( 'Accessed a banned URL', 'itsmalicious' ), 'blocked' );
			}
		}
	}

	private function check_country() {
		if ( ! ITSM_Options::get( 'cb_enabled' ) ) {
			return;
		}
		$countries = (array) ITSM_Options::get( 'cb_countries', array() );
		if ( empty( $countries ) ) {
			return;
		}
		// Exceptions: addresses allowed no matter which country they resolve to.
		if ( ITSM_Utils::ip_in_list( $this->ip, ITSM_Options::lines( 'cb_exceptions' ) ) ) {
			return;
		}
		// Bypass cookie.
		if ( ! empty( $_COOKIE['itsm_cb_bypass'] ) && hash_equals( $this->bypass_token(), sanitize_text_field( wp_unslash( $_COOKIE['itsm_cb_bypass'] ) ) ) ) {
			return;
		}
		$uri = strtok( ITSM_Utils::request_uri(), '?' );
		$bypass_url = ITSM_Options::get( 'cb_bypass_url' );
		if ( $bypass_url && ITSM_Blocking::wild( $bypass_url, $uri ) ) {
			setcookie( 'itsm_cb_bypass', $this->bypass_token(), time() + 30 * DAY_IN_SECONDS, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN, is_ssl(), true );
			$redir = ITSM_Options::get( 'cb_bypass_redirect' );
			if ( $redir ) {
				wp_safe_redirect( $redir );
				exit;
			}
			return;
		}
		$cookie_url = ITSM_Options::get( 'cb_bypass_cookie_url' );
		if ( $cookie_url && ITSM_Blocking::wild( $cookie_url, $uri ) ) {
			setcookie( 'itsm_cb_bypass', $this->bypass_token(), time() + 30 * DAY_IN_SECONDS, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN, is_ssl(), true );
		}
		// Which parts to block.
		$login = $this->is_login_request();
		$rest  = false !== strpos( $uri, '/wp-json/' ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST );
		if ( $login && ! ITSM_Options::get( 'cb_block_login' ) ) {
			return;
		}
		if ( $rest && ! ITSM_Options::get( 'cb_block_rest' ) ) {
			return;
		}
		if ( ! $login && ! $rest && ! ITSM_Options::get( 'cb_block_site' ) ) {
			return;
		}
		if ( is_user_logged_in() && current_user_can( 'manage_options' ) ) {
			return; // never lock out admins
		}
		if ( $this->trusted_crawler() ) {
			return; // verified search engines crawl from their own data centres, not from the visitor's country
		}
		$cc   = ITSM_Geo::country( $this->ip );
		$mode = ITSM_Options::get( 'cb_mode', 'block' );
		// Optional strictness for allow-only mode: an undeterminable country is kept away from the login
		// form and REST API (never from the public site, so an outage cannot hide the whole site).
		$strict_unknown = '' === (string) $cc && 'allow' === $mode && ITSM_Options::get( 'cb_block_unknown' ) && ( $login || $rest );
		if ( $strict_unknown || self::country_is_blocked( $cc, $countries, $mode ) ) {
			$redirect = ITSM_Options::get( 'cb_redirect_url' );
			ITSM_Traffic::instance()->record( 'country_block', $cc );
			$host = $redirect ? wp_parse_url( $redirect, PHP_URL_HOST ) : '';
			if ( $host ) {
				add_filter(
					'allowed_redirect_hosts',
					function ( $hosts ) use ( $host ) {
						$hosts[] = $host; // the address the administrator entered for blocked countries
						return $hosts;
					}
				);
				wp_safe_redirect( $redirect, 302 );
				exit;
			}
			$this->block_response( ITSM_Options::get( 'cb_block_message' ), 'country_block', false );
		}
	}

	/**
	 * Block decision. "block" mode blocks the listed countries; "allow" mode blocks everything except
	 * the listed countries. An unknown country (lookup failed) is never blocked, so a geolocation
	 * outage cannot lock out the whole world.
	 */
	public static function country_is_blocked( $cc, array $countries, $mode ) {
		if ( '' === (string) $cc || empty( $countries ) ) {
			return false; // unknown country, or nothing selected yet: never block
		}
		$listed = in_array( strtoupper( $cc ), array_map( 'strtoupper', $countries ), true );
		return 'allow' === $mode ? ! $listed : $listed;
	}

	private function bypass_token() {
		return ITSM_Utils::sign( 'itsm_cb_bypass' );
	}

	/* ------------------------- Rate limiting ------------------------- */

	/** Is any rate limit configured? Without one nothing is counted, so no request writes to the database. */
	private function has_rate_limits() {
		foreach ( array( 'rl_any_requests', 'rl_crawler_views', 'rl_crawler_404', 'rl_human_views', 'rl_human_404' ) as $opt ) {
			if ( (int) ITSM_Options::get( $opt, 0 ) > 0 ) {
				return true;
			}
		}
		return false;
	}

	private function rate_limit() {
		if ( ! ITSM_Options::get( 'rl_enabled' ) || is_user_logged_in() || ITSM_Traffic::is_beacon_request() ) {
			return;
		}
		if ( ! $this->has_rate_limits() ) {
			if ( get_transient( 'itsm_throttle_' . md5( $this->ip ) ) ) {
				$this->block_response( __( 'Too many requests', 'itsmalicious' ), 'throttled', true, 503 ); // a throttle set while a limit was still configured
			}
			return;
		}
		if ( $this->trusted_crawler() ) {
			return; // verified search engine crawler: never rate limited
		}
		$crawler = ITSM_Utils::is_crawler();
		$google  = (bool) preg_match( '/Googlebot/i', ITSM_Utils::user_agent() );
		if ( $google ) {
			// Rate-limit specific treatment of Google (kept for sites that switched the firewall-wide crawler exemption off).
			$treat = ITSM_Options::get( 'rl_google_treatment', 'verified' );
			if ( 'always' === $treat || ( 'verified' === $treat && false !== $this->crawler_info()['verified'] ) ) {
				return;
			}
		}
		$this->record_hit( 'view' );
		$limits = array(
			'rl_any_requests' => array( 'view', __( 'Exceeded the maximum global requests per minute', 'itsmalicious' ) ),
		);
		if ( $crawler ) {
			$limits['rl_crawler_views'] = array( 'view', __( 'Exceeded the maximum number of page views per minute for a crawler', 'itsmalicious' ) );
			$limits['rl_crawler_404']   = array( '404', __( 'Exceeded the maximum number of page not found errors per minute for a crawler', 'itsmalicious' ) );
		} else {
			$limits['rl_human_views'] = array( 'view', __( 'Exceeded the maximum number of page views per minute for a human', 'itsmalicious' ) );
			$limits['rl_human_404']   = array( '404', __( 'Exceeded the maximum number of page not found errors per minute for a human', 'itsmalicious' ) );
		}
		foreach ( $limits as $opt => $def ) {
			$max = (int) ITSM_Options::get( $opt, 0 );
			if ( $max <= 0 ) {
				continue;
			}
			if ( $this->hits_last_minute( $def[0] ) > $max ) {
				$this->apply_rate_limit( $def[1] );
			}
		}
	}

	private function apply_rate_limit( $reason ) {
		$minutes = (int) ITSM_Options::get( 'rl_block_duration', 5 );
		if ( 'block' === ITSM_Options::get( 'rl_action', 'throttle' ) ) {
			ITSM_Blocking::add( 'ip', array( 'value' => $this->ip, 'reason' => $reason, 'duration' => $minutes, 'auto' => 1 ) );
			$this->block_response( $reason, 'blocked' );
		}
		// throttle: temporarily 503 without adding a persistent block
		set_transient( 'itsm_throttle_' . md5( $this->ip ), 1, $minutes * 60 );
		$this->block_response( $reason, 'throttled', true, 503 );
	}

	public function record_hit( $type ) {
		global $wpdb;
		if ( get_transient( 'itsm_throttle_' . md5( $this->ip ) ) ) {
			$this->block_response( __( 'Too many requests', 'itsmalicious' ), 'throttled', true, 503 );
		}
		$wpdb->insert( $wpdb->prefix . 'itsm_hits', array( 'ip' => $this->ip, 'hit_type' => $type, 'created_at' => ITSM_Utils::now() ) );
	}

	private function hits_last_minute( $type ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_hits WHERE ip = %s AND hit_type = %s AND created_at > %s", $this->ip, $type, gmdate( 'Y-m-d H:i:s', time() - 60 ) ) ); // phpcs:ignore
	}

	public function count_404() {
		if ( is_404() && ITSM_Options::get( 'rl_enabled' ) && ! is_user_logged_in() ) {
			if ( ( (int) ITSM_Options::get( 'rl_crawler_404', 0 ) > 0 || (int) ITSM_Options::get( 'rl_human_404', 0 ) > 0 ) && ! $this->trusted_crawler() ) {
				$this->record_hit( '404' ); // a verified search engine's 404s (old URLs it still remembers) never count against it
			}
			ITSM_Traffic::instance()->set_status( 404 );
		}
	}

	/* ------------------------- Search engine crawlers ------------------------- */

	/**
	 * Which search engine crawler this request claims to be, and whether reverse DNS confirms it.
	 * Decided once per request: array( 'name' => 'Googlebot' | '' , 'verified' => true | false | null ).
	 * The DNS lookup only happens when the user agent claims a crawler, and ITSM_Utils caches the answer
	 * per IP for a day, so ordinary visitors never wait for it. Live Traffic reuses the same answer.
	 */
	public function crawler_info() {
		if ( null === $this->crawler ) {
			$this->crawler = self::detect_crawler( $this->ip ? $this->ip : ITSM_Utils::get_ip(), ITSM_Utils::user_agent() );
		}
		return $this->crawler;
	}

	/** Same decision for any IP / user agent pair (used by Live Traffic to complete rows recorded earlier). */
	public static function detect_crawler( $ip, $ua ) {
		if ( ! preg_match( self::CRAWLER_UA, (string) $ua, $m ) ) {
			return array( 'name' => '', 'verified' => null );
		}
		return array( 'name' => $m[1], 'verified' => ITSM_Utils::is_verified_crawler( $ip ) );
	}

	/** True when the option is on and this request is a search engine crawler whose identity reverse DNS confirmed. */
	private function trusted_crawler() {
		if ( ! ITSM_Options::get( 'fw_trust_verified_crawlers', 1 ) ) {
			return false;
		}
		$c = $this->crawler_info();
		return '' !== $c['name'] && true === $c['verified'];
	}

	/* ----------------------------- WAF ------------------------------- */

	private function waf() {
		$status = ITSM_Options::get( 'waf_status', 'enabled' );
		if ( 'disabled' === $status ) {
			return;
		}
		if ( 'learning' === $status ) {
			$until = (int) ITSM_Options::get( 'waf_learning_until', 0 );
			if ( $until && time() > $until ) {
				$status = 'enabled'; // learning has ended: protect this request; the stored setting is switched by the hourly cron task (ITSM_Cron::hourly())
			}
		}
		// Trusted admins making authenticated requests are not inspected.
		if ( is_user_logged_in() && current_user_can( 'unfiltered_html' ) ) {
			return;
		}
		$payload = array_diff_key( $this->collect_payload(), $this->allowlisted_params() );
		if ( empty( $payload ) ) {
			return;
		}
		$rules = ITSM_WAF_Rules::rules();
		foreach ( $rules as $key => $rule ) {
			if ( ! ITSM_Options::get( 'waf_rules_' . $key, 1 ) || empty( $rule['patterns'] ) ) {
				continue;
			}
			foreach ( $rule['patterns'] as $regex ) {
				foreach ( $payload as $name => $value ) {
					if ( 'scanner' === $key && 'ua' !== $name ) {
						continue; // tool names are only meaningful in the User-Agent, not in a photo called "nessus-statue.jpg"
					}
					if ( preg_match( $regex, $value ) ) {
						$this->waf_hit( $rule['label'], $name, $status );
					}
				}
			}
		}
		// Custom rules: one regex per line.
		foreach ( ITSM_Options::lines( 'waf_custom_rules' ) as $regex ) {
			if ( @preg_match( $regex, '' ) === false ) { // phpcs:ignore
				continue;
			}
			foreach ( $payload as $name => $value ) {
				if ( preg_match( $regex, $value ) ) {
					$this->waf_hit( __( 'Custom rule', 'itsmalicious' ), $name, $status );
				}
			}
		}
		// Real-time rules from a threat feed (`itsm_extra_waf_rules`, threat feeds). Each rule is either a
		// plain regex string (applied like a custom rule) or {id, sev, target, pattern, action, description}
		// with target uri | query | post | headers | all and action block | log.
		foreach ( (array) apply_filters( 'itsm_extra_waf_rules', array() ) as $rule ) {
			$regex = is_array( $rule ) ? ( isset( $rule['pattern'] ) ? (string) $rule['pattern'] : '' ) : (string) $rule;
			if ( '' === $regex || @preg_match( $regex, '' ) === false ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validating a regex from a feed
				continue;
			}
			$target = is_array( $rule ) && isset( $rule['target'] ) ? (string) $rule['target'] : 'all';
			$action = is_array( $rule ) && isset( $rule['action'] ) && 'log' === $rule['action'] ? 'log' : 'block';
			$label  = is_array( $rule ) && ! empty( $rule['description'] ) ? sanitize_text_field( (string) $rule['description'] ) : __( 'Threat feed rule', 'itsmalicious' );
			$label .= is_array( $rule ) && ! empty( $rule['id'] ) ? ' (' . sanitize_text_field( (string) $rule['id'] ) . ')' : '';
			foreach ( $payload as $name => $value ) {
				if ( ! self::rule_targets( $target, $name ) ) {
					continue;
				}
				if ( preg_match( $regex, $value ) ) {
					if ( 'log' === $action ) {
						ITSM_Traffic::instance()->record( 'waf_log', $label . ' in ' . $name, 200 ); // recorded, request continues
						break;
					}
					$this->waf_hit( $label, $name, $status );
				}
			}
		}
		// XML-RPC flood (system.multicall abuse).
		if ( ITSM_Options::get( 'waf_rules_xmlrpc_flood' ) && defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && isset( $payload['__body'] ) && false !== strpos( $payload['__body'], 'system.multicall' ) && substr_count( $payload['__body'], '<methodName>' ) > 6 ) { // a multicall is normal (Jetpack, the mobile apps); many calls packed into one request is the brute-force pattern
			$this->waf_hit( __( 'XML-RPC multicall brute force', 'itsmalicious' ), 'body', $status );
		}
	}

	/** Does a feed rule's target cover this payload field? (uri | query | post | headers | all) */
	public static function rule_targets( $target, $name ) {
		switch ( $target ) {
			case 'uri':
				return 'uri' === $name;
			case 'query':
				return 0 === strpos( $name, 'get.' );
			case 'post':
				return 0 === strpos( $name, 'post.' ) || '__body' === $name;
			case 'headers':
				return in_array( $name, array( 'ua', 'ref' ), true );
		}
		return true;
	}

	private function waf_hit( $label, $param, $status ) {
		if ( 'learning' === $status ) {
			$this->learn( $label, $param );
			return;
		}
		ITSM_Traffic::instance()->record( 'waf_block', $label . ' in ' . substr( preg_replace( '/[^A-Za-z0-9_\-\[\]\.]/', '', (string) $param ), 0, 120 ) );
		$this->block_response( sprintf( /* translators: %1$s: Firewall blocked text */ __( 'Firewall blocked a %s attempt.', 'itsmalicious' ), $label ), 'waf_block', true, 403 );
	}

	/** Option holding what learning mode saw; nothing in it takes effect until an administrator approves it. */
	const SUGGESTIONS = 'itsm_waf_suggestions';

	/**
	 * Learning mode: the request is let through and the URL path plus parameter NAME is put on a review list
	 * (at most 100 entries). The list never changes the firewall by itself: an administrator approves or
	 * dismisses each entry on the Firewall screen (ITSM_Admin::waf_suggestion(), nonce and capability checked).
	 */
	private function learn( $label, $param ) {
		$uri   = sanitize_text_field( (string) strtok( ITSM_Utils::request_uri(), '?' ) );
		$param = substr( preg_replace( '/[^A-Za-z0-9_\-\[\]\.]/', '', (string) $param ), 0, 120 );
		if ( '' === $uri || '' === $param || '/' !== $uri[0] ) {
			return;
		}
		$uri   = substr( $uri, 0, 200 );
		$entry = $uri . ' ' . $param;
		if ( in_array( $entry, ITSM_Options::lines( 'waf_allowlisted_urls' ), true ) ) {
			return;
		}
		$list = get_option( self::SUGGESTIONS, array() );
		$list = is_array( $list ) ? $list : array();
		$key  = md5( $entry );
		if ( ! isset( $list[ $key ] ) && count( $list ) >= 100 ) {
			return;
		}
		$list[ $key ] = array(
			'entry' => $entry,
			'rule'  => sanitize_text_field( (string) $label ),
			'hits'  => isset( $list[ $key ]['hits'] ) ? (int) $list[ $key ]['hits'] + 1 : 1,
			'last'  => time(),
		);
		update_option( self::SUGGESTIONS, $list, false );
	}

	/**
	 * What the firewall rules are matched against: the query parameters, the form fields (multipart included),
	 * a JSON or XML body, the request path, the user agent and the referer. Cookies are not inspected.
	 *
	 * The values are read through PHP's filter API with the FILTER_SANITIZE_ENCODED filter, which percent-encodes
	 * every character outside letters, digits and "-._", so nothing a visitor sends reaches this code as markup,
	 * SQL or a control character. For the comparison with the attack patterns each value is decoded again and
	 * invalid UTF-8 is removed: a firewall has to compare what the receiving code will see. There is no form of
	 * this plugin behind these requests, so there is no nonce to check. The values are only matched against the
	 * attack patterns; they are never stored, printed, executed or passed on. Only a sanitized parameter
	 * NAME (and the URL path) can reach the traffic log or the learning-mode review list (see waf_hit() and
	 * learn()); nothing a visitor sends changes the firewall configuration.
	 */
	private function collect_payload() {
		$out = array();
		$add = function ( $prefix, $data ) use ( &$out, &$add ) {
			foreach ( (array) $data as $k => $v ) {
				$name = $prefix . substr( sanitize_key( (string) $k ), 0, 64 );
				if ( is_array( $v ) ) {
					$add( $name . '.', $v );
					continue;
				}
				$v = (string) wp_check_invalid_utf8( rawurldecode( (string) $v ), true ); // decoded only to be compared with the attack patterns
				if ( '' === $v ) {
					continue;
				}
				while ( isset( $out[ $name ] ) ) {
					$name .= '_'; // "id" and "ID" are different parameters: never let one hide the other
				}
				$out[ $name ] = html_entity_decode( $v, ENT_QUOTES );
			}
		};
		$add( 'get.', (array) filter_input_array( INPUT_GET, FILTER_SANITIZE_ENCODED ) );
		$add( 'post.', (array) filter_input_array( INPUT_POST, FILTER_SANITIZE_ENCODED ) );
		if ( 'upload-attachment' === sanitize_key( (string) filter_input( INPUT_POST, 'action', FILTER_SANITIZE_ENCODED ) ) || false !== strpos( ITSM_Utils::request_uri(), 'async-upload.php' ) ) {
			unset( $out['post.name'] ); // the media uploader's file name ("newborn sleep (1).jpg") is not request code
		}
		$out['uri'] = rawurldecode( ITSM_Utils::request_uri() );
		$out['ua']  = ITSM_Utils::user_agent();
		$out['ref'] = ITSM_Utils::referer();
		$type = isset( $_SERVER['CONTENT_TYPE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) ) : '';
		if ( false !== strpos( $type, 'json' ) || false !== strpos( $type, 'xml' ) ) {
			$body = self::request_body();
			if ( '' !== $body ) {
				$out['__body'] = $body;
			}
		}
		return $out;
	}

	/** A JSON or XML request body (at most 512 KB), with invalid UTF-8 and control characters removed; matched only. */
	private static function request_body() {
		$raw = file_get_contents( 'php://input', false, null, 0, 524288 );
		if ( ! is_string( $raw ) || '' === $raw ) {
			return '';
		}
		return ITSM_Utils::clean_header( $raw, 524288 );
	}

	public function upload_prefilter( $file ) {
		if ( ! ITSM_Options::get( 'waf_rules_upload' ) ) {
			return $file;
		}
		$name = strtolower( $file['name'] );
		$ext  = pathinfo( $name, PATHINFO_EXTENSION );
		// Double extension like image.php.jpg or shell.jpg.php
		$parts = explode( '.', $name );
		array_shift( $parts );
		$last  = array_pop( $parts );
		if ( null !== $last ) {
			$parts[] = $last;
		}
		foreach ( $parts as $i => $p ) {
			// "logo.fotostudio.pl.png": only extensions a web server could execute matter in the middle of a name.
			$list = ( $i === count( $parts ) - 1 ) ? ITSM_WAF_Rules::dangerous_extensions() : ITSM_WAF_Rules::executable_extensions();
			if ( in_array( $p, $list, true ) ) {
				$file['error'] = __( 'itsMalicious blocked this upload: executable file types are not allowed.', 'itsmalicious' );
				ITSM_Traffic::instance()->record( 'waf_block', 'Dangerous upload ' . $name );
				return $file;
			}
		}
		// Check content of images for embedded PHP.
		if ( ! empty( $file['tmp_name'] ) && is_readable( $file['tmp_name'] ) && in_array( $ext, array( 'jpg', 'jpeg', 'png', 'gif', 'svg', 'webp', 'ico', 'bmp' ), true ) ) {
			$head = file_get_contents( $file['tmp_name'], false, null, 0, 1024 * 256 );
			// Raster image bytes are random: short tokens like "<?=" occur by chance in ~1% of photos, so only
			// unambiguous code markers are checked there; SVG is text and gets the strict check.
			$rx = 'svg' === $ext ? '/<\?php|<\?=|<script\b|\bon[a-z]+\s*=|javascript\s*:|\beval\s*\(|base64_decode\s*\(/i' : '/<\?php[\s\x00]|\beval\s*\(\s*[\'"$]|base64_decode\s*\(\s*[\'"$]|<script[\s>]/i';
			if ( preg_match( $rx, $head ) ) {
				$file['error'] = __( 'itsMalicious blocked this upload: the file contains executable code.', 'itsmalicious' );
				ITSM_Traffic::instance()->record( 'waf_block', 'Code in image upload ' . $name );
			}
		}
		return $file;
	}

	public function security_headers() {
		if ( ! ITSM_Options::get( 'harden_security_headers' ) || headers_sent() ) {
			return;
		}
		// Opt-in (off by default). Only headers a browser forgets with the next response: no Strict-Transport-Security
		// (browsers remember it for months, longer than this plugin may be installed) and no Permissions-Policy.
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		global $wp;
		if ( empty( $wp->query_vars['embed'] ) ) {
			header( 'X-Frame-Options: SAMEORIGIN' ); // not on oEmbed pages, which other sites are meant to frame
		}
	}

	public function footer_signature_style() {
		wp_register_style( 'itsm-front', false, array(), ITSM_VERSION );
		wp_enqueue_style( 'itsm-front' );
		wp_add_inline_style( 'itsm-front', '.itsm-signature{text-align:center;font-size:11px;opacity:.6}' );
	}

	public function footer_signature() {
		echo '<p class="itsm-signature">' . esc_html__( 'Secured by itsMalicious', 'itsmalicious' ) . '</p>';
	}

	/* --------------------------- Response ----------------------------- */

	public function block_response( $reason, $action = 'blocked', $log = true, $code = 403 ) {
		if ( $log ) {
			ITSM_Traffic::instance()->record( $action, $reason, $code );
		}
		if ( 'blocked' === $action && ITSM_Options::get( 'alert_on_block' ) ) {
			ITSM_Notify::blocked( $this->ip, $reason );
		}
		$custom = ITSM_Options::get( 'bf_custom_block_text' );
		nocache_headers();
		$title = 403 === $code ? __( 'Access Denied', 'itsmalicious' ) : __( 'Too Many Requests', 'itsmalicious' );
		$html  = '<p>' . esc_html( ITSM_Options::get( 'waf_block_message' ) ) . '</p>';
		$html .= '<p><strong>' . esc_html__( 'Reason:', 'itsmalicious' ) . '</strong> ' . esc_html( $reason ) . '</p>';
		if ( $custom ) {
			$html .= '<p>' . wp_kses_post( $custom ) . '</p>';
		}
		$html .= '<p><small>' . esc_html__( 'Your IP:', 'itsmalicious' ) . ' ' . esc_html( $this->ip ) . ' &middot; ' . esc_html( gmdate( 'Y-m-d H:i:s' ) ) . ' UTC</small></p>';
		$html .= '<p><small>' . esc_html__( 'If you are the site owner and believe this is a mistake, log in from an allowed network and review itsMalicious › Firewall › Blocking.', 'itsmalicious' ) . '</small></p>';
		// The standard WordPress error page: no markup or styles of our own are printed.
		wp_die( wp_kses_post( $html ), esc_html( $title ), array( 'response' => (int) $code, 'exit' => true ) );
	}
}
