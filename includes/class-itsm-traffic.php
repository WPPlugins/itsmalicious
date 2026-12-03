<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * Live traffic logging.
 *
 * Every request that reaches WordPress is recorded server-side (IP, URL, status, user agent). A tiny
 * JavaScript beacon then confirms real browsers: it fires from the rendered page (even one served by a
 * page cache or CDN where PHP never ran), marks the visit as a verified human, and lets the country
 * lookup run without delaying the visitor's page. Known crawlers are classified by user agent; a
 * browser-looking request that never runs the beacon stays "unverified".
 */
class ITSM_Traffic {

	private static $instance = null;
	private $status = 200;
	private $recorded = false;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		add_action( 'wp_ajax_itsm_beacon', array( $this, 'beacon' ) );
		add_action( 'wp_ajax_nopriv_itsm_beacon', array( $this, 'beacon' ) );
		if ( ! ITSM_Options::get( 'traffic_enabled' ) ) {
			return;
		}
		if ( 'all' === ITSM_Options::get( 'traffic_mode', 'all' ) ) {
			add_action( 'shutdown', array( $this, 'record_pageview' ), 0 );
			add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_beacon' ) );
		}
	}

	public function set_status( $code ) {
		$this->status = (int) $code;
	}

	/** Requests that never represent a visitor's page view. */
	public static function is_beacon_request() {
		return wp_doing_ajax() && isset( $_POST['action'], $_POST['t'] ) && 'itsm_beacon' === sanitize_key( wp_unslash( $_POST['action'] ) ) && false !== wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['t'] ) ), 'itsm_beacon' );
	}

	private function ignored_role() {
		if ( ! is_user_logged_in() ) {
			return false;
		}
		$u = wp_get_current_user();
		return (bool) array_intersect( (array) ITSM_Options::get( 'traffic_ignore_roles', array() ), (array) $u->roles );
	}

	/**
	 * Requests the site makes to itself: the itsMalicious scanner's public-file probes and health checks, and
	 * WordPress's own loopback requests (Site Health, cron spawn). They come from the server's own IP with a
	 * recognisable user agent and are not visitors, so they never appear in Live Traffic. Both conditions are
	 * required, so a visitor cannot hide from the log by faking the user agent.
	 */
	public static function is_self_request( $ip = null, $ua = null ) {
		$ip = null === $ip ? ITSM_Utils::get_ip() : $ip;
		$ua = null === $ua ? ITSM_Utils::user_agent() : $ua;
		return (bool) preg_match( '#^(itsMalicious|WordPress/)#', (string) $ua ) && ITSM_Utils::is_own_server_ip( $ip );
	}

	/**
	 * A URL as it may be stored in the log: one-time secrets WordPress or other plugins put in query strings
	 * (password-reset and activation keys, nonces, tokens, passwords) are replaced by "REDACTED".
	 */
	public static function redact_url( $url ) {
		$url = (string) $url;
		$q   = strpos( $url, '?' );
		if ( false === $q ) {
			return $url;
		}
		$frag  = strpos( $url, '#', $q );
		$query = false === $frag ? substr( $url, $q + 1 ) : substr( $url, $q + 1, $frag - $q - 1 );
		$parts = array();
		foreach ( explode( '&', $query ) as $pair ) {
			$eq   = strpos( $pair, '=' );
			$name = false === $eq ? $pair : substr( $pair, 0, $eq );
			if ( false !== $eq && preg_match( '/^(?:key|confirm_key|rp_key|activation_key|token|access_token|auth|auth_token|pass|pass1|pass2|pwd|password|_wpnonce|nonce|secret|code|session|sid)$/i', rawurldecode( $name ) ) ) {
				$pair = $name . '=REDACTED';
			}
			$parts[] = $pair;
		}
		return substr( $url, 0, $q + 1 ) . implode( '&', $parts ) . ( false === $frag ? '' : substr( $url, $frag ) );
	}

	private function should_skip() {
		$ip = ITSM_Utils::get_ip();
		if ( ITSM_Utils::ip_in_list( $ip, ITSM_Options::lines( 'ignored_traffic_ips' ) ) ) {
			return true;
		}
		if ( self::is_self_request( $ip ) ) {
			return true;
		}
		$uri = ITSM_Utils::request_uri();
		if ( preg_match( '#/(wp-cron\.php|admin-ajax\.php|wp-content/(uploads|themes|plugins)/.*\.(css|js|png|jpg|jpeg|gif|svg|woff2?|ico|webp))#i', $uri ) ) {
			return true;
		}
		if ( is_admin() && ! wp_doing_ajax() ) {
			return true; // the dashboard itself is not site traffic
		}
		return $this->ignored_role();
	}

	public function record_pageview() {
		if ( $this->recorded || $this->should_skip() || ( defined( 'DOING_CRON' ) && DOING_CRON ) ) {
			return;
		}
		$code = function_exists( 'http_response_code' ) ? (int) http_response_code() : 0;
		if ( $code > 0 ) {
			$this->status = $code; // real status of this response: 404s and redirects are logged as such
		}
		$this->record( 'allowed', '', $this->status );
	}

	public function record( $action, $reason = '', $status = null ) {
		global $wpdb;
		if ( ! ITSM_Options::get( 'traffic_enabled' ) || $this->recorded ) {
			return;
		}
		$this->recorded = true;
		$ip = ITSM_Utils::get_ip();
		$wpdb->insert(
			$wpdb->prefix . 'itsm_traffic',
			array(
				'ip'            => $ip,
				'country'       => $this->fast_country( $ip ),
				'method'        => substr( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) ), 0, 10 ),
				'url'           => substr( self::redact_url( esc_url_raw( ( is_ssl() ? 'https://' : 'http://' ) . sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ?? '' ) ) . ITSM_Utils::request_uri() ) ), 0, 2000 ),
				'referer'       => substr( self::redact_url( esc_url_raw( ITSM_Utils::referer() ) ), 0, 2000 ),
				'user_agent'    => ITSM_Utils::user_agent(),
				'user_id'       => did_action( 'init' ) ? get_current_user_id() : 0,
				'status_code'   => null === $status ? ( 'allowed' === $action ? 200 : 403 ) : (int) $status,
				'visitor_type'  => self::visitor_type( ITSM_Firewall::instance()->crawler_info(), ITSM_Utils::user_agent() ),
				'verified'      => 0,
				'action'        => $action,
				'action_reason' => substr( (string) $reason, 0, 255 ),
				'created_at'    => ITSM_Utils::now(),
			)
		);
	}

	/** Country without any network call: CDN header or the local cache only. The beacon fills the rest. */
	private function fast_country( $ip ) {
		global $wpdb;
		if ( ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) {
			$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
			if ( ITSM_Utils::is_cloudflare_edge( $remote ) || ITSM_Utils::ip_in_list( $remote, ITSM_Options::lines( 'trusted_proxies' ) ) ) {
				$cc = strtoupper( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) );
				if ( preg_match( '/^[A-Z]{2}$/', $cc ) ) {
					return $cc;
				}
			}
		}
		$cc = $wpdb->get_var( $wpdb->prepare( "SELECT country FROM {$wpdb->prefix}itsm_geo_cache WHERE ip = %s", $ip ) ); // phpcs:ignore
		return $cc ? $cc : '';
	}

	/* --------------------------------- Beacon --------------------------------- */

	/** Enqueues the Live Traffic beacon (public/live-traffic.js) on public pages; it reports only to this site. */
	public function enqueue_beacon() {
		if ( is_admin() || is_feed() || is_embed() || $this->ignored_role() ) {
			return;
		}
		if ( ITSM_Utils::ip_in_list( ITSM_Utils::get_ip(), ITSM_Options::lines( 'ignored_traffic_ips' ) ) ) {
			return;
		}
		wp_enqueue_script( 'itsmalicious-live-traffic', ITSM_URL . 'public/live-traffic.js', array(), ITSM_Utils::asset_ver( 'public/live-traffic.js' ), array( 'in_footer' => true, 'strategy' => 'defer' ) );
		wp_localize_script( 'itsmalicious-live-traffic', 'itsmLiveTraffic', array( 'url' => admin_url( 'admin-ajax.php' ), 'nonce' => wp_create_nonce( 'itsm_beacon' ) ) );
	}

	private function end() {
		status_header( 204 );
		nocache_headers();
		exit;
	}

	/** Receives the beacon: confirms a human visitor and completes the record (cached pages included). */
	public function beacon() {
		global $wpdb;
		if ( ! ITSM_Options::get( 'traffic_enabled' ) || 'all' !== ITSM_Options::get( 'traffic_mode', 'all' ) ) {
			$this->end();
		}
		if ( false === check_ajax_referer( 'itsm_beacon', 't', false ) ) {
			$this->end();
		}
		$url = isset( $_POST['u'] ) && is_string( $_POST['u'] ) ? self::redact_url( esc_url_raw( wp_unslash( $_POST['u'] ), array( 'http', 'https' ) ) ) : '';
		$ref = isset( $_POST['r'] ) && is_string( $_POST['r'] ) ? self::redact_url( esc_url_raw( wp_unslash( $_POST['r'] ), array( 'http', 'https' ) ) ) : '';
		$own = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		if ( '' === $url || ! $host || ( $host !== $own && $host !== 'www.' . $own && 'www.' . $host !== $own ) ) {
			$this->end();
		}
		if ( $this->ignored_role() || ITSM_Utils::ip_in_list( ITSM_Utils::get_ip(), ITSM_Options::lines( 'ignored_traffic_ips' ) ) ) {
			$this->end();
		}
		$ip    = ITSM_Utils::get_ip();
		$table = $wpdb->prefix . 'itsm_traffic';
		$since = gmdate( 'Y-m-d H:i:s', time() - 180 );
		$path  = (string) wp_parse_url( $url, PHP_URL_PATH );
		$path  = '' === $path ? '/' : $path;
		// The server-side row for this page view was written moments ago (same IP, same path); confirm it.
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, country FROM {$wpdb->prefix}itsm_traffic WHERE ip = %s AND action = 'allowed' AND verified = 0 AND created_at > %s AND url LIKE %s ORDER BY id DESC LIMIT 1", $ip, $since, '%' . $wpdb->esc_like( $path ) . '%' ) ); // phpcs:ignore
		$cc  = ITSM_Options::get( 'traffic_geo', 0 ) ? ITSM_Geo::country( $ip ) : ''; // may call the geo provider: this request is asynchronous, the visitor never waits for it
		if ( $row ) {
			$wpdb->update( $table, array( 'verified' => 1, 'visitor_type' => 'human', 'country' => $cc ? $cc : $row->country ), array( 'id' => (int) $row->id ) );
		} else {
			// No server-side row: the page came from a cache/CDN. Record the visit from the beacon itself.
			$dup = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}itsm_traffic WHERE ip = %s AND verified = 1 AND created_at > %s AND url = %s LIMIT 1", $ip, gmdate( 'Y-m-d H:i:s', time() - 10 ), substr( $url, 0, 2000 ) ) ); // phpcs:ignore
			if ( ! $dup ) {
				$wpdb->insert( $table, array(
					'ip'            => $ip,
					'country'       => $cc,
					'method'        => 'GET',
					'url'           => substr( $url, 0, 2000 ),
					'referer'       => substr( $ref, 0, 2000 ),
					'user_agent'    => ITSM_Utils::user_agent(),
					'user_id'       => get_current_user_id(),
					'status_code'   => 200,
					'visitor_type'  => 'human',
					'verified'      => 1,
					'action'        => 'allowed',
					'action_reason' => 'cached',
					'created_at'    => ITSM_Utils::now(),
				) );
			}
		}
		$this->end();
	}

	/* --------------------------------- Queries --------------------------------- */

	/**
	 * Rows for the Live Traffic view. One fixed statement: every filter is a pair of placeholders
	 * ("filter off" flag, value), so no part of the SQL is assembled from variables.
	 */
	public static function query( $args = array() ) {
		global $wpdb;
		$action   = isset( $args['action'] ) ? (string) $args['action'] : '';
		$type     = isset( $args['type'] ) ? (string) $args['type'] : '';
		$security = 'security' === $action ? 1 : 0;
		$any_act  = ( '' === $action || 'all' === $action || $security ) ? 1 : 0;
		$human    = 'human' === $type ? 1 : 0;
		$unverif  = 'unverified' === $type ? 1 : 0;
		$engines  = 'engines' === $type ? 1 : 0;
		$any_type = ( '' === $type || 'all' === $type || $human || $unverif || $engines ) ? 1 : 0;
		$ip       = isset( $args['ip'] ) ? (string) $args['ip'] : '';
		$after    = isset( $args['after_id'] ) ? (int) $args['after_id'] : 0;
		$since    = ! empty( $args['changed_since'] ) ? (string) $args['changed_since'] : '1970-01-01 00:00:00';
		$limit    = isset( $args['limit'] ) ? max( 1, (int) $args['limit'] ) : 50;
		return $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$wpdb->prefix}itsm_traffic
				WHERE ( %d = 1 OR action = %s )
				AND ( %d = 0 OR action <> 'allowed' )
				AND ( %d = 1 OR visitor_type = %s )
				AND ( %d = 0 OR ( visitor_type = 'human' AND verified = 1 ) )
				AND ( %d = 0 OR ( visitor_type = 'human' AND verified = 0 ) )
				AND ( %d = 0 OR visitor_type IN ('google','bot') )
				AND ( %s = '' OR ip = %s )
				AND id > %d
				AND created_at > %s
				ORDER BY id DESC LIMIT %d",
				$any_act,
				$action,
				$security,
				$any_type,
				$type,
				$human,
				$unverif,
				$engines,
				$ip,
				$ip,
				$after,
				$since,
				$limit
			)
		);
	}

	/** Headline numbers for the Live Traffic screen. */
	public static function stats() {
		global $wpdb;
		$t    = $wpdb->prefix . 'itsm_traffic';
		$m5   = gmdate( 'Y-m-d H:i:s', time() - 5 * MINUTE_IN_SECONDS );
		$h1   = gmdate( 'Y-m-d H:i:s', time() - HOUR_IN_SECONDS );
		$d1   = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		return array(
			'online'   => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM {$wpdb->prefix}itsm_traffic WHERE created_at > %s AND visitor_type = 'human' AND verified = 1", $m5 ) ), // phpcs:ignore
			'humans'   => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip) FROM {$wpdb->prefix}itsm_traffic WHERE created_at > %s AND visitor_type = 'human' AND verified = 1", $h1 ) ), // phpcs:ignore
			'views'    => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE created_at > %s AND action = 'allowed'", $h1 ) ), // phpcs:ignore
			'bots'     => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE created_at > %s AND (visitor_type <> 'human' OR verified = 0)", $h1 ) ), // phpcs:ignore
			'engines'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE created_at > %s AND visitor_type IN ('google','bot')", $h1 ) ), // phpcs:ignore
			'blocked'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE created_at > %s AND action <> 'allowed'", $d1 ) ), // phpcs:ignore
		);
	}

	/** Resolve a few missing countries per poll (cached afterwards). */
	public static function fill_countries( array $rows, $max = 5 ) {
		global $wpdb;
		if ( ! ITSM_Options::get( 'traffic_geo', 0 ) ) {
			return $rows;
		}
		$done = 0;
		foreach ( $rows as $r ) {
			if ( $done >= $max ) {
				break;
			}
			if ( '' !== (string) $r->country || ITSM_Utils::is_private_ip( $r->ip ) ) {
				continue;
			}
			if ( strtotime( $r->created_at . ' UTC' ) < time() - DAY_IN_SECONDS ) {
				continue;
			}
			$cc = ITSM_Geo::country( $r->ip );
			$done++;
			if ( $cc ) {
				$r->country = $cc;
				$wpdb->update( $wpdb->prefix . 'itsm_traffic', array( 'country' => $cc ), array( 'ip' => $r->ip, 'country' => '' ) );
			}
		}
		return $rows;
	}

	/**
	 * visitor_type for a request: 'human' (a browser; the beacon later sets verified = 1), 'google' (verified
	 * Google crawler), 'bot' (other verified search engine), 'fake' (claims a search engine, reverse DNS proved
	 * otherwise) or 'crawler' (any other self-declared crawler, or one whose verification is still unknown).
	 *
	 * @param array  $info ITSM_Firewall::crawler_info() / detect_crawler() result: name + verified (true|false|null).
	 * @param string $ua   User agent.
	 */
	public static function visitor_type( array $info, $ua ) {
		$name = isset( $info['name'] ) ? (string) $info['name'] : '';
		if ( '' !== $name ) {
			$verified = isset( $info['verified'] ) ? $info['verified'] : null;
			if ( true === $verified ) {
				return preg_match( '/Google/', $name ) ? 'google' : 'bot';
			}
			return false === $verified ? 'fake' : 'crawler';
		}
		return ITSM_Utils::is_crawler( $ua ) ? 'crawler' : 'human';
	}

	/**
	 * Completes recent rows whose user agent claims a search engine but were recorded before reverse DNS
	 * had an answer: at most $max crawler IPs are checked per poll (the answer is cached per IP for a day)
	 * and every matching row of that IP is updated to google / bot / fake. Rows are updated in place.
	 */
	public static function fill_crawlers( array $rows, $max = 3 ) {
		global $wpdb;
		$seen = array();
		foreach ( $rows as $r ) {
			if ( 'crawler' !== $r->visitor_type || isset( $seen[ $r->ip ] ) || ! preg_match( ITSM_Firewall::CRAWLER_UA, (string) $r->user_agent ) ) {
				continue;
			}
			if ( strtotime( $r->created_at . ' UTC' ) < time() - DAY_IN_SECONDS ) {
				continue;
			}
			if ( count( $seen ) >= $max ) {
				break;
			}
			$seen[ $r->ip ] = true;
			$info = ITSM_Firewall::detect_crawler( $r->ip, $r->user_agent );
			$type = self::visitor_type( $info, $r->user_agent );
			if ( 'crawler' === $type ) {
				continue; // DNS had no answer yet; try again on a later poll
			}
			foreach ( $rows as $same ) {
				if ( $same->ip === $r->ip && 'crawler' === $same->visitor_type && false !== strpos( (string) $same->user_agent, $info['name'] ) ) {
					$same->visitor_type = $type;
					$same->itsm_retyped = true;
				}
			}
			$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->prefix}itsm_traffic SET visitor_type = %s WHERE ip = %s AND visitor_type = 'crawler' AND user_agent LIKE %s", $type, $r->ip, '%' . $wpdb->esc_like( $info['name'] ) . '%' ) ); // phpcs:ignore
		}
		return $rows;
	}

	/** Human-readable browser / OS / device (or crawler name) from a user agent string. */
	public static function describe_ua( $ua ) {
		$ua = (string) $ua;
		if ( '' === $ua ) {
			return array( 'browser' => __( 'No user agent', 'itsmalicious' ), 'os' => '', 'device' => 'unknown', 'bot' => '' );
		}
		$bots = array(
			'Googlebot-Image' => 'Googlebot Image', 'Googlebot' => 'Googlebot', 'AdsBot-Google' => 'Google Ads', 'Google-InspectionTool' => 'Google Inspection', 'bingbot' => 'Bingbot', 'BingPreview' => 'Bing Preview', 'DuckDuckBot' => 'DuckDuckGo', 'YandexBot' => 'Yandex', 'Baiduspider' => 'Baidu', 'Applebot' => 'Applebot', 'facebookexternalhit' => 'Facebook', 'Twitterbot' => 'Twitter/X', 'LinkedInBot' => 'LinkedIn', 'Pinterestbot' => 'Pinterest', 'WhatsApp' => 'WhatsApp', 'TelegramBot' => 'Telegram', 'Discordbot' => 'Discord', 'Slackbot' => 'Slack', 'AhrefsBot' => 'Ahrefs', 'SemrushBot' => 'Semrush', 'MJ12bot' => 'Majestic', 'DotBot' => 'Moz', 'PetalBot' => 'Petal', 'GPTBot' => 'OpenAI GPTBot', 'ChatGPT-User' => 'ChatGPT', 'ClaudeBot' => 'ClaudeBot', 'anthropic-ai' => 'Anthropic', 'CCBot' => 'Common Crawl', 'Bytespider' => 'ByteDance', 'UptimeRobot' => 'UptimeRobot', 'WordPress' => 'WordPress', 'curl' => 'curl', 'Wget' => 'wget', 'python-requests' => 'Python requests', 'Go-http-client' => 'Go HTTP', 'Java/' => 'Java', 'libwww' => 'libwww',
		);
		foreach ( $bots as $needle => $label ) {
			if ( false !== stripos( $ua, $needle ) ) {
				return array( 'browser' => $label, 'os' => '', 'device' => 'bot', 'bot' => $label );
			}
		}
		if ( ITSM_Utils::is_crawler( $ua ) ) {
			$name = preg_match( '/([A-Za-z][\w\-]*(?:bot|crawler|spider))/i', $ua, $m ) ? $m[1] : __( 'Crawler', 'itsmalicious' );
			return array( 'browser' => $name, 'os' => '', 'device' => 'bot', 'bot' => $name );
		}
		$browser = __( 'Browser', 'itsmalicious' );
		$pairs   = array(
			'/\bEdg(?:e|A|iOS)?\/([\d.]+)/'   => 'Edge',
			'/\bOPR\/([\d.]+)|\bOpera\/([\d.]+)/' => 'Opera',
			'/\bSamsungBrowser\/([\d.]+)/'   => 'Samsung Internet',
			'/\bFirefox\/([\d.]+)|\bFxiOS\/([\d.]+)/' => 'Firefox',
			'/\bCriOS\/([\d.]+)/'            => 'Chrome',
			'/\bChrome\/([\d.]+)/'           => 'Chrome',
			'/\bVersion\/([\d.]+).*Safari/'  => 'Safari',
			'/\bMSIE ([\d.]+)|\bTrident\/.*rv:([\d.]+)/' => 'Internet Explorer',
		);
		foreach ( $pairs as $rx => $label ) {
			if ( preg_match( $rx, $ua, $m ) ) {
				$ver     = isset( $m[1] ) && '' !== $m[1] ? $m[1] : ( isset( $m[2] ) ? $m[2] : '' );
				$browser = $label . ( $ver ? ' ' . explode( '.', $ver )[0] : '' );
				break;
			}
		}
		$os = '';
		if ( preg_match( '/Windows NT ([\d.]+)/', $ua, $m ) ) {
			$map = array( '10.0' => '10/11', '6.3' => '8.1', '6.2' => '8', '6.1' => '7' );
			$os  = 'Windows ' . ( isset( $map[ $m[1] ] ) ? $map[ $m[1] ] : $m[1] );
		} elseif ( preg_match( '/iPhone|iPad|iPod/', $ua ) ) {
			$os = preg_match( '/OS (\d+)[_.]/', $ua, $m ) ? 'iOS ' . $m[1] : 'iOS';
		} elseif ( preg_match( '/Android ([\d.]+)/', $ua, $m ) ) {
			$os = 'Android ' . explode( '.', $m[1] )[0];
		} elseif ( false !== strpos( $ua, 'Android' ) ) {
			$os = 'Android';
		} elseif ( preg_match( '/Mac OS X (\d+[_.]\d+)/', $ua, $m ) ) {
			$os = 'macOS ' . str_replace( '_', '.', $m[1] );
		} elseif ( false !== strpos( $ua, 'CrOS' ) ) {
			$os = 'ChromeOS';
		} elseif ( false !== strpos( $ua, 'Linux' ) ) {
			$os = 'Linux';
		}
		$device = preg_match( '/iPad|Tablet|Kindle|Silk/i', $ua ) ? 'tablet' : ( preg_match( '/Mobi|iPhone|Android.*Mobile|IEMobile|Opera Mini/i', $ua ) ? 'mobile' : 'desktop' );
		return array( 'browser' => $browser, 'os' => $os, 'device' => $device, 'bot' => '' );
	}

	public static function cleanup() {
		global $wpdb;
		$days = (int) ITSM_Options::get( 'traffic_retention_days', 30 );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_traffic WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore
		$max = (int) ITSM_Options::get( 'traffic_max_rows', 10000 );
		$cnt = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic" ); // phpcs:ignore
		if ( $cnt > $max ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_traffic ORDER BY id ASC LIMIT %d", $cnt - $max ) ); // phpcs:ignore
		}
		// Rows of the site's own loopback requests logged by earlier releases (scanner probes, health checks).
		$own = array_filter( array_unique( array( (string) get_transient( 'itsm_own_ip' ), isset( $_SERVER['SERVER_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) : '', '127.0.0.1', '::1' ) ) );
		foreach ( $own as $own_ip ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_traffic WHERE ip = %s AND ( user_agent LIKE %s OR user_agent LIKE %s )", $own_ip, 'itsMalicious%', 'WordPress/%' ) ); // phpcs:ignore
		}
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_hits WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - HOUR_IN_SECONDS ) ) ); // phpcs:ignore
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_login_attempts WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS ) ) ); // phpcs:ignore
		// The audit log is pruned daily by ITSM_Utils::prune_audit_log() (retention from `itsm_audit_retention_days`).
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->prefix}itsm_scan_log WHERE created_at < %s", gmdate( 'Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS ) ) ); // phpcs:ignore
	}
}
