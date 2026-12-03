<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Single-option storage of every setting.
 */
class ITSM_Options {

	const KEY = 'itsm_options';

	private static $cache = null;

	public static function defaults() {
		return array(
			/* ---------- Global ---------- */
			'alert_email'                      => get_option( 'admin_email' ),
			'alert_on_update'                  => 1,
			'alert_on_critical'                => 1,
			'alert_on_warning'                 => 1,
			'alert_on_scan_complete'           => 0,
			'alert_on_block'                   => 1,
			'alert_on_lockout'                 => 1,
			'alert_on_admin_login'             => 1,
			'alert_on_nonadmin_login'          => 0,
			'alert_on_lost_password'           => 1,
			'alert_on_breached_password'       => 1,
			'alert_max_per_hour'               => 10,
			'activity_report_enabled'          => 1,
			'activity_report_interval'         => 'weekly',
			'dashboard_notifications'          => 1,
			'hide_version'                     => 0, // opt-in: asset URLs of WordPress are left alone by default
			'delete_tables_on_deactivation'    => 0,
			'disable_code_execution_uploads'   => 0,
			'show_signature_footer'            => 0,
			'admin_bar_badge'                  => 0, // opt-in: nothing is added to the toolbar of other screens by default
			'how_get_ips'                      => 'auto', // auto | REMOTE_ADDR | HTTP_X_FORWARDED_FOR | HTTP_X_REAL_IP | HTTP_CF_CONNECTING_IP
			'trusted_proxies'                  => '',

			/* ---------- Firewall ---------- */
			'waf_status'                       => 'learning', // enabled | learning | disabled. A new installation starts in learning mode: nothing is blocked until the administrator enables the firewall
			'waf_learning_until'               => 0,
			'waf_allowlisted_urls'             => '',
			'waf_rules_sqli'                   => 1,
			'waf_rules_xss'                    => 1,
			'waf_rules_lfi'                    => 1,
			'waf_rules_rce'                    => 1,
			'waf_rules_upload'                 => 1,
			'waf_rules_scanner'                => 1,
			'waf_rules_xmlrpc_flood'           => 1,
			'waf_custom_rules'                 => '',
			'waf_block_fake_googlebot'         => 0,
			'fw_trust_verified_crawlers'       => 1, // verified search engine crawlers skip rate limits, 404 limits, country blocks and honeypot URLs
			'waf_block_blank_ua_post'          => 0, // opt-in: payment and webhook callbacks often send neither header
			'waf_block_urls'                   => '', // immediately block IPs that access these URLs
			'waf_block_duration'               => 60, // minutes
			'waf_block_message'                => 'Your access to this site has been limited by the site owner.',
			'allowlisted_ips'                  => '',
			'allowlist_services'               => array( 'sucuri', 'facebook', 'uptimerobot', 'statuscake', 'managewp', 'seznam', 'pingdom' ),
			'ignored_traffic_ips'              => '',
			'disable_cookies'                  => 0,

			/* ---------- Brute force ---------- */
			'bf_enabled'                       => 1,
			'bf_max_login_failures'            => 20,
			'bf_max_forgot_password'           => 20,
			'bf_count_period'                  => 240, // minutes
			'bf_lockout_duration'              => 240, // minutes
			'bf_lock_invalid_users'            => 0,
			'bf_block_usernames'               => '', // opt-in list; empty by default so a mistyped "admin" cannot lock the owner out
			'bf_breached_passwords'            => 'off', // off | admins | all (Have I Been Pwned lookups; opt-in)
			'bf_strong_passwords'              => 'off', // off | admins | all (opt-in)
			'bf_hide_login_errors'             => 0, // opt-in
			'bf_prevent_admin_username'        => 0, // opt-in
			'bf_prevent_author_scan'           => 0, // opt-in
			'bf_custom_block_text'             => '',
			'bf_check_password_profile'        => 1,

			/* ---------- Rate limiting ---------- */
			'rl_enabled'                       => 1,
			'rl_google_treatment'              => 'verified', // verified | always | never
			'rl_any_requests'                  => 0,   // 0 = unlimited (per minute)
			'rl_crawler_views'                 => 0,
			'rl_crawler_404'                   => 0,
			'rl_human_views'                   => 0,
			'rl_human_404'                     => 0,
			'rl_action'                        => 'throttle', // throttle | block
			'rl_block_duration'                => 5, // minutes

			/* ---------- Country blocking ---------- */
			'cb_enabled'                       => 0,
			'cb_mode'                          => 'block', // block = block selected countries; allow = allow only selected countries
			'cb_countries'                     => array(),
			'cb_exceptions'                    => '', // IPs/ranges allowed regardless of country
			'cb_block_unknown'                 => 0, // allow mode: also keep unknown-country visitors away from login/REST
			'cb_block_login'                   => 1,
			'cb_block_site'                    => 1,
			'cb_block_rest'                    => 1,
			'cb_redirect_url'                  => '',
			'cb_bypass_url'                    => '',
			'cb_bypass_redirect'               => '',
			'cb_bypass_cookie_url'             => '',
			'cb_geo_provider'                  => 'ipapi.co', // ipapi.co | ipinfo | cloudflare (HTTPS only)
			'cb_geo_api_key'                   => '',
			'cb_block_message'                 => 'Access from your location is not permitted.',

			/* ---------- Scan ---------- */
			'scan_type'                        => 'standard', // quick | limited | standard | high | custom
			'scan_schedule'                    => 'auto', // auto (daily, off-peak) | manual | off | daily | twice_daily | hourly | custom
			'scan_schedule_days'               => array( 1, 2, 3, 4, 5, 6, 0 ), // custom schedule
			'scan_schedule_hour'               => 2,
			'scan_malware_signatures'          => 1,
			// Reputation checks: DNS blocklist lookups, all off until the administrator switches them on.
			'scan_blocklist'                   => 0, // domain blocklists (DNS queries to Spamhaus; opt-in)
			'scan_spamvertised'                => 0, // domain advertised in spam (SURBL/URIBL; opt-in)
			'scan_ip_spam'                     => 0, // server IP sending spam (ZEN/SpamCop; opt-in)
			'scan_core'                        => 1,
			'scan_themes'                      => 1,
			'scan_plugins'                     => 1,
			'scan_wpcontent_unknown'           => 1,
			'scan_backdoors'                   => 1,
			'scan_malicious_urls'              => 1,
			'scan_posts'                       => 1,
			'scan_comments'                    => 1,
			'scan_options'                     => 1,
			'scan_database'                    => 1,
			'scan_outdated'                    => 1,
			'scan_admin_users'                 => 1,
			'scan_passwords'                   => 1,
			'scan_disk_space'                  => 1,
			'scan_server_errors'               => 1,
			'scan_images_as_code'              => 0,
			'scan_outside_wp'                  => 0,
			'scan_high_sensitivity'            => 0,
			'scan_public_files'                => 1,
			'scan_output'                      => 1,
			'scan_debug_mode'                  => 1,
			'scan_abandoned_plugins'           => 1,
			'scan_vulnerabilities'             => 0, // WPVulnerability lookups (opt-in)
			'scan_file_changes'                => 1,
			'scan_low_resource'                => 0,
			'scan_max_issues_email'            => 500,
			'scan_time_limit'                  => 3,  // hours
			'scan_memory_limit'                => 256,
			'scan_max_execution'               => 20, // seconds per step
			'scan_exclude_patterns'            => '',
			'scan_max_file_size'               => 10, // MB
			'scan_pacing'                      => 3,  // ms delay per file so progress is visible

			/* ---------- Login security ---------- */
			'tfa_enabled'                      => 1,
			'tfa_required_roles'               => array(),
			'tfa_grace_period'                 => 10, // days
			'tfa_remember_device'              => 1,
			'tfa_remember_days'                => 30,
			'tfa_allowlisted_ips'              => '',
			'tfa_disable_xmlrpc_auth'          => 1,
			'recaptcha_enabled'                => 0,
			'recaptcha_site_key'               => '',
			'recaptcha_secret_key'             => '',
			'recaptcha_threshold'              => 0.5,
			'recaptcha_test_mode'              => 0,
			'xmlrpc_disabled'                  => 0,
			'login_custom_url'                 => '',
			'disable_app_passwords'            => 0,

			/* ---------- Live traffic ---------- */
			'traffic_enabled'                  => 1,
			'traffic_mode'                     => 'security', // all | security. Default records only blocked and suspicious requests; "all" (every visitor, plus a small script on public pages) is an explicit choice
			'traffic_geo'                      => 0, // third-party geolocation of visitor IPs (opt-in)
			'traffic_retention_days'           => 30,
			'traffic_max_rows'                 => 10000,
			'traffic_ignore_roles'             => array( 'administrator' ),

			/* ---------- Hardening ---------- */
			'harden_disable_file_editor'       => 0, // opt-in
			'harden_block_php_uploads'         => 0,
			'uploads_hardening_check'          => '', // ok | ineffective | unverified | rolled_back | unwritable
			'uploads_hardening_checked'        => 0,
			'htaccess_rollback'                => 0,
			'harden_block_php_includes'        => 0,
			'harden_protect_config'            => 0,
			'harden_disable_directory_listing' => 0,
			'harden_security_headers'          => 0, // opt-in
			'harden_block_user_enum_rest'      => 0, // opt-in
			'harden_remove_generator'          => 0, // opt-in
			'harden_disable_pingbacks'         => 0, // opt-in
			'harden_proactive_defense'         => 1, // runtime-block execution of known malicious patterns in request payloads

			/* ---------- Misc ---------- */
			'svc_feeds'                        => 0, // threat feeds from itsmalicious.com (needs the opt-in registration)
			'last_scan_time'                   => 0,
			'last_scan_summary'                => array(),
			'tour_done'                        => 0,
		) + ITSM_Content_Guard::defaults();
	}

	/** Options holding API secrets: never printed into a page, never exported, never imported. */
	public static function secret_keys() {
		return array( 'recaptcha_secret_key', 'cb_geo_api_key' );
	}

	/** Runtime state and consent flags that a settings import must not set. */
	public static function state_keys() {
		return array( 'waf_learning_until', 'last_scan_time', 'last_scan_summary', 'htaccess_rollback', 'uploads_hardening_check', 'uploads_hardening_checked', 'tour_done', 'svc_feeds' );
	}

	/** Option keys a settings file may carry (export and import). */
	public static function portable_keys() {
		return array_values( array_diff( array_keys( self::defaults() ), self::secret_keys(), self::state_keys() ) );
	}

	public static function all() {
		if ( null === self::$cache ) {
			$saved       = get_option( self::KEY, array() );
			self::$cache = array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
		}
		return self::$cache;
	}

	public static function get( $key, $default = null ) {
		$all = self::all();
		return array_key_exists( $key, $all ) ? $all[ $key ] : $default;
	}

	public static function set( $key, $value ) {
		$all         = self::all();
		$all[ $key ] = $value;
		self::$cache = $all;
		update_option( self::KEY, $all, false );
	}

	public static function set_many( array $values ) {
		$all         = array_merge( self::all(), $values );
		self::$cache = $all;
		update_option( self::KEY, $all, false );
	}

	public static function install_defaults() {
		$saved = get_option( self::KEY, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		update_option( self::KEY, array_merge( self::defaults(), $saved ), false );
		self::$cache = null;
	}

	public static function delete_all() {
		delete_option( self::KEY );
		delete_option( 'itsm_version' );
		delete_option( 'itsm_scan_state' );
		delete_option( 'itsm_services' );
		delete_option( 'itsm_central' );
		foreach ( array( 'itsm_feed_signatures', 'itsm_feed_ips', 'itsm_feed_waf_rules', 'itsm_feed_status' ) as $k ) {
			delete_option( $k );
		}
		self::$cache = null;
	}

	/** Returns array of lines from a textarea option. */
	public static function lines( $key ) {
		$raw = (string) self::get( $key, '' );
		$out = array();
		foreach ( preg_split( '/[\r\n,]+/', $raw ) as $line ) {
			$line = trim( $line );
			if ( '' !== $line && '#' !== $line[0] ) {
				$out[] = $line;
			}
		}
		return $out;
	}
}
