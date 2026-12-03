<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Optional connections to itsmalicious.com, all off until the administrator switches them on:
 *
 *  - Registration: sends the site address, the administrator e-mail, the plugin and WordPress versions,
 *    the site language and the site name once, when the administrator clicks "Register this site".
 *    The site can be unregistered with one click. A one-time, dismissible card offers it after activation.
 *  - Threat feeds (ITSM_Feeds): hourly downloads of signatures, IP blocklist and firewall rules; needs the
 *    registration token and its own toggle (`svc_feeds`).
 *  - Central (ITSM_Central): connected with a connect key the administrator pastes.
 *
 * Nothing here runs on activation or on a schedule without one of those explicit actions.
 */
class ITSM_Services {

	const OPTION = 'itsm_services';

	public static function boot() {
		// The feed filters are always attached; they return the lists unchanged while the feeds are off.
		ITSM_Feeds::instance()->boot();
		add_filter( 'itsm_reputation_provider', array( __CLASS__, 'reputation_provider' ) );
		add_filter( 'itsm_signature_source', array( __CLASS__, 'signature_source' ) );
		add_action( 'plugins_loaded', array( __CLASS__, 'init' ), 0 );
	}

	public static function init() {
		if ( self::feeds_active() ) {
			ITSM_Feeds::instance()->boot_active();
			ITSM_Feeds::schedule();
		} elseif ( wp_next_scheduled( ITSM_Feeds::CRON ) ) {
			ITSM_Feeds::unschedule();
		}
		if ( self::is_registered() ) {
			add_action( 'itsm_daily', array( __CLASS__, 'heartbeat' ) );
		}
	}

	/* ------------------------------------------------------------------ Storage */

	public static function defaults() {
		return array(
			'registered'       => false,
			'site_token'       => '',
			'email'            => '',
			'registered_at'    => 0,
			'registered_by'    => 0,
			'prompt_dismissed' => 0,
			'last_heartbeat'   => 0,
			'last_error'       => '',
		);
	}

	public static function data() {
		$saved = get_option( self::OPTION, array() );
		return array_merge( self::defaults(), is_array( $saved ) ? $saved : array() );
	}

	public static function save( array $data ) {
		update_option( self::OPTION, array_intersect_key( array_merge( self::data(), $data ), self::defaults() ), false );
	}

	public static function is_registered() {
		$d = self::data();
		return ! empty( $d['registered'] ) && '' !== $d['site_token'];
	}

	public static function site_token() {
		$d = self::data();
		return ! empty( $d['registered'] ) && is_string( $d['site_token'] ) ? $d['site_token'] : '';
	}

	/** Threat feeds run only for a registered site whose administrator switched them on. */
	public static function feeds_active() {
		return self::is_registered() && (bool) ITSM_Options::get( 'svc_feeds' );
	}

	/** The after-activation card: shown until the site is registered or the card is dismissed. */
	public static function prompt_visible() {
		$d = self::data();
		return empty( $d['registered'] ) && empty( $d['prompt_dismissed'] );
	}

	public static function dismiss_prompt() {
		self::save( array( 'prompt_dismissed' => time() ) );
	}

	/* ------------------------------------------------------------------ Registration */

	/** Exactly what registration sends; shown to the administrator before they click. */
	public static function payload() {
		global $wp_version;
		return array(
			'site_url'       => home_url(),
			'admin_email'    => (string) get_option( 'admin_email' ),
			'plugin_version' => ITSM_VERSION,
			'wp_version'     => (string) $wp_version,
			'locale'         => get_locale(),
			'site_name'      => get_bloginfo( 'name' ),
		);
	}

	/** Human labels for the payload fields (Services screen and the activation card). */
	public static function payload_labels() {
		return array(
			'site_url'       => __( 'Site address', 'itsmalicious' ),
			'admin_email'    => __( 'Administrator e-mail', 'itsmalicious' ),
			'plugin_version' => __( 'itsMalicious version', 'itsmalicious' ),
			'wp_version'     => __( 'WordPress version', 'itsmalicious' ),
			'locale'         => __( 'Site language', 'itsmalicious' ),
			'site_name'      => __( 'Site name', 'itsmalicious' ),
		);
	}

	/**
	 * Registers the site. Called only from the admin action behind the "Register this site" button.
	 *
	 * @return array|WP_Error
	 */
	public static function register( $user_id = 0 ) {
		$body = self::payload();
		if ( ! is_email( $body['admin_email'] ) ) {
			return new WP_Error( 'no_email', __( 'The site has no valid administrator e-mail address (Settings › General).', 'itsmalicious' ) );
		}
		$r = ITSM_Api::request( 'site/register', $body );
		if ( is_wp_error( $r ) ) {
			$msg = ITSM_Api::friendly_error( $r );
			self::save( array( 'last_error' => $msg ) );
			return new WP_Error( $r->get_error_code(), $msg );
		}
		if ( empty( $r['site_token'] ) || ! is_string( $r['site_token'] ) || ! preg_match( '/^[A-Za-z0-9._\-]{16,200}$/', $r['site_token'] ) ) {
			return new WP_Error( 'bad_response', __( 'itsmalicious.com answered without a site token. Please try again.', 'itsmalicious' ) );
		}
		self::save( array(
			'registered'    => true,
			'site_token'    => $r['site_token'],
			'email'         => $body['admin_email'],
			'registered_at' => time(),
			'registered_by' => (int) $user_id,
			'last_error'    => '',
		) );
		ITSM_Utils::log( 'site_registered', $body['site_url'] );
		if ( self::feeds_active() ) {
			ITSM_Feeds::schedule( true );
		}
		return array( 'registered_at' => time() );
	}

	/** Tells itsmalicious.com (best effort) and forgets the token; the feeds stop with it. */
	public static function unregister() {
		if ( self::is_registered() ) {
			ITSM_Api::request( 'site/unregister', array(), ITSM_Api::bearer() );
		}
		self::save( array( 'registered' => false, 'site_token' => '', 'email' => '', 'registered_at' => 0, 'last_error' => '', 'prompt_dismissed' => time() ) );
		ITSM_Options::set( 'svc_feeds', 0 );
		ITSM_Feeds::unschedule();
		ITSM_Utils::log( 'site_unregistered', home_url() );
		return true;
	}

	/** Once a day: versions only, so the registration shows whether the site is still alive. */
	public static function heartbeat() {
		if ( ! self::is_registered() ) {
			return;
		}
		global $wp_version;
		$r = ITSM_Api::request( 'site/heartbeat', array( 'plugin_version' => ITSM_VERSION, 'wp_version' => (string) $wp_version ), ITSM_Api::bearer() );
		if ( is_wp_error( $r ) ) {
			if ( 'invalid_token' === $r->get_error_code() ) {
				// Registration removed on itsmalicious.com: forget it here too, without calling home again.
				self::save( array( 'registered' => false, 'site_token' => '', 'last_error' => __( 'The registration was removed on itsmalicious.com.', 'itsmalicious' ) ) );
				ITSM_Options::set( 'svc_feeds', 0 );
				ITSM_Feeds::unschedule();
			}
			return;
		}
		self::save( array( 'last_heartbeat' => time(), 'last_error' => '' ) );
	}

	/* ------------------------------------------------------------------ Filters */

	/** Reputation lookups are built in; the three scan toggles (all off by default) decide whether they run. */
	public static function reputation_provider( $provider ) {
		return null === $provider ? array( 'ITSM_Reputation', 'run' ) : $provider;
	}

	public static function signature_source( $source ) {
		return self::feeds_active() ? 'feed' : $source;
	}

	/* ------------------------------------------------------------------ Describe */

	/** Everything the Services screen needs. */
	public static function describe() {
		$d = self::data();
		return array(
			'registered'      => self::is_registered(),
			'email'           => (string) $d['email'],
			'registered_at'   => (int) $d['registered_at'],
			'registered_text' => (int) $d['registered_at'] > 0 ? date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $d['registered_at'] ) : '',
			'last_heartbeat'  => (int) $d['last_heartbeat'],
			'last_error'      => (string) $d['last_error'],
			'feeds_on'        => (bool) ITSM_Options::get( 'svc_feeds' ),
			'feeds_active'    => self::feeds_active(),
			'feeds'           => ITSM_Feeds::status(),
			'payload'         => self::payload(),
			'labels'          => self::payload_labels(),
		);
	}
}
