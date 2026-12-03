<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * Brute force protection, login hardening, password policies, reCAPTCHA, XML-RPC controls.
 */
class ITSM_Login {

	/** Whether a username was submitted in this login request (taken from the authenticate filter). */
	private $attempted = false;
	private $login_error_codes = array();

	private static $instance = null;
	private $own_error = false;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		add_filter( 'authenticate', array( $this, 'pre_auth' ), 1, 3 );
		add_filter( 'authenticate', array( $this, 'post_auth_checks' ), 99, 3 );
		add_action( 'wp_login_failed', array( $this, 'login_failed' ) );
		add_action( 'wp_login', array( $this, 'login_success' ), 10, 2 );
		add_action( 'lostpassword_post', array( $this, 'lost_password' ), 10, 2 );
		add_action( 'retrieve_password', array( $this, 'lost_password_notice' ) );

		if ( ITSM_Options::get( 'bf_hide_login_errors' ) ) {
			add_filter( 'wp_login_errors', array( $this, 'remember_error_codes' ), 999 );
			add_filter( 'login_errors', array( $this, 'generic_error' ) );
		}
		if ( ITSM_Options::get( 'bf_prevent_author_scan' ) ) {
			add_action( 'parse_request', array( $this, 'block_author_scan' ) );
			add_filter( 'redirect_canonical', array( $this, 'no_author_redirect' ), 10, 2 );
			add_filter( 'oembed_response_data', array( $this, 'strip_oembed_author' ) );
		}
		if ( ITSM_Options::get( 'bf_prevent_admin_username' ) ) {
			add_filter( 'registration_errors', array( $this, 'block_admin_registration' ), 10, 2 );
			add_filter( 'illegal_user_logins', array( $this, 'illegal_logins' ) );
		}
		add_action( 'user_profile_update_errors', array( $this, 'validate_password' ), 10, 3 );
		add_action( 'validate_password_reset', array( $this, 'validate_password_reset' ), 10, 2 );

		if ( ITSM_Options::get( 'xmlrpc_disabled' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array' );
			add_filter( 'wp_headers', function ( $h ) { unset( $h['X-Pingback'] ); return $h; } );
		} elseif ( ITSM_Options::get( 'harden_disable_pingbacks' ) ) {
			add_filter( 'xmlrpc_methods', function ( $m ) { unset( $m['pingback.ping'], $m['pingback.extensions.getPingbacks'] ); return $m; } );
		}
		if ( ITSM_Options::get( 'disable_app_passwords' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
		if ( ITSM_Options::get( 'recaptcha_enabled' ) && ITSM_Options::get( 'recaptcha_site_key' ) && ITSM_Options::get( 'recaptcha_secret_key' ) ) {
			add_action( 'login_enqueue_scripts', array( $this, 'recaptcha_scripts' ) );
			add_action( 'login_form', array( $this, 'recaptcha_field' ) );
			add_action( 'register_form', array( $this, 'recaptcha_field' ) );
			add_action( 'lostpassword_form', array( $this, 'recaptcha_field' ) );
			add_filter( 'authenticate', array( $this, 'recaptcha_verify' ), 5, 3 );
			add_filter( 'registration_errors', array( $this, 'recaptcha_verify_form' ), 5 );
			add_action( 'lostpassword_post', array( $this, 'recaptcha_verify_form' ), 5 );
		}
	}

	/* ------------------------- Authentication ------------------------- */

	public function pre_auth( $user, $username, $password ) {
		$this->attempted = '' !== (string) $username;
		if ( empty( $username ) && empty( $password ) ) {
			return $user;
		}
		$ip = ITSM_Utils::get_ip();
		if ( ITSM_Blocking::is_allowlisted( $ip ) ) {
			return $user;
		}
		if ( ITSM_Blocking::is_locked_out( $ip ) ) {
			$this->own_error = true;
			return new WP_Error( 'itsm_locked', $this->lockout_message() );
		}
		if ( ! ITSM_Options::get( 'bf_enabled' ) ) {
			return $user;
		}
		// Immediately lock out usernames on the banned list.
		$banned = array_map( 'strtolower', ITSM_Options::lines( 'bf_block_usernames' ) );
		if ( $username && in_array( strtolower( $username ), $banned, true ) && ! username_exists( $username ) ) {
			ITSM_Blocking::lockout( $ip, sprintf( /* translators: %1$s: banned username text */ __( 'Attempted to log in as banned username "%s"', 'itsmalicious' ), $username ), (int) ITSM_Options::get( 'bf_lockout_duration' ) );
			$this->record( $ip, $username, 'login', 0 );
			$this->own_error = true;
			return new WP_Error( 'itsm_locked', $this->lockout_message() );
		}
		// Immediately lock out invalid usernames.
		if ( ITSM_Options::get( 'bf_lock_invalid_users' ) && $username && ! username_exists( $username ) && ! email_exists( $username ) ) {
			ITSM_Blocking::lockout( $ip, sprintf( /* translators: %1$s: invalid username text */ __( 'Attempted to log in with invalid username "%s"', 'itsmalicious' ), $username ), (int) ITSM_Options::get( 'bf_lockout_duration' ) );
			$this->record( $ip, $username, 'login', 0 );
			$this->own_error = true;
			return new WP_Error( 'itsm_locked', $this->lockout_message() );
		}
		return $user;
	}

	/** Breached / weak password enforcement at login time. */
	public function post_auth_checks( $user, $username, $password ) {
		if ( ! $user instanceof WP_User || empty( $password ) ) {
			return $user;
		}
		$is_admin = user_can( $user, 'manage_options' ) || user_can( $user, 'edit_others_posts' ) || user_can( $user, 'publish_posts' );
		$mode     = ITSM_Options::get( 'bf_breached_passwords', 'off' );
		if ( 'off' !== $mode && ( 'all' === $mode || $is_admin ) ) {
			$breached = ITSM_Password::is_breached( $password ); // true, false, or null when the service could not be asked
			if ( true === $breached ) {
				update_user_meta( $user->ID, 'itsm_breached_password', time() );
				ITSM_Notify::breached_password( $user );
				$url = wp_lostpassword_url();
				$this->own_error = true;
				return new WP_Error( 'itsm_breached', sprintf( /* translators: %1$s: used href text */ __( 'The password you are using appears in a public data breach and cannot be used. <a href="%s">Reset your password</a> to continue.', 'itsmalicious' ), esc_url( $url ) ) );
			}
			if ( false === $breached ) {
				delete_user_meta( $user->ID, 'itsm_breached_password' ); // only a definite "not in the list" clears the flag
			}
		}
		return $user;
	}

	public function login_failed( $username ) {
		$ip = ITSM_Utils::get_ip();
		$this->record( $ip, $username, 'login', 0 );
		ITSM_Utils::log( 'login_failed', sanitize_user( (string) $username ) . ' from ' . $ip, 0 ); // detail-level event
		if ( ! ITSM_Options::get( 'bf_enabled' ) || ITSM_Blocking::is_allowlisted( $ip ) ) {
			return;
		}
		$max = (int) ITSM_Options::get( 'bf_max_login_failures', 20 );
		if ( $this->count( $ip, 'login' ) >= $max ) {
			ITSM_Blocking::lockout( $ip, sprintf( /* translators: %1$d: login failures number */ __( 'Exceeded the maximum number of login failures (%d)', 'itsmalicious' ), $max ), (int) ITSM_Options::get( 'bf_lockout_duration' ) );
		}
	}

	public function login_success( $login, $user ) {
		$ip = ITSM_Utils::get_ip();
		$this->record( $ip, $login, 'login', 1 );
		ITSM_Utils::log( 'login_success', $login . ' from ' . $ip, $user->ID ); // detail-level event
		update_user_meta( $user->ID, 'itsm_last_login', array( 'time' => time(), 'ip' => $ip ) );
		if ( user_can( $user, 'manage_options' ) ) {
			if ( ITSM_Options::get( 'alert_on_admin_login' ) ) {
				ITSM_Notify::admin_login( $user, $ip );
			}
		} elseif ( ITSM_Options::get( 'alert_on_nonadmin_login' ) ) {
			ITSM_Notify::user_login( $user, $ip );
		}
	}

	public function lost_password( $errors, $user_data = null ) {
		$ip = ITSM_Utils::get_ip();
		$this->record( $ip, is_object( $user_data ) ? $user_data->user_login : '', 'forgot', 0 );
		if ( ! ITSM_Options::get( 'bf_enabled' ) || ITSM_Blocking::is_allowlisted( $ip ) ) {
			return;
		}
		$max = (int) ITSM_Options::get( 'bf_max_forgot_password', 20 );
		if ( $this->count( $ip, 'forgot' ) >= $max ) {
			ITSM_Blocking::lockout( $ip, sprintf( /* translators: %1$d: reset attempts number */ __( 'Exceeded the maximum number of password reset attempts (%d)', 'itsmalicious' ), $max ), (int) ITSM_Options::get( 'bf_lockout_duration' ) );
			wp_die( esc_html( $this->lockout_message() ), 403 );
		}
	}

	public function lost_password_notice( $login ) {
		if ( ITSM_Options::get( 'alert_on_lost_password' ) ) {
			$u = get_user_by( 'login', $login );
			if ( $u && user_can( $u, 'manage_options' ) ) {
				ITSM_Notify::lost_password( $u, ITSM_Utils::get_ip() );
			}
		}
	}

	private function record( $ip, $username, $action, $success ) {
		global $wpdb;
		$wpdb->insert(
			$wpdb->prefix . 'itsm_login_attempts',
			array(
				'ip'         => $ip,
				'username'   => substr( (string) $username, 0, 100 ),
				'action'     => $action,
				'success'    => (int) $success,
				'user_agent' => ITSM_Utils::user_agent(),
				'created_at' => ITSM_Utils::now(),
			)
		);
	}

	private function count( $ip, $action ) {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - 60 * (int) ITSM_Options::get( 'bf_count_period', 240 ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_login_attempts WHERE ip = %s AND action = %s AND success = 0 AND created_at > %s", $ip, $action, $since ) ); // phpcs:ignore
	}

	public function lockout_message() {
		$custom = ITSM_Options::get( 'bf_custom_block_text' );
		return $custom ? wp_strip_all_tags( $custom ) : __( 'You have been temporarily locked out due to too many failed login attempts. Please try again later.', 'itsmalicious' );
	}

	/** Lets another part of this plugin show its own login message instead of the generic one. */
	public function mark_own_error() {
		$this->own_error = true;
	}

	/** Which errors WordPress is about to show on the login screen (their codes), for generic_error(). */
	public function remember_error_codes( $errors ) {
		$this->login_error_codes = is_wp_error( $errors ) ? $errors->get_error_codes() : array();
		return $errors;
	}

	public function generic_error( $error ) {
		if ( $this->own_error || ! $this->attempted ) {
			return $error;
		}
		// Only WordPress's own three messages that reveal whether an account exists are replaced; messages of
		// other plugins (membership approval, another captcha, WooCommerce) and of this plugin stay as they are.
		$codes = $this->login_error_codes;
		if ( ! $codes || array_diff( $codes, array( 'invalid_username', 'invalid_email', 'incorrect_password' ) ) ) {
			return $error;
		}
		return __( '<strong>Error:</strong> The username or password you entered is incorrect.', 'itsmalicious' );
	}

	/* ------------------------- Enumeration ------------------------- */

	public function block_author_scan( $wp ) {
		if ( is_admin() || ! $wp instanceof WP ) {
			return;
		}
		// Only the enumeration probe itself: a bare numeric ?author=N on a site with pretty permalinks (where real
		// author links never look like that). Plain-permalink sites, feeds, searches and paged archives are untouched.
		$probe = isset( $wp->query_vars['author'] ) && ctype_digit( (string) $wp->query_vars['author'] ) && '' !== (string) get_option( 'permalink_structure' )
			&& ! array_diff(
				array_keys(
					array_filter(
						$wp->query_vars,
						function ( $v ) {
							return is_array( $v ) ? (bool) $v : '' !== (string) $v;
						}
					)
				),
				array( 'author' )
			);
		if ( $probe && ! is_user_logged_in() ) {
			ITSM_Traffic::instance()->record( 'blocked', 'Author enumeration (?author=)' );
			wp_die( esc_html__( 'Forbidden', 'itsmalicious' ), 403 );
		}
	}

	public function no_author_redirect( $redirect, $request ) {
		if ( preg_match( '/[?&]author=\d+/', $request ) && ! is_user_logged_in() ) {
			return false;
		}
		return $redirect;
	}

	public function strip_oembed_author( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	public function block_admin_registration( $errors, $login ) {
		if ( in_array( strtolower( $login ), array( 'admin', 'administrator' ), true ) ) {
			$errors->add( 'itsm_admin_username', __( 'That username is not allowed.', 'itsmalicious' ) );
		}
		return $errors;
	}

	public function illegal_logins( $list ) {
		return array_merge( $list, array( 'admin', 'administrator' ) );
	}

	/* ------------------------- Password policy ------------------------- */

	public function validate_password( $errors, $update, $user ) {
		if ( empty( $user->user_pass ) ) {
			return;
		}
		$this->enforce_strength( $errors, $user->user_pass, isset( $user->ID ) ? $user->ID : 0, isset( $user->role ) ? $user->role : null );
	}

	public function validate_password_reset( $errors, $user ) {
		// WordPress core's own reset form, authenticated by the reset key core checked before this hook. A password
		// is never sanitized (that would change it); it is only measured for strength and never stored or printed.
		$pass = isset( $_POST['pass1'] ) && is_string( $_POST['pass1'] ) ? wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- core's reset form (no nonce; core verified the reset key); a password must not be altered by sanitizing, it is only measured and never stored or printed
		if ( '' !== $pass ) {
			$this->enforce_strength( $errors, $pass, $user instanceof WP_User ? $user->ID : 0 );
		}
	}

	private function enforce_strength( WP_Error $errors, $password, $user_id, $role = null ) {
		$mode     = ITSM_Options::get( 'bf_strong_passwords', 'admins' );
		$is_admin = false;
		if ( $user_id ) {
			$is_admin = user_can( $user_id, 'publish_posts' );
		} elseif ( $role ) {
			$is_admin = in_array( $role, array( 'administrator', 'editor', 'author' ), true );
		}
		if ( 'off' !== $mode && ( 'all' === $mode || $is_admin ) ) {
			if ( ! ITSM_Password::is_strong( $password ) ) {
				$errors->add( 'itsm_weak', __( '<strong>Error:</strong> Please choose a stronger password: at least 12 characters including upper and lower case letters, numbers and symbols.', 'itsmalicious' ) );
			}
		}
		$bmode = ITSM_Options::get( 'bf_breached_passwords', 'off' );
		if ( 'off' !== $bmode && ( 'all' === $bmode || $is_admin ) && true === ITSM_Password::is_breached( $password ) ) {
			$errors->add( 'itsm_breached', __( '<strong>Error:</strong> This password appears in a known data breach. Please choose a different one.', 'itsmalicious' ) );
		}
	}

	/* ------------------------- reCAPTCHA v3 ------------------------- */

	public function recaptcha_scripts() {
		wp_enqueue_script( 'itsm-recaptcha', 'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( ITSM_Options::get( 'recaptcha_site_key' ) ), array(), null, true ); // phpcs:ignore
		wp_add_inline_script( 'itsm-recaptcha', 'grecaptcha.ready(function(){grecaptcha.execute(' . wp_json_encode( ITSM_Options::get( 'recaptcha_site_key' ) ) . ',{action:"login"}).then(function(t){document.querySelectorAll(".itsm-recaptcha-token").forEach(function(e){e.value=t});});});' );
	}

	public function recaptcha_field() {
		echo '<input type="hidden" name="itsm_recaptcha_token" class="itsm-recaptcha-token" value="" />';
		wp_nonce_field( 'itsm_recaptcha', 'itsm_recaptcha_nonce', false );
	}

	public function recaptcha_verify( $user, $username, $password ) {
		if ( empty( $username ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return $user;
		}
		if ( ! $this->recaptcha_passes() ) {
			$this->own_error = true;
			return new WP_Error( 'itsm_recaptcha', __( '<strong>Error:</strong> reCAPTCHA verification failed. Please try again.', 'itsmalicious' ) );
		}
		return $user;
	}

	public function recaptcha_verify_form( $errors ) {
		if ( ! $this->recaptcha_passes() ) {
			if ( $errors instanceof WP_Error ) {
				$errors->add( 'itsm_recaptcha', __( '<strong>Error:</strong> reCAPTCHA verification failed.', 'itsmalicious' ) );
			}
		}
		return $errors;
	}

	private function recaptcha_passes() {
		$token = '';
		if ( isset( $_POST['itsm_recaptcha_token'], $_POST['itsm_recaptcha_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['itsm_recaptcha_nonce'] ) ), 'itsm_recaptcha' ) ) {
			$token = sanitize_text_field( wp_unslash( $_POST['itsm_recaptcha_token'] ) );
		}
		$res   = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array( 'timeout' => 6, 'body' => array( 'secret' => ITSM_Options::get( 'recaptcha_secret_key' ), 'response' => $token, 'remoteip' => ITSM_Utils::get_ip() ) ) );
		$data = is_wp_error( $res ) ? null : json_decode( wp_remote_retrieve_body( $res ), true );
		$bad  = is_array( $data ) && ! empty( $data['error-codes'] ) ? array_intersect( (array) $data['error-codes'], array( 'invalid-input-secret', 'missing-input-secret', 'bad-request' ) ) : array();
		if ( is_wp_error( $res ) || 200 !== (int) wp_remote_retrieve_response_code( $res ) || ! is_array( $data ) || $bad ) {
			// Google gave no judgement about this visitor (outage, error page, rejected secret key): the login is
			// not refused for that, and the event is logged so the administrator can see it.
			ITSM_Utils::log( 'recaptcha_unavailable', is_wp_error( $res ) ? $res->get_error_message() : ( $bad ? implode( ',', $bad ) : 'HTTP ' . (int) wp_remote_retrieve_response_code( $res ) ) );
			return true;
		}
		$ok   = ! empty( $data['success'] ) && ( ! isset( $data['score'] ) || (float) $data['score'] >= (float) ITSM_Options::get( 'recaptcha_threshold', 0.5 ) );
		if ( ITSM_Options::get( 'recaptcha_test_mode' ) ) {
			ITSM_Utils::log( 'recaptcha_test', wp_json_encode( $data ) );
			return true;
		}
		return $ok;
	}
}
