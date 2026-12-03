<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Two-factor authentication (TOTP apps + recovery codes), required-roles, grace period,
 * remembered devices, and IP allowlist.
 */
class ITSM_TwoFactor {

	/** ID of the user whose code was verified in this request. */
	private $passed = 0;

	/** The code that passed, spent once the login has succeeded. */
	private $passed_code = '';

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		if ( ! ITSM_Options::get( 'tfa_enabled' ) ) {
			return;
		}
		add_filter( 'authenticate', array( $this, 'intercept' ), 50, 3 );
		if ( self::in_use() ) { // the login forms are only extended once an account has set up two-factor
			add_action( 'login_form', array( $this, 'login_field' ) );
			add_filter( 'login_form_middle', array( $this, 'login_field_markup' ) );
			add_action( 'woocommerce_login_form', array( $this, 'login_field' ) );
		}
		add_action( 'wp_login', array( $this, 'after_login' ), 10, 2 );
		add_action( 'show_user_profile', array( $this, 'profile_section' ) );
		add_action( 'edit_user_profile', array( $this, 'profile_section' ) );
		add_action( 'admin_notices', array( $this, 'grace_notice' ) );
		if ( ITSM_Options::get( 'tfa_disable_xmlrpc_auth' ) ) {
			add_filter( 'xmlrpc_login_error', array( $this, 'xmlrpc_deny' ), 10, 2 );
			add_filter( 'authenticate', array( $this, 'xmlrpc_auth_block' ), 60, 3 );
		}
	}

	public static function is_enabled_for( $user_id ) {
		return (bool) get_user_meta( $user_id, 'itsm_2fa_secret', true ) && get_user_meta( $user_id, 'itsm_2fa_active', true );
	}

	public static function is_required_for( WP_User $user ) {
		$roles = (array) ITSM_Options::get( 'tfa_required_roles', array() );
		return (bool) array_intersect( $roles, (array) $user->roles );
	}

	public function xmlrpc_auth_block( $user, $username, $password ) {
		if ( $user instanceof WP_User && defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST && self::is_enabled_for( $user->ID ) ) {
			return new WP_Error( 'itsm_2fa_xmlrpc', __( 'XML-RPC authentication is disabled for accounts with two-factor authentication.', 'itsmalicious' ) );
		}
		return $user;
	}

	public function xmlrpc_deny( $error, $user ) {
		return $error;
	}

	public function intercept( $user, $username, $password ) {
		// No password means WordPress is re-reading an existing login cookie (issued only after a passed code) or
		// an application password; those are not new logins. XML-RPC has its own switch (tfa_disable_xmlrpc_auth).
		if ( ! $user instanceof WP_User || '' === (string) $password || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return $user;
		}
		if ( ITSM_Utils::ip_in_list( ITSM_Utils::get_ip(), ITSM_Options::lines( 'tfa_allowlisted_ips' ) ) ) {
			return $user;
		}
		if ( ! self::is_enabled_for( $user->ID ) ) {
			if ( self::is_required_for( $user ) ) {
				$deadline = $this->grace_deadline( $user );
				if ( time() > $deadline ) {
					$this->own_error();
					return new WP_Error( 'itsm_2fa_required', sprintf( /* translators: %1$s: it Account text */ __( 'Two-factor authentication is required for your account. Please contact an administrator to activate it. (Account: %s)', 'itsmalicious' ), $user->user_login ) );
				}
			}
			return $user;
		}
		if ( $this->device_remembered( $user->ID ) ) {
			return $user;
		}
		// The code is checked here, inside WordPress's own login: when it is right this filter simply lets the
		// user through and WordPress completes the login itself (cookies, hooks, other plugins' checks).
		$fresh = isset( $_POST['itsm_2fa_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['itsm_2fa_nonce'] ) ), 'itsm_2fa_login' );
		$typed = $fresh && isset( $_POST['itsm_code'] ) ? preg_replace( '/[^A-Za-z0-9\-]/', '', sanitize_text_field( wp_unslash( $_POST['itsm_code'] ) ) ) : '';
		$sent  = isset( $_POST['itsm_code'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- presence check only, to tell the user the form expired; the value is never read without a valid nonce
		$this->own_error();
		if ( ! $fresh && $sent ) {
			return new WP_Error( 'itsm_2fa_expired', __( 'The login form has expired. Reload the page and log in again.', 'itsmalicious' ) );
		}
		if ( '' === $typed ) {
			return new WP_Error( 'itsm_2fa_code', __( 'This account uses two-factor authentication. Enter the 6-digit code from your authenticator app (or a recovery code) in the "Authentication code" field and log in again.', 'itsmalicious' ) );
		}
		// Checked here without being used up: the code is spent in after_login(), once WordPress has really
		// logged the user in (a later check by WordPress or another plugin may still refuse the login).
		if ( ! $this->verify_user_code( $user->ID, $typed, false ) ) {
			return new WP_Error( 'itsm_2fa_invalid', __( 'Invalid authentication code. Please try again.', 'itsmalicious' ) );
		}
		$this->passed      = $user->ID;
		$this->passed_code = $typed;
		return $user;
	}

	/** Two-factor messages must reach the user as they are, not be replaced by the generic login error. */
	private function own_error() {
		if ( class_exists( 'ITSM_Login' ) ) {
			ITSM_Login::instance()->mark_own_error();
		}
	}

	/**
	 * Has any account of this site activated two-factor? Kept as a small option (set when an account activates
	 * or deactivates it; worked out once for sites upgraded from a release that did not keep it).
	 */
	public static function in_use() {
		$flag = get_option( 'itsm_2fa_in_use', null );
		if ( null === $flag ) {
			$flag = self::refresh_in_use();
		}
		return (bool) $flag;
	}

	public static function refresh_in_use() {
		$users = get_users( array( 'meta_key' => 'itsm_2fa_active', 'meta_value' => '1', 'number' => 1, 'fields' => 'ID' ) ); // phpcs:ignore WordPress.DB.SlowDBQuery -- one row, run only when an account switches two-factor on or off
		$flag  = $users ? 1 : 0;
		update_option( 'itsm_2fa_in_use', $flag );
		return $flag;
	}

	/** Prints the code field into login forms that are not wp-login.php (wp_login_form()). */
	public function login_field_markup( $html ) {
		ob_start();
		$this->login_field();
		return $html . ob_get_clean();
	}


	/** Adds the "Authentication code" field to the WordPress login form. Accounts without two-factor leave it empty. */
	public function login_field() {
		?>
		<p>
			<label for="itsm_code"><?php esc_html_e( 'Authentication code', 'itsmalicious' ); ?></label>
			<input type="text" name="itsm_code" id="itsm_code" class="input" size="20" autocomplete="one-time-code" inputmode="numeric" />
			<span class="description"><?php esc_html_e( 'Only if two-factor authentication is switched on for your account.', 'itsmalicious' ); ?></span>
		</p>
		<?php if ( ITSM_Options::get( 'tfa_remember_device' ) ) : ?>
		<p class="forgetmenot"><label><input type="checkbox" name="itsm_remember_device" value="1" /> <?php echo esc_html( sprintf( /* translators: %d: number of days */ __( 'Do not ask for a code on this device for %d days', 'itsmalicious' ), (int) ITSM_Options::get( 'tfa_remember_days', 30 ) ) ); ?></label></p>
		<?php endif; ?>
		<?php
		wp_nonce_field( 'itsm_2fa_login', 'itsm_2fa_nonce', false );
	}

	/** After WordPress has logged the user in: remember the device when asked to (only if the code was checked in this request). */
	public function after_login( $user_login, $user ) {
		if ( ! $user instanceof WP_User || $this->passed !== $user->ID ) {
			return;
		}
		$this->verify_user_code( $user->ID, $this->passed_code, true ); // spends the code: it cannot be used again
		$this->passed_code = '';
		if ( ! ITSM_Options::get( 'tfa_remember_device' ) ) {
			return;
		}
		if ( isset( $_POST['itsm_remember_device'], $_POST['itsm_2fa_nonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST['itsm_2fa_nonce'] ) ), 'itsm_2fa_login' ) ) {
			$this->remember_device( $user->ID );
		}
	}

	private function grace_deadline( WP_User $user ) {
		$start = (int) get_user_meta( $user->ID, 'itsm_2fa_grace_start', true );
		if ( ! $start ) {
			$start = time();
			update_user_meta( $user->ID, 'itsm_2fa_grace_start', $start );
		}
		return $start + (int) ITSM_Options::get( 'tfa_grace_period', 10 ) * DAY_IN_SECONDS;
	}

	public function grace_notice() {
		$user = wp_get_current_user();
		if ( ! $user->ID || self::is_enabled_for( $user->ID ) || ! self::is_required_for( $user ) ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'profile' ), true ) ) {
			return; // shown on the Dashboard and the user's own profile only
		}
		$left = max( 0, (int) ceil( ( $this->grace_deadline( $user ) - time() ) / DAY_IN_SECONDS ) );
		printf( '<div class="notice notice-warning"><p>%s <a href="%s">%s</a></p></div>', esc_html( sprintf( /* translators: %1$d: You have number */ _n( 'Two-factor authentication is required for your role. You have %d day left to activate it.', 'Two-factor authentication is required for your role. You have %d days left to activate it.', $left, 'itsmalicious' ), $left ) ), esc_url( get_edit_profile_url() . '#itsm-2fa' ), esc_html__( 'Set up now', 'itsmalicious' ) );
	}

	private function device_remembered( $user_id ) {
		if ( ! ITSM_Options::get( 'tfa_remember_device' ) || empty( $_COOKIE['itsm_2fa_device'] ) ) {
			return false;
		}
		$cookie = sanitize_text_field( wp_unslash( $_COOKIE['itsm_2fa_device'] ) );
		$known  = (array) get_user_meta( $user_id, 'itsm_2fa_devices', true );
		$hash   = ITSM_Utils::sign( 'itsm_2fa_device|' . $cookie );
		return isset( $known[ $hash ] ) && $known[ $hash ] > time();
	}

	private function remember_device( $user_id ) {
		$raw   = bin2hex( random_bytes( 24 ) );
		$hash  = ITSM_Utils::sign( 'itsm_2fa_device|' . $raw );
		$known = (array) get_user_meta( $user_id, 'itsm_2fa_devices', true );
		$known = array_filter( $known, function ( $exp ) { return $exp > time(); } );
		$days  = (int) ITSM_Options::get( 'tfa_remember_days', 30 );
		$known[ $hash ] = time() + $days * DAY_IN_SECONDS;
		update_user_meta( $user_id, 'itsm_2fa_devices', $known );
		setcookie( 'itsm_2fa_device', $raw, time() + $days * DAY_IN_SECONDS, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN, is_ssl(), true );
	}

	public function verify_user_code( $user_id, $code, $consume = true ) {
		$secret = get_user_meta( $user_id, 'itsm_2fa_secret', true );
		if ( $secret ) {
			$slice = ITSM_TOTP::verify( $secret, $code );
			if ( false !== $slice ) {
				$last = (int) get_user_meta( $user_id, 'itsm_2fa_last_slice', true );
				if ( $slice <= $last ) {
					return false; // replay
				}
				if ( $consume ) {
					update_user_meta( $user_id, 'itsm_2fa_last_slice', $slice );
				}
				return true;
			}
		}
		$codes = (array) get_user_meta( $user_id, 'itsm_2fa_recovery', true );
		$code  = strtolower( preg_replace( '/[^a-z0-9]/i', '', $code ) );
		foreach ( $codes as $i => $hash ) {
			if ( wp_check_password( $code, $hash ) ) {
				if ( $consume ) {
					unset( $codes[ $i ] );
					update_user_meta( $user_id, 'itsm_2fa_recovery', array_values( $codes ) );
				}
				return true;
			}
		}
		return false;
	}

	/* ---------------------- Profile UI ---------------------- */

	public function profile_section( $user ) {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}
		$active = self::is_enabled_for( $user->ID );
		$own    = get_current_user_id() === (int) $user->ID; // a 2FA secret and recovery codes are only ever shown to their owner
		$pending = '';
		if ( ! $active && $own ) {
			$pending = ITSM_TOTP::generate_secret(); // a new key on every visit: a key seen earlier cannot be reused
			update_user_meta( $user->ID, 'itsm_2fa_pending_secret', $pending );
		}
		?>
		<h2 id="itsm-2fa"><?php esc_html_e( 'Two-Factor Authentication (itsMalicious)', 'itsmalicious' ); ?></h2>
		<table class="form-table" role="presentation">
			<tr>
				<th><?php esc_html_e( 'Status', 'itsmalicious' ); ?></th>
				<td>
					<?php if ( $active ) : ?>
						<span class="itsm-2fa-state is-on">● <?php esc_html_e( 'Active', 'itsmalicious' ); ?></span>
						<p><button type="button" class="button itsm-2fa-deactivate" data-user="<?php echo (int) $user->ID; ?>" data-nonce="<?php echo esc_attr( wp_create_nonce( 'itsm_2fa_manage' ) ); ?>"><?php esc_html_e( 'Deactivate', 'itsmalicious' ); ?></button>
						<?php if ( $own ) : ?><button type="button" class="button itsm-2fa-regen" data-user="<?php echo (int) $user->ID; ?>" data-nonce="<?php echo esc_attr( wp_create_nonce( 'itsm_2fa_manage' ) ); ?>"><?php esc_html_e( 'Generate new recovery codes', 'itsmalicious' ); ?></button><?php endif; ?></p>
						<div class="itsm-2fa-output"></div>
					<?php elseif ( ! $own ) : ?>
						<span class="itsm-2fa-state is-off">● <?php esc_html_e( 'Not active', 'itsmalicious' ); ?></span>
						<p class="description"><?php esc_html_e( 'Only this user can set up two-factor authentication, from their own profile.', 'itsmalicious' ); ?></p>
					<?php else : ?>
						<span class="itsm-2fa-state is-off">● <?php esc_html_e( 'Not active', 'itsmalicious' ); ?></span>
						<ol class="itsm-2fa-steps">
							<li><?php esc_html_e( 'Install an authenticator app (Google Authenticator, Authy, 1Password, Microsoft Authenticator).', 'itsmalicious' ); ?></li>
							<li><?php esc_html_e( 'Scan this QR code or enter the key manually:', 'itsmalicious' ); ?>
								<div id="itsm-2fa-qr" data-uri="<?php echo esc_attr( ITSM_TOTP::otpauth_uri( $pending, $user->user_login, wp_parse_url( home_url(), PHP_URL_HOST ) ) ); ?>" class="itsm-2fa-qr"></div>
								<code class="itsm-2fa-secret"><?php echo esc_html( chunk_split( $pending, 4, ' ' ) ); ?></code></li>
							<li><?php esc_html_e( 'Enter the 6-digit code shown in the app:', 'itsmalicious' ); ?><br />
								<input type="text" id="itsm-2fa-code" class="regular-text itsm-2fa-code" inputmode="numeric" autocomplete="off" />
								<button type="button" class="button button-primary itsm-2fa-activate" data-user="<?php echo (int) $user->ID; ?>" data-nonce="<?php echo esc_attr( wp_create_nonce( 'itsm_2fa_manage' ) ); ?>"><?php esc_html_e( 'Activate', 'itsmalicious' ); ?></button></li>
						</ol>
						<div class="itsm-2fa-output"></div>
					<?php endif; ?>
				</td>
			</tr>
		</table>
		<?php
	}

	/** AJAX handlers (called from ITSM_Admin). */
	public static function ajax_manage() {
		check_ajax_referer( 'itsm_2fa_manage', 'nonce' );
		$uid = isset( $_POST['user'] ) ? absint( wp_unslash( $_POST['user'] ) ) : 0;
		if ( ! $uid || ! current_user_can( 'edit_user', $uid ) ) {
			wp_send_json_error( __( 'Not allowed', 'itsmalicious' ) );
		}
		$op = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';
		if ( in_array( $op, array( 'activate', 'regen' ), true ) && get_current_user_id() !== $uid ) {
			wp_send_json_error( __( 'Only the account owner can do this.', 'itsmalicious' ) ); // secrets and recovery codes go to their owner only
		}
		if ( 'activate' === $op ) {
			$secret = get_user_meta( $uid, 'itsm_2fa_pending_secret', true );
			$code   = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
			if ( ! $secret || false === ITSM_TOTP::verify( $secret, $code ) ) {
				wp_send_json_error( __( 'The code did not match. Check the time on your phone and try again.', 'itsmalicious' ) );
			}
			update_user_meta( $uid, 'itsm_2fa_secret', $secret );
			update_user_meta( $uid, 'itsm_2fa_active', 1 );
			delete_user_meta( $uid, 'itsm_2fa_pending_secret' );
			$codes = ITSM_TOTP::recovery_codes();
			update_user_meta( $uid, 'itsm_2fa_recovery', array_map( 'wp_hash_password', $codes ) );
			update_option( 'itsm_2fa_in_use', 1 );
			ITSM_Utils::log( '2fa_activated', 'user ' . $uid );
			wp_send_json_success( array( 'message' => __( 'Two-factor authentication is now active. Save these recovery codes somewhere safe; each can be used once.', 'itsmalicious' ), 'codes' => $codes ) );
		}
		if ( 'deactivate' === $op ) {
			delete_user_meta( $uid, 'itsm_2fa_secret' );
			delete_user_meta( $uid, 'itsm_2fa_active' );
			delete_user_meta( $uid, 'itsm_2fa_recovery' );
			delete_user_meta( $uid, 'itsm_2fa_devices' );
			self::refresh_in_use();
			ITSM_Utils::log( '2fa_deactivated', 'user ' . $uid );
			wp_send_json_success( array( 'message' => __( 'Two-factor authentication deactivated.', 'itsmalicious' ), 'reload' => true ) );
		}
		if ( 'regen' === $op ) {
			$codes = ITSM_TOTP::recovery_codes();
			update_user_meta( $uid, 'itsm_2fa_recovery', array_map( 'wp_hash_password', $codes ) );
			wp_send_json_success( array( 'message' => __( 'New recovery codes generated. Old codes no longer work.', 'itsmalicious' ), 'codes' => $codes ) );
		}
		wp_send_json_error( 'Unknown op' );
	}
}
