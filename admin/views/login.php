<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$tab = ITSM_Admin::query_key( 'tab', 'tfa' );
ITSM_Admin::tabs( 'itsmalicious-login', array( 'tfa' => __( 'Two-Factor Authentication', 'itsmalicious' ), 'recaptcha' => __( 'reCAPTCHA', 'itsmalicious' ), 'xmlrpc' => __( 'XML-RPC & Misc', 'itsmalicious' ) ), $tab );
$roles = array();
foreach ( wp_roles()->roles as $k => $r ) {
	$roles[ $k ] = translate_user_role( $r['name'] );
}
?>
<div class="itsm-card">
<?php if ( 'tfa' === $tab ) :
	$fields = array( 'tfa_enabled', 'tfa_required_roles', 'tfa_grace_period', 'tfa_remember_device', 'tfa_remember_days', 'tfa_allowlisted_ips', 'tfa_disable_xmlrpc_auth' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Two-factor authentication', 'itsmalicious' ), sprintf( /* translators: %1$s: app href text */ __( 'Users enable 2FA from their own profile page using any TOTP authenticator app. <a href="%s">Set up 2FA for your account →</a>', 'itsmalicious' ), esc_url( get_edit_profile_url() . '#itsm-2fa' ) ) );
	ITSM_Admin::field( 'tfa_enabled', __( 'Enable two-factor authentication', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'tfa_required_roles', __( 'Require 2FA for these roles', 'itsmalicious' ), 'checkboxes', array( 'options' => $roles ) );
	ITSM_Admin::field( 'tfa_grace_period', __( 'Grace period before 2FA is enforced', 'itsmalicious' ), 'number', array( 'min' => 0, 'unit' => __( 'days', 'itsmalicious' ), 'desc' => __( 'Users in required roles see a reminder and can still log in during the grace period.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'tfa_remember_device', __( 'Allow remembering a device', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'tfa_remember_days', __( 'Remember device for', 'itsmalicious' ), 'number', array( 'min' => 1, 'unit' => __( 'days', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'tfa_allowlisted_ips', __( 'Allowlisted IPs that skip 2FA', 'itsmalicious' ), 'textarea', array( 'rows' => 2, 'desc' => __( 'e.g. your office network. One per line.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'tfa_disable_xmlrpc_auth', __( 'Disable XML-RPC authentication for 2FA users', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'XML-RPC cannot prompt for a code, so it would otherwise bypass 2FA.', 'itsmalicious' ) ) );
	ITSM_Admin::form_close();
	$users_2fa = get_users( array( 'meta_key' => 'itsm_2fa_active', 'meta_value' => 1, 'fields' => array( 'ID', 'user_login', 'user_email' ) ) ); // phpcs:ignore WordPress.DB.SlowDBQuery -- the only way to list users with 2FA enabled; admin screen, small result set.
	echo '<h3>' . esc_html__( 'Users with 2FA active', 'itsmalicious' ) . ' (' . count( $users_2fa ) . ')</h3>';
	if ( $users_2fa ) {
		echo '<ul class="itsm-list">';
		foreach ( $users_2fa as $u ) {
			echo '<li><span>' . esc_html( $u->user_login ) . ' &lt;' . esc_html( $u->user_email ) . '&gt;</span><a href="' . esc_url( get_edit_user_link( $u->ID ) . '#itsm-2fa' ) . '">' . esc_html__( 'Manage', 'itsmalicious' ) . '</a></li>';
		}
		echo '</ul>';
	} else {
		echo '<p class="itsm-muted">' . esc_html__( 'Nobody has enabled 2FA yet.', 'itsmalicious' ) . '</p>';
	}
elseif ( 'recaptcha' === $tab ) :
	$fields = array( 'recaptcha_enabled', 'recaptcha_site_key', 'recaptcha_secret_key', 'recaptcha_threshold', 'recaptcha_test_mode' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Google reCAPTCHA v3', 'itsmalicious' ), __( 'Adds invisible bot detection to the login, registration and lost-password forms. Requires v3 keys from google.com/recaptcha. When enabled, Google receives visitor data on those forms (see readme).', 'itsmalicious' ) );
	ITSM_Admin::field( 'recaptcha_enabled', __( 'Enable reCAPTCHA on login and registration', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'recaptcha_site_key', __( 'Site key', 'itsmalicious' ), 'text' );
	ITSM_Admin::field( 'recaptcha_secret_key', __( 'Secret key', 'itsmalicious' ), 'password' );
	ITSM_Admin::field( 'recaptcha_threshold', __( 'Human/bot threshold score', 'itsmalicious' ), 'number', array( 'min' => 0, 'max' => 1, 'step' => 0.1, 'desc' => __( 'Scores below this are treated as bots. 0.5 is a good start.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'recaptcha_test_mode', __( 'Run in test mode', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Logs scores to the audit log without blocking anyone.', 'itsmalicious' ) ) );
	ITSM_Admin::form_close();
else :
	$fields = array( 'xmlrpc_disabled', 'harden_disable_pingbacks', 'disable_app_passwords', 'harden_block_user_enum_rest' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'XML-RPC', 'itsmalicious' ) );
	ITSM_Admin::field( 'xmlrpc_disabled', __( 'Disable XML-RPC completely', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Breaks the WordPress mobile app and some Jetpack features. Recommended if you do not use them.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'harden_disable_pingbacks', __( 'Disable pingback method only', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Prevents your site being used in DDoS amplification while keeping XML-RPC available.', 'itsmalicious' ) ) );
	ITSM_Admin::section( __( 'Other', 'itsmalicious' ) );
	ITSM_Admin::field( 'disable_app_passwords', __( 'Disable application passwords', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'harden_block_user_enum_rest', __( 'Block user enumeration through the REST API', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Hides /wp-json/wp/v2/users from visitors that are not logged in.', 'itsmalicious' ) ) );
	ITSM_Admin::form_close();
endif; ?>
</div>
<div class="itsm-card">
	<h3><?php esc_html_e( 'Recent login activity', 'itsmalicious' ); ?></h3>
	<?php global $wpdb; $rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}itsm_login_attempts ORDER BY id DESC LIMIT 30" ); // phpcs:ignore ?>
	<?php if ( $rows ) : ?>
	<table class="widefat striped itsm-table"><thead><tr><th><?php esc_html_e( 'Time', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'IP', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Username', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Action', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Result', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'User agent', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
	<?php foreach ( $rows as $r ) : ?><tr><td><?php echo esc_html( get_date_from_gmt( $r->created_at, 'M j, H:i' ) ); ?></td><td><code><?php echo esc_html( $r->ip ); ?></code></td><td><?php echo esc_html( $r->username ); ?></td><td><?php echo esc_html( $r->action ); ?></td><td><?php echo $r->success ? '<span class="itsm-pill itsm-ok">OK</span>' : '<span class="itsm-pill itsm-bad">' . esc_html__( 'Failed', 'itsmalicious' ) . '</span>'; ?></td><td class="itsm-ua"><?php echo esc_html( wp_trim_words( $r->user_agent, 8, '…' ) ); ?></td><td><?php if ( ! $r->success ) : ?><button class="button button-small itsm-quick-block" data-ip="<?php echo esc_attr( $r->ip ); ?>"><?php esc_html_e( 'Block', 'itsmalicious' ); ?></button><?php endif; ?></td></tr><?php endforeach; ?>
	</tbody></table>
	<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'No login attempts recorded yet.', 'itsmalicious' ); ?></p><?php endif; ?>
</div>
