<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$svc = ITSM_Services::describe();
$cen = ITSM_Central::describe();
// One-click link from the Central dashboard: the key is only prefilled here; it is accepted only when the
// administrator clicks "Connect this site" (ajax request with the itsm_ajax nonce and manage_options).
$prefill   = ITSM_Central::parse_connect_key( ITSM_Admin::query_text( 'itsm_connect' ) );
$ico_reg   = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M9 12l2 2 4-4"/></svg>';
$ico_cloud = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 18a4 4 0 01-.5-7.97A6 6 0 0118.3 9.5 3.5 3.5 0 0118 18H7z"/><path d="M12 13v6M9.5 15.5L12 13l2.5 2.5"/></svg>';
$feeds     = $svc['feeds'];
?>
<div class="itsm-grid itsm-grid-2 itsm-account" id="itsm-account">

	<section class="itsm-card itsm-services-card" data-registered="<?php echo $svc['registered'] ? '1' : '0'; ?>">
		<div class="itsm-card-head">
			<span class="itsm-card-ico"><?php echo wp_kses( $ico_reg, ITSM_Admin::svg_tags() ); ?></span>
			<div>
				<h3><?php esc_html_e( 'Registration with itsmalicious.com', 'itsmalicious' ); ?></h3>
				<p class="itsm-muted"><?php esc_html_e( 'Optional. Nothing is sent until you click the button below.', 'itsmalicious' ); ?></p>
			</div>
			<div class="itsm-plan"><span class="itsm-pill <?php echo $svc['registered'] ? 'itsm-ok' : ''; ?>"><?php echo $svc['registered'] ? esc_html__( 'Registered', 'itsmalicious' ) : esc_html__( 'Not registered', 'itsmalicious' ); ?></span></div>
		</div>

		<p><?php esc_html_e( 'Registering tells itsmalicious.com that this site runs the plugin, so you can be reached about security updates and switch on the hourly threat feeds. This is exactly what is sent, once, when you register:', 'itsmalicious' ); ?></p>
		<dl class="itsm-kv itsm-payload">
			<?php foreach ( $svc['payload'] as $k => $v ) : ?>
			<dt><?php echo esc_html( $svc['labels'][ $k ] ); ?></dt><dd><?php echo esc_html( $v ); ?></dd>
			<?php endforeach; ?>
		</dl>
		<p class="description"><?php esc_html_e( 'Afterwards, once a day, the registration token, the site address and the plugin and WordPress versions are sent, so the registration shows whether the site is still active. No visitor data, no content and no settings are ever sent. You can remove the registration at any time.', 'itsmalicious' ); ?> <a href="https://itsmalicious.com/terms" target="_blank" rel="noopener"><?php esc_html_e( 'Terms of use', 'itsmalicious' ); ?></a> · <a href="https://itsmalicious.com/privacy" target="_blank" rel="noopener"><?php esc_html_e( 'Privacy policy', 'itsmalicious' ); ?></a></p>
		<?php if ( '' !== $svc['last_error'] ) : ?><p class="itsm-error-line" id="itsm-services-error"><?php echo esc_html( $svc['last_error'] ); ?></p><?php else : ?><p class="itsm-error-line" id="itsm-services-error" hidden></p><?php endif; ?>

		<?php if ( ! $svc['registered'] ) : ?>
		<p><label class="itsm-check"><input type="checkbox" id="itsm-register-feeds" /> <?php esc_html_e( 'Also switch on the threat feeds (hourly download of new malware signatures, a malicious IP list and firewall rules)', 'itsmalicious' ); ?></label></p>
		<div class="itsm-actions">
			<button type="button" class="button button-primary" id="itsm-services-register"><?php esc_html_e( 'Register this site', 'itsmalicious' ); ?></button>
		</div>
		<?php else : ?>
		<dl class="itsm-kv">
			<dt><?php esc_html_e( 'Registered', 'itsmalicious' ); ?></dt><dd><?php echo esc_html( $svc['registered_text'] ); ?></dd>
			<dt><?php esc_html_e( 'E-mail on file', 'itsmalicious' ); ?></dt><dd><?php echo esc_html( $svc['email'] ); ?></dd>
		</dl>
		<h4><?php esc_html_e( 'Threat feeds', 'itsmalicious' ); ?></h4>
		<?php ITSM_Admin::form_open( array( 'svc_feeds' ) ); ?>
		<?php ITSM_Admin::field( 'svc_feeds', __( 'Download threat feeds every hour', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'New malware signatures, a list of attacking IP addresses and firewall rules from itsmalicious.com. Each request carries the registration token and the site address, nothing else.', 'itsmalicious' ) ) ); ?>
		<?php if ( $svc['feeds_active'] ) : ?>
		<p class="description">
			<?php
			/* translators: 1: number of signatures, 2: number of blocked IP ranges, 3: number of firewall rules */
			echo esc_html( sprintf( __( 'Loaded: %1$d signatures, %2$d IP ranges, %3$d firewall rules.', 'itsmalicious' ), (int) $feeds['signatures']['count'], (int) $feeds['ips']['count'], (int) $feeds['waf_rules']['count'] ) );
			echo ' ';
			/* translators: %s: human time difference */
			echo esc_html( $feeds['last_success'] ? sprintf( __( 'Last update %s ago.', 'itsmalicious' ), human_time_diff( (int) $feeds['last_success'] ) ) : __( 'Waiting for the first download.', 'itsmalicious' ) );
			if ( '' !== $feeds['last_error'] ) {
				echo ' <span class="itsm-warn">' . esc_html( $feeds['last_error'] ) . '</span>';
			}
			?>
			<button type="button" class="button button-small" id="itsm-feeds-refresh"><?php esc_html_e( 'Fetch now', 'itsmalicious' ); ?></button>
		</p>
		<?php endif; ?>
		<?php ITSM_Admin::form_close(); ?>
		<div class="itsm-actions">
			<button type="button" class="button itsm-danger" id="itsm-services-unregister"><?php esc_html_e( 'Unregister', 'itsmalicious' ); ?></button>
		</div>
		<?php endif; ?>
	</section>

	<section class="itsm-card itsm-central-card" data-connected="<?php echo $cen['connected'] ? '1' : '0'; ?>">
		<div class="itsm-card-head">
			<span class="itsm-card-ico"><?php echo wp_kses( $ico_cloud, ITSM_Admin::svg_tags() ); ?></span>
			<div>
				<h3><?php esc_html_e( 'Central', 'itsmalicious' ); ?></h3>
				<p class="itsm-muted"><?php esc_html_e( 'See every site you look after on one dashboard at itsmalicious.com.', 'itsmalicious' ); ?></p>
			</div>
			<div class="itsm-plan"><span class="itsm-pill <?php echo $cen['connected'] ? 'itsm-ok' : ''; ?>"><?php echo $cen['connected'] ? esc_html__( 'Connected', 'itsmalicious' ) : esc_html__( 'Not connected', 'itsmalicious' ); ?></span></div>
		</div>

		<?php if ( ! $cen['connected'] ) : ?>
		<p><?php esc_html_e( 'Add this site on itsmalicious.com, open its Plugin tab and copy the connect key (or use the one-click link there). Central then receives a summary after every scan and once a day, so you can see every site you look after in one place. Central only receives reports: it cannot start scans, change settings or apply fixes on this site.', 'itsmalicious' ); ?></p>
		<?php if ( '' !== $cen['last_error'] ) : ?><p class="itsm-error-line" id="itsm-central-error"><?php echo esc_html( $cen['last_error'] ); ?></p><?php else : ?><p class="itsm-error-line" id="itsm-central-error" hidden></p><?php endif; ?>
		<div class="itsm-keyform">
			<label class="screen-reader-text" for="itsm-connect-key"><?php esc_html_e( 'Connect key', 'itsmalicious' ); ?></label>
			<input type="text" id="itsm-connect-key" class="regular-text code" value="<?php echo esc_attr( $prefill ); ?>" placeholder="<?php esc_attr_e( 'Connect key from itsmalicious.com', 'itsmalicious' ); ?>" autocomplete="off" spellcheck="false" />
			<button type="button" class="button button-primary" id="itsm-central-connect"><?php esc_html_e( 'Connect this site', 'itsmalicious' ); ?></button>
		</div>
		<?php if ( '' !== $prefill ) : ?><p class="description"><?php esc_html_e( 'The connect key from the link has been filled in. Click "Connect this site" to continue.', 'itsmalicious' ); ?></p><?php endif; ?>
		<ol class="itsm-connect-steps" id="itsm-connect-steps" aria-live="polite">
			<li data-step="1"><span class="itsm-stepdot"></span><span><?php esc_html_e( 'Preparing a secure connection key', 'itsmalicious' ); ?></span></li>
			<li data-step="2"><span class="itsm-stepdot"></span><span><?php esc_html_e( 'Registering with itsMalicious Central', 'itsmalicious' ); ?></span></li>
			<li data-step="3"><span class="itsm-stepdot"></span><span><?php esc_html_e( 'Connected — sending first report', 'itsmalicious' ); ?></span></li>
		</ol>
		<?php else : ?>
		<dl class="itsm-kv">
			<dt><?php esc_html_e( 'Account', 'itsmalicious' ); ?></dt><dd><?php echo '' !== $cen['email_masked'] ? esc_html( $cen['email_masked'] ) : '—'; ?></dd>
			<dt><?php esc_html_e( 'Connected', 'itsmalicious' ); ?></dt><dd><?php echo esc_html( $cen['connected_text'] ); ?></dd>
			<dt><?php esc_html_e( 'Last report', 'itsmalicious' ); ?></dt><dd id="itsm-central-last-report"><?php echo esc_html( $cen['last_report'] ); ?></dd>
			<dt><?php esc_html_e( 'Site id', 'itsmalicious' ); ?></dt><dd>#<?php echo (int) $cen['site_id']; ?></dd>
		</dl>
		<?php if ( '' !== $cen['last_error'] ) : ?><p class="itsm-error-line" id="itsm-central-error"><?php echo esc_html( $cen['last_error'] ); ?></p><?php else : ?><p class="itsm-error-line" id="itsm-central-error" hidden></p><?php endif; ?>
		<p class="description"><?php esc_html_e( 'Reports go out after every scan, when the firewall status changes and once a day. They only travel one way: Central cannot start scans, change settings or apply fixes on this site; every action is taken here, on this dashboard.', 'itsmalicious' ); ?></p>
		<div class="itsm-actions">
			<button type="button" class="button button-primary" id="itsm-central-report"><?php esc_html_e( 'Send report now', 'itsmalicious' ); ?></button>
			<a class="button" href="https://itsmalicious.com/dashboard" target="_blank" rel="noopener"><?php esc_html_e( 'Open Central', 'itsmalicious' ); ?></a>
			<button type="button" class="button itsm-danger" id="itsm-central-disconnect"><?php esc_html_e( 'Disconnect', 'itsmalicious' ); ?></button>
		</div>
		<?php endif; ?>
	</section>
</div>

<div class="itsm-card itsm-privacy-card">
	<h3><?php esc_html_e( 'Other outside services', 'itsmalicious' ); ?></h3>
	<p class="itsm-muted"><?php esc_html_e( 'Every lookup that leaves this server is listed here with the setting that controls it. All of them are off until you switch them on; WordPress.org is the only service used by default (file checksums and original files for verification and repair, the same API WordPress uses for updates).', 'itsmalicious' ); ?></p>
	<ul class="itsm-tips itsm-plan-list">
		<li><strong><?php esc_html_e( 'WPVulnerability', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'known-vulnerability lookups by plugin/theme slug.', 'itsmalicious' ); ?> <a href="<?php echo esc_url( ( ITSM_Admin::nav_url( 'itsmalicious-options', array( 'tab' => 'scan' ) ) . '#itsm-group-health' ) ); ?>"><?php esc_html_e( 'Scan Options › Site health', 'itsmalicious' ); ?></a></li>
		<li><strong><?php esc_html_e( 'Have I Been Pwned', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'breached-password checks (first 5 characters of a hash).', 'itsmalicious' ); ?> <a href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-login' ) ); ?>"><?php esc_html_e( 'Login Security', 'itsmalicious' ); ?></a></li>
		<li><strong><?php esc_html_e( 'DNS blocklists', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'reputation checks of your domain and server IP (Spamhaus, SURBL, URIBL, SpamCop).', 'itsmalicious' ); ?> <a href="<?php echo esc_url( ( ITSM_Admin::nav_url( 'itsmalicious-options', array( 'tab' => 'scan' ) ) . '#itsm-group-reputation' ) ); ?>"><?php esc_html_e( 'Scan Options › Reputation', 'itsmalicious' ); ?></a></li>
		<li><strong><?php esc_html_e( 'Geolocation providers', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'visitor IP to country, for Country Blocking and the Live Traffic country column.', 'itsmalicious' ); ?> <a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-firewall', array( 'tab' => 'country' ) ) ); ?>"><?php esc_html_e( 'Firewall › Country Blocking', 'itsmalicious' ); ?></a></li>
		<li><strong><?php esc_html_e( 'Google reCAPTCHA', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'only with your own keys.', 'itsmalicious' ); ?> <a href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-login' ) ); ?>"><?php esc_html_e( 'Login Security', 'itsmalicious' ); ?></a></li>
	</ul>
</div>
