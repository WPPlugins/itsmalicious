<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
global $wpdb;
$c        = ITSM_Issues::counts();
$summary  = ITSM_Options::get( 'last_scan_summary' );
$last     = (int) ITSM_Options::get( 'last_scan_time' );
$since24  = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
$since7   = gmdate( 'Y-m-d H:i:s', time() - WEEK_IN_SECONDS );
$p        = $wpdb->prefix . 'itsm_';
$blocked24 = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s", $since24 ) ); // phpcs:ignore
$blocked7  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s", $since7 ) ); // phpcs:ignore
$lock7     = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_lockouts WHERE locked_at > %s", $since7 ) ); // phpcs:ignore
$fail24    = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_login_attempts WHERE success = 0 AND created_at > %s", $since24 ) ); // phpcs:ignore
$top_ips   = $wpdb->get_results( $wpdb->prepare( "SELECT ip, country, COUNT(*) c FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s GROUP BY ip, country ORDER BY c DESC LIMIT 8", $since7 ) ); // phpcs:ignore
$top_cc    = $wpdb->get_results( $wpdb->prepare( "SELECT country, COUNT(*) c FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND country <> '' AND created_at > %s GROUP BY country ORDER BY c DESC LIMIT 8", $since7 ) ); // phpcs:ignore
$by_type   = $wpdb->get_results( $wpdb->prepare( "SELECT action, COUNT(*) c FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s GROUP BY action ORDER BY c DESC", $since7 ) ); // phpcs:ignore
$daily     = $wpdb->get_results( $wpdb->prepare( "SELECT DATE(created_at) d, COUNT(*) c FROM {$wpdb->prefix}itsm_traffic WHERE action <> 'allowed' AND created_at > %s GROUP BY DATE(created_at) ORDER BY d ASC", gmdate( 'Y-m-d', time() - 13 * DAY_IN_SECONDS ) ) ); // phpcs:ignore
$cg        = ITSM_Content_Guard::instance()->stats();
$updates   = ITSM_Updates::available();
$blocks    = count( ITSM_Blocking::all() );

$score = ITSM_Admin::security_score();
$grade = $score >= 90 ? 'ok' : ( $score >= 60 ? 'warn' : 'bad' );
?>
<?php if ( get_transient( 'itsm_show_welcome_' . get_current_user_id() ) ) : delete_transient( 'itsm_show_welcome_' . get_current_user_id() ); ?>
<div class="itsm-card itsm-welcome">
	<h2><?php esc_html_e( 'Welcome to itsMalicious 👋', 'itsmalicious' ); ?></h2>
	<p><?php esc_html_e( 'itsMalicious starts carefully: login protection is on, the firewall is in learning mode (it records what it would block and blocks nothing yet), and nothing on your site has been changed or sent anywhere. Content Guard, hardening and visitor logging are off until you switch them on. Here is what to do next:', 'itsmalicious' ); ?></p>
	<ol>
		<li><a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=itsmalicious-scan&autostart=1' ), 'itsm_autostart' ) ); ?>"><?php esc_html_e( 'Run your first scan', 'itsmalicious' ); ?></a> — <?php esc_html_e( 'finds malware, modified files, spam content and weak spots.', 'itsmalicious' ); ?></li>
		<li><a href="<?php echo esc_url( get_edit_profile_url() . '#itsm-2fa' ); ?>"><?php esc_html_e( 'Turn on two-factor authentication', 'itsmalicious' ); ?></a> <?php esc_html_e( 'for your account.', 'itsmalicious' ); ?></li>
		<li><a href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-options' ) ); ?>"><?php esc_html_e( 'Check alert email settings', 'itsmalicious' ); ?></a>.</li>
	</ol>
</div>
<?php endif; ?>
<?php if ( ITSM_Services::prompt_visible() ) : $itsm_reg = ITSM_Services::describe(); ?>
<div class="itsm-card itsm-welcome-card" id="itsm-welcome-card">
	<h3><?php esc_html_e( 'Register this site with itsmalicious.com? (optional)', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Registration lets itsmalicious.com reach you about security updates and unlocks the hourly threat feeds. It is off until you click the button, and this is everything that would be sent, once:', 'itsmalicious' ); ?></p>
	<dl class="itsm-kv itsm-payload">
		<?php foreach ( $itsm_reg['payload'] as $itsm_k => $itsm_v ) : ?>
		<dt><?php echo esc_html( $itsm_reg['labels'][ $itsm_k ] ); ?></dt><dd><?php echo esc_html( $itsm_v ); ?></dd>
		<?php endforeach; ?>
	</dl>
	<p class="description"><?php esc_html_e( 'Afterwards, once a day, the registration token, the site address and the plugin and WordPress versions are sent, so the registration shows whether the site is still active. No visitor data, content or settings are ever included, and you can unregister at any time under itsMalicious › Services.', 'itsmalicious' ); ?> <a href="https://itsmalicious.com/terms" target="_blank" rel="noopener"><?php esc_html_e( 'Terms of use', 'itsmalicious' ); ?></a> · <a href="https://itsmalicious.com/privacy" target="_blank" rel="noopener"><?php esc_html_e( 'Privacy policy', 'itsmalicious' ); ?></a></p>
	<p><label class="itsm-check"><input type="checkbox" id="itsm-register-feeds" /> <?php esc_html_e( 'Also switch on the threat feeds (hourly signatures, IP blocklist and firewall rules)', 'itsmalicious' ); ?></label></p>
	<p class="itsm-error-line" id="itsm-services-error" hidden></p>
	<div class="itsm-actions">
		<button type="button" class="button button-primary" id="itsm-services-register"><?php esc_html_e( 'Register this site', 'itsmalicious' ); ?></button>
		<button type="button" class="button" id="itsm-services-dismiss"><?php esc_html_e( 'No thanks', 'itsmalicious' ); ?></button>
	</div>
</div>
<?php endif; ?>

<div class="itsm-grid itsm-grid-4">
	<div class="itsm-card itsm-score itsm-<?php echo esc_attr( $grade ); ?>">
		<div class="itsm-ring" style="--pct:<?php echo (int) $score; ?>"><span><?php echo (int) $score; ?></span></div>
		<h3><?php esc_html_e( 'Security Score', 'itsmalicious' ); ?></h3>
		<p><?php echo $last ? esc_html( sprintf( /* translators: %1$s: Last scan text */ __( 'Last scan %s ago', 'itsmalicious' ), human_time_diff( $last ) ) ) : esc_html__( 'No scan yet', 'itsmalicious' ); ?></p>
		<a class="button button-primary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=itsmalicious-scan&autostart=1' ), 'itsm_autostart' ) ); ?>"><?php esc_html_e( 'Start New Scan', 'itsmalicious' ); ?></a>
	</div>
	<div class="itsm-card itsm-stat">
		<h3><?php esc_html_e( 'Open Issues', 'itsmalicious' ); ?></h3>
		<div class="itsm-big"><?php echo (int) $c['new']; ?></div>
		<p><span class="itsm-dot itsm-critical"></span><?php echo (int) $c['critical']; ?> <?php esc_html_e( 'critical', 'itsmalicious' ); ?> &nbsp; <span class="itsm-dot itsm-high"></span><?php echo (int) $c['high']; ?> <?php esc_html_e( 'high', 'itsmalicious' ); ?> &nbsp; <span class="itsm-dot itsm-medium"></span><?php echo (int) $c['medium']; ?> <?php esc_html_e( 'medium', 'itsmalicious' ); ?></p>
		<a href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-scan' ) ); ?>"><?php esc_html_e( 'Review issues →', 'itsmalicious' ); ?></a>
	</div>
	<div class="itsm-card itsm-stat">
		<h3><?php esc_html_e( 'Attacks Blocked', 'itsmalicious' ); ?></h3>
		<div class="itsm-big"><?php echo (int) $blocked24; ?></div>
		<p><?php echo esc_html( sprintf( /* translators: %1$d: 24 hours number */ __( 'last 24 hours · %d this week', 'itsmalicious' ), $blocked7 ) ); ?></p>
		<a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-traffic', array( 'filter' => 'security' ) ) ); ?>"><?php esc_html_e( 'View live traffic →', 'itsmalicious' ); ?></a>
	</div>
	<div class="itsm-card itsm-stat">
		<h3><?php esc_html_e( 'Login Protection', 'itsmalicious' ); ?></h3>
		<div class="itsm-big"><?php echo (int) $fail24; ?></div>
		<p><?php echo esc_html( sprintf( /* translators: %1$d: logins 24h number */ __( 'failed logins (24h) · %d lockouts this week', 'itsmalicious' ), $lock7 ) ); ?></p>
		<a href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-login' ) ); ?>"><?php esc_html_e( 'Login security →', 'itsmalicious' ); ?></a>
	</div>
</div>

<div class="itsm-grid itsm-grid-3">
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Blocked requests — last 14 days', 'itsmalicious' ); ?></h3>
		<?php
		$max = 1;
		$map = array();
		foreach ( $daily as $d ) { $map[ $d->d ] = (int) $d->c; $max = max( $max, (int) $d->c ); }
		echo '<div class="itsm-bars">';
		for ( $i = 13; $i >= 0; $i-- ) {
			$day = gmdate( 'Y-m-d', time() - $i * DAY_IN_SECONDS );
			$v   = isset( $map[ $day ] ) ? $map[ $day ] : 0;
			echo '<div class="itsm-bar" title="' . esc_attr( $day . ': ' . $v ) . '"><i style="height:' . (int) ( $v / $max * 100 ) . '%"></i><b>' . esc_html( gmdate( 'j', strtotime( $day ) ) ) . '</b></div>';
		}
		echo '</div>';
		?>
		<?php if ( $by_type ) : ?>
		<ul class="itsm-list">
			<?php foreach ( $by_type as $t ) : ?><li><span><?php echo esc_html( ucwords( str_replace( '_', ' ', $t->action ) ) ); ?></span><strong><?php echo (int) $t->c; ?></strong></li><?php endforeach; ?>
		</ul>
		<?php endif; ?>
	</div>
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Top attacking IPs (7 days)', 'itsmalicious' ); ?></h3>
		<?php if ( $top_ips ) : ?>
		<ul class="itsm-list">
			<?php foreach ( $top_ips as $t ) : ?><li><span><?php echo esc_html( ITSM_Geo::flag( $t->country ) . ' ' . $t->ip ); ?></span><strong><?php echo (int) $t->c; ?></strong> <button class="button button-small itsm-quick-block" data-ip="<?php echo esc_attr( $t->ip ); ?>"><?php esc_html_e( 'Block', 'itsmalicious' ); ?></button></li><?php endforeach; ?>
		</ul>
		<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'No blocked traffic recorded yet.', 'itsmalicious' ); ?></p><?php endif; ?>
		<?php if ( $top_cc ) : ?>
		<h4><?php esc_html_e( 'Top countries', 'itsmalicious' ); ?></h4>
		<ul class="itsm-list itsm-inline">
			<?php foreach ( $top_cc as $t ) : ?><li><?php echo esc_html( ITSM_Geo::flag( $t->country ) . ' ' . $t->country ); ?> <strong><?php echo (int) $t->c; ?></strong></li><?php endforeach; ?>
		</ul>
		<?php endif; ?>
	</div>
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Protection status', 'itsmalicious' ); ?></h3>
		<ul class="itsm-status">
			<?php
			$rows = array(
				array( 'enabled' === ITSM_Options::get( 'waf_status' ), __( 'Web Application Firewall', 'itsmalicious' ), 'itsmalicious-firewall' ),
				array( (bool) ITSM_Options::get( 'bf_enabled' ), __( 'Brute force protection', 'itsmalicious' ), 'itsmalicious-login' ),
				array( (bool) ITSM_Options::get( 'rl_enabled' ), __( 'Rate limiting', 'itsmalicious' ), 'itsmalicious-firewall&tab=ratelimit' ),
				array( (bool) ITSM_Options::get( 'cb_enabled' ) && ITSM_Options::get( 'cb_countries' ), __( 'Country blocking', 'itsmalicious' ), 'itsmalicious-firewall&tab=country' ),
				array( (bool) ITSM_Options::get( 'cg_enabled' ), __( 'Gambling Content Guard', 'itsmalicious' ), 'itsmalicious-content-guard' ),
				array( ITSM_TwoFactor::is_enabled_for( get_current_user_id() ), __( 'Two-factor auth (your account)', 'itsmalicious' ), 'profile.php#itsm-2fa' ),
				array( ITSM_Cron::scan_is_scheduled(), __( 'Scheduled scans', 'itsmalicious' ), 'itsmalicious-options&tab=scan' ),
				array( (bool) ITSM_Options::get( 'harden_block_php_uploads' ), __( 'PHP execution blocked in uploads', 'itsmalicious' ), 'itsmalicious-options&tab=hardening' ),
				array( empty( $updates ), __( 'Everything up to date', 'itsmalicious' ), 'update-core.php' ),
			);
			foreach ( $rows as $r ) {
				$href = 0 === strpos( $r[2], 'itsmalicious' ) ? admin_url( 'admin.php?page=' . $r[2] ) : admin_url( $r[2] );
				echo '<li class="' . ( $r[0] ? 'on' : 'off' ) . '"><span class="dashicons ' . ( $r[0] ? 'dashicons-yes-alt' : 'dashicons-warning' ) . '"></span> ' . esc_html( $r[1] ) . ( $r[0] ? '' : ' <a href="' . esc_url( $href ) . '">' . esc_html__( 'Fix', 'itsmalicious' ) . '</a>' ) . '</li>';
			}
			?>
		</ul>
	</div>
</div>

<div class="itsm-grid itsm-grid-3">
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Content Guard (30 days)', 'itsmalicious' ); ?></h3>
		<ul class="itsm-list">
			<li><span><?php esc_html_e( 'Spam submissions blocked', 'itsmalicious' ); ?></span><strong><?php echo (int) $cg['blocked']; ?></strong></li>
			<li><span><?php esc_html_e( 'Spam posts removed', 'itsmalicious' ); ?></span><strong><?php echo (int) $cg['removed']; ?></strong></li>
			<li><span><?php esc_html_e( 'Items cleaned of keywords', 'itsmalicious' ); ?></span><strong><?php echo (int) $cg['cleaned']; ?></strong></li>
			<li><span><?php esc_html_e( 'Keywords monitored', 'itsmalicious' ); ?></span><strong><?php echo (int) $cg['keywords']; ?></strong></li>
		</ul>
		<a href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-content-guard' ) ); ?>"><?php esc_html_e( 'Manage Content Guard →', 'itsmalicious' ); ?></a>
	</div>
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Updates', 'itsmalicious' ); ?></h3>
		<?php if ( $updates ) : ?>
			<ul class="itsm-list itsm-upd-list">
				<?php foreach ( array_slice( $updates, 0, 8 ) as $u ) : ?>
					<li class="itsm-upd-row"><span><?php echo esc_html( $u['name'] ); ?> <small class="itsm-upd-ver"><?php echo esc_html( $u['version'] . ' → ' . $u['new_version'] ); ?></small></span>
						<?php if ( $u['inline'] ) : ?>
							<button type="button" class="button button-small itsm-update" data-kind="<?php echo esc_attr( $u['kind'] ); ?>" data-item="<?php echo esc_attr( $u['item'] ); ?>"><span class="itsm-upd-fill" aria-hidden="true"></span><span class="itsm-upd-text" aria-live="polite"><?php esc_html_e( 'Update', 'itsmalicious' ); ?></span><span class="itsm-upd-pct" aria-hidden="true"></span></button>
						<?php else : ?>
							<a class="button button-small" href="<?php echo esc_url( $u['url'] ); ?>"><?php esc_html_e( 'Update', 'itsmalicious' ); ?></a>
						<?php endif; ?>
					</li>
				<?php endforeach; ?>
			</ul>
			<a class="button" href="<?php echo esc_url( is_multisite() ? network_admin_url( 'update-core.php' ) : admin_url( 'update-core.php' ) ); ?>"><?php esc_html_e( 'Go to Updates', 'itsmalicious' ); ?></a>
		<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'WordPress, plugins and themes are up to date.', 'itsmalicious' ); ?></p><?php endif; ?>
	</div>
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Recent activity', 'itsmalicious' ); ?></h3>
		<ul class="itsm-list itsm-activity">
			<?php foreach ( ITSM_Tools::audit_log( 10 ) as $a ) : ?>
				<li><span title="<?php echo esc_attr( $a->message ); ?>"><code><?php echo esc_html( $a->event ); ?></code> <?php echo esc_html( wp_html_excerpt( wp_trim_words( (string) $a->message, 14, '…' ), 90, '…' ) ); ?></span><small><?php echo esc_html( human_time_diff( strtotime( $a->created_at . ' UTC' ) ) ); ?></small></li>
			<?php endforeach; ?>
		</ul>
		<a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-tools', array( 'tab' => 'audit' ) ) ); ?>"><?php esc_html_e( 'Full audit log →', 'itsmalicious' ); ?></a>
	</div>
</div>
