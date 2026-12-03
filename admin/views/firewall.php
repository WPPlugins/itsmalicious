<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$tab = ITSM_Admin::query_key( 'tab', 'waf' );
ITSM_Admin::tabs( 'itsmalicious-firewall', array( 'waf' => __( 'Web Application Firewall', 'itsmalicious' ), 'bruteforce' => __( 'Brute Force Protection', 'itsmalicious' ), 'ratelimit' => __( 'Rate Limiting', 'itsmalicious' ), 'country' => __( 'Country Blocking', 'itsmalicious' ), 'allowlist' => __( 'Allowlist', 'itsmalicious' ) ), $tab );

if ( 'waf' === $tab ) :
	global $wpdb;
	$since = gmdate( 'Y-m-d H:i:s', time() - WEEK_IN_SECONDS );
	$waf7  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_traffic WHERE action = 'waf_block' AND created_at > %s", $since ) ); // phpcs:ignore
	$waf_on = 'enabled' === ITSM_Options::get( 'waf_status' );
	?>
	<div class="itsm-grid itsm-grid-2">
		<div class="itsm-card">
			<h3><?php esc_html_e( 'Firewall status', 'itsmalicious' ); ?></h3>
			<div class="itsm-ring itsm-ring-sm <?php echo $waf_on ? 'itsm-ok' : 'itsm-warn'; ?>" style="--pct:<?php echo $waf_on ? 100 : ( 'learning' === ITSM_Options::get( 'waf_status' ) ? 40 : 0 ); ?>"><span><?php echo $waf_on ? '100%' : ( 'learning' === ITSM_Options::get( 'waf_status' ) ? '40%' : '0%' ); ?></span></div>
			<p><strong><?php echo $waf_on ? esc_html__( 'Enabled and protecting', 'itsmalicious' ) : ( 'learning' === ITSM_Options::get( 'waf_status' ) ? esc_html__( 'Learning mode', 'itsmalicious' ) : esc_html__( 'Disabled', 'itsmalicious' ) ); ?></strong><br />
			<?php esc_html_e( 'The firewall inspects every request as soon as WordPress starts loading plugins, before themes and page templates run, and blocks SQL injection, cross-site scripting, file inclusion, code execution and scanner traffic.', 'itsmalicious' ); ?></p>
			<p><?php echo esc_html( sprintf( /* translators: %1$d: number */ __( '%d attacks blocked by firewall rules this week.', 'itsmalicious' ), $waf7 ) ); ?></p>
		</div>
		<div class="itsm-card">
			<h3><?php esc_html_e( 'Learning mode', 'itsmalicious' ); ?></h3>
			<p><?php esc_html_e( 'New to the firewall? Run it in Learning Mode for a week: nothing is blocked, and every URL and parameter that would have been blocked is listed below for you to review. Allow the legitimate ones (e.g. a page builder saving HTML); nothing is added to the allowlist without your click. After a week the firewall switches itself to Enabled and Protecting.', 'itsmalicious' ); ?></p>
			<button class="button" id="itsm-waf-learning"><?php esc_html_e( 'Start 7-day learning mode', 'itsmalicious' ); ?></button>
			<?php if ( 'learning' === ITSM_Options::get( 'waf_status' ) && ITSM_Options::get( 'waf_learning_until' ) ) : ?><p class="itsm-muted"><?php echo esc_html( sprintf( /* translators: %1$s: Learning ends text */ __( 'Learning ends in %s.', 'itsmalicious' ), human_time_diff( ITSM_Options::get( 'waf_learning_until' ) ) ) ); ?></p><?php endif; ?>
		</div>
	</div>
	<?php
	$itsm_sugg = get_option( ITSM_Firewall::SUGGESTIONS, array() );
	$itsm_sugg = is_array( $itsm_sugg ) ? $itsm_sugg : array();
	if ( $itsm_sugg ) :
		uasort( $itsm_sugg, function ( $a, $b ) { return (int) $b['last'] - (int) $a['last']; } );
		$itsm_sugg_form = function ( $do, $key, $label, $primary = false ) {
			?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="itsm-btn-form">
				<?php wp_nonce_field( 'itsm_waf_suggestion' ); ?>
				<input type="hidden" name="action" value="itsm_waf_suggestion" />
				<input type="hidden" name="do" value="<?php echo esc_attr( $do ); ?>" />
				<input type="hidden" name="key" value="<?php echo esc_attr( $key ); ?>" />
				<button type="submit" class="button<?php echo $primary ? ' button-primary' : ''; ?> button-small"><?php echo esc_html( $label ); ?></button>
			</form>
			<?php
		};
		?>
	<div class="itsm-card" id="itsm-waf-suggestions">
		<h3><?php esc_html_e( 'Seen in learning mode: review before allowing', 'itsmalicious' ); ?></h3>
		<p class="itsm-muted"><?php esc_html_e( 'These requests matched a firewall rule while learning mode was on. Allow an entry only if you recognise it as your own site working normally; anything you do not recognise may be an attack, so dismiss it.', 'itsmalicious' ); ?></p>
		<table class="widefat striped">
			<thead><tr><th><?php esc_html_e( 'URL path and parameter', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Rule', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Times seen', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Last seen', 'itsmalicious' ); ?></th><th></th></tr></thead>
			<tbody>
			<?php foreach ( $itsm_sugg as $itsm_k => $itsm_s ) : ?>
				<tr>
					<td><code><?php echo esc_html( $itsm_s['entry'] ); ?></code></td>
					<td><?php echo esc_html( $itsm_s['rule'] ); ?></td>
					<td><?php echo esc_html( number_format_i18n( (int) $itsm_s['hits'] ) ); ?></td>
					<td><?php echo esc_html( sprintf( /* translators: %s: time span */ __( '%s ago', 'itsmalicious' ), human_time_diff( (int) $itsm_s['last'] ) ) ); ?></td>
					<td><?php $itsm_sugg_form( 'allow', $itsm_k, __( 'Allow', 'itsmalicious' ), true ); ?> <?php $itsm_sugg_form( 'dismiss', $itsm_k, __( 'Dismiss', 'itsmalicious' ) ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<p><?php $itsm_sugg_form( 'allow_all', '', __( 'Allow all', 'itsmalicious' ) ); ?> <?php $itsm_sugg_form( 'dismiss_all', '', __( 'Dismiss all', 'itsmalicious' ) ); ?></p>
	</div>
	<?php endif; ?>
	<div class="itsm-card">
	<?php
	$fields = array( 'waf_status', 'waf_rules_sqli', 'waf_rules_xss', 'waf_rules_lfi', 'waf_rules_rce', 'waf_rules_upload', 'waf_rules_scanner', 'waf_rules_xmlrpc_flood', 'waf_custom_rules', 'waf_allowlisted_urls', 'waf_block_fake_googlebot', 'fw_trust_verified_crawlers', 'waf_block_blank_ua_post', 'waf_block_urls', 'waf_block_duration', 'waf_block_message', 'bf_custom_block_text' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Firewall rules', 'itsmalicious' ), __( 'Requests to your site are inspected for attack patterns before they reach WordPress code.', 'itsmalicious' ) );
	ITSM_Admin::field( 'waf_status', __( 'Web Application Firewall status', 'itsmalicious' ), 'radio', array( 'options' => array( 'enabled' => __( 'Enabled and Protecting', 'itsmalicious' ), 'learning' => __( 'Learning Mode', 'itsmalicious' ), 'disabled' => __( 'Disabled', 'itsmalicious' ) ) ) );
	ITSM_Admin::field( 'waf_rules_sqli', __( 'Block SQL injection', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'UNION SELECT, time-based, stacked queries, information_schema access.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_rules_xss', __( 'Block cross-site scripting (XSS)', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Script tags, event handlers and javascript: URLs in parameters.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_rules_lfi', __( 'Block file inclusion & directory traversal', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'waf_rules_rce', __( 'Block remote code execution & object injection', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'waf_rules_upload', __( 'Block malicious uploads', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Rejects executable file types, double extensions and images containing PHP code.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_rules_scanner', __( 'Block known vulnerability scanners', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'sqlmap, nikto, wpscan, acunetix, etc.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_rules_xmlrpc_flood', __( 'Block XML-RPC multicall brute force', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'waf_custom_rules', __( 'Custom rules (regular expressions)', 'itsmalicious' ), 'textarea', array( 'rows' => 3, 'placeholder' => "/\\bunion\\s+select\\b/i\n/evil-param=/", 'desc' => __( 'One PCRE regex per line, including delimiters. Matched against every request parameter, URL, user agent and referer.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_allowlisted_urls', __( 'Allowlisted URLs and parameters', 'itsmalicious' ), 'textarea', array( 'rows' => 4, 'placeholder' => "/contact/* message\n/shop/*", 'desc' => __( 'One per line: a URL path (wildcards allowed) optionally followed by a space and a parameter name. Entries you allow from the learning-mode review list are added here.', 'itsmalicious' ) ) );
	ITSM_Admin::section( __( 'Automatic blocking', 'itsmalicious' ) );
	ITSM_Admin::field( 'waf_block_fake_googlebot', __( 'Block fake Google / Bing crawlers', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Blocks visitors whose user agent claims to be Googlebot or Bingbot when reverse DNS proves otherwise. Administrators, allowlisted IPs and the server itself are never blocked. Off by default because some SEO tools and site monitors impersonate Googlebot on purpose.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'fw_trust_verified_crawlers', __( 'Never block verified search engine crawlers', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Google, Bing, Yahoo, Yandex, Baidu, DuckDuckGo and Apple crawlers whose identity is confirmed by reverse DNS are exempt from rate limits, 404 limits, country blocking and honeypot-URL auto-blocks, so your site keeps being indexed. Firewall attack rules and manual blocks still apply to them. The DNS check runs once per crawler IP per day and only for visitors that claim to be a crawler.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_block_blank_ua_post', __( 'Block POST requests with blank User-Agent and Referer', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'waf_block_urls', __( 'Immediately block IPs that access these URLs', 'itsmalicious' ), 'textarea', array( 'rows' => 3, 'placeholder' => "/wp-content/uploads/*.php\n/xmlrpc.php\n/.env", 'desc' => __( 'Honeypot URLs. One per line, wildcards allowed.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'waf_block_duration', __( 'How long is an IP blocked when it breaks a rule', 'itsmalicious' ), 'number', array( 'min' => 1, 'unit' => __( 'minutes', 'itsmalicious' ) ) );
	ITSM_Admin::section( __( 'Block page', 'itsmalicious' ) );
	ITSM_Admin::field( 'waf_block_message', __( 'Message shown to blocked visitors', 'itsmalicious' ), 'text' );
	ITSM_Admin::field( 'bf_custom_block_text', __( 'Custom text added to block pages', 'itsmalicious' ), 'textarea', array( 'rows' => 2, 'desc' => __( 'Optional. Basic HTML allowed, e.g. a support email address.', 'itsmalicious' ) ) );
	ITSM_Admin::form_close();
	?>
	</div>
<?php elseif ( 'bruteforce' === $tab ) : ?>
	<div class="itsm-card">
	<?php
	$fields = array( 'bf_enabled', 'bf_max_login_failures', 'bf_max_forgot_password', 'bf_count_period', 'bf_lockout_duration', 'bf_lock_invalid_users', 'bf_block_usernames', 'bf_breached_passwords', 'bf_strong_passwords', 'bf_hide_login_errors', 'bf_prevent_admin_username', 'bf_prevent_author_scan', 'bf_check_password_profile' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Brute force protection', 'itsmalicious' ), __( 'Stops password-guessing attacks by locking out IPs that fail too often.', 'itsmalicious' ) );
	ITSM_Admin::field( 'bf_enabled', __( 'Enable brute force protection', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'bf_max_login_failures', __( 'Lock out after how many login failures', 'itsmalicious' ), 'number', array( 'min' => 1 ) );
	ITSM_Admin::field( 'bf_max_forgot_password', __( 'Lock out after how many forgot-password attempts', 'itsmalicious' ), 'number', array( 'min' => 1 ) );
	ITSM_Admin::field( 'bf_count_period', __( 'Count failures over what time period', 'itsmalicious' ), 'number', array( 'min' => 1, 'unit' => __( 'minutes', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'bf_lockout_duration', __( 'Amount of time a user is locked out', 'itsmalicious' ), 'number', array( 'min' => 1, 'unit' => __( 'minutes', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'bf_lock_invalid_users', __( 'Immediately lock out invalid usernames', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Careful: a typo in your own username will lock you out for the duration above.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'bf_block_usernames', __( 'Immediately lock out IPs that try to sign in as these usernames', 'itsmalicious' ), 'textarea', array( 'rows' => 3, 'desc' => __( 'One per line. Only applies to usernames that do not exist on this site.', 'itsmalicious' ) ) );
	ITSM_Admin::section( __( 'Password policy', 'itsmalicious' ) );
	ITSM_Admin::field( 'bf_breached_passwords', __( 'Prevent the use of passwords leaked in data breaches', 'itsmalicious' ), 'select', array( 'options' => array( 'admins' => __( 'For admins, editors and authors', 'itsmalicious' ), 'all' => __( 'For all users', 'itsmalicious' ), 'off' => __( 'Off', 'itsmalicious' ) ), 'desc' => __( 'Checked against Have I Been Pwned using k-anonymity: only the first 5 characters of the password hash are sent, never the password.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'bf_strong_passwords', __( 'Enforce strong passwords', 'itsmalicious' ), 'select', array( 'options' => array( 'admins' => __( 'For admins, editors and authors', 'itsmalicious' ), 'all' => __( 'For all users', 'itsmalicious' ), 'off' => __( 'Off', 'itsmalicious' ) ) ) );
	ITSM_Admin::field( 'bf_check_password_profile', __( 'Check password strength on profile update', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::section( __( 'Login hardening', 'itsmalicious' ) );
	ITSM_Admin::field( 'bf_hide_login_errors', __( "Don't let WordPress reveal valid users in login errors", 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'bf_prevent_admin_username', __( 'Prevent users registering "admin" username', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'bf_prevent_author_scan', __( 'Prevent discovery of usernames through /?author=N scans, oEmbed and the REST API', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::form_close();
	?>
	</div>
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Current lockouts', 'itsmalicious' ); ?></h3>
		<?php $locks = ITSM_Blocking::lockouts(); ?>
		<?php if ( $locks ) : ?>
		<table class="widefat striped itsm-table"><thead><tr><th><?php esc_html_e( 'IP', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Reason', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Locked', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Expires', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
		<?php foreach ( $locks as $l ) : ?><tr><td><code><?php echo esc_html( $l->ip ); ?></code></td><td><?php echo esc_html( $l->reason ); ?></td><td><?php echo esc_html( human_time_diff( strtotime( $l->locked_at . ' UTC' ) ) ); ?> ago</td><td><?php echo esc_html( human_time_diff( time(), strtotime( $l->expires_at . ' UTC' ) ) ); ?></td><td><button class="button button-small itsm-unlock" data-ip="<?php echo esc_attr( $l->ip ); ?>"><?php esc_html_e( 'Unlock', 'itsmalicious' ); ?></button> <button class="button button-small itsm-quick-block" data-ip="<?php echo esc_attr( $l->ip ); ?>"><?php esc_html_e( 'Block permanently', 'itsmalicious' ); ?></button></td></tr><?php endforeach; ?>
		</tbody></table>
		<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'No IPs are currently locked out.', 'itsmalicious' ); ?></p><?php endif; ?>
	</div>
<?php elseif ( 'ratelimit' === $tab ) : ?>
	<div class="itsm-card">
	<?php
	$fields = array( 'rl_enabled', 'rl_google_treatment', 'rl_any_requests', 'rl_crawler_views', 'rl_crawler_404', 'rl_human_views', 'rl_human_404', 'rl_action', 'rl_block_duration' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Rate limiting', 'itsmalicious' ), __( 'Throttle or block visitors (humans or crawlers) that request too many pages per minute. 0 = unlimited. Logged-in users are never rate limited.', 'itsmalicious' ) );
	ITSM_Admin::field( 'rl_enabled', __( 'Enable rate limiting and advanced blocking', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'rl_google_treatment', __( "How should we treat Google's crawlers", 'itsmalicious' ), 'select', array( 'options' => array( 'verified' => __( 'Verified Google crawlers are never rate limited', 'itsmalicious' ), 'always' => __( 'Anyone claiming to be Google is never rate limited', 'itsmalicious' ), 'never' => __( 'Treat Google like any other crawler', 'itsmalicious' ) ), 'desc' => __( 'While "Never block verified search engine crawlers" (Firewall tab) is on, verified Google, Bing, Yahoo, Yandex, Baidu, DuckDuckGo and Apple crawlers are exempt from every rate limit whatever is chosen here.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'rl_any_requests', __( "If anyone's requests exceed", 'itsmalicious' ), 'number', array( 'min' => 0, 'unit' => __( 'per minute', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'rl_crawler_views', __( "If a crawler's page views exceed", 'itsmalicious' ), 'number', array( 'min' => 0, 'unit' => __( 'per minute', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'rl_crawler_404', __( "If a crawler's pages not found (404s) exceed", 'itsmalicious' ), 'number', array( 'min' => 0, 'unit' => __( 'per minute', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'rl_human_views', __( "If a human's page views exceed", 'itsmalicious' ), 'number', array( 'min' => 0, 'unit' => __( 'per minute', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'rl_human_404', __( "If a human's pages not found (404s) exceed", 'itsmalicious' ), 'number', array( 'min' => 0, 'unit' => __( 'per minute', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'rl_action', __( 'When a limit is exceeded', 'itsmalicious' ), 'select', array( 'options' => array( 'throttle' => __( 'Throttle it (temporary 503, recommended)', 'itsmalicious' ), 'block' => __( 'Block it (add to block list)', 'itsmalicious' ) ) ) );
	ITSM_Admin::field( 'rl_block_duration', __( 'How long is an IP blocked / throttled', 'itsmalicious' ), 'number', array( 'min' => 1, 'unit' => __( 'minutes', 'itsmalicious' ) ) );
	ITSM_Admin::form_close();
	?>
	</div>
<?php elseif ( 'country' === $tab ) : ?>
	<div class="itsm-card">
	<?php
	$fields = array( 'cb_enabled', 'cb_mode', 'cb_countries', 'cb_exceptions', 'cb_block_unknown', 'cb_block_login', 'cb_block_site', 'cb_block_rest', 'cb_redirect_url', 'cb_bypass_url', 'cb_bypass_redirect', 'cb_bypass_cookie_url', 'cb_geo_provider', 'cb_geo_api_key', 'cb_block_message' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Country blocking', 'itsmalicious' ), __( 'Block visitors from selected countries. Administrators and allowlisted IPs are never blocked.', 'itsmalicious' ) );
	ITSM_Admin::field( 'cb_enabled', __( 'Enable country blocking', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'cb_geo_provider', __( 'Geolocation source', 'itsmalicious' ), 'select', array( 'options' => array( 'cloudflare' => __( 'Cloudflare header only (free, requires site behind Cloudflare)', 'itsmalicious' ), 'ipapi.co' => 'ipapi.co (HTTPS)', 'ipinfo' => 'ipinfo.io (HTTPS)'), 'desc' => __( 'Visitor IP addresses are sent to the selected third-party service to determine their country; results are cached locally for 30 days. See the privacy section of the readme.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'cb_geo_api_key', __( 'API key / token (if required by the provider)', 'itsmalicious' ), 'password' );
	ITSM_Admin::field( 'cb_mode', __( 'Mode', 'itsmalicious' ), 'radio', array( 'options' => array( 'block' => __( 'Block the selected countries (everyone else is allowed)', 'itsmalicious' ), 'allow' => __( 'Allow only the selected countries (everyone else is blocked) — e.g. select United States to serve the USA only', 'itsmalicious' ) ), 'desc' => __( 'Visitors whose country cannot be determined are never blocked, so a geolocation outage can never lock everyone out. Administrators, allowlisted IPs and the exceptions below are always allowed.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'cb_countries', __( 'Selected countries', 'itsmalicious' ), 'countries' );
	ITSM_Admin::field( 'cb_exceptions', __( 'Exceptions: IP addresses allowed regardless of country', 'itsmalicious' ), 'textarea', array( 'rows' => 3, 'placeholder' => "203.0.113.5\n198.51.100.0/24", 'desc' => __( 'One per line; single IPs, CIDR ranges, ranges (a-b) and wildcards. Use this to let a specific client, office or partner in from a blocked country.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'cb_block_unknown', __( 'Allow-only mode: also block the login form and REST API when the country cannot be determined', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Stricter: if the geolocation service is unavailable or rate-limited, visitors with an unknown country can still browse the site but cannot reach the login form or REST API. Administrators, exceptions and allowlisted IPs are unaffected.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'cb_block_login', __( 'Block access to the login form', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'cb_block_site', __( 'Block access to the rest of the site', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'cb_block_rest', __( 'Block access to the REST API', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'cb_redirect_url', __( 'Redirect blocked countries to this URL (optional)', 'itsmalicious' ), 'text', array( 'placeholder' => 'https://' ) );
	ITSM_Admin::field( 'cb_bypass_url', __( 'Bypass rule: if a visitor accesses this URL…', 'itsmalicious' ), 'text', array( 'placeholder' => '/secret-entrance' ) );
	ITSM_Admin::field( 'cb_bypass_redirect', __( '…set a bypass cookie and redirect them to', 'itsmalicious' ), 'text', array( 'placeholder' => '/wp-login.php' ) );
	ITSM_Admin::field( 'cb_bypass_cookie_url', __( 'Also set the bypass cookie when visiting this URL (without redirect)', 'itsmalicious' ), 'text' );
	ITSM_Admin::field( 'cb_block_message', __( 'Message shown to blocked visitors', 'itsmalicious' ), 'text' );
	ITSM_Admin::form_close();
	?>
	</div>
<?php else : ?>
	<div class="itsm-card">
	<?php
	$fields = array( 'allowlisted_ips', 'allowlist_services', 'ignored_traffic_ips', 'how_get_ips', 'trusted_proxies', 'disable_cookies' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Allowlisted IPs', 'itsmalicious' ), __( 'Allowlisted IPs bypass all firewall rules, rate limits, country blocking and brute force lockouts.', 'itsmalicious' ) );
	ITSM_Admin::field( 'allowlisted_ips', __( 'Allowlisted IP addresses that bypass all rules', 'itsmalicious' ), 'textarea', array( 'rows' => 4, 'placeholder' => "203.0.113.5\n198.51.100.0/24\n192.0.2.1-192.0.2.50\n10.0.*.*", 'desc' => sprintf( /* translators: %1$s: current IP text */ __( 'One per line. Supports single IPs, CIDR, ranges and wildcards. Your current IP is %s.', 'itsmalicious' ), '<code>' . esc_html( ITSM_Utils::get_ip() ) . '</code>' ) ) );
	ITSM_Admin::field( 'allowlist_services', __( 'Allowlisted services', 'itsmalicious' ), 'checkboxes', array( 'options' => array( 'sucuri' => 'Sucuri', 'facebook' => 'Facebook crawler', 'uptimerobot' => 'UptimeRobot', 'statuscake' => 'StatusCake', 'managewp' => 'ManageWP', 'seznam' => 'Seznam', 'pingdom' => 'Pingdom' ) ) );
	ITSM_Admin::field( 'ignored_traffic_ips', __( 'Ignored IP addresses for Live Traffic', 'itsmalicious' ), 'textarea', array( 'rows' => 2 ) );
	ITSM_Admin::section( __( 'Visitor IP detection', 'itsmalicious' ), __( 'If you use Cloudflare or a load balancer, choose the header that carries the real visitor IP, otherwise everyone may appear to come from the proxy.', 'itsmalicious' ) );
	ITSM_Admin::field( 'how_get_ips', __( 'How does itsMalicious get IPs', 'itsmalicious' ), 'select', array( 'options' => array( 'auto' => __( 'Detect automatically (recommended)', 'itsmalicious' ), 'REMOTE_ADDR' => 'REMOTE_ADDR (no proxy)', 'HTTP_CF_CONNECTING_IP' => 'CF-Connecting-IP (Cloudflare)', 'HTTP_X_REAL_IP' => 'X-Real-IP', 'HTTP_X_FORWARDED_FOR' => 'X-Forwarded-For', 'HTTP_TRUE_CLIENT_IP' => 'True-Client-IP' ), 'desc' => sprintf( /* translators: %1$s: Detected now text, %2$s: s REMOTE_ADDR text */ __( 'Detected now: %1$s · REMOTE_ADDR: %2$s', 'itsmalicious' ), '<code>' . esc_html( ITSM_Utils::get_ip() ) . '</code>', '<code>' . esc_html( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ) ) ) . '</code>' ) ) );
	ITSM_Admin::field( 'trusted_proxies', __( 'Trusted proxy IPs', 'itsmalicious' ), 'textarea', array( 'rows' => 2, 'desc' => __( 'Forwarded headers (X-Forwarded-For, X-Real-IP, CF-Connecting-IP) are only believed when the connecting address is in this list, a private/loopback address, or a Cloudflare edge (built-in ranges). Any other connection is treated as the visitor itself, so nobody can impersonate an allowlisted IP with a fake header. Tools › Compatibility tells you if a proxy is in front of your site and needs to be listed here.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'disable_cookies', __( 'Disable itsMalicious cookies', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Disables the country-bypass and remembered-2FA-device cookies.', 'itsmalicious' ) ) );
	ITSM_Admin::form_close();
	?>
	</div>
<?php endif; ?>
