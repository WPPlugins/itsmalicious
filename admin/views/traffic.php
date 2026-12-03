<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$filter = ITSM_Admin::query_key( 'filter', 'all' );
$mode   = ITSM_Options::get( 'traffic_mode', 'all' );
$stats  = ITSM_Traffic::stats();
?>
<?php if ( 'all' !== $mode ) : ?>
<div class="itsm-card itsm-welcome">
	<h3><?php esc_html_e( 'Visitor logging is off', 'itsmalicious' ); ?></h3>
	<p><?php echo wp_kses_post( sprintf( /* translators: %1$s: options link */ __( 'Live Traffic is in <strong>security-only</strong> mode, so only blocked, throttled and locked-out requests appear here. Switch to <strong>All traffic</strong> under <a href="%s">All Options › Live Traffic</a> to see every visitor in real time.', 'itsmalicious' ), esc_url( ITSM_Admin::nav_url( 'itsmalicious-options', array( 'tab' => 'traffic' ) ) ) ) ); ?></p>
</div>
<?php endif; ?>
<?php if ( ! ITSM_Options::get( 'traffic_geo' ) && ! get_user_meta( get_current_user_id(), 'itsm_dismiss_geo_optin', true ) ) : ?>
<div class="itsm-card itsm-optin-card" id="itsm-geo-optin">
	<h3><?php esc_html_e( 'Show the country of each visitor?', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Countries are looked up by sending each new visitor IP address to the geolocation service chosen under Firewall › Country Blocking (ipapi.co by default). Results are cached on this server for 30 days. It is off until you allow it, because visitor IP addresses leave your server.', 'itsmalicious' ); ?></p>
	<p class="description"><?php esc_html_e( 'Sites behind Cloudflare get the country from the Cloudflare header without any lookup.', 'itsmalicious' ); ?></p>
	<div class="itsm-actions">
		<button type="button" class="button button-primary itsm-enable-checks" data-which="geo"><?php esc_html_e( 'Show countries', 'itsmalicious' ); ?></button>
		<button type="button" class="button-link itsm-notice-dismiss" data-key="geo_optin"><?php esc_html_e( 'Keep off', 'itsmalicious' ); ?></button>
	</div>
</div>
<?php endif; ?>
<div class="itsm-grid itsm-grid-4 itsm-tf-stats" id="itsm-tf-stats">
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Online now', 'itsmalicious' ); ?></h3><div class="itsm-big" data-stat="online"><?php echo (int) $stats['online']; ?></div><p><?php esc_html_e( 'verified humans in the last 5 minutes', 'itsmalicious' ); ?></p></div>
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Humans · 1h', 'itsmalicious' ); ?></h3><div class="itsm-big" data-stat="humans"><?php echo (int) $stats['humans']; ?></div><p><span data-stat="views"><?php echo (int) $stats['views']; ?></span> <?php esc_html_e( 'page views in the last hour', 'itsmalicious' ); ?></p></div>
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Bots & unverified · 1h', 'itsmalicious' ); ?></h3><div class="itsm-big" data-stat="bots"><?php echo (int) $stats['bots']; ?></div><p><span data-stat="engines"><?php echo (int) $stats['engines']; ?></span> <?php esc_html_e( 'from verified search engines; the rest never ran a browser', 'itsmalicious' ); ?></p></div>
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Blocked · 24h', 'itsmalicious' ); ?></h3><div class="itsm-big" data-stat="blocked"><?php echo (int) $stats['blocked']; ?></div><p><?php esc_html_e( 'firewall, country, rate-limit and lockout actions', 'itsmalicious' ); ?></p></div>
</div>
<div class="itsm-card">
	<div class="itsm-traffic-controls">
		<label><?php esc_html_e( 'Show', 'itsmalicious' ); ?>
			<select id="itsm-tf-filter">
				<option value="all" <?php selected( $filter, 'all' ); ?>><?php esc_html_e( 'All traffic', 'itsmalicious' ); ?></option>
				<option value="security" <?php selected( $filter, 'security' ); ?>><?php esc_html_e( 'Security only (blocked, throttled, lockouts)', 'itsmalicious' ); ?></option>
				<option value="blocked"><?php esc_html_e( 'Blocked', 'itsmalicious' ); ?></option>
				<option value="waf_block"><?php esc_html_e( 'Firewall blocks', 'itsmalicious' ); ?></option>
				<option value="country_block"><?php esc_html_e( 'Country blocks', 'itsmalicious' ); ?></option>
				<option value="throttled"><?php esc_html_e( 'Throttled', 'itsmalicious' ); ?></option>
				<option value="lockout"><?php esc_html_e( 'Lockouts', 'itsmalicious' ); ?></option>
				<option value="allowed"><?php esc_html_e( 'Allowed', 'itsmalicious' ); ?></option>
			</select></label>
		<label><?php esc_html_e( 'Visitor', 'itsmalicious' ); ?> <select id="itsm-tf-type"><option value="all"><?php esc_html_e( 'Everyone', 'itsmalicious' ); ?></option><option value="human"><?php esc_html_e( 'Humans', 'itsmalicious' ); ?></option><option value="google"><?php esc_html_e( 'Google (verified)', 'itsmalicious' ); ?></option><option value="bot"><?php esc_html_e( 'Other search engines (verified)', 'itsmalicious' ); ?></option><option value="crawler"><?php esc_html_e( 'Bots & crawlers', 'itsmalicious' ); ?></option><option value="fake"><?php esc_html_e( 'Fake crawlers', 'itsmalicious' ); ?></option><option value="unverified"><?php esc_html_e( 'Unverified (no browser signal)', 'itsmalicious' ); ?></option></select></label>
		<label><?php esc_html_e( 'IP', 'itsmalicious' ); ?> <input type="text" id="itsm-tf-ip" placeholder="203.0.113.5" /></label>
		<label class="itsm-check"><input type="checkbox" id="itsm-tf-live" checked /> <?php esc_html_e( 'Live update', 'itsmalicious' ); ?></label>
		<span class="itsm-tf-live" id="itsm-tf-indicator"><span class="itsm-live-dot"></span><?php esc_html_e( 'Live', 'itsmalicious' ); ?> <em id="itsm-tf-updated"></em></span>
		<button class="button" id="itsm-tf-refresh"><?php esc_html_e( 'Refresh', 'itsmalicious' ); ?></button>
		<button class="button itsm-clear-log" data-which="traffic"><?php esc_html_e( 'Clear log', 'itsmalicious' ); ?></button>
	</div>
	<p class="description"><?php esc_html_e( 'Each row is one request. "Human" means the visitor\'s browser ran the page (confirmed by the itsMalicious beacon, cached pages included); "Verified" is a search engine crawler (Google, Bing, Yahoo, Yandex, Baidu, DuckDuckGo, Apple) whose identity reverse DNS confirmed; "Fake" claims to be one but comes from somewhere else; "Bot" is any other crawler; "Unverified" looks like a browser but never ran the page. Signed-in users with ignored roles (administrators by default) are not logged.', 'itsmalicious' ); ?></p>
	<div id="itsm-traffic" class="itsm-traffic" data-limit="<?php echo (int) apply_filters( 'itsm_limit_live_traffic_rows', 0 ); ?>"></div>
</div>
