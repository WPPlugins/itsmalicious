<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$blocks = ITSM_Blocking::all();
?>
<div class="itsm-grid itsm-grid-2">
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Create a blocking rule', 'itsmalicious' ); ?></h3>
		<div class="itsm-blocktype">
			<label><input type="radio" name="itsm_block_type" value="ip" checked /> <?php esc_html_e( 'IP address', 'itsmalicious' ); ?></label>
			<label><input type="radio" name="itsm_block_type" value="range" /> <?php esc_html_e( 'IP range / CIDR', 'itsmalicious' ); ?></label>
			<label><input type="radio" name="itsm_block_type" value="country" /> <?php esc_html_e( 'Country', 'itsmalicious' ); ?></label>
			<label><input type="radio" name="itsm_block_type" value="pattern" /> <?php esc_html_e( 'Custom pattern', 'itsmalicious' ); ?></label>
		</div>
		<div class="itsm-blockform">
			<p class="itsm-bf-ip itsm-bf-range"><label><?php esc_html_e( 'IP address or range', 'itsmalicious' ); ?><br /><input type="text" id="itsm-b-value" class="regular-text" placeholder="203.0.113.5 / 203.0.113.0/24 / 203.0.113.1-203.0.113.99 / 203.0.113.*" /></label></p>
			<p class="itsm-bf-country" hidden><label><?php esc_html_e( 'Country', 'itsmalicious' ); ?><br /><select id="itsm-b-country"><?php foreach ( ITSM_Utils::country_list() as $cc => $n ) { echo '<option value="' . esc_attr( $cc ) . '">' . esc_html( ITSM_Geo::flag( $cc ) . ' ' . $n ) . '</option>'; } ?></select></label> <span class="description"><?php echo 'allow' === ITSM_Options::get( 'cb_mode', 'block' ) ? esc_html__( 'Country blocking is in "allow only" mode: this removes the country from the allowed list in Firewall › Country Blocking.', 'itsmalicious' ) : esc_html__( 'Adds the country to Firewall › Country Blocking and enables it.', 'itsmalicious' ); ?></span></p>
			<div class="itsm-bf-pattern" hidden>
				<p><label><?php esc_html_e( 'IP address / range (optional)', 'itsmalicious' ); ?><br /><input type="text" id="itsm-b-pip" class="regular-text" /></label></p>
				<p><label><?php esc_html_e( 'Hostname pattern (optional)', 'itsmalicious' ); ?><br /><input type="text" id="itsm-b-host" class="regular-text" placeholder="*.badhost.example" /></label></p>
				<p><label><?php esc_html_e( 'Browser user agent pattern (optional)', 'itsmalicious' ); ?><br /><input type="text" id="itsm-b-ua" class="regular-text" placeholder="*python-requests*" /></label></p>
				<p><label><?php esc_html_e( 'Referer pattern (optional)', 'itsmalicious' ); ?><br /><input type="text" id="itsm-b-ref" class="regular-text" placeholder="*spam-site.example*" /></label></p>
				<p class="description"><?php esc_html_e( 'All filled fields must match for the request to be blocked. Use * as a wildcard.', 'itsmalicious' ); ?></p>
			</div>
			<p><label><?php esc_html_e( 'Reason (shown to the visitor and in logs)', 'itsmalicious' ); ?><br /><input type="text" id="itsm-b-reason" class="regular-text" placeholder="<?php esc_attr_e( 'Manual block', 'itsmalicious' ); ?>" /></label></p>
			<p class="itsm-bf-ip itsm-bf-range itsm-bf-pattern"><label><?php esc_html_e( 'Duration', 'itsmalicious' ); ?><br /><select id="itsm-b-duration"><option value="0"><?php esc_html_e( 'Permanent', 'itsmalicious' ); ?></option><option value="60"><?php esc_html_e( '1 hour', 'itsmalicious' ); ?></option><option value="1440"><?php esc_html_e( '1 day', 'itsmalicious' ); ?></option><option value="10080"><?php esc_html_e( '1 week', 'itsmalicious' ); ?></option><option value="43200"><?php esc_html_e( '30 days', 'itsmalicious' ); ?></option></select></label></p>
			<p><button class="button button-primary" id="itsm-block-add"><?php esc_html_e( 'Block', 'itsmalicious' ); ?></button></p>
		</div>
	</div>
	<div class="itsm-card">
		<h3><?php esc_html_e( 'Tips', 'itsmalicious' ); ?></h3>
		<ul class="itsm-tips">
			<li><?php echo wp_kses_post( sprintf( /* translators: %1$s: IP code text */ __( 'Your IP is <code>%s</code>. You cannot block it from here; if you lock yourself out, add it to <strong>Firewall › Allowlist</strong> from another network, or delete the row from the <code>wp_itsm_blocks</code> table.', 'itsmalicious' ), esc_html( ITSM_Utils::get_ip() ) ) ); ?></li>
			<li><?php esc_html_e( 'Temporary blocks expire automatically. Permanent blocks stay until you remove them.', 'itsmalicious' ); ?></li>
			<li><?php esc_html_e( 'Use Live Traffic to block attackers with one click, and Whois (Tools) to find the network range they belong to.', 'itsmalicious' ); ?></li>
		</ul>
	</div>
</div>
<div class="itsm-card">
	<h3><?php esc_html_e( 'Current blocks', 'itsmalicious' ); ?> (<?php echo count( $blocks ); ?>)</h3>
	<?php $cc_list = (array) ITSM_Options::get( 'cb_countries', array() ); ?>
	<?php if ( ITSM_Options::get( 'cb_enabled' ) && $cc_list ) : ?>
		<p><strong><?php echo 'allow' === ITSM_Options::get( 'cb_mode', 'block' ) ? esc_html__( 'Allowed countries (everyone else is blocked):', 'itsmalicious' ) : esc_html__( 'Blocked countries:', 'itsmalicious' ); ?></strong> <?php foreach ( $cc_list as $cc ) { echo '<span class="itsm-pill">' . esc_html( ITSM_Geo::flag( $cc ) . ' ' . ( ITSM_Utils::country_list()[ $cc ] ?? $cc ) ) . '</span> '; } ?> <a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-firewall', array( 'tab' => 'country' ) ) ); ?>"><?php esc_html_e( 'Edit', 'itsmalicious' ); ?></a></p>
	<?php endif; ?>
	<?php if ( $blocks ) : ?>
	<table class="widefat striped itsm-table"><thead><tr><th><?php esc_html_e( 'Type', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Rule', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Reason', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Expires', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Hits', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Last hit', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
	<?php foreach ( $blocks as $b ) : ?>
		<tr>
			<td><span class="itsm-pill"><?php echo esc_html( ucfirst( $b->block_type ) ); ?></span></td>
			<td><code><?php echo esc_html( $b->value ); ?></code>
				<?php if ( $b->pattern_hostname ) : ?><br /><small>host: <?php echo esc_html( $b->pattern_hostname ); ?></small><?php endif; ?>
				<?php if ( $b->pattern_ua ) : ?><br /><small>UA: <?php echo esc_html( $b->pattern_ua ); ?></small><?php endif; ?>
				<?php if ( $b->pattern_referer ) : ?><br /><small>ref: <?php echo esc_html( $b->pattern_referer ); ?></small><?php endif; ?></td>
			<td><?php echo esc_html( $b->reason ); ?></td>
			<td><?php echo $b->expires_at ? esc_html( human_time_diff( time(), strtotime( $b->expires_at . ' UTC' ) ) ) : '<em>' . esc_html__( 'Permanent', 'itsmalicious' ) . '</em>'; ?></td>
			<td><?php echo (int) $b->hit_count; ?></td>
			<td><?php echo $b->last_hit ? esc_html( human_time_diff( strtotime( $b->last_hit . ' UTC' ) ) ) . ' ago' : '—'; ?></td>
			<td><button class="button button-small itsm-block-remove" data-id="<?php echo (int) $b->id; ?>"><?php esc_html_e( 'Remove', 'itsmalicious' ); ?></button></td>
		</tr>
	<?php endforeach; ?>
	</tbody></table>
	<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'No manual blocks yet.', 'itsmalicious' ); ?></p><?php endif; ?>
</div>
