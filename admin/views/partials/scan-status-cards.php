<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- included from inside ITSM_Admin::render(), so variables are method-scoped, not global.
/**
 * The three scan status cards with ring gauges (SPEC §4.5.1): Scan profile, Malware signatures, Reputation checks.
 *
 * Used in full size at the top of All Options › Scan Options and, with `$itsm_cards_compact = true`,
 * as the status strip of the Scan screen hero. Rings are mint (--itsm-accent) when the feature is
 * active and muted when it is switched off.
 */
$itsm_sc_compact = ! empty( $itsm_cards_compact );
$itsm_sc_link    = ITSM_Admin::nav_url( 'itsmalicious-options', array( 'tab' => 'scan' ) );

/* ---- Scan profile ---- */
$itsm_sc_presets  = ITSM_Scanner::presets();
$itsm_sc_type     = (string) ITSM_Options::get( 'scan_type', 'standard' );
$itsm_sc_labels   = array(
	'quick'    => __( 'Quick', 'itsmalicious' ),
	'limited'  => __( 'Limited', 'itsmalicious' ),
	'standard' => __( 'Standard', 'itsmalicious' ),
	'high'     => __( 'High sensitivity', 'itsmalicious' ),
	'custom'   => __( 'Custom', 'itsmalicious' ),
);
$itsm_sc_meanings = array(
	'quick'    => __( 'Core files, signatures and vulnerabilities only.', 'itsmalicious' ),
	'limited'  => __( 'For small hosting plans: fastest, fewer checks.', 'itsmalicious' ),
	'standard' => __( 'Recommended for every site.', 'itsmalicious' ),
	'high'     => __( 'For sites you think are hacked; may flag harmless files.', 'itsmalicious' ),
	'custom'   => __( 'Your own selection of checks.', 'itsmalicious' ),
);
if ( ! isset( $itsm_sc_labels[ $itsm_sc_type ] ) ) {
	$itsm_sc_type = 'standard';
}
// Coverage: how many of the selectable checks the next scan will run.
$itsm_sc_rep_keys = array( 'scan_blocklist', 'scan_spamvertised', 'scan_ip_spam' );
$itsm_sc_keys     = array_keys( $itsm_sc_presets['standard'] );
$itsm_sc_source = isset( $itsm_sc_presets[ $itsm_sc_type ] ) ? $itsm_sc_presets[ $itsm_sc_type ] : null;
$itsm_sc_on     = 0;
foreach ( $itsm_sc_keys as $itsm_sc_k ) {
	$itsm_sc_v = null !== $itsm_sc_source && isset( $itsm_sc_source[ $itsm_sc_k ] ) ? $itsm_sc_source[ $itsm_sc_k ] : ITSM_Options::get( $itsm_sc_k );
	if ( (int) $itsm_sc_v ) {
		$itsm_sc_on++;
	}
}
$itsm_sc_profile_pct = (int) round( $itsm_sc_on / max( 1, count( $itsm_sc_keys ) ) * 100 );

/* ---- Malware signatures ---- */
$itsm_sc_sig_feed  = 'feed' === ITSM_Signatures::source();
$itsm_sc_sig_count = count( ITSM_Signatures::file_signatures() );
if ( $itsm_sc_sig_feed ) {
	$itsm_sc_feed    = get_option( 'itsm_feed_signatures', array() );
	$itsm_sc_feed_at = is_array( $itsm_sc_feed ) && ! empty( $itsm_sc_feed['updated_at'] ) ? (int) $itsm_sc_feed['updated_at'] : 0;
	$itsm_sc_sig_value   = __( 'Real-time', 'itsmalicious' );
	/* translators: %s: human time difference */
	$itsm_sc_sig_meaning = $itsm_sc_feed_at ? sprintf( __( 'Threat feed, last updated %s ago, plus the bundled set.', 'itsmalicious' ), human_time_diff( $itsm_sc_feed_at ) ) : __( 'Threat feed plus the bundled set; waiting for the first download.', 'itsmalicious' );
} else {
	$itsm_sc_sig_value   = __( 'Bundled', 'itsmalicious' );
	/* translators: %s: plugin version */
	$itsm_sc_sig_meaning = sprintf( __( 'Updated with each plugin release (last update: v%s). Register the site under Services to add the hourly threat feed.', 'itsmalicious' ), ITSM_VERSION );
}

/* ---- Reputation checks ---- */
$itsm_sc_rep_on = 0;
foreach ( $itsm_sc_rep_keys as $itsm_sc_k ) {
	if ( (int) ITSM_Options::get( $itsm_sc_k ) ) {
		$itsm_sc_rep_on++;
	}
}
if ( $itsm_sc_rep_on > 0 ) {
	$itsm_sc_rep_value   = __( 'On', 'itsmalicious' );
	/* translators: %d: number of reputation checks switched on (out of 3) */
	$itsm_sc_rep_meaning = sprintf( __( '%d of 3 reputation checks run with every scan.', 'itsmalicious' ), $itsm_sc_rep_on );
	$itsm_sc_rep_pct     = (int) round( $itsm_sc_rep_on / 3 * 100 );
} else {
	$itsm_sc_rep_value   = __( 'Off', 'itsmalicious' );
	$itsm_sc_rep_meaning = __( 'Off by default: switch on the domain blocklist, spamvertising and server-IP checks under Scan Options › Reputation (they send DNS queries with your domain).', 'itsmalicious' );
	$itsm_sc_rep_pct     = 0;
}

$itsm_sc_cards = array(
	array(
		'id'      => 'profile',
		'kicker'  => __( 'Scan profile', 'itsmalicious' ),
		'value'   => $itsm_sc_labels[ $itsm_sc_type ],
		'meaning' => $itsm_sc_meanings[ $itsm_sc_type ],
		'pct'     => $itsm_sc_profile_pct,
		'center'  => $itsm_sc_profile_pct . '%',
		'tone'    => 'is-accent',
		'badge'   => '',
	),
	array(
		'id'      => 'signatures',
		'kicker'  => __( 'Malware signatures', 'itsmalicious' ),
		'value'   => $itsm_sc_sig_value,
		'meaning' => $itsm_sc_sig_meaning,
		'pct'     => 100,
		'center'  => number_format_i18n( $itsm_sc_sig_count ),
		'tone'    => 'is-accent',
		'badge'   => '',
	),
	array(
		'id'      => 'reputation',
		'kicker'  => __( 'Reputation checks', 'itsmalicious' ),
		'value'   => $itsm_sc_rep_value,
		'meaning' => $itsm_sc_rep_meaning,
		'pct'     => $itsm_sc_rep_pct,
		'center'  => $itsm_sc_rep_on . '/3',
		'tone'    => 0 === $itsm_sc_rep_on ? 'is-muted' : 'is-accent',
		'badge'   => '',
	),
);
$itsm_sc_lock_svg = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/></svg>';
?>
<div class="itsm-status-cards<?php echo $itsm_sc_compact ? ' is-compact' : ''; ?>" id="itsm-scan-status-cards">
	<?php foreach ( $itsm_sc_cards as $itsm_sc_c ) : ?>
		<?php $itsm_sc_tag = $itsm_sc_compact ? 'a' : 'div'; ?>
		<<?php echo tag_escape( $itsm_sc_tag ); ?> class="itsm-status-card itsm-status-<?php echo esc_attr( $itsm_sc_c['id'] ); ?> <?php echo esc_attr( $itsm_sc_c['tone'] ); ?>"<?php echo $itsm_sc_compact ? ' href="' . esc_url( $itsm_sc_link ) . '" title="' . esc_attr( $itsm_sc_c['meaning'] ) . '"' : ''; ?>>
			<div class="itsm-gauge" style="--pct:<?php echo (int) $itsm_sc_c['pct']; ?>" data-pct="<?php echo (int) $itsm_sc_c['pct']; ?>" aria-hidden="true">
				<svg viewBox="0 0 120 120"><circle class="itsm-gauge-track" cx="60" cy="60" r="54"/><circle class="itsm-gauge-fill" cx="60" cy="60" r="54"/></svg>
				<div class="itsm-gauge-center"><?php echo wp_kses( '' !== $itsm_sc_c['center'] ? '<b>' . esc_html( $itsm_sc_c['center'] ) . '</b>' : $itsm_sc_lock_svg, ITSM_Admin::svg_tags() ); ?></div>
			</div>
			<div class="itsm-status-text">
				<span class="itsm-status-kicker"><?php echo esc_html( $itsm_sc_c['kicker'] ); ?> <?php echo wp_kses_post( $itsm_sc_c['badge'] ); ?></span>
				<strong class="itsm-status-value"><?php echo esc_html( $itsm_sc_c['value'] ); ?></strong>
				<span class="itsm-status-meaning"><?php echo esc_html( $itsm_sc_c['meaning'] ); ?></span>
			</div>
		</<?php echo tag_escape( $itsm_sc_tag ); ?>>
	<?php endforeach; ?>
</div>
