<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$itsm_counts  = ITSM_Issues::counts();
$itsm_current = isset( $page ) ? $page : 'itsmalicious';
$itsm_waf     = ITSM_Options::get( 'waf_status' );
$itsm_icons   = array(
	'itsmalicious'               => '<rect x="3" y="3" width="8" height="8" rx="2"/><rect x="13" y="3" width="8" height="8" rx="2"/><rect x="3" y="13" width="8" height="8" rx="2"/><rect x="13" y="13" width="8" height="8" rx="2"/>',
	'itsmalicious-scan'          => '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
	'itsmalicious-firewall'      => '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/>',
	'itsmalicious-blocking'      => '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
	'itsmalicious-login'         => '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
	'itsmalicious-content-guard' => '<path d="M4 5h16M4 12h10M4 19h16"/>',
	'itsmalicious-traffic'       => '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
	'itsmalicious-central'       => '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-7 8-7s8 3 8 7"/><path d="M17 3l1.5 1.5L21 2"/>',
	'itsmalicious-tools'         => '<path d="M14 7l3 3-8 8H6v-3z"/><path d="M12 9l3 3"/>',
	'itsmalicious-options'       => '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
);
if ( 'enabled' === $itsm_waf ) {
	$itsm_fw_cls = 'itsm-ok';
	$itsm_fw_txt = __( 'Protecting', 'itsmalicious' );
	$itsm_fw_tip = __( 'Firewall on · blocking attacks on every request', 'itsmalicious' );
} elseif ( 'learning' === $itsm_waf ) {
	$itsm_fw_cls = 'itsm-warn';
	$itsm_fw_txt = __( 'Learning', 'itsmalicious' );
	$itsm_fw_tip = __( 'Firewall in learning mode · watching traffic, not blocking yet', 'itsmalicious' );
} else {
	$itsm_fw_cls = 'itsm-bad';
	$itsm_fw_txt = __( 'Disabled', 'itsmalicious' );
	$itsm_fw_tip = __( 'Firewall disabled · your site is not protected', 'itsmalicious' );
}
?>
<header class="itsm-topbar">
	<a class="itsm-brand" href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious' ) ); ?>" title="<?php esc_attr_e( 'itsMalicious dashboard', 'itsmalicious' ); ?>">
		<span class="itsm-brand-logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M9 12l2 2 4-4"/></svg></span>
		<span class="itsm-brand-text"><strong>itsMalicious</strong><small><?php echo esc_html( 'v' . ITSM_VERSION ); ?></small></span>
	</a>
	<nav class="itsm-nav" aria-label="<?php esc_attr_e( 'itsMalicious sections', 'itsmalicious' ); ?>">
		<?php foreach ( ITSM_Admin::pages() as $slug => $p ) : ?>
			<a href="<?php echo esc_url( admin_url( 'admin.php?page=' . $slug ) ); ?>" class="<?php echo $slug === $itsm_current ? 'active' : ''; ?>" data-page="<?php echo esc_attr( $slug ); ?>"<?php echo $slug === $itsm_current ? ' aria-current="page"' : ''; ?>><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><?php echo wp_kses( isset( $itsm_icons[ $slug ] ) ? $itsm_icons[ $slug ] : '<circle cx="12" cy="12" r="4"/>', ITSM_Admin::svg_tags() ); ?></svg><span><?php echo esc_html( $p[0] ); ?></span><?php if ( 'itsmalicious-scan' === $slug ) : ?><b class="itsm-count" <?php echo $itsm_counts['new'] ? '' : 'hidden'; ?>><?php echo (int) $itsm_counts['new']; ?></b><?php endif; ?></a>
		<?php endforeach; ?>
	</nav>
	<a class="itsm-fwstatus <?php echo esc_attr( $itsm_fw_cls ); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-firewall' ) ); ?>" title="<?php echo esc_attr( $itsm_fw_tip ); ?>">
		<span class="itsm-live-dot"></span><span class="itsm-status-label"><?php esc_html_e( 'Firewall', 'itsmalicious' ); ?></span> <b><?php echo esc_html( $itsm_fw_txt ); ?></b>
	</a>
	<div class="itsm-loadbar" aria-hidden="true"><i></i></div>
</header>
<div id="itsm-toast" class="itsm-toast" hidden></div>
