<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$c    = ITSM_Issues::counts();
$last = (int) ITSM_Options::get( 'last_scan_time' );
?>
<p><strong><?php echo esc_html( sprintf( /* translators: %1$d: number */ _n( '%d open security issue', '%d open security issues', $c['new'], 'itsmalicious' ), $c['new'] ) ); ?></strong>
<?php if ( $c['critical'] ) : ?> — <span style="color:#d63638"><?php echo esc_html( sprintf( /* translators: %1$d: number */ __( '%d critical', 'itsmalicious' ), $c['critical'] ) ); ?></span><?php endif; ?></p>
<p><?php echo $last ? esc_html( sprintf( /* translators: %1$s: Last scan text */ __( 'Last scan: %s ago.', 'itsmalicious' ), human_time_diff( $last ) ) ) : esc_html__( 'No scan has been run yet.', 'itsmalicious' ); ?></p>
<p><a class="button button-primary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin.php?page=itsmalicious-scan&autostart=1' ), 'itsm_autostart' ) ); ?>"><?php esc_html_e( 'Scan now', 'itsmalicious' ); ?></a> <a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious' ) ); ?>"><?php esc_html_e( 'Dashboard', 'itsmalicious' ); ?></a></p>
