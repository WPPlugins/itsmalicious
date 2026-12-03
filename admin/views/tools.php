<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$tab = ITSM_Admin::query_key( 'tab', 'whois' );
ITSM_Admin::tabs( 'itsmalicious-tools', array( 'whois' => __( 'Whois Lookup', 'itsmalicious' ), 'quarantine' => __( 'Quarantine', 'itsmalicious' ), 'reference' => __( 'Reference checksums', 'itsmalicious' ), 'undo' => __( 'Undo & restore', 'itsmalicious' ), 'tables' => __( 'Database tables', 'itsmalicious' ), 'compat' => __( 'Compatibility', 'itsmalicious' ), 'audit' => __( 'Audit Log', 'itsmalicious' ), 'diagnostics' => __( 'Diagnostics', 'itsmalicious' ), 'importexport' => __( 'Import / Export', 'itsmalicious' ) ), $tab );
?>
<div class="itsm-card">
<?php if ( 'whois' === $tab ) : ?>
	<h3><?php esc_html_e( 'Whois lookup', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Look up who owns an IP address or domain. Use the network range from the result to block an entire hosting provider.', 'itsmalicious' ); ?></p>
	<p><input type="text" id="itsm-whois-q" class="regular-text" placeholder="203.0.113.5 or example.com" value="<?php echo esc_attr( ITSM_Admin::query_text( 'q' ) ); ?>" /> <button class="button button-primary" id="itsm-whois-btn"><?php esc_html_e( 'Look up', 'itsmalicious' ); ?></button></p>
	<pre id="itsm-whois-out" class="itsm-pre" hidden></pre>
<?php elseif ( 'quarantine' === $tab ) :
	$q = ITSM_Repair::quarantine_list();
	$back = 0;
	foreach ( $q as $r ) { if ( $r->original_exists ) { $back++; } } ?>
	<h3><?php esc_html_e( 'Quarantine', 'itsmalicious' ); ?> (<?php echo count( $q ); ?>)</h3>
	<p><?php esc_html_e( 'Every file itsMalicious removes is kept here first, as a compressed copy in the plugin\'s database table (never as a file on disk). itsMalicious does not write files back into WordPress, plugins or themes: use Download to get a copy and put it back yourself with your hosting file manager or FTP if you need it. "Original present" means a file exists again at that location.', 'itsmalicious' ); ?></p>
	<?php if ( $q ) : ?>
	<p>
		<?php if ( $back ) : ?><button class="button button-primary itsm-q-act" data-op="prune" data-id="0"><?php echo esc_html( sprintf( /* translators: %1$d: Clear number */ __( 'Clear %d entries whose original is back', 'itsmalicious' ), $back ) ); ?></button><?php endif; ?>
		<button class="button itsm-q-act itsm-danger" data-op="purge" data-id="0"><?php esc_html_e( 'Purge all quarantined copies', 'itsmalicious' ); ?></button>
	</p>
	<table class="widefat striped itsm-table"><thead><tr><th><?php esc_html_e( 'Original path', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Belongs to', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Status', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Reason', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'When', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
	<?php foreach ( $q as $r ) : ?><tr>
		<td><code><?php echo esc_html( ITSM_Utils::rel( $r->original_path ) ); ?></code></td>
		<td><?php echo esc_html( $r->owner ); ?></td>
		<td><?php if ( $r->original_exists && $r->identical ) : ?><span class="itsm-pill itsm-ok"><?php esc_html_e( 'Original present', 'itsmalicious' ); ?></span><?php elseif ( $r->original_exists ) : ?><span class="itsm-pill itsm-warn"><?php esc_html_e( 'A different file is there now', 'itsmalicious' ); ?></span><?php elseif ( $r->stored_exists ) : ?><span class="itsm-pill itsm-bad"><?php esc_html_e( 'Removed from site', 'itsmalicious' ); ?></span><?php else : ?><span class="itsm-pill"><?php esc_html_e( 'Copy missing', 'itsmalicious' ); ?></span><?php endif; ?></td>
		<td><?php echo esc_html( $r->reason ); ?></td>
		<td><?php echo esc_html( get_date_from_gmt( $r->created_at, 'M j, Y H:i' ) ); ?></td>
		<td><?php if ( $r->stored_exists ) : ?><a class="button button-small" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=itsm_quarantine_download&id=' . (int) $r->id ), 'itsm_quarantine_download' ) ); ?>"><?php esc_html_e( 'Download', 'itsmalicious' ); ?></a><?php endif; ?> <button class="button button-small itsm-q-act itsm-danger" data-op="purge" data-id="<?php echo (int) $r->id; ?>"><?php esc_html_e( 'Delete copy', 'itsmalicious' ); ?></button></td>
	</tr><?php endforeach; ?>
	</tbody></table>
	<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'Quarantine is empty.', 'itsmalicious' ); ?></p><?php endif; ?>
<?php elseif ( 'reference' === $tab ) :
	$refs = ITSM_Reference::list_cached(); ?>
	<h3><?php esc_html_e( 'Reference checksums', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'itsMalicious tells modified files from original ones by their checksums. For WordPress and for plugins and themes from WordPress.org the checksums are fetched automatically for the exact installed version. For a commercial (paid) product, upload the original zip from the vendor once: its checksums are taken and the zip itself is not kept. To put a commercial product right after an infection, upload the same zip under Plugins › Add New › Upload Plugin (or Appearance › Themes); WordPress then replaces the installed copy.', 'itsmalicious' ); ?></p>
	<form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="itsm-inline-form">
		<?php wp_nonce_field( 'itsm_reference_upload' ); ?><input type="hidden" name="action" value="itsm_reference_upload" />
		<label><?php esc_html_e( 'Type', 'itsmalicious' ); ?> <select name="itsm_ref_kind"><option value="plugin"><?php esc_html_e( 'Plugin', 'itsmalicious' ); ?></option><option value="theme"><?php esc_html_e( 'Theme', 'itsmalicious' ); ?></option></select></label>
		<input type="file" name="itsm_ref_zip" accept=".zip,application/zip" required />
		<button class="button button-primary"><?php esc_html_e( 'Take checksums from vendor zip', 'itsmalicious' ); ?></button>
	</form>
	<?php if ( $refs ) : ?>
	<table class="widefat striped itsm-table" style="margin-top:14px"><thead><tr><th><?php esc_html_e( 'Package', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Version', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Source', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Files', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Kept', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
	<?php foreach ( $refs as $r ) : ?><tr><td><?php echo esc_html( ucfirst( $r['kind'] ) . ': ' . $r['slug'] ); ?></td><td><?php echo esc_html( $r['version'] ); ?></td><td><?php echo esc_html( $r['source'] ); ?></td><td><?php echo (int) $r['files']; ?></td><td><?php esc_html_e( 'checksums only', 'itsmalicious' ); ?></td><td><button class="button button-small itsm-ref-del" data-file="<?php echo esc_attr( $r['file'] ); ?>"><?php esc_html_e( 'Remove', 'itsmalicious' ); ?></button></td></tr><?php endforeach; ?>
	</tbody></table>
	<?php else : ?><p class="itsm-muted" style="margin-top:14px"><?php esc_html_e( 'No checksums cached yet. They are fetched automatically during scans.', 'itsmalicious' ); ?></p><?php endif; ?>
<?php elseif ( 'undo' === $tab ) :
	$hist = ITSM_DB::history( 200 );
	$q    = ITSM_Repair::quarantine_list(); ?>
	<h3><?php esc_html_e( 'Undo & restore', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Every database change itsMalicious makes is recorded here with its previous value (options, cron, post meta, terms, capabilities), together with its .htaccess rules. Undo one entry, or everything from the last hours in one click. Deleted files are not written back by the plugin; their copies can be downloaded from Quarantine.', 'itsmalicious' ); ?></p>
	<p><button class="button button-primary itsm-undo-all" data-hours="24"><?php esc_html_e( 'Undo everything from the last 24 hours', 'itsmalicious' ); ?></button> <button class="button itsm-undo-all" data-hours="168"><?php esc_html_e( 'Undo everything from the last 7 days', 'itsmalicious' ); ?></button></p>
	<p class="description"><?php
	/* translators: %s: full path of the plugin data directory. */
	echo wp_kses_post( sprintf( __( 'Emergency switch if wp-admin is unreachable: create an empty file named <code>SAFE_MODE</code> in <code>%s</code> over FTP (or add <code>define( \'ITSM_SAFE_MODE\', true );</code> to wp-config.php). All firewall, login, Content Guard and hardening hooks stop immediately while this page stays available. The file switch expires after 72 hours and its creation is logged and e-mailed, so it cannot be used as a silent off switch by anyone else.', 'itsmalicious' ), esc_html( ITSM_DATA_DIR ) ) ); ?></p>
	<h4><?php esc_html_e( 'Database changes', 'itsmalicious' ); ?> (<?php echo count( $hist ); ?>)</h4>
	<?php if ( $hist ) : ?>
	<table class="widefat striped itsm-table"><thead><tr><th><?php esc_html_e( 'When', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Change', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Where', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Status', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
	<?php foreach ( $hist as $h ) : ?><tr><td><?php echo esc_html( get_date_from_gmt( $h->created_at, 'M j, H:i' ) ); ?></td><td><?php echo esc_html( $h->label ); ?></td><td><code><?php echo esc_html( str_replace( $GLOBALS['wpdb']->prefix, '', $h->table_name ) . ' #' . $h->pk_val . ( '*' === $h->col ? ' (row)' : '.' . $h->col ) ); ?></code></td><td><?php echo $h->restored ? '<span class="itsm-pill">' . esc_html__( 'Undone', 'itsmalicious' ) . '</span>' : '<span class="itsm-pill itsm-ok">' . esc_html__( 'Applied', 'itsmalicious' ) . '</span>'; ?></td><td><?php if ( ! $h->restored ) : ?><button class="button button-small itsm-undo-db" data-id="<?php echo (int) $h->id; ?>"><?php esc_html_e( 'Undo', 'itsmalicious' ); ?></button><?php endif; ?></td></tr><?php endforeach; ?>
	</tbody></table>
	<?php else : ?><p class="itsm-muted"><?php esc_html_e( 'No database changes recorded.', 'itsmalicious' ); ?></p><?php endif; ?>
	<h4><?php esc_html_e( 'File changes', 'itsmalicious' ); ?> (<?php echo count( $q ); ?>)</h4>
	<p><?php esc_html_e( 'Managed under the Quarantine tab: every removed file keeps a copy you can download.', 'itsmalicious' ); ?> <a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-tools', array( 'tab' => 'quarantine' ) ) ); ?>"><?php esc_html_e( 'Open Quarantine', 'itsmalicious' ); ?></a></p>
<?php elseif ( 'compat' === $tab ) :
	$report = ITSM_Compat::report(); ?>
	<h3><?php esc_html_e( 'Compatibility check', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'What this server and WordPress install can and cannot do, and how the plugin adapts. Nothing here changes settings; it tells you what to keep in mind before enabling optional features.', 'itsmalicious' ); ?></p>
	<table class="widefat striped itsm-table"><thead><tr><th style="width:160px"><?php esc_html_e( 'Check', 'itsmalicious' ); ?></th><th style="width:90px"><?php esc_html_e( 'Status', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Details', 'itsmalicious' ); ?></th></tr></thead><tbody>
	<?php foreach ( $report as $c ) : ?><tr><td><strong><?php echo esc_html( $c['label'] ); ?></strong></td><td><?php echo 'ok' === $c['status'] ? '<span class="itsm-pill itsm-ok">OK</span>' : ( 'warn' === $c['status'] ? '<span class="itsm-pill itsm-warn">' . esc_html__( 'Note', 'itsmalicious' ) . '</span>' : '<span class="itsm-pill itsm-bad">' . esc_html__( 'Blocker', 'itsmalicious' ) . '</span>' ); ?></td><td><?php echo esc_html( $c['detail'] ); ?></td></tr><?php endforeach; ?>
	</tbody></table>
<?php elseif ( 'audit' === $tab ) : ?>
	<h3><?php esc_html_e( 'Audit log', 'itsmalicious' ); ?> <button class="button button-small itsm-clear-log" data-which="audit"><?php esc_html_e( 'Clear', 'itsmalicious' ); ?></button></h3>
	<p class="description"><?php echo esc_html( sprintf( /* translators: %d: days of history kept */ __( 'Every security event, login and settings change, kept for %d days.', 'itsmalicious' ), (int) apply_filters( 'itsm_audit_retention_days', 180 ) ) ); ?></p>
	<table class="widefat striped itsm-table"><thead><tr><th><?php esc_html_e( 'Time', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Event', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'User', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'IP', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Details', 'itsmalicious' ); ?></th></tr></thead><tbody>
	<?php foreach ( ITSM_Tools::audit_log( 300 ) as $a ) : $u = $a->user_id ? get_userdata( $a->user_id ) : null; ?><tr><td><?php echo esc_html( get_date_from_gmt( $a->created_at, 'M j, H:i:s' ) ); ?></td><td><code><?php echo esc_html( $a->event ); ?></code></td><td><?php echo $u ? esc_html( $u->user_login ) : '—'; ?></td><td><?php echo esc_html( $a->ip ); ?></td><td class="itsm-wrap-text"><?php echo esc_html( $a->message ); ?></td></tr><?php endforeach; ?>
	</tbody></table>
<?php elseif ( 'tables' === $tab ) : include __DIR__ . '/partials/tables.php'; ?>
<?php elseif ( 'diagnostics' === $tab ) : ?>
	<h3><?php esc_html_e( 'Diagnostics', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Useful when asking for support. Nothing here is sent anywhere automatically.', 'itsmalicious' ); ?> <button class="button" id="itsm-copy-diag"><?php esc_html_e( 'Copy to clipboard', 'itsmalicious' ); ?></button> <button class="button" id="itsm-test-email"><?php esc_html_e( 'Send test alert email', 'itsmalicious' ); ?></button></p>
	<div id="itsm-diag">
	<?php foreach ( ITSM_Tools::diagnostics() as $group => $rows ) : ?>
		<h4><?php echo esc_html( $group ); ?></h4>
		<table class="widefat striped itsm-table itsm-diag"><tbody>
		<?php foreach ( $rows as $k => $v ) : ?><tr><th><?php echo esc_html( $k ); ?></th><td><?php echo esc_html( is_scalar( $v ) ? $v : wp_json_encode( $v ) ); ?></td></tr><?php endforeach; ?>
		</tbody></table>
	<?php endforeach; ?>
	</div>
<?php else : ?>
	<h3><?php esc_html_e( 'Export options', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Download the itsMalicious settings and block rules as a JSON file so you can import them on another site. API keys (reCAPTCHA secret, geolocation token) are never included.', 'itsmalicious' ); ?></p>
	<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><?php wp_nonce_field( 'itsm_export' ); ?><input type="hidden" name="action" value="itsm_export" /><button class="button button-primary"><?php esc_html_e( 'Export', 'itsmalicious' ); ?></button></form>
	<h3><?php esc_html_e( 'Import options', 'itsmalicious' ); ?></h3>
	<form method="post" enctype="multipart/form-data" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>"><?php wp_nonce_field( 'itsm_import' ); ?><input type="hidden" name="action" value="itsm_import" /><input type="file" name="itsm_import_file" accept="application/json" required /> <button class="button"><?php esc_html_e( 'Import', 'itsmalicious' ); ?></button></form>
<?php endif; ?>
</div>
