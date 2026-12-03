<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$state   = ITSM_Scanner::state();
$running = ITSM_Scanner::is_running();
$summary = ITSM_Options::get( 'last_scan_summary' );
$counts  = ITSM_Issues::counts();
$tab     = ITSM_Admin::query_key( 'tab', 'new' );
$next  = wp_next_scheduled( 'itsm_scheduled_scan' );
$sched = ITSM_Options::get( 'scan_schedule', 'auto' );
$cs    = isset( $summary['counts'] ) ? $summary['counts'] : array();
$feed  = ! empty( $state['feed'] ) ? array_slice( $state['feed'], -25 ) : array();
$last  = (int) ITSM_Options::get( 'last_scan_time' );
if ( $running ) {
	$headline = __( 'Scanning your site…', 'itsmalicious' );
	$sub      = __( 'Sit tight. Every file, post, user and setting is being checked one by one.', 'itsmalicious' );
} elseif ( $counts['critical'] > 0 ) {
	$headline = sprintf( /* translators: %1$d: number */ _n( '%d critical issue needs attention', '%d critical issues need attention', $counts['critical'], 'itsmalicious' ), $counts['critical'] );
	$sub      = __( 'Review the results below. Reinstall a damaged package or delete a stray file with one click.', 'itsmalicious' );
} elseif ( $counts['new'] > 0 ) {
	$headline = sprintf( /* translators: %1$d: number */ _n( '%d issue found', '%d issues found', $counts['new'], 'itsmalicious' ), $counts['new'] );
	$sub      = __( 'Nothing critical. Review the results when you have a moment.', 'itsmalicious' );
} elseif ( $last ) {
	$headline = __( 'Your site looks clean', 'itsmalicious' );
	$sub      = sprintf( /* translators: %1$s: scan finished text */ __( 'Last scan finished %s ago with no open issues.', 'itsmalicious' ), human_time_diff( $last ) );
} else {
	$headline = __( 'Ready for your first scan', 'itsmalicious' );
	$sub      = __( 'Start a scan to check files, plugins, content, users and settings for malware and spam.', 'itsmalicious' );
}
$ring_pct = $running ? 0 : ( $last ? 100 : 0 );
?>
<div class="itsm-scanner" id="itsm-scan" data-running="<?php echo $running ? '1' : '0'; ?>" data-autostart="<?php echo ( current_user_can( ITSM_Admin::CAP ) && isset( $_GET['autostart'], $_GET['_wpnonce'] ) && wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_wpnonce'] ) ), 'itsm_autostart' ) ) ? '1' : '0'; ?>">

	<section class="itsm-hero <?php echo $running ? 'is-running' : ''; ?>">
		<div class="itsm-hero-ring">
			<div class="itsm-ring2" id="itsm-ring-progress" style="--pct:<?php echo (int) $ring_pct; ?>">
				<svg viewBox="0 0 120 120"><circle class="itsm-ring2-track" cx="60" cy="60" r="54"/><circle class="itsm-ring2-fill" cx="60" cy="60" r="54"/></svg>
				<div class="itsm-ring2-center">
					<span class="itsm-ring2-pct"><?php echo $running ? '0%' : ( $last ? ( $counts['new'] ? (int) $counts['new'] : '✓' ) : '—' ); ?></span>
					<small class="itsm-ring2-cap"><?php echo $running ? esc_html__( 'scanned', 'itsmalicious' ) : ( $last ? ( $counts['new'] ? esc_html__( 'issues', 'itsmalicious' ) : esc_html__( 'clean', 'itsmalicious' ) ) : esc_html__( 'no scan', 'itsmalicious' ) ); ?></small>
				</div>
			</div>
		</div>
		<div class="itsm-hero-main">
			<h2 id="itsm-scan-headline"><?php echo esc_html( $headline ); ?></h2>
			<p id="itsm-scan-sub"><?php echo esc_html( $sub ); ?></p>
			<div class="itsm-hero-buttons">
				<button class="itsm-btn itsm-btn-accent" id="itsm-scan-start" <?php echo $running ? 'hidden' : ''; ?>><svg viewBox="0 0 24 24" width="18" height="18"><path d="M8 5v14l11-7z" fill="currentColor"/></svg> <?php esc_html_e( 'Start scan', 'itsmalicious' ); ?></button>
				<button class="itsm-btn itsm-btn-ghost" id="itsm-scan-stop" <?php echo $running ? '' : 'hidden'; ?>><svg viewBox="0 0 24 24" width="18" height="18"><rect x="6" y="6" width="12" height="12" rx="2" fill="currentColor"/></svg> <?php esc_html_e( 'Stop scan', 'itsmalicious' ); ?></button>
				<a class="itsm-btn itsm-btn-ghost" href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-options', array( 'tab' => 'scan' ) ) ); ?>"><?php esc_html_e( 'Scan settings', 'itsmalicious' ); ?></a>
			</div>
			<?php
			// The three status cards (Scan profile · Malware signatures · Reputation checks) in their compact form; each links to the scan settings.
			$itsm_cards_compact = true;
			include ITSM_DIR . 'admin/views/partials/scan-status-cards.php';
			?>
			<div class="itsm-hero-meta">
				<span><b><?php esc_html_e( 'Schedule', 'itsmalicious' ); ?></b> <?php echo ! ITSM_Cron::scan_is_scheduled() ? esc_html__( 'off', 'itsmalicious' ) : ( $next ? esc_html( sprintf( /* translators: %1$s: next text */ __( 'next in %s', 'itsmalicious' ), human_time_diff( $next ) ) ) : esc_html__( 'automatic', 'itsmalicious' ) ); ?></span>
				<span><b><?php esc_html_e( 'Security score', 'itsmalicious' ); ?></b> <em class="itsm-score-chip"><?php echo (int) ITSM_Admin::security_score(); ?>%</em></span>
			</div>
		</div>
		<div class="itsm-hero-stats" id="itsm-scan-counters">
			<div><b data-count="files"><?php echo esc_html( number_format_i18n( (int) ( $state['counts']['files'] ?? ( $cs['files'] ?? 0 ) ) ) ); ?></b><span><?php esc_html_e( 'files', 'itsmalicious' ); ?></span></div>
			<div><b data-bytes="1"><?php echo esc_html( size_format( (int) ( $state['counts']['bytes'] ?? 0 ), 1 ) ); ?></b><span><?php esc_html_e( 'data', 'itsmalicious' ); ?></span></div>
			<div><b data-count="plugins"><?php echo (int) ( $state['counts']['plugins'] ?? ( $cs['plugins'] ?? 0 ) ); ?></b><span><?php esc_html_e( 'plugins & themes', 'itsmalicious' ); ?></span></div>
			<div><b data-count="posts"><?php echo (int) ( $state['counts']['posts'] ?? ( $cs['posts'] ?? 0 ) ); ?></b><span><?php esc_html_e( 'posts', 'itsmalicious' ); ?></span></div>
			<div><b data-count="users"><?php echo (int) ( $state['counts']['users'] ?? ( $cs['users'] ?? 0 ) ); ?></b><span><?php esc_html_e( 'users', 'itsmalicious' ); ?></span></div>
			<div><b data-count="urls"><?php echo (int) ( $state['counts']['urls'] ?? ( $cs['urls'] ?? 0 ) ); ?></b><span><?php esc_html_e( 'URLs', 'itsmalicious' ); ?></span></div>
			<div class="itsm-stat-issues"><b data-count="issues"><?php echo (int) ( $running ? ( $state['counts']['issues'] ?? 0 ) : $counts['new'] ); ?></b><span><?php esc_html_e( 'issues', 'itsmalicious' ); ?></span></div>
		</div>
		<div class="itsm-hero-progress">
			<div class="itsm-progress-line">
				<span class="itsm-progress-msg" id="itsm-scan-message"><?php
				if ( $running ) {
					echo esc_html( $state['message'] ?? __( 'Scan running…', 'itsmalicious' ) );
				} elseif ( ! empty( $summary['time'] ) ) {
					echo esc_html( sprintf( /* translators: %1$s: Last scan text, %2$s: s took text */ __( 'Last scan: %1$s · took %2$s', 'itsmalicious' ), get_date_from_gmt( gmdate( 'Y-m-d H:i:s', $summary['time'] ), 'M j, Y g:i a' ), human_time_diff( $summary['time'] - $summary['duration'], $summary['time'] ) ) );
				} else {
					esc_html_e( 'Waiting to start.', 'itsmalicious' );
				}
				?></span>
				<a href="#" class="itsm-progress-link" id="itsm-log-toggle"><?php esc_html_e( 'Show full log', 'itsmalicious' ); ?></a>
			</div>
			<div class="itsm-progress <?php echo $running ? 'is-active' : ''; ?>" id="itsm-scan-bar"><i style="width:<?php echo (int) $ring_pct; ?>%"></i></div>
		</div>
	</section>

	<?php
	$itsm_vuln_off = ! ITSM_Options::get( 'scan_vulnerabilities' );
	$itsm_rep_off  = ! ITSM_Options::get( 'scan_blocklist' ) && ! ITSM_Options::get( 'scan_spamvertised' ) && ! ITSM_Options::get( 'scan_ip_spam' );
	if ( ( $itsm_vuln_off || $itsm_rep_off ) && ! get_user_meta( get_current_user_id(), 'itsm_dismiss_checks_optin', true ) ) :
		?>
	<div class="itsm-card itsm-optin-card" id="itsm-checks-optin">
		<h3><?php esc_html_e( 'Two checks are waiting for your go-ahead', 'itsmalicious' ); ?></h3>
		<p><?php esc_html_e( 'They ask outside services about your site, so they stay off until you switch them on:', 'itsmalicious' ); ?></p>
		<ul class="itsm-tips">
			<?php if ( $itsm_vuln_off ) : ?><li><strong><?php esc_html_e( 'Known vulnerabilities', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'sends the slug of each installed plugin and theme to the WPVulnerability database (wpvulnerability.net) and reports installed versions with known security holes.', 'itsmalicious' ); ?></li><?php endif; ?>
			<?php if ( $itsm_rep_off ) : ?><li><strong><?php esc_html_e( 'Reputation checks', 'itsmalicious' ); ?></strong> — <?php esc_html_e( 'sends DNS queries containing your domain and server IP to public blocklists (Spamhaus, SURBL, URIBL, SpamCop) and reports listings for spam or malware.', 'itsmalicious' ); ?></li><?php endif; ?>
		</ul>
		<div class="itsm-actions">
			<button type="button" class="button button-primary itsm-enable-checks" data-which="all"><?php esc_html_e( 'Turn both on', 'itsmalicious' ); ?></button>
			<?php if ( $itsm_vuln_off && $itsm_rep_off ) : ?>
			<button type="button" class="button itsm-enable-checks" data-which="vulnerabilities"><?php esc_html_e( 'Only vulnerabilities', 'itsmalicious' ); ?></button>
			<button type="button" class="button itsm-enable-checks" data-which="reputation"><?php esc_html_e( 'Only reputation', 'itsmalicious' ); ?></button>
			<?php endif; ?>
			<button type="button" class="button-link itsm-notice-dismiss" data-key="checks_optin"><?php esc_html_e( 'Keep them off', 'itsmalicious' ); ?></button>
		</div>
	</div>
	<?php endif; ?>
	<section class="itsm-steps" id="itsm-stages" aria-label="<?php esc_attr_e( 'Scan stages', 'itsmalicious' ); ?>">
		<?php $i = 0; $itsm_warns = ITSM_Scanner::stage_warnings(); foreach ( ITSM_Scanner::stages() as $k => $label ) :
			$i++;
			$st = isset( $state['stage_status'][ $k ] ) ? $state['stage_status'][ $k ] : 'pending';
			if ( ! $running && 'running' === $st ) { $st = 'pending'; }
			$itsm_n = isset( $itsm_warns[ $k ] ) ? (int) $itsm_warns[ $k ] : 0;
			if ( 'done' === $st && $itsm_n > 0 ) { $st = 'warn'; }
			/* translators: %d: number of open findings */
			$itsm_tip = 'warn' === $st ? sprintf( _n( '%d open finding from this stage', '%d open findings from this stage', $itsm_n, 'itsmalicious' ), $itsm_n ) : ( 'skipped' === $st ? __( 'Switched off: enable it under Scan Options', 'itsmalicious' ) : $label );
			?>
			<div class="itsm-step is-<?php echo esc_attr( $st ); ?>" data-stage="<?php echo esc_attr( $k ); ?>" data-warn="<?php echo (int) $itsm_n; ?>" title="<?php echo esc_attr( $itsm_tip ); ?>">
				<span class="itsm-step-ico">
					<svg class="itsm-ico-check" viewBox="0 0 24 24"><path d="M5 13l4 4L19 7" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>
					<span class="itsm-ico-spin"></span>
					<span class="itsm-ico-num"><?php echo (int) $i; ?></span>
					<svg class="itsm-ico-skip" viewBox="0 0 24 24"><path d="M7 12h10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"/></svg>
					<svg class="itsm-ico-err" viewBox="0 0 24 24"><path d="M12 3L22 21H2z" fill="currentColor"/><path d="M12 9v5M12 17v1" stroke="#0e1626" stroke-width="2.2" stroke-linecap="round"/></svg>
				</span>
				<span class="itsm-step-label"><?php echo esc_html( $label ); ?></span>
			</div>
		<?php endforeach; ?>
	</section>

	<section class="itsm-feedbox">
		<div class="itsm-feedbox-head">
			<span class="itsm-feedbox-title"><span class="itsm-live-dot"></span> <?php esc_html_e( 'Live activity', 'itsmalicious' ); ?></span>
			<label class="itsm-check"><input type="checkbox" id="itsm-feed-pause" /> <?php esc_html_e( 'Pause', 'itsmalicious' ); ?></label>
		</div>
		<ul class="itsm-feed" id="itsm-scan-feed">
			<?php foreach ( $feed as $f ) : ?><li class="itsm-fs-<?php echo esc_attr( $f['s'] ); ?>"><span class="itsm-fs-ico"></span><span class="itsm-fs-time"><?php echo esc_html( $f['t'] ); ?></span><span class="itsm-fs-file"><?php echo esc_html( $f['f'] ); ?></span><span class="itsm-fs-detail"><?php echo esc_html( $f['d'] ? $f['d'] : ( 'clean' === $f['s'] ? __( 'clean', 'itsmalicious' ) : '' ) ); ?></span></li><?php endforeach; ?>
			<?php if ( ! $feed ) : ?><li class="itsm-fs-empty"><?php esc_html_e( 'Checked items will appear here one by one while a scan runs.', 'itsmalicious' ); ?></li><?php endif; ?>
		</ul>
		<pre class="itsm-scan-log" id="itsm-scan-log" hidden><?php
		if ( ! empty( $state['scan_id'] ) ) {
			foreach ( array_reverse( ITSM_Scanner::recent_log( $state['scan_id'], 60 ) ) as $l ) {
				echo esc_html( '[' . $l->created_at . '] [' . strtoupper( $l->level ) . '] ' . $l->message ) . "\n";
			}
		}
		?></pre>
	</section>

	<section class="itsm-card itsm-results">
		<div class="itsm-results-head">
			<nav class="itsm-segment">
				<a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-scan', array( 'tab' => 'new' ) ) ); ?>" class="<?php echo 'new' === $tab ? 'active' : ''; ?>"><?php esc_html_e( 'New issues', 'itsmalicious' ); ?> <em class="itsm-issues-new"><?php echo (int) $counts['new']; ?></em></a>
				<a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-scan', array( 'tab' => 'ignored' ) ) ); ?>" class="<?php echo 'ignored' === $tab ? 'active' : ''; ?>"><?php esc_html_e( 'Ignored', 'itsmalicious' ); ?> <em><?php echo (int) $counts['ignored']; ?></em></a>
				<a href="<?php echo esc_url( ITSM_Admin::nav_url( 'itsmalicious-scan', array( 'tab' => 'resolved' ) ) ); ?>" class="<?php echo 'resolved' === $tab ? 'active' : ''; ?>"><?php esc_html_e( 'Resolved', 'itsmalicious' ); ?> <em><?php echo (int) $counts['resolved']; ?></em></a>
			</nav>
			<?php if ( 'new' === $tab ) : ?>
			<div class="itsm-bulk">
				<button type="button" class="itsm-btn itsm-btn-sm itsm-btn-accent itsm-update-all" hidden><?php esc_html_e( 'Update all', 'itsmalicious' ); ?> <span>(0)</span></button>
				<button class="itsm-btn itsm-btn-sm itsm-btn-accent itsm-bulk-btn" data-op="repair_all" data-confirm="confirm_bulk"><?php esc_html_e( 'Reinstall all damaged packages', 'itsmalicious' ); ?></button>
				<button class="itsm-btn itsm-btn-sm itsm-bulk-btn" data-op="clean_gambling_all" data-confirm="confirm_bulk"><?php esc_html_e( 'Clean all spam', 'itsmalicious' ); ?></button>
				<button class="itsm-btn itsm-btn-sm itsm-bulk-btn" data-op="clean_all" data-confirm="confirm_bulk"><?php esc_html_e( 'Clean all malware', 'itsmalicious' ); ?></button>
			</div>
			<?php elseif ( 'ignored' === $tab ) : ?>
			<div class="itsm-bulk"><button class="itsm-btn itsm-btn-sm" id="itsm-reset-ignored"><?php esc_html_e( 'Reset all ignored', 'itsmalicious' ); ?></button></div>
			<?php else : ?>
			<div class="itsm-bulk"><button class="itsm-btn itsm-btn-sm itsm-clear-log" data-which="resolved"><?php esc_html_e( 'Clear resolved', 'itsmalicious' ); ?></button></div>
			<?php endif; ?>
		</div>
		<div id="itsm-issues-wrap" data-status="<?php echo esc_attr( $tab ); ?>">
			<?php
			$itsm_status = $tab;
			include ITSM_DIR . 'admin/views/partials/issues-table.php';
			?>
		</div>
	</section>
</div>
