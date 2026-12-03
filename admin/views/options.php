<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$tab = ITSM_Admin::query_key( 'tab', 'general' );
ITSM_Admin::tabs( 'itsmalicious-options', array( 'general' => __( 'General & Alerts', 'itsmalicious' ), 'scan' => __( 'Scan Options', 'itsmalicious' ), 'hardening' => __( 'Hardening', 'itsmalicious' ), 'traffic' => __( 'Live Traffic', 'itsmalicious' ) ), $tab );

if ( 'general' === $tab ) :
	?>
	<div class="itsm-card">
	<?php
	$fields = array( 'alert_email', 'alert_on_update', 'alert_on_critical', 'alert_on_warning', 'alert_on_scan_complete', 'alert_on_block', 'alert_on_lockout', 'alert_on_admin_login', 'alert_on_nonadmin_login', 'alert_on_lost_password', 'alert_on_breached_password', 'alert_max_per_hour', 'activity_report_enabled', 'activity_report_interval', 'dashboard_notifications', 'admin_bar_badge', 'hide_version', 'show_signature_footer', 'delete_tables_on_deactivation' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Email alert preferences', 'itsmalicious' ) );
	ITSM_Admin::field( 'alert_email', __( 'Where to email alerts', 'itsmalicious' ), 'text', array( 'desc' => __( 'Separate multiple addresses with commas.', 'itsmalicious' ) . ' <button type="button" class="button button-small" id="itsm-test-email">' . esc_html__( 'Send test', 'itsmalicious' ) . '</button>' ) );
	ITSM_Admin::field( 'alert_on_update', __( 'Email me when a plugin, theme or WordPress update is available', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_critical', __( 'Alert on critical problems', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_warning', __( 'Alert on warnings', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_scan_complete', __( 'Email me every time a scan completes', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_block', __( 'Alert when an IP address is blocked', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_lockout', __( 'Alert when someone is locked out from login', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_lost_password', __( 'Alert when the "lost password" form is used for an admin', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_admin_login', __( 'Alert when someone with administrator access signs in', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_nonadmin_login', __( 'Alert when a non-admin user signs in', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_on_breached_password', __( 'Alert when a login is refused because of a breached password', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'alert_max_per_hour', __( 'Maximum email alerts to send per hour', 'itsmalicious' ), 'number', array( 'min' => 0, 'desc' => __( '0 = unlimited. Critical alerts are always sent.', 'itsmalicious' ) ) );
	ITSM_Admin::section( __( 'Activity report', 'itsmalicious' ) );
	ITSM_Admin::field( 'activity_report_enabled', __( 'Email a summary activity report', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'activity_report_interval', __( 'How often', 'itsmalicious' ), 'select', array( 'options' => array( 'daily' => __( 'Daily', 'itsmalicious' ), 'weekly' => __( 'Weekly', 'itsmalicious' ) ) ) );
	ITSM_Admin::section( __( 'View customization', 'itsmalicious' ) );
	ITSM_Admin::field( 'dashboard_notifications', __( 'Show notifications in the WordPress dashboard', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'admin_bar_badge', __( 'Show issue count in the admin bar', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'hide_version', __( 'Hide WordPress version in JS/CSS URLs', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Off by default. Applies to the public site only; the version is replaced by a site-specific value, so browser caches still refresh after an update.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'show_signature_footer', __( 'Display "Secured by itsMalicious" in the site footer', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::section( __( 'Uninstall', 'itsmalicious' ) );
	ITSM_Admin::field( 'delete_tables_on_deactivation', __( 'Delete itsMalicious tables and data on deactivation', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::form_close();
	?>
	</div>
	<?php
elseif ( 'scan' === $tab ) :
	/*
	 * Scan settings (SPEC §4.5): status cards with ring gauges, profile cards, scheduling panel,
	 * grouped toggle lists with one-line help and a
	 * sticky save bar.
	 */
	$fields = array( 'scan_type', 'scan_schedule', 'scan_schedule_days', 'scan_schedule_hour', 'scan_malware_signatures', 'scan_blocklist', 'scan_spamvertised', 'scan_ip_spam', 'scan_core', 'scan_themes', 'scan_plugins', 'scan_wpcontent_unknown', 'scan_backdoors', 'scan_malicious_urls', 'scan_posts', 'scan_comments', 'scan_options', 'scan_database', 'scan_outdated', 'scan_abandoned_plugins', 'scan_admin_users', 'scan_passwords', 'scan_disk_space', 'scan_output', 'scan_server_errors', 'scan_debug_mode', 'scan_public_files', 'scan_vulnerabilities', 'scan_file_changes', 'scan_images_as_code', 'scan_outside_wp', 'scan_high_sensitivity', 'scan_low_resource', 'scan_max_issues_email', 'scan_time_limit', 'scan_memory_limit', 'scan_max_execution', 'scan_pacing', 'scan_max_file_size', 'scan_exclude_patterns' );

	$itsm_presets = ITSM_Scanner::presets();
	$itsm_type    = (string) ITSM_Options::get( 'scan_type', 'standard' );
	$itsm_svg     = static function ( $paths ) {
		return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' . $paths . '</svg>';
	};
	$itsm_check_svg = $itsm_svg( '<path d="M5 13l4 4L19 7"/>' );

	/**
	 * One option row: label + one-line help on the left, the control on the right.
	 * $args: type (toggle|select|number|textarea), options, min, max, step, unit, rows, placeholder,
	 */
	$itsm_row = static function ( $key, $label, $help = '', array $args = array() ) {
		$type    = isset( $args['type'] ) ? $args['type'] : 'toggle';
		$val     = ITSM_Options::get( $key );
		$name    = 'itsm[' . $key . ']';
		$id      = 'itsm_' . $key;
		echo '<div class="itsm-optrow itsm-optrow-' . esc_attr( $type ) . '" data-key="' . esc_attr( $key ) . '">';
		echo '<div class="itsm-optrow-text"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label>';
		if ( '' !== $help ) {
			echo '<p class="itsm-optrow-help">' . wp_kses_post( $help ) . '</p>';
		}
		echo '</div><div class="itsm-optrow-ctl">';
		switch ( $type ) {
			case 'select':
				echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '">';
				foreach ( (array) $args['options'] as $k => $l ) {
					echo '<option value="' . esc_attr( $k ) . '" ' . selected( (string) $val, (string) $k, false ) . '>' . esc_html( $l ) . '</option>';
				}
				echo '</select>';
				break;
			case 'number':
				echo '<input type="number" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $val ) . '" class="small-text" ' . ( isset( $args['min'] ) ? 'min="' . esc_attr( $args['min'] ) . '" ' : '' ) . ( isset( $args['max'] ) ? 'max="' . esc_attr( $args['max'] ) . '" ' : '' ) . ( isset( $args['step'] ) ? 'step="' . esc_attr( $args['step'] ) . '" ' : '' ) . '/>';
				if ( ! empty( $args['unit'] ) ) {
					echo '<span class="itsm-unit">' . esc_html( $args['unit'] ) . '</span>';
				}
				break;
			case 'textarea':
				echo '<textarea id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" rows="' . (int) ( isset( $args['rows'] ) ? $args['rows'] : 3 ) . '" class="large-text code" placeholder="' . esc_attr( isset( $args['placeholder'] ) ? $args['placeholder'] : '' ) . '">' . esc_textarea( $val ) . '</textarea>';
				break;
			default:
				echo '<label class="itsm-switch"><input type="checkbox" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="1" ' . checked( (int) $val, 1, false ) . ' /><span class="itsm-slider"></span></label>';
		}
		echo '</div></div>';
	};

	/** Opens a collapsible group. $toggle_keys drive the "x of y on" counter. */
	$itsm_group_open = static function ( $id, $title, $desc, $icon, array $toggle_keys = array(), $unused = '', $open = true ) use ( $itsm_svg ) {
		echo '<details class="itsm-panel itsm-optgroup" id="itsm-group-' . esc_attr( $id ) . '" data-remember="' . esc_attr( $id ) . '"' . ( $open ? ' open' : '' ) . '>';
		echo '<summary><span class="itsm-panel-ico">' . wp_kses( $itsm_svg( $icon ), ITSM_Admin::svg_tags() ) . '</span><div class="itsm-panel-title"><h3>' . esc_html( $title ) . '</h3><p>' . esc_html( $desc ) . '</p></div>';
		if ( $toggle_keys ) {
			$on = 0;
			foreach ( $toggle_keys as $k ) {
				if ( (int) ITSM_Options::get( $k ) ) {
					$on++;
				}
			}
			/* translators: 1: number of checks switched on, 2: number of checks in the group */
			/* translators: 1: number of options switched on, 2: number of options */
			echo '<span class="itsm-panel-meta">' . wp_kses( sprintf( esc_html__( '%1$s of %2$s on', 'itsmalicious' ), '<b data-on>' . (int) $on . '</b>', '<span data-total>' . (int) count( $toggle_keys ) . '</span>' ), array( 'b' => array( 'data-on' => true ), 'span' => array( 'data-total' => true ) ) ) . '</span>';
		}
		echo '<span class="itsm-panel-chev">' . wp_kses( $itsm_svg( '<path d="M6 9l6 6 6-6"/>' ), ITSM_Admin::svg_tags() ) . '</span></summary><div class="itsm-panel-body">';
	};
	$itsm_group_close = static function () {
		echo '</div></details>';
	};

	/* ---- Profiles ---- */
	$itsm_profiles = array(
		'limited'  => array( 'title' => __( 'Limited', 'itsmalicious' ), 'desc' => __( 'For small hosting plans: fastest, fewer checks.', 'itsmalicious' ), 'icon' => '<path d="M12 3a9 9 0 019 9v1H3v-1a9 9 0 019-9z"/><path d="M12 12l4-4"/>', 'tag' => '' ),
		'standard' => array( 'title' => __( 'Standard', 'itsmalicious' ), 'desc' => __( 'Recommended for every site.', 'itsmalicious' ), 'icon' => '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M9 12l2 2 4-4"/>', 'tag' => __( 'Recommended', 'itsmalicious' ) ),
		'high'     => array( 'title' => __( 'High sensitivity', 'itsmalicious' ), 'desc' => __( 'If you think the site is hacked; may flag harmless files.', 'itsmalicious' ), 'icon' => '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3M11 8v6M8 11h6"/>', 'tag' => '' ),
		'custom'   => array( 'title' => __( 'Custom', 'itsmalicious' ), 'desc' => __( 'Chosen automatically when you change individual options.', 'itsmalicious' ), 'icon' => '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h12M20 18h0"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>', 'tag' => '' ),
	);
	if ( 'quick' === $itsm_type ) {
		// Kept for sites that chose the older Quick preset; it disappears from the picker once another profile is saved.
		$itsm_profiles = array( 'quick' => array( 'title' => __( 'Quick', 'itsmalicious' ), 'desc' => __( 'Core files, signatures and vulnerabilities only.', 'itsmalicious' ), 'icon' => '<path d="M13 2L3 14h9l-1 8 10-12h-9z"/>', 'tag' => '' ) ) + $itsm_profiles;
	}
	if ( ! isset( $itsm_profiles[ $itsm_type ] ) ) {
		$itsm_type = 'standard';
	}
	// Only the keys a preset controls are handed to the browser, so the profile cards can preview and detect "Custom".
	$itsm_presets_json = wp_json_encode( array_intersect_key( $itsm_presets, $itsm_profiles ) );

	/* ---- Scheduling ---- */
	$itsm_sched_choices = ITSM_Cron::schedule_choices();
	$itsm_sched_val     = ITSM_Cron::effective_schedule();
	$itsm_sched_help    = array(
		'auto'        => __( 'Every day at a quiet hour, no setup needed.', 'itsmalicious' ),
		'manual'      => __( 'Nothing runs on its own. Start scans from the Scan screen or from Central.', 'itsmalicious' ),
		'off'         => __( 'Scheduled scanning is switched off completely.', 'itsmalicious' ),
		'daily'       => __( 'Every day at the hour you choose.', 'itsmalicious' ),
		'twice_daily' => __( 'Every 12 hours, starting at the hour you choose.', 'itsmalicious' ),
		'hourly'      => __( 'Every hour, for sites under active attack.', 'itsmalicious' ),
		'custom'      => __( 'Pick the days of the week and the hour.', 'itsmalicious' ),
	);
	$itsm_next = wp_next_scheduled( 'itsm_scheduled_scan' );
	$itsm_days = array( 1 => __( 'Mon', 'itsmalicious' ), 2 => __( 'Tue', 'itsmalicious' ), 3 => __( 'Wed', 'itsmalicious' ), 4 => __( 'Thu', 'itsmalicious' ), 5 => __( 'Fri', 'itsmalicious' ), 6 => __( 'Sat', 'itsmalicious' ), 0 => __( 'Sun', 'itsmalicious' ) );
	$itsm_days_val = array_map( 'strval', (array) ITSM_Options::get( 'scan_schedule_days', array() ) );
	?>
	<div class="itsm-scan-settings" id="itsm-scan-settings">
	<?php ITSM_Admin::form_open( $fields ); ?>

		<div class="itsm-ss-intro">
			<div>
				<h3><?php esc_html_e( 'Scan settings', 'itsmalicious' ); ?></h3>
				<p><?php esc_html_e( 'Choose what every scan checks and when scans run on their own. Changes apply to the next scan.', 'itsmalicious' ); ?></p>
			</div>
			<a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=itsmalicious-scan' ) ); ?>"><?php esc_html_e( 'Open the Scan screen', 'itsmalicious' ); ?></a>
		</div>
		<div class="itsm-savebar is-top" role="status">
			<div class="itsm-savebar-state">
				<span class="itsm-savebar-dot" aria-hidden="true"></span>
				<span class="itsm-savebar-text" data-clean="<?php esc_attr_e( 'All changes saved', 'itsmalicious' ); ?>" data-dirty="<?php esc_attr_e( 'Unsaved changes', 'itsmalicious' ); ?>"><?php esc_html_e( 'All changes saved', 'itsmalicious' ); ?></span>
			</div>
			<div class="itsm-savebar-actions">
				<button type="button" class="button itsm-savebar-reset" hidden><?php esc_html_e( 'Discard', 'itsmalicious' ); ?></button>
				<button type="submit" class="button button-primary itsm-save"><?php esc_html_e( 'Save changes', 'itsmalicious' ); ?></button>
			</div>
		</div>

		<?php
		$itsm_cards_compact = false;
		include ITSM_DIR . 'admin/views/partials/scan-status-cards.php';
		?>

		<section class="itsm-card itsm-ss-card" id="itsm-profile-section">
			<div class="itsm-ss-head">
				<h3><?php esc_html_e( 'Scan profile', 'itsmalicious' ); ?></h3>
				<p><?php esc_html_e( 'A profile sets the checks below for you. Change any single check and the profile becomes Custom.', 'itsmalicious' ); ?></p>
			</div>
			<div class="itsm-profiles<?php echo count( $itsm_profiles ) > 4 ? ' has-5' : ''; ?>" id="itsm-profiles" role="radiogroup" aria-label="<?php esc_attr_e( 'Scan profile', 'itsmalicious' ); ?>" data-presets="<?php echo esc_attr( $itsm_presets_json ); ?>">
				<?php foreach ( $itsm_profiles as $itsm_pk => $itsm_p ) : ?>
				<label class="itsm-profile-card<?php echo $itsm_pk === $itsm_type ? ' is-selected' : ''; ?>">
					<input type="radio" name="itsm[scan_type]" value="<?php echo esc_attr( $itsm_pk ); ?>" <?php checked( $itsm_type, $itsm_pk ); ?> />
					<span class="itsm-profile-check" aria-hidden="true"><?php echo wp_kses( $itsm_check_svg, ITSM_Admin::svg_tags() ); ?></span>
					<span class="itsm-profile-head"><span class="itsm-profile-ico"><?php echo wp_kses( $itsm_svg( $itsm_p['icon'] ), ITSM_Admin::svg_tags() ); ?></span><strong class="itsm-profile-title"><?php echo esc_html( $itsm_p['title'] ); ?></strong></span>
					<span class="itsm-profile-desc"><?php echo esc_html( $itsm_p['desc'] ); ?></span>
					<?php if ( '' !== $itsm_p['tag'] ) : ?><span class="itsm-profile-tag"><?php echo esc_html( $itsm_p['tag'] ); ?></span><?php endif; ?>
				</label>
				<?php endforeach; ?>
			</div>
		</section>

		<details class="itsm-panel" id="itsm-schedule" data-remember="schedule" open>
			<summary>
				<span class="itsm-panel-ico"><?php echo wp_kses( $itsm_svg( '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4M12 14v3l2 1"/>' ), ITSM_Admin::svg_tags() ); ?></span>
				<div class="itsm-panel-title">
					<h3><?php esc_html_e( 'Scheduling', 'itsmalicious' ); ?></h3>
					<p><?php esc_html_e( 'When scans run on their own.', 'itsmalicious' ); ?></p>
				</div>
				<span class="itsm-panel-meta" id="itsm-schedule-current"><b><?php echo esc_html( isset( $itsm_sched_choices[ $itsm_sched_val ] ) ? $itsm_sched_choices[ $itsm_sched_val ] : $itsm_sched_choices['auto'] ); ?></b></span>
				<span class="itsm-panel-chev"><?php echo wp_kses( $itsm_svg( '<path d="M6 9l6 6 6-6"/>' ), ITSM_Admin::svg_tags() ); ?></span>
			</summary>
			<div class="itsm-panel-body">
				<div class="itsm-choices" role="radiogroup" aria-label="<?php esc_attr_e( 'Scheduled scans', 'itsmalicious' ); ?>">
					<?php foreach ( $itsm_sched_choices as $itsm_sk => $itsm_sl ) : ?>
					<label class="itsm-choice<?php echo $itsm_sk === $itsm_sched_val ? ' is-selected' : ''; ?>">
						<input type="radio" name="itsm[scan_schedule]" value="<?php echo esc_attr( $itsm_sk ); ?>" <?php checked( $itsm_sched_val, $itsm_sk ); ?> data-label="<?php echo esc_attr( $itsm_sl ); ?>" />
						<span class="itsm-choice-dot" aria-hidden="true"></span>
						<span class="itsm-choice-text"><b><?php echo esc_html( $itsm_sl ); ?></b><small><?php echo esc_html( isset( $itsm_sched_help[ $itsm_sk ] ) ? $itsm_sched_help[ $itsm_sk ] : '' ); ?></small></span>
					</label>
					<?php endforeach; ?>
				</div>

				<div class="itsm-sched-detail" data-show-for="daily twice_daily custom" <?php echo in_array( $itsm_sched_val, array( 'daily', 'twice_daily', 'custom' ), true ) ? '' : 'hidden'; ?>>
					<div class="itsm-sched-row" data-show-for="custom" <?php echo 'custom' === $itsm_sched_val ? '' : 'hidden'; ?>>
						<span class="itsm-sched-label"><?php esc_html_e( 'Days to scan', 'itsmalicious' ); ?></span>
						<span class="itsm-chips">
							<?php foreach ( $itsm_days as $itsm_dk => $itsm_dl ) : ?>
							<label class="itsm-chip<?php echo in_array( (string) $itsm_dk, $itsm_days_val, true ) ? ' is-on' : ''; ?>"><input type="checkbox" name="itsm[scan_schedule_days][]" value="<?php echo (int) $itsm_dk; ?>" <?php checked( in_array( (string) $itsm_dk, $itsm_days_val, true ) ); ?> /><?php echo esc_html( $itsm_dl ); ?></label>
							<?php endforeach; ?>
						</span>
					</div>
					<div class="itsm-sched-row">
						<label class="itsm-sched-label" for="itsm_scan_schedule_hour"><?php esc_html_e( 'Hour of day', 'itsmalicious' ); ?></label>
						<span><input type="number" id="itsm_scan_schedule_hour" name="itsm[scan_schedule_hour]" class="small-text" min="0" max="23" value="<?php echo (int) ITSM_Options::get( 'scan_schedule_hour', 2 ); ?>" /> <span class="itsm-unit"><?php esc_html_e( 'site time, 0–23', 'itsmalicious' ); ?></span></span>
					</div>
				</div>

				<p class="itsm-sched-next" id="itsm-sched-next">
					<?php if ( ITSM_Cron::scan_is_scheduled() && $itsm_next ) : ?>
						<span class="itsm-live-dot" aria-hidden="true"></span> <?php echo wp_kses_post( sprintf( /* translators: 1: human time difference, 2: date and time */ __( 'Next automatic scan in <b>%1$s</b> (%2$s).', 'itsmalicious' ), human_time_diff( $itsm_next ), date_i18n( 'D j M, H:i', $itsm_next + (int) ( (float) get_option( 'gmt_offset', 0 ) * HOUR_IN_SECONDS ) ) ) ); ?>
					<?php elseif ( ITSM_Cron::scan_is_scheduled() ) : ?>
						<span class="itsm-live-dot" aria-hidden="true"></span> <?php esc_html_e( 'Automatic scans are on; the first one is scheduled when you save.', 'itsmalicious' ); ?>
					<?php else : ?>
						<?php esc_html_e( 'No automatic scan is planned.', 'itsmalicious' ); ?>
					<?php endif; ?>
				</p>
			</div>
		</details>

		<?php
		/* ---- What to scan ---- */
		$itsm_group_open( 'what', __( 'What to scan', 'itsmalicious' ), __( 'Where the scanner looks.', 'itsmalicious' ), '<path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2z"/>', array( 'scan_core', 'scan_plugins', 'scan_themes', 'scan_wpcontent_unknown', 'scan_database', 'scan_posts', 'scan_comments', 'scan_options' ) );
		$itsm_row( 'scan_core', __( 'Core files', 'itsmalicious' ), __( 'Compare WordPress core files with the official release and flag every change.', 'itsmalicious' ) );
		$itsm_row( 'scan_plugins', __( 'Plugin files', 'itsmalicious' ), __( 'Compare installed plugins with their WordPress.org originals.', 'itsmalicious' ) );
		$itsm_row( 'scan_themes', __( 'Theme files', 'itsmalicious' ), __( 'Check theme files for changes and injected code.', 'itsmalicious' ) );
		$itsm_row( 'scan_wpcontent_unknown', __( 'Uploads and unknown files', 'itsmalicious' ), __( 'Find files in wp-content and plugin folders that do not belong there.', 'itsmalicious' ) );
		$itsm_row( 'scan_database', __( 'Database', 'itsmalicious' ), __( 'Look for injections in options, cron tasks, post meta, terms and hidden admin capabilities. Every fix keeps the previous value in Tools › Undo & restore.', 'itsmalicious' ) );
		$itsm_row( 'scan_posts', __( 'Posts and pages', 'itsmalicious' ), __( 'Check post content for dangerous URLs and injected scripts.', 'itsmalicious' ) );
		$itsm_row( 'scan_comments', __( 'Comments', 'itsmalicious' ), __( 'Check comments for dangerous URLs and spam injections.', 'itsmalicious' ) );
		$itsm_row( 'scan_options', __( 'Options', 'itsmalicious' ), __( 'Check core, theme and plugin options for malicious content.', 'itsmalicious' ) );
		$itsm_group_close();

		/* ---- Threat checks ---- */
		$itsm_group_open( 'threats', __( 'Threat checks', 'itsmalicious' ), __( 'How files and content are judged.', 'itsmalicious' ), '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path d="M12 8v4M12 15v1"/>', array( 'scan_malware_signatures', 'scan_backdoors', 'scan_malicious_urls', 'scan_images_as_code', 'scan_outside_wp', 'scan_high_sensitivity' ) );
		$itsm_row( 'scan_malware_signatures', __( 'Malware signatures', 'itsmalicious' ), 'feed' === ITSM_Signatures::source() ? __( 'Match file contents against the bundled set plus the hourly threat feed.', 'itsmalicious' ) : __( 'Match file contents against the bundled signature set, updated with each release.', 'itsmalicious' ) );
		$itsm_row( 'scan_backdoors', __( 'Backdoors and suspicious code', 'itsmalicious' ), __( 'Detect webshells, eval chains and obfuscated loaders inside files.', 'itsmalicious' ) );
		$itsm_row( 'scan_malicious_urls', __( 'Malicious URLs', 'itsmalicious' ), __( 'Flag links to known malware and spam domains inside files.', 'itsmalicious' ) );
		$itsm_row( 'scan_images_as_code', __( 'Images and binaries as code', 'itsmalicious' ), __( 'Also scan images and other binary files for hidden PHP. Slower.', 'itsmalicious' ) );
		$itsm_row( 'scan_outside_wp', __( 'Files outside WordPress', 'itsmalicious' ), __( 'Scan folders above the WordPress root that the web server can reach.', 'itsmalicious' ) );
		$itsm_row( 'scan_high_sensitivity', __( 'High sensitivity mode', 'itsmalicious' ), __( 'Report weaker signals too. Finds more, but may flag harmless files.', 'itsmalicious' ) );
		$itsm_group_close();

		/* ---- Reputation ---- */
		$itsm_group_open( 'reputation', __( 'Reputation', 'itsmalicious' ), __( 'How the outside world sees this site. Off by default: these checks send DNS queries containing your domain or server IP to public blocklists.', 'itsmalicious' ), '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18"/>', array( 'scan_blocklist', 'scan_spamvertised', 'scan_ip_spam' ), '' );
		$itsm_row( 'scan_blocklist', __( 'Domain blocklists', 'itsmalicious' ), __( 'Check whether this domain is listed on Spamhaus and similar blocklists.', 'itsmalicious' ) );
		$itsm_row( 'scan_spamvertised', __( 'Advertised in spam', 'itsmalicious' ), __( 'Check whether this domain shows up in spam emails ("spamvertised").', 'itsmalicious' ) );
		$itsm_row( 'scan_ip_spam', __( 'Server IP sending spam', 'itsmalicious' ), __( 'Check whether the server IP is listed for sending spam.', 'itsmalicious' ) );
		$itsm_group_close();

		/* ---- Site health ---- */
		$itsm_group_open( 'health', __( 'Site health', 'itsmalicious' ), __( 'Problems that make a hack more likely.', 'itsmalicious' ), '<path d="M3 12h4l3-8 4 16 3-8h4"/>', array( 'scan_outdated', 'scan_abandoned_plugins', 'scan_vulnerabilities', 'scan_admin_users', 'scan_passwords', 'scan_debug_mode', 'scan_public_files', 'scan_disk_space', 'scan_server_errors', 'scan_file_changes' ) );
		$itsm_row( 'scan_outdated', __( 'Out-of-date software', 'itsmalicious' ), __( 'Flag plugins, themes and WordPress versions with updates waiting.', 'itsmalicious' ) );
		$itsm_row( 'scan_abandoned_plugins', __( 'Abandoned plugins', 'itsmalicious' ), __( 'Warn about plugins removed from WordPress.org or not updated for years.', 'itsmalicious' ) );
		$itsm_row( 'scan_vulnerabilities', __( 'Known vulnerabilities', 'itsmalicious' ), __( 'Off by default. Asks the WPVulnerability database (wpvulnerability.net) about each installed plugin and theme: only the slug is sent, versions are compared locally, results are cached for 12 hours.', 'itsmalicious' ) );
		$itsm_row( 'scan_admin_users', __( 'Unexpected administrators', 'itsmalicious' ), __( 'Spot administrator accounts created outside WordPress.', 'itsmalicious' ) );
		$itsm_row( 'scan_passwords', __( 'Password strength', 'itsmalicious' ), __( 'Flag very weak or breached passwords on user accounts.', 'itsmalicious' ) );
		$itsm_row( 'scan_debug_mode', __( 'Debug mode', 'itsmalicious' ), __( 'Warn when WP_DEBUG is left on in production.', 'itsmalicious' ) );
		$itsm_row( 'scan_public_files', __( 'Publicly reachable files', 'itsmalicious' ), __( 'Find backups, logs and config files anyone could download.', 'itsmalicious' ) );
		$itsm_row( 'scan_output', __( 'Page output', 'itsmalicious' ), __( 'Fetch the home page and the newest post the way a visitor does and inspect every script in them, so an injection is found wherever it is hidden (theme, plugin, page builder field or database).', 'itsmalicious' ) );
		$itsm_row( 'scan_disk_space', __( 'Disk space', 'itsmalicious' ), __( 'Warn before the disk fills up and WordPress stops writing.', 'itsmalicious' ) );
		$itsm_row( 'scan_server_errors', __( 'Server errors', 'itsmalicious' ), __( 'Watch error_log and debug.log for new problems.', 'itsmalicious' ) );
		$itsm_row( 'scan_file_changes', __( 'File changes', 'itsmalicious' ), __( 'Remember file fingerprints and report what changed since the last scan.', 'itsmalicious' ) );
		$itsm_group_close();

		/* ---- Performance ---- */
		$itsm_group_open( 'performance', __( 'Performance', 'itsmalicious' ), __( 'Keep scans light on your server.', 'itsmalicious' ), '<path d="M12 3a9 9 0 019 9v1H3v-1a9 9 0 019-9z"/><path d="M12 12l3-5"/><path d="M5 19h14"/>', array(), '', false );
		$itsm_row( 'scan_low_resource', __( 'Low resource mode', 'itsmalicious' ), __( 'Run slower to keep the server responsive on shared hosting.', 'itsmalicious' ) );
		$itsm_row( 'scan_time_limit', __( 'Scan time limit', 'itsmalicious' ), __( 'Stop a scan that runs longer than this.', 'itsmalicious' ), array( 'type' => 'number', 'min' => 1, 'unit' => __( 'hours', 'itsmalicious' ) ) );
		$itsm_row( 'scan_memory_limit', __( 'Memory limit', 'itsmalicious' ), __( 'How much memory the scanner may use.', 'itsmalicious' ), array( 'type' => 'number', 'min' => 64, 'unit' => 'MB' ) );
		$itsm_row( 'scan_max_execution', __( 'Time per step', 'itsmalicious' ), __( 'Maximum seconds for each scan step before it hands over to the next.', 'itsmalicious' ), array( 'type' => 'number', 'min' => 5, 'max' => 120, 'unit' => __( 'seconds', 'itsmalicious' ) ) );
		$itsm_row( 'scan_pacing', __( 'Pause between files', 'itsmalicious' ), __( 'A small pause keeps the server responsive and progress visible. 0 = as fast as possible.', 'itsmalicious' ), array( 'type' => 'number', 'min' => 0, 'max' => 50, 'unit' => __( 'milliseconds', 'itsmalicious' ) ) );
		$itsm_row( 'scan_max_file_size', __( 'Skip files larger than', 'itsmalicious' ), __( 'Very large files are skipped to save time and memory.', 'itsmalicious' ), array( 'type' => 'number', 'min' => 1, 'unit' => 'MB' ) );
		$itsm_row( 'scan_max_issues_email', __( 'Issues per results email', 'itsmalicious' ), __( 'Limit how many issues the scan results email lists.', 'itsmalicious' ), array( 'type' => 'number', 'min' => 1 ) );
		$itsm_row( 'scan_exclude_patterns', __( 'Exclude patterns', 'itsmalicious' ), __( 'One wildcard pattern per line; matching files are skipped.', 'itsmalicious' ), array( 'type' => 'textarea', 'rows' => 3, 'placeholder' => "*.log\nwp-content/cache/*\n*/node_modules/*" ) );
		$itsm_group_close();
		?>

		<div class="itsm-savebar" id="itsm-scan-savebar" role="status">
			<div class="itsm-savebar-state">
				<span class="itsm-savebar-dot" aria-hidden="true"></span>
				<span class="itsm-savebar-text" data-clean="<?php esc_attr_e( 'All changes saved', 'itsmalicious' ); ?>" data-dirty="<?php esc_attr_e( 'Unsaved changes', 'itsmalicious' ); ?>"><?php esc_html_e( 'All changes saved', 'itsmalicious' ); ?></span>
			</div>
			<div class="itsm-savebar-actions">
				<button type="button" class="button itsm-savebar-reset" hidden><?php esc_html_e( 'Discard', 'itsmalicious' ); ?></button>
				<button type="submit" class="button button-primary itsm-save"><?php esc_html_e( 'Save changes', 'itsmalicious' ); ?></button>
			</div>
		</div>
	</form>
	</div>
	<?php
elseif ( 'hardening' === $tab ) :
	?>
	<div class="itsm-card">
	<?php
	$fields = array( 'harden_disable_file_editor', 'harden_block_php_uploads', 'harden_protect_config', 'harden_disable_directory_listing', 'harden_block_php_includes', 'harden_security_headers', 'harden_remove_generator', 'harden_proactive_defense' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Hardening', 'itsmalicious' ), __( 'One-click protections that close the doors hackers use most. Options marked (.htaccess) write rules to your .htaccess file on Apache/LiteSpeed only when you save this page; a backup of the file is kept and the rules are removed automatically if the site stops responding. NGINX users should add equivalent rules to the server config.', 'itsmalicious' ) );
	ITSM_Admin::field( 'harden_disable_file_editor', __( 'Disable the theme & plugin code editor in wp-admin', 'itsmalicious' ), 'toggle' );
	$up_check = ITSM_Options::get( 'uploads_hardening_check' );
	$up_when  = (int) ITSM_Options::get( 'uploads_hardening_checked' );
	$up_texts = array(
		'ok'          => __( 'Verified: images in wp-content/uploads load normally and a request for a .php address there is refused.', 'itsmalicious' ),
		'ineffective' => __( 'Rules written, but a request for a .php address in wp-content/uploads was not refused: this server ignores .htaccess rules there (ask your host for AllowOverride, or add the NGINX equivalent).', 'itsmalicious' ),
		'unverified'  => __( 'Rules written; the loopback check could not reach the site, so they are not verified yet.', 'itsmalicious' ),
		'rolled_back' => __( 'Switched off automatically: on this server the rules stopped files in wp-content/uploads from loading, so they were removed again.', 'itsmalicious' ),
		'unwritable'  => __( 'wp-content/uploads/.htaccess is not writable, so nothing was written.', 'itsmalicious' ),
	);
	$up_desc  = __( 'Writes rules to wp-content/uploads/.htaccess so a PHP file smuggled into uploads (also as shell.php.jpg) is refused. Each time you save, itsMalicious fetches a test image from uploads to make sure your media still loads, and removes the rules again if it does not.', 'itsmalicious' );
	if ( $up_check && isset( $up_texts[ $up_check ] ) ) {
		$up_desc .= ' <strong class="' . ( 'ok' === $up_check ? 'itsm-ok' : 'itsm-warn' ) . '">' . esc_html( $up_texts[ $up_check ] ) . '</strong>' . ( $up_when ? ' <em>(' . esc_html( sprintf( /* translators: %s: human time diff */ __( 'checked %s ago', 'itsmalicious' ), human_time_diff( $up_when ) ) ) . ')</em>' : '' );
	}
	ITSM_Admin::field( 'harden_block_php_uploads', __( 'Disable code execution for the uploads directory (.htaccess)', 'itsmalicious' ), 'toggle', array( 'desc' => $up_desc ) );
	ITSM_Admin::field( 'harden_protect_config', __( 'Protect wp-config.php, .htaccess, logs and backup files from web access (.htaccess)', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'harden_disable_directory_listing', __( 'Disable directory listing (.htaccess)', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Requires AllowOverride Options on your server; rolled back automatically if it causes an error.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'harden_block_php_includes', __( 'Block direct access to PHP files in wp-includes (.htaccess)', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'harden_security_headers', __( 'Send security headers (X-Frame-Options, X-Content-Type-Options, Referrer-Policy)', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Off by default. X-Frame-Options stops other sites from showing your pages in a frame; switch it off again if you embed your own pages elsewhere.', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'harden_remove_generator', __( 'Remove the WordPress version meta generator tag', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'harden_proactive_defense', __( 'Proactive defense: alert on plugin activations, admin creations and critical option changes made outside a legitimate admin session', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::form_close();
	?>
	</div>
	<?php
else :
	?>
	<div class="itsm-card">
	<?php
	$fields = array( 'traffic_enabled', 'traffic_mode', 'traffic_geo', 'traffic_retention_days', 'traffic_max_rows', 'traffic_ignore_roles' );
	ITSM_Admin::form_open( $fields );
	ITSM_Admin::section( __( 'Live Traffic', 'itsmalicious' ), __( 'Every request is logged on the server; a tiny beacon in the page confirms real browsers, so visitors are counted accurately even when a page cache or CDN serves the page.', 'itsmalicious' ) );
	ITSM_Admin::field( 'traffic_enabled', __( 'Enable Live Traffic logging', 'itsmalicious' ), 'toggle' );
	ITSM_Admin::field( 'traffic_mode', __( 'Traffic logging mode', 'itsmalicious' ), 'radio', array( 'options' => array( 'all' => __( 'All traffic — every page view with verified humans, bots and blocked requests (recommended)', 'itsmalicious' ), 'security' => __( 'Security only — log blocked, throttled and locked-out requests (lightweight, no visitor view)', 'itsmalicious' ) ) ) );
	ITSM_Admin::field( 'traffic_geo', __( 'Look up visitor countries', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Resolves the country of each new visitor IP in the background using the geolocation provider configured under Firewall › Country Blocking (results are cached for 30 days).', 'itsmalicious' ) ) );
	$roles = array();
	foreach ( wp_roles()->roles as $k => $r ) {
		$roles[ $k ] = translate_user_role( $r['name'] );
	}
	ITSM_Admin::field( 'traffic_ignore_roles', __( "Don't log signed-in users with these roles", 'itsmalicious' ), 'checkboxes', array( 'options' => $roles ) );
	ITSM_Admin::field( 'traffic_retention_days', __( 'Keep traffic records for', 'itsmalicious' ), 'number', array( 'min' => 1, 'unit' => __( 'days', 'itsmalicious' ) ) );
	ITSM_Admin::field( 'traffic_max_rows', __( 'Maximum number of records to keep', 'itsmalicious' ), 'number', array( 'min' => 100 ) );
	ITSM_Admin::form_close();
	?>
	</div>
	<?php
endif;
