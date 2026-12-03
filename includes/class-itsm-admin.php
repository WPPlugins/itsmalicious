<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Admin menus, settings saving, AJAX endpoints and notices. */
class ITSM_Admin {

	private static $instance = null;
	/**
	 * Capability for every itsMalicious screen and action. It maps to manage_options on a single site and to
	 * manage_network_options on a multisite network, where files, .htaccess and tables are shared by all sites
	 * (see itsm_map_capability() in itsmalicious.php).
	 */
	const CAP = 'itsm_manage';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'assets' ) );
		add_action( 'admin_post_itsm_save_options', array( $this, 'save_options' ) );
		add_action( 'admin_post_itsm_export', array( $this, 'export' ) );
		add_action( 'admin_post_itsm_import', array( $this, 'import' ) );
		add_action( 'admin_post_itsm_reference_upload', array( $this, 'reference_upload' ) );
		add_action( 'admin_post_itsm_quarantine_download', array( $this, 'quarantine_download' ) );
		add_action( 'admin_post_itsm_clean_download', array( $this, 'clean_download' ) );
		add_action( 'admin_post_itsm_dismiss', array( $this, 'dismiss_notice' ) );
		add_action( 'admin_post_itsm_finish_upgrade', array( $this, 'finish_upgrade' ) );
		add_action( 'admin_post_itsm_waf_suggestion', array( $this, 'waf_suggestion' ) );
		add_action( 'admin_notices', array( $this, 'notices' ) );
		add_action( 'admin_bar_menu', array( $this, 'admin_bar' ), 100 );
		add_action( 'wp_dashboard_setup', array( $this, 'dashboard_widget' ) );
		add_filter( 'plugin_action_links_' . ITSM_BASENAME, array( $this, 'action_links' ) );

		$ajax = array( 'undo', 'tables_drop', 'tables_restore', 'tables_delete_backup', 'reference_delete', 'scan_start', 'scan_step', 'scan_status', 'scan_stop', 'issue_action', 'bulk_action', 'block_add', 'block_remove', 'unlock', 'traffic_poll', 'whois', 'cg_sweep', 'cg_scan', 'cg_action', 'quarantine_action', 'test_email', 'dismiss', 'waf_learning', 'reset_ignored', 'clear_log', 'update_item', 'services_register', 'services_unregister', 'services_dismiss', 'enable_checks', 'feeds_refresh', 'central_connect', 'central_disconnect', 'central_report', 'central_status' );
		foreach ( $ajax as $a ) {
			add_action( 'wp_ajax_itsm_' . $a, array( $this, 'ajax_' . $a ) );
		}
		add_action( 'wp_ajax_itsm_2fa_manage', array( 'ITSM_TwoFactor', 'ajax_manage' ) );
	}

	public function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=itsmalicious' ) ) . '">' . esc_html__( 'Dashboard', 'itsmalicious' ) . '</a>', '<a href="' . esc_url( admin_url( 'admin.php?page=itsmalicious-scan' ) ) . '">' . esc_html__( 'Scan', 'itsmalicious' ) . '</a>' );
		return $links;
	}

	/* ------------------------------- Menu ------------------------------- */

	public static function pages() {
		return array(
			'itsmalicious'               => array( __( 'Dashboard', 'itsmalicious' ), 'dashboard' ),
			'itsmalicious-scan'          => array( __( 'Scan', 'itsmalicious' ), 'scan' ),
			'itsmalicious-firewall'      => array( __( 'Firewall', 'itsmalicious' ), 'firewall' ),
			'itsmalicious-blocking'      => array( __( 'Blocking', 'itsmalicious' ), 'blocking' ),
			'itsmalicious-login'         => array( __( 'Login Security', 'itsmalicious' ), 'login' ),
			'itsmalicious-content-guard' => array( __( 'Content Guard', 'itsmalicious' ), 'content-guard' ),
			'itsmalicious-traffic'       => array( __( 'Live Traffic', 'itsmalicious' ), 'traffic' ),
			'itsmalicious-central'       => array( __( 'Services', 'itsmalicious' ), 'central' ),
			'itsmalicious-tools'         => array( __( 'Tools', 'itsmalicious' ), 'tools' ),
			'itsmalicious-options'       => array( __( 'All Options', 'itsmalicious' ), 'options' ),
		);
	}

	public function menu() {
		$counts = ITSM_Issues::counts();
		$badge  = $counts['new'] > 0 ? ' <span class="awaiting-mod itsm-badge">' . (int) $counts['new'] . '</span>' : '';
		add_menu_page( 'itsMalicious', 'itsMalicious' . $badge, self::CAP, 'itsmalicious', array( $this, 'render' ), 'dashicons-shield-alt', 58 );
		foreach ( self::pages() as $slug => $p ) {
			add_submenu_page( 'itsmalicious', $p[0] . ' — itsMalicious', $p[0] . ( 'itsmalicious-scan' === $slug ? $badge : '' ), self::CAP, $slug, array( $this, 'render' ) );
		}
	}

	public function render() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'itsmalicious' ) );
		}
		global $plugin_page;
		$page = sanitize_key( (string) $plugin_page );
		$pages = self::pages();
		$view  = isset( $pages[ $page ] ) ? $pages[ $page ][1] : 'dashboard';
		echo '<div class="wrap itsm-wrap">';
		// A real heading first so WordPress core inserts admin notices here, not inside our panels.
		echo '<h1 class="screen-reader-text">' . esc_html( 'itsMalicious — ' . ( isset( $pages[ $page ] ) ? $pages[ $page ][0] : __( 'Dashboard', 'itsmalicious' ) ) ) . '</h1>';
		echo '<div class="itsm-notices-slot"></div>';
		echo '<div class="itsm-shell">';
		include ITSM_DIR . 'admin/views/header.php';
		echo '<main class="itsm-main">';
		$eyebrows = array(
			'dashboard'     => __( 'Security overview', 'itsmalicious' ),
			'scan'          => __( 'Malware & integrity', 'itsmalicious' ),
			'firewall'      => __( 'Protection', 'itsmalicious' ),
			'blocking'      => __( 'Access control', 'itsmalicious' ),
			'login'         => __( 'Authentication', 'itsmalicious' ),
			'content-guard' => __( 'Spam defense', 'itsmalicious' ),
			'traffic'       => __( 'Monitoring', 'itsmalicious' ),
			'central'       => __( 'itsmalicious.com & privacy', 'itsmalicious' ),
			'tools'         => __( 'Maintenance', 'itsmalicious' ),
			'options'       => __( 'Configuration', 'itsmalicious' ),
		);
		ITSM_Utils::log( 'admin_page_view', $page ); // detail-level event (see ITSM_Utils::detail_events())
		echo '<div class="itsm-pagehead"><div><div class="itsm-eyebrow">' . esc_html( isset( $eyebrows[ $view ] ) ? $eyebrows[ $view ] : 'itsMalicious' ) . '</div><h2>' . esc_html( isset( $pages[ $page ] ) ? $pages[ $page ][0] : __( 'Dashboard', 'itsmalicious' ) ) . '</h2></div>';
		if ( 'scan' !== $view ) {
			echo '<div class="itsm-pagehead-actions"><a class="button" href="' . esc_url( admin_url( 'admin.php?page=itsmalicious-traffic' ) ) . '">' . esc_html__( 'Live Traffic', 'itsmalicious' ) . '</a><a class="button button-primary" href="' . esc_url( wp_nonce_url( admin_url( 'admin.php?page=itsmalicious-scan&autostart=1' ), 'itsm_autostart' ) ) . '">' . esc_html__( 'Start new scan', 'itsmalicious' ) . '</a></div>';
		}
		echo '</div>';
		include ITSM_DIR . 'admin/views/' . $view . '.php';
		echo '</main></div></div>';
	}

	public function assets( $hook ) {
		$is_ours = false !== strpos( $hook, 'itsmalicious' );
		if ( ( 'profile.php' === $hook || 'user-edit.php' === $hook ) && ITSM_Options::get( 'tfa_enabled' ) ) {
			// The profile screens get only the few lines the two-factor section needs, not the plugin's admin bundle.
			wp_enqueue_style( 'itsm-profile-2fa', ITSM_URL . 'admin/assets/profile-2fa.css', array(), ITSM_Utils::asset_ver( 'admin/assets/profile-2fa.css' ) );
			wp_enqueue_script( 'itsm-profile-2fa', ITSM_URL . 'admin/assets/profile-2fa.js', array( 'jquery' ), ITSM_Utils::asset_ver( 'admin/assets/profile-2fa.js' ), true );
			wp_localize_script(
				'itsm-profile-2fa',
				'itsm2fa',
				array(
					'ajax'    => admin_url( 'admin-ajax.php' ),
					'confirm' => __( 'Deactivate two-factor authentication?', 'itsmalicious' ),
					'open'    => __( 'Open in authenticator app', 'itsmalicious' ),
				)
			);
		}
		if ( $is_ours ) {
			wp_enqueue_style( 'itsm-admin', ITSM_URL . 'admin/assets/admin.css', array(), ITSM_Utils::asset_ver( 'admin/assets/admin.css' ) );
			wp_enqueue_script( 'itsm-admin', ITSM_URL . 'admin/assets/admin.js', array( 'jquery' ), ITSM_Utils::asset_ver( 'admin/assets/admin.js' ), true );
			wp_localize_script( 'itsm-admin', 'ITSM', array(
				'ajax'  => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'itsm_ajax' ),
				'nav'   => wp_create_nonce( 'itsm_nav' ),
				'i18n'  => array(
					'confirm_delete'  => __( 'Delete this file? It is first checked that the site does not load it, and a copy is kept under Tools › Quarantine, where you can download it.', 'itsmalicious' ),
					'confirm_plugin_file' => __( 'This file sits inside an installed plugin or theme. Prefer "Reinstall" (WordPress replaces the package with the official copy) or "Ignore" if you trust it. Delete anyway?', 'itsmalicious' ),
					'confirm_reinstall' => __( 'Let WordPress download the official copy of this plugin from WordPress.org and replace all its files? Your settings are kept.', 'itsmalicious' ),
					'confirm_fix'     => __( 'Let WordPress reinstall this plugin or theme at its installed version from WordPress.org? Every file is replaced by the official one and files that do not belong to it are dropped. Settings and data are untouched; copies of the changed files are kept in Quarantine.', 'itsmalicious' ),
					'confirm_db'      => __( 'Apply this database fix? The previous value is saved under Tools › Undo & restore and the change is reverted automatically if the site stops responding.', 'itsmalicious' ),
					'confirm_clean'   => __( 'Download a copy of this file with the injected code removed?', 'itsmalicious' ),
					'confirm_repair'  => __( 'Let WordPress reinstall the official package this file belongs to (WordPress itself, or the plugin or theme at its installed version)? Settings and content are kept.', 'itsmalicious' ),
					'confirm_bulk'    => __( 'Apply this action to all matching issues?', 'itsmalicious' ),
					'confirm_post'    => __( 'Are you sure? Trashed posts can be restored from the Trash; permanent deletion keeps a backup of the post and its fields in the database.', 'itsmalicious' ),
					'confirm_user'    => __( 'Delete this user account? This cannot be undone.', 'itsmalicious' ),
					'working'         => __( 'Working…', 'itsmalicious' ),
					'error'           => __( 'Something went wrong.', 'itsmalicious' ),
					'scan_running'    => __( 'Scan running…', 'itsmalicious' ),
					'scan_done'       => __( 'Scan complete', 'itsmalicious' ),
					'saved'           => __( 'Settings saved.', 'itsmalicious' ),
					'upd_queued'      => __( 'Waiting…', 'itsmalicious' ),
					'upd_running'     => __( 'Updating…', 'itsmalicious' ),
					'upd_retry'       => __( 'Try again', 'itsmalicious' ),
					'upd_lost'        => __( 'The connection dropped before WordPress answered. Checking whether the update finished…', 'itsmalicious' ),
					/* translators: %d: number of plugins and themes */
					'confirm_upd_all' => __( 'Update %d plugins and themes now, one after another? Having a recent backup is a good idea in case an update does not suit your site.', 'itsmalicious' ),
					'confirm_unregister' => __( 'Unregister this site from itsmalicious.com? The threat feeds stop and the registration is removed there.', 'itsmalicious' ),
					'confirm_disconnect' => __( 'Disconnect this site from itsMalicious Central? The dashboard on itsmalicious.com stops receiving reports until you connect again.', 'itsmalicious' ),
					'unsaved_leave'   => __( 'You have unsaved changes. Leave this page without saving them?', 'itsmalicious' ),
					'discarded'       => __( 'Changes discarded.', 'itsmalicious' ),
				),
			) );
		}
		if ( $is_ours && ITSM_Options::get( 'admin_bar_badge' ) ) {
			wp_enqueue_style( 'dashicons' );
		}
	}

	public function admin_bar( $bar ) {
		if ( ! current_user_can( self::CAP ) || ! ITSM_Options::get( 'admin_bar_badge' ) ) {
			return;
		}
		$c = ITSM_Issues::counts();
		$bar->add_node( array( 'id' => 'itsm', 'title' => '<span class="ab-icon dashicons dashicons-shield-alt"></span><span class="ab-label">' . ( $c['new'] ? (int) $c['new'] : '' ) . '</span>', 'href' => admin_url( 'admin.php?page=itsmalicious' ), 'meta' => array( 'title' => sprintf( /* translators: %1$d: itsMalicious number */ __( 'itsMalicious: %d open issue(s)', 'itsmalicious' ), $c['new'] ) ) ) );
		$bar->add_node( array( 'parent' => 'itsm', 'id' => 'itsm-scan', 'title' => __( 'Run a scan', 'itsmalicious' ), 'href' => wp_nonce_url( admin_url( 'admin.php?page=itsmalicious-scan&autostart=1' ), 'itsm_autostart' ) ) );
		$bar->add_node( array( 'parent' => 'itsm', 'id' => 'itsm-traffic', 'title' => __( 'Live Traffic', 'itsmalicious' ), 'href' => admin_url( 'admin.php?page=itsmalicious-traffic' ) ) );
	}

	public function dashboard_widget() {
		if ( current_user_can( self::CAP ) && ITSM_Options::get( 'dashboard_notifications' ) ) {
			wp_add_dashboard_widget( 'itsm_widget', 'itsMalicious Security', function () {
				include ITSM_DIR . 'admin/views/widget.php';
			} );
		}
	}

	public function notices() {
		if ( ! current_user_can( self::CAP ) || ! ITSM_Options::get( 'dashboard_notifications' ) ) {
			return;
		}
		$screen    = get_current_screen();
		$screen_id = $screen ? (string) $screen->id : '';
		$ours      = '' !== $screen_id && false !== strpos( $screen_id, 'itsmalicious' );
		$dismiss   = function ( $key ) {
			return wp_nonce_url( admin_url( 'admin-post.php?action=itsm_dismiss&key=' . rawurlencode( $key ) ), 'itsm_dismiss' );
		};
		$result = $ours ? get_transient( 'itsm_result_' . get_current_user_id() ) : false;
		if ( is_array( $result ) ) {
			delete_transient( 'itsm_result_' . get_current_user_id() );
			if ( ! empty( $result['ok'] ) ) {
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Settings saved.', 'itsmalicious' ) . '</p></div>';
			} else {
				echo '<div class="notice notice-error"><p>' . esc_html( (string) $result['message'] ) . '</p></div>';
			}
		}
		$work = ITSM_Installer::legacy_work();
		if ( $work && ( $ours || 'plugins' === $screen_id || 'dashboard' === $screen_id ) ) {
			$what = array();
			if ( isset( $work['prepend'] ) ) {
				$what[] = __( 'remove the old firewall directive from .htaccess / .user.ini in the site root', 'itsmalicious' );
			}
			if ( isset( $work['hardening'] ) ) {
				$what[] = __( 'rewrite the hardening rules in .htaccess in the newer format', 'itsmalicious' );
			}
			if ( isset( $work['dir'] ) ) {
				$what[] = __( 'move the plugin data from wp-content/itsmalicious into the uploads folder and remove the old folder', 'itsmalicious' );
			}
			printf(
				'<div class="notice notice-warning"><p><strong>itsMalicious:</strong> %1$s %2$s</p><p><a class="button button-primary" href="%3$s">%4$s</a></p></div>',
				esc_html__( 'An earlier version left files outside the plugin folder that need one more step. With your permission the plugin will:', 'itsmalicious' ),
				esc_html( implode( '; ', $what ) . '.' ),
				esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=itsm_finish_upgrade' ), 'itsm_finish_upgrade' ) ),
				esc_html__( 'Finish the upgrade', 'itsmalicious' )
			);
		}
		$c = ITSM_Issues::counts();
		if ( $c['critical'] > 0 && in_array( $screen_id, array( 'dashboard', 'plugins' ), true ) && ! get_user_meta( get_current_user_id(), 'itsm_dismiss_critical_' . gmdate( 'Ymd' ), true ) ) {
			printf( '<div class="notice notice-error"><p><strong>itsMalicious:</strong> %s <a href="%s" class="button button-small">%s</a> <a href="%s">%s</a></p></div>', esc_html( sprintf( /* translators: %1$d: number */ _n( '%d critical security issue needs your attention.', '%d critical security issues need your attention.', $c['critical'], 'itsmalicious' ), $c['critical'] ) ), esc_url( admin_url( 'admin.php?page=itsmalicious-scan' ) ), esc_html__( 'View issues', 'itsmalicious' ), esc_url( $dismiss( 'critical_' . gmdate( 'Ymd' ) ) ), esc_html__( 'Dismiss for today', 'itsmalicious' ) );
		}
		// One-time offer to register with itsmalicious.com: shown on our own screens (the Dashboard card explains it)
		// and once, dismissibly, on the Plugins screen right after activation. Never anywhere else.
		if ( in_array( $screen_id, array( 'plugins', 'plugins-network' ), true ) && ITSM_Services::prompt_visible() && get_transient( 'itsm_welcome_notice' ) && ! get_user_meta( get_current_user_id(), 'itsm_dismiss_services_prompt', true ) ) {
			printf( '<div class="notice notice-info"><p><strong>itsMalicious</strong> %s <a href="%s" class="button button-small">%s</a> <a href="%s">%s</a></p></div>', esc_html__( 'is active. Nothing on the site was changed and nothing is sent anywhere unless you choose to: its Dashboard shows what is on and explains the optional registration with itsmalicious.com.', 'itsmalicious' ), esc_url( admin_url( 'admin.php?page=itsmalicious' ) ), esc_html__( 'Open itsMalicious', 'itsmalicious' ), esc_url( $dismiss( 'services_prompt' ) ), esc_html__( 'Dismiss', 'itsmalicious' ) );
		}
		$near = $ours || in_array( $screen_id, array( 'dashboard', 'plugins' ), true ); // notices never follow the administrator onto other screens
		if ( ! $near ) {
			return;
		}
		if ( ITSM_Compat::safe_mode() ) {
			echo '<div class="notice notice-error"><p><strong>itsMalicious ' . esc_html__( 'is in SAFE MODE:', 'itsmalicious' ) . '</strong> ' . esc_html__( 'firewall, login protection, Content Guard and hardening are switched off. Remove the SAFE_MODE file from the plugin data directory (or the ITSM_SAFE_MODE constant) to turn them back on. If you did not create this file, your site may be compromised: run a scan.', 'itsmalicious' ) . ' <a href="' . esc_url( ITSM_Admin::nav_url( 'itsmalicious-tools', array( 'tab' => 'undo' ) ) ) . '">' . esc_html__( 'Undo & restore', 'itsmalicious' ) . '</a></p></div>';
		} elseif ( ITSM_Compat::safe_mode_expired() ) {
			wp_delete_file( ITSM_DATA_DIR . '/SAFE_MODE' ); // the plugin's own expired switch file: removed instead of asking the administrator to do it
			echo '<div class="notice notice-info is-dismissible"><p><strong>itsMalicious:</strong> ' . esc_html__( 'A SAFE_MODE file older than 72 hours was removed from the plugin data directory; protection is on.', 'itsmalicious' ) . '</p></div>';
		}
		if ( get_transient( 'itsm_compat_notice' ) ) {
			delete_transient( 'itsm_compat_notice' );
			$sum = ITSM_Compat::summary();
			if ( $sum['warn'] || $sum['fail'] ) {
				/* translators: 1: number of warnings, 2: number of blockers. */
				echo '<div class="notice notice-info is-dismissible"><p><strong>itsMalicious:</strong> ' . esc_html( sprintf( __( 'Compatibility check: %1$d warning(s), %2$d blocker(s).', 'itsmalicious' ), $sum['warn'], $sum['fail'] ) ) . ' <a href="' . esc_url( ITSM_Admin::nav_url( 'itsmalicious-tools', array( 'tab' => 'compat' ) ) ) . '">' . esc_html__( 'See what to adjust before enabling optional features', 'itsmalicious' ) . '</a></p></div>';
			}
		}
		if ( ITSM_Options::get( 'htaccess_rollback' ) ) {
			echo '<div class="notice notice-warning is-dismissible itsm-notice" data-key="rollback"><p><strong>itsMalicious:</strong> ' . esc_html__( 'Some .htaccess hardening rules broke this server (an error page, or files under wp-content/uploads no longer loading) and were removed automatically. Your site is fine; the related options were switched off. You can try them again one at a time under All Options › Hardening.', 'itsmalicious' ) . '</p></div>';
			ITSM_Options::set( 'htaccess_rollback', 0 );
		}
		if ( $ours && 'learning' === ITSM_Options::get( 'waf_status' ) ) {
			echo '<div class="notice notice-info"><p>' . esc_html__( 'The firewall is in Learning Mode: it blocks nothing and lists what it would have blocked on the Firewall screen for you to review. Switch it to Enabled and Protecting when you are ready.', 'itsmalicious' ) . '</p></div>';
		}
	}

	/* ------------------------------ Settings ------------------------------ */

	/** Sanitize an options array based on the defaults' types. */
	public static function sanitize_options( array $in, ?array $only_keys = null ) {
		$defaults = ITSM_Options::defaults();
		$out      = array();
		$keys     = null === $only_keys ? array_keys( $in ) : $only_keys;
		foreach ( $keys as $key ) {
			if ( ! array_key_exists( $key, $defaults ) ) {
				continue;
			}
			$def = $defaults[ $key ];
			$val = array_key_exists( $key, $in ) ? $in[ $key ] : ( is_array( $def ) ? array() : ( is_int( $def ) ? 0 : '' ) );
			if ( ! is_array( $def ) && ! is_scalar( $val ) ) {
				continue; // a single-value setting never accepts a list: the saved value stays
			}
			if ( is_array( $def ) ) {
				$val = array_values( array_map( 'sanitize_text_field', (array) $val ) );
				if ( in_array( $key, array( 'scan_schedule_days' ), true ) ) {
					$val = array_map( 'intval', $val );
				}
			} elseif ( is_int( $def ) && ! in_array( $key, array( 'recaptcha_threshold' ), true ) ) {
				$val = absint( $val );
			} elseif ( is_float( $def ) || 'recaptcha_threshold' === $key ) {
				$val = min( 1.0, max( 0.0, (float) $val ) );
			} elseif ( 'alert_email' === $key ) {
				$val = implode( ', ', array_filter( array_map( 'sanitize_email', preg_split( '/[\s,;]+/', (string) $val ) ), 'is_email' ) );
				if ( '' === $val ) {
					$val = sanitize_email( get_option( 'admin_email' ) );
				}
			} elseif ( in_array( $key, array( 'cb_redirect_url', 'cb_bypass_redirect' ), true ) ) {
				$val = esc_url_raw( $val, array( 'http', 'https' ) );
				$val = $val && wp_http_validate_url( $val ) ? $val : ''; // absolute http(s) addresses only
			} elseif ( in_array( $key, array( 'bf_custom_block_text' ), true ) ) {
				$val = wp_kses_post( $val );
			} elseif ( in_array( $key, array( 'cb_bypass_url', 'cb_bypass_cookie_url', 'login_custom_url' ), true ) ) {
				$val = sanitize_text_field( $val ); // a path on this site
				$val = ( '' !== $val && preg_match( '#^/?[A-Za-z0-9_\-./*]{1,200}$#', $val ) ) ? '/' . ltrim( $val, '/' ) : '';
			} elseif ( in_array( $key, array( 'allowlisted_ips', 'trusted_proxies', 'tfa_allowlisted_ips', 'ignored_traffic_ips' ), true ) ) {
				// One IP address, CIDR range, "from - to" range or wildcard per line; any other line is dropped.
				$val = implode( "\n", preg_grep( '/^[0-9A-Fa-f:.*]+(?:\/\d{1,3}|\s*-\s*[0-9A-Fa-f:.]+)?$/', array_map( 'trim', explode( "\n", sanitize_textarea_field( $val ) ) ) ) );
			} elseif ( in_array( $key, array( 'waf_allowlisted_urls', 'waf_custom_rules', 'waf_block_urls', 'allowlisted_ips', 'ignored_traffic_ips', 'bf_block_usernames', 'tfa_allowlisted_ips', 'scan_exclude_patterns', 'trusted_proxies', 'cg_keywords', 'cg_allowlist', 'cb_exceptions' ), true ) ) {
				$val = sanitize_textarea_field( $val );
			} else {
				$val = sanitize_text_field( $val );
			}
			$out[ $key ] = $val;
		}
		return self::enforce_limits( $out );
	}

	/** Keeps stored values consistent (unknown schedule modes fall back to automatic). */
	public static function enforce_limits( array $clean ) {
		$limit = (int) apply_filters( 'itsm_limit_countries', 0 );
		if ( $limit > 0 && isset( $clean['cb_countries'] ) && is_array( $clean['cb_countries'] ) && count( $clean['cb_countries'] ) > $limit ) {
			$clean['cb_countries'] = array_slice( array_values( $clean['cb_countries'] ), 0, $limit );
		}
		if ( isset( $clean['how_get_ips'] ) && ! in_array( $clean['how_get_ips'], array( 'auto', 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP' ), true ) ) {
			$clean['how_get_ips'] = 'auto';
		}
		// Settings with a fixed list of values: anything else falls back to the default.
		$enums    = array(
			'waf_status'               => array( 'enabled', 'learning', 'disabled' ),
			'activity_report_interval' => array( 'daily', 'weekly' ),
			'bf_breached_passwords'    => array( 'off', 'admins', 'all' ),
			'bf_strong_passwords'      => array( 'off', 'admins', 'all' ),
			'rl_google_treatment'      => array( 'verified', 'always', 'never' ),
			'rl_action'                => array( 'throttle', 'block' ),
			'cb_mode'                  => array( 'block', 'allow' ),
			'cb_geo_provider'          => array( 'ipapi.co', 'ipinfo', 'cloudflare' ),
			'scan_type'                => array( 'quick', 'limited', 'standard', 'high', 'custom' ),
			'traffic_mode'             => array( 'all', 'security' ),
			'cg_existing_action'       => array( 'trash', 'delete', 'clean' ),
		);
		$defaults = ITSM_Options::defaults();
		foreach ( $enums as $key => $allowed ) {
			if ( isset( $clean[ $key ] ) && ! in_array( $clean[ $key ], $allowed, true ) ) {
				$clean[ $key ] = $defaults[ $key ];
			}
		}
		// Numbers with a sensible range: a value outside it is moved to the nearest end (0 is never "forever").
		$ranges = array(
			'waf_block_duration'     => array( 1, 525600 ),
			'rl_block_duration'      => array( 1, 1440 ),
			'bf_max_login_failures'  => array( 1, 1000 ),
			'bf_max_forgot_password' => array( 1, 1000 ),
			'bf_count_period'        => array( 1, 43200 ),
			'bf_lockout_duration'    => array( 1, 525600 ),
			'rl_any_requests'        => array( 0, 100000 ),
			'rl_crawler_views'       => array( 0, 100000 ),
			'rl_crawler_404'         => array( 0, 100000 ),
			'rl_human_views'         => array( 0, 100000 ),
			'rl_human_404'           => array( 0, 100000 ),
			'alert_max_per_hour'     => array( 1, 1000 ),
			'scan_schedule_hour'     => array( 0, 23 ),
			'scan_max_issues_email'  => array( 1, 5000 ),
			'scan_time_limit'        => array( 1, 24 ),
			'scan_memory_limit'      => array( 64, 4096 ),
			'scan_max_execution'     => array( 5, 120 ),
			'scan_max_file_size'     => array( 1, 1024 ),
			'scan_pacing'            => array( 0, 50 ),
			'tfa_grace_period'       => array( 0, 365 ),
			'tfa_remember_days'      => array( 1, 365 ),
			'traffic_retention_days' => array( 1, 365 ),
			'traffic_max_rows'       => array( 100, 1000000 ),
			'cg_min_hits'            => array( 1, 1000 ),
		);
		foreach ( $ranges as $key => $range ) {
			if ( isset( $clean[ $key ] ) ) {
				$clean[ $key ] = min( $range[1], max( $range[0], (int) $clean[ $key ] ) );
			}
		}
		// Yes/no settings are 0 or 1.
		foreach ( $clean as $key => $value ) {
			if ( isset( $defaults[ $key ] ) && is_int( $defaults[ $key ] ) && in_array( $defaults[ $key ], array( 0, 1 ), true ) && ! isset( $ranges[ $key ] ) && preg_match( '/^(alert_on_|waf_rules_|waf_block_(fake|blank)|scan_(?!schedule|max|time|memory|pacing)|harden_|cg_(enabled|block|scan|context|auto|homepage|notify)|bf_(enabled|hide|prevent|check|lock)|tfa_(enabled|remember_device|disable)|cb_block_|traffic_(enabled|geo)|recaptcha_(enabled|test)|rl_enabled|svc_|hide_version|admin_bar_badge|dashboard_notifications|delete_tables|disable_code|show_signature|xmlrpc_disabled|disable_app_passwords|activity_report_enabled|fw_trust)/', $key ) ) {
				$clean[ $key ] = $value ? 1 : 0;
			}
		}
		$choices = ITSM_Cron::schedule_choices();
		if ( isset( $clean['scan_schedule'] ) && ! isset( $choices[ $clean['scan_schedule'] ] ) ) {
			$clean['scan_schedule'] = 'auto';
		}
		return $clean;
	}

	/**
	 * Changes the firewall status the same way the Firewall page does (used by the REST route of Central).
	 *
	 * @return true|WP_Error
	 */
	public static function set_firewall_status( $status ) {
		if ( ! in_array( $status, array( 'disabled', 'learning', 'enabled' ), true ) ) {
			return new WP_Error( 'invalid_status', __( 'Firewall status must be disabled, learning or enabled.', 'itsmalicious' ) );
		}
		$old = ITSM_Options::get( 'waf_status' );
		$set = array( 'waf_status' => $status );
		if ( 'learning' === $status && 'learning' !== $old ) {
			$set['waf_learning_until'] = time() + WEEK_IN_SECONDS;
		}
		ITSM_Options::set_many( $set );
		ITSM_Utils::log( 'options_saved', 'waf_status=' . $status );
		return true;
	}

	public function save_options() {
		check_admin_referer( 'itsm_save_options' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'Not allowed', 'itsmalicious' ) );
		}
		$fields = isset( $_POST['itsm_fields'] ) ? array_map( 'sanitize_key', explode( ',', sanitize_text_field( wp_unslash( $_POST['itsm_fields'] ) ) ) ) : array();
		$in     = isset( $_POST['itsm'] ) && is_array( $_POST['itsm'] ) ? map_deep( wp_unslash( $_POST['itsm'] ), 'sanitize_textarea_field' ) : array();
		if ( isset( $_POST['itsm']['bf_custom_block_text'] ) && is_string( $_POST['itsm']['bf_custom_block_text'] ) ) {
			$in['bf_custom_block_text'] = wp_kses_post( wp_unslash( $_POST['itsm']['bf_custom_block_text'] ) ); // the one field that may hold simple HTML
		}
		$clean  = self::sanitize_options( $in, $fields );
		$wipe   = isset( $_POST['itsm_clear'] ) && is_array( $_POST['itsm_clear'] ) ? array_map( 'sanitize_key', wp_unslash( $_POST['itsm_clear'] ) ) : array();
		foreach ( ITSM_Options::secret_keys() as $secret ) {
			if ( isset( $clean[ $secret ] ) && '' === $clean[ $secret ] && ! in_array( $secret, $wipe, true ) ) {
				unset( $clean[ $secret ] ); // the field is shown empty: an empty submit keeps the saved key
			}
		}
		$old    = ITSM_Options::all();
		ITSM_Options::set_many( $clean );
		if ( isset( $clean['waf_status'] ) && 'learning' === $clean['waf_status'] && 'learning' !== $old['waf_status'] ) {
			ITSM_Options::set( 'waf_learning_until', time() + WEEK_IN_SECONDS );
		}
		if ( array_intersect( array_keys( $clean ), array( 'scan_schedule', 'scan_schedule_hour', 'scan_schedule_days', 'activity_report_enabled', 'activity_report_interval' ) ) ) {
			ITSM_Cron::instance()->reschedule_scan();
			ITSM_Cron::instance()->reschedule_report();
		}
		if ( array_intersect( array_keys( $clean ), array( 'harden_block_php_uploads', 'disable_code_execution_uploads', 'harden_protect_config', 'harden_disable_directory_listing', 'harden_block_php_includes' ) ) ) {
			ITSM_Firewall_Installer::apply_htaccess_hardening();
		}
		if ( isset( $clean['cg_enabled'] ) || isset( $clean['cg_auto_sweep'] ) ) {
			ITSM_Cron::instance()->reschedule_sweep();
		}
		if ( isset( $clean['cg_keywords'] ) || isset( $clean['cg_allowlist'] ) ) {
			ITSM_Content_Guard::instance()->reset_cache();
		}
		ITSM_Utils::log( 'options_saved', implode( ',', array_keys( $clean ) ) );
		$back = wp_get_referer() ? wp_get_referer() : admin_url( 'admin.php?page=itsmalicious' );
		self::finish_form( remove_query_arg( array( 'itsm_result' ), $back ), true );
		exit;
	}

	public function export() {
		check_admin_referer( 'itsm_export' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Not allowed' );
		}
		header( 'Content-Type: application/json' );
		header( 'Content-Disposition: attachment; filename=itsmalicious-options-' . gmdate( 'Ymd' ) . '.json' );
		echo wp_json_encode( ITSM_Tools::export_data(), JSON_PRETTY_PRINT ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON file sent as an attachment (Content-Disposition), never rendered as HTML
		exit;
	}

	/**
	 * Redirect back after a form of this plugin. The outcome travels in a short-lived per-user transient, not
	 * in the URL; the URL only carries "itsm_result=ok|error" so the page script knows which toast to show.
	 */
	private static function finish_form( $back, $ok, $message = '' ) {
		set_transient( 'itsm_result_' . get_current_user_id(), array( 'ok' => (bool) $ok, 'message' => (string) $message ), 5 * MINUTE_IN_SECONDS );
		wp_safe_redirect( add_query_arg( 'itsm_result', $ok ? 'ok' : 'error', $back ) );
		exit;
	}

	public function import() {
		check_admin_referer( 'itsm_import' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Not allowed' );
		}
		$back = ITSM_Admin::nav_url( 'itsmalicious-tools', array( 'tab' => 'importexport' ) );
		$tmp  = isset( $_FILES['itsm_import_file']['tmp_name'] ) && is_string( $_FILES['itsm_import_file']['tmp_name'] ) ? sanitize_text_field( $_FILES['itsm_import_file']['tmp_name'] ) : '';
		$name = isset( $_FILES['itsm_import_file']['name'] ) && is_string( $_FILES['itsm_import_file']['name'] ) ? sanitize_file_name( wp_unslash( $_FILES['itsm_import_file']['name'] ) ) : '';
		$err  = isset( $_FILES['itsm_import_file']['error'] ) ? absint( $_FILES['itsm_import_file']['error'] ) : UPLOAD_ERR_NO_FILE;
		$size = isset( $_FILES['itsm_import_file']['size'] ) ? absint( $_FILES['itsm_import_file']['size'] ) : 0;
		$type = wp_check_filetype( $name, array( 'json' => 'application/json' ) );
		if ( UPLOAD_ERR_OK !== $err || '' === $tmp || ! is_uploaded_file( $tmp ) || $size > MB_IN_BYTES || 'json' !== $type['ext'] ) {
			self::finish_form( $back, false, __( 'Please choose an itsMalicious settings file (.json, at most 1 MB).', 'itsmalicious' ) );
		}
		$r = ITSM_Tools::import_options( (string) file_get_contents( $tmp ) );
		self::finish_form( $back, ! is_wp_error( $r ), is_wp_error( $r ) ? $r->get_error_message() : '' );
	}

	public function reference_upload() {
		check_admin_referer( 'itsm_reference_upload' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Not allowed' );
		}
		$back = ITSM_Admin::nav_url( 'itsmalicious-tools', array( 'tab' => 'reference' ) );
		$kind = isset( $_POST['itsm_ref_kind'] ) && 'theme' === sanitize_key( wp_unslash( $_POST['itsm_ref_kind'] ) ) ? 'theme' : 'plugin';
		$tmp  = isset( $_FILES['itsm_ref_zip']['tmp_name'] ) && is_string( $_FILES['itsm_ref_zip']['tmp_name'] ) ? sanitize_text_field( $_FILES['itsm_ref_zip']['tmp_name'] ) : '';
		$name = isset( $_FILES['itsm_ref_zip']['name'] ) && is_string( $_FILES['itsm_ref_zip']['name'] ) ? sanitize_file_name( wp_unslash( $_FILES['itsm_ref_zip']['name'] ) ) : '';
		$err  = isset( $_FILES['itsm_ref_zip']['error'] ) ? absint( $_FILES['itsm_ref_zip']['error'] ) : UPLOAD_ERR_NO_FILE;
		if ( UPLOAD_ERR_OK !== $err || '' === $tmp || ! is_uploaded_file( $tmp ) ) {
			self::finish_form( $back, false, __( 'No file uploaded.', 'itsmalicious' ) );
		}
		$type = wp_check_filetype( $name, array( 'zip' => 'application/zip' ) );
		if ( 'zip' !== $type['ext'] ) {
			self::finish_form( $back, false, __( 'Please upload a .zip file.', 'itsmalicious' ) );
		}
		$r = ITSM_Reference::store_upload( $kind, $tmp );
		self::finish_form( $back, ! is_wp_error( $r ), is_wp_error( $r ) ? $r->get_error_message() : '' );
	}

	/** Sends a file to the browser as a download (never rendered, never executed). */
	private function send_download( $name, $content ) {
		nocache_headers();
		header( 'Content-Type: application/octet-stream' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Content-Disposition: attachment; filename="' . sanitize_file_name( $name ) . '"' );
		header( 'Content-Length: ' . strlen( $content ) );
		echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- raw file sent as an attachment to the administrator
		exit;
	}

	/** Tools › Quarantine › Download: the copy kept for a removed file, so the administrator can inspect it or put it back by hand. */
	public function quarantine_download() {
		check_admin_referer( 'itsm_quarantine_download' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'Not allowed', 'itsmalicious' ) );
		}
		$r = ITSM_Repair::download_copy( isset( $_GET['id'] ) ? absint( wp_unslash( $_GET['id'] ) ) : 0 );
		if ( is_wp_error( $r ) ) {
			wp_die( esc_html( $r->get_error_message() ) );
		}
		$this->send_download( $r['name'], $r['content'] );
	}

	/**
	 * Scan › Download cleaned copy: for a file that has no original, the injected code is taken out in memory
	 * and the result is offered as a download. The plugin does not write it anywhere; the administrator replaces
	 * the file with their hosting file manager or FTP client.
	 */
	public function clean_download() {
		check_admin_referer( 'itsm_clean_download' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'Not allowed', 'itsmalicious' ) );
		}
		$i = ITSM_Issues::get( isset( $_GET['id'] ) ? absint( wp_unslash( $_GET['id'] ) ) : 0 );
		$d = $i ? (array) $i->data : array();
		if ( empty( $d['path'] ) ) {
			wp_die( esc_html__( 'Issue not found.', 'itsmalicious' ) );
		}
		$r = ITSM_Repair::surgical_clean( $d['path'] );
		if ( is_wp_error( $r ) ) {
			wp_die( esc_html( $r->get_error_message() ), esc_html__( 'Cleaned copy', 'itsmalicious' ), array( 'back_link' => true ) );
		}
		ITSM_Utils::log( 'clean_download', ITSM_Utils::rel( $d['path'] ) . ' (' . $r['how'] . ')' );
		$this->send_download( $r['name'], $r['content'] );
	}

	public function ajax_undo() {
		$this->guard();
		$op = $this->post( 'op' );
		if ( 'db' === $op ) {
			$r = ITSM_DB::restore( (int) $this->post( 'id' ) );
			is_wp_error( $r ) ? wp_send_json_error( $r->get_error_message() ) : wp_send_json_success( array( 'message' => __( 'Database value restored.', 'itsmalicious' ) ) );
		}
		if ( 'all_since' === $op ) {
			$since = time() - max( 1, (int) $this->post( 'hours', 24 ) ) * HOUR_IN_SECONDS;
			$n = ITSM_DB::restore_since( $since );
			ITSM_Firewall_Installer::remove_htaccess_hardening();
			/* translators: %d: number of database values restored. */
			wp_send_json_success( array( 'message' => sprintf( __( 'Undo complete: %d database value(s) restored and the .htaccess hardening rules removed. Copies of deleted files can be downloaded under Tools › Quarantine.', 'itsmalicious' ), $n ) ) );
		}
		wp_send_json_error( 'Unknown op' );
	}

	public function ajax_reference_delete() {
		$this->guard();
		ITSM_Reference::delete_cached( $this->post( 'file' ) );
		wp_send_json_success( array( 'message' => __( 'Checksums removed.', 'itsmalicious' ) ) );
	}

	/* ------------------------------ Field helpers ------------------------------ */

	public static function form_open( $fields ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="itsm-form">';
		wp_nonce_field( 'itsm_save_options' );
		echo '<input type="hidden" name="action" value="itsm_save_options" />';
		echo '<input type="hidden" name="itsm_fields" value="' . esc_attr( implode( ',', $fields ) ) . '" />';
	}

	public static function form_close( $label = null ) {
		echo '<p class="submit"><button type="submit" class="button button-primary button-hero itsm-save">' . esc_html( $label ? $label : __( 'Save Changes', 'itsmalicious' ) ) . '</button></p></form>';
	}

	/**
	 * Render a setting row.
	 *
	 * @param string $key   option key.
	 * @param string $label label.
	 * @param string $type  toggle | text | number | textarea | select | multiselect | radio | checkboxes | password | countries | days
	 * @param array  $args  desc, options, placeholder, min, max, step, rows, unit, disabled.
	 */
	public static function field( $key, $label, $type = 'toggle', array $args = array() ) {
		$val     = ITSM_Options::get( $key );
		$name    = 'itsm[' . $key . ']';
		$desc    = isset( $args['desc'] ) ? $args['desc'] : '';
		$id      = 'itsm_' . $key;
		$off     = ! empty( $args['disabled'] );
		echo '<div class="itsm-field itsm-field-' . esc_attr( $type ) . '">';
		echo '<div class="itsm-field-label"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label>';
		if ( $desc ) {
			echo '<p class="description">' . wp_kses_post( $desc ) . '</p>';
		}
		echo '</div><div class="itsm-field-input">';
		switch ( $type ) {
			case 'toggle':
				echo '<label class="itsm-switch"><input type="checkbox" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="1" ' . checked( (int) $val, 1, false ) . disabled( $off, true, false ) . ' /><span class="itsm-slider"></span></label>';
				break;
			case 'number':
				echo '<input type="number" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $val ) . '" class="small-text" ' . ( isset( $args['min'] ) ? 'min="' . esc_attr( $args['min'] ) . '" ' : '' ) . ( isset( $args['max'] ) ? 'max="' . esc_attr( $args['max'] ) . '" ' : '' ) . ( isset( $args['step'] ) ? 'step="' . esc_attr( $args['step'] ) . '" ' : '' ) . disabled( $off, true, false ) . '/>';
				if ( ! empty( $args['unit'] ) ) {
					echo ' <span class="itsm-unit">' . esc_html( $args['unit'] ) . '</span>';
				}
				break;
			case 'textarea':
				echo '<textarea id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" rows="' . (int) ( $args['rows'] ?? 5 ) . '" class="large-text code" placeholder="' . esc_attr( $args['placeholder'] ?? '' ) . '"' . disabled( $off, true, false ) . '>' . esc_textarea( $val ) . '</textarea>';
				break;
			case 'select':
				echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '"' . disabled( $off, true, false ) . '>';
				foreach ( $args['options'] as $k => $l ) {
					echo '<option value="' . esc_attr( $k ) . '" ' . selected( (string) $val, (string) $k, false ) . '>' . esc_html( $l ) . '</option>';
				}
				echo '</select>';
				break;
			case 'radio':
				foreach ( $args['options'] as $k => $l ) {
					echo '<label class="itsm-radio"><input type="radio" name="' . esc_attr( $name ) . '" value="' . esc_attr( $k ) . '" ' . checked( (string) $val, (string) $k, false ) . disabled( $off, true, false ) . ' /> ' . esc_html( $l ) . '</label>';
				}
				break;
			case 'checkboxes':
				foreach ( $args['options'] as $k => $l ) {
					echo '<label class="itsm-check"><input type="checkbox" name="' . esc_attr( $name ) . '[]" value="' . esc_attr( $k ) . '" ' . checked( in_array( (string) $k, array_map( 'strval', (array) $val ), true ), true, false ) . disabled( $off, true, false ) . ' /> ' . esc_html( $l ) . '</label>';
				}
				break;
			case 'countries':
				$limit = (int) apply_filters( 'itsm_limit_countries', 0 );
				echo '<div class="itsm-countries" data-limit="' . (int) $limit . '"><input type="search" class="itsm-country-filter regular-text" placeholder="' . esc_attr__( 'Type to filter countries…', 'itsmalicious' ) . '" /> <button type="button" class="button itsm-country-clear">' . esc_html__( 'Clear all', 'itsmalicious' ) . '</button><div class="itsm-country-grid">';
				foreach ( ITSM_Utils::country_list() as $cc => $n ) {
					echo '<label class="itsm-check" data-name="' . esc_attr( strtolower( $n . ' ' . $cc ) ) . '"><input type="checkbox" name="' . esc_attr( $name ) . '[]" value="' . esc_attr( $cc ) . '" ' . checked( in_array( $cc, (array) $val, true ), true, false ) . ' /> ' . esc_html( ITSM_Geo::flag( $cc ) . ' ' . $n ) . '</label>';
				}
				echo '</div><p class="description"><span class="itsm-country-count">' . count( (array) $val ) . '</span> ' . esc_html__( 'countries selected', 'itsmalicious' ) . '</p>';
				echo '</div>';
				break;
			case 'password':
				// A saved secret is never printed into the page: the field stays empty and an empty submit keeps it.
				echo '<input type="password" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="" class="regular-text" autocomplete="new-password" placeholder="' . esc_attr( '' !== (string) $val ? __( 'Saved. Leave empty to keep the current key.', 'itsmalicious' ) : '' ) . '"' . disabled( $off, true, false ) . ' />';
				if ( '' !== (string) $val ) {
					echo ' <label class="itsm-check"><input type="checkbox" name="itsm_clear[]" value="' . esc_attr( $key ) . '" /> ' . esc_html__( 'Remove the saved key', 'itsmalicious' ) . '</label>';
				}
				break;
			default:
				echo '<input type="text" id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( is_array( $val ) ? implode( ',', $val ) : $val ) . '" class="regular-text" placeholder="' . esc_attr( $args['placeholder'] ?? '' ) . '"' . disabled( $off, true, false ) . ' />';
		}
		echo '</div></div>';
	}

	public static function section( $title, $desc = '' ) {
		echo '<div class="itsm-section-head"><h2>' . esc_html( $title ) . '</h2>' . ( $desc ? '<p>' . wp_kses_post( $desc ) . '</p>' : '' ) . '</div>';
	}

	public static function tabs( $page, array $tabs, $current ) {
		echo '<nav class="nav-tab-wrapper itsm-tabs">';
		foreach ( $tabs as $k => $l ) {
			echo '<a class="nav-tab ' . ( $k === $current ? 'nav-tab-active' : '' ) . '" href="' . esc_url( self::nav_url( $page, array( 'tab' => $k ) ) ) . '">' . esc_html( $l ) . '</a>';
		}
		echo '</nav>';
	}

	/** Tags and attributes of the plugin's own inline icons, for wp_kses() at the point of output. */
	public static function svg_tags() {
		$common = array( 'fill' => true, 'stroke' => true, 'stroke-width' => true, 'stroke-linecap' => true, 'stroke-linejoin' => true, 'class' => true );
		return array(
			'svg'      => array_merge( $common, array( 'viewbox' => true, 'aria-hidden' => true, 'width' => true, 'height' => true, 'xmlns' => true ) ),
			'path'     => array_merge( $common, array( 'd' => true ) ),
			'circle'   => array_merge( $common, array( 'cx' => true, 'cy' => true, 'r' => true ) ),
			'rect'     => array_merge( $common, array( 'x' => true, 'y' => true, 'width' => true, 'height' => true, 'rx' => true, 'ry' => true ) ),
			'line'     => array_merge( $common, array( 'x1' => true, 'y1' => true, 'x2' => true, 'y2' => true ) ),
			'polyline' => array_merge( $common, array( 'points' => true ) ),
			'polygon'  => array_merge( $common, array( 'points' => true ) ),
			'g'        => $common,
			'b'        => array(),
		);
	}

	/** Link to one of the plugin's screens; the navigation nonce lets query_key() trust the parameters. */
	public static function nav_url( $page, array $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => $page ), $args, array( '_itsm_nav' => wp_create_nonce( 'itsm_nav' ) ) ), admin_url( 'admin.php' ) );
	}

	/**
	 * A navigation parameter of the plugin's own screens (which tab, which filter). Only read for users who may
	 * use the plugin, only when the link's nonce is valid, and limited to a short key. Anything else gives the default.
	 */
	public static function query_key( $name, $default = '' ) {
		if ( ! current_user_can( self::CAP ) || ! isset( $_GET[ $name ], $_GET['_itsm_nav'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_itsm_nav'] ) ), 'itsm_nav' ) ) {
			return $default;
		}
		$v = substr( sanitize_key( wp_unslash( $_GET[ $name ] ) ), 0, 40 );
		return '' !== $v ? $v : $default;
	}

	/** Like query_key() for a short free-text value (an IP address or domain name). */
	public static function query_text( $name ) {
		if ( ! current_user_can( self::CAP ) || ! isset( $_GET[ $name ], $_GET['_itsm_nav'] ) || ! wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_itsm_nav'] ) ), 'itsm_nav' ) ) {
			return '';
		}
		$v = sanitize_text_field( wp_unslash( $_GET[ $name ] ) );
		return ( filter_var( $v, FILTER_VALIDATE_IP ) || preg_match( '/^[a-z0-9.-]{1,253}$/i', $v ) ) ? $v : '';
	}

	/* ------------------------------- AJAX ------------------------------- */

	private function guard() {
		check_ajax_referer( 'itsm_ajax', 'nonce' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_send_json_error( __( 'Not allowed', 'itsmalicious' ) );
		}
	}

	/** One sanitized value of an AJAX request of this plugin (the nonce and capability are checked here too). */
	private function post( $k, $d = '' ) {
		check_ajax_referer( 'itsm_ajax', 'nonce' );
		if ( ! current_user_can( self::CAP ) ) {
			return $d;
		}
		return isset( $_POST[ $k ] ) ? sanitize_text_field( wp_unslash( $_POST[ $k ] ) ) : $d;
	}

	public function ajax_scan_start() {
		$this->guard();
		$id = ITSM_Scanner::start( 'manual' );
		if ( ! $id ) {
			wp_send_json_error( __( 'A scan is already running.', 'itsmalicious' ) );
		}
		wp_send_json_success( $this->scan_payload() );
	}

	public function ajax_scan_step() {
		$this->guard();
		ITSM_Scanner::run_step( false );
		wp_send_json_success( $this->scan_payload() );
	}

	public function ajax_scan_status() {
		$this->guard();
		wp_send_json_success( $this->scan_payload() );
	}

	public function ajax_scan_stop() {
		$this->guard();
		ITSM_Scanner::stop();
		wp_send_json_success( $this->scan_payload() );
	}

	private function scan_payload() {
		$s = ITSM_Scanner::state();
		ob_start();
		include ITSM_DIR . 'admin/views/partials/issues-table.php';
		$html = ob_get_clean();
		$stage_i = isset( $s['stage'] ) ? (int) $s['stage'] : 0;
		$n       = isset( $s['stages'] ) ? count( $s['stages'] ) : 1;
		$pct     = ! empty( $s['running'] ) ? min( 99, (int) floor( ( $stage_i + ( isset( $s['stage_pct'] ) ? $s['stage_pct'] / 100 : 0 ) ) / $n * 100 ) ) : ( isset( $s['scan_id'] ) ? 100 : 0 );
		$after   = absint( $this->post( 'feed_after', 0 ) );
		$feed    = array();
		foreach ( isset( $s['feed'] ) ? $s['feed'] : array() as $f ) {
			if ( $f['i'] > $after ) {
				$feed[] = $f;
			}
		}
		return array(
			'running'  => ! empty( $s['running'] ),
			'percent'  => $pct,
			'message'  => isset( $s['message'] ) ? $s['message'] : '',
			'feed'     => $feed,
			'stage_label' => isset( $s['stage'], $s['stages'][ $s['stage'] ] ) ? ITSM_Scanner::stages()[ $s['stages'][ $s['stage'] ] ] : '',
			'stage'    => isset( $s['stage'], $s['stages'][ $s['stage'] ] ) ? $s['stages'][ $s['stage'] ] : '',
			'stages'   => isset( $s['stage_status'] ) ? $s['stage_status'] : array(),
			'warnings' => ITSM_Scanner::stage_warnings(),
			'counts'   => isset( $s['counts'] ) ? $s['counts'] : array(),
			'log'      => isset( $s['scan_id'] ) ? array_reverse( ITSM_Scanner::recent_log( $s['scan_id'], 40 ) ) : array(),
			'issues'   => ITSM_Issues::counts(), 'warnings' => ITSM_Scanner::stage_warnings(),
			'html'     => $html,
			'summary'  => ITSM_Options::get( 'last_scan_summary' ),
		);
	}

	/**
	 * One-click update of the plugin or theme behind an issue (id) or a dashboard row (kind + item).
	 * Answers with the issues it cleared and the security score before and after.
	 */
	public function ajax_update_item() {
		$this->guard();
		$r = self::run_update( $this->post( 'kind' ), $this->post( 'item' ), (int) $this->post( 'id' ) );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( array_merge( array( 'message' => $r->get_error_message(), 'code' => $r->get_error_code() ), (array) $r->get_error_data() ) );
		}
		wp_send_json_success( $r );
	}

	/**
	 * The one-click update behind the Update buttons (issues table, dashboard card) and the Central
	 * "update" action. Pass an issue id, or a kind (plugin|theme) and item.
	 *
	 * @return array|WP_Error message, label, score_note, version, already, resolved, issues, score, score_before, wp_counts.
	 */
	public static function run_update( $kind, $item, $id = 0 ) {
		if ( $id ) {
			$i = ITSM_Issues::get( $id );
			$t = $i ? ITSM_Updates::for_issue( $i->issue_type, (array) $i->data ) : null;
			if ( ! $t ) {
				return new WP_Error( 'not_update', __( 'This issue is not about a plugin or theme update.', 'itsmalicious' ) );
			}
			$kind = $t['kind'];
			$item = $t['item'];
		}
		$before = self::security_score();
		$r      = ITSM_Updates::run( $kind, $item );
		if ( is_wp_error( $r ) ) {
			return new WP_Error(
				$r->get_error_code(),
				$r->get_error_message(),
				array(
					'url'  => ITSM_Updates::screen_url( $kind ),
					'link' => is_multisite() || 'theme' === $kind ? __( 'Try it from Dashboard › Updates', 'itsmalicious' ) : __( 'Try it from the Plugins screen', 'itsmalicious' ),
				)
			);
		}
		$after = self::security_score();
		$name  = '' !== $r['name'] ? $r['name'] : $item;
		return array(
			/* translators: 1: plugin or theme name, 2: version number */
			'message'      => $r['already'] ? sprintf( __( '%1$s is already up to date (%2$s).', 'itsmalicious' ), $name, $r['to'] ) : sprintf( __( '%1$s updated to %2$s.', 'itsmalicious' ), $name, $r['to'] ),
			/* translators: %s: version number */
			'label'        => $r['already'] ? __( 'Up to date', 'itsmalicious' ) : sprintf( __( 'Updated to %s', 'itsmalicious' ), $r['to'] ),
			/* translators: 1: security score before, 2: security score after */
			'score_note'   => $after > $before ? sprintf( __( 'Security score %1$d%% → %2$d%%.', 'itsmalicious' ), $before, $after ) : '',
			'version'      => $r['to'],
			'already'      => (bool) $r['already'],
			'resolved'     => $r['resolved'],
			'issues'       => ITSM_Issues::counts(), 'warnings' => ITSM_Scanner::stage_warnings(),
			'score'        => $after,
			'score_before' => $before,
			'wp_counts'    => wp_get_update_data()['counts'],
		);
	}

	/** The 0-100 security score shown on the dashboard and the scan screen. */
	public static function security_score() {
		$c     = ITSM_Issues::counts();
		$last  = (int) ITSM_Options::get( 'last_scan_time' );
		$score = 100;
		$score -= min( 50, $c['critical'] * 15 );
		$score -= min( 25, $c['high'] * 5 );
		$score -= min( 10, $c['medium'] * 2 );
		if ( 'enabled' !== ITSM_Options::get( 'waf_status' ) ) {
			$score -= 10;
		}
		if ( ! ITSM_Options::get( 'bf_enabled' ) ) {
			$score -= 10;
		}
		if ( ! $last ) {
			$score -= 20;
		} elseif ( time() - $last > 7 * DAY_IN_SECONDS ) {
			$score -= 10;
		}
		$pending = count( ITSM_Updates::available() );
		if ( $pending ) {
			$score -= min( 10, $pending * 2 );
		}
		return max( 0, $score );
	}

	public function ajax_issue_action() {
		$this->guard();
		$id = (int) $this->post( 'id' );
		$op = $this->post( 'op' );
		$r  = self::do_issue_action( $id, $op );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( $r->get_error_message() );
		}
		wp_send_json_success( array( 'message' => $r, 'issues' => ITSM_Issues::counts(), 'warnings' => ITSM_Scanner::stage_warnings() ) );
	}

	/** After a reinstall every open file finding of that package is settled, not only the one that was clicked. */
	private static function resolve_package_issues( $pkg, $id = 0 ) {
		global $wpdb;
		if ( $id ) {
			ITSM_Issues::set_status( $id, 'resolved' );
		}
		if ( ! is_array( $pkg ) || empty( $pkg['kind'] ) ) {
			return;
		}
		if ( 'core' === $pkg['kind'] ) {
			$wpdb->query( "UPDATE {$wpdb->prefix}itsm_issues SET status = 'resolved' WHERE status = 'new' AND issue_type IN ('core_modified','core_missing')" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table, which has no WordPress API
			return;
		}
		$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->prefix}itsm_issues SET status = 'resolved' WHERE status = 'new' AND issue_type IN ('plugin_modified','plugin_missing','plugin_unknown','theme_modified','theme_unknown','theme_suspicious','malware') AND data LIKE %s", '%"owner_slug":"' . $wpdb->esc_like( $pkg['slug'] ) . '"%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table, which has no WordPress API
	}

	public static function do_issue_action( $id, $op ) {
		$i = ITSM_Issues::get( $id );
		if ( ! $i ) {
			return new WP_Error( 'nf', __( 'Issue not found.', 'itsmalicious' ) );
		}
		$d = (array) $i->data;
		switch ( $op ) {
			case 'ignore':
				ITSM_Issues::set_status( $id, 'ignored' );
				return __( 'Issue ignored. It will not be reported again unless you reset ignored issues.', 'itsmalicious' );
			case 'unignore':
				ITSM_Issues::set_status( $id, 'new' );
				return __( 'Issue restored.', 'itsmalicious' );
			case 'resolve':
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Marked as resolved.', 'itsmalicious' );
			case 'delete_file':
			case 'quarantine':
				if ( empty( $d['path'] ) ) {
					return new WP_Error( 'x', __( 'No file path.', 'itsmalicious' ) );
				}
				$r = ITSM_Repair::quarantine( $d['path'], 'issue #' . $id . ' ' . $i->issue_type );
				if ( is_wp_error( $r ) ) {
					if ( 'itsm_site_error' === $r->get_error_code() ) {
						ITSM_Issues::set_status( $id, 'resolved' ); // the file is gone; the message tells where its copy is
					}
					return $r;
				}
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'File removed. A copy is kept under Tools › Quarantine.', 'itsmalicious' );
			case 'clean_file':
			case 'repair':
				if ( empty( $d['path'] ) ) {
					return new WP_Error( 'x', __( 'No file path.', 'itsmalicious' ) );
				}
				if ( 'clean_file' === $op && ! ITSM_Repair::has_original( $d['path'] ) ) {
					return new WP_Error( 'x', __( 'This file has no official original, so it cannot be reinstalled. Use "Download cleaned copy" and replace the file with your hosting file manager, or delete it if nothing needs it.', 'itsmalicious' ) );
				}
				$pkg = ITSM_Repair::package_of( $d['path'] );
				$r   = ITSM_Repair::repair( $d );
				if ( is_wp_error( $r ) ) {
					return $r;
				}
				self::resolve_package_issues( $pkg, $id );
				/* translators: %s: "WordPress" or the plugin/theme name */
				return sprintf( __( '%s was reinstalled by WordPress from the official package. Settings and content are unchanged.', 'itsmalicious' ), $pkg ? $pkg['name'] : 'WordPress' );
			case 'fix_item':
				if ( empty( $d['owner_slug'] ) || empty( $d['owner_type'] ) ) {
					return new WP_Error( 'x', __( 'No plugin or theme associated with this issue.', 'itsmalicious' ) );
				}
				$r = ITSM_Repair::fix_package( $d['owner_type'], $d['owner_slug'] );
				if ( is_wp_error( $r ) ) {
					return $r;
				}
				self::resolve_package_issues( array( 'kind' => $d['owner_type'], 'slug' => $d['owner_slug'] ), $id );
				/* translators: 1: "Plugin" or "Theme", 2: its name, 3: files replaced, 4: files restored, 5: extra files dropped */
				return sprintf( __( '%1$s "%2$s" was reinstalled by WordPress from WordPress.org: %3$d changed file(s) replaced, %4$d missing file(s) restored, %5$d file(s) that do not belong to it dropped. Copies are in Quarantine.', 'itsmalicious' ), 'theme' === $d['owner_type'] ? __( 'Theme', 'itsmalicious' ) : __( 'Plugin', 'itsmalicious' ), isset( $d['owner'] ) ? $d['owner'] : $d['owner_slug'], $r['repaired'], $r['restored'], $r['removed'] );
			case 'clean_post':
				$r = ITSM_Repair::clean_post( (int) $d['post_id'] );
				if ( is_wp_error( $r ) ) {
					return $r;
				}
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Post cleaned. A backup of the previous content is stored in post meta.', 'itsmalicious' );
			case 'clean_gambling':
				$cg = ITSM_Content_Guard::instance();
				if ( ! empty( $d['cg_source'] ) ) {
					$cg->clean_source( $d['cg_source'], $d['cg_id'] );
				} else {
					$cg->clean_post( (int) $d['post_id'] );
				}
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Gambling keywords removed; the rest of the content was kept.', 'itsmalicious' );
			case 'trash_post':
				wp_trash_post( (int) $d['post_id'] );
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Post moved to Trash.', 'itsmalicious' );
			case 'delete_post':
				wp_delete_post( (int) $d['post_id'], true );
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Post permanently deleted.', 'itsmalicious' );
			case 'delete_comment':
				wp_delete_comment( (int) $d['comment_id'], true );
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Comment deleted.', 'itsmalicious' );
			case 'fix_option':
				if ( 'xmlrpc' === ( $d['fix'] ?? '' ) ) {
					ITSM_Options::set( 'xmlrpc_disabled', 1 );
				} elseif ( 'dirlisting' === ( $d['fix'] ?? '' ) ) {
					ITSM_Options::set( 'harden_disable_directory_listing', 1 );
					$applied = ITSM_Firewall_Installer::apply_htaccess_hardening();
					if ( false === $applied || ! ITSM_Options::get( 'harden_disable_directory_listing' ) ) {
						ITSM_Options::set( 'harden_disable_directory_listing', 0 );
						return new WP_Error( 'itsm_dirlisting', __( 'The rule could not be written on this server, so the issue stays open. Add "Options -Indexes" to .htaccess (Apache) or "autoindex off;" to the server configuration (NGINX) yourself, then run a new scan.', 'itsmalicious' ) );
					}
					$dir = isset( $d['url'] ) ? esc_url_raw( (string) $d['url'] ) : '';
					if ( $dir && 0 === strpos( $dir, home_url() ) ) {
						$check = wp_remote_get( $dir, array( 'timeout' => 8, 'sslverify' => false, 'redirection' => 2 ) );
						if ( ! is_wp_error( $check ) && 200 === (int) wp_remote_retrieve_response_code( $check ) && preg_match( '/Index of|Parent Directory/i', (string) wp_remote_retrieve_body( $check ) ) ) {
							return new WP_Error( 'itsm_dirlisting', __( 'The rule was written, but the folder still shows its file list: this server ignores .htaccess rules. The issue stays open; switch directory listing off in the server configuration.', 'itsmalicious' ) );
						}
					}
				}
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Fixed.', 'itsmalicious' );
			case 'reinstall_plugin':
				if ( empty( $d['owner_slug'] ) ) {
					return new WP_Error( 'x', __( 'No plugin associated with this issue.', 'itsmalicious' ) );
				}
				$r = ITSM_Repair::reinstall( 'plugin', $d['owner_slug'] );
				if ( is_wp_error( $r ) ) {
					return $r;
				}
				self::resolve_package_issues( array( 'kind' => 'plugin', 'slug' => $d['owner_slug'] ), $id );
				return sprintf( /* translators: %1$s: Plugin text */ __( 'Plugin "%s" was reinstalled by WordPress with the official copy from WordPress.org.', 'itsmalicious' ), $d['owner'] );
			case 'db_clean':
				global $wpdb;
				$kind = isset( $d['db_clean'] ) ? $d['db_clean'] : '';
				$manual = new WP_Error( 'x', __( 'This value could not be cleaned automatically (it contains PHP objects or an unusual encoding). Nothing was changed; please edit it by hand and mark the issue as resolved.', 'itsmalicious' ) );
				if ( 'option' === $kind ) {
					$raw = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_id = %d", (int) $d['option_id'] ) ); // phpcs:ignore
					$new = ITSM_DB::clean_value( $raw );
					if ( $new === $raw ) {
						return $manual;
					}
					$r = ITSM_DB::update_cell( $wpdb->options, 'option_id', (int) $d['option_id'], 'option_value', $new, 'clean option ' . $d['option'] );
				} elseif ( 'postmeta' === $kind ) {
					$raw = $wpdb->get_var( $wpdb->prepare( "SELECT meta_value FROM {$wpdb->postmeta} WHERE meta_id = %d", (int) $d['meta_id'] ) ); // phpcs:ignore
					$new = ITSM_DB::clean_value( $raw );
					if ( $new === $raw ) {
						return $manual;
					}
					$r = ITSM_DB::update_cell( $wpdb->postmeta, 'meta_id', (int) $d['meta_id'], 'meta_value', $new, 'clean post meta ' . $d['meta_key'] . ' #' . $d['post_id'] );
					delete_post_meta( (int) $d['post_id'], '_elementor_css' );
				} elseif ( 'cron' === $kind ) {
					$r = ITSM_DB::remove_cron_hook( $d['cron_hook'] );
				} elseif ( 'term' === $kind ) {
					$r = ITSM_DB::delete_term( (int) $d['term_id'], isset( $d['taxonomy'] ) ? sanitize_key( $d['taxonomy'] ) : '', 'delete spam term #' . $d['term_id'] );
				} else {
					return new WP_Error( 'x', __( 'Unknown database action.', 'itsmalicious' ) );
				}
				if ( is_wp_error( $r ) ) {
					return $r;
				}
				ITSM_Issues::set_status( $id, 'resolved' );
				return __( 'Fixed. The previous value was saved under Tools › Undo & restore.', 'itsmalicious' );
			case 'delete_issue':
				ITSM_Issues::delete( $id );
				return __( 'Issue removed.', 'itsmalicious' );
		}
		return new WP_Error( 'op', __( 'Unknown action.', 'itsmalicious' ) );
	}

	public function ajax_bulk_action() {
		$this->guard();
		$op = $this->post( 'op' );
		$n  = 0;
		foreach ( ITSM_Issues::all( array( 'status' => 'new', 'limit' => 2000 ) ) as $i ) {
			$d = (array) $i->data;
			if ( 'repair_all' === $op && ! empty( $d['repairable'] ) ) {
				$r = ITSM_Repair::repair( $d );
			} elseif ( 'delete_all' === $op || 'clean_all' === $op ) {
				// Reinstall the package when the file ships with one; delete only loose injected files.
				if ( empty( $d['path'] ) || ! in_array( $i->issue_type, array( 'malware', 'core_unknown', 'plugin_unknown', 'theme_unknown', 'root_unknown', 'theme_suspicious' ), true ) ) {
					continue;
				}
				if ( ITSM_Repair::has_original( $d['path'] ) ) {
					$r = ITSM_Repair::repair_path( $d['path'], 'bulk clean' ); // WordPress reinstalls the package once
				} elseif ( 'critical' === $i->severity && empty( $d['owner_type'] ) ) {
					$r = ITSM_Repair::quarantine( $d['path'], 'bulk clean' ); // loose file that belongs to nothing
				} else {
					continue; // no original: the cleaned copy is offered as a download on the finding itself
				}
			} elseif ( 'clean_gambling_all' === $op && ! empty( $d['cleanable_gambling'] ) ) {
				$cg = ITSM_Content_Guard::instance();
				$r  = ! empty( $d['cg_source'] ) ? $cg->clean_source( $d['cg_source'], $d['cg_id'] ) : $cg->clean_post( (int) $d['post_id'] );
			} elseif ( 'trash_gambling_all' === $op && ! empty( $d['deletable_post'] ) && empty( $d['is_front'] ) ) {
				$r = wp_trash_post( (int) $d['post_id'] );
			} elseif ( 'ignore_all' === $op ) {
				$r = true;
				ITSM_Issues::set_status( $i->id, 'ignored' );
				$n++;
				continue;
			} else {
				continue;
			}
			if ( $r && ! is_wp_error( $r ) ) {
				ITSM_Issues::set_status( $i->id, 'resolved' );
				$n++;
			}
		}
		wp_send_json_success( array( 'message' => sprintf( /* translators: %1$d: number */ __( '%d issue(s) processed.', 'itsmalicious' ), $n ), 'issues' => ITSM_Issues::counts(), 'warnings' => ITSM_Scanner::stage_warnings() ) );
	}

	public function ajax_block_add() {
		$this->guard();
		$type = $this->post( 'type', 'ip' );
		if ( ! in_array( $type, array( 'ip', 'range', 'country', 'pattern' ), true ) ) {
			wp_send_json_error( __( 'Unknown block type.', 'itsmalicious' ) );
		}
		$args = array(
			'value'            => $this->post( 'value' ),
			'pattern_ua'       => $this->post( 'ua' ),
			'pattern_referer'  => $this->post( 'referer' ),
			'pattern_hostname' => $this->post( 'hostname' ),
			'reason'           => $this->post( 'reason', __( 'Manual block', 'itsmalicious' ) ),
			'duration'         => absint( $this->post( 'duration', 0 ) ),
		);
		if ( in_array( $type, array( 'ip', 'range' ), true ) ) {
			if ( '' === $args['value'] ) {
				wp_send_json_error( __( 'Enter an IP address or range.', 'itsmalicious' ) );
			}
			if ( 'ip' === $type && ! filter_var( $args['value'], FILTER_VALIDATE_IP ) ) {
				wp_send_json_error( __( 'Enter a valid IP address.', 'itsmalicious' ) );
			}
			if ( 'range' === $type && ! preg_match( '/^[0-9A-Fa-f:.]+(?:\/\d{1,3}|\s*-\s*[0-9A-Fa-f:.]+|(?:\.\*)+)$/', $args['value'] ) ) {
				wp_send_json_error( __( 'Enter a range such as 203.0.113.0/24, 203.0.113.1 - 203.0.113.50 or 203.0.113.*', 'itsmalicious' ) );
			}
			if ( ITSM_Utils::ip_matches( ITSM_Utils::get_ip(), $args['value'] ) ) {
				wp_send_json_error( __( 'That would block your own IP address.', 'itsmalicious' ) );
			}
		}
		if ( 'country' === $type ) {
			$list = array_values( (array) ITSM_Options::get( 'cb_countries', array() ) );
			$cc   = strtoupper( $args['value'] );
			if ( ! preg_match( '/^[A-Z]{2}$/', $cc ) ) {
				wp_send_json_error( __( 'Choose a country.', 'itsmalicious' ) );
			}
			if ( 'allow' === ITSM_Options::get( 'cb_mode', 'block' ) ) {
				// In allow-only mode the list is the set of ALLOWED countries: blocking one means taking it off the list.
				if ( ! in_array( $cc, $list, true ) ) {
					wp_send_json_success( array( 'message' => __( 'Country blocking is in "allow only" mode and this country is not on the allowed list, so it is already blocked.', 'itsmalicious' ) ) );
				}
				$list = array_values( array_diff( $list, array( $cc ) ) );
				if ( ! $list ) {
					wp_send_json_error( __( 'This is the last allowed country. Removing it would block every visitor; switch the mode under Firewall › Country Blocking instead.', 'itsmalicious' ) );
				}
				ITSM_Options::set_many( array( 'cb_countries' => $list, 'cb_enabled' => 1 ) );
				wp_send_json_success( array( 'message' => __( 'Country removed from the allowed list; visitors from there are now blocked.', 'itsmalicious' ) ) );
			}
			if ( ! in_array( $cc, $list, true ) ) {
				$list[] = $cc;
				ITSM_Options::set_many( array( 'cb_countries' => $list, 'cb_enabled' => 1 ) );
			}
			wp_send_json_success( array( 'message' => __( 'Country added to the block list.', 'itsmalicious' ) ) );
		}
		if ( 'pattern' === $type && '' === $args['value'] && '' === $args['pattern_ua'] && '' === $args['pattern_referer'] && '' === $args['pattern_hostname'] ) {
			wp_send_json_error( __( 'Fill in at least one pattern field.', 'itsmalicious' ) );
		}
		ITSM_Blocking::add( $type, $args );
		wp_send_json_success( array( 'message' => __( 'Block added.', 'itsmalicious' ) ) );
	}

	public function ajax_block_remove() {
		$this->guard();
		ITSM_Blocking::remove( (int) $this->post( 'id' ) );
		wp_send_json_success( array( 'message' => __( 'Block removed.', 'itsmalicious' ) ) );
	}

	public function ajax_unlock() {
		$this->guard();
		$ip = $this->post( 'ip' );
		ITSM_Blocking::unlock( $ip );
		ITSM_Blocking::remove_ip( $ip );
		wp_send_json_success( array( 'message' => sprintf( /* translators: %1$s: text */ __( '%s unlocked.', 'itsmalicious' ), $ip ) ) );
	}

	public function ajax_traffic_poll() {
		$this->guard();
		$after = (int) $this->post( 'after', 0 );
		$limit = (int) apply_filters( 'itsm_limit_live_traffic_rows', 0 ); // 0 = full history
		$rows  = ITSM_Traffic::query( array( 'action' => $this->post( 'filter', 'all' ), 'type' => $this->post( 'type', 'all' ), 'ip' => $this->post( 'ip' ), 'after_id' => $after, 'limit' => $limit > 0 ? min( 100, $limit ) : 100 ) );
		$rows  = ITSM_Traffic::fill_countries( $rows );
		$rows  = ITSM_Traffic::fill_crawlers( $rows );
		$blocked_ips = array_map( function ( $b ) { return $b->value; }, ITSM_Blocking::all( 'ip' ) );
		$format = function ( $r ) use ( $blocked_ips ) {
			$u  = $r->user_id ? get_userdata( $r->user_id ) : null;
			$ua = ITSM_Traffic::describe_ua( $r->user_agent );
			$verified = ! empty( $r->verified );
			// Row kind for the browser: human / unverified / bot (self-declared crawler) / verified (search engine confirmed by DNS) / fake.
			$kinds = array( 'crawler' => 'bot', 'google' => 'verified', 'bot' => 'verified', 'fake' => 'fake' );
			$kind  = isset( $kinds[ $r->visitor_type ] ) ? $kinds[ $r->visitor_type ] : ( $verified ? 'human' : 'unverified' );
			return array( 'id' => (int) $r->id, 'ip' => $r->ip, 'country' => $r->country, 'country_name' => ( '' !== (string) $r->country ? ( isset( ITSM_Utils::country_list()[ $r->country ] ) ? ITSM_Utils::country_list()[ $r->country ] : $r->country ) : '' ), 'flag' => ITSM_Geo::flag( $r->country ), 'method' => $r->method, 'url' => $r->url, 'path' => wp_parse_url( $r->url, PHP_URL_PATH ) . ( wp_parse_url( $r->url, PHP_URL_QUERY ) ? '?' . wp_parse_url( $r->url, PHP_URL_QUERY ) : '' ), 'referer' => $r->referer, 'ua' => $r->user_agent, 'browser' => $ua['browser'], 'os' => $ua['os'], 'device' => $ua['device'], 'user' => $u ? $u->user_login : '', 'status' => (int) $r->status_code, 'type' => $r->visitor_type, 'kind' => $kind, 'verified' => $verified, 'cached' => 'cached' === $r->action_reason, 'action' => $r->action, 'reason' => 'cached' === $r->action_reason ? '' : $r->action_reason, 'time' => get_date_from_gmt( $r->created_at, 'M j, H:i:s' ), 'ts' => strtotime( $r->created_at . ' UTC' ), 'blocked' => ITSM_Utils::ip_in_list( $r->ip, $blocked_ips ) );
		};
		$out = array_map( $format, $rows );
		// Rows confirmed by the beacon after they were first sent: resend them so the type/country updates live.
		$updated = array();
		if ( $after > 0 ) {
			global $wpdb;
			$recent = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_traffic WHERE id <= %d AND id > %d AND verified = 1 AND created_at > %s ORDER BY id DESC LIMIT %d", $after, max( 0, $after - 300 ), gmdate( 'Y-m-d H:i:s', time() - 300 ), $limit > 0 ? min( 50, $limit ) : 50 ) ); // phpcs:ignore
			$updated = array_map( $format, $recent );
			// Rows already on screen whose country was just looked up (visitor countries switched on, or a slow lookup).
			if ( ITSM_Options::get( 'traffic_geo' ) ) {
				$nocc = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_traffic WHERE id <= %d AND country = '' AND created_at > %s ORDER BY id DESC LIMIT 20", $after, gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) ); // phpcs:ignore
				foreach ( ITSM_Traffic::fill_countries( $nocc ) as $row ) {
					if ( '' !== (string) $row->country ) {
						$updated[] = $format( $row );
					}
				}
			}
			// Rows already on screen that claimed a search engine before reverse DNS had answered: resend them once verified / fake.
			$claimed = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_traffic WHERE id <= %d AND visitor_type = 'crawler' AND created_at > %s ORDER BY id DESC LIMIT 20", $after, gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) ); // phpcs:ignore
			foreach ( ITSM_Traffic::fill_crawlers( $claimed ) as $row ) {
				if ( ! empty( $row->itsm_retyped ) ) {
					$updated[] = $format( $row );
				}
			}
		}
		wp_send_json_success( array( 'rows' => $out, 'updated' => $updated, 'stats' => ITSM_Traffic::stats(), 'now' => time(), 'mode' => ITSM_Options::get( 'traffic_mode', 'all' ), 'limit' => $limit ) );
	}

	public function ajax_whois() {
		$this->guard();
		$r = ITSM_Tools::whois( $this->post( 'q' ) );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( $r->get_error_message() );
		}
		wp_send_json_success( $r );
	}

	/* Tools › Database tables: back up and drop an orphaned table, restore or delete a backup. */

	public function ajax_tables_drop() {
		$this->guard();
		$r = ITSM_DB_Tables::drop( $this->post( 'table' ) );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( $r->get_error_message() );
		}
		/* translators: 1: table name, 2: number of rows, 3: backup size */
		wp_send_json_success( array( 'message' => sprintf( __( 'Table %1$s was backed up (%2$d rows, %3$s) and dropped.', 'itsmalicious' ), $r['name'], $r['rows'], size_format( $r['size'] ) ), 'file' => $r['file'] ) );
	}

	public function ajax_tables_restore() {
		$this->guard();
		$r = ITSM_DB_Tables::restore( $this->post( 'file' ) );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( $r->get_error_message() );
		}
		wp_send_json_success( array( 'message' => __( 'Table restored from the backup.', 'itsmalicious' ) ) );
	}

	public function ajax_tables_delete_backup() {
		$this->guard();
		$r = ITSM_DB_Tables::delete_backup( $this->post( 'file' ) );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( $r->get_error_message() );
		}
		wp_send_json_success( array( 'message' => __( 'Backup deleted.', 'itsmalicious' ) ) );
	}

	public function ajax_waf_learning() {
		$this->guard();
		ITSM_Options::set_many( array( 'waf_status' => 'learning', 'waf_learning_until' => time() + WEEK_IN_SECONDS ) );
		wp_send_json_success( array( 'message' => __( 'Learning mode enabled for 7 days.', 'itsmalicious' ) ) );
	}

	public function ajax_cg_sweep() {
		$this->guard();
		$r = ITSM_Content_Guard::instance()->sweep( true );
		wp_send_json_success( array( 'message' => sprintf( /* translators: %1$d: Sweep finished number, %2$d: s removed number */ __( 'Sweep finished: %1$d post(s) removed, %2$d item(s) cleaned.', 'itsmalicious' ), $r['acted'], $r['cleaned'] ) ) );
	}

	public function ajax_cg_scan() {
		$this->guard();
		$cg    = ITSM_Content_Guard::instance();
		$after = (int) $this->post( 'after', 0 );
		$r     = $cg->scan_posts_batch( $after, 300 );
		if ( 0 === $after ) {
			$r['home'] = $cg->scan_homepage_sources();
		}
		foreach ( $r['hits'] as &$h ) {
			$h['edit'] = get_edit_post_link( $h['id'], 'raw' );
			$h['view'] = get_permalink( $h['id'] );
		}
		wp_send_json_success( $r );
	}

	public function ajax_cg_action() {
		$this->guard();
		$cg = ITSM_Content_Guard::instance();
		$op = $this->post( 'op' );
		$id = absint( $this->post( 'id' ) );
		if ( in_array( $op, array( 'clean', 'trash', 'delete' ), true ) ) {
			$p = $id ? get_post( $id ) : null;
			if ( ! $p || in_array( $p->post_type, array( 'nav_menu_item', 'attachment', 'revision', 'customize_changeset' ), true ) || ! current_user_can( 'delete_post', $id ) ) {
				wp_send_json_error( __( 'That is not a post this action can be used on.', 'itsmalicious' ) );
			}
			if ( 'clean' !== $op && in_array( $id, array( (int) get_option( 'page_on_front' ), (int) get_option( 'page_for_posts' ) ), true ) ) {
				wp_send_json_error( __( 'The homepage is never removed. Use "Remove keywords" instead.', 'itsmalicious' ) );
			}
			if ( 'delete' === $op ) {
				$cg->backup_post( $p ); // a copy of the post and its fields is kept in the database first
			}
		}
		switch ( $op ) {
			case 'clean':
				$cg->clean_post( $id );
				wp_send_json_success( array( 'message' => __( 'Keywords removed from the post.', 'itsmalicious' ) ) );
			case 'trash':
				wp_trash_post( $id );
				wp_send_json_success( array( 'message' => __( 'Post moved to Trash.', 'itsmalicious' ) ) );
			case 'delete':
				wp_delete_post( $id, true );
				wp_send_json_success( array( 'message' => __( 'Post permanently deleted.', 'itsmalicious' ) ) );
			case 'clean_source':
				$cg->clean_source( $this->post( 'source' ), $this->post( 'sid' ) );
				wp_send_json_success( array( 'message' => __( 'Cleaned.', 'itsmalicious' ) ) );
			case 'test':
				$h = $cg->find( $this->post( 'text' ) );
				wp_send_json_success( array( 'message' => $h['count'] ? sprintf( /* translators: %1$s: Detected text, %2$d: 1 s number, %3$s: time s text */ __( 'Detected (%1$s) %2$d time(s): %3$s', 'itsmalicious' ), 'context' === $h['mode'] ? __( 'gambling sentence', 'itsmalicious' ) : __( 'keyword', 'itsmalicious' ), $h['count'], implode( ', ', $h['keywords'] ) ) : __( 'No gambling content found.', 'itsmalicious' ), 'cleaned' => $cg->clean_html( $this->post( 'text' ) ) ) );
		}
		wp_send_json_error( 'Unknown op' );
	}

	public function ajax_quarantine_action() {
		$this->guard();
		$op = $this->post( 'op' );
		$id = (int) $this->post( 'id' );
		if ( 'prune' === $op ) {
			$n = ITSM_Repair::prune_restored();
			wp_send_json_success( array( 'message' => sprintf( /* translators: %1$d: number */ __( '%d entries removed; their files are back in place.', 'itsmalicious' ), $n ) ) );
		}
		if ( 'purge' === $op ) {
			ITSM_Repair::purge_quarantine( $id ? $id : null );
			wp_send_json_success( array( 'message' => __( 'Quarantined file(s) permanently deleted.', 'itsmalicious' ) ) );
		}
		wp_send_json_error( 'Unknown op' );
	}

	public function ajax_test_email() {
		$this->guard();
		$ok = wp_mail( ITSM_Options::get( 'alert_email' ), '[itsMalicious] ' . __( 'Test alert', 'itsmalicious' ), __( 'This is a test alert from itsMalicious. If you received it, alert emails are working.', 'itsmalicious' ) );
		$ok ? wp_send_json_success( array( 'message' => __( 'Test email sent.', 'itsmalicious' ) ) ) : wp_send_json_error( __( 'wp_mail() failed. Check your mail configuration.', 'itsmalicious' ) );
	}

	/** "Finish the upgrade" button of the notice above. */
	public function finish_upgrade() {
		check_admin_referer( 'itsm_finish_upgrade' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'itsmalicious' ) );
		}
		ITSM_Installer::finish_legacy_work();
		/* translators: %s: folder path */
		$msg = is_dir( ITSM_Installer::legacy_data_dir() ) ? sprintf( __( 'Upgrade finished. Some files in %s are not plain data, so they were not moved; delete that folder with your hosting file manager once you no longer need them.', 'itsmalicious' ), ITSM_Utils::rel( ITSM_Installer::legacy_data_dir() ) ) : '';
		self::finish_form( admin_url( 'admin.php?page=itsmalicious' ), true, $msg );
	}

	/** Firewall › Learning mode: allow or dismiss what learning mode saw (one entry or all of them). */
	public function waf_suggestion() {
		check_admin_referer( 'itsm_waf_suggestion' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'itsmalicious' ) );
		}
		$do   = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$key  = isset( $_POST['key'] ) ? sanitize_key( wp_unslash( $_POST['key'] ) ) : '';
		$list = get_option( ITSM_Firewall::SUGGESTIONS, array() );
		$list = is_array( $list ) ? $list : array();
		$pick = ( 'allow_all' === $do || 'dismiss_all' === $do ) ? array_keys( $list ) : ( isset( $list[ $key ] ) ? array( $key ) : array() );
		if ( in_array( $do, array( 'allow', 'allow_all' ), true ) ) {
			$lines = ITSM_Options::lines( 'waf_allowlisted_urls' );
			foreach ( $pick as $k ) {
				if ( ! in_array( $list[ $k ]['entry'], $lines, true ) && count( $lines ) < 500 ) {
					$lines[] = $list[ $k ]['entry'];
				}
			}
			ITSM_Options::set( 'waf_allowlisted_urls', implode( "\n", $lines ) );
		}
		if ( in_array( $do, array( 'allow', 'allow_all', 'dismiss', 'dismiss_all' ), true ) ) {
			foreach ( $pick as $k ) {
				unset( $list[ $k ] );
			}
			update_option( ITSM_Firewall::SUGGESTIONS, $list, false );
		}
		self::finish_form( admin_url( 'admin.php?page=itsmalicious-firewall' ), true );
	}

	/** Nonce-protected dismiss link used by the two notices that appear outside the plugin's own screens. */
	public function dismiss_notice() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'itsmalicious' ) );
		}
		check_admin_referer( 'itsm_dismiss' );
		$key = isset( $_GET['key'] ) ? sanitize_key( wp_unslash( $_GET['key'] ) ) : '';
		if ( ! self::dismissable( $key ) ) {
			wp_die( esc_html__( 'Unknown notice.', 'itsmalicious' ) );
		}
		if ( 'services_prompt' === $key ) {
			ITSM_Services::dismiss_prompt();
			delete_transient( 'itsm_welcome_notice' );
		}
		if ( '' !== $key ) {
			update_user_meta( get_current_user_id(), 'itsm_dismiss_' . $key, 1 );
		}
		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : admin_url() );
		exit;
	}

	/** The notices a user can dismiss (the daily critical-findings notice carries its date). */
	private static function dismissable( $key ) {
		return in_array( $key, array( 'services_prompt', 'rollback', 'checks_optin', 'geo_optin' ), true ) || (bool) preg_match( '/^critical_\d{8}$/', (string) $key );
	}

	public function ajax_dismiss() {
		$this->guard();
		$key = sanitize_key( $this->post( 'key' ) );
		if ( ! self::dismissable( $key ) ) {
			wp_send_json_error( __( 'Unknown notice.', 'itsmalicious' ) );
		}
		if ( 'services_prompt' === $key ) {
			ITSM_Services::dismiss_prompt();
		}
		update_user_meta( get_current_user_id(), 'itsm_dismiss_' . $key, 1 );
		wp_send_json_success();
	}

	public function ajax_reset_ignored() {
		$this->guard();
		ITSM_Issues::reset_ignored();
		wp_send_json_success( array( 'message' => __( 'Ignored issues will be reported again on the next scan.', 'itsmalicious' ) ) );
	}

	public function ajax_clear_log() {
		$this->guard();
		global $wpdb;
		$which = $this->post( 'which' );
		if ( 'traffic' === $which ) {
			$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}itsm_traffic" ); // phpcs:ignore
		} elseif ( 'audit' === $which ) {
			$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}itsm_audit_log" ); // phpcs:ignore
		} elseif ( 'resolved' === $which ) {
			$wpdb->query( "DELETE FROM {$wpdb->prefix}itsm_issues WHERE status = 'resolved'" ); // phpcs:ignore
		}
		wp_send_json_success( array( 'message' => __( 'Cleared.', 'itsmalicious' ) ) );
	}

	/* ------------------------------ Services & Central ------------------------------ */

	/** The state the Services page renders, also returned by every services/central ajax call. */
	private function account_payload( $message = '' ) {
		return array(
			'message'  => $message,
			'services' => ITSM_Services::describe(),
			'central'  => ITSM_Central::describe(),
		);
	}

	/** "Register this site": the only place the registration request is ever made. */
	public function ajax_services_register() {
		$this->guard();
		$r = ITSM_Services::register( get_current_user_id() );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( array( 'message' => $r->get_error_message(), 'code' => $r->get_error_code() ) );
		}
		if ( $this->post( 'feeds' ) ) {
			ITSM_Options::set( 'svc_feeds', 1 );
			ITSM_Feeds::schedule( true );
		}
		wp_send_json_success( $this->account_payload( __( 'Site registered with itsmalicious.com.', 'itsmalicious' ) ) );
	}

	public function ajax_services_unregister() {
		$this->guard();
		ITSM_Services::unregister();
		wp_send_json_success( $this->account_payload( __( 'Registration removed. Nothing more is sent to itsmalicious.com.', 'itsmalicious' ) ) );
	}

	/** One-click opt-in for the two scan checks that contact outside services (explicit consent by the administrator). */
	public function ajax_enable_checks() {
		$this->guard();
		$which = sanitize_key( $this->post( 'which', 'all' ) );
		$set   = array();
		if ( in_array( $which, array( 'all', 'vulnerabilities' ), true ) ) {
			$set['scan_vulnerabilities'] = 1;
		}
		if ( 'geo' === $which ) {
			$set['traffic_geo'] = 1;
		}
		if ( in_array( $which, array( 'all', 'reputation' ), true ) ) {
			$set = array_merge( $set, array( 'scan_blocklist' => 1, 'scan_spamvertised' => 1, 'scan_ip_spam' => 1 ) );
		}
		if ( $set ) {
			ITSM_Options::set_many( $set );
			ITSM_Utils::log( 'checks_enabled', implode( ',', array_keys( $set ) ) );
		}
		wp_send_json_success( array( 'message' => __( 'Enabled. The next scan runs these checks.', 'itsmalicious' ) ) );
	}

	public function ajax_services_dismiss() {
		$this->guard();
		ITSM_Services::dismiss_prompt();
		wp_send_json_success( $this->account_payload( __( 'You can register later from itsMalicious › Services.', 'itsmalicious' ) ) );
	}

	public function ajax_feeds_refresh() {
		$this->guard();
		if ( ! ITSM_Services::feeds_active() ) {
			wp_send_json_error( array( 'message' => __( 'Register the site and switch the threat feeds on first.', 'itsmalicious' ) ) );
		}
		$ok = ITSM_Feeds::instance()->refresh( true );
		$st = ITSM_Feeds::status();
		if ( ! $ok ) {
			wp_send_json_error( array( 'message' => '' !== $st['last_error'] ? $st['last_error'] : __( 'The threat feeds could not be fetched.', 'itsmalicious' ) ) );
		}
		wp_send_json_success( $this->account_payload( __( 'Threat feeds updated.', 'itsmalicious' ) ) );
	}

	public function ajax_central_connect() {
		$this->guard();
		$r = ITSM_Central::connect( $this->post( 'connect_key' ), get_current_user_id() );
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( array( 'message' => $r->get_error_message(), 'code' => $r->get_error_code() ) );
		}
		wp_send_json_success( $this->account_payload( __( 'Connected to itsMalicious Central.', 'itsmalicious' ) ) );
	}

	public function ajax_central_disconnect() {
		$this->guard();
		ITSM_Central::disconnect();
		wp_send_json_success( $this->account_payload( __( 'This site is no longer connected to Central.', 'itsmalicious' ) ) );
	}

	public function ajax_central_report() {
		$this->guard();
		$r = ITSM_Central::report();
		if ( is_wp_error( $r ) ) {
			wp_send_json_error( array_merge( $this->account_payload( $r->get_error_message() ), array( 'code' => $r->get_error_code() ) ) );
		}
		wp_send_json_success( $this->account_payload( __( 'Report sent to Central.', 'itsmalicious' ) ) );
	}

	public function ajax_central_status() {
		$this->guard();
		wp_send_json_success( $this->account_payload() );
	}
}
