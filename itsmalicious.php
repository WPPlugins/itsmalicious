<?php
/**
 * Plugin Name: itsMalicious
 * Plugin URI:  https://itsmalicious.com/
 * Description: All-in-one WordPress security: malware scanner & cleaner, web application firewall, gambling-spam content guard, brute force protection, rate limiting, IP / country / pattern blocking, live traffic, two-factor authentication, vulnerability scanning and alerting.
 * Version:     1.7.7
 * Author:      Mahbub Masum
 * Author URI:  https://masumis.online/
 * Text Domain: itsmalicious
 * License:     GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Network:     true
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'ITSM_VERSION', '1.7.7' );
define( 'ITSM_FILE', __FILE__ );
define( 'ITSM_DIR', plugin_dir_path( __FILE__ ) );
define( 'ITSM_URL', plugin_dir_url( __FILE__ ) );
define( 'ITSM_BASENAME', plugin_basename( __FILE__ ) );

/**
 * itsm_manage, the capability of every itsMalicious screen and action: manage_options on a single site,
 * manage_network_options on a multisite network (files, .htaccess and tables are shared by all sites there).
 */
function itsm_map_capability( $caps, $cap ) {
	if ( 'itsm_manage' === $cap ) {
		return array( is_multisite() ? 'manage_network_options' : 'manage_options' );
	}
	return $caps;
}
add_filter( 'map_meta_cap', 'itsm_map_capability', 10, 2 );

/**
 * Data directory (quarantine, backups, reference packages, Safe Mode switch): a folder named after the
 * plugin inside the uploads directory, resolved at runtime so custom content and upload paths work.
 * Protected from web access with .htaccess / web.config / index.php by ITSM_Installer::ensure_data_dir().
 */
function itsm_data_dir() {
	static $dir = null;
	if ( null === $dir ) {
		$up  = wp_upload_dir( null, false ); // basedir is reported even when the folder cannot be created; the Compatibility check explains that case
		$dir = rtrim( (string) $up['basedir'], '/\\' ) . '/itsmalicious';
	}
	return $dir;
}
define( 'ITSM_DATA_DIR', itsm_data_dir() );

spl_autoload_register(
	function ( $class ) {
		if ( 0 !== strpos( $class, 'ITSM_' ) ) {
			return;
		}
		$file = ITSM_DIR . 'includes/class-' . strtolower( str_replace( '_', '-', $class ) ) . '.php';
		if ( file_exists( $file ) ) {
			require_once $file;
		}
	}
);

register_activation_hook( __FILE__, array( 'ITSM_Installer', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'ITSM_Installer', 'deactivate' ) );

/**
 * Main plugin singleton.
 */
final class ITSM_Plugin {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		if ( ITSM_Compat::fatal_reason() ) {
			add_action( 'admin_notices', function () {
				$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
				if ( ! current_user_can( 'activate_plugins' ) || ! $screen || ! in_array( $screen->id, array( 'plugins', 'plugins-network', 'dashboard' ), true ) ) {
					return; // only for the people who can act on it, on the Plugins screen and the Dashboard
				}
				echo '<div class="notice notice-error"><p><strong>itsMalicious:</strong> ' . esc_html( ITSM_Compat::fatal_reason() ) . '</p></div>';
			} );
			return;
		}
		// Safe mode (SAFE_MODE file in the data directory or ITSM_SAFE_MODE constant): no runtime hooks, admin only.
		if ( ! ITSM_Compat::safe_mode() ) {
			// Optional itsmalicious.com services (threat feeds, reputation provider): filters first, so the firewall sees them.
			ITSM_Services::boot();
			// Firewall must run as early as possible.
			ITSM_Firewall::instance()->boot();
			ITSM_Login::instance()->boot();
			ITSM_Traffic::instance()->boot();
			ITSM_Cron::instance()->boot();
			ITSM_Hardening::instance()->boot();
			ITSM_TwoFactor::instance()->boot();
			ITSM_Content_Guard::instance()->boot();
		}

		// Bookkeeping only (issues follow updates made anywhere), so it also runs in safe mode.
		ITSM_Updates::boot();
		// Central: one-way reports to itsmalicious.com after scans and once a day, only while the administrator
		// keeps the site connected. The plugin exposes no REST routes and accepts no remote commands.
		ITSM_Central::boot();
		// Memory for a scan step: the administrator's "scan memory limit" setting, used by wp_raise_memory_limit( 'itsm_scan' ).
		add_filter( 'itsm_scan_memory_limit', static function () {
			return (int) ITSM_Options::get( 'scan_memory_limit', 256 ) . 'M';
		} );
		// Answers the plugin's own signed loopback question "does a normal page load this file?", asked before a file is deleted.
		if ( isset( $_SERVER['HTTP_X_ITSM_PROBE'] ) ) {
			add_action( 'shutdown', array( 'ITSM_Repair', 'answer_probe' ), 0 );
		}

		if ( is_admin() ) {
			ITSM_Admin::instance()->boot();
		}

		add_action( 'plugins_loaded', array( $this, 'maybe_upgrade' ), -1000 ); // before the firewall (-100) reads the plugin's tables, also on a network site visited for the first time
	}

	public function maybe_upgrade() {
		if ( get_option( 'itsm_version' ) !== ITSM_VERSION ) {
			ITSM_Installer::install();
		}
	}
}

ITSM_Plugin::instance();
