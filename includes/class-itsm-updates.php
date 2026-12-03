<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Plugin, theme and WordPress updates.
 *
 * - One-click updates from the scan results and the dashboard, run the same way the Plugins and
 *   Themes screens run them (the plugin stays active; maintenance mode only while files are swapped).
 * - Keeps "needs an upgrade" and vulnerability issues in step with what is installed, so an update
 *   made anywhere (Plugins screen, Updates screen, auto-updates, WP-CLI, a zip upload, FTP) clears
 *   the warning without waiting for the next scan.
 */
class ITSM_Updates {

	/** Issue types that an update (or removing the item) can fix. */
	const TYPES = array( 'plugin_outdated', 'theme_outdated', 'wp_outdated', 'vulnerability' );

	public static function boot() {
		// Every update WordPress itself performs ends here: screens, auto-updates, WP-CLI, zip uploads.
		add_action( 'upgrader_process_complete', array( __CLASS__, 'after_upgrade' ), 20, 0 );
		add_action( 'deleted_plugin', array( __CLASS__, 'deleted_plugin' ), 10, 2 );
		add_action( 'deleted_theme', array( __CLASS__, 'deleted_theme' ), 10, 2 );
		// Updates WordPress never sees (FTP, hosting panels) are noticed on the next admin page view,
		// before the menu badge is counted.
		add_action( 'admin_menu', array( __CLASS__, 'on_admin_page' ), 1 );
	}

	public static function after_upgrade() {
		self::reconcile();
	}

	public static function on_admin_page() {
		if ( current_user_can( ITSM_Admin::CAP ) ) {
			self::reconcile();
		}
	}

	/* --------------------------------------------------------------------------
	   Keeping issues in step with what is installed
	   -------------------------------------------------------------------------- */

	/**
	 * Resolves open update and vulnerability issues that no longer apply, and refreshes the version
	 * numbers of those that still do. Only local data is used (file headers, the update transients and
	 * the cached vulnerability feed) unless $network is true, which allows one vulnerability lookup per
	 * item whose feed is not cached.
	 *
	 * @param bool $network Allow vulnerability lookups over the network.
	 * @return int[] IDs of the issues that were resolved.
	 */
	public static function reconcile( $network = false ) {
		$resolved = array();
		$titles   = array();
		$open     = ITSM_Issues::open_of_types( self::TYPES );
		// One row per item. Releases before 1.7.6 keyed these findings by their title, so a plugin that fell further
		// behind collected one "needs an upgrade" row per version it missed, and every vulnerability had its own
		// row. The newest row of each item stays (vulnerabilities: the grouped row), the rest is resolved.
		usort( $open, function ( $a, $b ) { return (int) $b->id - (int) $a->id; } );
		$seen = array();
		$keep = array();
		foreach ( $open as $i ) {
			$d   = is_array( $i->data ) ? $i->data : array();
			$key = '';
			if ( 'plugin_outdated' === $i->issue_type && ! empty( $d['plugin'] ) ) {
				$key = 'p:' . $d['plugin'];
			} elseif ( 'theme_outdated' === $i->issue_type && ! empty( $d['theme'] ) ) {
				$key = 't:' . $d['theme'];
			} elseif ( 'wp_outdated' === $i->issue_type ) {
				$key = 'wp';
			} elseif ( 'vulnerability' === $i->issue_type && ! empty( $d['kind'] ) && ! empty( $d['slug'] ) ) {
				$key = 'v:' . $d['kind'] . ':' . $d['slug'];
				if ( empty( $d['grouped'] ) ) {
					// Single-vulnerability row from an earlier release: resolved only once its grouped replacement exists.
					if ( ! isset( $seen[ $key ] ) ) {
						$keep[] = $i;
					} else {
						ITSM_Issues::set_status( $i->id, 'resolved' );
						$resolved[] = (int) $i->id;
					}
					continue;
				}
			}
			if ( '' === $key ) {
				$keep[] = $i;
				continue;
			}
			if ( isset( $seen[ $key ] ) ) {
				ITSM_Issues::set_status( $i->id, 'resolved' );
				$resolved[] = (int) $i->id;
				continue;
			}
			$seen[ $key ] = true;
			$keep[]       = $i;
		}
		foreach ( $keep as $i ) {
			$d = is_array( $i->data ) ? $i->data : array();
			$r = 'vulnerability' === $i->issue_type ? self::check_vulnerability( $i, $d, $network ) : self::check_outdated( $i, $d );
			if ( 'resolve' === $r ) {
				ITSM_Issues::set_status( $i->id, 'resolved' );
				$resolved[] = (int) $i->id;
				$titles[]   = $i->title;
			} elseif ( is_array( $r ) ) {
				ITSM_Issues::update_fields( $i->id, $r );
			}
		}
		if ( $titles ) {
			ITSM_Utils::log( 'update_resolved', 'No longer applies after an update: ' . implode( '; ', array_slice( $titles, 0, 5 ) ) . ( count( $titles ) > 5 ? ' …' : '' ) );
		}
		return $resolved;
	}

	/** A "needs an upgrade" issue: 'resolve', fields to update, or null to leave it as it is. */
	private static function check_outdated( $i, array $d ) {
		$target = isset( $d['new_version'] ) ? (string) $d['new_version'] : self::version_in_title( $i->title );
		if ( 'plugin_outdated' === $i->issue_type ) {
			$file = isset( $d['plugin'] ) ? (string) $d['plugin'] : '';
			if ( '' === $file || 0 !== validate_file( $file ) ) {
				return null;
			}
			if ( ! file_exists( ITSM_Utils::plugins_dir() . '/' . $file ) ) {
				return 'resolve'; // the plugin was deleted
			}
			$head = self::plugin_header( $file );
			return self::compare( $d, 'plugin', $head['Name'], $head['Version'], self::latest( 'plugin', $file, $target ) );
		}
		if ( 'theme_outdated' === $i->issue_type ) {
			$slug = isset( $d['theme'] ) ? (string) $d['theme'] : '';
			if ( '' === $slug || 0 !== validate_file( $slug ) ) {
				return null;
			}
			$head = self::theme_header( $slug );
			if ( null === $head ) {
				return 'resolve'; // the theme was deleted
			}
			return self::compare( $d, 'theme', $head['Name'], $head['Version'], self::latest( 'theme', $slug, $target ) );
		}
		if ( 'wp_outdated' === $i->issue_type ) {
			return self::compare( $d, 'core', 'WordPress', self::core_version(), self::latest( 'core', 'wordpress', $target ) );
		}
		return null;
	}

	private static function compare( array $d, $kind, $name, $installed, $latest ) {
		$installed = (string) $installed;
		$latest    = (string) $latest;
		if ( '' === $installed || '' === $latest ) {
			return null; // not enough information: the next scan decides
		}
		if ( version_compare( $installed, $latest, '>=' ) ) {
			return 'resolve';
		}
		if ( isset( $d['version'], $d['new_version'] ) && (string) $d['version'] === $installed && (string) $d['new_version'] === $latest ) {
			return null;
		}
		// Still behind, but not at the versions the title shows (part-way update, or a newer release).
		$d['version']     = $installed;
		$d['new_version'] = $latest;
		if ( 'plugin' === $kind ) {
			/* translators: 1: plugin name, 2: installed version, 3: available version */
			$title = sprintf( __( 'The plugin "%1$s" needs an upgrade (%2$s → %3$s)', 'itsmalicious' ), $name, $installed, $latest );
		} elseif ( 'theme' === $kind ) {
			/* translators: 1: theme name, 2: installed version, 3: available version */
			$title = sprintf( __( 'The theme "%1$s" needs an upgrade (%2$s → %3$s)', 'itsmalicious' ), $name, $installed, $latest );
		} else {
			/* translators: 1: installed WordPress version, 2: available version */
			$title = sprintf( __( 'WordPress is out of date (%1$s → %2$s)', 'itsmalicious' ), $installed, $latest );
		}
		return array( 'title' => $title, 'data' => $d );
	}

	/** A vulnerability issue: resolved once the installed version is no longer affected, or the item is gone. */
	private static function check_vulnerability( $i, array $d, $network ) {
		$kind = isset( $d['kind'] ) ? (string) $d['kind'] : '';
		$slug = isset( $d['slug'] ) ? (string) $d['slug'] : '';
		if ( '' === $slug || 0 !== validate_file( $slug ) ) {
			return null;
		}
		if ( 'plugin' === $kind ) {
			$file = ! empty( $d['plugin'] ) ? (string) $d['plugin'] : self::plugin_file( $slug );
			if ( '' === $file || 0 !== validate_file( $file ) || ! file_exists( ITSM_Utils::plugins_dir() . '/' . $file ) ) {
				return 'resolve'; // the plugin was deleted
			}
			$head      = self::plugin_header( $file );
			$installed = $head['Version'];
		} elseif ( 'theme' === $kind ) {
			$head = self::theme_header( $slug );
			if ( null === $head ) {
				return 'resolve'; // the theme was deleted
			}
			$installed = $head['Version'];
		} elseif ( 'core' === $kind ) {
			$head      = array( 'Name' => 'WordPress' );
			$installed = self::core_version();
		} else {
			return null;
		}
		if ( '' === (string) $installed ) {
			return null;
		}
		if ( ! empty( $d['grouped'] ) ) {
			// One row per item (1.7.6+): resolved when nothing affects the installed version any more, rewritten when
			// the list of vulnerabilities for the version that is installed now differs.
			if ( isset( $d['version'] ) && (string) $d['version'] === (string) $installed ) {
				return null;
			}
			$list = ITSM_Vulnerabilities::lookup( $kind, $slug, (string) $installed, $network && (bool) ITSM_Options::get( 'scan_vulnerabilities' ) );
			if ( null === $list ) {
				return null; // not cached, or the lookup failed (timeout, 429, 5xx): unknown, the issue stays open
			}
			if ( ! $list ) { // a definite, empty answer from the database
				return 'resolve';
			}
			$g = ITSM_Vulnerabilities::summarise( $list );
			$t = ITSM_Vulnerabilities::describe_group( $kind, isset( $head['Name'] ) && '' !== $head['Name'] ? $head['Name'] : ( isset( $d['name'] ) ? $d['name'] : $slug ), (string) $installed, $g );
			$d['version']     = (string) $installed;
			$d['new_version'] = $g['fixed_in'];
			$d['count']       = $g['count'];
			return array( 'title' => $t['title'], 'details' => $t['details'], 'data' => $d, 'severity' => $g['severity'] );
		}
		// Issues found before 1.7.4 carry the version only in the first line of their details.
		$found = isset( $d['version'] ) ? (string) $d['version'] : ( preg_match( '/([0-9][0-9A-Za-z.+_-]*)\s*$/', (string) strtok( (string) $i->details, "\n" ), $m ) ? $m[1] : '' );
		if ( $found === (string) $installed ) {
			return null; // nothing changed since it was found
		}
		$v = ITSM_Vulnerabilities::recheck( $kind, $slug, $installed, $i->signature, $network && (bool) ITSM_Options::get( 'scan_vulnerabilities' ) );
		if ( false === $v ) {
			return 'resolve';
		}
		if ( is_array( $v ) ) {
			// Still affected after the update: show the version that is installed now.
			$d['version'] = (string) $installed;
			/* translators: 1: installed version, 2: severity, 3: CVE identifier, 4: link to details */
			$details = sprintf( __( "Installed version: %1\$s\nSeverity: %2\$s\n%3\$s\n%4\$s", 'itsmalicious' ), $installed, strtoupper( $v['severity'] ), $v['cve'], $v['link'] );
			return array( 'data' => $d, 'details' => $details );
		}
		return null;
	}

	/** Plugin deleted: its issues go with it. */
	public static function deleted_plugin( $file, $deleted ) {
		if ( ! $deleted ) {
			return;
		}
		$slug = '.' === dirname( $file ) ? basename( $file, '.php' ) : dirname( $file );
		self::resolve_matching(
			function ( $i, $d ) use ( $file, $slug ) {
				return ( isset( $d['plugin'] ) && $d['plugin'] === $file )
					|| ( isset( $d['owner_type'], $d['owner_slug'] ) && 'plugin' === $d['owner_type'] && $d['owner_slug'] === $slug )
					|| ( 'vulnerability' === $i->issue_type && isset( $d['kind'], $d['slug'] ) && 'plugin' === $d['kind'] && $d['slug'] === $slug );
			}
		);
	}

	/** Theme deleted: its issues go with it. */
	public static function deleted_theme( $stylesheet, $deleted ) {
		if ( ! $deleted ) {
			return;
		}
		self::resolve_matching(
			function ( $i, $d ) use ( $stylesheet ) {
				return ( isset( $d['theme'] ) && $d['theme'] === $stylesheet )
					|| ( isset( $d['owner_type'], $d['owner_slug'] ) && 'theme' === $d['owner_type'] && $d['owner_slug'] === $stylesheet )
					|| ( 'vulnerability' === $i->issue_type && isset( $d['kind'], $d['slug'] ) && 'theme' === $d['kind'] && $d['slug'] === $stylesheet );
			}
		);
	}

	private static function resolve_matching( $match ) {
		foreach ( ITSM_Issues::all( array( 'status' => 'new', 'limit' => 5000 ) ) as $i ) {
			if ( $match( $i, is_array( $i->data ) ? $i->data : array() ) ) {
				ITSM_Issues::set_status( $i->id, 'resolved' );
			}
		}
	}

	/* --------------------------------------------------------------------------
	   What is available
	   -------------------------------------------------------------------------- */

	/**
	 * Updates WordPress currently offers, minus entries that are already installed (an update over FTP
	 * or by a vendor's own updater leaves those behind until WordPress checks again).
	 *
	 * @return array[] Each: kind (core|plugin|theme), item, name, version, new_version, inline, url.
	 */
	public static function available() {
		$out  = array();
		$core = get_site_transient( 'update_core' );
		if ( is_object( $core ) && ! empty( $core->updates[0] ) && isset( $core->updates[0]->response, $core->updates[0]->version ) && 'upgrade' === $core->updates[0]->response ) {
			$installed = self::core_version();
			if ( version_compare( $installed, $core->updates[0]->version, '<' ) ) {
				$out[] = array( 'kind' => 'core', 'item' => 'wordpress', 'name' => 'WordPress', 'version' => $installed, 'new_version' => (string) $core->updates[0]->version, 'inline' => false, 'url' => self::screen_url( 'core' ) );
			}
		}
		foreach ( array( 'plugin', 'theme' ) as $kind ) {
			$t = get_site_transient( 'plugin' === $kind ? 'update_plugins' : 'update_themes' );
			if ( ! is_object( $t ) || empty( $t->response ) || ! is_array( $t->response ) ) {
				continue;
			}
			foreach ( $t->response as $item => $offer ) {
				$u = self::describe_offer( $kind, (string) $item, (array) $offer );
				if ( $u ) {
					$out[] = $u;
				}
			}
		}
		return $out;
	}

	/**
	 * What an issue row's update control should offer. Null when the issue is not about a plugin or
	 * theme; otherwise kind, item, new_version ('' when no newer version is offered), inline (the update
	 * can run right here) and url (the WordPress screen that handles it otherwise).
	 */
	public static function for_issue( $type, array $d ) {
		$kind = '';
		$item = '';
		if ( 'plugin_outdated' === $type && ! empty( $d['plugin'] ) ) {
			$kind = 'plugin';
			$item = (string) $d['plugin'];
		} elseif ( 'theme_outdated' === $type && ! empty( $d['theme'] ) ) {
			$kind = 'theme';
			$item = (string) $d['theme'];
		} elseif ( 'vulnerability' === $type && isset( $d['kind'] ) && in_array( $d['kind'], array( 'plugin', 'theme' ), true ) ) {
			$kind = $d['kind'];
			if ( 'plugin' === $kind ) {
				$item = ! empty( $d['plugin'] ) ? (string) $d['plugin'] : self::plugin_file( isset( $d['slug'] ) ? (string) $d['slug'] : '' );
			} else {
				$item = isset( $d['slug'] ) ? (string) $d['slug'] : '';
			}
		}
		if ( '' === $kind || '' === $item ) {
			return null;
		}
		$t     = get_site_transient( 'plugin' === $kind ? 'update_plugins' : 'update_themes' );
		$offer = is_object( $t ) && isset( $t->response[ $item ] ) ? self::describe_offer( $kind, $item, (array) $t->response[ $item ] ) : null;
		if ( $offer ) {
			return $offer;
		}
		// No newer version is offered (a vulnerability without a fix yet): point to where it can be deactivated.
		$manage = 'plugin' === $kind ? 'plugins.php' : 'themes.php';
		return array( 'kind' => $kind, 'item' => $item, 'name' => '', 'version' => '', 'new_version' => '', 'inline' => false, 'url' => is_multisite() ? network_admin_url( $manage ) : admin_url( $manage ) );
	}

	private static function describe_offer( $kind, $item, array $offer ) {
		if ( empty( $offer['new_version'] ) || 0 !== validate_file( $item ) ) {
			return null;
		}
		$head = 'plugin' === $kind ? ( file_exists( ITSM_Utils::plugins_dir() . '/' . $item ) ? self::plugin_header( $item ) : null ) : self::theme_header( $item );
		if ( ! $head || ( '' !== $head['Version'] && version_compare( $head['Version'], $offer['new_version'], '>=' ) ) ) {
			return null; // not installed any more, or already at that version
		}
		return array(
			'kind'        => $kind,
			'item'        => $item,
			'name'        => '' !== $head['Name'] ? $head['Name'] : $item,
			'version'     => $head['Version'],
			'new_version' => (string) $offer['new_version'],
			'inline'      => ! empty( $offer['package'] ) && current_user_can( 'plugin' === $kind ? 'update_plugins' : 'update_themes' ) && self::can_write(),
			'url'         => self::screen_url( $kind ),
		);
	}

	/** The WordPress screen that updates this kind of item (and asks for FTP details when it must). */
	public static function screen_url( $kind ) {
		if ( is_multisite() ) {
			return network_admin_url( 'update-core.php' );
		}
		return admin_url( 'plugin' === $kind ? 'plugins.php?plugin_status=upgrade' : 'update-core.php' );
	}

	/** True when WordPress can write plugin and theme files without asking for FTP/SSH details. */
	public static function can_write() {
		static $ok = null;
		if ( null === $ok ) {
			if ( ! function_exists( 'get_filesystem_method' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			$ok = 'direct' === get_filesystem_method( array(), ITSM_Utils::plugins_dir() ) || ( defined( 'FTP_HOST' ) && defined( 'FTP_USER' ) && ( defined( 'FTP_PASS' ) || defined( 'FTP_PUBKEY' ) ) );
		}
		return $ok;
	}

	/* --------------------------------------------------------------------------
	   Running an update
	   -------------------------------------------------------------------------- */

	/**
	 * Updates one plugin or theme to the version WordPress offers.
	 *
	 * @param string $kind 'plugin' or 'theme'.
	 * @param string $item Plugin file (akismet/akismet.php) or theme folder (twentytwentyfive).
	 * @return array|WP_Error name, from, to, already (bool), resolved (issue IDs).
	 */
	public static function run( $kind, $item ) {
		self::can_write(); // loads WordPress's filesystem API, which the upgrader needs
		if ( ! class_exists( 'WP_Upgrader' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		}
		$skin = new WP_Ajax_Upgrader_Skin();
		// Load what runs after the files are replaced now, so even updating itsMalicious itself finishes cleanly.
		class_exists( 'ITSM_Vulnerabilities' );
		class_exists( 'ITSM_Issues' );

		if ( 'plugin' === $kind ) {
			if ( ! current_user_can( 'update_plugins' ) ) {
				return new WP_Error( 'itsm_cap', __( 'Your account is not allowed to update plugins on this site.', 'itsmalicious' ) );
			}
			$item = plugin_basename( $item );
			if ( 0 !== validate_file( $item ) || ! file_exists( ITSM_Utils::plugins_dir() . '/' . $item ) ) {
				return new WP_Error( 'itsm_nf', __( 'That plugin is no longer installed.', 'itsmalicious' ) );
			}
			$before = self::plugin_header( $item );
			wp_update_plugins(); // makes sure the offer and its download link are current
			$current = get_site_transient( 'update_plugins' );
			if ( ! is_object( $current ) || ! isset( $current->response[ $item ] ) ) {
				return array( 'name' => $before['Name'], 'from' => $before['Version'], 'to' => $before['Version'], 'already' => true, 'resolved' => self::reconcile( true ) );
			}
			$upgrader = new Plugin_Upgrader( $skin );
			// The bulk upgrader keeps the plugin active (the single one deactivates it and expects a browser
			// to reactivate it); the update information is kept and corrected below instead of thrown away.
			$result = $upgrader->bulk_upgrade( array( $item ), array( 'clear_update_cache' => false ) );
			$error  = self::upgrade_error( $skin, $result, $item );
			if ( $error ) {
				return $error;
			}
			if ( ! file_exists( ITSM_Utils::plugins_dir() . '/' . $item ) && ! empty( $result[ $item ]['destination_name'] ) ) {
				$moved = get_plugins( '/' . $result[ $item ]['destination_name'] );
				$item  = $moved ? $result[ $item ]['destination_name'] . '/' . key( $moved ) : $item;
			}
			$after = self::plugin_header( $item );
			self::mark_installed( 'plugin', $item, $after['Version'] );
			ITSM_Utils::log( 'plugin_updated', $before['Name'] . ' ' . $before['Version'] . ' → ' . $after['Version'] );
			return array( 'name' => $before['Name'], 'from' => $before['Version'], 'to' => $after['Version'], 'already' => false, 'resolved' => self::reconcile( true ) );
		}

		if ( 'theme' === $kind ) {
			if ( ! current_user_can( 'update_themes' ) ) {
				return new WP_Error( 'itsm_cap', __( 'Your account is not allowed to update themes on this site.', 'itsmalicious' ) );
			}
			$item   = preg_replace( '/[^A-Za-z0-9_\-]/', '', (string) $item );
			$before = '' !== $item ? self::theme_header( $item ) : null;
			if ( null === $before ) {
				return new WP_Error( 'itsm_nf', __( 'That theme is no longer installed.', 'itsmalicious' ) );
			}
			wp_update_themes();
			$current = get_site_transient( 'update_themes' );
			if ( ! is_object( $current ) || ! isset( $current->response[ $item ] ) ) {
				return array( 'name' => $before['Name'], 'from' => $before['Version'], 'to' => $before['Version'], 'already' => true, 'resolved' => self::reconcile( true ) );
			}
			$upgrader = new Theme_Upgrader( $skin );
			$result   = $upgrader->bulk_upgrade( array( $item ), array( 'clear_update_cache' => false ) );
			$error    = self::upgrade_error( $skin, $result, $item );
			if ( $error ) {
				return $error;
			}
			$after = self::theme_header( $item );
			$to    = $after ? $after['Version'] : '';
			self::mark_installed( 'theme', $item, $to );
			ITSM_Utils::log( 'theme_updated', $before['Name'] . ' ' . $before['Version'] . ' → ' . $to );
			return array( 'name' => $before['Name'], 'from' => $before['Version'], 'to' => $to, 'already' => false, 'resolved' => self::reconcile( true ) );
		}

		return new WP_Error( 'itsm_kind', __( 'Only plugins and themes can be updated from here. Update WordPress itself from Dashboard › Updates.', 'itsmalicious' ) );
	}

	/** The upgrader's outcome as a WP_Error, or null when the item was updated. */
	private static function upgrade_error( $skin, $result, $item ) {
		if ( is_wp_error( $skin->result ) ) {
			return new WP_Error( $skin->result->get_error_code(), wp_strip_all_tags( $skin->result->get_error_message() ) );
		}
		if ( $skin->get_errors()->has_errors() ) {
			return new WP_Error( 'itsm_upgrade', wp_strip_all_tags( $skin->get_error_messages() ) );
		}
		if ( false === $result ) {
			global $wp_filesystem;
			$message = __( 'WordPress needs FTP or SSH details to write these files. Run this update from the WordPress Updates screen, which asks for them.', 'itsmalicious' );
			if ( $wp_filesystem instanceof WP_Filesystem_Base && is_wp_error( $wp_filesystem->errors ) && $wp_filesystem->errors->has_errors() ) {
				$message = wp_strip_all_tags( $wp_filesystem->errors->get_error_message() );
			}
			return new WP_Error( 'itsm_fs', $message );
		}
		if ( ! is_array( $result ) || empty( $result[ $item ] ) ) {
			return new WP_Error( 'itsm_upgrade', __( 'The update did not complete. Nothing was changed.', 'itsmalicious' ) );
		}
		if ( is_wp_error( $result[ $item ] ) ) {
			return new WP_Error( $result[ $item ]->get_error_code(), wp_strip_all_tags( $result[ $item ]->get_error_message() ) );
		}
		return null;
	}

	/**
	 * Records the new version in WordPress's update information instead of discarding it, so counts
	 * (the Plugins menu badge, the security score) are right at once and other pending updates stay listed.
	 */
	private static function mark_installed( $kind, $item, $version ) {
		$key = 'plugin' === $kind ? 'update_plugins' : 'update_themes';
		$t   = get_site_transient( $key );
		if ( ! is_object( $t ) || '' === (string) $version ) {
			return;
		}
		if ( isset( $t->response[ $item ] ) ) {
			$offer = (array) $t->response[ $item ];
			if ( empty( $offer['new_version'] ) || version_compare( $version, $offer['new_version'], '>=' ) ) {
				if ( isset( $t->no_update ) && is_array( $t->no_update ) ) {
					$t->no_update[ $item ] = $t->response[ $item ];
				}
				unset( $t->response[ $item ] );
			}
		}
		if ( isset( $t->checked ) && is_array( $t->checked ) ) {
			$t->checked[ $item ] = $version;
		}
		set_site_transient( $key, $t );
	}

	/* --------------------------------------------------------------------------
	   Installed versions, read fresh from disk
	   -------------------------------------------------------------------------- */

	/** Name and Version from a plugin's header. */
	public static function plugin_header( $file ) {
		$h = get_file_data( ITSM_Utils::plugins_dir() . '/' . $file, array( 'Name' => 'Plugin Name', 'Version' => 'Version' ), 'plugin' );
		return array( 'Name' => (string) $h['Name'], 'Version' => (string) $h['Version'] );
	}

	/** Name and Version from a theme's style.css, or null when the theme is not installed. */
	public static function theme_header( $slug ) {
		$css = get_theme_root( $slug ) . '/' . $slug . '/style.css';
		if ( 0 !== validate_file( $slug ) || ! file_exists( $css ) ) {
			return null;
		}
		$h = get_file_data( $css, array( 'Name' => 'Theme Name', 'Version' => 'Version' ), 'theme' );
		return array( 'Name' => (string) $h['Name'], 'Version' => (string) $h['Version'] );
	}

	/** The WordPress version on disk (right after a core update the in-memory one is still the old one). */
	public static function core_version() {
		$src = is_readable( ITSM_Utils::root_dir() . WPINC . '/version.php' ) ? (string) file_get_contents( ITSM_Utils::root_dir() . WPINC . '/version.php' ) : '';
		if ( preg_match( '/\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]/', $src, $m ) ) {
			return $m[1];
		}
		return isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '';
	}

	/** The newest version WordPress knows of for an item; $fallback when it has no information. */
	private static function latest( $kind, $item, $fallback ) {
		if ( 'core' === $kind ) {
			$t = get_site_transient( 'update_core' );
			if ( is_object( $t ) && ! empty( $t->updates[0] ) && isset( $t->updates[0]->response ) ) {
				if ( 'upgrade' === $t->updates[0]->response && ! empty( $t->updates[0]->version ) ) {
					return (string) $t->updates[0]->version;
				}
				if ( 'latest' === $t->updates[0]->response ) {
					return self::core_version();
				}
			}
			return (string) $fallback;
		}
		$t = get_site_transient( 'plugin' === $kind ? 'update_plugins' : 'update_themes' );
		if ( is_object( $t ) ) {
			if ( isset( $t->response[ $item ] ) ) {
				$offer = (array) $t->response[ $item ];
				if ( ! empty( $offer['new_version'] ) ) {
					return (string) $offer['new_version'];
				}
			}
			if ( isset( $t->checked[ $item ] ) ) {
				return (string) $t->checked[ $item ]; // checked, and nothing newer was offered
			}
		}
		return (string) $fallback;
	}

	/** The version after the arrow in a title such as 'needs an upgrade (1.2 → 1.3)'. */
	private static function version_in_title( $title ) {
		return preg_match( '/(?:→|->)\s*([0-9][^\s)]*)\s*\)/u', (string) $title, $m ) ? $m[1] : '';
	}

	/** Main file of the installed plugin with this folder (or single-file) slug, '' when none. */
	private static function plugin_file( $slug ) {
		if ( '' === $slug ) {
			return '';
		}
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( array_keys( get_plugins() ) as $file ) {
			if ( dirname( $file ) === $slug || ( '.' === dirname( $file ) && basename( $file, '.php' ) === $slug ) ) {
				return $file;
			}
		}
		return '';
	}
}
