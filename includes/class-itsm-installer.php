<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Creates database tables, default options, cron and data directory.
 */
class ITSM_Installer {

	/** Data layout version: 2 = data directory inside uploads, no prepend firewall layer. */
	const LAYOUT = 2;

	public static function activate() {
		$reason = ITSM_Compat::fatal_reason();
		if ( $reason ) {
			deactivate_plugins( ITSM_BASENAME );
			wp_die( esc_html( $reason ), esc_html__( 'itsMalicious cannot be activated', 'itsmalicious' ), array( 'back_link' => true ) );
		}
		self::install();
		set_transient( 'itsm_compat_notice', 1, 5 * MINUTE_IN_SECONDS );
		set_transient( 'itsm_welcome_notice', 1, DAY_IN_SECONDS ); // one dismissible notice on the Plugins screen after activation
		ITSM_Cron::instance()->schedule_all();
		set_transient( 'itsm_show_welcome_' . get_current_user_id(), 1, DAY_IN_SECONDS ); // first visit to the plugin's Dashboard shows the welcome card; nobody is redirected
	}

	public static function deactivate( $network_wide = false ) {
		if ( is_multisite() && $network_wide ) {
			foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $site_id ) {
				switch_to_blog( $site_id );
				ITSM_Cron::instance()->unschedule_all();
				restore_current_blog();
			}
		}
		ITSM_Cron::instance()->unschedule_all();
		if ( ITSM_Options::get( 'delete_tables_on_deactivation' ) ) {
			self::drop_tables();
			ITSM_Options::delete_all();
		}
	}

	public static function install() {
		global $wpdb;
		$charset = $wpdb->get_charset_collate();
		$p       = $wpdb->prefix . 'itsm_';

		$sql = array();

		$sql[] = "CREATE TABLE {$p}issues (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id VARCHAR(40) NOT NULL DEFAULT '',
			issue_type VARCHAR(40) NOT NULL,
			severity VARCHAR(12) NOT NULL DEFAULT 'medium',
			status VARCHAR(12) NOT NULL DEFAULT 'new',
			signature VARCHAR(64) NOT NULL,
			title TEXT NOT NULL,
			details LONGTEXT NULL,
			data LONGTEXT NULL,
			found_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			UNIQUE KEY signature (signature),
			KEY status (status),
			KEY issue_type (issue_type)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}blocks (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			block_type VARCHAR(20) NOT NULL,
			value VARCHAR(255) NOT NULL,
			pattern_ua VARCHAR(255) NULL,
			pattern_referer VARCHAR(255) NULL,
			pattern_hostname VARCHAR(255) NULL,
			reason VARCHAR(255) NULL,
			auto TINYINT(1) NOT NULL DEFAULT 0,
			permanent TINYINT(1) NOT NULL DEFAULT 1,
			expires_at DATETIME NULL,
			created_at DATETIME NOT NULL,
			hit_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
			last_hit DATETIME NULL,
			PRIMARY KEY (id),
			KEY block_type (block_type),
			KEY expires_at (expires_at)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}lockouts (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			ip VARCHAR(64) NOT NULL,
			reason VARCHAR(255) NULL,
			locked_at DATETIME NOT NULL,
			expires_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY ip (ip),
			KEY expires_at (expires_at)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}login_attempts (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			ip VARCHAR(64) NOT NULL,
			username VARCHAR(100) NULL,
			action VARCHAR(20) NOT NULL,
			success TINYINT(1) NOT NULL DEFAULT 0,
			user_agent VARCHAR(255) NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY ip (ip),
			KEY created_at (created_at)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}traffic (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			ip VARCHAR(64) NOT NULL,
			country VARCHAR(2) NULL,
			method VARCHAR(10) NOT NULL,
			url TEXT NOT NULL,
			referer TEXT NULL,
			user_agent VARCHAR(255) NULL,
			user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
			status_code SMALLINT NOT NULL DEFAULT 200,
			visitor_type VARCHAR(12) NOT NULL DEFAULT 'human',
			verified TINYINT(1) NOT NULL DEFAULT 0,
			action VARCHAR(20) NOT NULL DEFAULT 'allowed',
			action_reason VARCHAR(255) NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY ip (ip),
			KEY created_at (created_at),
			KEY action (action)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}hits (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			ip VARCHAR(64) NOT NULL,
			hit_type VARCHAR(12) NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY ip_type (ip, hit_type),
			KEY created_at (created_at)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}file_hashes (
			path VARCHAR(500) NOT NULL,
			path_hash CHAR(32) NOT NULL,
			md5 CHAR(32) NOT NULL,
			size BIGINT UNSIGNED NOT NULL DEFAULT 0,
			mtime BIGINT UNSIGNED NOT NULL DEFAULT 0,
			seen_at DATETIME NOT NULL,
			PRIMARY KEY (path_hash)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}quarantine (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			original_path TEXT NOT NULL,
			stored_name VARCHAR(255) NOT NULL,
			reason VARCHAR(255) NULL,
			created_at DATETIME NOT NULL,
			content LONGBLOB NULL,
			encoding VARCHAR(8) NOT NULL DEFAULT '',
			PRIMARY KEY (id)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}audit_log (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			event VARCHAR(60) NOT NULL,
			user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
			ip VARCHAR(64) NULL,
			message TEXT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY event (event),
			KEY created_at (created_at)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}geo_cache (
			ip VARCHAR(64) NOT NULL,
			country VARCHAR(2) NOT NULL,
			cached_at DATETIME NOT NULL,
			PRIMARY KEY (ip)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}db_backups (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			label VARCHAR(191) NOT NULL,
			table_name VARCHAR(100) NOT NULL,
			pk_col VARCHAR(64) NOT NULL,
			pk_val VARCHAR(191) NOT NULL,
			col VARCHAR(64) NOT NULL,
			old_value LONGTEXT NULL,
			new_value LONGTEXT NULL,
			restored TINYINT(1) NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY created_at (created_at)
		) $charset;";

		$sql[] = "CREATE TABLE {$p}scan_log (
			id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id VARCHAR(40) NOT NULL,
			level VARCHAR(10) NOT NULL DEFAULT 'info',
			message TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			PRIMARY KEY (id),
			KEY scan_id (scan_id)
		) $charset;";

		if ( ! function_exists( 'dbDelta' ) ) {
			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		}
		foreach ( $sql as $statement ) {
			dbDelta( $statement );
		}

		$previous = get_option( 'itsm_version', '0' );
		ITSM_Options::install_defaults();
		if ( $previous && '0' !== $previous && (int) get_option( 'itsm_layout', 0 ) < self::LAYOUT ) {
			// Layout 2 (1.7.5): the prepend firewall layer is gone (its directive would otherwise point at a missing
			// file) and the data directory moves from wp-content/itsmalicious into the uploads folder.
			// Files outside the plugin's uploads folder (old .htaccess / .user.ini directive, old wp-content folder)
			// are only touched when the administrator clicks "Finish the upgrade" (see legacy_work()).
			foreach ( array( 'itsm_license', 'itsm_premium_state', 'itsm_premium_feed_status' ) as $old ) {
				delete_option( $old );
			}
			// Every lookup that leaves the server is opt-in from 1.7.5 on; earlier releases had some of them on by default,
			// so they are switched off here and the administrator decides on the Services / Scan Options screens.
			ITSM_Options::set_many( array( 'scan_vulnerabilities' => 0, 'scan_blocklist' => 0, 'scan_spamvertised' => 0, 'scan_ip_spam' => 0, 'traffic_geo' => 0, 'bf_breached_passwords' => 'off' ) );
			set_transient( 'itsm_compat_notice', 1, 5 * MINUTE_IN_SECONDS );
			wp_clear_scheduled_hook( 'itsm_premium_feeds' );
			wp_clear_scheduled_hook( 'itsm_premium_feeds', array( 'now' ) );
		}
		update_option( 'itsm_layout', self::LAYOUT, false );
		ITSM_Traffic::cleanup();
		self::ensure_data_dir();
		update_option( 'itsm_version', ITSM_VERSION ); // before any loopback request below, so the request we make does not run this upgrade again
		if ( $previous && '0' !== $previous && version_compare( $previous, '1.7.7', '<' ) ) {
			// 1.7.7: only checksums are kept for reference (no package, archive or source file is stored) and
			// quarantine copies live in the database; packages and extracted copies stored by earlier releases
			// are removed. Vulnerability findings are grouped per plugin/theme and "needs an upgrade" rows are
			// reduced to one per item (1.7.6).
			ITSM_Reference::migrate_storage();
			ITSM_Repair::import_legacy_copies();
			ITSM_Updates::reconcile( false );
			if ( ! ITSM_Scanner::is_running() ) {
				ITSM_Scanner::clear_work_files(); // the text list of verified-file hashes older releases left behind
			}
		}
		// Housekeeping tasks (pruning the plugin's own logs) for a site that is installed without the activation
		// hook, such as another site of a network. The scan and the Content Guard sweep follow the saved settings.
		if ( ! wp_next_scheduled( 'itsm_hourly' ) ) {
			wp_schedule_event( time() + 300, 'hourly', 'itsm_hourly' );
		}
		if ( ! wp_next_scheduled( 'itsm_daily' ) ) {
			wp_schedule_event( time() + 600, 'daily', 'itsm_daily' );
		}
		if ( $previous && '0' !== $previous && version_compare( $previous, '1.7.1', '<' ) ) {
			// 1.7.1: earlier releases wrote the uploads .htaccess rules on a single line, which some servers reject.
			// The administrator rewrites them with one click ("Finish the upgrade"); nothing is written here.
			update_option( 'itsm_hardening_rewrite', 1, false );
		}
	}

	/**
	 * What an upgrade from an older release still needs, all of it outside the plugin's uploads folder and
	 * therefore left to the administrator: 'prepend' (an old auto_prepend_file directive in .htaccess or the PHP
	 * user ini file), 'dir' (the old wp-content/itsmalicious folder), 'hardening' (rewrite the .htaccess rules).
	 */
	public static function legacy_work() {
		$work = array();
		$root = ITSM_Utils::root_dir();
		$ini  = ini_get( 'user_ini.filename' );
		foreach ( array_unique( array( '.htaccess', $ini ? $ini : '.user.ini', '.user.ini' ) ) as $name ) {
			if ( is_readable( $root . $name ) && false !== strpos( (string) file_get_contents( $root . $name ), 'BEGIN itsMalicious WAF' ) ) {
				$work['prepend'] = true;
			}
		}
		if ( is_dir( self::legacy_data_dir() ) && ! get_option( 'itsm_legacy_dir_left' ) ) {
			$work['dir'] = true;
		}
		if ( get_option( 'itsm_hardening_rewrite' ) ) {
			$work['hardening'] = true;
		}
		return $work;
	}

	/** "Finish the upgrade" button: does what legacy_work() lists. Called only from a nonce- and capability-checked admin request. */
	public static function finish_legacy_work() {
		$work = self::legacy_work();
		if ( isset( $work['prepend'] ) ) {
			ITSM_Firewall_Installer::remove_legacy_prepend();
		}
		if ( isset( $work['hardening'] ) ) {
			delete_option( 'itsm_hardening_rewrite' );
			foreach ( array( 'harden_block_php_uploads', 'disable_code_execution_uploads', 'harden_protect_config', 'harden_disable_directory_listing', 'harden_block_php_includes' ) as $opt ) {
				if ( ITSM_Options::get( $opt ) ) {
					ITSM_Firewall_Installer::apply_htaccess_hardening();
					break;
				}
			}
		}
		if ( isset( $work['dir'] ) ) {
			self::migrate_data_dir();
			self::cleanup_legacy_dir();
			if ( is_dir( self::legacy_data_dir() ) ) {
				update_option( 'itsm_legacy_dir_left', 1, false ); // files that are not plain data stay for the administrator; the notice does not come back
				ITSM_Utils::log( 'legacy_dir_left', ITSM_Utils::rel( self::legacy_data_dir() ) );
			}
		}
		ITSM_Utils::log( 'upgrade_finished', implode( ', ', array_keys( $work ) ) );
		return self::legacy_work();
	}

	/** Legacy data directory of the pre-layout-2 releases. */
	public static function legacy_data_dir() {
		return ITSM_Utils::content_dir() . '/itsmalicious';
	}

	/** Files of the removed prepend firewall layer that older releases generated in the legacy folder. */
	const LEGACY_FILES = array( 'itsm-waf.php', 'waf-config.php' );

	/**
	 * Moves quarantine, backups and reference copies from the old wp-content/itsmalicious folder into the
	 * uploads data directory. Every file is moved only after the copy is verified; whatever cannot be moved
	 * stays where it is (nothing is ever deleted without a verified copy). The old itsm-waf.php and waf-config.php
	 * are left untouched for now: PHP caches .user.ini for minutes and a php.ini / FPM pool directive may still
	 * name the file, so deleting it at once could break every request. Nothing is ever written into that folder;
	 * cleanup_legacy_dir() deletes the two files and the folder once no directive points at them. On a multisite
	 * network only the main site moves the shared folder; the other sites read quarantined files from either place.
	 */
	public static function migrate_data_dir() {
		$old = self::legacy_data_dir();
		$new = ITSM_DATA_DIR;
		if ( ! is_dir( $old ) || wp_normalize_path( $old ) === wp_normalize_path( $new ) ) {
			return;
		}
		if ( is_multisite() && ! is_main_site() ) {
			return;
		}
		self::ensure_data_dir();
		if ( ! wp_is_writable( $new ) ) {
			update_option( 'itsm_legacy_dir_pending', time(), false );
			return;
		}
		$left = 0;
		$fs   = ITSM_Utils::fs();
		try {
			foreach ( self::LEGACY_FILES as $legacy ) {
				if ( file_exists( $old . '/' . $legacy ) ) {
					$left++; // stays until cleanup_legacy_dir() has seen that no prepend directive names it any more
				}
			}
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $old, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST, RecursiveIteratorIterator::CATCH_GET_CHILD );
			foreach ( $it as $f ) {
				$rel = substr( wp_normalize_path( $f->getPathname() ), strlen( wp_normalize_path( $old ) ) + 1 );
				if ( in_array( $rel, self::LEGACY_FILES, true ) ) {
					continue;
				}
				$dest = $new . '/' . $rel;
				if ( $f->isDir() ) {
					if ( ! is_dir( $dest ) ) {
						wp_mkdir_p( $dest );
					}
					continue;
				}
				if ( in_array( basename( $rel ), array( '.htaccess', 'index.php', 'index.html', 'web.config' ), true ) ) {
					wp_delete_file( $f->getPathname() ); // protection files are recreated by ensure_data_dir()
					continue;
				}
				if ( 0 === strpos( $rel, 'reference/' ) ) {
					wp_delete_file( $f->getPathname() ); // cached packages and manifests: checksums are fetched again when needed
					continue;
				}
				if ( 0 === strpos( $rel, 'quarantine/' ) ) {
					continue; // copies of removed files go into the database (import_legacy_copies() below), never to another folder
				}
				if ( 'SAFE_MODE' !== $rel && ! preg_match( '/\.(txt|json|gz|log|csv|bin)$/i', $rel ) ) {
					$left++; // only plain data moves into uploads; anything else (code included) stays where it is
					continue;
				}
				if ( 'SAFE_MODE' !== $rel ) {
					$info = pathinfo( $rel );
					$dest = $new . '/' . ( '.' !== $info['dirname'] ? $info['dirname'] . '/' : '' ) . sanitize_file_name( $info['filename'] ) . '-' . ITSM_Utils::random_id( 20 ) . '.' . $info['extension']; // unguessable name in the private folder
				}
				if ( file_exists( $dest ) ) {
					if ( filesize( $dest ) === $f->getSize() ) {
						wp_delete_file( $f->getPathname() ); // identical copy already there
					} else {
						$left++;
					}
					continue;
				}
				if ( ! is_dir( dirname( $dest ) ) ) {
					wp_mkdir_p( dirname( $dest ) );
				}
				if ( $fs && $fs->copy( $f->getPathname(), $dest, false, defined( 'FS_CHMOD_FILE' ) ? FS_CHMOD_FILE : 0644 ) && file_exists( $dest ) && filesize( $dest ) === $f->getSize() ) { // move = verified copy, then the original is deleted
					wp_delete_file( $f->getPathname() );
				} else {
					if ( file_exists( $dest ) ) {
						wp_delete_file( $dest ); // never leave a truncated copy behind
					}
					$left++;
				}
			}
			ITSM_Repair::import_legacy_copies( true );
			if ( is_dir( $old . '/quarantine' ) && glob( $old . '/quarantine/*' ) ) {
				$left++; // a copy too large for the database stays downloadable from where it is
			}
			// Remove the folders that are empty now; whatever still holds a file stays.
			$rm = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $old, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST, RecursiveIteratorIterator::CATCH_GET_CHILD );
			foreach ( $rm as $f ) {
				if ( $f->isDir() && $fs ) {
					$fs->rmdir( $f->getPathname(), false ); // removes the folder only when it is empty
				}
			}
			if ( 0 === $left && $fs ) {
				$fs->rmdir( $old, false );
			}
		} catch ( Throwable $e ) {
			$left++;
			ITSM_Utils::log( 'data_dir_move_error', $e->getMessage() );
		}
		if ( $left > 0 || is_dir( $old ) ) {
			update_option( 'itsm_legacy_dir_pending', time(), false );
		} else {
			delete_option( 'itsm_legacy_dir_pending' );
		}
		ITSM_Utils::log( 'data_dir_moved', $new . ( $left ? " ($left item(s) left in place)" : '' ) );
	}

	/**
	 * Part of "Finish the upgrade": once no auto_prepend_file directive names the old firewall file any more,
	 * move anything left behind and remove the old folder.
	 */
	public static function cleanup_legacy_dir() {
		$old = self::legacy_data_dir();
		if ( ! is_dir( $old ) ) {
			delete_option( 'itsm_legacy_dir_pending' );
			return;
		}
		if ( false !== strpos( (string) ini_get( 'auto_prepend_file' ), 'itsmalicious' ) ) {
			return; // PHP still loads the old firewall file (its .user.ini cache lasts a few minutes): try again later
		}
		foreach ( self::LEGACY_FILES as $legacy ) {
			if ( file_exists( $old . '/' . $legacy ) ) {
				wp_delete_file( $old . '/' . $legacy );
			}
		}
		delete_option( 'itsm_legacy_dir_pending' );
		self::migrate_data_dir(); // moves anything that is left and removes the folder when it is empty
	}

	public static function ensure_data_dir() {
		$dirs = array( ITSM_DATA_DIR, ITSM_DATA_DIR . '/quarantine', ITSM_DATA_DIR . '/backups', ITSM_DATA_DIR . '/logs' );
		foreach ( $dirs as $dir ) {
			if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
				return false; // uploads not writable: reported by the Compatibility check, never a warning on a visitor's request
			}
		}
		if ( ! wp_is_writable( ITSM_DATA_DIR ) ) {
			return false;
		}
		$ht = ITSM_DATA_DIR . '/.htaccess';
		if ( ! file_exists( $ht ) ) {
			ITSM_Utils::write_private( $ht, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder deny,allow\nDeny from all\n</IfModule>\n" );
		}
		foreach ( $dirs as $dir ) {
			// An empty index.html keeps the folder from being listed (no PHP file is ever created here).
			$idx = $dir . '/index.html';
			if ( ! file_exists( $idx ) && wp_is_writable( $dir ) ) {
				ITSM_Utils::write_private( $idx, '' );
			}
			$old = $dir . '/index.php'; // placeholder written by releases before 1.7.7
			if ( file_exists( $old ) && filesize( $old ) < 64 ) {
				wp_delete_file( $old );
			}
		}
		// IIS honours web.config; NGINX needs a server rule (Tools › Compatibility checks whether the folder is exposed).
		$wc = ITSM_DATA_DIR . '/web.config';
		if ( ! file_exists( $wc ) ) {
			ITSM_Utils::write_private( $wc, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <security>\n      <authorization>\n        <remove users=\"*\" roles=\"\" verbs=\"\" />\n        <add accessType=\"Deny\" users=\"*\" />\n      </authorization>\n    </security>\n  </system.webServer>\n</configuration>\n" );
		}
		return true;
	}

	public static function drop_tables() {
		global $wpdb;
		$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}itsm_issues, {$wpdb->prefix}itsm_blocks, {$wpdb->prefix}itsm_lockouts, {$wpdb->prefix}itsm_login_attempts, {$wpdb->prefix}itsm_traffic, {$wpdb->prefix}itsm_hits, {$wpdb->prefix}itsm_file_hashes, {$wpdb->prefix}itsm_quarantine, {$wpdb->prefix}itsm_audit_log, {$wpdb->prefix}itsm_geo_cache, {$wpdb->prefix}itsm_scan_log, {$wpdb->prefix}itsm_db_backups" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- removes the plugin's own tables when the administrator asked for it
	}
}
