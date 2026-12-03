<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- This class inspects and repairs raw rows of core tables for injected code. The WordPress API would unserialize, filter and cache the very values being examined, so rows are read and written directly, each change is backed up first and is undoable.

/**
 * Cleaning actions.
 *
 * This class never writes a file into WordPress, a plugin or a theme. Files that belong to WordPress or to a
 * plugin/theme from WordPress.org are put right by asking WordPress's own upgrader (Core_Upgrader,
 * Plugin_Upgrader, Theme_Upgrader) to reinstall the exact installed version, the same thing the "Re-install"
 * button on Dashboard › Updates does. Files that belong to nothing can be deleted after a check that the
 * site does not load them; a compressed copy is kept in the plugin's database table and can be downloaded.
 * For a file that has no original (custom theme, wp-config.php) the plugin prepares a cleaned copy for the
 * administrator to download and put in place themselves.
 */
class ITSM_Repair {

	/* ----------------------------- Path safety ----------------------------- */

	private static function safe_path( $path ) {
		$real = realpath( $path );
		if ( ! $real ) {
			return false;
		}
		$real = wp_normalize_path( $real );
		$ok   = false;
		// This site only: the install, its content folder and, when WordPress lives in a sub-folder of the web
		// root, that web root (loose files next to the install). Never the whole hosting account.
		$roots = array( ITSM_Utils::root_dir(), ITSM_Utils::content_dir() );
		if ( isset( $_SERVER['DOCUMENT_ROOT'] ) ) {
			$doc = realpath( sanitize_text_field( wp_unslash( $_SERVER['DOCUMENT_ROOT'] ) ) );
			if ( $doc && 0 === strpos( wp_normalize_path( realpath( ITSM_Utils::root_dir() ) ) . '/', rtrim( wp_normalize_path( $doc ), '/' ) . '/' ) ) {
				$roots[] = $doc;
			}
		}
		foreach ( $roots as $root ) {
			$root = wp_normalize_path( realpath( $root ) );
			if ( $root && 0 === strpos( $real, rtrim( $root, '/' ) . '/' ) ) {
				$ok = true;
			}
		}
		if ( ! $ok || 0 === strpos( $real, wp_normalize_path( ITSM_DATA_DIR ) ) || 0 === strpos( $real, wp_normalize_path( ITSM_Installer::legacy_data_dir() ) ) ) {
			return false;
		}
		return $real;
	}

	/** Which installed package owns a path and where it sits inside it. */
	public static function package_of( $path ) {
		$p    = wp_normalize_path( $path );
		$abs  = ITSM_Utils::root_dir();
		$plug = ITSM_Utils::plugins_dir() . '/';
		$thm  = trailingslashit( wp_normalize_path( get_theme_root() ) );
		if ( 0 === strpos( $p, $plug ) ) {
			$rest = substr( $p, strlen( $plug ) );
			$slug = strtok( $rest, '/' );
			$rel  = substr( $rest, strlen( $slug ) + 1 );
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( get_plugins() as $file => $d ) {
				if ( dirname( $file ) === $slug ) {
					return array( 'kind' => 'plugin', 'slug' => $slug, 'version' => $d['Version'], 'name' => $d['Name'], 'rel' => $rel, 'base' => $plug . $slug );
				}
			}
			return array( 'kind' => 'plugin', 'slug' => $slug, 'version' => '', 'name' => $slug, 'rel' => $rel, 'base' => $plug . $slug );
		}
		if ( 0 === strpos( $p, $thm ) ) {
			$rest  = substr( $p, strlen( $thm ) );
			$slug  = strtok( $rest, '/' );
			$rel   = substr( $rest, strlen( $slug ) + 1 );
			$theme = wp_get_theme( $slug );
			return array( 'kind' => 'theme', 'slug' => $slug, 'version' => $theme->exists() ? $theme->get( 'Version' ) : '', 'name' => $theme->exists() ? $theme->get( 'Name' ) : $slug, 'rel' => $rel, 'base' => $thm . $slug );
		}
		if ( 0 === strpos( $p, $abs ) ) {
			$rel = substr( $p, strlen( $abs ) );
			if ( preg_match( '#^(wp-admin|wp-includes)/#', $rel ) || false === strpos( $rel, '/' ) ) {
				return array( 'kind' => 'core', 'slug' => 'wordpress', 'version' => get_bloginfo( 'version' ), 'name' => 'WordPress', 'rel' => $rel, 'base' => rtrim( $abs, '/' ) );
			}
		}
		return null;
	}

	/** Is this file part of WordPress or of a WordPress.org plugin/theme, so that reinstalling the package restores it? */
	public static function has_original( $path ) {
		$pkg = self::package_of( $path );
		if ( ! $pkg ) {
			return false;
		}
		if ( 'core' === $pkg['kind'] ) {
			$sums = get_transient( 'itsm_core_checksums' );
			if ( is_array( $sums ) && $sums ) { // an empty list is a failed download, not 'WordPress ships no files'
				return isset( $sums[ $pkg['rel'] ] );
			}
			return (bool) preg_match( '#^(wp-admin|wp-includes)/|^[^/]+\.php$#', $pkg['rel'] ) && ! in_array( $pkg['rel'], array( 'wp-config.php' ), true );
		}
		if ( ! $pkg['version'] ) {
			return false;
		}
		$hosted = ITSM_Reference::wporg_state( $pkg['kind'], $pkg['slug'] );
		if ( null === $hosted ) {
			return true; // WordPress.org could not be asked: the file may have an original, so it is not deleted
		}
		if ( ! $hosted ) {
			return false; // commercial or custom package: WordPress has no source to reinstall it from
		}
		$m = ITSM_Reference::manifest( $pkg['kind'], $pkg['slug'], $pkg['version'], false );
		return $m ? isset( $m['files'][ $pkg['rel'] ] ) : true;
	}

	/* ----------------------------- Backups / quarantine ----------------------------- */

	/** Largest file a quarantine copy is kept for. Code files are never this big; anything larger is left for a human. */
	const QUARANTINE_MAX_BYTES = 8388608;

	/**
	 * Where a quarantined copy of an older release lives on disk: the data directory, or the pre-layout-2
	 * folder for copies that were not moved (multisite sub-sites, read-only servers). Current releases keep
	 * the copy in the database row instead, so this only matters for rows without content.
	 */
	public static function quarantine_path( $stored_name ) {
		$name = basename( (string) $stored_name );
		$path = ITSM_DATA_DIR . '/quarantine/' . $name;
		if ( ! file_exists( $path ) ) {
			$legacy = ITSM_Installer::legacy_data_dir() . '/quarantine/' . $name;
			if ( file_exists( $legacy ) ) {
				return $legacy;
			}
		}
		return $path;
	}

	/**
	 * Keep a copy of a file before it is removed. The copy lives only in the quarantine table (compressed);
	 * no file is written anywhere. Returns the row id or WP_Error.
	 */
	private static function backup( $path, $reason ) {
		global $wpdb;
		$size = @filesize( $path ); // phpcs:ignore
		if ( false === $size || $size > self::QUARANTINE_MAX_BYTES ) {
			return new WP_Error( 'itsm_backup_size', sprintf( /* translators: %1$s: file size such as "12 MB", %2$s: the size limit such as "8 MB" */ __( 'The file is %1$s, larger than the %2$s quarantine limit, so it was left untouched. Code files are never this large; inspect it by hand.', 'itsmalicious' ), size_format( (int) $size ), size_format( self::QUARANTINE_MAX_BYTES ) ) );
		}
		$content = file_get_contents( $path );
		if ( false === $content ) {
			return new WP_Error( 'itsm_backup', __( 'Could not read the file to keep a backup copy before modifying it.', 'itsmalicious' ) );
		}
		$name = gmdate( 'Ymd-His' ) . '-' . ITSM_Utils::random_id( 6 ) . '-' . sanitize_file_name( basename( $path ) ) . '.quarantined';
		if ( self::holds_secrets( $path, $content ) ) {
			// A copy of database credentials or security keys is never kept: only the record that the file was removed.
			$ok = $wpdb->insert(
				$wpdb->prefix . 'itsm_quarantine',
				array( 'original_path' => $path, 'stored_name' => $name, 'reason' => substr( $reason . ' ' . __( '(no copy kept: the file held database credentials or security keys)', 'itsmalicious' ), 0, 255 ), 'created_at' => ITSM_Utils::now() ),
				array( '%s', '%s', '%s', '%s' )
			);
			return $ok ? (int) $wpdb->insert_id : new WP_Error( 'itsm_backup', __( 'Could not record the removal before modifying the file.', 'itsmalicious' ) );
		}
		$ok   = $wpdb->insert(
			$wpdb->prefix . 'itsm_quarantine',
			array( 'original_path' => $path, 'stored_name' => $name, 'reason' => $reason, 'created_at' => ITSM_Utils::now(), 'content' => gzcompress( $content, 6 ), 'encoding' => 'gz' ),
			array( '%s', '%s', '%s', '%s', '%s', '%s' )
		);
		if ( ! $ok ) {
			return new WP_Error( 'itsm_backup', __( 'Could not store a backup copy before modifying the file.', 'itsmalicious' ) );
		}
		return (int) $wpdb->insert_id;
	}

	/** Does a quarantine row still have its copy (in the row, or as a file left by an older release)? */
	private static function stored_exists( $row ) {
		if ( ! empty( $row->has_content ) || ( isset( $row->content ) && '' !== $row->content ) ) {
			return true;
		}
		return file_exists( self::quarantine_path( $row->stored_name ) );
	}

	/** The quarantined copy: from the row (current releases) or the legacy file. null when unavailable. */
	private static function stored_content( $row ) {
		global $wpdb;
		if ( ! empty( $row->has_content ) && ! isset( $row->content ) ) {
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT content, encoding FROM {$wpdb->prefix}itsm_quarantine WHERE id = %d", $row->id ) ); // phpcs:ignore
		}
		if ( $row && isset( $row->content ) && '' !== $row->content ) {
			$c = 'gz' === $row->encoding ? @gzuncompress( $row->content ) : $row->content; // phpcs:ignore
			return false === $c ? null : $c;
		}
		if ( empty( $row->stored_name ) ) {
			return null;
		}
		$src = self::quarantine_path( $row->stored_name );
		if ( ! is_file( $src ) ) {
			return null;
		}
		$c = file_get_contents( $src );
		return false === $c ? null : $c;
	}

	/**
	 * Upgrade step: quarantine copies that releases before 1.7.6 kept as files (in the data directory or the
	 * older wp-content folder) are moved into the quarantine table and the files are deleted, so no copy of a
	 * code file remains on disk. Copies over the size limit stay where they are. Returns the number imported.
	 */
	public static function import_legacy_copies( $include_legacy_dir = false ) {
		global $wpdb;
		$table = $wpdb->prefix . 'itsm_quarantine';
		$n     = 0;
		$known = array();
		foreach ( (array) $wpdb->get_results( "SELECT id, stored_name FROM {$wpdb->prefix}itsm_quarantine WHERE content IS NULL" ) as $row ) {
			$known[ basename( (string) $row->stored_name ) ] = (int) $row->id;
		}
		$dirs = $include_legacy_dir ? array( ITSM_DATA_DIR . '/quarantine', ITSM_Installer::legacy_data_dir() . '/quarantine' ) : array( ITSM_DATA_DIR . '/quarantine' );
		foreach ( array_unique( $dirs ) as $dir ) {
			if ( ! is_dir( $dir ) ) {
				continue;
			}
			foreach ( (array) glob( $dir . '/*.quarantined' ) as $file ) {
				$size = (int) filesize( $file );
				if ( $size > self::QUARANTINE_MAX_BYTES ) {
					continue;
				}
				$content = file_get_contents( $file );
				if ( false === $content ) {
					continue;
				}
				$name = basename( $file );
				$data = array( 'content' => gzcompress( $content, 6 ), 'encoding' => 'gz' );
				if ( isset( $known[ $name ] ) ) {
					$ok = false !== $wpdb->update( $table, $data, array( 'id' => $known[ $name ] ) );
				} else {
					$ok = (bool) $wpdb->insert( $table, array_merge( $data, array( 'original_path' => preg_replace( '/^\d{8}-\d{6}-[a-f0-9]+-|\.quarantined$/', '', $name ), 'stored_name' => $name, 'reason' => 'copy kept by an earlier version', 'created_at' => ITSM_Utils::now() ) ) );
				}
				if ( $ok ) {
					wp_delete_file( $file );
					$n++;
				}
			}
			if ( file_exists( $dir . '/MANIFEST.txt' ) ) {
				wp_delete_file( $dir . '/MANIFEST.txt' ); // the same list is in the quarantine table
			}
		}
		if ( $n ) {
			ITSM_Utils::log( 'quarantine_imported', $n . ' copies moved from files into the database' );
		}
		return $n;
	}

	/** Remove the on-disk copy an older release left for this row, if any. */
	private static function unlink_legacy( $row ) {
		$src = self::quarantine_path( $row->stored_name );
		if ( is_file( $src ) ) {
			wp_delete_file( $src );
		}
	}

	/**
	 * Quarantine (remove) a file that belongs to no installed package. Files that ship with WordPress or a
	 * WordPress.org plugin/theme are refused (reinstall the package instead), and so is a file the site
	 * loads with include/require, because removing that would break the site.
	 */
	public static function quarantine( $path, $reason = '', $force = false ) {
		$real = self::safe_path( $path );
		if ( ! $real ) {
			return new WP_Error( 'itsm_path', __( 'Refusing to touch a path outside the WordPress installation.', 'itsmalicious' ) );
		}
		if ( ITSM_Scanner::is_protected_path( $real ) ) {
			return new WP_Error( 'itsm_protected', __( 'This core file is protected and cannot be deleted; reinstall WordPress instead.', 'itsmalicious' ) );
		}
		if ( ! $force && self::has_original( $real ) ) {
			$pkg = self::package_of( $real );
			/* translators: %s: plugin or theme name, or "WordPress" */
			return new WP_Error( 'itsm_package', sprintf( __( 'This file ships with %s, so it is not deleted. Use Reinstall: WordPress then replaces it with the official copy.', 'itsmalicious' ), $pkg ? $pkg['name'] : 'WordPress' ) );
		}
		$in_use = self::loaded_by_site( $real );
		if ( '' !== $in_use ) {
			/* translators: %s: where the file is loaded from */
			return new WP_Error( 'itsm_in_use', sprintf( __( 'This file is loaded by the site (%s), so deleting it would cause an error. Remove the line that loads it first, or reinstall the plugin or theme it sits in.', 'itsmalicious' ), $in_use ) );
		}
		if ( self::$in_use_unknown ) {
			// 'Could not tell' is not 'not in use': the front-end request gave no answer, so nothing is removed.
			return new WP_Error( 'itsm_in_use_unknown', __( 'Could not confirm that the site does not load this file: the test request to the public pages got no answer (blocked loopback request, page cache or a server error). Nothing was deleted. Remove the file with your hosting file manager, or try again when the site can reach its own home page.', 'itsmalicious' ) );
		}
		$id = self::backup( $real, $reason );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$is_code = (bool) preg_match( '/\.(php|phtml|inc|php\d)$/i', $real );
		$before  = $is_code ? ITSM_Firewall_Installer::site_state() : null; // baseline for the check after the removal
		wp_delete_file( $real );
		if ( file_exists( $real ) ) {
			global $wpdb;
			$wpdb->delete( $wpdb->prefix . 'itsm_quarantine', array( 'id' => $id ) );
			return new WP_Error( 'itsm_unlink', __( 'The file could not be removed (permissions?).', 'itsmalicious' ) );
		}
		ITSM_Utils::log( 'quarantine', $real . ' (' . $reason . ')' );
		$after = $is_code ? ITSM_Firewall_Installer::site_state() : null;
		if ( $is_code && ( true !== $before || null === $after ) ) {
			ITSM_Utils::log( 'quarantine_unverified', $real . ' - removed, but it could not be verified that the site still works (the site could not be reached by a loopback request, or it was already returning an error before the removal).' );
		}
		if ( $is_code && true === $before && false === $after ) {
			ITSM_Utils::log( 'quarantine_site_error', $real );
			/* translators: %s: file path */
			return new WP_Error( 'itsm_site_error', sprintf( __( 'The file %s was removed, but the site answered with an error right afterwards. Its copy is under Tools › Quarantine: download it and put it back with your hosting file manager if the error does not go away.', 'itsmalicious' ), ITSM_Utils::rel( $real ) ) );
		}
		return $id;
	}

	public static function delete( $path, $reason = 'deleted by admin' ) {
		return self::quarantine( $path, $reason );
	}

	/** The copy kept for a quarantine entry, for the Download button: array( name, content ) or WP_Error. */
	public static function download_copy( $qid ) {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_quarantine WHERE id = %d", $qid ) ); // phpcs:ignore
		if ( ! $row ) {
			return new WP_Error( 'itsm_nf', __( 'Quarantine entry not found.', 'itsmalicious' ) );
		}
		$content = self::stored_content( $row );
		if ( null === $content ) {
			return new WP_Error( 'itsm_nf', __( 'Quarantined copy is missing.', 'itsmalicious' ) );
		}
		if ( self::holds_secrets( $row->original_path, $content ) ) {
			return new WP_Error( 'itsm_secrets', __( 'This copy holds database credentials or security keys, so it is not offered as a download.', 'itsmalicious' ) );
		}
		return array( 'name' => basename( $row->original_path ), 'content' => $content );
	}

	/* ----------------------------- Is a file in use? ----------------------------- */

	/** Set by loaded_by_site(): true when the front-end request gave no answer, so '' does not prove the file is unused. */
	public static $in_use_unknown = false;

	/**
	 * Does the site pull this file in with include/require? Returns '' when it does not, otherwise a short
	 * description of where it was seen. Three checks: the files this request loaded, the files a front-end
	 * request loads (a signed loopback request reports them), and the source of the package the file sits in.
	 */
	public static function loaded_by_site( $real ) {
		self::$in_use_unknown = false;
		$real                 = self::real_dir( $real );
		if ( ! preg_match( '/\.(php|phtml|inc|php\d)$/i', $real ) || self::loads_only_if_present( $real ) ) {
			return '';
		}
		foreach ( get_included_files() as $f ) {
			if ( self::real_dir( $f ) === $real ) {
				return __( 'the dashboard loads it', 'itsmalicious' );
			}
		}
		$front = self::front_end_includes( $real );
		if ( true === $front ) {
			return __( 'the public pages load it', 'itsmalicious' );
		}
		$by = self::referenced_by( $real );
		if ( '' !== $by ) {
			/* translators: %s: file path */
			return sprintf( __( 'included by %s', 'itsmalicious' ), $by );
		}
		self::$in_use_unknown = ( null === $front ); // no answer from the front end: the '' below means 'not seen', not 'not loaded'
		return '';
	}

	/** A folder path with symlinks resolved, so it compares with the resolved path of a file inside it. */
	private static function real_dir( $dir ) {
		$r = realpath( $dir );
		return wp_normalize_path( $r ? $r : $dir );
	}

	/** Files WordPress only loads when they exist: must-use plugins, drop-ins, plugin main files, a theme's functions.php. */
	private static function loads_only_if_present( $real ) {
		$dir = dirname( $real );
		if ( $dir === self::real_dir( ITSM_Utils::mu_plugins_dir() ) || $dir === self::real_dir( ITSM_Utils::content_dir() ) ) {
			return true;
		}
		$plugins = self::real_dir( ITSM_Utils::plugins_dir() ) . '/';
		if ( 0 === strpos( $real, $plugins ) ) {
			$rel = substr( $real, strlen( $plugins ) );
			if ( in_array( $rel, (array) get_option( 'active_plugins', array() ), true ) || substr_count( $rel, '/' ) < 1 ) {
				return true;
			}
		}
		return 'functions.php' === basename( $real ) && in_array( $dir, array( self::real_dir( get_stylesheet_directory() ), self::real_dir( get_template_directory() ) ), true );
	}

	/** Asks a front-end request of this site whether it loaded the file. true / false, or null when that cannot be told. */
	private static function front_end_includes( $real ) {
		$token = ITSM_Utils::random_id( 32 );
		set_transient( 'itsm_incl_probe', array( 'token' => $token, 'path' => $real ), 120 );
		$res = wp_remote_get( add_query_arg( 'itsm_probe', substr( $token, 0, 8 ), home_url( '/' ) ), array( 'timeout' => 15, 'sslverify' => false, 'redirection' => 2, 'user-agent' => 'itsMalicious-check/' . ITSM_VERSION, 'headers' => array( 'X-ITSM-Probe' => $token ) ) );
		$answer = get_transient( 'itsm_incl_result_' . $token );
		delete_transient( 'itsm_incl_probe' );
		delete_transient( 'itsm_incl_result_' . $token );
		if ( is_wp_error( $res ) || ! in_array( $answer, array( 'yes', 'no' ), true ) ) {
			return null;
		}
		return 'yes' === $answer;
	}

	/** Runs at shutdown of the probed request (hooked in the main file only when the probe header is present). */
	public static function answer_probe() {
		$sent  = isset( $_SERVER['HTTP_X_ITSM_PROBE'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_ITSM_PROBE'] ) ), 0, 64 ) : '';
		$probe = get_transient( 'itsm_incl_probe' );
		if ( '' === $sent || ! is_array( $probe ) || empty( $probe['token'] ) || ! hash_equals( (string) $probe['token'], $sent ) ) {
			return;
		}
		$hit = false;
		foreach ( get_included_files() as $f ) {
			if ( self::real_dir( $f ) === $probe['path'] ) {
				$hit = true;
				break;
			}
		}
		set_transient( 'itsm_incl_result_' . $probe['token'], $hit ? 'yes' : 'no', 120 );
	}

	/** A PHP file of the same plugin/theme folder that names this file in an include/require statement ('' when none). */
	private static function referenced_by( $real ) {
		$name = basename( $real );
		$root = dirname( $real );
		foreach ( array( self::real_dir( ITSM_Utils::plugins_dir() ), self::real_dir( get_theme_root() ), self::real_dir( ITSM_Utils::mu_plugins_dir() ) ) as $base ) {
			if ( 0 === strpos( $real, $base . '/' ) ) {
				// Must-use plugins are loaders in the folder itself; plugins and themes each have their own folder.
				$first = strtok( substr( $real, strlen( $base ) + 1 ), '/' );
				$root  = $base !== self::real_dir( ITSM_Utils::mu_plugins_dir() ) && is_dir( $base . '/' . $first ) ? $base . '/' . $first : $base;
				break;
			}
		}
		$rx = '/\b(?:include|require)(?:_once)?\b[^;]{0,300}' . preg_quote( $name, '/' ) . '/i';
		$n  = 0;
		try {
			$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD );
			foreach ( $it as $f ) {
				$p = wp_normalize_path( $f->getPathname() );
				if ( $p === $real || ! $f->isFile() || $f->getSize() > MB_IN_BYTES || ! preg_match( '/\.(php|phtml|inc)$/i', $p ) ) {
					continue;
				}
				if ( ++$n > 4000 ) {
					break;
				}
				$c = file_get_contents( $p );
				if ( false !== $c && false !== strpos( $c, $name ) && preg_match( $rx, $c ) ) {
					return ITSM_Utils::rel( $p );
				}
			}
		} catch ( Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch -- unreadable folder: the other two checks decide
		}
		return '';
	}

	public static function purge_quarantine( $qid = null ) {
		global $wpdb;
		$rows = $qid ? $wpdb->get_results( $wpdb->prepare( "SELECT id, original_path, stored_name, reason, created_at, encoding, (content IS NOT NULL) AS has_content FROM {$wpdb->prefix}itsm_quarantine WHERE id = %d", $qid ) ) : $wpdb->get_results( "SELECT id, original_path, stored_name, reason, created_at, encoding, (content IS NOT NULL) AS has_content FROM {$wpdb->prefix}itsm_quarantine" ); // phpcs:ignore
		foreach ( $rows as $r ) {
			self::unlink_legacy( $r );
			$wpdb->delete( $wpdb->prefix . 'itsm_quarantine', array( 'id' => $r->id ) );
		}
		return count( $rows );
	}

	/** Quarantine entries whose original is back on disk (restored by hand or by a repair). */
	public static function prune_restored() {
		global $wpdb;
		$n    = 0;
		foreach ( $wpdb->get_results( "SELECT id, original_path, stored_name, reason, created_at, encoding, (content IS NOT NULL) AS has_content FROM {$wpdb->prefix}itsm_quarantine" ) as $r ) { // phpcs:ignore
			if ( ! file_exists( $r->original_path ) ) {
				continue;
			}
			$copy = self::stored_exists( $r ) ? self::stored_content( $r ) : null;
			if ( null === $copy || md5( $copy ) === md5_file( $r->original_path ) ) {
				self::unlink_legacy( $r );
				$wpdb->delete( $wpdb->prefix . 'itsm_quarantine', array( 'id' => $r->id ) );
				$n++;
			}
		}
		return $n;
	}

	public static function quarantine_list() {
		global $wpdb;
		$rows = $wpdb->get_results( "SELECT id, original_path, stored_name, reason, created_at, encoding, (content IS NOT NULL) AS has_content FROM {$wpdb->prefix}itsm_quarantine ORDER BY id DESC LIMIT 500" ); // phpcs:ignore
		foreach ( $rows as $r ) {
			$r->stored_exists   = self::stored_exists( $r );
			$r->original_exists = file_exists( $r->original_path );
			$r->identical       = false;
			if ( $r->stored_exists && $r->original_exists ) {
				$copy          = self::stored_content( $r );
				$r->identical = null !== $copy && md5( $copy ) === md5_file( $r->original_path );
			}
			$pkg = self::package_of( $r->original_path );
			$r->owner = $pkg ? $pkg['name'] : '';
		}
		return $rows;
	}

	/* ----------------------------- Verified writes ----------------------------- */

	/** PHP syntax check without executing anything (tokenizer parse mode). true or an error string. */
	public static function syntax_ok( $code, $path = '' ) {
		if ( $path && ! preg_match( '/\.(php|phtml|inc|php\d)$/i', $path ) ) {
			return true;
		}
		if ( ! function_exists( 'token_get_all' ) ) {
			return true;
		}
		try {
			token_get_all( $code, TOKEN_PARSE );
		} catch ( ParseError $e ) {
			return $e->getMessage() . ' (line ' . $e->getLine() . ')';
		} catch ( Throwable $e ) { // phpcs:ignore
			return true;
		}
		return true;
	}

	/* ----------------------------- Reinstall through WordPress ----------------------------- */

	/** Puts a file right by reinstalling the package it belongs to (WordPress, a plugin or a theme). */
	public static function repair_path( $path, $reason = 'repair' ) {
		$pkg = self::package_of( $path );
		if ( ! $pkg ) {
			return new WP_Error( 'itsm_nopkg', __( 'This file does not belong to WordPress or to an installed plugin or theme, so there is no original to reinstall. Download the cleaned copy instead, or delete the file if nothing needs it.', 'itsmalicious' ) );
		}
		return self::reinstall( $pkg['kind'], $pkg['slug'] );
	}

	/** Repair using issue data (keeps backwards compatibility with scan issues). */
	public static function repair( array $data ) {
		if ( ! empty( $data['path'] ) ) {
			return self::repair_path( $data['path'], 'before repair' );
		}
		return new WP_Error( 'itsm_args', __( 'Missing repair information.', 'itsmalicious' ) );
	}

	/**
	 * Reinstalls WordPress, a plugin or a theme at the version that is installed, through WordPress's own
	 * upgrader. WordPress downloads the official package from WordPress.org and replaces the files; settings
	 * and content stay. Each package is reinstalled once per request. Returns true or WP_Error.
	 */
	public static function reinstall( $kind, $slug ) {
		static $done = array();
		$key = $kind . ':' . $slug;
		if ( isset( $done[ $key ] ) ) {
			return $done[ $key ];
		}
		if ( ! current_user_can( 'core' === $kind ? 'update_core' : ( 'theme' === $kind ? 'install_themes' : 'install_plugins' ) ) ) {
			return new WP_Error( 'itsm_cap', __( 'Your account is not allowed to install or update software on this site.', 'itsmalicious' ) );
		}
		if ( ! ITSM_Updates::can_write() ) {
			return new WP_Error( 'itsm_fs', __( 'WordPress cannot replace files on this server without FTP details. Open Dashboard › Updates and use "Re-install" there (WordPress will ask for the details), or reinstall the plugin or theme from its own screen.', 'itsmalicious' ) );
		}
		if ( 'core' === $kind ) {
			$r = self::reinstall_core();
		} elseif ( 'theme' === $kind ) {
			$r = self::reinstall_theme( $slug );
		} else {
			$r = self::reinstall_plugin( $slug );
		}
		$done[ $key ] = $r;
		return $r;
	}

	/** One of WordPress's own upgraders (Core_Upgrader, Plugin_Upgrader, Theme_Upgrader) with a silent skin. */
	private static function upgrader( $class ) {
		if ( ! class_exists( 'WP_Upgrader' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		}
		return new $class( new Automatic_Upgrader_Skin() );
	}

	/** Reinstall the installed WordPress release (the "Re-install" action of Dashboard › Updates). */
	private static function reinstall_core() {
		wp_version_check();
		$version = ITSM_Updates::core_version();
		$locale  = get_locale();
		if ( ! function_exists( 'find_core_update' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		$offer = find_core_update( $version, $locale );
		if ( ! $offer ) {
			if ( 'en_US' !== $locale ) {
				return new WP_Error( 'itsm_core', __( 'WordPress.org no longer offers this release in your language. Update WordPress from Dashboard › Updates: that replaces every core file with the official one.', 'itsmalicious' ) );
			}
			// An older release: WordPress.org keeps serving its official package.
			$full  = 'https://downloads.wordpress.org/release/wordpress-' . rawurlencode( $version ) . '.zip';
			$offer = (object) array(
				'response'        => 'reinstall',
				'download'        => $full,
				'locale'          => 'en_US',
				'current'         => $version,
				'version'         => $version,
				'packages'        => (object) array( 'full' => $full, 'no_content' => 'https://downloads.wordpress.org/release/wordpress-' . rawurlencode( $version ) . '-no-content.zip', 'new_bundled' => '', 'partial' => '', 'rollback' => '' ),
				'new_bundled'     => '',
				'partial_version' => '',
			);
		}
		$offer->response = 'reinstall';
		$upgrader        = self::upgrader( 'Core_Upgrader' );
		$result          = $upgrader->upgrade( $offer, array( 'allow_relaxed_file_ownership' => true ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( ! $result ) {
			return new WP_Error( 'itsm_install', __( 'WordPress could not be reinstalled. Try "Re-install" on Dashboard › Updates.', 'itsmalicious' ) );
		}
		delete_transient( 'itsm_core_checksums' );
		ITSM_Utils::log( 'core_reinstalled', $version );
		return true;
	}

	/** Reinstall a WordPress.org theme at its installed version (the theme's settings stay). */
	private static function reinstall_theme( $slug ) {
		$theme = wp_get_theme( $slug );
		if ( ! $theme->exists() || ! $theme->get( 'Version' ) ) {
			return new WP_Error( 'itsm_nf', __( 'Theme not found.', 'itsmalicious' ) );
		}
		if ( null === ITSM_Reference::wporg_state( 'theme', $slug ) ) {
			return self::wporg_unreachable();
		}
		if ( ! ITSM_Reference::is_wporg( 'theme', $slug ) ) {
			return new WP_Error( 'itsm_api', __( 'This theme is not available on WordPress.org, so WordPress cannot reinstall it. Upload the theme zip from its vendor under Appearance › Themes › Add New › Upload Theme; WordPress then replaces the installed copy.', 'itsmalicious' ) );
		}
		$version  = (string) $theme->get( 'Version' );
		$upgrader = self::upgrader( 'Theme_Upgrader' );
		$result   = $upgrader->install( 'https://downloads.wordpress.org/theme/' . rawurlencode( $slug ) . '.' . rawurlencode( $version ) . '.zip', array( 'overwrite_package' => true ) );
		if ( is_wp_error( $result ) || ! $result ) {
			return is_wp_error( $result ) ? $result : new WP_Error( 'itsm_install', __( 'Reinstall failed.', 'itsmalicious' ) );
		}
		ITSM_Utils::log( 'theme_reinstalled', $slug . ' ' . $version );
		return true;
	}

	/**
	 * Fix a whole plugin or theme: WordPress reinstalls the installed version, which replaces every file
	 * of the package and drops files that are not part of it. Copies of the modified and extra code files
	 * are kept in Quarantine first, as evidence. Settings are untouched. Returns summary|WP_Error.
	 */
	public static function fix_package( $kind, $slug ) {
		$version = '';
		$base    = '';
		if ( 'plugin' === $kind ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( get_plugins() as $file => $d ) {
				if ( dirname( $file ) === $slug ) {
					$version = $d['Version'];
					$base    = ITSM_Utils::plugins_dir() . '/' . $slug;
				}
			}
		} else {
			$t = wp_get_theme( $slug );
			if ( $t->exists() ) {
				$version = $t->get( 'Version' );
				$base    = $t->get_stylesheet_directory();
			}
		}
		if ( ! $base ) {
			return new WP_Error( 'itsm_nf', __( 'Package not found.', 'itsmalicious' ) );
		}
		if ( null === ITSM_Reference::wporg_state( $kind, $slug ) ) {
			return self::wporg_unreachable();
		}
		if ( ! ITSM_Reference::is_wporg( $kind, $slug ) ) {
			return new WP_Error( 'itsm_noref', 'theme' === $kind ? __( 'This theme is not available on WordPress.org. Upload its original zip under Appearance › Themes › Add New › Upload Theme; WordPress then replaces the installed copy.', 'itsmalicious' ) : __( 'This plugin is not available on WordPress.org. Upload its original zip under Plugins › Add New › Upload Plugin; WordPress then replaces the installed copy.', 'itsmalicious' ) );
		}
		$out = array( 'repaired' => 0, 'restored' => 0, 'removed' => 0, 'failed' => array(), 'source' => 'WordPress.org' );
		$v   = ITSM_Reference::verify( $kind, $slug, $version, $base );
		if ( $v ) {
			$out['repaired'] = count( $v['modified'] );
			$out['restored'] = count( $v['missing'] );
			$kept            = 0;
			foreach ( array_merge( $v['modified'], $v['unknown'] ) as $rel ) {
				$is_code = preg_match( '/\.(php|phtml|php\d|phar|pht|shtml|cgi|pl|py|sh|suspected|js|htaccess)$/i', $rel ) || '.htaccess' === basename( $rel );
				if ( in_array( $rel, $v['unknown'], true ) && $is_code ) {
					$out['removed']++;
				}
				if ( $is_code && $kept < 200 && is_file( $base . '/' . $rel ) && ! is_wp_error( self::backup( $base . '/' . $rel, 'before reinstalling ' . $kind . ' ' . $slug . ' ' . $version ) ) ) {
					$kept++;
				}
			}
		}
		$r = self::reinstall( $kind, $slug );
		if ( is_wp_error( $r ) ) {
			return $r;
		}
		ITSM_Utils::log( 'fix_package', "$kind $slug: " . wp_json_encode( $out ) );
		return $out;
	}

	/* ----------------------------- Surgical cleaning ----------------------------- */

	/**
	 * Prepares a cleaned copy of a file that has no original (custom theme, mu-plugin, wp-config…): the
	 * injected code is taken out and the rest is kept. Nothing is written; the administrator downloads the
	 * result and replaces the file themselves. Tries, in order: a prepended PHP block, an appended PHP/JS
	 * block, the single statement/line that matched. Each candidate must pass the syntax gate and no longer
	 * match any signature. Returns array( how, content, name ) or WP_Error.
	 */
	/**
	 * Does this file hold the site's secrets (wp-config.php, or any file defining the authentication keys,
	 * salts or the database password)? Such a file is never sent to the browser, not even cleaned.
	 */
	public static function holds_secrets( $path, $code = null ) {
		if ( 'wp-config.php' === strtolower( basename( (string) $path ) ) ) {
			return true;
		}
		if ( null === $code ) {
			$code = is_readable( $path ) ? (string) file_get_contents( $path, false, null, 0, 1048576 ) : '';
		}
		return (bool) preg_match( '/define\s*\(\s*[\'"](?:AUTH_KEY|SECURE_AUTH_KEY|LOGGED_IN_KEY|NONCE_KEY|AUTH_SALT|SECURE_AUTH_SALT|LOGGED_IN_SALT|NONCE_SALT|DB_PASSWORD)[\'"]/i', (string) $code );
	}

	public static function surgical_clean( $path ) {
		$real = self::safe_path( $path );
		if ( ! $real ) {
			return new WP_Error( 'itsm_path', __( 'Refusing to touch a path outside the WordPress installation.', 'itsmalicious' ) );
		}
		$code = file_get_contents( $real );
		if ( false === $code || '' === $code ) {
			return new WP_Error( 'itsm_empty', __( 'File is empty.', 'itsmalicious' ) );
		}
		$matches = self::signature_matches( $code, $real );
		if ( ! $matches ) {
			return new WP_Error( 'itsm_nomatch', __( 'No malware signature matches this file any more; nothing to remove.', 'itsmalicious' ) );
		}
		if ( self::holds_secrets( $real, $code ) ) {
			$lines = array();
			foreach ( $matches as $m ) {
				$lines[] = substr_count( substr( $code, 0, (int) $m[0] ), "\n" ) + 1;
			}
			$lines = array_unique( $lines );
			sort( $lines );
			return new WP_Error(
				'itsm_secrets',
				/* translators: 1: file name, 2: line numbers */
				sprintf( __( '%1$s holds your database password and security keys, so it is never offered as a download. Open it with your hosting file manager or FTP client and remove the injected code on line(s) %2$s, then run a new scan.', 'itsmalicious' ), basename( $real ), implode( ', ', $lines ) )
			);
		}
		$is_php = (bool) preg_match( '/\.(php|phtml|inc|php\d)$/i', $real );
		$cands  = array();
		$len    = strlen( $code );

		// A. Prepended block: an opening PHP tag plus code (closed, or running up to the next opening tag) at the very top.
		if ( $is_php && preg_match( '/\A\s*<\?(?:php)?\b.*?(?:\?>\s*|(?=<\?(?:php)?\b))/is', $code, $m ) && strlen( $m[0] ) < $len ) {
			if ( self::range_has_match( 0, strlen( $m[0] ), $matches ) ) {
				$rest = substr( $code, strlen( $m[0] ) );
				$cands[] = array( 'prepended block', ltrim( $rest, "\r\n" ) );
			}
		}
		// B. Appended block: from the last opening PHP tag (PHP) or the start of the matched line (JS/other) to EOF.
		$first = $matches[0][0];
		if ( $is_php ) {
			$pos = strripos( $code, '<?php' );
			if ( false !== $pos && $pos > 0 && $pos <= $first && self::range_has_match( $pos, $len, $matches ) ) {
				$cands[] = array( 'appended block', rtrim( substr( $code, 0, $pos ) ) . "\n" );
			}
		} else {
			$line_start = ( $p = strrpos( substr( $code, 0, $first ), "\n" ) ) === false ? 0 : $p + 1;
			if ( $line_start > 0 && ! self::range_has_match( 0, $line_start, $matches ) ) {
				$cands[] = array( 'appended block', rtrim( substr( $code, 0, $line_start ) ) . "\n" );
			}
		}
		// C. Statement / line removal for every match (works from the end so offsets stay valid).
		$c = $code;
		foreach ( array_reverse( $matches ) as $m ) {
			list( $s, $e ) = $m;
			if ( $e > strlen( $c ) || $s < 0 ) {
				continue;
			}
			if ( $is_php ) {
				$start = max( (int) strrpos( substr( $c, 0, $s ), ';' ), (int) strrpos( substr( $c, 0, $s ), '{' ), (int) strrpos( substr( $c, 0, $s ), '}' ), (int) strripos( substr( $c, 0, $s ), '<?php' ) );
				if ( false !== stripos( substr( $c, $start, 5 ), '<?php' ) ) {
					$start += 5;
				} elseif ( $start > 0 ) {
					$start += 1;
				}
				$end = strpos( $c, ';', $e );
				$end = false === $end ? $e : $end + 1;
				// If the statement sits alone in its own PHP island (open tag, statement, close tag), drop the whole island.
				$island_s = strripos( substr( $c, 0, $start ), '<?php' );
				$island_e = strpos( $c, '?>', $end );
				if ( false !== $island_s && false !== $island_e && '' === trim( substr( $c, $island_s + 5, $start - $island_s - 5 ) ) && '' === trim( substr( $c, $end, $island_e - $end ) ) ) {
					$start = $island_s;
					$end   = $island_e + 2;
				}
			} else {
				$start = ( $p = strrpos( substr( $c, 0, $s ), "\n" ) ) === false ? 0 : $p + 1;
				$end   = ( $p = strpos( $c, "\n", $e ) ) === false ? strlen( $c ) : $p + 1;
			}
			$c = substr( $c, 0, $start ) . substr( $c, $end );
		}
		$cands[] = array( 'statement', preg_replace( "/\n{3,}/", "\n\n", $c ) );

		foreach ( $cands as $cand ) {
			list( $how, $new ) = $cand;
			if ( self::is_effectively_empty( $new, $is_php ) ) {
				continue; // the "clean" result would be an empty file: the whole file is malicious
			}
			if ( true !== self::syntax_ok( $new, $real ) ) {
				continue;
			}
			if ( self::signature_matches( $new, $real ) ) {
				continue;
			}
			return array( 'how' => $how, 'content' => $new, 'name' => basename( $real ) );
		}
		return new WP_Error( 'itsm_whole', __( 'The malicious code could not be separated from legitimate code (or the whole file is malicious). If nothing needs the file, delete it; a copy is kept in Quarantine.', 'itsmalicious' ) );
	}

	/** True when nothing but PHP tags, whitespace and comments would remain. */
	private static function is_effectively_empty( $code, $is_php ) {
		$t = $code;
		if ( $is_php ) {
			$t = preg_replace( '/<\?(?:php)?|\?>/i', ' ', $t );
			$t = preg_replace( '#/\*.*?\*/|//[^\n]*|\#[^\n]*#s', ' ', $t );
		}
		return '' === trim( $t );
	}

	private static function range_has_match( $start, $end, array $matches ) {
		foreach ( $matches as $m ) {
			if ( $m[0] >= $start && $m[1] <= $end ) {
				return true;
			}
		}
		return false;
	}

	/** All critical/high signature match ranges in content, sorted by offset. */
	public static function signature_matches( $code, $path ) {
		$out  = array();
		$name = basename( $path );
		foreach ( ITSM_Signatures::file_signatures() as $sig ) {
			if ( ! empty( $sig['high_sensitivity'] ) || ! empty( $sig['uploads_only'] ) || ! empty( $sig['binary'] ) ) {
				continue;
			}
			if ( ! empty( $sig['htaccess'] ) && '.htaccess' !== $name ) {
				continue;
			}
			if ( ! in_array( $sig['sev'], array( 'critical', 'high' ), true ) ) {
				continue;
			}
			if ( preg_match_all( $sig['rx'], $code, $m, PREG_OFFSET_CAPTURE ) ) {
				foreach ( $m[0] as $hit ) {
					$out[] = array( $hit[1], $hit[1] + strlen( $hit[0] ) );
				}
			}
		}
		foreach ( ITSM_Signatures::malicious_url_patterns() as $rx ) {
			if ( preg_match_all( $rx, $code, $m, PREG_OFFSET_CAPTURE ) ) {
				foreach ( $m[0] as $hit ) {
					$out[] = array( $hit[1], $hit[1] + strlen( $hit[0] ) );
				}
			}
		}
		usort( $out, function ( $a, $b ) { return $a[0] - $b[0]; } );
		// Merge overlapping / adjacent ranges so each injected statement is handled once.
		$merged = array();
		foreach ( $out as $r ) {
			$n = count( $merged );
			if ( $n && $r[0] <= $merged[ $n - 1 ][1] ) {
				$merged[ $n - 1 ][1] = max( $merged[ $n - 1 ][1], $r[1] );
			} else {
				$merged[] = $r;
			}
		}
		return $merged;
	}

	/* ----------------------------- Content & users ----------------------------- */

	public static function clean_post( $post_id ) {
		$post = get_post( $post_id );
		if ( ! $post ) {
			return new WP_Error( 'itsm_nf', __( 'Post not found.', 'itsmalicious' ) );
		}
		$c = $post->post_content;
		update_post_meta( $post_id, '_itsm_content_backup_' . time(), $c );
		$c = preg_replace( '/<script\b[^>]*>.*?<\/script>/is', '', $c );
		$c = preg_replace( '/<iframe\b[^>]*>.*?<\/iframe>/is', '', $c );
		$c = preg_replace( '/<(div|span|p)[^>]+style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px)[^"\']*["\'][^>]*>.*?<\/\1>/is', '', $c );
		foreach ( ITSM_Signatures::malicious_url_patterns() as $rx ) {
			$c = preg_replace( '/<a\b[^>]*href\s*=\s*["\']' . substr( $rx, 1, -2 ) . '["\'][^>]*>.*?<\/a>/is', '', $c );
			$c = preg_replace( $rx, '', $c );
		}
		wp_update_post( array( 'ID' => $post_id, 'post_content' => $c ) );
		ITSM_Utils::log( 'clean_post', (string) $post_id );
		return true;
	}

	/** WordPress.org gave no usable answer about a package: nothing is known, so nothing is claimed and nothing is changed. */
	private static function wporg_unreachable() {
		return new WP_Error( 'itsm_api_unreachable', __( 'WordPress.org could not be reached to check this package (timeout or service error), so nothing was changed. Try again in a few minutes.', 'itsmalicious' ) );
	}

	/** Reinstall a WordPress.org plugin at its installed version through Plugin_Upgrader (settings kept). */
	public static function reinstall_plugin( $slug ) {
		$file    = '';
		$version = '';
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $f => $d ) {
			if ( dirname( $f ) === $slug ) {
				$file    = $f;
				$version = $d['Version'];
				break;
			}
		}
		if ( ! $file ) {
			return new WP_Error( 'itsm_nf', __( 'Plugin not found.', 'itsmalicious' ) );
		}
		if ( ! function_exists( 'plugins_api' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin-install.php';
		}
		if ( null === ITSM_Reference::wporg_state( 'plugin', $slug ) ) {
			return self::wporg_unreachable();
		}
		$api = ITSM_Reference::is_wporg( 'plugin', $slug ) ? plugins_api( 'plugin_information', array( 'slug' => $slug, 'fields' => array( 'versions' => true, 'sections' => false ) ) ) : new WP_Error( 'itsm_api', 'not on wordpress.org' );
		if ( is_wp_error( $api ) && 'itsm_api' !== $api->get_error_code() && false === stripos( $api->get_error_message(), 'not found' ) ) {
			return self::wporg_unreachable(); // the directory did not answer: that is not 'not hosted there'
		}
		if ( is_wp_error( $api ) ) {
			return new WP_Error( 'itsm_api', __( 'This plugin is not available on WordPress.org, so WordPress cannot reinstall it. Upload the plugin zip from its vendor under Plugins › Add New › Upload Plugin; WordPress then replaces the installed copy.', 'itsmalicious' ) );
		}
		$link       = isset( $api->versions[ $version ] ) ? $api->versions[ $version ] : 'https://downloads.wordpress.org/plugin/' . rawurlencode( $slug ) . '.' . rawurlencode( $version ) . '.zip';
		$was_active = is_plugin_active( $file );
		$upgrader   = self::upgrader( 'Plugin_Upgrader' );
		$result     = $upgrader->install( $link, array( 'overwrite_package' => true ) );
		if ( is_wp_error( $result ) || ! $result ) {
			return is_wp_error( $result ) ? $result : new WP_Error( 'itsm_install', __( 'Reinstall failed.', 'itsmalicious' ) );
		}
		if ( $was_active ) {
			activate_plugin( $file );
		}
		ITSM_Utils::log( 'plugin_reinstalled', $slug . ' ' . $version );
		return true;
	}
}
