<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- This class lists, dumps and drops whole tables that removed plugins left behind. WordPress has no API for that: table metadata is read from SHOW TABLE STATUS, every table is written to a compressed dump that is verified row by row before the DROP, and the dump can be restored from the same screen.

/**
 * Database tables left behind by removed or inactive plugins.
 *
 * inventory() lists every table of this install that is not a WordPress core table and not one of
 * this plugin's own tables, and says who owns it: a well-known map of table names to plugin slugs
 * first, then a scan of every installed plugin, must-use plugin and theme for the table name in its
 * PHP source. A table is offered for removal ("orphan") only when nobody installed refers to it.
 * Tables of an inactive plugin are never offered: reactivate or delete that plugin first.
 *
 * Nothing is dropped without a verified backup: drop() writes the table to
 * ITSM_DATA_DIR/backups/tables/<table>-<Ymd-His>.json.gz (rows as JSON data, never SQL or code), reopens the dump, counts
 * the rows against the live table and only then runs DROP TABLE. restore() replays the dump.
 */
class ITSM_DB_Tables {

	const OPTION    = 'itsm_table_backups';
	const TRANSIENT = 'itsm_table_owners';
	const MAX_BYTES = 536870912; // 512 MB: larger tables are left to a proper database tool
	const BATCH     = 500;
	const END       = '#itsm-end';
	const EXT       = '.json.gz';
	const FILE_MAX  = 2097152; // read at most 2 MB of one source file when looking for table names

	/**
	 * Well-known table name patterns (without the WordPress prefix) and the plugin that creates them.
	 * Most specific pattern first: `wc_comments_*` (wpDiscuz) must win over `wc_*` (WooCommerce).
	 * slug: folder name(s) the plugin is installed under, alternatives separated by "|".
	 * kind "shared": a library several plugins bundle (Action Scheduler): listed, never offered for removal.
	 */
	private static $known = array(
		'wc_comments_*'     => array( 'slug' => 'wpdiscuz', 'name' => 'wpDiscuz' ),
		'wc_*'              => array( 'slug' => 'woocommerce', 'name' => 'WooCommerce' ),
		'woocommerce_*'     => array( 'slug' => 'woocommerce', 'name' => 'WooCommerce' ),
		'actionscheduler_*' => array( 'slug' => 'woocommerce|action-scheduler', 'name' => 'Action Scheduler', 'kind' => 'shared' ),
		'yoast_*'           => array( 'slug' => 'wordpress-seo|wordpress-seo-premium', 'name' => 'Yoast SEO' ),
		'wf*'               => array( 'slug' => 'wordfence', 'name' => 'Wordfence' ),
		'e_events'          => array( 'slug' => 'elementor', 'name' => 'Elementor' ),
		'e_submissions*'    => array( 'slug' => 'elementor-pro|elementor', 'name' => 'Elementor Pro' ),
		'e_notes*'          => array( 'slug' => 'elementor-pro|elementor', 'name' => 'Elementor Pro' ),
		'wpforms_*'         => array( 'slug' => 'wpforms-lite|wpforms', 'name' => 'WPForms' ),
		'cf7_*'             => array( 'slug' => 'flamingo|contact-form-7', 'name' => 'Flamingo (Contact Form 7)' ),
		'gf_*'              => array( 'slug' => 'gravityforms', 'name' => 'Gravity Forms' ),
		'rg_*'              => array( 'slug' => 'gravityforms', 'name' => 'Gravity Forms' ),
		'redirection_*'     => array( 'slug' => 'redirection', 'name' => 'Redirection' ),
		'rank_math_*'       => array( 'slug' => 'seo-by-rank-math|seo-by-rank-math-pro', 'name' => 'Rank Math SEO' ),
		'icl_*'             => array( 'slug' => 'sitepress-multilingual-cms', 'name' => 'WPML' ),
		'wpr_*'             => array( 'slug' => 'wp-rocket', 'name' => 'WP Rocket' ),
		'litespeed_*'       => array( 'slug' => 'litespeed-cache', 'name' => 'LiteSpeed Cache' ),
		'updraft*'          => array( 'slug' => 'updraftplus', 'name' => 'UpdraftPlus' ),
		'mailpoet_*'        => array( 'slug' => 'mailpoet', 'name' => 'MailPoet' ),
		'nf3_*'             => array( 'slug' => 'ninja-forms', 'name' => 'Ninja Forms' ),
		'nf_*'              => array( 'slug' => 'ninja-forms', 'name' => 'Ninja Forms' ),
		'tec_*'             => array( 'slug' => 'the-events-calendar|event-tickets', 'name' => 'The Events Calendar' ),
		'learndash_*'       => array( 'slug' => 'sfwd-lms', 'name' => 'LearnDash' ),
		'jetpack_*'         => array( 'slug' => 'jetpack', 'name' => 'Jetpack' ),
		'sucuri_*'          => array( 'slug' => 'sucuri-scanner', 'name' => 'Sucuri Security' ),
		'aioseo_*'          => array( 'slug' => 'all-in-one-seo-pack|all-in-one-seo-pack-pro', 'name' => 'All in One SEO' ),
		'wpmailsmtp_*'      => array( 'slug' => 'wp-mail-smtp|wp-mail-smtp-pro', 'name' => 'WP Mail SMTP' ),
		'smush_*'           => array( 'slug' => 'wp-smushit|wp-smush-pro', 'name' => 'Smush' ),
	);

	/* ------------------------------------------------------------------ Inventory */

	/**
	 * Every table of this install that is not core and not ours, with its owner and whether it is orphaned.
	 *
	 * @param bool $refresh Forget the cached owner map and scan plugin sources again.
	 * @return array[] rows: name, suffix, rows, size_bytes, engine, updated, owner{kind,name,slug,status}, orphan, reason
	 */
	public static function inventory( $refresh = false ) {
		global $wpdb;
		if ( $refresh ) {
			self::forget_owners();
		}
		$prefixes = self::prefixes();
		$base     = end( $prefixes ); // shortest: the base prefix
		$status   = $wpdb->get_results( $wpdb->prepare( 'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like( $base ) . '%' ), ARRAY_A );
		if ( ! is_array( $status ) ) {
			return array();
		}
		$core = self::core_tables();
		$list = array();
		foreach ( $status as $t ) {
			$name = isset( $t['Name'] ) ? (string) $t['Name'] : '';
			if ( '' === $name || ! preg_match( '/^[A-Za-z0-9_]+$/', $name ) ) {
				continue;
			}
			$suffix = self::suffix( $name, $prefixes );
			if ( null === $suffix || 0 === strpos( $suffix, 'itsm_' ) || isset( $core[ $name ] ) ) {
				continue; // another install's table, one of ours, or WordPress core
			}
			$list[ $name ] = array(
				'name'       => $name,
				'suffix'     => $suffix,
				'rows'       => isset( $t['Rows'] ) ? (int) $t['Rows'] : 0,
				'size_bytes' => ( isset( $t['Data_length'] ) ? (int) $t['Data_length'] : 0 ) + ( isset( $t['Index_length'] ) ? (int) $t['Index_length'] : 0 ),
				'engine'     => isset( $t['Engine'] ) ? (string) $t['Engine'] : '',
				'updated'    => ! empty( $t['Update_time'] ) ? (string) $t['Update_time'] : null,
				'owner'      => null, // attributed below
				'orphan'     => false,
				'reason'     => '',
			);
			if ( ! is_multisite() && preg_match( '/^\d+_/', $suffix ) ) {
				$list[ $name ]['owner']  = array( 'kind' => 'unknown', 'name' => '', 'slug' => '', 'status' => 'active' );
				$list[ $name ]['reason'] = __( 'Looks like a table of another WordPress site that shares this database; left alone.', 'itsmalicious' );
			}
		}
		$pending = array();
		foreach ( $list as $name => $row ) {
			if ( null === $row['owner'] ) {
				$pending[ $row['suffix'] ] = true;
			}
		}
		$owners = self::owners( array_keys( $pending ) );
		foreach ( $list as $name => $row ) {
			if ( null === $row['owner'] ) {
				$list[ $name ] = array_merge( $row, $owners[ $row['suffix'] ] );
			}
		}
		return array_values( $list );
	}

	/** Attribution for a list of table suffixes: suffix => array( owner, orphan, reason ). */
	public static function owners( array $suffixes ) {
		$refs = self::references( $suffixes );
		$out  = array();
		foreach ( $suffixes as $suffix ) {
			$out[ $suffix ] = self::attribute( $suffix, isset( $refs[ $suffix ] ) ? $refs[ $suffix ] : array() );
		}
		return $out;
	}

	public static function forget_owners() {
		delete_transient( self::TRANSIENT );
	}

	/** The well-known entry a suffix matches, or null. */
	public static function known( $suffix ) {
		foreach ( self::$known as $pattern => $owner ) {
			if ( self::wild( $pattern, $suffix ) ) {
				return $owner + array( 'kind' => 'plugin', 'pattern' => $pattern );
			}
		}
		return null;
	}

	private static function wild( $pattern, $subject ) {
		$re = '/^' . str_replace( '\*', '.*', preg_quote( $pattern, '/' ) ) . '$/i';
		return 1 === preg_match( $re, $subject );
	}

	/** Decide owner / orphan / reason for one suffix given the targets whose source refers to it. */
	private static function attribute( $suffix, array $refs ) {
		$known = self::known( $suffix );
		$ref   = self::best_ref( $refs );
		if ( $known && 'shared' === $known['kind'] ) {
			$inst = self::installed( $known['slug'] );
			return array(
				'owner'  => array( 'kind' => 'shared', 'name' => $known['name'], 'slug' => $inst ? $inst['slug'] : '', 'status' => $inst ? $inst['status'] : 'active' ),
				'orphan' => false,
				/* translators: %s: library name (Action Scheduler) */
				'reason' => sprintf( __( 'Shared by several plugins (%s); never removed.', 'itsmalicious' ), $known['name'] ),
			);
		}
		if ( $known ) {
			$inst = self::installed( $known['slug'] );
			if ( $inst ) {
				return self::owned( $inst );
			}
			if ( $ref ) {
				return self::owned( $ref );
			}
			return array(
				'owner'  => array( 'kind' => 'plugin', 'name' => $known['name'], 'slug' => strtok( $known['slug'], '|' ), 'status' => 'not installed' ),
				'orphan' => true,
				/* translators: %s: plugin name */
				'reason' => sprintf( __( '%s is no longer installed; this table was left behind.', 'itsmalicious' ), $known['name'] ),
			);
		}
		if ( $ref ) {
			return self::owned( $ref );
		}
		return array(
			'owner'  => array( 'kind' => 'unknown', 'name' => '', 'slug' => '', 'status' => 'not installed' ),
			'orphan' => true,
			'reason' => __( 'No installed plugin or theme refers to this table.', 'itsmalicious' ),
		);
	}

	/** Owner row for an installed plugin/theme that uses the table. Inactive owners are never orphans. */
	private static function owned( array $t ) {
		$owner = array( 'kind' => $t['kind'], 'name' => $t['name'], 'slug' => $t['slug'], 'status' => $t['status'] );
		if ( 'inactive' === $t['status'] ) {
			/* translators: %s: plugin or theme name */
			return array( 'owner' => $owner, 'orphan' => false, 'reason' => sprintf( __( 'Belongs to %s, which is inactive. Reactivate or delete that plugin first.', 'itsmalicious' ), $t['name'] ) );
		}
		/* translators: %s: plugin or theme name */
		return array( 'owner' => $owner, 'orphan' => false, 'reason' => sprintf( __( 'Used by %s.', 'itsmalicious' ), $t['name'] ) );
	}

	/** Prefer an active plugin, then any active target, then whatever referenced the table. */
	private static function best_ref( array $refs ) {
		if ( ! $refs ) {
			return null;
		}
		usort( $refs, function ( $a, $b ) {
			$sa = ( 'active' === $a['status'] ? 0 : 2 ) + ( 'plugin' === $a['kind'] ? 0 : 1 );
			$sb = ( 'active' === $b['status'] ? 0 : 2 ) + ( 'plugin' === $b['kind'] ? 0 : 1 );
			return $sa - $sb;
		} );
		return $refs[0];
	}

	/* ------------------------------------------------------------------ Installed code */

	/** Every installed plugin, must-use plugin and theme: slug => array( kind, slug, name, status, path ). */
	public static function targets() {
		static $targets = null;
		if ( null !== $targets ) {
			return $targets;
		}
		$targets = array();
		$plugins_dir = ITSM_Utils::plugins_dir();
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( (array) get_plugins() as $file => $data ) {
			$slug   = false === strpos( $file, '/' ) ? preg_replace( '/\.php$/', '', $file ) : dirname( $file );
			$active = is_plugin_active( $file ) || ( is_multisite() && is_plugin_active_for_network( $file ) );
			if ( isset( $targets[ 'plugin:' . $slug ] ) && 'active' === $targets[ 'plugin:' . $slug ]['status'] ) {
				continue; // a folder with several plugin files: keep the active one
			}
			$targets[ 'plugin:' . $slug ] = array(
				'kind'   => 'plugin',
				'slug'   => $slug,
				'name'   => ! empty( $data['Name'] ) ? $data['Name'] : $slug,
				'status' => $active ? 'active' : 'inactive',
				'path'   => $plugins_dir . '/' . ( false === strpos( $file, '/' ) ? $file : $slug ),
			);
		}
		if ( function_exists( 'wp_get_mu_plugins' ) ) {
			foreach ( (array) wp_get_mu_plugins() as $file ) {
				$slug = preg_replace( '/\.php$/', '', basename( $file ) );
				$targets[ 'mu:' . $slug ] = array( 'kind' => 'plugin', 'slug' => $slug, 'name' => $slug . ' (must-use)', 'status' => 'active', 'path' => ITSM_Utils::mu_plugins_dir() );
			}
		}
		if ( function_exists( 'wp_get_themes' ) ) {
			$active = array( get_stylesheet(), get_template() );
			foreach ( (array) wp_get_themes() as $slug => $theme ) {
				$name                        = is_object( $theme ) && method_exists( $theme, 'get' ) ? (string) $theme->get( 'Name' ) : (string) $slug;
				$dir                         = is_object( $theme ) && method_exists( $theme, 'get_stylesheet_directory' ) ? $theme->get_stylesheet_directory() : get_theme_root() . '/' . $slug;
				$targets[ 'theme:' . $slug ] = array( 'kind' => 'theme', 'slug' => (string) $slug, 'name' => $name ? $name : (string) $slug, 'status' => in_array( $slug, $active, true ) ? 'active' : 'inactive', 'path' => $dir );
			}
		}
		return $targets;
	}

	/** Installed target for one of the "|"-separated slugs of a well-known entry (active one preferred). */
	private static function installed( $slugs ) {
		$found = null;
		foreach ( explode( '|', $slugs ) as $slug ) {
			foreach ( self::targets() as $t ) {
				if ( $t['slug'] === $slug ) {
					if ( 'active' === $t['status'] ) {
						return $t;
					}
					$found = $found ? $found : $t;
				}
			}
		}
		return $found;
	}

	/**
	 * Which installed plugins/themes mention each suffix in their PHP source. Cached 12 h in a transient;
	 * the cache is rebuilt whenever it does not cover every suffix asked for. Only kind/slug are cached:
	 * active/inactive is always read live.
	 */
	private static function references( array $suffixes ) {
		if ( ! $suffixes ) {
			return array();
		}
		$cache = get_transient( self::TRANSIENT );
		if ( ! is_array( $cache ) || empty( $cache['scanned'] ) || array_diff( $suffixes, (array) $cache['scanned'] ) ) {
			$cache = array( 'scanned' => $suffixes, 'refs' => self::scan_sources( $suffixes ), 'at' => time() );
			set_transient( self::TRANSIENT, $cache, 12 * HOUR_IN_SECONDS );
		}
		$targets = self::targets();
		$out     = array();
		foreach ( (array) $cache['refs'] as $suffix => $keys ) {
			foreach ( (array) $keys as $key ) {
				if ( isset( $targets[ $key ] ) ) {
					$out[ $suffix ][] = $targets[ $key ];
				}
			}
		}
		return $out;
	}

	/** Scan the PHP files of every target for the table suffixes. Returns suffix => list of target keys. */
	public static function scan_sources( array $suffixes ) {
		$needles = array();
		foreach ( $suffixes as $s ) {
			$needles[ $s ] = array( "'$s'", "\"$s\"", "}$s", "prefix . '$s", "prefix . \"$s", "prefix.'$s", "prefix.\"$s" );
		}
		$refs = array();
		foreach ( self::targets() as $key => $t ) {
			$left = $needles; // suffixes this target has not been matched to yet
			foreach ( self::php_files( $t['path'] ) as $file ) {
				$text = @file_get_contents( $file, false, null, 0, self::FILE_MAX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable file: skip
				if ( ! is_string( $text ) || '' === $text ) {
					continue;
				}
				foreach ( $left as $s => $list ) {
					foreach ( $list as $needle ) {
						if ( false !== stripos( $text, $needle ) ) {
							$refs[ $s ][] = $key;
							unset( $left[ $s ] );
							break;
						}
					}
				}
				if ( ! $left ) {
					break;
				}
			}
		}
		return $refs;
	}

	/** PHP files under a plugin/theme folder (or a single must-use file), skipping vendor, node_modules and tests. */
	private static function php_files( $path ) {
		if ( ! $path ) {
			return array();
		}
		if ( is_file( $path ) ) {
			return 'php' === strtolower( pathinfo( $path, PATHINFO_EXTENSION ) ) ? array( $path ) : array();
		}
		if ( ! is_dir( $path ) ) {
			return array();
		}
		$skip  = array( 'vendor', 'node_modules', 'tests', 'test', '.git' );
		$files = array();
		try {
			$it = new RecursiveIteratorIterator(
				new RecursiveCallbackFilterIterator(
					new RecursiveDirectoryIterator( $path, FilesystemIterator::SKIP_DOTS ),
					function ( $f ) use ( $skip ) {
						return $f->isDir() ? ! in_array( $f->getFilename(), $skip, true ) : 'php' === strtolower( $f->getExtension() );
					}
				)
			);
			foreach ( $it as $f ) {
				$files[] = $f->getPathname();
			}
		} catch ( Exception $e ) {
			// unreadable folder: whatever was collected so far
		}
		return $files;
	}

	/* ------------------------------------------------------------------ Prefixes / core tables */

	/** Table prefixes of this install, longest first (sub-site prefixes before the base prefix). */
	private static function prefixes() {
		global $wpdb;
		$base = is_multisite() ? $wpdb->base_prefix : $wpdb->prefix;
		$list = array( $base );
		if ( is_multisite() && function_exists( 'get_sites' ) ) {
			foreach ( (array) get_sites( array( 'number' => 10000, 'fields' => 'ids' ) ) as $id ) {
				$list[] = $base . (int) $id . '_';
			}
		}
		usort( $list, function ( $a, $b ) {
			return strlen( $b ) - strlen( $a );
		} );
		return array_values( array_unique( $list ) );
	}

	private static function suffix( $name, array $prefixes ) {
		foreach ( $prefixes as $p ) {
			if ( 0 === strpos( $name, $p ) && strlen( $name ) > strlen( $p ) ) {
				return substr( $name, strlen( $p ) );
			}
		}
		return null;
	}

	/** Full names of every WordPress core table of this install (every site on multisite). */
	private static function core_tables() {
		global $wpdb;
		$names = array_merge( (array) $wpdb->tables( 'all' ), (array) $wpdb->tables( 'ms_global' ) );
		if ( is_multisite() && function_exists( 'get_sites' ) ) {
			foreach ( (array) get_sites( array( 'number' => 10000, 'fields' => 'ids' ) ) as $id ) {
				$names = array_merge( $names, (array) $wpdb->tables( 'blog', true, (int) $id ) );
			}
		}
		return array_fill_keys( $names, true );
	}

	/* ------------------------------------------------------------------ Backup / drop / restore */

	/** Folder the dumps live in (inside the protected data directory), or false when it cannot be created. */
	public static function dir() {
		if ( ! ITSM_Installer::ensure_data_dir() ) {
			return false;
		}
		$dir = ITSM_DATA_DIR . '/backups/tables';
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return false;
		}
		return $dir;
	}

	private static function safe_name( $name ) {
		$name = (string) $name;
		return preg_match( '/^[A-Za-z0-9_]{1,64}$/', $name ) ? $name : '';
	}

	private static function safe_file( $file ) {
		$file = basename( (string) $file );
		return preg_match( '/^[A-Za-z0-9_]+-\d{8}-\d{6}-[a-f0-9]{20}\.json\.gz$/', $file ) ? $file : '';
	}

	/** Table name of a backup file name ("<table>-<Ymd>-<His>-<random><EXT>"); '' when it is not one. */
	private static function table_of( $file ) {
		return preg_match( '/^([A-Za-z0-9_]+)-\d{8}-\d{6}-[a-f0-9]{20}\.json\.gz$/', (string) $file, $m ) ? $m[1] : '';
	}

	public static function exists( $name ) {
		global $wpdb;
		$name = self::safe_name( $name );
		return $name && $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $name ) ) ) === $name;
	}

	/**
	 * Dump one table to a gzip-compressed SQL file and verify it. Returns array( name, file, path, rows, size )
	 * or WP_Error; nothing else is touched.
	 */
	public static function backup( $name ) {
		global $wpdb;
		$name = self::safe_name( $name );
		if ( ! $name || ! self::exists( $name ) ) {
			return new WP_Error( 'itsm_tables', __( 'Table not found.', 'itsmalicious' ) );
		}
		if ( ! function_exists( 'gzopen' ) ) {
			return new WP_Error( 'itsm_tables', __( 'This server has no zlib support, so a compressed backup cannot be written. Nothing was changed.', 'itsmalicious' ) );
		}
		$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like( $name ) ), ARRAY_A );
		$bytes  = ( isset( $status['Data_length'] ) ? (int) $status['Data_length'] : 0 ) + ( isset( $status['Index_length'] ) ? (int) $status['Index_length'] : 0 );
		if ( $bytes > self::MAX_BYTES ) {
			/* translators: %s: table size */
			return new WP_Error( 'itsm_tables', sprintf( __( 'This table is %s, larger than the 512 MB this tool backs up. Export it with your database tool first, then drop it there.', 'itsmalicious' ), size_format( $bytes ) ) );
		}
		$dir = self::dir();
		if ( ! $dir || ! wp_is_writable( $dir ) ) {
			return new WP_Error( 'itsm_tables', __( 'The backup folder inside the uploads directory is not writable, so no backup could be made. Nothing was changed.', 'itsmalicious' ) );
		}
		$schema = self::schema( $name );
		if ( is_wp_error( $schema ) ) {
			return $schema;
		}
		$cols = wp_list_pluck( $schema['columns'], 'name' );
		// The backup is data only: a header, the table structure as JSON (columns and keys), then one JSON array per row.
		$file = ITSM_Utils::unique_name( $name, self::EXT ); // unguessable: the folder denies web access, the name cannot be guessed either
		$path = $dir . '/' . $file;
		if ( ! ITSM_Utils::in_data_dir( $path ) ) {
			return new WP_Error( 'itsm_tables', __( 'The backup folder is not inside the plugin data folder. Nothing was changed.', 'itsmalicious' ) );
		}
		$gz   = gzopen( $path, 'wb6' ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- administrator-requested table backup, streamed with zlib into the plugin's protected uploads folder (backups/tables) under an unguessable name
		if ( ! $gz ) {
			return new WP_Error( 'itsm_tables', __( 'The backup file could not be created. Nothing was changed.', 'itsmalicious' ) );
		}
		$ok = gzwrite( $gz, '#itsMalicious table backup' . "\n#table: $name\n#created: " . gmdate( 'Y-m-d H:i:s' ) . " UTC\n" );
		$ok = $ok && gzwrite( $gz, '#columns: ' . wp_json_encode( array_values( $cols ) ) . "\n" );
		$ok = $ok && gzwrite( $gz, '#schema: ' . wp_json_encode( $schema ) . "\n" );
		$pk    = self::primary_key( $name );
		$off   = 0;
		$n     = 0;
		$lossy = false;
		while ( $ok ) {
			$pkn = $pk ? count( $pk ) : 0;
			if ( 1 === $pkn ) {
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY %i LIMIT %d OFFSET %d', $name, $pk[0], self::BATCH, $off ), ARRAY_N );
			} elseif ( 2 === $pkn ) {
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY %i, %i LIMIT %d OFFSET %d', $name, $pk[0], $pk[1], self::BATCH, $off ), ARRAY_N );
			} elseif ( 3 === $pkn ) {
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY %i, %i, %i LIMIT %d OFFSET %d', $name, $pk[0], $pk[1], $pk[2], self::BATCH, $off ), ARRAY_N );
			} else {
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i LIMIT %d OFFSET %d', $name, self::BATCH, $off ), ARRAY_N );
			}
			if ( ! $rows ) {
				break;
			}
			$lines = '';
			foreach ( $rows as $r ) {
				// Plain json_encode(): wp_json_encode() would silently rewrite bytes it cannot encode. Values that
				// are not valid UTF-8 (BLOB/VARBINARY columns, binary IPs) are stored losslessly as {"b64": "..."}.
				$line = json_encode( array_map( array( __CLASS__, 'encode_cell' ), array_values( $r ) ), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- a lossy fallback must not happen in a backup
				if ( false === $line ) {
					$lossy = true;
					break 2;
				}
				$lines .= $line . "\n";
			}
			$ok   = gzwrite( $gz, $lines );
			$n   += count( $rows );
			$off += self::BATCH;
			if ( count( $rows ) < self::BATCH ) {
				break;
			}
		}
		$ok = $ok && gzwrite( $gz, self::END . " rows=$n\n" );
		gzclose( $gz );
		if ( $lossy ) {
			wp_delete_file( $path );
			return new WP_Error( 'itsm_tables', __( 'This table holds data this tool cannot back up without changing it. Nothing was changed; export the table with your database tool instead.', 'itsmalicious' ) );
		}
		if ( ! $ok ) {
			wp_delete_file( $path );
			return new WP_Error( 'itsm_tables', __( 'Writing the backup file failed (disk full?). Nothing was changed.', 'itsmalicious' ) );
		}
		$live     = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $name ) );
		$verified = self::verify( $path, $name );
		if ( is_wp_error( $verified ) || $verified !== $n || $live !== $n ) {
			wp_delete_file( $path );
			if ( is_wp_error( $verified ) ) {
				return $verified;
			}
			/* translators: 1: rows in the table, 2: rows in the backup */
			return new WP_Error( 'itsm_tables', sprintf( __( 'The backup could not be verified: the table has %1$d rows, the backup %2$d. Nothing was changed; try again when the table is not being written to.', 'itsmalicious' ), $live, $verified ) );
		}
		return array( 'name' => $name, 'file' => $file, 'path' => $path, 'rows' => $n, 'size' => (int) filesize( $path ) );
	}

	/** A cell as it is written to the backup: text as it is, anything that is not valid UTF-8 as array( 'b64' => base64 ). */
	private static function encode_cell( $v ) {
		if ( ! is_string( $v ) || '' === $v ) {
			return $v;
		}
		$utf8 = function_exists( 'mb_check_encoding' ) ? mb_check_encoding( $v, 'UTF-8' ) : 1 === preg_match( '//u', $v );
		return $utf8 ? $v : array( 'b64' => base64_encode( $v ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- lossless storage of binary column values in the table backup
	}

	/**
	 * A row read from the backup, with array( 'b64' => ... ) cells turned back into their bytes. Null when a
	 * cell has a shape backup() never writes.
	 */
	private static function decode_row( $row ) {
		if ( ! is_array( $row ) ) {
			return null;
		}
		foreach ( $row as $i => $cell ) {
			if ( ! is_array( $cell ) ) {
				continue;
			}
			$bin = 1 === count( $cell ) && isset( $cell['b64'] ) && is_string( $cell['b64'] ) ? base64_decode( $cell['b64'], true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- binary column values of the table backup
			if ( false === $bin ) {
				return null;
			}
			$row[ $i ] = $bin;
		}
		return array_values( $row );
	}

	/** Column types the restore can rebuild, lower-case name => keyword written into the statement. */
	const TYPES = array(
		'tinyint' => 'TINYINT', 'smallint' => 'SMALLINT', 'mediumint' => 'MEDIUMINT', 'int' => 'INT', 'integer' => 'INT', 'bigint' => 'BIGINT',
		'decimal' => 'DECIMAL', 'numeric' => 'DECIMAL', 'float' => 'FLOAT', 'double' => 'DOUBLE', 'real' => 'DOUBLE', 'bit' => 'BIT',
		'char' => 'CHAR', 'varchar' => 'VARCHAR', 'binary' => 'BINARY', 'varbinary' => 'VARBINARY',
		'tinytext' => 'TINYTEXT', 'text' => 'TEXT', 'mediumtext' => 'MEDIUMTEXT', 'longtext' => 'LONGTEXT',
		'tinyblob' => 'TINYBLOB', 'blob' => 'BLOB', 'mediumblob' => 'MEDIUMBLOB', 'longblob' => 'LONGBLOB',
		'date' => 'DATE', 'datetime' => 'DATETIME', 'timestamp' => 'TIMESTAMP', 'time' => 'TIME', 'year' => 'YEAR',
		'json' => 'JSON', 'enum' => 'ENUM', 'set' => 'SET',
	);

	/**
	 * The table structure as data: columns (name, type, null, default, extra) and keys, read with SHOW FULL
	 * COLUMNS / SHOW INDEX. WP_Error when a column cannot be rebuilt by create_statement() (the table is then
	 * not dropped). array|WP_Error
	 */
	private static function schema( $name ) {
		global $wpdb;
		$cols = $wpdb->get_results( $wpdb->prepare( 'SHOW FULL COLUMNS FROM %i', $name ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- reading the structure of the table being backed up
		$keys = $wpdb->get_results( $wpdb->prepare( 'SHOW INDEX FROM %i', $name ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- reading the structure of the table being backed up
		if ( ! $cols ) {
			return new WP_Error( 'itsm_tables', __( 'The table structure could not be read. Nothing was changed.', 'itsmalicious' ) );
		}
		$schema = array( 'columns' => array(), 'keys' => array() );
		foreach ( $cols as $c ) {
			$schema['columns'][] = array(
				'name'    => (string) $c['Field'],
				'type'    => (string) $c['Type'],
				'null'    => 'YES' === strtoupper( (string) $c['Null'] ),
				'default' => isset( $c['Default'] ) ? (string) $c['Default'] : null,
				'extra'   => isset( $c['Extra'] ) ? strtolower( (string) $c['Extra'] ) : '',
			);
		}
		foreach ( (array) $keys as $k ) {
			$kn = (string) $k['Key_name'];
			if ( ! isset( $schema['keys'][ $kn ] ) ) {
				$type = 'PRIMARY' === $kn ? 'primary' : ( isset( $k['Index_type'] ) && in_array( strtoupper( $k['Index_type'] ), array( 'FULLTEXT', 'SPATIAL' ), true ) ? strtolower( $k['Index_type'] ) : ( empty( $k['Non_unique'] ) ? 'unique' : 'key' ) );
				$schema['keys'][ $kn ] = array( 'name' => $kn, 'type' => $type, 'columns' => array() );
			}
			$schema['keys'][ $kn ]['columns'][ (int) $k['Seq_in_index'] ] = array( (string) $k['Column_name'], isset( $k['Sub_part'] ) ? (int) $k['Sub_part'] : 0 );
		}
		foreach ( $schema['keys'] as $kn => $k ) {
			ksort( $k['columns'] );
			$schema['keys'][ $kn ]['columns'] = array_values( $k['columns'] );
		}
		$schema['keys'] = array_values( $schema['keys'] );
		$test = self::create_statement( $name, $schema );
		return is_wp_error( $test ) ? $test : $schema;
	}

	/**
	 * Builds CREATE TABLE from a schema array: keywords come from this class (TYPES and fixed strings), every
	 * table, column and key name is a %i placeholder, every length a %d and every default or enum value a %s.
	 * array( 'parts' => column and key clauses, 'args' => placeholder values, table name first ) | WP_Error
	 */
	private static function create_statement( $name, $schema ) {
		$bad = new WP_Error( 'itsm_tables', __( 'The table uses a column type or option this tool cannot rebuild, so it was not dropped. Use your database tool for this table.', 'itsmalicious' ) );
		if ( ! is_array( $schema ) || empty( $schema['columns'] ) || ! is_array( $schema['columns'] ) ) {
			return $bad;
		}
		$parts = array();
		$args  = array( $name );
		foreach ( $schema['columns'] as $c ) {
			if ( ! is_array( $c ) || empty( $c['name'] ) || ! is_string( $c['name'] ) || ! isset( $c['type'] ) || ! is_string( $c['type'] ) ) {
				return $bad;
			}
			if ( ! preg_match( '/^([a-z]+)(?:\((.*)\))?( unsigned)?( zerofill)?$/i', trim( $c['type'] ), $m ) || ! isset( self::TYPES[ strtolower( $m[1] ) ] ) ) {
				return $bad;
			}
			$base  = strtolower( $m[1] );
			$sql   = '%i ' . self::TYPES[ $base ];
			$args[] = $c['name'];
			$inner = isset( $m[2] ) ? $m[2] : '';
			if ( in_array( $base, array( 'enum', 'set' ), true ) ) {
				if ( ! preg_match_all( "/'((?:[^']|'')*)'/", $inner, $vm ) || ! $vm[1] ) {
					return $bad;
				}
				$sql .= '(' . implode( ', ', array_fill( 0, count( $vm[1] ), '%s' ) ) . ')';
				foreach ( $vm[1] as $v ) {
					$args[] = str_replace( "''", "'", $v );
				}
			} elseif ( '' !== $inner && 'json' !== $base ) {
				if ( ! preg_match( '/^(\d{1,5})(?:,(\d{1,3}))?$/', $inner, $lm ) ) {
					return $bad;
				}
				$sql   .= isset( $lm[2] ) ? '(%d,%d)' : '(%d)';
				$args[] = (int) $lm[1];
				if ( isset( $lm[2] ) ) {
					$args[] = (int) $lm[2];
				}
			}
			$sql  .= ! empty( $m[3] ) ? ' UNSIGNED' : '';
			$sql  .= ! empty( $m[4] ) ? ' ZEROFILL' : '';
			$sql  .= empty( $c['null'] ) ? ' NOT NULL' : ' NULL';
			$extra = isset( $c['extra'] ) ? (string) $c['extra'] : '';
			if ( preg_match( '/generated|virtual|stored|invisible/', str_replace( 'default_generated', '', $extra ) ) ) {
				return $bad; // computed columns hold an expression, which this tool does not rebuild
			}
			if ( isset( $c['default'] ) && null !== $c['default'] ) {
				if ( preg_match( '/^current_timestamp(?:\((\d)?\))?$/i', (string) $c['default'], $dm ) ) {
					$sql .= isset( $dm[1] ) && '' !== $dm[1] ? ' DEFAULT CURRENT_TIMESTAMP(%d)' : ' DEFAULT CURRENT_TIMESTAMP';
					if ( isset( $dm[1] ) && '' !== $dm[1] ) {
						$args[] = (int) $dm[1];
					}
				} else {
					$sql   .= ' DEFAULT %s';
					$args[] = (string) $c['default'];
				}
			}
			if ( false !== strpos( $extra, 'auto_increment' ) ) {
				$sql .= ' AUTO_INCREMENT';
			}
			if ( false !== strpos( $extra, 'on update current_timestamp' ) ) {
				$sql .= ' ON UPDATE CURRENT_TIMESTAMP';
			}
			$parts[] = $sql;
		}
		foreach ( isset( $schema['keys'] ) && is_array( $schema['keys'] ) ? $schema['keys'] : array() as $k ) {
			if ( ! is_array( $k ) || empty( $k['columns'] ) || ! is_array( $k['columns'] ) || ! isset( $k['type'], $k['name'] ) ) {
				return $bad;
			}
			$words = array( 'primary' => 'PRIMARY KEY', 'unique' => 'UNIQUE KEY %i', 'key' => 'KEY %i', 'fulltext' => 'FULLTEXT KEY %i', 'spatial' => 'SPATIAL KEY %i' );
			if ( ! isset( $words[ $k['type'] ] ) ) {
				return $bad;
			}
			$sql = $words[ $k['type'] ];
			if ( 'primary' !== $k['type'] ) {
				$args[] = (string) $k['name'];
			}
			$list = array();
			foreach ( $k['columns'] as $kc ) {
				if ( ! is_array( $kc ) || empty( $kc[0] ) ) {
					return $bad;
				}
				$args[] = (string) $kc[0];
				if ( ! empty( $kc[1] ) ) {
					$list[] = '%i(%d)';
					$args[] = (int) $kc[1];
				} else {
					$list[] = '%i';
				}
			}
			$parts[] = $sql . ' (' . implode( ', ', $list ) . ')';
		}
		return array( 'parts' => $parts, 'args' => $args );
	}

	/** Reopen a dump and count its rows; checks it is readable, names the table and is complete. int|WP_Error */
	public static function verify( $path, $name ) {
		$gz = @gzopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- reported as WP_Error
		if ( ! $gz ) {
			return new WP_Error( 'itsm_tables', __( 'The backup file cannot be read back. Nothing was changed.', 'itsmalicious' ) );
		}
		$rows  = 0;
		$table = '';
		$end   = false;
		while ( ! gzeof( $gz ) ) {
			$line = gzgets( $gz, 65536 );
			if ( false === $line ) {
				break;
			}
			// A row longer than the buffer continues on the next read; only a chunk that starts a line counts.
			if ( '' === $line ) {
				continue;
			}
			if ( '[' === $line[0] ) {
				$rows++;
			} elseif ( 0 === strpos( $line, '#table: ' ) ) {
				$table = trim( substr( $line, 8 ) );
			} elseif ( 0 === strpos( $line, self::END ) ) {
				$end = true;
			}
			while ( "\n" !== substr( $line, -1 ) && ! gzeof( $gz ) ) {
				$line = gzgets( $gz, 65536 ); // rest of an over-long line
				if ( false === $line ) {
					break;
				}
			}
		}
		gzclose( $gz );
		if ( $table !== $name || ! $end ) {
			return new WP_Error( 'itsm_tables', __( 'The backup file is incomplete or belongs to another table. Nothing was changed.', 'itsmalicious' ) );
		}
		return $rows;
	}

	/** Primary-key column names, so batched reads are stable; empty when the table has none. */
	private static function primary_key( $name ) {
		global $wpdb;
		$keys = $wpdb->get_results( $wpdb->prepare( 'SHOW KEYS FROM %i WHERE Key_name = %s', $name, 'PRIMARY' ), ARRAY_A );
		$cols = array();
		foreach ( (array) $keys as $k ) {
			if ( ! empty( $k['Column_name'] ) && preg_match( '/^[A-Za-z0-9_]+$/', $k['Column_name'] ) ) {
				$cols[] = $k['Column_name'];
			}
		}
		return $cols;
	}

	/** Back the table up, verify the dump, then DROP it. Only tables inventory() reports as orphan. array|WP_Error */
	public static function drop( $name ) {
		global $wpdb;
		$name = self::safe_name( $name );
		$row  = null;
		foreach ( self::inventory() as $r ) {
			if ( $r['name'] === $name ) {
				$row = $r;
				break;
			}
		}
		if ( ! $row ) {
			return new WP_Error( 'itsm_tables', __( 'Table not found.', 'itsmalicious' ) );
		}
		if ( empty( $row['orphan'] ) ) {
			/* translators: %s: why the table is kept */
			return new WP_Error( 'itsm_tables', sprintf( __( 'This table is still in use and is kept: %s', 'itsmalicious' ), $row['reason'] ) );
		}
		$b = self::backup( $name );
		if ( is_wp_error( $b ) ) {
			return $b;
		}
		if ( false === $wpdb->query( $wpdb->prepare( 'DROP TABLE %i', $name ) ) ) {
			/* translators: %s: database error */
			return new WP_Error( 'itsm_tables', sprintf( __( 'The backup was written but the table could not be dropped: %s', 'itsmalicious' ), $wpdb->last_error ) );
		}
		$list   = self::entries();
		$list[] = array( 'name' => $name, 'file' => $b['file'], 'rows' => $b['rows'], 'size' => $b['size'], 'dropped_at' => time(), 'reason' => $row['reason'] );
		update_option( self::OPTION, $list, false );
		/* translators: 1: table name, 2: number of rows, 3: backup file name */
		ITSM_Utils::log( 'table_dropped', sprintf( __( 'Table %1$s dropped (%2$d rows); backup %3$s', 'itsmalicious' ), $name, $b['rows'], $b['file'] ) );
		return $b;
	}

	/**
	 * Restore a backup: the table is recreated by create_statement() from the saved column and key list (only
	 * known column types; every name, length and default is a placeholder) and every row is put back with
	 * $wpdb->insert(). No SQL text from the file is executed. Refuses when a table of that name
	 * exists. true|WP_Error
	 */
	public static function restore( $file ) {
		global $wpdb;
		$file = self::safe_file( $file );
		$dir  = self::dir();
		if ( ! $file || ! $dir || ! file_exists( $dir . '/' . $file ) ) {
			return new WP_Error( 'itsm_tables', __( 'Backup file not found.', 'itsmalicious' ) );
		}
		$path = $dir . '/' . $file;
		$name = self::safe_name( self::table_of( $file ) );
		if ( '' !== $name && 0 !== strpos( $name, $GLOBALS['wpdb']->base_prefix ) ) {
			$name = ''; // only tables of this WordPress installation are ever recreated
		}
		if ( ! $name ) {
			return new WP_Error( 'itsm_tables', __( 'Backup file not found.', 'itsmalicious' ) );
		}
		if ( self::exists( $name ) ) {
			/* translators: %s: table name */
			return new WP_Error( 'itsm_tables', sprintf( __( 'A table named %s already exists, so the backup was not restored. Drop or rename that table first.', 'itsmalicious' ), $name ) );
		}
		$check = self::verify( $path, $name );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		$gz = gzopen( $path, 'rb' );
		if ( ! $gz ) {
			return new WP_Error( 'itsm_tables', __( 'The backup file cannot be read.', 'itsmalicious' ) );
		}
		$cols    = array();
		$err     = '';
		$created = false;
		$buffer  = '';
		while ( ! gzeof( $gz ) && '' === $err ) {
			$chunk = gzgets( $gz, 1048576 );
			if ( false === $chunk ) {
				break;
			}
			$buffer .= $chunk;
			if ( "\n" !== substr( $buffer, -1 ) && ! gzeof( $gz ) ) {
				continue; // a long row continues on the next read
			}
			$line   = rtrim( $buffer, "\n" );
			$buffer = '';
			if ( 0 === strpos( $line, '#columns: ' ) ) {
				$cols = json_decode( substr( $line, 10 ), true );
				$cols = is_array( $cols ) ? array_values( array_filter( $cols, function ( $c ) {
					return is_string( $c ) && preg_match( '/^[A-Za-z0-9_]+$/', $c );
				} ) ) : array();
			} elseif ( 0 === strpos( $line, '#schema: ' ) ) {
				$create = self::create_statement( $name, json_decode( substr( $line, 9 ), true ) );
				if ( is_wp_error( $create ) ) {
					$err = $create->get_error_message();
					break;
				}
				$wpdb->query( $wpdb->prepare( 'CREATE TABLE %i (' . implode( ', ', $create['parts'] ) . ') ' . $wpdb->get_charset_collate(), $create['args'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- recreating the table this tool dropped; the statement is assembled by create_statement() from fixed keywords with every name, length and default as a placeholder
				$created = self::exists( $name );
				if ( ! $created ) {
					$err = $wpdb->last_error ? $wpdb->last_error : __( 'the table could not be created', 'itsmalicious' );
				}
			} elseif ( '' !== $line && '[' === $line[0] ) {
				$row = self::decode_row( json_decode( $line, true ) );
				if ( ! $created || ! $cols || ! is_array( $row ) || count( $row ) !== count( $cols ) ) {
					$err = __( 'a row of the backup does not match the table', 'itsmalicious' );
					break;
				}
				if ( false === $wpdb->insert( $name, array_combine( $cols, $row ) ) ) {
					$err = $wpdb->last_error ? $wpdb->last_error : __( 'a row could not be inserted', 'itsmalicious' );
				}
			}
		}
		gzclose( $gz );
		if ( '' === $err && ! $created ) {
			$err = __( 'the backup holds no table structure (backups made by a test build before 1.7.7 cannot be restored here)', 'itsmalicious' );
		}
		if ( '' !== $err ) {
			if ( $created ) {
				$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $name ) ); // the table did not exist before: back to that state
			}
			/* translators: %s: database error */
			return new WP_Error( 'itsm_tables', sprintf( __( 'Restoring failed and the partial table was removed again: %s', 'itsmalicious' ), $err ) );
		}
		update_option( self::OPTION, array_values( array_filter( self::entries(), function ( $e ) use ( $file ) {
			return $e['file'] !== $file;
		} ) ), false );
		/* translators: 1: table name, 2: backup file name */
		ITSM_Utils::log( 'table_restored', sprintf( __( 'Table %1$s restored from %2$s', 'itsmalicious' ), $name, $file ) );
		return true;
	}

	public static function delete_backup( $file ) {
		$file = self::safe_file( $file );
		$dir  = self::dir();
		if ( ! $file || ! $dir ) {
			return new WP_Error( 'itsm_tables', __( 'Backup file not found.', 'itsmalicious' ) );
		}
		if ( file_exists( $dir . '/' . $file ) ) {
			wp_delete_file( $dir . '/' . $file );
		}
		update_option( self::OPTION, array_values( array_filter( self::entries(), function ( $e ) use ( $file ) {
			return $e['file'] !== $file;
		} ) ), false );
		ITSM_Utils::log( 'table_backup_deleted', $file );
		return true;
	}

	private static function entries() {
		$list = get_option( self::OPTION, array() );
		return is_array( $list ) ? array_values( array_filter( $list, 'is_array' ) ) : array();
	}

	/** Every dump on disk, newest first: name, file, rows, size, dropped_at, age, exists (table is back), missing (file gone). */
	public static function backups() {
		$dir = self::dir();
		$out = array();
		foreach ( self::entries() as $e ) {
			$path = $dir ? $dir . '/' . $e['file'] : '';
			$out[ $e['file'] ] = array(
				'name'       => $e['name'],
				'file'       => $e['file'],
				'rows'       => isset( $e['rows'] ) ? (int) $e['rows'] : null,
				'size'       => $path && file_exists( $path ) ? (int) filesize( $path ) : ( isset( $e['size'] ) ? (int) $e['size'] : 0 ),
				'dropped_at' => isset( $e['dropped_at'] ) ? (int) $e['dropped_at'] : 0,
				'reason'     => isset( $e['reason'] ) ? $e['reason'] : '',
				'missing'    => ! ( $path && file_exists( $path ) ),
			);
		}
		// Dumps on disk that the list does not know (restored earlier, or the option was lost) stay visible.
		foreach ( $dir ? (array) glob( $dir . '/*' . self::EXT ) : array() as $path ) {
			$file = basename( $path );
			if ( ! isset( $out[ $file ] ) && self::safe_file( $file ) ) {
				$out[ $file ] = array( 'name' => self::table_of( $file ), 'file' => $file, 'rows' => null, 'size' => (int) filesize( $path ), 'dropped_at' => (int) filemtime( $path ), 'reason' => '', 'missing' => false );
			}
		}
		foreach ( $out as &$b ) {
			$b['age']    = $b['dropped_at'] ? human_time_diff( $b['dropped_at'], time() ) : '';
			$b['exists'] = self::exists( $b['name'] );
		}
		unset( $b );
		usort( $out, function ( $a, $b ) {
			return $b['dropped_at'] - $a['dropped_at'];
		} );
		return $out;
	}
}
