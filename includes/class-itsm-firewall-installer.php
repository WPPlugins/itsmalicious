<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/**
 * Server-side helpers: web server detection, the opt-in .htaccess hardening rules (written only when the
 * administrator saves them, backed up first and verified with real requests) and the loopback health check.
 * The auto_prepend firewall layer of releases before 1.7.5 is gone; its directive is cleaned up on upgrade.
 */
class ITSM_Firewall_Installer {

	public static function server_type() {
		$s = strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ?? '' ) ) );
		if ( false !== strpos( $s, 'litespeed' ) ) {
			return 'litespeed';
		}
		if ( false !== strpos( $s, 'nginx' ) ) {
			return 'nginx';
		}
		if ( false !== strpos( $s, 'apache' ) ) {
			return 'apache';
		}
		if ( false !== strpos( $s, 'iis' ) ) {
			return 'iis';
		}
		return 'unknown';
	}

	/**
	 * Releases before 1.7.5 could write an auto_prepend_file directive ("itsMalicious WAF" block) to the
	 * root .htaccess and the PHP user ini file. The prepend layer no longer exists, so the directive must go
	 * (a dangling auto_prepend_file would stop PHP). Called from the administrator's "Finish the upgrade"
	 * button and on uninstall.
	 */
	public static function remove_legacy_prepend() {
		$marker = 'itsMalicious WAF';
		self::remove_marker( ITSM_Utils::root_dir() . '.htaccess', $marker );
		$ini_name = ini_get( 'user_ini.filename' );
		foreach ( array_unique( array( $ini_name ? $ini_name : '.user.ini', '.user.ini' ) ) as $name ) {
			self::remove_marker( ITSM_Utils::root_dir() . $name, $marker, ';' );
		}
	}

	/** Writes the plugin's marked block into an .htaccess file through WordPress's insert_with_markers(). */
	public static function insert_marker( $file, $marker, array $lines ) {
		if ( ( file_exists( $file ) && ! wp_is_writable( $file ) ) || ( ! file_exists( $file ) && ! wp_is_writable( dirname( $file ) ) ) ) {
			return false;
		}
		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		return insert_with_markers( $file, $marker, $lines );
	}

	/**
	 * Empties the plugin's marked block: in .htaccess through insert_with_markers(); the ";" block an old release
	 * wrote into a PHP user ini file is taken out through WordPress's filesystem API (ITSM_Utils::rewrite_file()).
	 */
	public static function remove_marker( $file, $marker, $comment = '#' ) {
		if ( ! file_exists( $file ) || ! wp_is_writable( $file ) ) {
			return false;
		}
		$cur = (string) file_get_contents( $file );
		if ( '#' === $comment ) {
			if ( false === strpos( $cur, '# BEGIN ' . $marker ) ) {
				return true;
			}
			if ( ! function_exists( 'insert_with_markers' ) ) {
				require_once ABSPATH . 'wp-admin/includes/misc.php';
			}
			return insert_with_markers( $file, $marker, array() );
		}
		$new = preg_replace( '/' . preg_quote( "; BEGIN $marker", '/' ) . '.*?' . preg_quote( "; END $marker", '/' ) . "\n?/s", '', $cur );
		return $new === $cur ? true : ITSM_Utils::rewrite_file( $file, $new );
	}

	/* ------------------ Hardening rules in .htaccess ------------------ */

	/** Apache "deny all" snippet, one directive per line (Apache rejects directives sharing a line). */
	private static function deny_lines( $indent = '  ' ) {
		return array(
			$indent . '<IfModule mod_authz_core.c>',
			$indent . '  Require all denied',
			$indent . '</IfModule>',
			$indent . '<IfModule !mod_authz_core.c>',
			$indent . '  Order deny,allow',
			$indent . '  Deny from all',
			$indent . '</IfModule>',
		);
	}

	/**
	 * Writes hardening rules to the root and uploads .htaccess files and then checks, with real HTTP
	 * requests, that the site still answers and that files in the uploads directory are still served.
	 * Whatever breaks is removed again automatically and the related options are switched off.
	 */
	public static function apply_htaccess_hardening() {
		$server = self::server_type();
		if ( ! in_array( $server, array( 'apache', 'litespeed' ), true ) ) {
			return false;
		}
		if ( get_transient( 'itsm_hardening_lock' ) ) {
			return false; // another request (or the loopback check itself) is already applying the rules
		}
		set_transient( 'itsm_hardening_lock', 1, 2 * MINUTE_IN_SECONDS );
		$root = self::apply_root_hardening();
		$up   = self::apply_uploads_hardening();
		delete_transient( 'itsm_hardening_lock' );
		return $root && $up;
	}

	/** Root .htaccess: directory listing, config/log protection and wp-includes rules. */
	private static function apply_root_hardening() {
		$rules = array();
		if ( ITSM_Options::get( 'harden_disable_directory_listing' ) ) {
			$rules[] = '<IfModule mod_autoindex.c>';
			$rules[] = '  Options -Indexes';
			$rules[] = '</IfModule>';
		}
		if ( ITSM_Options::get( 'harden_protect_config' ) ) {
			$rules[] = '<FilesMatch "^(wp-config\.php|\.htaccess|\.user\.ini|php\.ini|readme\.html|license\.txt|error_log|debug\.log|.*\.(sql|bak|old|orig|save|swp|log))$">';
			$rules   = array_merge( $rules, self::deny_lines() );
			$rules[] = '</FilesMatch>';
		}
		if ( ITSM_Options::get( 'harden_block_php_includes' ) ) {
			$rules[] = '<IfModule mod_rewrite.c>';
			$rules[] = '  RewriteEngine On';
			$rules[] = '  RewriteRule ^wp-includes/[^/]+\.php$ - [F,L]';
			$rules[] = '  RewriteRule ^wp-includes/js/tinymce/langs/.+\.php - [F,L]';
			$rules[] = '  RewriteRule ^wp-includes/theme-compat/ - [F,L]';
			$rules[] = '</IfModule>';
		}
		$root_ht = ITSM_Utils::root_dir() . '.htaccess';
		$backup  = file_exists( $root_ht ) ? file_get_contents( $root_ht ) : null;
		self::backup_htaccess( 'htaccess', $backup );
		if ( ! $rules ) {
			self::remove_marker( $root_ht, 'itsMalicious Hardening' );
			return true;
		}
		$before = self::site_state(); // baseline: only a site that answered before the change can be 'broken' by it
		if ( ! self::insert_marker( $root_ht, 'itsMalicious Hardening', $rules ) ) {
			return false;
		}
		// Safety net: a rule the server refuses (AllowOverride) turns every page into a 500.
		$after = self::site_state();
		if ( true !== $before || null === $after ) {
			ITSM_Utils::log( 'htaccess_hardening', 'Root .htaccess hardening written, but it could not be verified (the site could not be reached by a loopback request, or it was already returning an error before the change).' );
		}
		if ( self::change_broke_site( $before, $after ) ) {
			self::restore_file( $root_ht, $backup );
			ITSM_Options::set_many( array( 'harden_protect_config' => 0, 'harden_disable_directory_listing' => 0, 'harden_block_php_includes' => 0, 'htaccess_rollback' => time() ) );
			ITSM_Utils::log( 'htaccess_rollback', 'The .htaccess hardening rules made the site return an error and were removed again.' );
			return false;
		}
		return true;
	}

	/** Script extensions that must never execute from wp-content/uploads (also as a double extension such as shell.php.jpg). */
	public static function uploads_deny_pattern() {
		return '(?i)\.(php|php\d|phtml|phar|pht|phps|shtml|cgi|pl|py)(\.|$)';
	}

	/**
	 * Uploads .htaccess: refuse to serve or run script files dropped into wp-content/uploads.
	 * After writing the rules the newest existing image of the media library is fetched over HTTP (nothing is
	 * written to the uploads folder for this): if the rules stop static files from being served (a mis-parsed
	 * .htaccess answers every request with an error) they are removed again.
	 */
	public static function apply_uploads_hardening() {
		$uploads = wp_upload_dir();
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return false;
		}
		$up_ht  = trailingslashit( $uploads['basedir'] ) . '.htaccess';
		$up_bak = file_exists( $up_ht ) ? file_get_contents( $up_ht ) : null;
		$wanted = ITSM_Options::get( 'harden_block_php_uploads' ) || ITSM_Options::get( 'disable_code_execution_uploads' );
		if ( ! $wanted ) {
			self::remove_marker( $up_ht, 'itsMalicious Hardening' );
			ITSM_Options::set_many( array( 'uploads_hardening_check' => '', 'uploads_hardening_checked' => 0 ) );
			return true;
		}
		self::backup_htaccess( 'uploads-htaccess', $up_bak );
		$before = self::uploads_serve_files(); // baseline: was the test image served before the rules were written?
		$rules  = array_merge( array( '<FilesMatch "' . self::uploads_deny_pattern() . '">' ), self::deny_lines(), array( '</FilesMatch>' ) );
		if ( ! self::insert_marker( $up_ht, 'itsMalicious Hardening', $rules ) ) {
			ITSM_Options::set_many( array( 'uploads_hardening_check' => 'unwritable', 'uploads_hardening_checked' => time() ) );
			return false;
		}
		$serves = self::uploads_serve_files();
		if ( true !== $before && null !== $serves ) {
			$serves = null; // no working baseline: the answer after the change proves nothing about the rules
		}
		if ( true === $before && false === $serves ) {
			self::restore_file( $up_ht, $up_bak );
			ITSM_Options::set_many( array( 'harden_block_php_uploads' => 0, 'disable_code_execution_uploads' => 0, 'htaccess_rollback' => time(), 'uploads_hardening_check' => 'rolled_back', 'uploads_hardening_checked' => time() ) );
			ITSM_Utils::log( 'htaccess_rollback', 'The uploads .htaccess rules stopped files in wp-content/uploads from loading and were removed again.' );
			return false;
		}
		$blocks = self::uploads_block_php();
		// 'ok' needs both proofs (image served before and after, .php address refused); a missing answer is 'unverified'.
		$state = false === $blocks ? 'ineffective' : ( ( true === $serves && true === $blocks ) ? 'ok' : 'unverified' );
		ITSM_Options::set_many( array( 'uploads_hardening_check' => $state, 'uploads_hardening_checked' => time() ) );
		ITSM_Utils::log( 'htaccess_hardening', 'ok' === $state ? 'Uploads hardening verified: images are served and a request for a .php address in wp-content/uploads is refused.' : ( 'ineffective' === $state ? 'Uploads hardening written, but a request for a .php address in wp-content/uploads was not refused (the server ignores .htaccess rules here).' : 'Uploads hardening written; the check could not be completed (no usable answer for a test image before or after the change), so it is unverified.' ) );
		return true;
	}

	/** Keeps a copy of a .htaccess file in the plugin data directory before it is changed. */
	private static function backup_htaccess( $name, $content ) {
		if ( null === $content ) {
			return;
		}
		ITSM_Installer::ensure_data_dir();
		ITSM_Utils::write_private( ITSM_DATA_DIR . '/backups/' . ITSM_Utils::unique_name( sanitize_file_name( $name ), '.txt' ), $content ); // private backup, unguessable name
	}

	/** Takes the plugin's own rules out again (the rest of the file is never touched). */
	private static function restore_file( $file, $content ) {
		self::remove_marker( $file, 'itsMalicious Hardening' );
	}

	/** True when the uploads directory is served by this site itself (not offloaded to a CDN host). */
	private static function uploads_are_local( $uploads ) {
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) || empty( $uploads['baseurl'] ) ) {
			return false;
		}
		$site = strtolower( preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );
		$host = strtolower( preg_replace( '/^www\./', '', (string) wp_parse_url( $uploads['baseurl'], PHP_URL_HOST ) ) );
		return $site && $host && $site === $host;
	}

	/** Fetches an address inside the uploads directory (nothing is written there); the response, or null when it cannot be reached. */
	private static function fetch_upload_url( $url ) {
		$res = wp_remote_get( add_query_arg( 'itsm', time(), $url ), array( 'timeout' => 10, 'sslverify' => false, 'redirection' => 3, 'user-agent' => 'itsMalicious-check/' . ITSM_VERSION, 'headers' => array( 'Cache-Control' => 'no-cache' ) ) );
		return is_wp_error( $res ) ? null : $res;
	}

	/**
	 * Are static files in wp-content/uploads still served? Fetches the newest image of the media library.
	 * Returns true (200 with an image content type), false (403 or 500: what broken rules answer)
	 * or null (cannot verify: loopback blocked, no image in the library, uploads on another host, or any
	 * other status). false only proves a breakage when the same call returned true before the change.
	 */
	public static function uploads_serve_files() {
		$uploads = wp_upload_dir();
		if ( ! self::uploads_are_local( $uploads ) ) {
			return null;
		}
		$ids = get_posts( array( 'post_type' => 'attachment', 'post_mime_type' => 'image', 'post_status' => 'inherit', 'numberposts' => 5, 'fields' => 'ids' ) );
		foreach ( $ids as $id ) {
			$file = get_attached_file( $id );
			$url  = wp_get_attachment_url( $id );
			if ( ! $file || ! $url || ! file_exists( $file ) || 0 !== strpos( $url, trailingslashit( $uploads['baseurl'] ) ) ) {
				continue;
			}
			$res = self::fetch_upload_url( $url );
			if ( null === $res ) {
				return null;
			}
			$code = (int) wp_remote_retrieve_response_code( $res );
			if ( 200 === $code ) {
				// A 200 that is not an image (login wall, challenge page) says nothing about the file being served.
				return 0 === stripos( (string) wp_remote_retrieve_header( $res, 'content-type' ), 'image/' ) ? true : null;
			}
			if ( 403 === $code || 500 === $code ) {
				return false; // what a refused or mis-parsed .htaccess answers; only meaningful against a baseline of true
			}
			return null; // 3xx, 401, 404, 429, 503...: not something the rules do; inconclusive
		}
		return null;
	}

	/**
	 * Is a request for a .php address in wp-content/uploads refused? true = refused, false = not refused,
	 * null = unknown. No file is created: the address of a file that does not exist is requested. With the
	 * rules working the server answers 403 for any .php name there; without them it answers "not found".
	 */
	public static function uploads_block_php() {
		$uploads = wp_upload_dir();
		if ( ! self::uploads_are_local( $uploads ) ) {
			return null;
		}
		$res = self::fetch_upload_url( trailingslashit( $uploads['baseurl'] ) . 'itsm-probe-' . self::probe_id() . '.php' );
		if ( null === $res ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( 403 === $code ) {
			return true;
		}
		return in_array( $code, array( 200, 404, 410 ), true ) ? false : null;
	}

	/** Random, unguessable name part for probe addresses (random_bytes(): a cryptographic source, no pluggable functions). */
	private static function probe_id() {
		return bin2hex( random_bytes( 8 ) );
	}

	/**
	 * Loopback request to the home page. true = the page was served (2xx), false = the site answered 5xx,
	 * null = nothing can be concluded: no answer (loopback blocked, timeout, DNS) or an answer that hides
	 * the site's real state (unfinished redirect, 401/403 wall, 429).
	 */
	public static function site_state() {
		$res = wp_remote_get( home_url( '/' ), array( 'timeout' => 10, 'sslverify' => false, 'redirection' => 2, 'user-agent' => 'itsMalicious-check/' . ITSM_VERSION ) );
		if ( is_wp_error( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		if ( $code >= 500 ) {
			return false;
		}
		return ( $code >= 200 && $code < 300 ) ? true : null;
	}

	/**
	 * A change is only known to have broken the site when the site answered before it and answers 5xx after it.
	 * $before / $after are site_state() results taken around the change.
	 */
	public static function change_broke_site( $before, $after ) {
		return true === $before && false === $after;
	}

	/** Text appended to a success message when the before/after probes could not prove the site still works. */
	public static function unverified_note( $before, $after ) {
		if ( true === $before && true === $after ) {
			return '';
		}
		return ' ' . __( 'The change was applied, but it could not be verified: the test request to the home page got no usable answer, or the site was already returning an error before the change.', 'itsmalicious' );
	}

	/** Boolean form kept for older callers: true unless the server answers 5xx (no answer counts as true). Prefer site_state() with a baseline. */
	public static function site_responds() {
		return false !== self::site_state();
	}

	public static function remove_htaccess_hardening() {
		self::remove_marker( ITSM_Utils::root_dir() . '.htaccess', 'itsMalicious Hardening' );
		$uploads = wp_upload_dir();
		self::remove_marker( trailingslashit( $uploads['basedir'] ) . '.htaccess', 'itsMalicious Hardening' );
	}
}
