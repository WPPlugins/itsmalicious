<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- This class inspects and repairs raw rows of core tables for injected code. The WordPress API would unserialize, filter and cache the very values being examined, so rows are read and written directly, each change is backed up first and is undoable.

/**
 * Database inspection and repair with full undo. Every value the plugin changes in the database is
 * stored first in {prefix}itsm_db_backups, so each action (or everything since a given time) can be
 * reverted exactly. After a change the site is health-checked and the change reverted on error.
 */
class ITSM_DB {

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'itsm_db_backups';
	}

	/* ----------------------------- Backup / restore ----------------------------- */

	/**
	 * Result of the last 'did the site survive the change' check: true = verified (the site answered before
	 * and after), false = the change was applied but could not be verified. Read by the admin screens.
	 */
	public static $last_verified = true;

	/**
	 * Probes the site after a change and compares with the baseline taken before it. True only when the
	 * site answered before the change and answers 5xx now (the caller then reverts). When either probe got
	 * no answer, or the site was already failing, the change is kept and logged as unverified.
	 */
	private static function broke_site( $before, $label ) {
		$after = ITSM_Firewall_Installer::site_state();
		if ( true === $before && false === $after ) {
			self::$last_verified = true;
			return true;
		}
		self::$last_verified = ( true === $before && true === $after );
		if ( ! self::$last_verified ) {
			ITSM_Utils::log( 'db_unverified', $label . ' - applied, but it could not be verified (the site could not be reached by a loopback request, or it was already returning an error before the change).' );
		}
		return false;
	}

	/** Record the current value of one cell, then write the new value. Returns backup id|WP_Error. */
	public static function update_cell( $table, $pk_col, $pk_val, $col, $new_value, $label ) {
		global $wpdb;
		$table = self::safe_table( $table );
		if ( ! $table || ! preg_match( '/^[a-zA-Z0-9_]+$/', $pk_col ) || ! preg_match( '/^[a-zA-Z0-9_]+$/', $col ) ) {
			return new WP_Error( 'itsm_db', __( 'Invalid table or column.', 'itsmalicious' ) );
		}
		$old = $wpdb->get_var( $wpdb->prepare( 'SELECT %i FROM %i WHERE %i = %s LIMIT 1', $col, $table, $pk_col, $pk_val ) );
		if ( null === $old ) {
			return new WP_Error( 'itsm_db', __( 'Row not found.', 'itsmalicious' ) );
		}
		$bid = self::backup( array( 'label' => substr( $label, 0, 190 ), 'table_name' => $table, 'pk_col' => $pk_col, 'pk_val' => (string) $pk_val, 'col' => $col, 'old_value' => $old, 'new_value' => is_null( $new_value ) ? null : (string) $new_value ) );
		if ( is_wp_error( $bid ) ) {
			return $bid; // nothing was changed
		}
		$site_before = ITSM_Firewall_Installer::site_state(); // baseline for the 'revert if the site breaks' check
		$wpdb->update( $table, array( $col => (string) $new_value ), array( $pk_col => $pk_val ), array( '%s' ), array( '%s' ) );
		self::flush_caches( $table, $pk_val );
		if ( self::broke_site( $site_before, $label ) ) {
			self::restore( $bid );
			ITSM_Utils::log( 'db_reverted', $label );
			return new WP_Error( 'itsm_reverted', __( 'The change made the site return an error, so it was reverted automatically.', 'itsmalicious' ) );
		}
		ITSM_Utils::log( 'db_update', $label );
		return $bid;
	}

	/** Delete a row with a JSON backup of it. */
	public static function delete_row( $table, $pk_col, $pk_val, $label ) {
		global $wpdb;
		$table = self::safe_table( $table );
		if ( ! $table || ! preg_match( '/^[a-zA-Z0-9_]+$/', $pk_col ) ) {
			return new WP_Error( 'itsm_db', __( 'Invalid table.', 'itsmalicious' ) );
		}
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE %i = %s', $table, $pk_col, $pk_val ), ARRAY_A );
		if ( ! $rows ) {
			return new WP_Error( 'itsm_db', __( 'Row not found.', 'itsmalicious' ) );
		}
		// Every row the DELETE will touch is backed up (a key may match more than one row).
		$bid = self::backup( array( 'label' => substr( $label, 0, 190 ), 'table_name' => $table, 'pk_col' => $pk_col, 'pk_val' => (string) $pk_val, 'col' => '*', 'old_value' => wp_json_encode( array( 'rows' => $rows ) ), 'new_value' => null ) );
		if ( is_wp_error( $bid ) ) {
			return $bid;
		}
		$site_before = ITSM_Firewall_Installer::site_state(); // baseline for the 'revert if the site breaks' check
		$wpdb->delete( $table, array( $pk_col => $pk_val ) );
		self::flush_caches( $table, $pk_val );
		if ( self::broke_site( $site_before, $label ) ) {
			self::restore( $bid );
			return new WP_Error( 'itsm_reverted', __( 'Removing the row made the site return an error, so it was restored automatically.', 'itsmalicious' ) );
		}
		ITSM_Utils::log( 'db_delete', $label );
		return $bid;
	}

	public static function restore( $bid ) {
		global $wpdb;
		$b = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_db_backups WHERE id = %d", $bid ) ); // phpcs:ignore
		if ( ! $b || $b->restored ) {
			return new WP_Error( 'itsm_db', __( 'Backup not found or already restored.', 'itsmalicious' ) );
		}
		$table = self::safe_table( $b->table_name );
		if ( ! $table ) {
			return new WP_Error( 'itsm_db', __( 'Invalid table.', 'itsmalicious' ) );
		}
		if ( $table === $wpdb->usermeta || $table === $wpdb->users ) {
			return new WP_Error( 'itsm_db', __( 'User accounts and their capabilities are managed on the WordPress Users screen; this entry cannot be undone here.', 'itsmalicious' ) );
		}
		if ( '*' === $b->col ) {
			$data = json_decode( $b->old_value, true );
			$rows = isset( $data['rows'] ) && is_array( $data['rows'] ) ? $data['rows'] : ( is_array( $data ) ? array( $data ) : array() );
			foreach ( $rows as $row ) {
				if ( is_array( $row ) ) {
					$wpdb->replace( $table, $row );
				}
			}
		} elseif ( 'cron_hook' === $b->col ) {
			// Merge the removed events back into the live cron array; events scheduled since stay untouched.
			// Each removed event is scheduled again through the cron API.
			$removed = json_decode( $b->old_value, true );
			foreach ( is_array( $removed ) ? $removed : array() as $ts => $hooks ) {
				foreach ( (array) $hooks as $hook => $events ) {
					foreach ( (array) $events as $event ) {
						$args = isset( $event['args'] ) && is_array( $event['args'] ) ? $event['args'] : array();
						if ( ! empty( $event['schedule'] ) ) {
							wp_schedule_event( (int) $ts, (string) $event['schedule'], (string) $hook, $args );
						} else {
							wp_schedule_single_event( (int) $ts, (string) $hook, $args );
						}
					}
				}
			}
		} elseif ( 'term' === $b->col ) {
			$data = json_decode( $b->old_value, true );
			foreach ( array( 'terms' => $wpdb->terms, 'term_taxonomy' => $wpdb->term_taxonomy, 'termmeta' => $wpdb->termmeta, 'term_relationships' => $wpdb->term_relationships ) as $key => $tname ) {
				foreach ( ( isset( $data[ $key ] ) ? (array) $data[ $key ] : array() ) as $row ) {
					if ( is_array( $row ) ) {
						$wpdb->replace( $tname, $row );
					}
				}
			}
			clean_term_cache( (int) $b->pk_val );
		} else {
			if ( ! preg_match( '/^[a-zA-Z0-9_]+$/', (string) $b->col ) || ! preg_match( '/^[a-zA-Z0-9_]+$/', (string) $b->pk_col ) ) {
				return new WP_Error( 'itsm_db', __( 'Invalid table or column.', 'itsmalicious' ) );
			}
			$wpdb->update( $table, array( $b->col => $b->old_value ), array( $b->pk_col => $b->pk_val ), array( '%s' ), array( '%s' ) );
		}
		$wpdb->update( self::table(), array( 'restored' => 1 ), array( 'id' => $bid ) );
		self::flush_caches( $table, $b->pk_val );
		ITSM_Utils::log( 'db_restore', $b->label );
		return true;
	}

	/** Undo every database change made after a timestamp (newest first). */
	public static function restore_since( $since_ts ) {
		global $wpdb;
		$n = 0;
		foreach ( $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}itsm_db_backups WHERE restored = 0 AND created_at >= %s ORDER BY id DESC", gmdate( 'Y-m-d H:i:s', $since_ts ) ) ) as $id ) { // phpcs:ignore
			if ( true === self::restore( (int) $id ) ) {
				$n++;
			}
		}
		return $n;
	}

	public static function history( $limit = 200 ) {
		global $wpdb;
		return $wpdb->get_results( $wpdb->prepare( "SELECT id, label, table_name, pk_col, pk_val, col, restored, created_at, LENGTH(old_value) AS size FROM {$wpdb->prefix}itsm_db_backups ORDER BY id DESC LIMIT %d", $limit ) ); // phpcs:ignore
	}

	private static function safe_table( $table ) {
		global $wpdb;
		$allowed = array( $wpdb->options, $wpdb->posts, $wpdb->postmeta, $wpdb->comments, $wpdb->commentmeta, $wpdb->terms, $wpdb->term_taxonomy, $wpdb->termmeta, $wpdb->term_relationships );
		return in_array( $table, $allowed, true ) ? $table : '';
	}

	/**
	 * Write the backup row. Returns its id, or a WP_Error when it could not be stored, in which
	 * case the caller must not change anything: a change without a backup is not reversible.
	 */
	private static function backup( array $row ) {
		global $wpdb;
		if ( ! self::ensure_table() ) {
			return new WP_Error( 'itsm_db', __( 'The undo table could not be created, so nothing was changed. Check the database user privileges (CREATE TABLE) and try again.', 'itsmalicious' ) );
		}
		$row['created_at'] = ITSM_Utils::now();
		$ok = $wpdb->insert( self::table(), $row );
		$bid = (int) $wpdb->insert_id;
		if ( false === $ok || $bid < 1 ) {
			return new WP_Error( 'itsm_db', sprintf( /* translators: %s: database error message */ __( 'The previous value could not be saved for undo, so nothing was changed. (%s)', 'itsmalicious' ), $wpdb->last_error ? $wpdb->last_error : __( 'the value may exceed the database packet size', 'itsmalicious' ) ) );
		}
		// Read back: a truncated backup would make the undo wrong.
		$len = (int) $wpdb->get_var( $wpdb->prepare( "SELECT LENGTH(old_value) FROM {$wpdb->prefix}itsm_db_backups WHERE id = %d", $bid ) ); // phpcs:ignore
		if ( $len !== strlen( (string) $row['old_value'] ) ) {
			$wpdb->delete( self::table(), array( 'id' => $bid ) );
			return new WP_Error( 'itsm_db', __( 'The backup of the previous value was truncated by the database, so nothing was changed.', 'itsmalicious' ) );
		}
		return $bid;
	}

	private static function ensure_table() {
		global $wpdb;
		static $ok = null;
		if ( null === $ok ) {
			$t  = self::table();
			$ok = ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $t ) ) === $t );
			if ( ! $ok ) {
				ITSM_Installer::install();
				$ok = ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $t ) ) === $t );
			}
		}
		return $ok;
	}

	private static function flush_group( $group ) {
		if ( function_exists( 'wp_cache_flush_group' ) && function_exists( 'wp_cache_supports' ) && wp_cache_supports( 'flush_group' ) ) {
			wp_cache_flush_group( $group );
			return true;
		}
		return false;
	}

	private static function flush_caches( $table, $pk ) {
		global $wpdb;
		if ( $table === $wpdb->options ) {
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'notoptions', 'options' );
			$name = $wpdb->get_var( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_id = %d", $pk ) ); // phpcs:ignore
			if ( $name ) {
				wp_cache_delete( $name, 'options' );
			}
		} elseif ( $table === $wpdb->posts ) {
			clean_post_cache( (int) $pk );
		} elseif ( $table === $wpdb->postmeta ) {
			$pid = (int) $wpdb->get_var( $wpdb->prepare( "SELECT post_id FROM {$wpdb->postmeta} WHERE meta_id = %d", $pk ) ); // phpcs:ignore
			if ( $pid ) {
				wp_cache_delete( $pid, 'post_meta' );
				clean_post_cache( $pid );
			} elseif ( ! self::flush_group( 'post_meta' ) ) {
				wp_cache_flush();
			}
		} elseif ( $table === $wpdb->terms || $table === $wpdb->term_taxonomy || $table === $wpdb->termmeta || $table === $wpdb->term_relationships ) {
			clean_term_cache( (int) $pk );
			self::flush_group( 'terms' );
		}
	}

	/* ----------------------------- Content cleaning ----------------------------- */

	/** Remove injected scripts, iframes, hidden blocks and known malicious URLs from any value shape. */
	public static function clean_value( $value ) {
		if ( is_string( $value ) ) {
			if ( is_serialized( $value ) ) {
				// A serialized blob is never regex-edited as text (the byte counts would no longer match):
				// it is decoded, cleaned structurally and encoded again, or left alone when it cannot be decoded.
				$u = ITSM_Utils::safe_unserialize( $value );
				if ( $u === $value || ITSM_Utils::has_incomplete_objects( $u ) ) {
					return $value; // unreadable, or objects of unknown classes: the administrator edits this one by hand
				}
				if ( is_array( $u ) || is_object( $u ) || is_string( $u ) ) {
					$out = serialize( self::clean_value( $u ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- restoring the stored format (handles double-serialized values too)
					return ITSM_Utils::safe_unserialize( $out ) === $out ? $value : $out; // must round-trip, otherwise keep the original
				}
				return $value;
			}
			$t = trim( $value );
			if ( strlen( $t ) > 1 && ( '[' === $t[0] || '{' === $t[0] ) ) {
				$j = json_decode( $t, true );
				if ( null !== $j && json_last_error() === JSON_ERROR_NONE ) {
					return wp_json_encode( self::clean_value( $j ) );
				}
			}
			return self::clean_string( $value );
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $k => $v ) {
				$value[ $k ] = self::clean_value( $v );
			}
			return $value;
		}
		if ( is_object( $value ) ) {
			foreach ( get_object_vars( $value ) as $k => $v ) {
				$value->$k = self::clean_value( $v );
			}
		}
		return $value;
	}

	public static function clean_string( $s ) {
		if ( ! self::is_suspicious( $s ) ) {
			return $s;
		}
		$patterns = array(
			'/<script\b[^>]*>.*?<\/script>/is',
			'/<script\b[^>]*\/>/i',
			'/<iframe\b[^>]*>.*?<\/iframe>/is',
			'/<(div|span|p)[^>]+style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px)[^"\']*["\'][^>]*>.*?<\/\1>/is',
			'/\bon(?:load|error|click|mouseover|focus)\s*=\s*(["\']).*?\1/i',
		);
		foreach ( ITSM_Signatures::malicious_url_patterns() as $rx ) {
			$patterns[] = '/<a\b[^>]*href\s*=\s*["\']' . substr( $rx, 1, -2 ) . '["\'][^>]*>.*?<\/a>/is';
			$patterns[] = $rx;
		}
		$patterns[] = '/(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|atob|unescape|String\.fromCharCode)\s*\([^;]{0,2000};?/i';
		$out = $s;
		foreach ( $patterns as $rx ) {
			$r = preg_replace( $rx, '', $out );
			if ( null === $r ) {
				return $s; // backtrack limit or bad input: leave the value exactly as it was rather than emptying it
			}
			$out = $r;
		}
		return $out;
	}

	/** Does a string contain something that only an injection would put in post/option/meta content? */
	public static function is_suspicious( $s ) {
		if ( ! is_string( $s ) || '' === $s ) {
			return false;
		}
		// Only obfuscation markers count: legitimate embeds use document.write, window.location and js.src = "https://…" all the time.
		if ( preg_match( '/<script\b[^>]*>[^<]*(?:eval\s*\(\s*(?:atob|unescape|String\.fromCharCode|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k)|document\.write\s*\(\s*(?:unescape|atob)\s*\(|String\.fromCharCode\s*\((?:\s*\d+\s*,){20,})/i', $s ) ) {
			return true;
		}
		if ( preg_match( '/<script\b[^>]+src\s*=\s*["\']https?:\/\/(?:(?:\d{1,3}\.){3}\d{1,3}|[^"\']+\.(?:tk|ml|ga|cf|gq|xyz|top|icu|click|loan))\//i', $s ) ) {
			return true;
		}
		// Hidden iframes: the Google Tag Manager / Facebook pixel "noscript" frames are hidden by design, so
		// only frames pointing somewhere other than the known tag managers and analytics services count.
		if ( preg_match_all( '/<iframe\b[^>]*>/i', $s, $fm ) ) {
			foreach ( $fm[0] as $tag ) {
				if ( preg_match( '/(?:width\s*=\s*["\']?0\b|height\s*=\s*["\']?0\b|display\s*:\s*none|visibility\s*:\s*hidden)/i', $tag ) && ! ITSM_Signatures::is_trusted_embed( $tag ) ) {
					return true;
				}
			}
		}
		if ( preg_match( '/(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|atob|unescape|String\.fromCharCode)\s*\(/i', $s ) ) {
			return true;
		}
		foreach ( ITSM_Signatures::malicious_url_patterns() as $rx ) {
			if ( preg_match( $rx, $s ) ) {
				return true;
			}
		}
		// Inline scripts stored in the database (page builder "custom code", header/footer script settings) are
		// inspected like the scripts in the rendered page.
		if ( preg_match_all( '#<script\b[^>]*>(.*?)</script>#is', $s, $mm ) ) {
			foreach ( $mm[1] as $code ) {
				if ( '' !== trim( $code ) && ITSM_Scanner::inspect_script( $code ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/* ----------------------------- Inspection ----------------------------- */

	/** Options whose values contain injection markers. Returns rows (option_id, option_name, snippet). */
	public static function suspicious_options( $limit = 200 ) {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, option_value FROM {$wpdb->options} WHERE option_name NOT LIKE %s AND option_name NOT LIKE %s AND (option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s) LIMIT %d", $wpdb->esc_like( 'itsm_' ) . '%', $wpdb->esc_like( '_transient_itsm_' ) . '%', '%' . $wpdb->esc_like( '<script' ) . '%', '%' . $wpdb->esc_like( '<iframe' ) . '%', '%' . $wpdb->esc_like( 'eval(' ) . '%', '%' . $wpdb->esc_like( 'base64_decode(' ) . '%', $limit ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- read-only scan of options for injected code
		$out  = array();
		foreach ( $rows as $r ) {
			$flat = self::flatten( $r->option_value );
			if ( self::is_suspicious( $flat ) ) {
				$pos   = self::first_marker( $flat );
				$out[] = array( 'id' => (int) $r->option_id, 'name' => $r->option_name, 'snippet' => ITSM_Scanner::snippet( $flat, $pos, 220 ), 'size' => strlen( $r->option_value ) );
			}
		}
		return $out;
	}

	/** Post meta values with injection markers (page-builder data, custom fields, SEO fields). */
	public static function suspicious_postmeta( $limit = 300 ) {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT meta_id, post_id, meta_key, meta_value FROM {$wpdb->postmeta} WHERE meta_key NOT LIKE %s AND (meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s) LIMIT %d", $wpdb->esc_like( '_itsm' ) . '%', '%' . $wpdb->esc_like( '<script' ) . '%', '%' . $wpdb->esc_like( '<iframe' ) . '%', '%' . $wpdb->esc_like( 'eval(' ) . '%', $limit ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- read-only scan of post meta for injected code
		$out  = array();
		foreach ( $rows as $r ) {
			$flat = self::flatten( $r->meta_value );
			if ( self::is_suspicious( $flat ) ) {
				$out[] = array( 'id' => (int) $r->meta_id, 'post_id' => (int) $r->post_id, 'key' => $r->meta_key, 'snippet' => ITSM_Scanner::snippet( $flat, self::first_marker( $flat ), 220 ) );
			}
		}
		return $out;
	}

	/** Cron entries that look injected: suspicious hook names, URLs/code in arguments, or no registered callback. */
	public static function suspicious_cron() {
		$cron = get_option( 'cron' );
		$out  = array();
		if ( ! is_array( $cron ) ) {
			return $out;
		}
		foreach ( $cron as $ts => $hooks ) {
			if ( ! is_array( $hooks ) ) {
				continue;
			}
			foreach ( $hooks as $hook => $events ) {
				$args_str = wp_json_encode( $events );
				$bad      = '';
				if ( preg_match( '/wp_vcd|wp_cd_|_check_|tmpcontent|theme_modules|wp-tmp|wp-feed|^[a-f0-9]{12,}$|^wp_update_plugins_|^wp_update_themes_|^wp_vcd_|^wp_cron_(?:plugins|themes)_|wp_add_(?:user|admin)/i', $hook ) ) {
					$bad = __( 'hook name used by known malware', 'itsmalicious' );
				} elseif ( preg_match( '/https?:\\\\?\/\\\\?\/|eval\(|base64_decode|<\?php/i', $args_str ) ) {
					$bad = __( 'URL or code in the event arguments', 'itsmalicious' );
				}
				// Hooks nobody registers are usually leftovers of removed plugins, and many plugins only
				// register their cron callbacks in cron context, so that is deliberately NOT a finding.
				if ( $bad ) {
					$out[] = array( 'hook' => $hook, 'time' => (int) $ts, 'why' => $bad, 'args' => ITSM_Scanner::snippet( $args_str, 0, 160 ), 'severity' => 'critical' );
				}
			}
		}
		return $out;
	}

	/**
	 * Remove a cron hook entirely (all schedules). Only the removed events are backed up, and undo
	 * merges them back, so events scheduled in the meantime (future posts, shop jobs) are never lost.
	 */
	public static function remove_cron_hook( $hook ) {
		global $wpdb;
		$id = $wpdb->get_var( $wpdb->prepare( "SELECT option_id FROM {$wpdb->options} WHERE option_name = %s", 'cron' ) ); // phpcs:ignore
		if ( ! $id ) {
			return new WP_Error( 'itsm_db', __( 'Cron option not found.', 'itsmalicious' ) );
		}
		$cron    = get_option( 'cron' ); // read only: the removal below goes through wp_unschedule_hook()
		$removed = array();
		foreach ( is_array( $cron ) ? $cron : array() as $ts => $hooks ) {
			if ( is_array( $hooks ) && isset( $hooks[ $hook ] ) ) {
				$removed[ $ts ] = array( $hook => $hooks[ $hook ] );
			}
		}
		if ( ! $removed ) {
			return new WP_Error( 'itsm_db', __( 'That scheduled task no longer exists.', 'itsmalicious' ) );
		}
		$label = 'remove cron hook ' . $hook;
		$bid   = self::backup( array( 'label' => substr( $label, 0, 190 ), 'table_name' => $wpdb->options, 'pk_col' => 'option_id', 'pk_val' => (string) $id, 'col' => 'cron_hook', 'old_value' => wp_json_encode( $removed ), 'new_value' => $hook ) );
		if ( is_wp_error( $bid ) ) {
			return $bid;
		}
		$site_before = ITSM_Firewall_Installer::site_state(); // baseline for the 'revert if the site breaks' check
		wp_unschedule_hook( $hook );
		if ( self::broke_site( $site_before, $label ) ) {
			self::restore( $bid );
			ITSM_Utils::log( 'db_reverted', $label );
			return new WP_Error( 'itsm_reverted', __( 'The change made the site return an error, so it was reverted automatically.', 'itsmalicious' ) );
		}
		ITSM_Utils::log( 'db_update', $label );
		return $bid;
	}

	/**
	 * Delete a spam term the WordPress way (wp_delete_term handles relationships, default category
	 * and caches) after backing up every row it touches, so the term can be put back exactly.
	 */
	public static function delete_term( $term_id, $taxonomy, $label ) {
		global $wpdb;
		$term_id = (int) $term_id;
		$term    = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->terms} WHERE term_id = %d", $term_id ), ARRAY_A ); // phpcs:ignore
		if ( ! $term ) {
			return new WP_Error( 'itsm_db', __( 'Term not found.', 'itsmalicious' ) );
		}
		$tt  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->term_taxonomy} WHERE term_id = %d", $term_id ), ARRAY_A ); // phpcs:ignore
		$ids = array_map( 'intval', wp_list_pluck( $tt, 'term_taxonomy_id' ) );
		$rel = array();
		if ( $ids ) {
			$rel = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->term_relationships} WHERE FIND_IN_SET( term_taxonomy_id, %s )", implode( ',', $ids ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- backup of the term's rows before it is removed; the list holds integers only
		}
		$meta = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->termmeta} WHERE term_id = %d", $term_id ), ARRAY_A ); // phpcs:ignore
		$bid  = self::backup( array( 'label' => substr( $label, 0, 190 ), 'table_name' => $wpdb->terms, 'pk_col' => 'term_id', 'pk_val' => (string) $term_id, 'col' => 'term', 'old_value' => wp_json_encode( array( 'terms' => array( $term ), 'term_taxonomy' => $tt, 'term_relationships' => $rel, 'termmeta' => $meta ) ), 'new_value' => null ) );
		if ( is_wp_error( $bid ) ) {
			return $bid;
		}
		$site_before = ITSM_Firewall_Installer::site_state(); // baseline for the 'revert if the site breaks' check
		$taxonomies = $taxonomy ? array( $taxonomy ) : wp_list_pluck( $tt, 'taxonomy' );
		foreach ( array_unique( $taxonomies ) as $tax ) {
			$r = wp_delete_term( $term_id, $tax );
			if ( is_wp_error( $r ) ) {
				self::restore( $bid );
				return $r;
			}
		}
		if ( self::broke_site( $site_before, $label ) ) {
			self::restore( $bid );
			return new WP_Error( 'itsm_reverted', __( 'Removing the term made the site return an error, so it was restored automatically.', 'itsmalicious' ) );
		}
		ITSM_Utils::log( 'db_delete', $label );
		return $bid;
	}

	/** Terms (categories/tags) whose names are gambling or pharma spam. */
	public static function spam_terms( $limit = 200 ) {
		global $wpdb;
		$cg   = ITSM_Content_Guard::instance();
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT t.term_id, t.name, t.slug, tt.taxonomy, tt.count FROM {$wpdb->terms} t INNER JOIN {$wpdb->term_taxonomy} tt ON tt.term_id = t.term_id WHERE tt.taxonomy IN ('category','post_tag') LIMIT %d", 5000 ) ); // phpcs:ignore
		$out  = array();
		foreach ( $rows as $r ) {
			$h = $cg->find( $r->name . ' ' . $r->slug );
			if ( $h['count'] > 0 || preg_match( '/viagra|cialis|levitra|tramadol|xanax|\bporn\b|\bxxx\b/i', $r->name . ' ' . $r->slug ) ) {
				$out[] = array( 'id' => (int) $r->term_id, 'name' => $r->name, 'slug' => $r->slug, 'taxonomy' => $r->taxonomy, 'count' => (int) $r->count );
				if ( count( $out ) >= $limit ) {
					break;
				}
			}
		}
		return $out;
	}

	/** Capabilities that amount to administrator access when granted directly to a user. */
	public static function dangerous_caps() {
		return array( 'manage_options', 'edit_plugins', 'edit_themes', 'install_plugins', 'update_core', 'unfiltered_html', 'unfiltered_upload', 'edit_users', 'delete_users', 'promote_users', 'create_users' );
	}

	/** Users who hold administrator capability through usermeta but have no visible administrator role, or extra capabilities injected. */
	public static function suspicious_users() {
		global $wpdb;
		$out = array();
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value AS caps FROM {$wpdb->users} u INNER JOIN {$wpdb->usermeta} m ON m.user_id = u.ID AND m.meta_key = %s LIMIT %d", $wpdb->prefix . 'capabilities', 2000 ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- read-only report of accounts holding capabilities
		foreach ( $rows as $r ) {
			$caps = ITSM_Utils::safe_unserialize( $r->caps );
			if ( ! is_array( $caps ) ) {
				continue;
			}
			$roles = array_keys( array_filter( $caps, function ( $v, $k ) { return $v && wp_roles()->is_role( $k ); }, ARRAY_FILTER_USE_BOTH ) );
			$extra = array_keys( array_filter( $caps, function ( $v, $k ) { return $v && ! wp_roles()->is_role( $k ); }, ARRAY_FILTER_USE_BOTH ) );
			$danger = array_intersect( $extra, self::dangerous_caps() );
			if ( $danger && ! in_array( 'administrator', $roles, true ) ) {
				$out[] = array( 'id' => (int) $r->ID, 'login' => $r->user_login, 'email' => $r->user_email, 'roles' => $roles, 'caps' => array_values( $danger ) );
			}
		}
		return $out;
	}

	/* ----------------------------- helpers ----------------------------- */

	private static function flatten( $value ) {
		if ( is_serialized( $value ) ) {
			$u = ITSM_Utils::safe_unserialize( $value );
			if ( is_array( $u ) || is_object( $u ) ) {
				return wp_json_encode( $u, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
			}
		}
		return (string) $value;
	}

	private static function first_marker( $s ) {
		if ( preg_match( '/<script|<iframe|eval\s*\(|base64_decode/i', $s, $m, PREG_OFFSET_CAPTURE ) ) {
			return $m[0][1];
		}
		return 0;
	}
}
