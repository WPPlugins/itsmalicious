<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- Queries run against the plugin's own custom tables (wp_itsm_*), which have no WordPress API; results are request-scoped security data that must not be served stale from an object cache.

/** Scan result storage. */
class ITSM_Issues {

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'itsm_issues';
	}

	public static function add( $scan_id, $type, $severity, $title, $details = '', array $data = array(), $sig_seed = '' ) {
		global $wpdb;
		$signature = md5( $type . '|' . ( $sig_seed ? $sig_seed : $title ) );
		$existing  = $wpdb->get_row( $wpdb->prepare( "SELECT id, status FROM {$wpdb->prefix}itsm_issues WHERE signature = %s", $signature ) ); // phpcs:ignore
		if ( $existing ) {
			$update = array( 'scan_id' => $scan_id, 'details' => $details, 'data' => wp_json_encode( $data ), 'severity' => $severity, 'title' => $title );
			if ( 'resolved' === $existing->status ) {
				$update['status']   = 'new'; // it came back: reopen
				$update['found_at'] = ITSM_Utils::now();
			}
			$wpdb->update( self::table(), $update, array( 'id' => $existing->id ) );
			return 'ignored' === $existing->status ? false : (int) $existing->id;
		}
		$wpdb->insert(
			self::table(),
			array(
				'scan_id'    => $scan_id,
				'issue_type' => $type,
				'severity'   => $severity,
				'status'     => 'new',
				'signature'  => $signature,
				'title'      => $title,
				'details'    => $details,
				'data'       => wp_json_encode( $data ),
				'found_at'   => ITSM_Utils::now(),
			)
		);
		return (int) $wpdb->insert_id;
	}

	public static function get( $id ) {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_issues WHERE id = %d", $id ) ); // phpcs:ignore
		if ( $row ) {
			$row->data = json_decode( $row->data, true );
		}
		return $row;
	}

	public static function all( $args = array() ) {
		global $wpdb;
		$status = isset( $args['status'] ) ? $args['status'] : 'new';
		$limit  = isset( $args['limit'] ) ? (int) $args['limit'] : 500;
		$rows   = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_issues WHERE status = %s ORDER BY FIELD(severity,'critical','high','medium','low','info'), found_at DESC LIMIT %d", $status, $limit ) ); // phpcs:ignore
		foreach ( $rows as $r ) {
			$r->data = json_decode( $r->data, true );
		}
		return $rows;
	}

	/** A page of issues of one status, in the same order the admin table uses (used by Central). */
	public static function page( $status = 'new', $limit = 200, $offset = 0 ) {
		global $wpdb;
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_issues WHERE status = %s ORDER BY FIELD(severity,'critical','high','medium','low','info'), found_at DESC LIMIT %d OFFSET %d", $status, max( 1, (int) $limit ), max( 0, (int) $offset ) ) ); // phpcs:ignore
		foreach ( (array) $rows as $r ) {
			$r->data = json_decode( $r->data, true );
		}
		return (array) $rows;
	}

	public static function count_status( $status = 'new' ) {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_issues WHERE status = %s", $status ) ); // phpcs:ignore
	}

	public static function counts() {
		global $wpdb;
		$out = array( 'new' => 0, 'ignored' => 0, 'resolved' => 0, 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0 );
		foreach ( $wpdb->get_results( "SELECT status, severity, COUNT(*) c FROM {$wpdb->prefix}itsm_issues GROUP BY status, severity" ) as $r ) { // phpcs:ignore
			$out[ $r->status ] = ( $out[ $r->status ] ?? 0 ) + (int) $r->c;
			if ( 'new' === $r->status ) {
				$out[ $r->severity ] = ( $out[ $r->severity ] ?? 0 ) + (int) $r->c;
			}
		}
		return $out;
	}

	/** Open issues (status "new") of the given types, with their data decoded. */
	public static function open_of_types( array $types ) {
		global $wpdb;
		$types = array_values( array_filter( array_map( 'sanitize_key', $types ) ) );
		if ( ! $types ) {
			return array();
		}
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}itsm_issues WHERE status = 'new' AND FIND_IN_SET( issue_type, %s )", implode( ',', $types ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- plugin's own table; sanitize_key() values hold no comma
		foreach ( (array) $rows as $r ) {
			$r->data = json_decode( $r->data, true );
		}
		return (array) $rows;
	}

	/** Changes the title, details, severity and/or data of an issue. */
	public static function update_fields( $id, array $fields ) {
		global $wpdb;
		$fields = array_intersect_key( $fields, array_flip( array( 'title', 'details', 'severity', 'data' ) ) );
		if ( isset( $fields['data'] ) ) {
			$fields['data'] = wp_json_encode( $fields['data'] );
		}
		if ( $fields ) {
			$wpdb->update( self::table(), $fields, array( 'id' => (int) $id ) );
		}
	}

	public static function set_status( $id, $status ) {
		global $wpdb;
		$wpdb->update( self::table(), array( 'status' => $status ), array( 'id' => (int) $id ) );
	}

	public static function delete( $id ) {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'id' => (int) $id ) );
	}

	/** Mark issues not seen in the latest scan as resolved. */
	public static function resolve_stale( $scan_id ) {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->prefix}itsm_issues SET status = 'resolved' WHERE status = 'new' AND scan_id <> %s", $scan_id ) ); // phpcs:ignore
	}

	public static function reset_ignored() {
		global $wpdb;
		$wpdb->query( "UPDATE {$wpdb->prefix}itsm_issues SET status = 'new' WHERE status = 'ignored'" ); // phpcs:ignore
	}
}
