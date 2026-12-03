<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Small JSON client for the itsmalicious.com plugin API. Nothing in the plugin calls it unless the
 * administrator registered the site, switched the threat feeds on or connected the site to Central
 * (see ITSM_Services and ITSM_Central); the readme "External services" section lists every request.
 */
class ITSM_Api {

	const DEFAULT_BASE = 'https://itsmalicious.com/api/v1/';
	const TIMEOUT      = 10;

	/** Base URL; the ITSM_API_BASE constant and the `itsm_api_base` filter point a staging copy at a test server. */
	public static function base() {
		$base = defined( 'ITSM_API_BASE' ) && ITSM_API_BASE ? ITSM_API_BASE : self::DEFAULT_BASE;
		return trailingslashit( apply_filters( 'itsm_api_base', $base ) );
	}

	/** Headers every request carries: plugin version and the site address the request is made for. */
	public static function headers( array $extra = array() ) {
		return array_merge(
			array(
				'Content-Type'  => 'application/json',
				'Accept'        => 'application/json',
				'X-ITSM-Plugin' => ITSM_VERSION,
				'X-ITSM-Site'   => home_url(),
			),
			$extra
		);
	}

	/** Authorization header for the site token issued at registration ('' when not registered). */
	public static function bearer() {
		$token = ITSM_Services::site_token();
		return '' !== $token ? array( 'Authorization' => 'Bearer ' . $token ) : array();
	}

	/**
	 * POST JSON. Returns the decoded `{ok:true,...}` array or a WP_Error whose code is the API error
	 * code (invalid_token, registration_required, ...) or `http_error` / `bad_response`.
	 */
	public static function request( $endpoint, array $body = array(), array $headers = array(), $method = 'POST' ) {
		return self::request_raw( $endpoint, 'GET' === $method ? '' : (string) wp_json_encode( $body ), $headers, $method );
	}

	/** GET with the site token (feeds). */
	public static function get( $path, array $query = array() ) {
		if ( '' === ITSM_Services::site_token() ) {
			return new WP_Error( 'registration_required', __( 'This site is not registered with itsmalicious.com.', 'itsmalicious' ) );
		}
		$endpoint = ltrim( $path, '/' );
		if ( $query ) {
			$endpoint = add_query_arg( array_map( 'strval', $query ), $endpoint );
		}
		return self::request_raw( $endpoint, '', self::bearer(), 'GET' );
	}

	/**
	 * Same as request() with an already encoded body, so a caller can sign the exact bytes sent.
	 *
	 * @param string $endpoint e.g. "central/report".
	 * @param string $raw_body JSON string ('' for GET).
	 * @param array  $headers  extra headers (Authorization, signature headers).
	 * @param string $method
	 */
	public static function request_raw( $endpoint, $raw_body, array $headers = array(), $method = 'POST' ) {
		$url  = self::base() . ltrim( $endpoint, '/' );
		$args = array(
			'timeout'     => self::TIMEOUT,
			'redirection' => 2,
			'user-agent'  => 'itsMalicious/' . ITSM_VERSION,
			'headers'     => self::headers( $headers ),
			'method'      => $method,
		);
		if ( 'GET' !== $method ) {
			$args['body'] = (string) $raw_body;
		}
		$res = 'GET' === $method ? wp_remote_get( $url, $args ) : wp_remote_post( $url, $args );
		if ( is_wp_error( $res ) ) {
			return new WP_Error( 'http_error', $res->get_error_message(), array( 'network' => true ) );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$json = json_decode( (string) wp_remote_retrieve_body( $res ), true );
		if ( ! is_array( $json ) ) {
			/* translators: %d: HTTP status code */
			return new WP_Error( 'bad_response', sprintf( __( 'itsmalicious.com answered with an unexpected response (HTTP %d).', 'itsmalicious' ), $code ), array( 'network' => $code >= 500 || 0 === $code, 'status' => $code ) );
		}
		if ( empty( $json['ok'] ) ) {
			$err = isset( $json['code'] ) && '' !== $json['code'] ? sanitize_key( $json['code'] ) : 'api_error';
			$msg = isset( $json['error'] ) && '' !== $json['error'] ? sanitize_text_field( $json['error'] ) : __( 'The request was refused by itsmalicious.com.', 'itsmalicious' );
			return new WP_Error( $err, $msg, array( 'status' => $code, 'detail' => isset( $json['detail'] ) ? $json['detail'] : '' ) );
		}
		return $json;
	}

	/** Plain-English version of an API error for the admin screens. */
	public static function friendly_error( WP_Error $e ) {
		$data = (array) $e->get_error_data();
		if ( ! empty( $data['network'] ) || 'http_error' === $e->get_error_code() ) {
			/* translators: %s: technical error message */
			return sprintf( __( 'itsmalicious.com could not be reached from this server (%s). Check that outgoing HTTPS connections are allowed and try again.', 'itsmalicious' ), $e->get_error_message() );
		}
		return $e->get_error_message();
	}
}
