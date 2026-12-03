<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Proactive hardening toggles. */
class ITSM_Hardening {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function boot() {
		if ( ITSM_Options::get( 'harden_disable_file_editor' ) ) {
			// Same effect as the DISALLOW_FILE_EDIT constant (WordPress maps these capabilities to
			// do_not_allow), without defining a global constant on the site owner's behalf.
			add_filter( 'map_meta_cap', array( $this, 'block_file_editor' ), 10, 2 );
		}
		if ( ITSM_Options::get( 'harden_remove_generator' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}
		if ( ITSM_Options::get( 'hide_version' ) && ! is_admin() && 'wp-login.php' !== ( isset( $GLOBALS['pagenow'] ) ? $GLOBALS['pagenow'] : '' ) ) { // public pages only: the dashboard and the login screen are left alone
			add_filter( 'style_loader_src', array( $this, 'strip_ver' ), 999 );
			add_filter( 'script_loader_src', array( $this, 'strip_ver' ), 999 );
		}
		if ( ITSM_Options::get( 'harden_block_user_enum_rest' ) ) {
			add_filter( 'rest_endpoints', array( $this, 'rest_users' ) );
			add_filter( 'rest_authentication_errors', array( $this, 'rest_users_auth' ) );
		}
		if ( ITSM_Options::get( 'harden_proactive_defense' ) ) {
			add_filter( 'pre_update_option_active_plugins', array( $this, 'watch_active_plugins' ), 10, 2 );
			add_action( 'set_user_role', array( $this, 'watch_role_change' ), 10, 3 );
			add_action( 'user_register', array( $this, 'watch_user_register' ) );
			add_action( 'updated_option', array( $this, 'watch_options' ), 10, 3 );
		}
	}

	/** Removes the theme and plugin code editors for every user while "Disable the code editor" is on. */
	public function block_file_editor( $caps, $cap ) {
		if ( 'edit_files' === $cap || 'edit_plugins' === $cap || 'edit_themes' === $cap ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	/** Only strip the ver= query when it reveals the WordPress version; plugin assets keep their own cache-busting version. */
	public function strip_ver( $src ) {
		global $wp_version;
		if ( $src && false !== strpos( $src, 'ver=' ) ) {
			$q = wp_parse_url( $src, PHP_URL_QUERY );
			parse_str( (string) $q, $args );
			if ( isset( $args['ver'] ) && ( (string) $args['ver'] === (string) $wp_version || preg_match( '#/(wp-includes|wp-admin)/#', $src ) ) ) {
				$src = add_query_arg( 'ver', substr( ITSM_Utils::sign( 'ver|' . $args['ver'] ), 0, 10 ), $src ); // replaced, not removed: caches still refresh after an update
			}
		}
		return $src;
	}

	public function rest_users( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}
		unset( $endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)'] );
		return $endpoints;
	}

	public function rest_users_auth( $result ) {
		if ( ! empty( $result ) || is_user_logged_in() ) {
			return $result;
		}
		if ( preg_match( '#/wp/v2/users#', ITSM_Utils::request_uri() ) ) {
			return new WP_Error( 'itsm_rest_forbidden', __( 'User listing is disabled.', 'itsmalicious' ), array( 'status' => 401 ) );
		}
		return $result;
	}

	public function watch_active_plugins( $new, $old ) {
		$added = array_diff( (array) $new, (array) $old );
		if ( $added && ! ( is_admin() && current_user_can( 'activate_plugins' ) ) && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			ITSM_Utils::log( 'suspicious_plugin_activation', implode( ',', $added ) );
			ITSM_Notify::critical( __( 'Plugin activated outside of the admin', 'itsmalicious' ), sprintf( /* translators: %1$s: administrator session text */ __( 'The following plugin(s) were activated by a request that was not an authenticated administrator session: %s. This is a common malware behaviour; review your plugins immediately.', 'itsmalicious' ), implode( ', ', $added ) ) );
		}
		return $new;
	}

	public function watch_role_change( $user_id, $role, $old_roles ) {
		if ( 'administrator' === $role && ! in_array( 'administrator', (array) $old_roles, true ) ) {
			$actor = get_current_user_id();
			ITSM_Utils::log( 'admin_role_granted', "user $user_id by $actor" );
			if ( ! $actor || ! user_can( $actor, 'promote_users' ) ) {
				ITSM_Notify::critical( __( 'Administrator role granted suspiciously', 'itsmalicious' ), sprintf( /* translators: %1$d: User ID number */ __( 'User ID %d was promoted to Administrator by a request without proper privileges.', 'itsmalicious' ), $user_id ) );
			}
		}
	}

	public function watch_user_register( $user_id ) {
		$u = get_userdata( $user_id );
		if ( $u && in_array( 'administrator', (array) $u->roles, true ) ) {
			$actor = get_current_user_id();
			if ( ! $actor || ! user_can( $actor, 'create_users' ) ) {
				ITSM_Utils::log( 'admin_created_suspicious', "user $user_id" );
				ITSM_Notify::critical( __( 'New administrator created outside WordPress admin', 'itsmalicious' ), sprintf( /* translators: %1$s: user login name, %2$d: user ID */ __( 'Administrator account "%1$s" (ID %2$d) was created by a request without proper privileges.', 'itsmalicious' ), $u->user_login, $user_id ) );
			}
		}
	}

	public function watch_options( $option, $old, $new ) {
		$watch = array( 'siteurl', 'home', 'admin_email', 'users_can_register', 'default_role' );
		if ( in_array( $option, $watch, true ) && $old !== $new ) {
			ITSM_Utils::log( 'critical_option_changed', "$option: " . maybe_serialize( $old ) . ' -> ' . maybe_serialize( $new ) );
			if ( ! current_user_can( 'manage_options' ) ) {
				ITSM_Notify::critical( __( 'Critical setting changed', 'itsmalicious' ), sprintf( /* translators: %1$s: option name, %2$s: old value, %3$s: new value */ __( 'The "%1$s" option was changed from "%2$s" to "%3$s" by a request without administrator privileges.', 'itsmalicious' ), $option, maybe_serialize( $old ), maybe_serialize( $new ) ) );
			}
		}
	}

}
