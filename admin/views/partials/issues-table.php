<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$itsm_status = isset( $itsm_status ) ? $itsm_status : 'new';
$issues      = ITSM_Issues::all( array( 'status' => $itsm_status, 'limit' => 1000 ) );
$sev_label   = array( 'critical' => __( 'Critical', 'itsmalicious' ), 'high' => __( 'High', 'itsmalicious' ), 'medium' => __( 'Medium', 'itsmalicious' ), 'low' => __( 'Low', 'itsmalicious' ), 'info' => __( 'Info', 'itsmalicious' ) );
$type_icon   = array( 'malware' => 'dashicons-warning', 'core_modified' => 'dashicons-wordpress', 'core_missing' => 'dashicons-wordpress', 'core_unknown' => 'dashicons-wordpress', 'core_build' => 'dashicons-wordpress', 'plugin_outdated' => 'dashicons-admin-plugins', 'plugin_modified' => 'dashicons-admin-plugins', 'plugin_unknown' => 'dashicons-admin-plugins', 'plugin_abandoned' => 'dashicons-admin-plugins', 'plugin_removed' => 'dashicons-admin-plugins', 'theme_outdated' => 'dashicons-admin-appearance', 'theme_suspicious' => 'dashicons-admin-appearance', 'theme_modified' => 'dashicons-admin-appearance', 'theme_unknown' => 'dashicons-admin-appearance', 'plugin_missing' => 'dashicons-admin-plugins', 'vulnerability' => 'dashicons-shield', 'wp_outdated' => 'dashicons-update', 'weak_password' => 'dashicons-admin-users', 'breached_password' => 'dashicons-admin-users', 'admin_suspicious' => 'dashicons-admin-users', 'post_malicious' => 'dashicons-admin-post', 'comment_malicious' => 'dashicons-admin-comments', 'gambling_post' => 'dashicons-money-alt', 'gambling_home' => 'dashicons-money-alt', 'public_file' => 'dashicons-visibility', 'db_option' => 'dashicons-database', 'db_cron' => 'dashicons-clock', 'db_postmeta' => 'dashicons-database', 'db_term' => 'dashicons-tag', 'db_caps' => 'dashicons-admin-users', 'blocklist' => 'dashicons-flag', 'option' => 'dashicons-admin-settings', 'option_malicious' => 'dashicons-admin-settings', 'file_changes' => 'dashicons-media-code', 'disk_space' => 'dashicons-database', 'debug_mode' => 'dashicons-editor-code', 'root_unknown' => 'dashicons-media-default', 'server_error' => 'dashicons-info', 'php_version' => 'dashicons-editor-code', 'file_perms' => 'dashicons-lock' );
if ( ! $issues ) :
	?>
	<div class="itsm-empty"><span class="dashicons dashicons-yes-alt"></span><p><?php echo 'new' === $itsm_status ? esc_html__( 'No open issues. Your site looks clean!', 'itsmalicious' ) : esc_html__( 'Nothing here.', 'itsmalicious' ); ?></p></div>
	<?php
	return;
endif;
?>
<div class="itsm-issues">
<?php foreach ( $issues as $i ) :
	$d = (array) $i->data;
	?>
	<div class="itsm-issue itsm-sev-<?php echo esc_attr( $i->severity ); ?>" data-id="<?php echo (int) $i->id; ?>">
		<div class="itsm-issue-icon"><span class="dashicons <?php echo esc_attr( isset( $type_icon[ $i->issue_type ] ) ? $type_icon[ $i->issue_type ] : 'dashicons-info' ); ?>"></span></div>
		<div class="itsm-issue-main">
			<div class="itsm-issue-title"><span class="itsm-sev"><?php echo esc_html( $sev_label[ $i->severity ] ?? $i->severity ); ?></span><span><?php echo esc_html( $i->title ); ?></span></div>
			<div class="itsm-issue-meta">
				<?php
				$meta = array();
				if ( ! empty( $d['path'] ) ) { $meta[] = '<span class="itsm-meta-path">' . esc_html( ltrim( ITSM_Utils::rel( $d['path'] ), '/' ) ) . '</span>'; }
				if ( ! empty( $d['owner'] ) ) { $meta[] = esc_html( ucfirst( $d['owner_type'] ) ) . ' <b>' . esc_html( $d['owner'] ) . '</b>'; }
				$meta[] = esc_html( ucwords( str_replace( '_', ' ', $i->issue_type ) ) );
				if ( ! empty( $d['path'] ) && file_exists( $d['path'] ) ) { $meta[] = esc_html( sprintf( /* translators: %1$s: time ago */ __( 'modified %s ago', 'itsmalicious' ), human_time_diff( filemtime( $d['path'] ) ) ) ); } else { $meta[] = esc_html( sprintf( /* translators: %1$s: time ago */ __( 'found %s ago', 'itsmalicious' ), human_time_diff( strtotime( $i->found_at . ' UTC' ) ) ) ); }
				echo wp_kses( implode( ' <i>·</i> ', $meta ), array( 'span' => array( 'class' => true ), 'b' => array(), 'i' => array() ) );
				?>
			</div>
			<div class="itsm-issue-details" hidden>
				<?php if ( $i->details ) : ?><pre><?php echo esc_html( $i->details ); ?></pre><?php endif; ?>
				<?php if ( ! empty( $d['owner'] ) ) : ?><p class="itsm-owner-note"><span class="dashicons dashicons-info"></span> <?php echo esc_html( sprintf( /* translators: 1: "plugin" or "theme", 2: its name */ __( 'This file belongs to the %1$s "%2$s". Files that ship with it are never deleted or edited by itsMalicious: WordPress reinstalls the official package instead. Only files that do not belong to it can be deleted.', 'itsmalicious' ), isset( $d['owner_type'] ) && 'theme' === $d['owner_type'] ? __( 'theme', 'itsmalicious' ) : __( 'plugin', 'itsmalicious' ), $d['owner'] ) ); ?></p><?php endif; ?>
				<?php if ( ! empty( $d['path'] ) ) : ?><p><strong><?php esc_html_e( 'File:', 'itsmalicious' ); ?></strong> <code><?php echo esc_html( $d['path'] ); ?></code>
					<?php if ( file_exists( $d['path'] ) ) : ?> · <?php echo esc_html( size_format( filesize( $d['path'] ) ) ); ?> · <?php echo esc_html( sprintf( /* translators: %1$s: modified text */ __( 'modified %s', 'itsmalicious' ), gmdate( 'Y-m-d H:i', filemtime( $d['path'] ) ) ) ); ?><?php endif; ?></p><?php endif; ?>
				<?php if ( ! empty( $d['link'] ) ) : ?><p><a href="<?php echo esc_url( $d['link'] ); ?>" target="_blank" rel="noopener"><?php esc_html_e( 'Vulnerability details ↗', 'itsmalicious' ); ?></a></p><?php endif; ?>
				<?php if ( ! empty( $d['url'] ) ) : ?><p><a href="<?php echo esc_url( $d['url'] ); ?>" target="_blank" rel="noopener"><?php echo esc_html( $d['url'] ); ?></a></p><?php endif; ?>
			</div>
		</div>
		<div class="itsm-issue-actions">
			<?php if ( 'new' === $itsm_status ) : ?>
				<?php if ( ! empty( $d['repairable'] ) ) : ?><button class="button button-primary itsm-act" data-op="repair" data-confirm="confirm_repair"><?php echo ! empty( $d['owner'] ) ? esc_html( sprintf( /* translators: %s: plugin or theme name */ __( 'Reinstall %s', 'itsmalicious' ), $d['owner'] ) ) : esc_html__( 'Reinstall WordPress', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['cleanable_file'] ) && empty( $d['repairable'] ) && ! empty( $d['path'] ) ) : $itsm_secret = ITSM_Repair::holds_secrets( $d['path'] ); ?><a class="button button-primary" href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=itsm_clean_download&id=' . (int) $i->id ), 'itsm_clean_download' ) ); ?>" title="<?php echo $itsm_secret ? esc_attr__( 'This file holds your database password and security keys, so it is never downloaded. itsMalicious shows the lines to remove.', 'itsmalicious' ) : esc_attr__( 'This file has no official original. itsMalicious removes the injected code in a copy and gives it to you; replace the file on the server with your hosting file manager or FTP.', 'itsmalicious' ); ?>"><?php echo $itsm_secret ? esc_html__( 'Show lines to remove', 'itsmalicious' ) : esc_html__( 'Download cleaned copy', 'itsmalicious' ); ?></a><?php endif; ?>
				<?php if ( ! empty( $d['fixable'] ) && ! empty( $d['owner_slug'] ) && empty( $d['repairable'] ) ) : ?><button class="button itsm-act" data-op="fix_item" data-confirm="confirm_fix"><?php echo 'theme' === ( $d['owner_type'] ?? '' ) ? esc_html__( 'Reinstall theme', 'itsmalicious' ) : esc_html__( 'Reinstall plugin', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['reinstall'] ) && ! empty( $d['owner_slug'] ) && empty( $d['fixable'] ) && empty( $d['repairable'] ) ) : ?><button class="button itsm-act" data-op="reinstall_plugin" data-confirm="confirm_reinstall"><?php esc_html_e( 'Reinstall plugin', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['deletable'] ) && ! empty( $d['path'] ) && empty( $d['repairable'] ) ) : ?><button class="button itsm-act itsm-danger" data-op="delete_file" data-confirm="<?php echo ! empty( $d['owner'] ) ? 'confirm_plugin_file' : 'confirm_delete'; ?>"><?php esc_html_e( 'Delete', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['cleanable'] ) ) : ?><button class="button button-primary itsm-act" data-op="clean_post"><?php esc_html_e( 'Clean post', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['cleanable_gambling'] ) ) : ?><button class="button button-primary itsm-act" data-op="clean_gambling"><?php esc_html_e( 'Remove keywords', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['deletable_post'] ) && empty( $d['is_front'] ) ) : ?><button class="button itsm-act" data-op="trash_post" data-confirm="confirm_post"><?php esc_html_e( 'Trash post', 'itsmalicious' ); ?></button><button class="button itsm-act itsm-danger" data-op="delete_post" data-confirm="confirm_post"><?php esc_html_e( 'Delete permanently', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['deletable_comment'] ) ) : ?><button class="button itsm-act itsm-danger" data-op="delete_comment"><?php esc_html_e( 'Delete comment', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['user_id'] ) ) : ?><a class="button button-primary" href="<?php echo esc_url( get_edit_user_link( $d['user_id'] ) ); ?>"><?php esc_html_e( 'Open user in WordPress', 'itsmalicious' ); ?></a><?php endif; ?>
				<?php if ( ! empty( $d['post_id'] ) ) : ?><a class="button" href="<?php echo esc_url( get_edit_post_link( $d['post_id'] ) ); ?>"><?php esc_html_e( 'Edit', 'itsmalicious' ); ?></a><?php endif; ?>
				<?php if ( ! empty( $d['settings_url'] ) ) : ?><a class="button button-primary" href="<?php echo esc_url( $d['settings_url'] ); ?>"><?php esc_html_e( 'Open Settings › General', 'itsmalicious' ); ?></a><?php endif; ?>
				<?php if ( ! empty( $d['fix'] ) ) : ?><button class="button button-primary itsm-act" data-op="fix_option"><?php esc_html_e( 'Fix it', 'itsmalicious' ); ?></button><?php endif; ?>
				<?php if ( ! empty( $d['db_clean'] ) && 'caps' !== $d['db_clean'] ) : ?><button class="button button-primary itsm-act" data-op="db_clean" data-confirm="confirm_db"><?php echo 'cron' === $d['db_clean'] ? esc_html__( 'Remove task', 'itsmalicious' ) : ( 'term' === $d['db_clean'] ? esc_html__( 'Delete term', 'itsmalicious' ) : esc_html__( 'Clean value', 'itsmalicious'  ) ); ?></button><?php endif; ?>
				<?php
				$itsm_upd = ITSM_Updates::for_issue( $i->issue_type, $d );
				if ( $itsm_upd && $itsm_upd['inline'] ) :
					?>
					<button type="button" class="button button-primary itsm-update" data-kind="<?php echo esc_attr( $itsm_upd['kind'] ); ?>" data-item="<?php echo esc_attr( $itsm_upd['item'] ); ?>"><span class="itsm-upd-fill" aria-hidden="true"></span><span class="itsm-upd-text" aria-live="polite"><?php echo esc_html( sprintf( /* translators: %s: version number */ __( 'Update to %s', 'itsmalicious' ), $itsm_upd['new_version'] ) ); ?></span><span class="itsm-upd-pct" aria-hidden="true"></span></button>
				<?php elseif ( $itsm_upd && $itsm_upd['new_version'] ) : ?>
					<a class="button button-primary" href="<?php echo esc_url( $itsm_upd['url'] ); ?>"><?php echo esc_html( sprintf( /* translators: %s: version number */ __( 'Update to %s', 'itsmalicious' ), $itsm_upd['new_version'] ) ); ?></a>
				<?php elseif ( $itsm_upd ) : ?>
					<a class="button" href="<?php echo esc_url( $itsm_upd['url'] ); ?>"><?php echo 'theme' === $itsm_upd['kind'] ? esc_html__( 'Open Themes', 'itsmalicious' ) : esc_html__( 'Open Plugins', 'itsmalicious' ); ?></a>
				<?php elseif ( 'core' === ( $d['update'] ?? '' ) ) : ?>
					<a class="button button-primary" href="<?php echo esc_url( is_multisite() ? network_admin_url( 'update-core.php' ) : admin_url( 'update-core.php' ) ); ?>"><?php esc_html_e( 'Update WordPress', 'itsmalicious' ); ?></a>
				<?php endif; ?>
				<button class="button itsm-toggle-details"><?php esc_html_e( 'Details', 'itsmalicious' ); ?></button>
				<button class="button itsm-act" data-op="ignore"><?php esc_html_e( 'Ignore', 'itsmalicious' ); ?></button>
				<button class="button itsm-act" data-op="resolve"><?php esc_html_e( 'Mark fixed', 'itsmalicious' ); ?></button>
			<?php elseif ( 'ignored' === $itsm_status ) : ?>
				<button class="button itsm-toggle-details"><?php esc_html_e( 'Details', 'itsmalicious' ); ?></button>
				<button class="button itsm-act" data-op="unignore"><?php esc_html_e( 'Stop ignoring', 'itsmalicious' ); ?></button>
			<?php else : ?>
				<button class="button itsm-toggle-details"><?php esc_html_e( 'Details', 'itsmalicious' ); ?></button>
				<button class="button itsm-act" data-op="delete_issue"><?php esc_html_e( 'Remove', 'itsmalicious' ); ?></button>
			<?php endif; ?>
		</div>
	</div>
<?php endforeach; ?>
</div>
