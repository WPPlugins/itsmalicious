<?php
/**
 * Tools › Database tables: tables left behind by removed plugins, with backup, drop and restore.
 * Included from admin/views/tools.php; variables are method-scoped (ITSM_Admin::render()).
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- included from inside ITSM_Admin::render(); the variables are method-scoped, not global.
$refresh = current_user_can( ITSM_Admin::CAP ) && isset( $_GET['refresh'], $_GET['_wpnonce'] ) && wp_verify_nonce( sanitize_key( wp_unslash( $_GET['_wpnonce'] ) ), 'itsm_tables_refresh' );
$tables  = ITSM_DB_Tables::inventory( $refresh );
$backups = ITSM_DB_Tables::backups();
$orphans = 0;
foreach ( $tables as $t ) {
	if ( $t['orphan'] ) {
		$orphans++;
	}
}
?>
	<h3><?php esc_html_e( 'Database tables', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Plugins often create their own database tables and leave them behind when they are deleted. This list shows every table in the database that is not part of WordPress itself, who it belongs to, and which ones nobody installed uses any more (orphaned). An orphaned table can be removed here: a compressed copy of it is written to the plugin data folder and checked row by row first, and the table is only dropped when the copy is complete. Backups are listed below and can be restored with one click.', 'itsmalicious' ); ?></p>
	<p class="description"><?php esc_html_e( 'Tables of a plugin that is installed but switched off are kept: reactivate or delete that plugin first. Ownership is found by looking for the table name in the files of every installed plugin and theme; the result is remembered for 12 hours. The first look can take a moment on a site with many plugins.', 'itsmalicious' ); ?></p>
	<p>
		<a class="button" href="<?php echo esc_url( wp_nonce_url( add_query_arg( array( 'page' => 'itsmalicious-tools', 'tab' => 'tables', 'refresh' => 1, '_itsm_nav' => wp_create_nonce( 'itsm_nav' ) ), admin_url( 'admin.php' ) ), 'itsm_tables_refresh' ) ); ?>"><?php esc_html_e( 'Rescan', 'itsmalicious' ); ?></a>
		<span class="itsm-muted">
		<?php
		/* translators: 1: number of tables, 2: number of orphaned tables */
		echo esc_html( sprintf( __( '%1$d table(s) outside WordPress core, %2$d orphaned.', 'itsmalicious' ), count( $tables ), $orphans ) );
		?>
		</span>
	</p>
	<?php if ( $tables ) : ?>
	<div class="itsm-table-scroll">
	<table class="widefat striped itsm-table itsm-tables-list"><thead><tr><th><?php esc_html_e( 'Table', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Rows', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Size', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Belongs to', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Status', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Action', 'itsmalicious' ); ?></th></tr></thead><tbody>
	<?php
	foreach ( $tables as $t ) :
		$o = $t['owner'];
		if ( 'unknown' === $o['kind'] ) {
			$who = __( 'Unknown', 'itsmalicious' );
		} elseif ( 'core' === $o['kind'] ) {
			$who = __( 'WordPress', 'itsmalicious' );
		} else {
			$who = $o['name'];
		}
		if ( $t['orphan'] ) {
			$pill = '<span class="itsm-pill itsm-bad">' . esc_html__( 'Orphaned', 'itsmalicious' ) . '</span>';
		} elseif ( 'inactive' === $o['status'] ) {
			$pill = '<span class="itsm-pill itsm-warn">' . esc_html__( 'Owner inactive', 'itsmalicious' ) . '</span>';
		} elseif ( 'shared' === $o['kind'] ) {
			$pill = '<span class="itsm-pill">' . esc_html__( 'Shared', 'itsmalicious' ) . '</span>';
		} else {
			$pill = '<span class="itsm-pill itsm-ok">' . esc_html__( 'In use', 'itsmalicious' ) . '</span>';
		}
		?>
		<tr data-table="<?php echo esc_attr( $t['name'] ); ?>">
			<td><code><?php echo esc_html( $t['name'] ); ?></code><?php if ( $t['engine'] ) : ?> <span class="itsm-muted itsm-tables-engine"><?php echo esc_html( $t['engine'] ); ?></span><?php endif; ?></td>
			<td><?php echo esc_html( number_format_i18n( (int) $t['rows'] ) ); ?></td>
			<td><?php echo esc_html( size_format( (int) $t['size_bytes'] ) ); ?></td>
			<td><?php echo esc_html( $who ); ?><?php if ( 'unknown' !== $o['kind'] && 'core' !== $o['kind'] && 'not installed' === $o['status'] ) : ?> <span class="itsm-muted">(<?php esc_html_e( 'not installed', 'itsmalicious' ); ?>)</span><?php endif; ?></td>
			<td><?php echo wp_kses( $pill, array( 'span' => array( 'class' => true ) ) ); ?></td>
			<td><?php if ( $t['orphan'] ) : ?><button class="button button-small itsm-tables-drop" data-table="<?php echo esc_attr( $t['name'] ); ?>" data-rows="<?php echo (int) $t['rows']; ?>"><?php esc_html_e( 'Back up & drop', 'itsmalicious' ); ?></button><?php else : ?><span class="itsm-muted"><?php echo esc_html( $t['reason'] ); ?></span><?php endif; ?></td>
		</tr>
	<?php endforeach; ?>
	</tbody></table>
	</div>
	<?php else : ?>
	<p class="itsm-muted"><?php esc_html_e( 'No tables outside WordPress core were found.', 'itsmalicious' ); ?></p>
	<?php endif; ?>

	<h4><?php esc_html_e( 'Backups', 'itsmalicious' ); ?> (<?php echo count( $backups ); ?>)</h4>
	<p class="description">
	<?php
	/* translators: %s: folder path */
	echo esc_html( sprintf( __( 'Compressed copies of dropped tables, stored in %s. Restore puts the table back exactly as it was; Delete removes the copy for good.', 'itsmalicious' ), ITSM_DATA_DIR . '/backups/tables' ) );
	?>
	</p>
	<?php if ( $backups ) : ?>
	<table class="widefat striped itsm-table itsm-tables-backups"><thead><tr><th><?php esc_html_e( 'Table', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Rows', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Backup size', 'itsmalicious' ); ?></th><th><?php esc_html_e( 'Dropped', 'itsmalicious' ); ?></th><th></th></tr></thead><tbody>
	<?php foreach ( $backups as $b ) : ?>
		<tr data-file="<?php echo esc_attr( $b['file'] ); ?>">
			<td><code><?php echo esc_html( $b['name'] ); ?></code><br><span class="itsm-muted itsm-tables-file"><?php echo esc_html( $b['file'] ); ?></span></td>
			<td><?php echo null === $b['rows'] ? '&ndash;' : esc_html( number_format_i18n( $b['rows'] ) ); ?></td>
			<td><?php echo $b['missing'] ? '<span class="itsm-pill itsm-bad">' . esc_html__( 'File missing', 'itsmalicious' ) . '</span>' : esc_html( size_format( $b['size'] ) ); ?></td>
			<td><?php echo $b['age'] ? esc_html( sprintf( /* translators: %s: how long ago */ __( '%s ago', 'itsmalicious' ), $b['age'] ) ) : '&ndash;'; ?></td>
			<td>
				<?php if ( $b['exists'] ) : ?><span class="itsm-muted"><?php esc_html_e( 'Table exists again; restore not needed.', 'itsmalicious' ); ?></span>
				<?php elseif ( ! $b['missing'] ) : ?><button class="button button-small itsm-tables-restore" data-file="<?php echo esc_attr( $b['file'] ); ?>" data-table="<?php echo esc_attr( $b['name'] ); ?>"><?php esc_html_e( 'Restore', 'itsmalicious' ); ?></button><?php endif; ?>
				<button class="button button-small button-link-delete itsm-tables-delete" data-file="<?php echo esc_attr( $b['file'] ); ?>" data-table="<?php echo esc_attr( $b['name'] ); ?>"><?php esc_html_e( 'Delete', 'itsmalicious' ); ?></button>
			</td>
		</tr>
	<?php endforeach; ?>
	</tbody></table>
	<?php else : ?>
	<p class="itsm-muted"><?php esc_html_e( 'No table backups yet.', 'itsmalicious' ); ?></p>
	<?php endif; ?>
