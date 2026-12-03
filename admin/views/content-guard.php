<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this view is included from inside ITSM_Admin::render(), so its variables are method-scoped, not global.
$cg    = ITSM_Content_Guard::instance();
$stats = $cg->stats();
?>
<div class="itsm-grid itsm-grid-4">
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Keywords monitored', 'itsmalicious' ); ?></h3><div class="itsm-big"><?php echo (int) $stats['keywords']; ?></div></div>
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Submissions blocked (30d)', 'itsmalicious' ); ?></h3><div class="itsm-big"><?php echo (int) $stats['blocked']; ?></div></div>
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Spam posts removed (30d)', 'itsmalicious' ); ?></h3><div class="itsm-big"><?php echo (int) $stats['removed']; ?></div></div>
	<div class="itsm-card itsm-stat"><h3><?php esc_html_e( 'Items cleaned (30d)', 'itsmalicious' ); ?></h3><div class="itsm-big"><?php echo (int) $stats['cleaned']; ?></div></div>
</div>

<div class="itsm-card">
	<h3><?php esc_html_e( 'Find gambling / casino spam now', 'itsmalicious' ); ?></h3>
	<p><?php esc_html_e( 'Scans every post, page and custom post type plus the homepage sources (site title, tagline, widgets, menus, customizer and SEO settings). Nothing is changed until you choose an action.', 'itsmalicious' ); ?></p>
	<p><button class="button button-primary" id="itsm-cg-scan"><span class="dashicons dashicons-search"></span> <?php esc_html_e( 'Scan content', 'itsmalicious' ); ?></button>
	<button class="button" id="itsm-cg-sweep"><?php esc_html_e( 'Run automatic clean-up now', 'itsmalicious' ); ?></button>
	<span class="description"><?php esc_html_e( 'Automatic clean-up applies the "existing content" settings below to everything it finds.', 'itsmalicious' ); ?></span></p>
	<div id="itsm-cg-results"></div>
</div>

<div class="itsm-card">
<?php
$fields = array( 'cg_enabled', 'cg_keywords', 'cg_allowlist', 'cg_block_new', 'cg_block_comments', 'cg_block_user_fields', 'cg_scan_meta', 'cg_context_detection', 'cg_existing_action', 'cg_min_hits', 'cg_auto_sweep', 'cg_homepage_clean', 'cg_homepage_db_clean', 'cg_notify' );
ITSM_Admin::form_open( $fields );
ITSM_Admin::section( __( 'Content Guard settings', 'itsmalicious' ), __( 'Protects against the "casino / judi slot / pharma" SEO spam injections that hackers add to compromised WordPress sites.', 'itsmalicious' ) );
ITSM_Admin::field( 'cg_enabled', __( 'Enable Content Guard', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Off by default. While it is off, nothing is blocked, cleaned, trashed or deleted. The "Scan content" button above always only reports.', 'itsmalicious' ) ) );
ITSM_Admin::section( __( 'Prevention — new content', 'itsmalicious' ) );
ITSM_Admin::field( 'cg_block_new', __( 'Block posts and pages that contain gambling keywords', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Applies to every user and to the REST API / XML-RPC, so even a compromised account cannot publish spam. In the block editor the keywords are stripped and the post is kept as a draft.', 'itsmalicious' ) ) );
ITSM_Admin::field( 'cg_block_comments', __( 'Block comments that contain gambling keywords', 'itsmalicious' ), 'toggle' );
ITSM_Admin::field( 'cg_block_user_fields', __( 'Clean keywords from site title, tagline, categories, tags and user profiles', 'itsmalicious' ), 'toggle' );
ITSM_Admin::section( __( 'Detection', 'itsmalicious' ) );
ITSM_Admin::field( 'cg_scan_meta', __( 'Also scan and clean page-builder and custom-field data', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Elementor, WPBakery, Beaver Builder, Divi, ACF and SEO plugins store text in post meta rather than the post body. Keep this on so spam inside builder widgets is found, cleaned and blocked on save.', 'itsmalicious' ) ) );
ITSM_Admin::field( 'cg_context_detection', __( 'Detect gambling sentences without an exact keyword', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Text that combines three or more gambling terms (bet, odds, jackpot, free spins, bookmaker, real money…) is treated as gambling content even if no listed keyword appears. When cleaning, only the offending sentences are removed.', 'itsmalicious' ) ) );
ITSM_Admin::section( __( 'Existing content', 'itsmalicious' ) );
ITSM_Admin::field( 'cg_existing_action', __( 'When an existing post contains gambling keywords', 'itsmalicious' ), 'radio', array( 'options' => array( 'trash' => __( 'Move the post to Trash (recoverable, recommended)', 'itsmalicious' ), 'delete' => __( 'Delete the post permanently (a backup of the post and its fields is kept in the database)', 'itsmalicious' ), 'clean' => __( 'Keep the post but remove the keywords', 'itsmalicious' ) ) ) );
ITSM_Admin::field( 'cg_min_hits', __( 'Minimum keyword occurrences before a post is removed', 'itsmalicious' ), 'number', array( 'min' => 1, 'desc' => __( 'Posts with fewer occurrences are cleaned instead of removed. Protects legitimate articles that mention a word once.', 'itsmalicious' ) ) );
ITSM_Admin::field( 'cg_auto_sweep', __( 'Automatically sweep for spam posts every hour', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Off by default. When on, the action chosen above is applied every hour without asking: matching posts are moved to Trash (or deleted, or cleaned). Run "Scan content" first and add words your site uses legitimately to the list below.', 'itsmalicious' ) ) );
ITSM_Admin::section( __( 'Homepage protection', 'itsmalicious' ), __( 'The homepage and static front page are never deleted. Keywords are removed from them while the rest of the page stays exactly the same.', 'itsmalicious' ) );
ITSM_Admin::field( 'cg_homepage_clean', __( 'Strip keywords from the live homepage output', 'itsmalicious' ), 'toggle', array( 'disabled' => version_compare( get_bloginfo( 'version' ), '6.9', '<' ), 'desc' => __( 'Needs WordPress 6.9 or later. Filters the rendered HTML of the homepage so injected keywords, hidden spam blocks and spam links are removed on the fly, even if the source has not been found yet.', 'itsmalicious' ) ) );
ITSM_Admin::field( 'cg_homepage_db_clean', __( 'Also clean the stored homepage sources during sweeps', 'itsmalicious' ), 'toggle', array( 'desc' => __( 'Site title, tagline, front page content, widgets, menus, customizer and SEO plugin settings. Originals are backed up in options prefixed itsm_cg_backup_.', 'itsmalicious' ) ) );
ITSM_Admin::section( __( 'Keywords', 'itsmalicious' ) );
ITSM_Admin::field( 'cg_keywords', __( 'Gambling keyword list', 'itsmalicious' ), 'textarea', array( 'rows' => 12, 'desc' => __( 'One keyword or phrase per line, any language. Latin keywords match whole words with any attached digits (so "casino" matches "Casino777" and "777casino" but not "Casinopolis"; "casino online" also matches "casino-online"). Clear the box and save to restore the default list.', 'itsmalicious' ) ) );
ITSM_Admin::field( 'cg_allowlist', __( 'Never treat these words as spam', 'itsmalicious' ), 'textarea', array( 'rows' => 3, 'placeholder' => "lottery\npoker", 'desc' => __( 'Useful if your site legitimately covers one of these topics.', 'itsmalicious' ) ) );
ITSM_Admin::field( 'cg_notify', __( 'Email me when Content Guard blocks or cleans something', 'itsmalicious' ), 'toggle' );
ITSM_Admin::form_close();
?>
</div>

<div class="itsm-card">
	<h3><?php esc_html_e( 'Test the detector', 'itsmalicious' ); ?></h3>
	<p><textarea id="itsm-cg-test" rows="4" class="large-text" placeholder="<?php esc_attr_e( 'Paste some text or HTML here to see what would be detected and how it would be cleaned.', 'itsmalicious' ); ?>"></textarea></p>
	<p><button class="button" id="itsm-cg-test-btn"><?php esc_html_e( 'Test', 'itsmalicious' ); ?></button></p>
	<div id="itsm-cg-test-out"></div>
</div>
