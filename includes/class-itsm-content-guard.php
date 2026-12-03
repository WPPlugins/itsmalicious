<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Content Guard: detects gambling / casino spam, blocks new content containing it, removes or
 * cleans existing posts (including page-builder data stored in post meta), and strips the
 * keywords from the homepage output while leaving the rest of the page untouched.
 */
class ITSM_Content_Guard {

	private static $instance = null;
	private $regex = null;
	private $weak_regex = null;
	private $in_meta_guard = false;

	/** Post meta keys that never contain user-visible text. */
	const META_SKIP = '/^(_itsm|_edit_|_wp_|_oembed|_thumbnail_id|_elementor_css|_elementor_version|_elementor_edit_mode|_elementor_template_type|_elementor_controls_usage|_menu_item_|_encloseme|_pingme|_yoast_wpseo_(primary|content_score|estimated)|_aioseo_(og_|twitter_))/';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public static function defaults() {
		return array(
			'cg_enabled'           => 0, // opt-in: Content Guard changes nothing until the administrator switches it on
			'cg_keywords'          => implode( "\n", ITSM_Signatures::default_gambling_keywords() ),
			'cg_allowlist'         => '',
			'cg_block_new'         => 1,
			'cg_block_comments'    => 1,
			'cg_block_user_fields' => 1,
			'cg_scan_meta'         => 1,
			'cg_context_detection' => 1,
			'cg_existing_action'   => 'trash', // trash | delete | clean
			'cg_min_hits'          => 2,
			'cg_auto_sweep'        => 0, // opt-in: no post is trashed, deleted or cleaned by a scheduled task unless switched on
			'cg_homepage_clean'    => 1,
			'cg_homepage_db_clean' => 0, // opt-in: stored options, widgets and menus are only changed when switched on
			'cg_notify'            => 1,
		);
	}

	public function boot() {
		if ( ! $this->enabled() ) {
			return;
		}
		if ( $this->opt( 'cg_block_new' ) ) {
			add_filter( 'wp_insert_post_data', array( $this, 'filter_post_data' ), 5, 2 );
			add_filter( 'rest_pre_insert_post', array( $this, 'rest_guard' ), 5, 2 );
			add_filter( 'rest_pre_insert_page', array( $this, 'rest_guard' ), 5, 2 );
			if ( $this->opt( 'cg_scan_meta' ) ) {
				add_filter( 'update_post_metadata', array( $this, 'guard_meta' ), 5, 5 );
				add_filter( 'add_post_metadata', array( $this, 'guard_meta' ), 5, 5 );
			}
		}
		if ( $this->opt( 'cg_block_comments' ) ) {
			add_filter( 'preprocess_comment', array( $this, 'filter_comment' ), 5 );
		}
		if ( $this->opt( 'cg_block_user_fields' ) ) {
			add_action( 'user_profile_update_errors', array( $this, 'filter_user' ), 5, 3 );
			add_filter( 'pre_term_name', array( $this, 'filter_term_text' ) );
			add_filter( 'pre_term_description', array( $this, 'filter_term_text' ) );
			add_filter( 'pre_update_option_blogname', array( $this, 'filter_option_text' ) );
			add_filter( 'pre_update_option_blogdescription', array( $this, 'filter_option_text' ) );
		}
		if ( $this->opt( 'cg_homepage_clean' ) ) {
			// WordPress 6.9+ owns the output buffer of the template; this plugin only filters what it hands over.
			add_filter( 'wp_template_enhancement_output_buffer', array( $this, 'filter_homepage_output' ) );
			add_action( 'itsm_cg_home_notice', array( $this, 'send_home_notice' ) );
		}
	}

	/** Lower case for any script; falls back to PHP's byte-wise function on servers without the mbstring extension. */
	public static function lower( $s ) {
		return function_exists( 'mb_strtolower' ) ? mb_strtolower( (string) $s, 'UTF-8' ) : strtolower( (string) $s );
	}

	public function enabled() {
		return (bool) $this->opt( 'cg_enabled' );
	}

	public function opt( $key ) {
		$d = self::defaults();
		return ITSM_Options::get( $key, isset( $d[ $key ] ) ? $d[ $key ] : null );
	}

	/* ------------------------------ Matching ------------------------------ */

	public function keywords() {
		$list = ITSM_Options::lines( 'cg_keywords' );
		if ( ! $list ) {
			$list = ITSM_Signatures::default_gambling_keywords();
		}
		$allow = array_map( array( __CLASS__, 'lower' ), ITSM_Options::lines( 'cg_allowlist' ) );
		$out   = array();
		foreach ( $list as $k ) {
			$k = self::lower( trim( $k ) );
			if ( '' !== $k && ! in_array( $k, $allow, true ) ) {
				$out[ $k ] = true;
			}
		}
		$out = array_keys( $out );
		usort( $out, function ( $a, $b ) { return mb_strlen( $b ) - mb_strlen( $a ); } );
		return $out;
	}

	/**
	 * Weaker gambling vocabulary. None of these alone marks content as spam, but a sentence or
	 * text that combines several of them is treated as gambling content.
	 */
	public function context_terms() {
		$terms = array( 'bet', 'bets', 'betting', 'wager', 'wagering', 'wagers', 'bookmaker', 'bookmakers', 'bookie', 'jackpot', 'jackpots', 'slots', 'spins', 'free spins', 'roulette', 'blackjack', 'baccarat', 'poker', 'sportsbook', 'gamble', 'gambling', 'gambler', 'gamblers', 'parlay', 'lottery', 'lotto', 'scatter', 'rtp', 'maxwin', 'gacor', 'real money', 'welcome bonus', 'no deposit bonus', 'sign up bonus', 'signup bonus', 'deposit bonus', 'free bet', 'free bets', 'win big', 'high roller', 'payout rate', 'odds', 'stake', 'stakes', 'casino', 'casinos', 'dealer', 'live dealer', 'bonus code', 'promo code', 'cashout', 'cash out', 'rollover', 'payline', 'paylines', 'reels', 'bankroll', 'punters', 'punter', 'toto', 'togel', 'judi', 'taruhan', 'sbobet', 'bandar', 'agen', 'situs' );
		$allow = array_map( array( __CLASS__, 'lower' ), ITSM_Options::lines( 'cg_allowlist' ) );
		return array_values( array_diff( $terms, $allow ) );
	}

	private function build_regex( array $words, $swallow_digits ) {
		$parts = array();
		foreach ( $words as $k ) {
			$q = preg_quote( $k, '/' );
			$q = preg_replace( '/\\\\?\s+/', '[\s\-_\.]*', $q ); // "slot online" also matches "slot-online", "slot_online", "slot.online"
			if ( preg_match( '/^[\x20-\x7E]+$/', $k ) ) {
				// Letter boundaries only, so "Casino777", "777casino" and "slot88" match but "Casinopolis" does not.
				$parts[] = $swallow_digits ? '(?<![\p{L}])\p{N}*' . $q . '\p{N}*(?![\p{L}])' : '(?<![\p{L}])' . $q . '(?![\p{L}])';
			} else {
				$parts[] = $q;
			}
		}
		return $parts ? '/(' . implode( '|', $parts ) . ')/iu' : null;
	}

	public function regex() {
		if ( null === $this->regex ) {
			$this->regex = $this->build_regex( $this->keywords(), true );
		}
		return $this->regex;
	}

	public function weak_regex() {
		if ( null === $this->weak_regex ) {
			$terms = $this->context_terms();
			usort( $terms, function ( $a, $b ) { return mb_strlen( $b ) - mb_strlen( $a ); } );
			$this->weak_regex = $this->build_regex( $terms, false );
		}
		return $this->weak_regex;
	}

	public function reset_cache() {
		$this->regex      = null;
		$this->weak_regex = null;
	}

	/** Normalise text before matching: strip zero-width characters and invisible separators spammers use. */
	private function normalize( $text ) {
		$text = (string) $text;
		$text = preg_replace( '/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}\x{FEFF}\x{00AD}]/u', '', $text );
		$text = preg_replace( '/&(#8203|#8204|#8205|zwj|zwnj|shy);/i', '', $text );
		return $text;
	}

	/**
	 * Detect gambling content.
	 *
	 * @return array{count:int, keywords:string[], mode:string} mode: 'keyword' | 'context' | 'none'
	 */
	public function find( $text ) {
		$rx = $this->regex();
		if ( '' === (string) $text ) {
			return array( 'count' => 0, 'keywords' => array(), 'mode' => 'none' );
		}
		$text = $this->normalize( $text );
		$plain = html_entity_decode( wp_strip_all_tags( $text, false ), ENT_QUOTES, 'UTF-8' ) . ' ' . $this->extract_urls( $text );
		// Media file names and the site's own URLs are not text: "avalon-casino-01.jpg" is a photo, not spam.
		$plain = preg_replace_callback( '#(?:https?:)?//[^\s"\'<>()]+|(?<![\w/])(?:/|\.{1,2}/)?[\w\-./%+]*\.(?:jpe?g|png|gif|webp|avif|svg|ico|bmp|tiff?|heic|heif|mp4|m4v|webm|mov|mp3|wav|ogg|pdf|css|js|json|woff2?|ttf|otf|eot|zip)(?![\w.])#iu', function ( $m ) {
			return self::is_own_or_media_url( $m[0] ) ? ' ' : $m[0];
		}, $plain );
		if ( $rx && preg_match_all( $rx, $plain, $m ) ) {
			$kw = array_values( array_unique( array_map( array( __CLASS__, 'lower' ), $m[1] ) ) );
			// Everyday single words (a wedding at a casino, a lottery fundraiser) only count as spam when they
			// appear densely or next to a specific spam term (brand, phrase, non-Latin keyword).
			$specific = array_diff( $kw, self::generic_words() );
			if ( empty( $specific ) && count( $m[1] ) < 6 ) {
				return array( 'count' => 0, 'keywords' => $kw, 'mode' => 'weak' );
			}
			return array( 'count' => count( $m[1] ), 'keywords' => $kw, 'mode' => 'keyword' );
		}
		if ( $this->opt( 'cg_context_detection' ) ) {
			$wrx = $this->weak_regex();
			if ( $wrx && preg_match_all( $wrx, $plain, $m ) ) {
				$terms = array_values( array_unique( array_map( array( __CLASS__, 'lower' ), $m[1] ) ) );
				if ( count( $terms ) >= 3 ) {
					return array( 'count' => count( $m[1] ), 'keywords' => $terms, 'mode' => 'context' );
				}
			}
		}
		return array( 'count' => 0, 'keywords' => array(), 'mode' => 'none' );
	}

	private function extract_urls( $html ) {
		preg_match_all( '/(?:href|src|url)\s*[=:]\s*["\']?([^"\'\s>)]+)/i', (string) $html, $m );
		$urls = array();
		foreach ( $m[1] as $u ) {
			if ( self::is_own_or_media_url( $u ) ) {
				continue; // the site's own pages and media are never spam links; filenames are not spam text
			}
			$urls[] = rawurldecode( $u );
		}
		return implode( ' ', $urls );
	}

	/** Generic English words from the keyword list that legitimately occur on normal sites. */
	public static function generic_words() {
		return array( 'casino', 'casinos', 'gambling', 'gamble', 'betting', 'bookmaker', 'sportsbook', 'baccarat', 'roulette', 'blackjack', 'jackpot', 'lottery', 'lotto', 'pokies', 'ufa', 'matka', 'high roller', 'free spins', 'slot machine', 'slot machines', 'horse betting', 'betting odds' );
	}

	/**
	 * True for data: URIs, for any URL/path that points at a media or code file (images, video, fonts,
	 * CSS, JS, PDF), and for URLs on this site's own host. Such strings are never treated as spam
	 * and are never modified or blanked by the cleaner.
	 */
	public static function is_own_or_media_url( $v ) {
		$v = trim( (string) $v );
		if ( '' === $v ) {
			return false;
		}
		if ( 0 === stripos( $v, 'data:' ) || 0 === stripos( $v, 'blob:' ) ) {
			return true;
		}
		$path = (string) wp_parse_url( $v, PHP_URL_PATH );
		if ( preg_match( '/\.(jpe?g|png|gif|webp|avif|svg|ico|bmp|tiff?|heic|heif|mp4|m4v|webm|mov|mp3|wav|ogg|pdf|css|js|json|woff2?|ttf|otf|eot|zip)$/i', $path ) ) {
			return true;
		}
		if ( ! preg_match( '#^(https?:)?//#i', $v ) ) {
			// Root-relative links (/casino-wedding/, /wp-content/...) and fragments point at this site.
			return (bool) preg_match( '#^(/[^\s<>"\']*|\#[^\s]*|\?[^\s]*)$#', $v ) || (bool) preg_match( '#^(wp-content|wp-includes)/#i', $v );
		}
		$host = strtolower( (string) wp_parse_url( $v, PHP_URL_HOST ) );
		$own  = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$site = strtolower( (string) wp_parse_url( site_url(), PHP_URL_HOST ) );
		foreach ( array( $own, $site ) as $h ) {
			if ( $h && ( $host === $h || $host === 'www.' . $h || 'www.' . $host === $h ) ) {
				return true;
			}
		}
		return false;
	}

	/** Does an HTML fragment contain the site's own image/media (a real gallery item rather than a spam banner)? */
	private function contains_own_media( $html ) {
		if ( ! preg_match_all( '/<(?:img|source|video|audio|picture|iframe)\b[^>]*?(?:src|srcset|data-src|poster)\s*=\s*["\']([^"\']+)/i', $html, $m ) ) {
			return false;
		}
		foreach ( $m[1] as $src ) {
			$first = trim( explode( ',', $src )[0] );
			$first = trim( explode( ' ', $first )[0] );
			if ( self::is_own_or_media_url( $first ) ) {
				return true;
			}
		}
		return false;
	}

	/** Does a single sentence read as gambling content (two or more distinct context terms)? */
	private function sentence_is_gambling( $sentence ) {
		$wrx = $this->weak_regex();
		if ( ! $wrx || ! preg_match_all( $wrx, $sentence, $m ) ) {
			return false;
		}
		return count( array_unique( array_map( array( __CLASS__, 'lower' ), $m[1] ) ) ) >= 2;
	}

	/** Remove gambling sentences from a plain-text fragment, keeping the others. */
	private function strip_gambling_sentences( $text ) {
		if ( ! $this->opt( 'cg_context_detection' ) ) {
			return $text;
		}
		$parts = preg_split( '/(?<=[.!?。！？])\s+|\n+/u', $text );
		if ( count( $parts ) < 1 ) {
			return $text;
		}
		$keep = array();
		foreach ( $parts as $p ) {
			if ( '' === trim( $p ) || ! $this->sentence_is_gambling( $p ) ) {
				$keep[] = $p;
			}
		}
		return implode( ' ', $keep );
	}

	/**
	 * Remove gambling keywords from HTML while preserving the markup. Strategy:
	 *  1. Remove whole <a> elements whose href or text contains a keyword (spam links).
	 *  2. Remove hidden containers (display:none / off-screen) that contain a keyword.
	 *  3. Remove keyword tokens from remaining text nodes; drop sentences that combine several
	 *     gambling terms; never touch tag internals, scripts or styles.
	 */
	public function clean_html( $html ) {
		$rx = $this->regex();
		if ( '' === (string) $html ) {
			return $html;
		}
		$html = $this->normalize( $html );
		// Scripts, styles and comments are never rewritten and must not confuse the element passes
		// (gallery config JSON contains "<\/a>" strings).
		$segments = preg_split( '/(<script\b.*?<\/script>|<style\b.*?<\/style>|<!--.*?-->)/is', $html, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY );
		$html     = '';
		foreach ( $segments as $seg ) {
			if ( preg_match( '/^<(script|style|!--)/i', $seg ) ) {
				$html .= $seg;
				continue;
			}
			$seg = preg_replace_callback( '/<a\b[^>]*>.*?<\/a>/is', function ( $m ) use ( $rx ) {
				if ( $this->contains_own_media( $m[0] ) ) {
					return $m[0]; // a linked image/gallery item is never a spam link; its text is cleaned below
				}
				$href = preg_match( '/\bhref\s*=\s*["\']([^"\']+)/i', $m[0], $h ) ? $h[1] : '';
				if ( $href && self::is_own_or_media_url( $href ) ) {
					return $m[0]; // links to this site's own pages are kept; only their text is cleaned
				}
				$inner = html_entity_decode( rawurldecode( $m[0] ), ENT_QUOTES, 'UTF-8' );
				return ( $rx && preg_match( $rx, $inner ) ) || $this->sentence_is_gambling( wp_strip_all_tags( $inner ) ) ? '' : $m[0];
			}, $seg );
			$seg = preg_replace_callback( '/<(div|span|p|section|ul|li|font|b|strong|i|em|h[1-6])\b[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden|(?:left|top|text-indent)\s*:\s*-\d{3,}|height\s*:\s*0px|font-size\s*:\s*0)[^"\']*["\'][^>]*>.*?<\/\1>/is', function ( $m ) use ( $rx ) {
				if ( $this->contains_own_media( $m[0] ) ) {
					return $m[0]; // hidden slides / lazy galleries built with the site's own images stay
				}
				$inner = html_entity_decode( $m[0], ENT_QUOTES, 'UTF-8' );
				return ( $rx && preg_match( $rx, $inner ) ) ? '' : $m[0];
			}, $seg );
			$html .= $seg;
		}
		$parts = preg_split( '/(<script\b.*?<\/script>|<style\b.*?<\/style>|<!--.*?-->|<[^>]+>)/is', $html, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY );
		$out   = '';
		foreach ( $parts as $p ) {
			if ( '' === $p ) {
				continue;
			}
			if ( '<' === $p[0] ) {
				if ( preg_match( '/^<(meta|img|a|input|area)\b/i', $p ) ) {
					$p = preg_replace_callback( '/\b(content|alt|title|placeholder)\s*=\s*(["\'])(.*?)\2/is', function ( $m ) {
						// URLs and file paths (og:image, canonical, image titles that are filenames) are never rewritten.
						if ( preg_match( '#^(https?:)?//#i', trim( $m[3] ) ) || self::is_own_or_media_url( $m[3] ) ) {
							return $m[0];
						}
						return $m[1] . '=' . $m[2] . $this->clean_plain( $m[3] ) . $m[2];
					}, $p );
				}
				$out .= $p;
				continue;
			}
			$out .= $this->clean_text_node( $p );
		}
		return $out;
	}

	private function clean_text_node( $text ) {
		$rx    = $this->regex();
		$clean = $rx ? preg_replace( $rx, '', $text ) : $text;
		if ( $this->sentence_is_gambling( html_entity_decode( $clean, ENT_QUOTES, 'UTF-8' ) ) ) {
			$clean = $this->strip_gambling_sentences( $clean );
		}
		if ( $clean !== $text ) {
			$clean = preg_replace( '/[ \t]{2,}/', ' ', $clean );
			$clean = preg_replace( '/\s+([,.;:!?])/', '$1', $clean );
			$clean = preg_replace( '/(^|\s)[\|\-–—,]+(\s|$)/', '$1$2', $clean );
		}
		return $clean;
	}

	public function clean_plain( $text ) {
		$rx = $this->regex();
		$t  = $this->normalize( (string) $text );
		if ( $rx ) {
			$t = preg_replace( $rx, '', $t );
		}
		if ( $this->sentence_is_gambling( $t ) ) {
			$t = $this->strip_gambling_sentences( $t );
		}
		return trim( preg_replace( '/\s{2,}/', ' ', $t ) );
	}

	/** Clean any string / array / object structure (page-builder JSON, widgets, options). */
	public function clean_recursive( $v ) {
		if ( is_string( $v ) ) {
			if ( self::is_own_or_media_url( $v ) ) {
				return $v; // image/media URLs and the site's own links are never touched (page builders store them in meta)
			}
			if ( $this->find( $v )['count'] ) {
				if ( preg_match( '#^https?://#i', trim( $v ) ) ) {
					return '';
				}
				return false !== strpos( $v, '<' ) ? $this->clean_html( $v ) : $this->clean_plain( $v );
			}
			return $v;
		}
		if ( is_array( $v ) ) {
			foreach ( $v as $k => $x ) {
				$v[ $k ] = $this->clean_recursive( $x );
			}
			return $v;
		}
		if ( is_object( $v ) ) {
			foreach ( get_object_vars( $v ) as $k => $x ) {
				$v->$k = $this->clean_recursive( $x );
			}
		}
		return $v;
	}

	/* ------------------------------ Post text, including builder meta ------------------------------ */

	/** Flatten a JSON/serialized/array structure into one text blob. */
	private function flatten( $value, &$out, $depth = 0 ) {
		if ( $depth > 12 ) {
			return;
		}
		if ( is_string( $value ) ) {
			$t = trim( $value );
			if ( '' === $t ) {
				return;
			}
			if ( strlen( $t ) > 1 && ( '[' === $t[0] || '{' === $t[0] ) ) {
				$j = json_decode( $t, true );
				if ( null !== $j && json_last_error() === JSON_ERROR_NONE ) {
					$this->flatten( $j, $out, $depth + 1 );
					return;
				}
			}
			if ( is_serialized( $t ) ) {
				$u = ITSM_Utils::safe_unserialize( $t );
				if ( is_array( $u ) || is_object( $u ) ) {
					$this->flatten( $u, $out, $depth + 1 );
					return;
				}
			}
			$out[] = $t;
			return;
		}
		if ( is_array( $value ) || is_object( $value ) ) {
			foreach ( (array) $value as $v ) {
				$this->flatten( $v, $out, $depth + 1 );
			}
		}
	}

	/** Text that may render for a post: fields plus all text-bearing post meta (Elementor, WPBakery, ACF, SEO…). */
	public function post_text( $post ) {
		$post = get_post( $post );
		if ( ! $post ) {
			return '';
		}
		$parts = array( $post->post_title, $post->post_content, $post->post_excerpt, $post->post_name );
		if ( $this->opt( 'cg_scan_meta' ) ) {
			foreach ( (array) get_post_meta( $post->ID ) as $key => $values ) {
				if ( preg_match( self::META_SKIP, $key ) ) {
					continue;
				}
				foreach ( (array) $values as $v ) {
					if ( is_string( $v ) && strlen( $v ) > 3 && strlen( $v ) < 4 * 1024 * 1024 ) {
						$this->flatten( $v, $parts );
					}
				}
			}
		}
		return implode( "\n", $parts );
	}

	/* ------------------------------ Prevention ------------------------------ */

	public function filter_post_data( $data, $postarr ) {
		if ( in_array( $data['post_type'], array( 'revision', 'nav_menu_item', 'customize_changeset', 'oembed_cache', 'attachment' ), true ) ) {
			return $data;
		}
		if ( 'auto-draft' === $data['post_status'] || 'trash' === $data['post_status'] ) {
			return $data;
		}
		$text = $data['post_title'] . "\n" . $data['post_content'] . "\n" . $data['post_excerpt'] . "\n" . $data['post_name'];
		$hit  = $this->find( $text );
		if ( $hit['count'] > 0 ) {
			$this->notify( sprintf( /* translators: %1$s: Blocked publishing text, %2$s: 1 s text, %3$s: gambling content text */ __( 'Blocked publishing of %1$s "%2$s" containing gambling content: %3$s', 'itsmalicious' ), $data['post_type'], wp_strip_all_tags( $data['post_title'] ), implode( ', ', array_slice( $hit['keywords'], 0, 8 ) ) ) );
			if ( wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
				// Block editor / page builders save over AJAX: clean instead of dying so the editor doesn't hang.
				$data['post_title']   = $this->clean_plain( $data['post_title'] );
				$data['post_content'] = $this->clean_html( $data['post_content'] );
				$data['post_excerpt'] = $this->clean_plain( $data['post_excerpt'] );
				$data['post_name']    = sanitize_title( $this->clean_plain( $data['post_name'] ) );
				if ( 'publish' === $data['post_status'] && ! empty( $postarr['ID'] ) && 'publish' !== get_post_status( $postarr['ID'] ) ) {
					$data['post_status'] = 'draft';
				}
				return $data;
			}
			wp_die( esc_html( sprintf( /* translators: %1$s: casino content text */ __( 'itsMalicious Content Guard blocked this content because it contains gambling/casino content: %s. Remove it and try again.', 'itsmalicious' ), implode( ', ', array_slice( $hit['keywords'], 0, 8 ) ) ) ), esc_html__( 'Content blocked', 'itsmalicious' ), array( 'response' => 403, 'back_link' => true ) );
		}
		return $data;
	}

	public function rest_guard( $prepared, $request ) {
		$text = ( isset( $prepared->post_title ) ? $prepared->post_title : '' ) . "\n" . ( isset( $prepared->post_content ) ? $prepared->post_content : '' );
		$hit  = $this->find( $text );
		if ( $hit['count'] > 0 ) {
			$this->notify( sprintf( /* translators: %1$s: gambling content text */ __( 'Blocked REST API write containing gambling content: %s', 'itsmalicious' ), implode( ', ', array_slice( $hit['keywords'], 0, 8 ) ) ) );
			return new WP_Error( 'itsm_content_guard', sprintf( /* translators: %1$s: casino content text */ __( 'Content blocked: it contains gambling/casino content (%s).', 'itsmalicious' ), implode( ', ', array_slice( $hit['keywords'], 0, 8 ) ) ), array( 'status' => 403 ) );
		}
		return $prepared;
	}

	/**
	 * Page builders (Elementor, Beaver Builder, ACF…) store content in post meta. Clean it on the way in.
	 * Runs on update_post_metadata / add_post_metadata; returning non-null short-circuits the original write.
	 */
	public function guard_meta( $check, $object_id, $meta_key, $meta_value, $prev_value = '' ) {
		if ( $this->in_meta_guard || null !== $check || preg_match( self::META_SKIP, $meta_key ) ) {
			return $check;
		}
		if ( ! is_string( $meta_value ) && ! is_array( $meta_value ) ) {
			return $check;
		}
		$parts = array();
		$this->flatten( $meta_value, $parts );
		if ( ! $parts ) {
			return $check;
		}
		$hit = $this->find( implode( "\n", $parts ) );
		if ( $hit['count'] < 1 ) {
			return $check;
		}
		$this->notify( sprintf( /* translators: %1$s: gambling content text, %2$d: meta post number, %3$s: 2 d text */ __( 'Removed gambling content from "%1$s" meta on post #%2$d: %3$s', 'itsmalicious' ), $meta_key, $object_id, implode( ', ', array_slice( $hit['keywords'], 0, 8 ) ) ) );
		$cleaned = $this->clean_meta_value( $meta_value );
		$this->in_meta_guard = true;
		// update_metadata() rather than update_post_meta(): the latter redirects writes on a revision ID to its parent.
		update_metadata( 'post', $object_id, $meta_key, wp_slash( $cleaned ) );
		$this->in_meta_guard = false;
		$this->flush_builder_cache( $object_id );
		return true;
	}

	/** Clean a meta value whatever its encoding (JSON string, serialized array, plain string, array). */
	private function clean_meta_value( $value ) {
		if ( is_array( $value ) ) {
			return $this->clean_recursive( $value );
		}
		$t = trim( (string) $value );
		if ( strlen( $t ) > 1 && ( '[' === $t[0] || '{' === $t[0] ) ) {
			$j = json_decode( $t, true );
			if ( null !== $j && json_last_error() === JSON_ERROR_NONE ) {
				return wp_json_encode( $this->clean_recursive( $j ) );
			}
		}
		if ( is_serialized( $t ) ) {
			$u = ITSM_Utils::safe_unserialize( $t );
			if ( ITSM_Utils::has_incomplete_objects( $u ) ) {
				return $value; // objects of unknown classes are never rewritten
			}
			if ( is_array( $u ) || is_object( $u ) ) {
				return $this->clean_recursive( $u );
			}
		}
		return false !== strpos( $value, '<' ) ? $this->clean_html( $value ) : $this->clean_plain( $value );
	}

	private function flush_builder_cache( $post_id ) {
		delete_post_meta( $post_id, '_elementor_css' );
		if ( class_exists( '\Elementor\Plugin' ) && isset( \Elementor\Plugin::$instance->files_manager ) ) {
			try {
				\Elementor\Plugin::$instance->files_manager->clear_cache();
			} catch ( \Throwable $e ) { // phpcs:ignore
			}
		}
		if ( function_exists( 'wp_cache_flush' ) ) {
			clean_post_cache( $post_id );
		}
	}

	public function filter_comment( $commentdata ) {
		$hit = $this->find( $commentdata['comment_content'] . ' ' . $commentdata['comment_author'] . ' ' . $commentdata['comment_author_url'] );
		if ( $hit['count'] > 0 ) {
			ITSM_Utils::log( 'cg_comment_blocked', implode( ',', $hit['keywords'] ) );
			wp_die( esc_html__( 'Your comment was blocked because it contains prohibited content.', 'itsmalicious' ), esc_html__( 'Comment blocked', 'itsmalicious' ), array( 'response' => 403, 'back_link' => true ) );
		}
		return $commentdata;
	}

	public function filter_user( $errors, $update, $user ) {
		$text = implode( ' ', array_filter( array( $user->display_name ?? '', $user->description ?? '', $user->user_url ?? '', $user->nickname ?? '', $user->first_name ?? '', $user->last_name ?? '' ) ) );
		if ( $this->find( $text )['count'] > 0 ) {
			$errors->add( 'itsm_cg', __( 'Profile fields contain prohibited gambling content.', 'itsmalicious' ) );
		}
	}

	public function filter_term_text( $value ) {
		return $this->find( $value )['count'] > 0 ? $this->clean_plain( $value ) : $value;
	}

	public function filter_option_text( $value ) {
		if ( $this->find( $value )['count'] > 0 ) {
			$this->notify( sprintf( /* translators: %1$s: title tagline text */ __( 'Blocked gambling content in site title/tagline: "%s"', 'itsmalicious' ), wp_strip_all_tags( $value ) ) );
			return $this->clean_plain( $value );
		}
		return $value;
	}

	/* ------------------------------ Existing content ------------------------------ */

	/**
	 * Scan a batch of posts (fields + builder meta). Returns hits with id, title, post_type, count, keywords, is_front, mode.
	 */
	public function scan_posts_batch( $after_id, $limit = 100 ) {
		global $wpdb;
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE ID > %d AND post_type NOT IN ('revision','attachment','nav_menu_item','customize_changeset','oembed_cache','user_request') AND post_status NOT IN ('trash','auto-draft') ORDER BY ID ASC LIMIT %d", (int) $after_id, (int) $limit ) ); // phpcs:ignore
		$hits  = array();
		$last  = $after_id;
		$front = (int) get_option( 'page_on_front' );
		$blog  = (int) get_option( 'page_for_posts' );
		foreach ( $rows as $r ) {
			$last = (int) $r->ID;
			$p    = get_post( $r->ID );
			if ( ! $p ) {
				continue;
			}
			$h = $this->find( $this->post_text( $p ) );
			if ( $h['count'] > 0 ) {
				$hits[] = array( 'id' => (int) $p->ID, 'title' => $p->post_title, 'post_type' => $p->post_type, 'status' => $p->post_status, 'count' => $h['count'], 'keywords' => $h['keywords'], 'mode' => $h['mode'], 'is_front' => in_array( (int) $p->ID, array( $front, $blog ), true ) );
			}
		}
		return array( 'hits' => $hits, 'last' => $last, 'scanned' => count( $rows ), 'done' => count( $rows ) < $limit );
	}

	/** Quick SQL pre-filter (posts table + post meta) to find candidate posts for the sweep. */
	public function candidate_post_ids( $limit = 200 ) {
		global $wpdb;
		$kws = $this->keywords();
		usort( $kws, function ( $a, $b ) { return mb_strlen( $a ) - mb_strlen( $b ); } );
		$kws   = array_slice( $kws, 0, 50 );
		// One fixed, fully prepared statement per keyword (at most 50): no SQL is assembled from variables.
		$limit = max( 1, (int) $limit );
		$meta  = (bool) $this->opt( 'cg_scan_meta' );
		$ids   = array();
		foreach ( $kws as $k ) {
			$like = '%' . $wpdb->esc_like( $k ) . '%';
			if ( count( $ids ) > 20 * $limit ) {
				break;
			}
			$ids  = array_merge( $ids, $wpdb->get_col( $wpdb->prepare( "SELECT p.ID FROM {$wpdb->posts} p WHERE p.post_type NOT IN ('revision','attachment','nav_menu_item','customize_changeset','oembed_cache','user_request') AND p.post_status NOT IN ('trash','auto-draft') AND ( p.post_content LIKE %s OR p.post_title LIKE %s ) ORDER BY p.ID DESC LIMIT %d", $like, $like, $limit ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a search across post content for the administrator's keyword list; there is no WordPress API for it and the result must be current
			if ( ! $meta ) {
				continue;
			}
			// Page builders store text JSON-encoded: non-ASCII keywords are also searched in their escaped form.
			$json = preg_match( '/^[\x20-\x7E]+$/', $k ) ? $like : '%' . $wpdb->esc_like( trim( wp_json_encode( $k ), '"' ) ) . '%';
			$mids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT IF(p.post_type = 'revision' AND p.post_parent > 0, p.post_parent, p.ID) FROM {$wpdb->postmeta} m INNER JOIN {$wpdb->posts} p ON p.ID = m.post_id WHERE p.post_type NOT IN ('attachment','nav_menu_item') AND p.post_status NOT IN ('trash','auto-draft') AND m.meta_key <> '_elementor_css' AND m.meta_key NOT LIKE %s AND ( m.meta_value LIKE %s OR m.meta_value LIKE %s ) ORDER BY 1 DESC LIMIT %d", $wpdb->esc_like( '_itsm' ) . '%', $like, $json, $limit ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a search across post content for the administrator's keyword list; there is no WordPress API for it and the result must be current
			$ids  = array_merge( $ids, $mids );
		}
		$ids = array_values( array_unique( array_map( 'intval', $ids ) ) );
		rsort( $ids );
		return array_slice( $ids, 0, $limit );
	}

	/** Hourly/background sweep: act on existing posts according to settings. */
	public function sweep( $force = false ) {
		if ( ! $this->enabled() || ( ! $force && ! $this->opt( 'cg_auto_sweep' ) ) ) {
			return array( 'acted' => 0, 'cleaned' => 0 );
		}
		$acted   = 0;
		$cleaned = 0;
		$min     = max( 1, (int) $this->opt( 'cg_min_hits' ) );
		$action  = $this->opt( 'cg_existing_action' );
		$front   = (int) get_option( 'page_on_front' );
		$blog    = (int) get_option( 'page_for_posts' );
		foreach ( $this->candidate_post_ids() as $id ) {
			$p = get_post( $id );
			if ( ! $p ) {
				continue;
			}
			$h = $this->find( $this->post_text( $p ) );
			if ( $h['count'] < 1 ) {
				// The post itself is clean; it was listed because a revision's builder data matched. Clean the revisions only.
				if ( $this->clean_post( $id ) ) {
					$cleaned++;
				}
				continue;
			}
			$is_home = in_array( $id, array( $front, $blog ), true );
			if ( $is_home || 'clean' === $action || $h['count'] < $min || 'keyword' !== $h['mode'] ) {
				// Only an explicit spam keyword hit may remove a post; context-term matches are cleaned at most.
				if ( $this->clean_post( $id ) ) {
					$cleaned++;
				}
			} elseif ( 'delete' === $action ) {
				$this->backup_post( $p );
				wp_delete_post( $id, true );
				$acted++;
				ITSM_Utils::log( 'cg_post_deleted', $id . ' ' . implode( ',', $h['keywords'] ) );
			} else {
				wp_trash_post( $id );
				$acted++;
				ITSM_Utils::log( 'cg_post_trashed', $id . ' ' . implode( ',', $h['keywords'] ) );
			}
		}
		if ( $this->opt( 'cg_homepage_db_clean' ) ) {
			foreach ( $this->scan_homepage_sources() as $src ) {
				if ( 'post' !== $src['source'] ) {
					$this->clean_source( $src['source'], $src['id'] );
					$cleaned++;
				}
			}
		}
		if ( $acted || $cleaned ) {
			$this->notify( sprintf( /* translators: %1$d: Guard sweep number, %2$d: s removed number */ __( 'Content Guard sweep: %1$d post(s) removed, %2$d item(s) cleaned of gambling content.', 'itsmalicious' ), $acted, $cleaned ) );
		}
		return array( 'acted' => $acted, 'cleaned' => $cleaned );
	}

	public function backup_post( $post ) {
		// Kept in the database (an option that is not autoloaded and is removed on uninstall), never as a file.
		$meta = $this->opt( 'cg_scan_meta' ) ? get_post_meta( $post->ID ) : array();
		update_option( 'itsm_cg_backup_post_' . (int) $post->ID . '_' . time(), wp_json_encode( array( 'post' => $post, 'meta' => $meta ) ), false );
	}

	/** Clean a post's fields and every text-bearing meta value (page builders, SEO plugins, custom fields). */
	public function clean_post( $post_id ) {
		$p = get_post( $post_id );
		if ( ! $p ) {
			return false;
		}
		$changed     = false;
		$new_title   = $this->clean_plain( $p->post_title );
		$new_content = $this->clean_html( $p->post_content );
		$new_excerpt = $this->clean_plain( $p->post_excerpt );
		$backup_done = false;
		if ( $new_title !== $p->post_title || $new_content !== $p->post_content || $new_excerpt !== $p->post_excerpt ) {
			$this->backup_post( $p );
			$backup_done = true;
			remove_filter( 'wp_insert_post_data', array( $this, 'filter_post_data' ), 5 );
			wp_update_post( array( 'ID' => $post_id, 'post_title' => $new_title ? $new_title : $p->post_title, 'post_content' => $new_content, 'post_excerpt' => $new_excerpt ) );
			add_filter( 'wp_insert_post_data', array( $this, 'filter_post_data' ), 5, 2 );
			$changed = true;
		}
		if ( $this->opt( 'cg_scan_meta' ) ) {
			if ( $this->clean_post_meta( $post_id, $p, $backup_done ) ) {
				$changed = true;
			}
			// Page builders keep a copy of the content on every revision; clean those too so a restore cannot bring the spam back.
			foreach ( wp_get_post_revisions( $post_id, array( 'posts_per_page' => 50 ) ) as $rev ) {
				if ( $this->clean_post_meta( $rev->ID, $p, $backup_done ) ) {
					$changed = true;
				}
			}
			if ( $changed ) {
				$this->flush_builder_cache( $post_id );
			}
		}
		if ( $changed ) {
			ITSM_Utils::log( 'cg_post_cleaned', (string) $post_id );
		}
		return $changed;
	}

	/** Clean every text-bearing meta value of one post (or revision). Returns true when something changed. */
	private function clean_post_meta( $post_id, $backup_post, &$backup_done ) {
		$changed = false;
		foreach ( (array) get_post_meta( $post_id ) as $key => $values ) {
			if ( preg_match( self::META_SKIP, $key ) ) {
				continue;
			}
			foreach ( (array) $values as $v ) {
				if ( ! is_string( $v ) || strlen( $v ) < 4 ) {
					continue;
				}
				$parts = array();
				$this->flatten( $v, $parts );
				if ( ! $parts || $this->find( implode( "\n", $parts ) )['count'] < 1 ) {
					continue;
				}
				if ( ! $backup_done ) {
					$this->backup_post( $backup_post );
					$backup_done = true;
				}
				$cleaned = $this->clean_meta_value( $v );
				$this->in_meta_guard = true;
				update_metadata( 'post', $post_id, $key, wp_slash( $cleaned ), $v ); // works for revisions too
				$this->in_meta_guard = false;
				$changed = true;
			}
		}
		return $changed;
	}

	/** Everything that could render on the homepage besides posts. */
	public function scan_homepage_sources() {
		$hits = array();
		$add  = function ( $source, $id, $label, $text ) use ( &$hits ) {
			$h = $this->find( $text );
			if ( $h['count'] > 0 ) {
				$hits[] = array( 'source' => $source, 'id' => $id, 'label' => $label, 'count' => $h['count'], 'keywords' => $h['keywords'] );
			}
		};
		$add( 'option', 'blogname', __( 'Site Title', 'itsmalicious' ), get_option( 'blogname' ) );
		$add( 'option', 'blogdescription', __( 'Tagline', 'itsmalicious' ), get_option( 'blogdescription' ) );
		$front = (int) get_option( 'page_on_front' );
		if ( $front ) {
			$add( 'post', $front, __( 'Front page', 'itsmalicious' ), $this->post_text( $front ) );
		}
		foreach ( array( 'widget_text', 'widget_custom_html', 'widget_block', 'widget_nav_menu', 'widget_categories' ) as $w ) {
			$v = get_option( $w );
			if ( $v ) {
				$add( 'option', $w, sprintf( /* translators: %1$s: Widget data text */ __( 'Widget data (%s)', 'itsmalicious' ), $w ), wp_json_encode( $v, JSON_UNESCAPED_UNICODE ) );
			}
		}
		$mods = 'theme_mods_' . get_option( 'stylesheet' );
		$v    = get_option( $mods );
		if ( $v ) {
			$add( 'option', $mods, __( 'Theme customizer settings', 'itsmalicious' ), wp_json_encode( $v, JSON_UNESCAPED_UNICODE ) );
		}
		foreach ( wp_get_nav_menus() as $menu ) {
			foreach ( (array) wp_get_nav_menu_items( $menu->term_id ) as $item ) {
				$add( 'menu_item', $item->ID, sprintf( /* translators: %1$s: Menu text, %2$s: s item text */ __( 'Menu "%1$s" item "%2$s"', 'itsmalicious' ), $menu->name, $item->title ), $item->title . ' ' . $item->url . ' ' . $item->attr_title . ' ' . $item->description );
			}
		}
		foreach ( array( 'wpseo_titles', 'rank-math-options-titles', 'aioseo_options', 'elementor_active_kit' ) as $seo ) {
			$v = get_option( $seo );
			if ( $v ) {
				$add( 'option', $seo, sprintf( /* translators: %1$s: Plugin settings text */ __( 'Plugin settings (%s)', 'itsmalicious' ), $seo ), is_string( $v ) ? $v : wp_json_encode( $v, JSON_UNESCAPED_UNICODE ) );
			}
		}
		return $hits;
	}

	public function clean_source( $source, $id ) {
		if ( 'post' === $source ) {
			return $this->clean_post( (int) $id );
		}
		if ( 'menu_item' === $source ) {
			$item = get_post( (int) $id );
			if ( ! $item || 'nav_menu_item' !== $item->post_type ) {
				return false; // only a menu item is ever handled here
			}
			$url = get_post_meta( $item->ID, '_menu_item_url', true );
			if ( $url && $this->find( $url )['count'] ) {
				$this->backup_post( $item ); // the menu item and its fields are kept in the database before it is removed
				wp_delete_post( $item->ID, true ); // spam link menu item: remove entirely
				ITSM_Utils::log( 'cg_menu_item_deleted', (string) $item->ID );
				return true;
			}
			wp_update_post( array( 'ID' => $item->ID, 'post_title' => $this->clean_plain( $item->post_title ), 'post_excerpt' => $this->clean_plain( $item->post_excerpt ) ) );
			return true;
		}
		if ( 'option' === $source ) {
			$id = sanitize_key( $id );
			if ( ! preg_match( '/^(blogname|blogdescription|widget_[a-z0-9_-]+|theme_mods_[a-z0-9_-]+|wpseo_titles|rank-math-options-titles|aioseo_options|elementor_active_kit)$/', $id ) ) {
				return false;
			}
			$v = get_option( $id );
			update_option( 'itsm_cg_backup_' . $id, $v, false );
			$cleaned = $this->clean_recursive( $v );
			remove_filter( 'pre_update_option_' . $id, array( $this, 'filter_option_text' ) );
			update_option( $id, $cleaned );
			ITSM_Utils::log( 'cg_option_cleaned', $id );
			return true;
		}
		return false;
	}

	/* ------------------------------ Live homepage filter ------------------------------ */

	/**
	 * Live homepage filter. The page is buffered by WordPress itself (template enhancement output buffer,
	 * WordPress 6.9 and later); the plugin opens no output buffer of its own. On older WordPress versions
	 * the live filter is not available and the stored content is cleaned by the sweep instead.
	 */
	public function filter_homepage_output( $html ) {
		if ( is_admin() || is_feed() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ! ( is_front_page() || is_home() ) ) {
			return $html;
		}
		return $this->filter_output( $html );
	}

	public function filter_output( $html ) {
		if ( ! is_string( $html ) || '' === $html || false === stripos( $html, '<html' ) ) {
			return $html;
		}
		$body = preg_replace( '/<script\b.*?<\/script>|<style\b.*?<\/style>/is', '', $html );
		$hit  = $this->find( $body );
		if ( $hit['count'] < 1 || 'keyword' !== $hit['mode'] ) {
			return $html;
		}
		$cleaned = $this->clean_html( $html );
		$cleaned = preg_replace_callback( '/<title>(.*?)<\/title>/is', function ( $m ) { return '<title>' . $this->clean_plain( $m[1] ) . '</title>'; }, $cleaned );
		if ( ! get_transient( 'itsm_cg_home_notice' ) ) {
			set_transient( 'itsm_cg_home_notice', 1, 6 * HOUR_IN_SECONDS );
			// Never send mail from inside WordPress's output-buffer handler: the alert goes out from a cron event.
			wp_schedule_single_event( time(), 'itsm_cg_home_notice' );
		}
		return $cleaned;
	}

	/** Cron event scheduled by the live homepage filter. */
	public function send_home_notice() {
		$this->notify( __( 'Gambling content was detected in the live homepage output and removed on the fly. Run a scan to find and clean the source.', 'itsmalicious' ) );
	}

	private function notify( $message ) {
		ITSM_Utils::log( 'content_guard', $message );
		if ( $this->opt( 'cg_notify' ) ) {
			ITSM_Notify::warning( __( 'Content Guard', 'itsmalicious' ), $message );
		}
	}

	/** Summary for dashboard widget. */
	public function stats() {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', time() - 30 * DAY_IN_SECONDS );
		return array(
			'blocked'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_audit_log WHERE event IN ('content_guard','cg_comment_blocked') AND created_at > %s", $since ) ), // phpcs:ignore
			'removed'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_audit_log WHERE event IN ('cg_post_deleted','cg_post_trashed') AND created_at > %s", $since ) ), // phpcs:ignore
			'cleaned'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}itsm_audit_log WHERE event IN ('cg_post_cleaned','cg_option_cleaned','cg_menu_item_deleted') AND created_at > %s", $since ) ), // phpcs:ignore
			'keywords' => count( $this->keywords() ),
		);
	}
}
