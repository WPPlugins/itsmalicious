<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Built-in malware signatures. Each has id, severity, description and a regex. Signatures are
 * matched against file contents (PHP/JS/HTML, optionally images) and database content.
 */
class ITSM_Signatures {

	private static $merged_files = null;
	private static $merged_urls  = null;

	/**
	 * Extra signatures from the optional threat feed via `itsm_extra_signatures`. Items look like
	 * {id, sev, desc, rx, type} with type file | js | content; malformed items and invalid regexes
	 * are dropped. Returns [ 'file' => [...], 'content' => [ rx, ... ] ].
	 */
	public static function extra_signatures() {
		$out = array( 'file' => array(), 'content' => array() );
		foreach ( (array) apply_filters( 'itsm_extra_signatures', array() ) as $sig ) {
			if ( ! is_array( $sig ) || empty( $sig['rx'] ) || ! is_string( $sig['rx'] ) || @preg_match( $sig['rx'], '' ) === false ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validating a regex from a feed
				continue;
			}
			$type = isset( $sig['type'] ) ? (string) $sig['type'] : 'file';
			if ( 'content' === $type ) {
				$out['content'][] = $sig['rx'];
				continue;
			}
			$sev = isset( $sig['sev'] ) && in_array( $sig['sev'], array( 'critical', 'high', 'medium', 'low' ), true ) ? $sig['sev'] : 'medium';
			$out['file'][] = array(
				'id'   => 'feed.' . sanitize_key( isset( $sig['id'] ) ? (string) $sig['id'] : md5( $sig['rx'] ) ),
				'sev'  => $sev,
				'desc' => isset( $sig['desc'] ) ? sanitize_text_field( (string) $sig['desc'] ) : __( 'Threat feed signature', 'itsmalicious' ),
				'rx'   => $sig['rx'],
				'feed' => true,
			);
		}
		return $out;
	}

	/** Where the signatures come from: 'bundled' (updated with each release) or 'feed' (threat feeds switched on). */
	public static function source() {
		return 'feed' === apply_filters( 'itsm_signature_source', 'bundled' ) ? 'feed' : 'bundled';
	}

	public static function file_signatures() {
		if ( null === self::$merged_files ) {
			self::$merged_files = array_merge( self::bundled_file_signatures(), self::extra_signatures()['file'] );
		}
		return self::$merged_files;
	}

	public static function malicious_url_patterns() {
		if ( null === self::$merged_urls ) {
			self::$merged_urls = array_merge( self::bundled_url_patterns(), self::extra_signatures()['content'] );
		}
		return self::$merged_urls;
	}

	public static function bundled_file_signatures() {
		return array(
			// --- Backdoors / webshells ---
			array( 'id' => 'bd.eval_b64', 'sev' => 'critical', 'desc' => 'eval() of base64-decoded payload', 'rx' => '/\beval\s*\(\s*(?:gzinflate|gzuncompress|gzdecode|str_rot13|base64_decode|strrev|rawurldecode|urldecode|hex2bin|convert_uudecode)\s*\(/i' ),
			array( 'id' => 'bd.eval_request', 'sev' => 'critical', 'desc' => 'eval() of request input', 'rx' => '/\b(?:eval|assert)\s*\(\s*(?:stripslashes\s*\()?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[/i' ),
			array( 'id' => 'bd.exec_request', 'sev' => 'critical', 'desc' => 'Shell command execution from request input', 'rx' => '/\b(?:system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*(?:stripslashes\s*\()?\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i' ),
			array( 'id' => 'bd.preg_e', 'sev' => 'critical', 'desc' => 'preg_replace with /e modifier (code execution)', 'rx' => '/preg_replace\s*\(\s*["\'][^"\']*\/[a-zA-Z]*e[a-zA-Z]*["\']\s*,/i' ),
			array( 'id' => 'bd.create_function_b64', 'sev' => 'critical', 'desc' => 'create_function with encoded payload', 'rx' => '/create_function\s*\(\s*["\'][^"\']*["\']\s*,\s*(?:base64_decode|gzinflate|str_rot13)/i' ),
			array( 'id' => 'bd.variable_func', 'sev' => 'high', 'desc' => 'Obfuscated variable function call with encoded strings', 'rx' => '/\$[a-zA-Z_][a-zA-Z0-9_]*\s*=\s*(?:base64_decode|str_rot13|gzinflate)\s*\([^)]{0,60}\)\s*;\s*\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(/i' ),
			array( 'id' => 'bd.chr_concat', 'sev' => 'medium', 'php_only' => true, 'desc' => 'Function name built from chr() calls', 'rx' => '/(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){6,}/i' ),
			array( 'id' => 'bd.hex_string_func', 'sev' => 'medium', 'php_only' => true, 'desc' => 'Hex-escaped function name (obfuscation)', 'rx' => '/["\'](?:\\\\x[0-9a-f]{2}){6,}["\']\s*\(/i' ),
			array( 'id' => 'bd.long_b64', 'sev' => 'medium', 'php_only' => true, 'desc' => 'Very long base64 blob passed to decode function', 'rx' => '/(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(\s*["\'][A-Za-z0-9+\/=]{400,}["\']/i' ),
			array( 'id' => 'bd.filesman', 'sev' => 'critical', 'desc' => 'FilesMan / WSO webshell', 'rx' => '/(?:\bFilesMan\b|<title>\s*WSO\s+[0-9.]+|\bwso_version\b|\$default_action\s*=\s*["\']FilesMan)/' ),
			array( 'id' => 'bd.c99', 'sev' => 'critical', 'desc' => 'c99 / r57 / b374k shell', 'rx' => '/(?:c99shell|c99_buff_prepare|r57shell|b374k|Mini Shell|IndoXploit|alfashell|AnonymousFox|shell_exec_ex|Hacked by)/i' ),
			array( 'id' => 'bd.uploader', 'sev' => 'medium', 'high_sensitivity' => true, 'desc' => 'Standalone file uploader backdoor', 'rx' => '/move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*["\']tmp_name["\']\s*\]\s*,\s*(?:\$_(?:POST|GET|REQUEST)|basename\s*\(\s*\$_FILES)/i' ),
			array( 'id' => 'bd.auth_bypass', 'sev' => 'critical', 'desc' => 'Hidden admin auto-login / auth bypass', 'rx' => '/wp_set_auth_cookie\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\[|1\s*[,)])/i' ),
			array( 'id' => 'bd.hidden_admin', 'sev' => 'high', 'high_sensitivity' => true, 'desc' => 'Creates administrator user from code', 'rx' => '/wp_(?:create|insert)_user\s*\([^;]{0,200}(?:administrator|set_role\s*\(\s*["\']administrator)/is' ),
			array( 'id' => 'bd.ini_set_hide', 'sev' => 'low', 'high_sensitivity' => true, 'desc' => 'Suppresses errors and disables limits (shell prelude)', 'rx' => '/@?ini_set\s*\(\s*["\']display_errors["\']\s*,\s*(?:0|false|["\']0["\'])\s*\)\s*;\s*@?(?:set_time_limit\s*\(\s*0\s*\)|error_reporting\s*\(\s*0\s*\)|ignore_user_abort)/i' ),
			array( 'id' => 'bd.php_in_image', 'sev' => 'critical', 'desc' => 'PHP code inside image/binary file', 'rx' => '/<\?php\s+(?:eval|system|exec|passthru|base64_decode|assert)/i', 'binary' => true ),
			array( 'id' => 'bd.short_eval_post', 'sev' => 'critical', 'desc' => 'One-line eval backdoor', 'rx' => '/<\?php\s*(?:@?eval|@?assert)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)/i' ),
			array( 'id' => 'bd.include_remote', 'sev' => 'critical', 'desc' => 'Remote file include', 'rx' => '/\b(?:include|require)(?:_once)?\s*\(?\s*["\'](?:https?|ftp):\/\/[^"\']+["\']/i' ),
			array( 'id' => 'bd.file_put_remote', 'sev' => 'medium', 'high_sensitivity' => true, 'desc' => 'Downloads remote payload to disk', 'rx' => '/file_put_contents\s*\([^;]{0,100}(?:file_get_contents|curl_exec)\s*\([^;]{0,60}https?:\/\//i' ),
			array( 'id' => 'bd.php_uname_shell', 'sev' => 'low', 'high_sensitivity' => true, 'desc' => 'Server fingerprinting typical of webshells', 'rx' => '/php_uname\s*\(\s*\)[^;]{0,80}(?:safe_mode|disable_functions|get_current_user)/i' ),
			array( 'id' => 'bd.wp_vcd', 'sev' => 'critical', 'php_only' => true, 'desc' => 'WP-VCD malware', 'rx' => '/(?:\bwp_vcd\b|wp-vcd\.php|class\.theme-modules\.php|wp-tmp\.php|\bwp_cd_code\b|\btmpcontentx\b)/i' ),
			array( 'id' => 'bd.socket_shell', 'sev' => 'critical', 'desc' => 'Reverse shell / bind shell', 'rx' => '/(?:fsockopen|socket_create)\s*\([^;]{0,100};\s*[^;]{0,200}(?:\/bin\/(?:ba)?sh|cmd\.exe|proc_open)/is' ),
			array( 'id' => 'bd.mailer', 'sev' => 'medium', 'high_sensitivity' => true, 'desc' => 'Mass mailer script', 'rx' => '/(?:foreach|explode|while)\s*\([^;]{0,200}\$_(?:POST|GET)\s*\[\s*[\"\'](?:emails?|recipients?|list|mailer|smtp)[\"\']\s*\][^;]{0,300}\bmail\s*\(/is' ),
			array( 'id' => 'bd.htaccess_redirect', 'sev' => 'high', 'desc' => 'Malicious .htaccess conditional redirect', 'rx' => '/RewriteCond\s+%\{HTTP_USER_AGENT\}[^\n]*(?:google|yahoo|bing|msn)[^\n]*\n[^\n]*RewriteRule\s+.*https?:\/\//i', 'htaccess' => true ),
			array( 'id' => 'bd.cookie_trigger', 'sev' => 'medium', 'desc' => 'Backdoor triggered by secret cookie', 'rx' => '/if\s*\(\s*(?:isset\s*\()?\s*\$_COOKIE\s*\[[^\]]+\]\s*\)?\s*(?:==|===)?[^{]{0,60}\{\s*(?:eval|system|include|require|assert)/i' ),
			array( 'id' => 'bd.gzinflate_b64_direct', 'sev' => 'critical', 'desc' => 'Nested decode chain', 'rx' => '/(?:gzinflate|gzuncompress|gzdecode)\s*\(\s*base64_decode\s*\(/i' ),
			array( 'id' => 'bd.goto_obfusc', 'sev' => 'medium', 'php_only' => true, 'desc' => 'goto-based obfuscation', 'rx' => '/(?:goto\s+[a-zA-Z0-9_]{3,}\s*;\s*){8,}/i' ),
			array( 'id' => 'bd.error_log_write', 'sev' => 'low', 'high_sensitivity' => true, 'desc' => 'Writes PHP code into another file', 'rx' => '/fwrite\s*\([^;]{0,100}["\']<\?php/i' ),
			// --- Spam / SEO injection ---
			array( 'id' => 'spam.hidden_links', 'sev' => 'high', 'desc' => 'Hidden spam links block', 'rx' => '/<div[^>]+style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|position\s*:\s*absolute;\s*(?:left|top)\s*:\s*-\d{3,})[^"\']*["\'][^>]*>(?:[^<]|<(?!\/div))*<a\s+href=[^>]*>(?:[^<]|<(?!\/div))*(?:casino|viagra|cialis|payday|porn|slot\s*(?:gacor|online|88|777)|poker|betting)/is' ),
			array( 'id' => 'spam.pharma', 'sev' => 'high', 'desc' => 'Pharma spam keywords injected into code', 'rx' => '/(?:buy\s+(?:cheap\s+)?(?:viagra|cialis|levitra|tramadol|xanax)|(?:viagra|cialis)\s+(?:online|without\s+prescription))/i' ),
			array( 'id' => 'spam.gambling_injection', 'sev' => 'high', 'desc' => 'Gambling / casino spam injected into code', 'rx' => '/(?:online\s+casino|casino\s+online|slot\s*(?:gacor|online|88|777)|judi\s+(?:online|bola|slot)|situs\s+(?:judi|slot)|togel\s+online|bandar\s+(?:judi|bola|togel)|agen\s+(?:judi|slot|bola|sbobet)|sbobet88|poker\s*88|pragmatic\s+play\s+slot|rtp\s+slot|deposit\s+pulsa)/i' ),
			array( 'id' => 'spam.japanese_seo', 'sev' => 'high', 'desc' => 'Japanese keyword hack pattern', 'rx' => '/(?:ブランド|コピー|激安|スーパーコピー|偽物|財布|時計)[^<]{0,60}(?:<a\s|http)/u' ),
			array( 'id' => 'spam.cloaking', 'sev' => 'high', 'desc' => 'Search engine cloaking (serves different content to crawlers)', 'rx' => '/\$_SERVER\s*\[\s*["\']HTTP_USER_AGENT["\']\s*\][^;]{0,80}(?:googlebot|bingbot|yandex)[^;]{0,200}(?:file_get_contents|curl_exec|include|readfile)\s*\([^;]{0,40}https?:\/\//is' ),
			// --- JS malware ---
			array( 'id' => 'js.eval_fromcharcode', 'sev' => 'medium', 'desc' => 'Obfuscated JavaScript (eval + fromCharCode)', 'rx' => '/eval\s*\(\s*(?:String\.fromCharCode|unescape|atob|decodeURIComponent)\s*\(/i' ),
			array( 'id' => 'js.document_write_iframe', 'sev' => 'high', 'desc' => 'Injected hidden iframe via document.write', 'rx' => '/document\.write\s*\(\s*(?:unescape\s*\()?\s*["\'][^"\']*<iframe[^"\']*(?:width\s*=\s*["\']?[01]|height\s*=\s*["\']?[01]|visibility\s*:\s*hidden|display\s*:\s*none)/i' ),
			array( 'id' => 'js.redirect_malware', 'sev' => 'high', 'desc' => 'Known malicious JS redirect pattern', 'rx' => '/(?:window\.location(?:\.href)?\s*=\s*["\']https?:\/\/[^"\']*(?:\.(?:tk|ml|ga|cf|gq|xyz|top|click|loan|download)\/|\/go\.php\?|\/redirect\.php\?))/i' ),
			array( 'id' => 'js.cryptominer', 'sev' => 'critical', 'desc' => 'Cryptocurrency miner script', 'rx' => '/(?:coinhive\.min\.js|CoinHive\.Anonymous|cryptonight|coin-hive\.com|minero\.cc|webminepool|crypto-loot|CryptoLoot|JSEcoin)/i' ),
			array( 'id' => 'js.skimmer', 'sev' => 'high', 'high_sensitivity' => true, 'desc' => 'Credit-card skimmer indicators', 'rx' => '/(?:cc_number|card_number|cvv2?|cardnumber)[^;]{0,200}(?:btoa|encodeURIComponent)[^;]{0,200}(?:XMLHttpRequest|fetch\s*\(|new\s+Image\s*\(\s*\)\.src)/is' ),
			array( 'id' => 'js.known_inject_domains', 'sev' => 'critical', 'desc' => 'Known malware distribution domain', 'rx' => '/(?:\bbalada\b|\bndsw\s*===|\bndsj\s*===|\bsojson\.v4|\blowerbeforwarden\b|scriptsplatform\.com|classicpartnerships\.com|chatsupport\.site|\bunicodemobility\b|\bgetsemiconductors\b|interseq\.at|\bwindow\.BrandKit\b|stivenfernando\.com|lobbydesires\.com|cdn\.statisticline\.com|ads\.specialadves\.com|specialcraftbox\.com|dolohen\.com|js\.donatelloflowfirstly\.ga|cdn\.jsinit\.directfwd\.com|monitoringed\.biz|travelfornamewalking\.ga|lifestyleandhome\.com\/wp-includes|pushsmg\.com|gabrielalvarezlovelace\.com)/i' ),
			array( 'id' => 'js.xor_loader', 'sev' => 'high', 'desc' => 'XOR-decoded string turned into a script loader (obfuscated injection)', 'rx' => '/(?:charCodeAt\s*\([^)]{0,30}\)\s*\^[\s\S]{0,1500}?(?:createElement\s*\(\s*["\']script|new\s+Function\s*\(|\beval\s*\(|\.src\s*=\s*[A-Za-z_$][\w$]*\s*\()|(?:createElement\s*\(\s*["\']script|new\s+Function\s*\(|\.src\s*=\s*[A-Za-z_$][\w$]*\s*\()[\s\S]{0,1500}?charCodeAt\s*\([^)]{0,30}\)\s*\^)/i' ),
			array( 'id' => 'js.ndsw', 'sev' => 'critical', 'desc' => 'ndsw/ndsx JavaScript injection', 'rx' => '/;if\(ndsw===undefined\)\{|ndsx=true/i' ),
			array( 'id' => 'js.socgholish', 'sev' => 'critical', 'desc' => 'SocGholish fake browser update injection', 'rx' => '/(?:socgholish|\.top\/[a-z0-9]{20,}\.js|jquery\.min\.php|wp-includes\/js\/jquery\/jquery\.min\.js\?ver=[0-9a-f]{32})/i' ),
			// --- Generic suspicious (medium) ---
			array( 'id' => 'sus.base64_decode_use', 'sev' => 'low', 'desc' => 'Decodes a hidden base64 payload (review manually)', 'rx' => '/(?:\b(?:eval|assert|create_function|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|system|passthru|shell_exec|include(?:_once)?|require(?:_once)?)\s*\(\s*[^;]{0,120}?\bbase64_decode\s*\(|\bbase64_decode\s*\(\s*["\'][A-Za-z0-9+\/=]{40,}["\'])/i', 'high_sensitivity' => true ),
			array( 'id' => 'sus.php_in_uploads', 'sev' => 'high', 'desc' => 'PHP file inside uploads directory', 'rx' => '/<\?php/i', 'uploads_only' => true ),
			array( 'id' => 'sus.iframe_hidden', 'sev' => 'low', 'high_sensitivity' => true, 'desc' => 'Hidden iframe loading an external address', 'rx' => '/<iframe\b(?![^>]*\bsrc\s*=\s*["\']https?:\/\/(?:[a-z0-9.-]+\.)?(?:googletagmanager\.com|google\.com|doubleclick\.net|facebook\.com|bing\.com|linkedin\.com|tiktok\.com|pinterest\.com|hotjar\.com|clarity\.ms|yandex\.ru|youtube(?:-nocookie)?\.com|vimeo\.com)\/)(?=[^>]*\bsrc\s*=\s*["\']https?:\/\/)(?=[^>]*(?:width\s*=\s*["\']?0\b|height\s*=\s*["\']?0\b|style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden)))[^>]*>/i' ),
			array( 'id' => 'sus.disable_functions_bypass', 'sev' => 'medium', 'high_sensitivity' => true, 'desc' => 'Attempts to bypass disable_functions', 'rx' => '/(?:LD_PRELOAD|mail\s*\([^;]{0,60}putenv|imap_open\s*\([^;]{0,60}\-oProxyCommand|pcntl_exec|dl\s*\(\s*["\'][^"\']*\.so)/i' ),
		);
	}

	/**
	 * Hosts whose tags are expected to be hidden or injected by design: tag managers, analytics, advertising
	 * pixels, chat widgets, consent tools and the big CDNs. A hidden iframe or a dynamically inserted script
	 * that points at one of these is normal site tooling, not an injection.
	 */
	public static function trusted_embed_hosts() {
		// Public CDNs and file hosts (script CDNs, cloud storage buckets) are deliberately NOT listed: injected
		// loaders often fetch their payload from exactly those, so a hidden loader pointing there stays reported.
		return array(
			'googletagmanager.com', 'google-analytics.com', 'analytics.google.com', 'googleadservices.com', 'googlesyndication.com', 'doubleclick.net', 'google.com', 'youtube.com', 'youtube-nocookie.com',
			'facebook.com', 'facebook.net', 'instagram.com', 'hotjar.com', 'clarity.ms', 'bing.com', 'linkedin.com', 'licdn.com', 'tiktok.com', 'pinterest.com', 'twitter.com', 'ads-twitter.com', 'x.com', 'snapchat.com', 'reddit.com', 'quora.com', 'yandex.ru', 'yandex.com',
			'hs-scripts.com', 'hubspot.com', 'hsforms.net', 'list-manage.com', 'klaviyo.com', 'criteo.com', 'criteo.net', 'taboola.com', 'outbrain.com', 'adroll.com', 'segment.com', 'mixpanel.com', 'intercom.io', 'drift.com', 'crisp.chat', 'tawk.to', 'zendesk.com', 'livechatinc.com', 'calendly.com', 'typeform.com',
			'stripe.com', 'paypal.com', 'recaptcha.net', 'hcaptcha.com', 'cookiebot.com', 'onetrust.com', 'cookielaw.org', 'iubenda.com', 'cloudflareinsights.com', 'vimeo.com', 'wistia.com', 'soundcloud.com', 'spotify.com', 'trustpilot.com', 'openstreetmap.org',
		);
	}

	/** Is the src of this tag (or this bare URL) on a trusted host? Subdomains of a listed host count. */
	public static function is_trusted_embed( $tag_or_url ) {
		$v = (string) $tag_or_url;
		if ( preg_match( '/\bsrc\s*=\s*["\']?\s*([^"\'\s>]+)/i', $v, $m ) ) {
			$v = html_entity_decode( $m[1], ENT_QUOTES, 'UTF-8' );
		}
		$host = strtolower( (string) wp_parse_url( 0 === strpos( $v, '//' ) ? 'https:' . $v : $v, PHP_URL_HOST ) );
		if ( '' === $host ) {
			return false;
		}
		foreach ( self::trusted_embed_hosts() as $t ) {
			if ( $host === $t || substr( $host, -strlen( $t ) - 1 ) === '.' . $t ) {
				return true;
			}
		}
		return false;
	}

	/** Known malicious URL/domain fragments for content scanning (posts, comments, options). */
	public static function bundled_url_patterns() {
		return array(
			'/https?:\/\/[^\s"\'<>]*\.(?:tk|ml|ga|cf|gq)\/[^\s"\'<>]*(?:\.php|\.exe|\?)/i',
			'/https?:\/\/[^\s"\'<>]*(?:\bbalada\b|\bndsw\b|lowerbeforwarden|classicpartnerships|scriptsplatform|chatsupport\.site|specialadves|dolohen|coinhive|crypto-loot)[^\s"\'<>]*/i',
			'/https?:\/\/[^\s"\'<>]*\/(?:wp-content\/uploads\/[^\s"\'<>]*\.php|\.well-known\/[a-z0-9]{20,}\.php)/i',
			'/<script[^>]+src\s*=\s*["\']https?:\/\/(?:\d{1,3}\.){3}\d{1,3}\//i', // script from bare IP
		);
	}

	/** Gambling keyword list used by Content Guard (default, editable). */
	public static function default_gambling_keywords() {
		return array(
			'casino', 'casinos', 'online casino', 'casino online', 'live casino', 'casino games', 'casino game', 'casino site', 'casino sites', 'casino app', 'casino login', 'casino register', 'mobile casino', 'gambling', 'gamble', 'gambling site', 'gambling sites', 'online gambling', 'betting', 'online betting', 'bet online', 'betting site', 'betting sites', 'betting odds', 'bet now', 'place your bet', 'place a bet', 'free bet', 'free bets', 'sportsbook', 'sports betting', 'bookmaker', 'win real money', 'real money slots', 'real money casino', 'play for real money', 'slot games', 'slot game', 'play slots', 'spin to win', 'spin and win', 'daily jackpot', 'mega jackpot', 'progressive jackpot', 'high roller', 'vip casino', 'crypto betting', 'esports betting', 'horse betting', 'horse racing bets', 'live betting', 'in-play betting', 'bet365', 'betway', '1xbet', 'melbet', 'parimatch', 'dafabet', 'fun88', 'w88', 'sbobet', 'sbobet88', 'maxbet', 'ibcbet', 'nova88', 'slot online', 'online slot', 'online slots', 'slot gacor', 'gacor', 'situs slot', 'judi slot', 'judi online', 'judi bola', 'situs judi', 'bandar judi', 'bandar bola', 'bandar togel', 'agen judi', 'agen slot', 'agen bola', 'agen sbobet', 'togel', 'togel online', 'toto macau', 'toto hk', 'togel singapore', 'togel hongkong', 'poker online', 'poker88', 'idn poker', 'idnplay', 'dominoqq', 'bandarqq', 'pkv games', 'baccarat', 'roulette', 'blackjack', 'jackpot', 'rtp slot', 'rtp live', 'slot88', 'slot777', 'slot 777', 'slot 88', 'pragmatic play', 'pg soft', 'habanero slot', 'joker123', 'joker gaming', 'spadegaming', 'mahjong ways', 'gates of olympus', 'sweet bonanza', 'starlight princess', 'deposit pulsa', 'slot deposit', 'bonus new member', 'daftar slot', 'link slot', 'link alternatif', 'situs resmi', 'gacor hari ini', 'scatter hitam', 'maxwin', 'free spins', 'no deposit bonus', 'welcome bonus casino', 'crypto casino', 'bitcoin casino', 'online gambling', 'play casino', 'real money casino', 'best online casinos', 'casino bonus', 'slot machine', 'slot machines', 'pokies', 'lottery', 'lotto', 'satta', 'satta king', 'matka', 'teen patti', 'rummy online', 'andar bahar', 'kubet', 'ku casino', 'fb88', 'vn88', '188bet', 'bk8', 'ufabet', 'ufa', 'สล็อต', 'คาสิโน', 'บาคาร่า', 'แทงบอล', 'พนันออนไลน์', 'เว็บพนัน', 'nhà cái', 'cá cược', 'đánh bài', 'cá độ', '赌场', '博彩', '老虎机', '百家乐', '카지노', '바카라', '토토', '슬롯', 'カジノ', 'オンラインカジノ', 'パチンコ', 'スロット',
		);
	}
}
