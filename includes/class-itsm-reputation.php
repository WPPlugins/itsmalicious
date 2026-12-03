<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Reputation checks for the scanner's "blocklist" stage (DNS blocklist lookups, off by default):
 *
 *  - Domain blocklist: Spamhaus DBL                           → issue type blocklist, critical, seed "dbl"
 *  - Spamvertised domain: SURBL and URIBL                     → issue type blocklist, high, seeds "surbl" / "uribl"
 *  - IP sending spam: Spamhaus ZEN, SpamCop, Barracuda        → issue type blocklist, high, seed "rbl<zone>"
 *
 * The scanner calls run() through `apply_filters('itsm_reputation_provider', null)`. Issues are
 * created with ITSM_Issues::add() (same type, severities and seeds as the old built-in stage, so
 * existing ignored issues stay ignored) and the scan log is written with ITSM_Scanner::log().
 *
 * DNS answers that mean "query refused" (public resolvers are refused by Spamhaus and URIBL) are
 * recognised and skipped instead of being reported as a listing.
 */
class ITSM_Reputation {

	const TYPE = 'blocklist';

	/** Option keys of the three checks in the plugin's scan settings (missing key = enabled). */
	const OPT_DOMAIN       = 'scan_blocklist';
	const OPT_SPAMVERTISED = 'scan_spamvertised';
	const OPT_IP_SPAM      = 'scan_ip_spam';

	/** @var callable|null Resolver override: function( string $name ) : string IPv4 or ''. */
	private static $resolver = null;

	/** @var array Zone => true (the list gave a usable answer) | false (refused, unreachable or not asked) for the last run(). */
	private static $asked = array();

	/**
	 * How the last run() went: array( 'lists' => number of blocklists that should have been asked,
	 * 'failed' => how many of them gave no usable answer, 'zones' => names of those ).
	 * 'Not listed' can only be stated when 'failed' is 0.
	 */
	public static function last_stats() {
		$bad = array_keys( array_filter( self::$asked, function ( $ok ) {
			return ! $ok;
		} ) );
		return array( 'lists' => count( self::$asked ), 'failed' => count( $bad ), 'zones' => $bad );
	}

	private static function tally( $zone, $ok ) {
		self::$asked[ $zone ] = (bool) $ok;
	}

	/**
	 * Does this resolver get real answers from a blocklist zone? Asks the zone's permanent test record once:
	 * 'no answer' to it means NXDOMAIN answers from that zone prove nothing (resolver failure, blocked query).
	 */
	private static function zone_answers( $test_name ) {
		static $seen = array();
		if ( ! isset( $seen[ $test_name ] ) || null !== self::$resolver ) {
			$a                  = self::lookup( $test_name );
			$seen[ $test_name ] = '' !== $a && 0 !== strpos( $a, '127.255.255.' ) && ! ( '127.0.0.1' === $a && false !== strpos( $test_name, 'uribl' ) );
		}
		return $seen[ $test_name ];
	}

	public static function set_resolver( $callable ) {
		self::$resolver = is_callable( $callable ) ? $callable : null;
	}

	/** First A record of $name, or '' when it does not resolve. */
	public static function lookup( $name ) {
		if ( null !== self::$resolver ) {
			return (string) call_user_func( self::$resolver, $name );
		}
		$fqdn = rtrim( $name, '.' ) . '.';
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS failures are expected and handled
		$records = @dns_get_record( $fqdn, DNS_A );
		if ( is_array( $records ) ) {
			foreach ( $records as $r ) {
				if ( isset( $r['ip'] ) && filter_var( $r['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
					return $r['ip'];
				}
			}
			return '';
		}
		$ip = gethostbyname( $fqdn );
		return ( $ip !== $fqdn && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) ? $ip : '';
	}

	/* ---------------------------------- entry ---------------------------------- */

	/**
	 * Run every enabled reputation check for the current scan.
	 *
	 * The plugin's scanner calls it as `run( $scan_id, $ctx )` with
	 * $ctx = {host, ip, domain_blocklist (bool), spamvertised (bool), ip_spam (bool)}.
	 *
	 * @param array|string|null $scan Scan id (string), scanner state array (uses its scan_id), or null (reads ITSM_Scanner::state()).
	 * @param array|null        $ctx  Optional {host, ip, domain_blocklist|domain, spamvertised, ip_spam}; missing flags fall back to the scan options.
	 * @return array List of findings {id, type, severity, title, details, seed, source}; empty when clean or skipped.
	 */
	public static function run( $scan = null, $ctx = null ) {
		self::$asked = array();
		$scan_id     = self::scan_id( $scan );
		$opts        = self::options( $ctx );
		$host    = is_array( $ctx ) && ! empty( $ctx['host'] ) && is_string( $ctx['host'] ) ? self::clean_host( $ctx['host'] ) : self::site_host();
		if ( '' === $host ) {
			return array();
		}
		$findings = array();
		if ( $opts['domain'] ) {
			foreach ( self::check_domain( $host, $scan_id ) as $f ) {
				$findings[] = $f;
			}
		}
		if ( $opts['spamvertised'] ) {
			foreach ( self::check_spamvertised( $host, $scan_id ) as $f ) {
				$findings[] = $f;
			}
		}
		if ( $opts['ip_spam'] ) {
			$ip = is_array( $ctx ) && ! empty( $ctx['ip'] ) && filter_var( $ctx['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ? $ctx['ip'] : self::lookup( $host );
			if ( '' !== $ip && ! self::is_private( $ip ) ) {
				foreach ( self::check_ip( $ip, $scan_id ) as $f ) {
					$findings[] = $f;
				}
			} else {
				foreach ( array_keys( self::ip_zones() ) as $zone ) {
					self::tally( $zone, false ); // not asked: no public IPv4 address to look up
				}
				if ( '' !== $ip ) {
					self::log( $scan_id, 'info', sprintf( /* translators: %s: IP address */ __( 'Server IP %s is a private address; IP blocklists were not asked.', 'itsmalicious' ), $ip ) );
				} else {
					self::log( $scan_id, 'info', __( 'The IPv4 address of this site could not be resolved; IP blocklists were not asked.', 'itsmalicious' ) );
				}
			}
		}
		$out = array();
		foreach ( $findings as $f ) {
			$id = self::report( $scan_id, $f );
			if ( $id ) {
				$f['id'] = $id;
				$out[]   = $f;
			}
		}
		return $out;
	}

	/* --------------------------------- checks --------------------------------- */

	/** Spamhaus DBL. */
	public static function check_domain( $host, $scan_id = '' ) {
		$out     = array();
		$refused = false;
		foreach ( self::host_variants( $host ) as $h ) {
			$answer = self::lookup( $h . '.dbl.spamhaus.org' );
			$r      = self::parse_dbl( $answer );
			if ( null === $r ) {
				continue;
			}
			if ( 'error' === $r['kind'] ) {
				self::log( $scan_id, 'info', sprintf( /* translators: %s: DNS answer */ __( 'Spamhaus did not answer the domain blocklist query (%s). This happens with public DNS resolvers; the check was skipped.', 'itsmalicious' ), $answer ) );
				$refused = true;
				break;
			}
			$details = __( 'Mail from your domain will be rejected and browsers may warn visitors. Clean the site, then request delisting at spamhaus.org.', 'itsmalicious' );
			if ( 'abused' === $r['kind'] ) {
				$details = __( 'Spamhaus marks this as an "abused legitimate" domain: the site itself looks hacked and is being used to host spam, phishing or malware pages. Run a full scan, clean every issue, then request delisting at spamhaus.org.', 'itsmalicious' ) . ' ' . $r['label'];
			} else {
				$details .= ' ' . $r['label'];
			}
			$out[] = array(
				'type'     => self::TYPE,
				'severity' => 'critical',
				'title'    => sprintf( /* translators: %s: domain */ __( 'Your domain %s is listed on the Spamhaus Domain Blocklist', 'itsmalicious' ), $h ),
				'details'  => $details,
				'seed'     => 'dbl',
				'source'   => 'dbl.spamhaus.org',
				'data'     => array( 'host' => $h, 'answer' => $answer, 'provider' => 'spamhaus_dbl' ),
			);
			break; // one listing is enough
		}
		$ok = ! $refused && ( $out || self::zone_answers( 'dbltest.com.dbl.spamhaus.org' ) );
		if ( ! $ok && ! $refused ) {
			self::log( $scan_id, 'info', __( 'The Spamhaus domain blocklist gave no answer to its own test record from this server (DNS resolver failure or blocked query); the check was skipped.', 'itsmalicious' ) );
		}
		self::tally( 'dbl.spamhaus.org', $ok );
		return $out;
	}

	/** SURBL and URIBL: the domain appears in links inside spam e-mail. */
	public static function check_spamvertised( $host, $scan_id = '' ) {
		$out      = array();
		$variants = self::host_variants( $host );
		foreach ( $variants as $h ) {
			$answer = self::lookup( $h . '.multi.surbl.org' );
			$r      = self::parse_surbl( $answer );
			if ( null === $r ) {
				continue;
			}
			$out[] = array(
				'type'     => self::TYPE,
				'severity' => 'high',
				'title'    => sprintf( /* translators: %s: domain */ __( 'Your domain %s appears in spam-advertised links (SURBL)', 'itsmalicious' ), $h ),
				'details'  => sprintf( /* translators: %s: categories */ __( 'Spam e-mails link to this site, which usually means it hosts spam pages or redirects. Categories: %s. Clean the site, then ask for removal at surbl.org.', 'itsmalicious' ), implode( ', ', $r['categories'] ) ),
				'seed'     => 'surbl',
				'source'   => 'multi.surbl.org',
				'data'     => array( 'host' => $h, 'answer' => $answer, 'provider' => 'surbl' ),
			);
			break;
		}
		$ok = $out || self::zone_answers( 'test.surbl.org.multi.surbl.org' );
		if ( ! $ok ) {
			self::log( $scan_id, 'info', __( 'SURBL gave no answer to its own test record from this server (DNS resolver failure or blocked query); the SURBL check was skipped.', 'itsmalicious' ) );
		}
		self::tally( 'multi.surbl.org', $ok );
		$refused = false;
		$listed  = false;
		foreach ( $variants as $h ) {
			$answer = self::lookup( $h . '.multi.uribl.com' );
			$r      = self::parse_uribl( $answer );
			if ( null === $r ) {
				continue;
			}
			if ( 'error' === $r['kind'] ) {
				self::log( $scan_id, 'info', __( 'URIBL refused the query (public DNS resolver); the URIBL check was skipped.', 'itsmalicious' ) );
				$refused = true;
				break;
			}
			$listed = true;
			$out[] = array(
				'type'     => self::TYPE,
				'severity' => 'high',
				'title'    => sprintf( /* translators: %s: domain */ __( 'Your domain %s is listed on URIBL (spamvertised)', 'itsmalicious' ), $h ),
				'details'  => sprintf( /* translators: %s: list names */ __( 'The domain is on the URIBL %s list, used by mail servers to drop messages that link to it. Clean the site, then request removal at uribl.com.', 'itsmalicious' ), implode( '+', $r['lists'] ) ),
				'seed'     => 'uribl',
				'source'   => 'multi.uribl.com',
				'data'     => array( 'host' => $h, 'answer' => $answer, 'provider' => 'uribl' ),
			);
			break;
		}
		$ok = ! $refused && ( $listed || self::zone_answers( 'test.uribl.com.multi.uribl.com' ) );
		if ( ! $ok && ! $refused ) {
			self::log( $scan_id, 'info', __( 'URIBL gave no answer to its own test record from this server (DNS resolver failure or blocked query); the URIBL check was skipped.', 'itsmalicious' ) );
		}
		self::tally( 'multi.uribl.com', $ok );
		return $out;
	}

	/** Spamhaus ZEN, SpamCop, Barracuda for the server's IPv4 address. */
	public static function check_ip( $ip, $scan_id = '' ) {
		$out = array();
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return $out;
		}
		$rev = implode( '.', array_reverse( explode( '.', $ip ) ) );
		foreach ( self::ip_zones() as $zone => $parser ) {
			$answer = self::lookup( $rev . '.' . $zone );
			$r      = call_user_func( $parser, $answer );
			if ( null === $r ) {
				// Not listed, or no answer at all: the zone's test record (127.0.0.2, listed by every DNS blocklist) tells which.
				$ok = '' !== (string) $answer || self::zone_answers( '2.0.0.127.' . $zone );
				if ( ! $ok ) {
					self::log( $scan_id, 'info', sprintf( /* translators: %s: blocklist zone */ __( '%s gave no answer to its own test record from this server (DNS resolver failure or blocked query); the check was skipped.', 'itsmalicious' ), $zone ) );
				}
				self::tally( $zone, $ok );
				continue;
			}
			if ( 'error' === $r['kind'] ) {
				self::log( $scan_id, 'info', sprintf( /* translators: 1: blocklist zone, 2: DNS answer */ __( '%1$s did not answer the IP blocklist query (%2$s); the check was skipped.', 'itsmalicious' ), $zone, $answer ) );
				self::tally( $zone, false );
				continue;
			}
			self::tally( $zone, true );
			$out[] = array(
				'type'     => self::TYPE,
				'severity' => 'high',
				'title'    => sprintf( /* translators: 1: IP address, 2: blocklist name */ __( 'Your server IP %1$s is listed on %2$s', 'itsmalicious' ), $ip, $zone ),
				'details'  => __( 'Shared hosting IPs are sometimes listed because of a neighbour. If this site sends e-mail, contact your host.', 'itsmalicious' ) . ( $r['label'] ? ' ' . $r['label'] : '' ),
				'seed'     => 'rbl' . $zone,
				'source'   => $zone,
				'data'     => array( 'ip' => $ip, 'answer' => $answer, 'provider' => $zone ),
			);
		}
		return $out;
	}

	public static function ip_zones() {
		return array(
			'zen.spamhaus.org'       => array( __CLASS__, 'parse_zen' ),
			'bl.spamcop.net'         => array( __CLASS__, 'parse_simple' ),
			'b.barracudacentral.org' => array( __CLASS__, 'parse_simple' ),
		);
	}

	/* --------------------------------- parsers --------------------------------- */

	/**
	 * Spamhaus DBL answer → null (not listed) | {kind: listed|abused|error, code, label}.
	 * 127.0.1.2-99 listed; 127.0.1.102-106 abused legitimate; 127.0.1.255 and 127.255.255.x errors.
	 */
	public static function parse_dbl( $answer ) {
		if ( ! is_string( $answer ) || '' === $answer ) {
			return null;
		}
		if ( preg_match( '/^127\.255\.255\.\d+$/', $answer ) ) {
			return array( 'kind' => 'error', 'code' => 0, 'label' => '' );
		}
		if ( ! preg_match( '/^127\.0\.1\.(\d{1,3})$/', $answer, $m ) ) {
			return null;
		}
		$code = (int) $m[1];
		if ( $code >= 255 || $code < 2 ) {
			return array( 'kind' => 'error', 'code' => $code, 'label' => '' );
		}
		$labels = array(
			2   => __( 'Reason: spam domain.', 'itsmalicious' ),
			4   => __( 'Reason: phishing domain.', 'itsmalicious' ),
			5   => __( 'Reason: malware domain.', 'itsmalicious' ),
			6   => __( 'Reason: botnet command-and-control domain.', 'itsmalicious' ),
			102 => __( 'Reason: abused legitimate spam.', 'itsmalicious' ),
			103 => __( 'Reason: abused spammed redirector.', 'itsmalicious' ),
			104 => __( 'Reason: abused legitimate phishing.', 'itsmalicious' ),
			105 => __( 'Reason: abused legitimate malware.', 'itsmalicious' ),
			106 => __( 'Reason: abused legitimate botnet command-and-control.', 'itsmalicious' ),
		);
		return array(
			'kind'  => ( $code >= 102 && $code <= 106 ) ? 'abused' : 'listed',
			'code'  => $code,
			'label' => isset( $labels[ $code ] ) ? $labels[ $code ] : sprintf( /* translators: %d: return code */ __( 'Return code %d.', 'itsmalicious' ), $code ),
		);
	}

	/** Spamhaus ZEN: 127.0.0.2-7 SBL/XBL, 9 SBL CSS, 10-11 PBL; 127.255.255.x errors. */
	public static function parse_zen( $answer ) {
		if ( ! is_string( $answer ) || '' === $answer ) {
			return null;
		}
		if ( preg_match( '/^127\.255\.255\.\d+$/', $answer ) ) {
			return array( 'kind' => 'error', 'code' => 0, 'label' => '' );
		}
		if ( ! preg_match( '/^127\.0\.0\.(\d{1,3})$/', $answer, $m ) ) {
			return null;
		}
		$code = (int) $m[1];
		if ( in_array( $code, array( 2, 3, 9 ), true ) ) {
			$label = __( 'Listed on the Spamhaus SBL (known spam source).', 'itsmalicious' );
		} elseif ( $code >= 4 && $code <= 7 ) {
			$label = __( 'Listed on the Spamhaus XBL (hijacked or infected machine).', 'itsmalicious' );
		} elseif ( 10 === $code || 11 === $code ) {
			$label = __( 'Listed on the Spamhaus PBL (address not meant to send mail directly).', 'itsmalicious' );
		} else {
			return null;
		}
		return array( 'kind' => 'listed', 'code' => $code, 'label' => $label );
	}

	/** SpamCop / Barracuda: 127.0.0.2 means listed. */
	public static function parse_simple( $answer ) {
		if ( ! is_string( $answer ) || ! preg_match( '/^127\.0\.0\.(\d{1,3})$/', $answer, $m ) ) {
			return null;
		}
		return 2 === (int) $m[1] ? array( 'kind' => 'listed', 'code' => 2, 'label' => '' ) : null;
	}

	/** SURBL multi: 127.0.0.X bit flags (8 phishing, 16 malware, 64 abuse, 128 cracked; legacy 2/4/32). */
	public static function parse_surbl( $answer ) {
		if ( ! is_string( $answer ) || ! preg_match( '/^127\.0\.0\.(\d{1,3})$/', $answer, $m ) ) {
			return null;
		}
		$bits = (int) $m[1];
		if ( $bits < 2 ) {
			return null;
		}
		$names = array( 8 => 'phishing', 16 => 'malware', 64 => 'abuse', 128 => 'cracked site', 2 => 'spam (legacy)', 4 => 'spam (legacy)', 32 => 'spam (legacy)' );
		$cats  = array();
		foreach ( $names as $bit => $name ) {
			if ( $bits & $bit ) {
				$cats[ $name ] = $name;
			}
		}
		if ( ! $cats ) {
			$cats['unknown'] = 'unknown';
		}
		return array( 'kind' => 'listed', 'code' => $bits, 'categories' => array_values( $cats ) );
	}

	/** URIBL multi: 127.0.0.1 = query refused; 2 black, 4 grey, 8 red (grey alone is not reported). */
	public static function parse_uribl( $answer ) {
		if ( ! is_string( $answer ) || ! preg_match( '/^127\.0\.0\.(\d{1,3})$/', $answer, $m ) ) {
			return null;
		}
		$bits = (int) $m[1];
		if ( 1 === $bits ) {
			return array( 'kind' => 'error', 'code' => 1, 'lists' => array() );
		}
		$lists = array();
		if ( $bits & 2 ) {
			$lists[] = 'black';
		}
		if ( $bits & 8 ) {
			$lists[] = 'red';
		}
		return $lists ? array( 'kind' => 'listed', 'code' => $bits, 'lists' => $lists ) : null;
	}

	/* --------------------------------- helpers --------------------------------- */

	private static function scan_id( $scan ) {
		if ( is_array( $scan ) && isset( $scan['scan_id'] ) ) {
			return (string) $scan['scan_id'];
		}
		if ( is_string( $scan ) && '' !== $scan ) {
			return $scan;
		}
		if ( class_exists( 'ITSM_Scanner' ) && method_exists( 'ITSM_Scanner', 'state' ) ) {
			$s = ITSM_Scanner::state();
			if ( is_array( $s ) && isset( $s['scan_id'] ) ) {
				return (string) $s['scan_id'];
			}
		}
		return '';
	}

	/** Which checks run: flags from $ctx (domain_blocklist or domain, spamvertised, ip_spam), else the scan options. */
	private static function options( $ctx ) {
		$opts = array( 'domain' => true, 'spamvertised' => true, 'ip_spam' => true );
		if ( class_exists( 'ITSM_Options' ) ) {
			$opts['domain']       = (bool) ITSM_Options::get( self::OPT_DOMAIN, 1 );
			$opts['spamvertised'] = (bool) ITSM_Options::get( self::OPT_SPAMVERTISED, 1 );
			$opts['ip_spam']      = (bool) ITSM_Options::get( self::OPT_IP_SPAM, 1 );
		}
		if ( is_array( $ctx ) ) {
			$aliases = array( 'domain' => array( 'domain_blocklist', 'domain' ), 'spamvertised' => array( 'spamvertised' ), 'ip_spam' => array( 'ip_spam' ) );
			foreach ( $aliases as $k => $keys ) {
				foreach ( $keys as $key ) {
					if ( array_key_exists( $key, $ctx ) ) {
						$opts[ $k ] = (bool) $ctx[ $key ];
						break;
					}
				}
			}
		}
		return $opts;
	}

	public static function site_host() {
		return self::clean_host( function_exists( 'home_url' ) ? wp_parse_url( home_url(), PHP_URL_HOST ) : '' );
	}

	/** Lower-cased host name, or '' for IP addresses and single-label (local) hosts that have no domain reputation. */
	public static function clean_host( $host ) {
		$host = is_string( $host ) ? strtolower( trim( $host, '. ' ) ) : '';
		if ( '' === $host || filter_var( $host, FILTER_VALIDATE_IP ) || false === strpos( $host, '.' ) || ! preg_match( '/^[a-z0-9.-]+$/', $host ) ) {
			return '';
		}
		return $host;
	}

	/** The host itself plus its registrable form without a leading www. (deduplicated). */
	public static function host_variants( $host ) {
		$host = strtolower( trim( (string) $host, '.' ) );
		$out  = array( $host );
		if ( 0 === strpos( $host, 'www.' ) && substr_count( $host, '.' ) >= 2 ) {
			$out[] = substr( $host, 4 );
		}
		return array_values( array_unique( array_filter( $out ) ) );
	}

	public static function is_private( $ip ) {
		return ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/** Create the issue through the plugin's issue API; returns the issue id or 0. */
	private static function report( $scan_id, array $f ) {
		if ( ! class_exists( 'ITSM_Issues' ) ) {
			return 0;
		}
		$id = ITSM_Issues::add( $scan_id, $f['type'], $f['severity'], $f['title'], $f['details'], isset( $f['data'] ) ? (array) $f['data'] : array(), $f['seed'] );
		if ( $id ) {
			self::log( $scan_id, 'critical' === $f['severity'] ? 'error' : 'warn', '[' . $f['severity'] . '] ' . $f['title'] );
		}
		return $id ? (int) $id : 0;
	}

	private static function log( $scan_id, $level, $message ) {
		if ( '' !== $scan_id && class_exists( 'ITSM_Scanner' ) && method_exists( 'ITSM_Scanner', 'log' ) ) {
			ITSM_Scanner::log( $scan_id, $level, $message );
		}
	}
}
